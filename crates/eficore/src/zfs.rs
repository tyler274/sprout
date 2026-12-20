use alloc::vec;
use alloc::vec::Vec;
use anyhow::{Context, Result, anyhow};
use core::sync::atomic::{AtomicBool, Ordering};
use edera_sprout_bls::{PeImage, ReadAt, read_pe_with_limit};
pub use edera_sprout_zfs::{
    BlockDevice, DatasetKey, OpenedDataset, ZfsError, ZfsPool, ZfsUri, ZfsVdev, ZplDirEntry,
    ZplFilesystem, ZplNodeType, format_zfs_root, is_zfs_uri, join_zfs_path, normalize_zfs_path,
    open_pool_from_devices, path_exists as zpl_path_exists, read_dir_optional, read_file_bytes,
    read_file_exact_at, resolve_dataset_spec, split_parent,
};
use uefi::Handle;
use uefi::boot::SearchType;
use uefi::proto::media::block::BlockIO;

/// Maximum bytes transferred in a single `EFI_BLOCK_IO_PROTOCOL.ReadBlocks` call.
const MAX_READ_CHUNK_BYTES: usize = 1024 * 1024;

/// Minimum device size required for OpenZFS vdev labels (`4 * 256 KiB` = 1 MiB).
const MIN_ZFS_DEVICE_BYTES: u64 = 4 * 256 * 1024;

/// Read-only `moss_zfs::BlockDevice` adapter backed by a UEFI `BlockIO` handle.
///
/// Protocols are opened shared (`GetProtocol`) on each read so active filesystem drivers
/// (including the Stage-1 FAT32 ESP) are never disconnected.
#[derive(Debug, Clone, Copy)]
pub struct UefiBlockDevice {
    handle: Handle,
    media_id: u32,
    block_size: u64,
    io_align: usize,
    total_bytes: u64,
}

impl UefiBlockDevice {
    /// Inspects `handle` and returns a read-only adapter if its media is present and valid.
    pub fn from_handle(handle: Handle) -> Option<Self> {
        let bio = crate::handle::open_shared::<BlockIO>(handle).ok()?;
        let media = bio.media();
        if !media.is_media_present() {
            return None;
        }
        let block_size = u64::from(media.block_size());
        if block_size == 0 {
            return None;
        }
        let blocks = media.last_block().checked_add(1)?;
        let total_bytes = blocks.checked_mul(block_size)?;
        let io_align = usize::try_from(media.io_align()).unwrap_or(1).max(1);
        Some(Self {
            handle,
            media_id: media.media_id(),
            block_size,
            io_align,
            total_bytes,
        })
    }

    /// Underlying UEFI handle providing `BlockIO`.
    pub fn handle(&self) -> Handle {
        self.handle
    }
}

impl BlockDevice for UefiBlockDevice {
    fn size(&self) -> u64 {
        self.total_bytes
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.total_bytes,
            })?;
        if end > self.total_bytes {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.total_bytes,
            });
        }
        if buf.is_empty() {
            return Ok(());
        }

        let mut bio = crate::handle::open_shared::<BlockIO>(self.handle)
            .map_err(|_| ZfsError::IoError(-1))?;

        let block_size = self.block_size;
        let block_size_usize = usize::try_from(block_size).map_err(|_| ZfsError::IoError(-2))?;
        let max_blocks_per_read = (MAX_READ_CHUNK_BYTES / block_size_usize).max(1) as u64;

        let mut remaining = buf;
        let mut cur_offset = offset;

        while !remaining.is_empty() {
            let lba = cur_offset / block_size;
            let in_block = (cur_offset % block_size) as usize;
            let needed_from_lba = in_block
                .checked_add(remaining.len())
                .ok_or(ZfsError::IoError(-3))?;
            let blocks_needed = (needed_from_lba as u64).div_ceil(block_size);
            let blocks_this_read = blocks_needed.min(max_blocks_per_read);
            let read_bytes = usize::try_from(blocks_this_read * block_size)
                .map_err(|_| ZfsError::IoError(-4))?;

            // Pad allocation to satisfy `media.io_align()` without unsafe allocation calls.
            let alloc_len = read_bytes
                .checked_add(self.io_align)
                .ok_or(ZfsError::IoError(-5))?;
            let mut raw = vec![0u8; alloc_len];
            let addr = raw.as_ptr().addr();
            let pad = if self.io_align <= 1 {
                0
            } else {
                (self.io_align - (addr % self.io_align)) % self.io_align
            };
            let aligned = &mut raw[pad..pad + read_bytes];

            bio.read_blocks(self.media_id, lba, aligned)
                .map_err(|_| ZfsError::IoError(-6))?;

            let avail = read_bytes.saturating_sub(in_block);
            let take = remaining.len().min(avail);
            remaining[..take].copy_from_slice(&aligned[in_block..in_block + take]);
            remaining = &mut remaining[take..];
            cur_offset = cur_offset
                .checked_add(take as u64)
                .ok_or(ZfsError::IoError(-7))?;
        }

        Ok(())
    }
}

/// Discovers all present UEFI `BlockIO` handles large enough to hold OpenZFS vdev labels.
pub fn discover_block_devices() -> Result<Vec<UefiBlockDevice>> {
    let handles = uefi::boot::find_handles::<BlockIO>().context("unable to enumerate BlockIO")?;
    let mut devices = Vec::new();
    for handle in handles {
        if let Some(dev) = UefiBlockDevice::from_handle(handle)
            && dev.size() >= MIN_ZFS_DEVICE_BYTES
        {
            devices.push(dev);
        }
    }
    Ok(devices)
}

/// Ensures every UEFI handle is connected once before probing ZFS devices so secondary disks
/// skipped by firmware fast-boot (for example `bootindex` booting the Stage-1 ESP before other
/// NVMe/virtio-blk disks) are visible to single, mirror, and RAIDZ pool assembly.
fn ensure_all_controllers_connected() {
    static CONNECTED: AtomicBool = AtomicBool::new(false);
    if CONNECTED.swap(true, Ordering::Relaxed) {
        return;
    }
    if let Ok(handles) = uefi::boot::locate_handle_buffer(SearchType::AllHandles) {
        for &handle in handles.iter() {
            let _ = uefi::boot::connect_controller(handle, &[], None, true);
        }
    }
}

/// Opens the named OpenZFS pool read-only across all discovered UEFI `BlockIO` partitions/disks
/// (single, mirror, or RAIDZ1/RAIDZ2).
pub fn open_pool(pool_name: &str) -> Result<ZfsPool<ZfsVdev<UefiBlockDevice>>> {
    ensure_all_controllers_connected();
    let devices = discover_block_devices()?;
    open_pool_from_devices(pool_name, devices)
}

/// Opens `pool_name`, resolves the target dataset (explicit `dataset`, pool `bootfs`, or pool
/// root) and optional `snapshot`, verifies it opens read-only, and returns its canonical
/// `zfs:<spec>:/` root URI.
pub fn resolve_boot_root(
    pool_name: &str,
    dataset: Option<&str>,
    snapshot: Option<&str>,
) -> Result<alloc::string::String> {
    let pool = open_pool(pool_name)?;
    let spec = resolve_dataset_spec(&pool, dataset, snapshot)?;
    let opened = pool
        .open_dataset(&spec, DatasetKey::None)
        .map_err(|err| anyhow!("unable to open ZFS dataset '{}': {}", spec, err))?;
    let _zpl = ZplFilesystem::open(pool.device(), &opened)
        .map_err(|err| anyhow!("unable to mount ZPL for '{}': {}", spec, err))?;
    Ok(format_zfs_root(&spec))
}

/// Opens the pool, dataset/snapshot, and read-only ZPL filesystem identified by `uri`, passing it
/// to `f`.
pub fn with_zpl<R>(
    uri: &ZfsUri,
    f: impl FnOnce(&ZplFilesystem<'_, ZfsVdev<UefiBlockDevice>>) -> Result<R>,
) -> Result<R> {
    let pool = open_pool(uri.pool())?;
    let spec = uri.dataset_spec();
    let opened = pool
        .open_dataset(&spec, DatasetKey::None)
        .map_err(|err| anyhow!("unable to open ZFS dataset '{}': {}", spec, err))?;
    let zpl = ZplFilesystem::open(pool.device(), &opened)
        .map_err(|err| anyhow!("unable to mount ZPL for '{}': {}", spec, err))?;
    f(&zpl)
}

/// Reads the full contents of the file identified by `uri`.
pub fn read_file(uri: &ZfsUri) -> Result<Vec<u8>> {
    with_zpl(uri, |zpl| read_file_bytes(zpl, uri.path()))
}

/// Lists directory entries at `uri`, returning an empty list when the directory does not exist.
pub fn read_dir(uri: &ZfsUri) -> Result<Vec<ZplDirEntry>> {
    with_zpl(uri, |zpl| read_dir_optional(zpl, uri.path()))
}

/// Checks whether `uri` exists on the target ZFS dataset or snapshot.
pub fn path_exists(uri: &ZfsUri) -> Result<bool> {
    with_zpl(uri, |zpl| Ok(zpl_path_exists(zpl, uri.path())))
}

/// `ReadAt` adapter reading arbitrary byte ranges from a single ZPL inode.
pub struct ZfsInodeReader<'a, D: BlockDevice> {
    zpl: &'a ZplFilesystem<'a, D>,
    ino: u64,
}

impl<'a, D: BlockDevice> ZfsInodeReader<'a, D> {
    /// Wraps `ino` inside `zpl` for random-access reads.
    pub fn new(zpl: &'a ZplFilesystem<'a, D>, ino: u64) -> Self {
        Self { zpl, ino }
    }
}

impl<D: BlockDevice> ReadAt for ZfsInodeReader<'_, D> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        read_file_exact_at(self.zpl, self.ino, offset, buf)
    }
}

/// Reads selected PE sections from a file inside an already-open `ZplFilesystem`.
pub fn read_pe_from_zpl<D: BlockDevice>(
    zpl: &ZplFilesystem<'_, D>,
    path: &str,
    wanted: &[&str],
    max_section_size: u64,
) -> Result<PeImage> {
    let normalized = normalize_zfs_path(path);
    let ino = zpl
        .resolve_path(&normalized, true)
        .map_err(|err| anyhow!("unable to resolve '{}': {}", normalized, err))?;
    let mut reader = ZfsInodeReader::new(zpl, ino);
    read_pe_with_limit(&mut reader, wanted, max_section_size)
}

/// Reads selected PE sections from the ZFS file identified by `uri`.
pub fn read_pe_sections(uri: &ZfsUri, wanted: &[&str], max_section_size: u64) -> Result<PeImage> {
    with_zpl(uri, |zpl| {
        read_pe_from_zpl(zpl, uri.path(), wanted, max_section_size)
    })
}
