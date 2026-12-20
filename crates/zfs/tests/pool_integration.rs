//! Host integration tests for `edera-sprout-zfs` against real synthetic OpenZFS pool layouts
//! (single-disk, 2-way mirror, and 3-disk RAIDZ1) including BLS/UKI/kernel/initrd/snapshot reads
//! and corrupt-member failover.
#![forbid(unsafe_code)]

mod common;

use common::{PoolTopology, build_populated_pool, corrupt_payload_byte, read_all_bytes};
use edera_sprout_zfs::{
    DatasetKey, ZfsVdev, ZplFilesystem, open_pool_from_devices, path_exists, read_dir_optional,
    read_file_bytes, read_file_exact_at, resolve_dataset_spec,
};
use moss_zfs::VecDevice;

const BLS_ENTRY_V1: &[u8] =
    b"title Moss Snapshot V1\nlinux /vmlinuz\ninitrd /initrd.img\noptions root=ZFS=rpool/ROOT\n";
const BLS_ENTRY_V2: &[u8] =
    b"title Moss Live V2\nlinux /vmlinuz\ninitrd /initrd.img\noptions root=ZFS=rpool/ROOT rw\n";
const FAKE_KERNEL: &[u8] = b"MZ-SYNTHETIC-KERNEL-PAYLOAD-0123456789ABCDEF";
const FAKE_INITRD: &[u8] = b"CPIO-SYNTHETIC-INITRD-PAYLOAD-FEDCBA9876543210";
const FAKE_UKI: &[u8] = b"MZ-SYNTHETIC-UKI-PAYLOAD-FOR-ZFS-INTEGRATION-TEST";
const MIRROR_NEEDLE: &[u8] = b"MIRROR-FAILOVER-UNIQUE-SENTINEL-PAYLOAD-BYTES-2026!";
const RAIDZ_NEEDLE: &[u8] = b"RAIDZ1-RECONSTRUCT-UNIQUE-SENTINEL-PAYLOAD-BYTES-2026!";

#[test]
fn single_disk_pool_reads_bls_kernel_initrd_uki_and_snapshot() {
    let disks = build_populated_pool(
        "rpool",
        PoolTopology::Single,
        true,
        &[
            ("/loader/entries/moss.conf", BLS_ENTRY_V1),
            ("/vmlinuz", FAKE_KERNEL),
            ("/initrd.img", FAKE_INITRD),
            ("/EFI/Linux/moss.efi", FAKE_UKI),
        ],
        Some(("snap1", &[("/loader/entries/moss.conf", BLS_ENTRY_V2)])),
    );
    let pool = open_pool_from_devices("rpool", vec![VecDevice::new(disks[0].clone())])
        .expect("single-disk pool should open");
    assert!(matches!(pool.device(), ZfsVdev::Single(_)));

    // `bootfs` property is set to the pool root dataset in this fixture.
    assert_eq!(resolve_dataset_spec(&pool, None, None).unwrap(), "rpool");
    assert_eq!(
        resolve_dataset_spec(&pool, None, Some("snap1")).unwrap(),
        "rpool@snap1"
    );
    assert_eq!(
        resolve_dataset_spec(&pool, Some("ROOT/default"), Some("s1")).unwrap(),
        "rpool/ROOT/default@s1"
    );

    let live_opened = pool
        .open_dataset("rpool", DatasetKey::None)
        .expect("open live dataset");
    let live_zpl = ZplFilesystem::open(pool.device(), &live_opened).expect("mount live ZPL");

    let entries = read_dir_optional(&live_zpl, "\\loader\\entries").expect("readdir entries");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "moss.conf");
    assert!(
        read_dir_optional(&live_zpl, "/does/not/exist")
            .unwrap()
            .is_empty()
    );

    assert!(path_exists(&live_zpl, "/loader/entries/moss.conf"));
    assert!(path_exists(&live_zpl, "\\EFI\\Linux\\moss.efi"));
    assert!(!path_exists(&live_zpl, "/loader/entries/missing.conf"));

    assert_eq!(
        read_file_bytes(&live_zpl, "/loader/entries/moss.conf").unwrap(),
        BLS_ENTRY_V2
    );
    assert_eq!(read_file_bytes(&live_zpl, "/vmlinuz").unwrap(), FAKE_KERNEL);
    assert_eq!(
        read_file_bytes(&live_zpl, "/initrd.img").unwrap(),
        FAKE_INITRD
    );
    assert_eq!(
        read_file_bytes(&live_zpl, "/EFI/Linux/moss.efi").unwrap(),
        FAKE_UKI
    );

    // Random-access slice read and EOF enforcement.
    let ino = live_zpl.resolve_path("/EFI/Linux/moss.efi", true).unwrap();
    let mut slice = [0u8; 16];
    read_file_exact_at(&live_zpl, ino, 3, &mut slice).expect("slice read should succeed");
    assert_eq!(&slice, &FAKE_UKI[3..19]);
    let mut too_long = [0u8; 64];
    assert!(read_file_exact_at(&live_zpl, ino, FAKE_UKI.len() as u64 - 4, &mut too_long).is_err());

    // Snapshot preserves pre-mutation BLS entry bytes.
    let snap_opened = pool
        .open_dataset("rpool@snap1", DatasetKey::None)
        .expect("open snapshot dataset");
    let snap_zpl = ZplFilesystem::open(pool.device(), &snap_opened).expect("mount snapshot ZPL");
    assert_eq!(
        read_file_bytes(&snap_zpl, "/loader/entries/moss.conf").unwrap(),
        BLS_ENTRY_V1
    );
}

#[test]
fn missing_pool_and_unset_bootfs_behavior() {
    let disks = build_populated_pool(
        "altpool",
        PoolTopology::Single,
        false,
        &[("/vmlinuz", FAKE_KERNEL)],
        None,
    );
    assert!(open_pool_from_devices("rpool", vec![VecDevice::new(disks[0].clone())]).is_err());

    let pool = open_pool_from_devices("altpool", vec![VecDevice::new(disks[0].clone())])
        .expect("altpool should open");
    assert_eq!(resolve_dataset_spec(&pool, None, None).unwrap(), "altpool");
}

#[test]
fn mirror_pool_fails_over_on_corrupt_member_and_fails_closed_when_both_corrupt() {
    let mut disks = build_populated_pool(
        "mpool",
        PoolTopology::Mirror,
        true,
        &[
            ("/loader/entries/mirror.conf", BLS_ENTRY_V1),
            ("/payload.bin", MIRROR_NEEDLE),
        ],
        None,
    );
    assert_eq!(disks.len(), 2);

    // Healthy 2-way mirror opens as `ZfsVdev::Mirror`.
    let healthy =
        open_pool_from_devices("mpool", disks.iter().cloned().map(VecDevice::new).collect())
            .expect("healthy mirror should open");
    assert!(matches!(healthy.device(), ZfsVdev::Mirror(m) if m.member_count() == 2));
    let opened = healthy.open_dataset("mpool", DatasetKey::None).unwrap();
    let zpl = ZplFilesystem::open(healthy.device(), &opened).unwrap();
    assert_eq!(
        read_file_bytes(&zpl, "/payload.bin").unwrap(),
        MIRROR_NEEDLE
    );
    assert_eq!(
        read_file_bytes(&zpl, "/loader/entries/mirror.conf").unwrap(),
        BLS_ENTRY_V1
    );

    // Corrupt payload on member 0 only -> must transparently fail over to member 1.
    assert!(
        corrupt_payload_byte(&mut disks[0], MIRROR_NEEDLE),
        "sentinel must be present in uncompressed mirror disk 0"
    );
    let degraded =
        open_pool_from_devices("mpool", disks.iter().cloned().map(VecDevice::new).collect())
            .expect("mirror with corrupt member 0 should still open");
    let opened = degraded.open_dataset("mpool", DatasetKey::None).unwrap();
    let zpl = ZplFilesystem::open(degraded.device(), &opened).unwrap();
    assert_eq!(
        read_file_bytes(&zpl, "/payload.bin").unwrap(),
        MIRROR_NEEDLE
    );

    // Corrupt the same payload on member 1 as well -> must fail closed.
    assert!(
        corrupt_payload_byte(&mut disks[1], MIRROR_NEEDLE),
        "sentinel must be present in uncompressed mirror disk 1"
    );
    let both_bad = open_pool_from_devices("mpool", disks.into_iter().map(VecDevice::new).collect())
        .expect("label/uberblock still valid");
    let opened = both_bad.open_dataset("mpool", DatasetKey::None).unwrap();
    let zpl = ZplFilesystem::open(both_bad.device(), &opened).unwrap();
    assert!(read_file_bytes(&zpl, "/payload.bin").is_err());
}

#[test]
fn raidz1_pool_reads_healthy_and_degraded_and_fails_with_two_missing_disks() {
    let mut payload = Vec::with_capacity(RAIDZ_NEEDLE.len() * 64);
    for _ in 0..64 {
        payload.extend_from_slice(RAIDZ_NEEDLE);
    }
    let disks = build_populated_pool(
        "rzpool",
        PoolTopology::Raidz1,
        true,
        &[
            ("/loader/entries/raidz.conf", BLS_ENTRY_V1),
            ("/EFI/Linux/raidz.bin", &payload),
        ],
        None,
    );
    assert_eq!(disks.len(), 3);

    // Healthy 3-disk RAIDZ1.
    let healthy = open_pool_from_devices(
        "rzpool",
        disks.iter().cloned().map(VecDevice::new).collect(),
    )
    .expect("healthy RAIDZ1 should open");
    assert!(matches!(healthy.device(), ZfsVdev::Raidz(_)));
    let opened = healthy.open_dataset("rzpool", DatasetKey::None).unwrap();
    let zpl = ZplFilesystem::open(healthy.device(), &opened).unwrap();
    assert_eq!(
        read_file_bytes(&zpl, "/loader/entries/raidz.conf").unwrap(),
        BLS_ENTRY_V1
    );
    assert_eq!(
        read_file_bytes(&zpl, "/EFI/Linux/raidz.bin").unwrap(),
        payload
    );

    // Degraded RAIDZ1: omit disk 0 completely (2 of 3 disks present).
    let degraded_devs = vec![
        VecDevice::new(disks[1].clone()),
        VecDevice::new(disks[2].clone()),
    ];
    let degraded =
        open_pool_from_devices("rzpool", degraded_devs).expect("degraded RAIDZ1 should open");
    let opened = degraded.open_dataset("rzpool", DatasetKey::None).unwrap();
    let zpl = ZplFilesystem::open(degraded.device(), &opened).unwrap();
    assert_eq!(
        read_file_bytes(&zpl, "/EFI/Linux/raidz.bin").unwrap(),
        payload
    );

    // Double-missing RAIDZ1: only 1 of 3 disks present -> must fail closed.
    let one_disk = vec![VecDevice::new(read_all_bytes(&VecDevice::new(
        disks[2].clone(),
    )))];
    assert!(open_pool_from_devices("rzpool", one_disk).is_err());
}
