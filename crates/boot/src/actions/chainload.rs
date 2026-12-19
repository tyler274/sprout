use crate::context::SproutContext;
use crate::generators::bls::uki::read_pe_at_path;
use crate::generators::bls::{BLS_INITRD_SLOTS, PE_MACHINE};
use crate::phases::before_handoff;
use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use anyhow::{Context, Result, bail};
use edera_sprout_bls::{
    MAX_SECTION_SIZE, combine_kernel_cmdlines, is_addon_file_name, uki_addon_dir_name,
};
use edera_sprout_config::actions::chainload::ChainloadConfiguration;
use edera_sprout_parsing::{append_initrd, combine_options, empty_is_none};
use eficore::bootloader_interface::BootloaderInterface;
use eficore::devicetree::DeviceTree;
use eficore::guard::DropGuard;
use eficore::loader::source::ImageSource;
use eficore::loader::{ImageLoadRequest, ImageLoader};
use eficore::media_loader::MediaLoaderHandle;
use eficore::media_loader::constants::linux::LINUX_EFI_INITRD_MEDIA_GUID;
use eficore::path::ResolvedPath;
use eficore::platform::tpm::PlatformTpm;
use eficore::secure::SecureBoot;
use log::{info, warn};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode, FileType};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::{CString16, Handle, Status};

/// Read the initrd at the stamped `path` relative to the sprout image.
/// Provides [None] if the path refers to the root of a filesystem rather than a file.
pub fn read_initrd(context: &Rc<SproutContext>, path: &str) -> Result<Option<Vec<u8>>> {
    read_optional_file(context, path, "initrd")
}

/// Read the `what` at the stamped `path` relative to the sprout image or from a `zfs:` URI.
/// Provides [None] if the path refers to the root of a filesystem or dataset rather than a file.
fn read_optional_file(
    context: &Rc<SproutContext>,
    path: &str,
    what: &str,
) -> Result<Option<Vec<u8>>> {
    if let Some(uri) = eficore::zfs::ZfsUri::parse(path) {
        let uri = uri.with_context(|| format!("invalid ZFS {} path", what))?;
        if uri.is_root() {
            return Ok(None);
        }
        let content = eficore::zfs::read_file(&uri)
            .with_context(|| format!("unable to read {} from ZFS", what))?;
        return Ok(Some(content));
    }

    let Some(resolved) = resolve_optional_file(context, path, what)? else {
        return Ok(None);
    };
    let content = resolved
        .read_file()
        .with_context(|| format!("unable to read {}", what))?;
    Ok(Some(content))
}

/// Resolve the `what` at the stamped `path` relative to the sprout image.
/// Provides [None] if the path refers to the root of a filesystem rather than a file.
fn resolve_optional_file(
    context: &Rc<SproutContext>,
    path: &str,
    what: &str,
) -> Result<Option<ResolvedPath>> {
    let resolved = eficore::path::resolve_path(Some(context.root().loaded_image_path()?), path)
        .with_context(|| format!("unable to resolve {} path", what))?;

    // A path without a file component refers to the root of the filesystem, not a file.
    // This happens when a path template like "$root\\$initrd-0" is stamped with an empty
    // value, such as a BLS entry without an initrd or an unused BLS initrd slot.
    let subpath = eficore::path::device_path_subpath(&resolved.full_path)
        .with_context(|| format!("unable to get {} subpath", what))?;
    if subpath.trim_matches('\\').is_empty() {
        return Ok(None);
    }
    Ok(Some(resolved))
}

/// Install the devicetree at the stamped `path` for the image that is about to be started.
/// Provides [None] if there is none to install, such as when the path refers to the root of a
/// filesystem, or when Secure Boot is enabled, as a devicetree can't be verified.
fn install_devicetree(context: &Rc<SproutContext>, path: &str) -> Result<Option<DeviceTree>> {
    let content = if let Some(uri) = eficore::zfs::ZfsUri::parse(path) {
        let uri = uri.context("invalid ZFS devicetree path")?;
        if uri.is_root() {
            return Ok(None);
        }
        if SecureBoot::enabled().unwrap_or(true) {
            warn!("ignoring the devicetree, as Secure Boot is enabled");
            return Ok(None);
        }
        eficore::zfs::read_file(&uri).context("unable to read devicetree from ZFS")?
    } else {
        let Some(resolved) = resolve_optional_file(context, path, "devicetree")? else {
            return Ok(None);
        };
        if SecureBoot::enabled().unwrap_or(true) {
            warn!("ignoring the devicetree, as Secure Boot is enabled");
            return Ok(None);
        }
        resolved.read_file().context("unable to read devicetree")?
    };
    PlatformTpm::log_event(
        PlatformTpm::PCR_BOOT_LOADER_CONFIG,
        &content,
        "sprout: devicetree",
    )
    .context("unable to measure devicetree into the TPM")?;
    let devicetree = DeviceTree::install(&content).context("unable to install the devicetree")?;
    Ok(Some(devicetree))
}

/// Maximum `.initrd` section size accepted from a verified `.addon.efi` image.
const MAX_ADDON_INITRD_SIZE: u64 = 16 * 1024 * 1024;

struct UkiRuntimeExtras {
    /// Canonical `.cmdline` extracted from the UKI itself, if any.
    uki_cmdline: Option<String>,
    /// Combined `.cmdline` from all Authenticode-verified global & per-UKI `.addon.efi` images.
    addon_cmdlines: Vec<String>,
    /// Concatenated `.initrd` sections from verified `.addon.efi` images, if any.
    addon_initrds: Vec<Vec<u8>>,
}

/// Lists sorted `.addon.efi` child filenames in `directory` on `filesystem`, returning empty when
/// the directory does not exist.
fn list_addon_files(filesystem: Handle, directory: &str) -> Result<Vec<String>> {
    let mut fs = uefi::boot::open_protocol_exclusive::<SimpleFileSystem>(filesystem)
        .context("unable to open addon filesystem")?;
    let mut root = fs.open_volume().context("unable to open addon volume")?;
    let dir_16 = CString16::try_from(directory).context("invalid addon directory path")?;
    let handle = match root.open(&dir_16, FileMode::Read, FileAttribute::empty()) {
        Ok(handle) => handle,
        Err(error) if error.status() == Status::NOT_FOUND => return Ok(Vec::new()),
        Err(error) => return Err(error).context("unable to open addon directory"),
    };
    let FileType::Dir(mut dir) = handle
        .into_type()
        .context("unable to inspect addon directory")?
    else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    while let Some(info) = dir
        .read_entry_boxed()
        .context("unable to read addon directory entry")?
    {
        let info: &FileInfo = &info;
        if info.attribute().contains(FileAttribute::DIRECTORY) {
            continue;
        }
        let name = info.file_name().to_string();
        if is_addon_file_name(&name) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

fn section_utf8_trimmed(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    let trimmed = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Inspects a chainloaded PE image: if it carries UKI sections (`.osrel` or `.linux`), measures
/// UKI metadata sections into PCR 11 (`PlatformTpm::PCR_KERNEL`), discovers global and per-UKI
/// `.addon.efi` images, enforces Secure Boot + SBAT verification via `ImageLoader::load`, and
/// extracts verified `.cmdline` and `.initrd` fragments.
fn inspect_uki_and_addons(
    sprout_image: Handle,
    resolved: &ResolvedPath,
) -> Result<Option<UkiRuntimeExtras>> {
    let subpath = eficore::path::device_path_subpath(&resolved.full_path)
        .context("unable to inspect chainload subpath")?;
    let wanted = [".osrel", ".uname", ".cmdline", ".sbat", ".linux", ".initrd"];
    let Ok(image) = read_pe_at_path(
        resolved.filesystem_handle,
        &subpath,
        &wanted,
        MAX_SECTION_SIZE,
    ) else {
        return Ok(None);
    };

    let has_uki_marker = image
        .sections
        .iter()
        .any(|s| s.name == ".osrel" || s.name == ".linux");
    if !has_uki_marker {
        return Ok(None);
    }

    // Measure UKI identity metadata sections into PCR 11 in canonical order so TPM2 attestation
    // covers the UKI metadata deterministically alongside UEFI PCR 4 PE/COFF measurement.
    let mut pcr11_payload = Vec::new();
    for name in [".osrel", ".uname", ".cmdline", ".sbat"] {
        if let Some(data) = image
            .sections
            .iter()
            .find(|s| s.name == name)
            .and_then(|s| s.data.as_deref())
        {
            pcr11_payload.extend_from_slice(name.as_bytes());
            pcr11_payload.push(0);
            pcr11_payload.extend_from_slice(&(data.len() as u32).to_le_bytes());
            pcr11_payload.extend_from_slice(data);
        }
    }
    if !pcr11_payload.is_empty() {
        PlatformTpm::log_event(
            PlatformTpm::PCR_KERNEL,
            &pcr11_payload,
            "sprout: uki metadata",
        )
        .context("unable to measure UKI metadata into PCR 11")?;
    }

    let uki_cmdline = image
        .sections
        .iter()
        .find(|s| s.name == ".cmdline")
        .and_then(|s| s.data.as_deref())
        .and_then(section_utf8_trimmed);

    // Discover global (\loader\addons\*.addon.efi) and per-UKI (<uki>.efi.extra.d\*.addon.efi)
    // addons on the same filesystem.
    let mut addon_dirs: Vec<String> = Vec::new();
    addon_dirs.push("\\loader\\addons".to_string());
    let normalized = subpath.trim_end_matches('\\');
    let (parent_dir, file_name) = match normalized.rsplit_once('\\') {
        Some((parent, name)) => (parent, name),
        None => ("", normalized),
    };
    if let Some(extra_dir) = uki_addon_dir_name(file_name) {
        let dir = if parent_dir.is_empty() {
            format!("\\{}", extra_dir)
        } else {
            format!("{}\\{}", parent_dir, extra_dir)
        };
        addon_dirs.push(dir);
    }

    let mut addon_cmdlines = Vec::new();
    let mut addon_initrds = Vec::new();

    for dir in addon_dirs {
        let files = list_addon_files(resolved.filesystem_handle, &dir)?;
        for name in files {
            let addon_path = format!("{}\\{}", dir, name);
            let addon_pe = read_pe_at_path(
                resolved.filesystem_handle,
                &addon_path,
                &[".cmdline", ".initrd"],
                MAX_ADDON_INITRD_SIZE,
            )
            .with_context(|| format!("unable to read UKI addon {}", addon_path))?;
            if addon_pe.machine != PE_MACHINE {
                info!(
                    "skipping UKI addon {} built for another architecture",
                    addon_path
                );
                continue;
            }

            // Authenticate every UKI addon through UEFI LoadImage + SBAT policy (fail closed under
            // enforcing Secure Boot) and unload immediately so only data sections are consumed.
            let addon_resolved =
                eficore::path::resolve_path(Some(&resolved.root_path), &addon_path)
                    .with_context(|| format!("unable to resolve UKI addon {}", addon_path))?;
            let addon_handle = ImageLoader::load(ImageLoadRequest::new(
                sprout_image,
                ImageSource::ResolvedPath(&addon_resolved),
            ))
            .with_context(|| format!("UKI addon {} failed verification", addon_path))?;
            if let Err(err) = uefi::boot::unload_image(*addon_handle.handle()) {
                warn!("unable to unload verified addon {}: {}", addon_path, err);
            }

            if let Some(cmd) = addon_pe
                .sections
                .iter()
                .find(|s| s.name == ".cmdline")
                .and_then(|s| s.data.as_deref())
                .and_then(section_utf8_trimmed)
            {
                addon_cmdlines.push(cmd);
            }
            if let Some(initrd_bytes) = addon_pe
                .sections
                .iter()
                .find(|s| s.name == ".initrd")
                .and_then(|s| s.data.as_ref())
                && !initrd_bytes.is_empty()
            {
                addon_initrds.push(initrd_bytes.clone());
            }
        }
    }

    Ok(Some(UkiRuntimeExtras {
        uki_cmdline,
        addon_cmdlines,
        addon_initrds,
    }))
}

/// Measures UKI metadata sections into PCR 11 and returns extracted `.cmdline` and `.initrd`
/// fragments along with verified global and per-UKI `.addon.efi` extras from `uri`.
fn inspect_uki_and_addons_zfs(
    sprout_image: Handle,
    uri: &eficore::zfs::ZfsUri,
) -> Result<Option<UkiRuntimeExtras>> {
    let wanted = [".osrel", ".uname", ".cmdline", ".sbat", ".linux", ".initrd"];
    eficore::zfs::with_zpl(uri, |zpl| {
        let Ok(image) = eficore::zfs::read_pe_from_zpl(zpl, uri.path(), &wanted, MAX_SECTION_SIZE)
        else {
            return Ok(None);
        };
        let has_uki_marker = image
            .sections
            .iter()
            .any(|s| s.name == ".osrel" || s.name == ".linux");
        if !has_uki_marker {
            return Ok(None);
        }

        let mut pcr11_payload = Vec::new();
        for name in [".osrel", ".uname", ".cmdline", ".sbat"] {
            if let Some(data) = image
                .sections
                .iter()
                .find(|s| s.name == name)
                .and_then(|s| s.data.as_deref())
            {
                pcr11_payload.extend_from_slice(name.as_bytes());
                pcr11_payload.push(0);
                pcr11_payload.extend_from_slice(&(data.len() as u32).to_le_bytes());
                pcr11_payload.extend_from_slice(data);
            }
        }
        if !pcr11_payload.is_empty() {
            PlatformTpm::log_event(
                PlatformTpm::PCR_KERNEL,
                &pcr11_payload,
                "sprout: uki metadata",
            )
            .context("unable to measure UKI metadata into PCR 11")?;
        }

        let uki_cmdline = image
            .sections
            .iter()
            .find(|s| s.name == ".cmdline")
            .and_then(|s| s.data.as_deref())
            .and_then(section_utf8_trimmed);

        let mut addon_dirs = Vec::new();
        addon_dirs.push("/loader/addons".to_string());
        let (parent_dir, file_name) = eficore::zfs::split_parent(uri.path());
        if let Some(extra_dir) = uki_addon_dir_name(file_name) {
            addon_dirs.push(eficore::zfs::join_zfs_path(parent_dir, &extra_dir));
        }

        let mut addon_cmdlines = Vec::new();
        let mut addon_initrds = Vec::new();
        for dir in addon_dirs {
            let mut names: Vec<String> = eficore::zfs::read_dir_optional(zpl, &dir)?
                .into_iter()
                .filter(|entry| {
                    (entry.d_type == 8 || entry.d_type == 0) && is_addon_file_name(&entry.name)
                })
                .filter(|entry| {
                    entry.d_type == 8
                        || matches!(
                            zpl.stat(entry.ino).map(|st| st.node_type),
                            Ok(eficore::zfs::ZplNodeType::RegularFile)
                        )
                })
                .map(|entry| entry.name)
                .collect();
            names.sort();

            for name in names {
                let addon_path = eficore::zfs::join_zfs_path(&dir, &name);
                let addon_pe = eficore::zfs::read_pe_from_zpl(
                    zpl,
                    &addon_path,
                    &[".cmdline", ".initrd"],
                    MAX_ADDON_INITRD_SIZE,
                )
                .with_context(|| format!("unable to read ZFS UKI addon {}", addon_path))?;
                if addon_pe.machine != PE_MACHINE {
                    info!(
                        "skipping UKI addon {} built for another architecture",
                        addon_path
                    );
                    continue;
                }
                let addon_bytes = eficore::zfs::read_file_bytes(zpl, &addon_path)
                    .with_context(|| format!("unable to read ZFS UKI addon {}", addon_path))?;
                let addon_handle = ImageLoader::load(ImageLoadRequest::new(
                    sprout_image,
                    ImageSource::DataBuffer {
                        path: None,
                        buffer: &addon_bytes,
                    },
                ))
                .with_context(|| format!("UKI addon {} failed verification", addon_path))?;
                if let Err(err) = uefi::boot::unload_image(*addon_handle.handle()) {
                    warn!("unable to unload verified addon {}: {}", addon_path, err);
                }

                if let Some(cmd) = addon_pe
                    .sections
                    .iter()
                    .find(|s| s.name == ".cmdline")
                    .and_then(|s| s.data.as_deref())
                    .and_then(section_utf8_trimmed)
                {
                    addon_cmdlines.push(cmd);
                }
                if let Some(initrd_bytes) = addon_pe
                    .sections
                    .iter()
                    .find(|s| s.name == ".initrd")
                    .and_then(|s| s.data.as_ref())
                    && !initrd_bytes.is_empty()
                {
                    addon_initrds.push(initrd_bytes.clone());
                }
            }
        }

        Ok(Some(UkiRuntimeExtras {
            uki_cmdline,
            addon_cmdlines,
            addon_initrds,
        }))
    })
}

/// Executes the chainload action using the specified `configuration` inside the provided `context`.
pub fn chainload(context: Rc<SproutContext>, configuration: &ChainloadConfiguration) -> Result<()> {
    // The initrd can be provided as either a single initrd or a chain, but not both.
    if configuration.linux_initrd.is_some() && !configuration.linux_initrd_chain.is_empty() {
        bail!("linux-initrd and linux-initrd-chain cannot be used together");
    }

    // Retrieve the current image handle of sprout.
    let sprout_image = uefi::boot::image_handle();

    // Stamp the target path and load either from read-only OpenZFS or from a UEFI filesystem.
    let target_path = context.stamp(&configuration.path);
    let (image, uki_extras) = if let Some(uri) = eficore::zfs::ZfsUri::parse(&target_path) {
        let uri = uri.context("invalid ZFS chainload path")?;
        if uri.is_root() {
            bail!("chainload path '{}' does not name a file", target_path);
        }
        let image_bytes =
            eficore::zfs::read_file(&uri).context("unable to read chainload image from ZFS")?;
        let image = ImageLoader::load(ImageLoadRequest::new(
            sprout_image,
            ImageSource::DataBuffer {
                path: None,
                buffer: &image_bytes,
            },
        ))?;
        let extras = inspect_uki_and_addons_zfs(sprout_image, &uri)?;
        (image, extras)
    } else {
        let resolved =
            eficore::path::resolve_path(Some(context.root().loaded_image_path()?), target_path)
                .context("unable to resolve chainload path")?;
        let request = ImageLoadRequest::new(sprout_image, ImageSource::ResolvedPath(&resolved));
        let image = ImageLoader::load(request)?;
        let extras = inspect_uki_and_addons(sprout_image, &resolved)?;
        (image, extras)
    };

    // Unload the image if an error occurs before it is started.
    let unload_guard = DropGuard::new(*image.handle(), |handle| {
        if let Err(error) = uefi::boot::unload_image(handle) {
            warn!("unable to unload image: {}", error);
        }
    });

    // Stamp and combine the options to pass to the image.
    let explicit_options = combine_options(context.stamp_iter(configuration.options.iter()));

    // Measure and assemble final load options (preserving exact `sprout: chainload options` PCR 12
    // digest when explicit options are configured, while passing UKI `.cmdline` + verified addons
    // when booting Type #2 UKIs cleanly).
    let mut final_options = String::new();
    let addon_joined = if let Some(ref extras) = uki_extras
        && !extras.addon_cmdlines.is_empty()
    {
        let refs: Vec<&str> = extras.addon_cmdlines.iter().map(String::as_str).collect();
        combine_kernel_cmdlines(&refs)
    } else {
        String::new()
    };

    if !explicit_options.is_empty() {
        PlatformTpm::log_event(
            PlatformTpm::PCR_KERNEL_PARAMETERS,
            explicit_options.as_bytes(),
            "sprout: chainload options",
        )
        .context("unable to measure chainload options into the TPM")?;
        final_options.push_str(&explicit_options);
        if !addon_joined.is_empty() {
            PlatformTpm::log_event(
                PlatformTpm::PCR_KERNEL_PARAMETERS,
                addon_joined.as_bytes(),
                "sprout: addon cmdline",
            )
            .context("unable to measure addon cmdline into the TPM")?;
            final_options.push(' ');
            final_options.push_str(&addon_joined);
        }
    } else if let Some(ref extras) = uki_extras {
        let mut parts: Vec<&str> = Vec::new();
        if let Some(ref cmd) = extras.uki_cmdline {
            parts.push(cmd.as_str());
        }
        if !addon_joined.is_empty() {
            parts.push(&addon_joined);
        }
        let uki_combined = combine_kernel_cmdlines(&parts);
        if !uki_combined.is_empty() {
            PlatformTpm::log_event(
                PlatformTpm::PCR_KERNEL_PARAMETERS,
                uki_combined.as_bytes(),
                "sprout: uki cmdline",
            )
            .context("unable to measure UKI cmdline into the TPM")?;
            final_options = uki_combined;
        }
    }

    // Pass the load options to the image.
    // If no options are provided, the resulting string will be empty.
    // The options are pinned and boxed to ensure that they are valid for the lifetime of this
    // function, which ensures the lifetime of the options for the image runtime.
    let options = Box::pin(
        CString16::try_from(&final_options[..])
            .context("unable to convert chainloader options to CString16")?,
    );

    // Ensure the chainloader options limit is not exceeded.
    if options.num_bytes() > u32::MAX as usize {
        bail!("chainloader options too large");
    }

    // Open the LoadedImage protocol of the image to chainload to pass the load options.
    // This is done in a block to release the protocol before the image is started, as the
    // image may itself need to open its LoadedImage protocol exclusively.
    {
        let mut loaded_image_protocol =
            uefi::boot::open_protocol_exclusive::<LoadedImage>(*image.handle())
                .context("unable to open loaded image protocol")?;

        // SAFETY: option size is checked to validate it is safe to pass.
        // Additionally, the pointer is allocated and retained on heap, which makes
        // passing the `options` pointer safe to the next image.
        unsafe {
            loaded_image_protocol
                .set_load_options(options.as_ptr() as *const u8, options.num_bytes() as u32);
        }
    }

    // Stamp the initrd paths. A single linux-initrd is read the same way as a chain of one.
    let initrd_paths = configuration
        .linux_initrd
        .iter()
        .chain(configuration.linux_initrd_chain.iter())
        .map(|item| context.stamp(item));

    // A BLS entry can have more initrds than the chain lists. Those would be dropped without a
    // word, and then the kernel may not find its root, so say so.
    let chain_length = configuration.linux_initrd_chain.len();
    if chain_length > 0 {
        for slot in chain_length..BLS_INITRD_SLOTS {
            let placeholder = format!("$initrd-{}", slot);
            let value = context.stamp(&placeholder);
            if !value.is_empty() && value != placeholder {
                warn!(
                    "the entry has an initrd for slot {}, but linux-initrd-chain only lists {}, \
                     so it is not loaded",
                    slot, chain_length
                );
                break;
            }
        }
    }

    // Read each initrd and concatenate the contents in order.
    // Paths that are empty after stamping are skipped.
    let mut initrd: Option<Vec<u8>> = None;
    for path in initrd_paths {
        let Some(path) = empty_is_none(Some(path)) else {
            continue;
        };
        let Some(content) = read_initrd(&context, &path)? else {
            continue;
        };
        match initrd.as_mut() {
            Some(initrd) => append_initrd(initrd, &content),
            None => initrd = Some(content),
        }
    }
    if let Some(extras) = uki_extras {
        for addon_initrd in extras.addon_initrds {
            PlatformTpm::log_event(
                PlatformTpm::PCR_INITRD,
                &addon_initrd,
                "sprout: addon initrd",
            )
            .context("unable to measure addon initrd into the TPM")?;
            match initrd.as_mut() {
                Some(existing) => append_initrd(existing, &addon_initrd),
                None => initrd = Some(addon_initrd),
            }
        }
    }

    // If an initrd was read, register it with the EFI stack.
    // An empty initrd is not registered, as Linux fails to boot if the initrd it is
    // given can't be loaded, instead of booting without one.
    let mut initrd_handle = None;
    if let Some(content) = initrd.filter(|content| !content.is_empty()) {
        let handle =
            MediaLoaderHandle::register(LINUX_EFI_INITRD_MEDIA_GUID, content.into_boxed_slice())
                .context("unable to register linux initrd")?;
        initrd_handle = Some(handle);
    }

    // Install the devicetree, if there is one, for the image to find. It is restored when it is
    // dropped, which is once the image has returned or failed to start. A devicetree is not
    // verified, so it is not used when Secure Boot is enabled, or when that can't be told.
    let mut devicetree = None;
    if let Some(path) = empty_is_none(
        configuration
            .devicetree
            .as_ref()
            .map(|path| context.stamp(path)),
    ) {
        match install_devicetree(&context, &path) {
            Ok(installed) => devicetree = installed,
            // systemd-boot does not boot an entry whose devicetree can't be installed. Outside
            // of strict mode it is booted without it, as before the devicetree was supported.
            Err(error) if !context.root().options().bls_strict_mode => warn!(
                "booting without the devicetree {}, as it can't be installed: {:#} \
                 (systemd-boot and strict mode do not boot the entry)",
                path, error
            ),
            Err(error) => return Err(error),
        }
    }

    // Mark execution of an entry in the bootloader interface.
    // This is only informational, so it should not prevent booting.
    if let Err(error) = BootloaderInterface::mark_exec(context.root().timer()) {
        warn!(
            "unable to mark execution of boot entry in bootloader interface: {:#}",
            error
        );
    }

    // Since we are about to hand off control to another image, we need to execute the handoff hook.
    // This will perform operations like clearing the screen.
    before_handoff(&context).context("unable to execute before handoff hook")?;

    // The image is about to be started, so it is no longer ours to unload.
    // Once started, the image is unloaded by the firmware when it exits.
    let image_handle = unload_guard.dismiss();

    // Start the loaded image.
    // This call might return, or it may pass full control to another image that will never return.
    // Capture the result to ensure we can return an error if the image fails to start, but only
    // after the optional initrd has been unregistered.
    let result = uefi::boot::start_image(image_handle);

    // Assert there was no error starting the image.
    result.context("unable to start image")?;

    // Explicitly drop the options to clarify the lifetime.
    drop(options);

    // Explicitly drop the initrd handle to clarify when it should be unregistered.
    drop(initrd_handle);

    // Explicitly drop the devicetree to clarify when the original is restored.
    drop(devicetree);

    // Return control to sprout.
    Ok(())
}
