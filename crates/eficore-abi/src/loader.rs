//! Raw UEFI `LoadImage`/`UnloadImage` and `StartImage` load-options primitives.

use anyhow::{Context, Result, bail};
use core::ffi::c_void;
use core::ptr;
use log::warn;
use uefi::proto::device_path::DevicePath;
use uefi::proto::loaded_image::LoadedImage;
use uefi::{CString16, Handle};
use uefi_raw::{Boolean, Status};

/// Loads a UEFI image from `buffer` via `EFI_BOOT_SERVICES.LoadImage`.
///
/// Per UEFI specification §7.4.1, when Secure Boot rejects an image with
/// `EFI_SECURITY_VIOLATION`, firmware still loads the image and returns a non-null
/// `ImageHandle` that must not be started and must be unloaded by the caller.
/// This helper unloads that handle immediately so rejected images do not leak memory.
pub fn load_image_from_buffer(
    current_image: Handle,
    buffer: &[u8],
    file_path: Option<&DevicePath>,
) -> Result<Handle> {
    let system_table =
        uefi::table::system_table_raw().context("unable to access UEFI system table")?;
    // SAFETY: Boot services are active whenever `load_image_from_buffer` is called.
    let boot_services = unsafe {
        let bt_ptr = (*system_table.as_ptr()).boot_services;
        if bt_ptr.is_null() {
            bail!("UEFI boot services table is null");
        }
        &*bt_ptr
    };

    let device_path_ptr = file_path.map_or(ptr::null(), DevicePath::as_ffi_ptr).cast();
    let mut image_handle: *mut c_void = ptr::null_mut();

    // SAFETY: `device_path_ptr` (when non-null) and `buffer` are valid for the duration
    // of the synchronous `LoadImage` call, and `image_handle` is a valid out-pointer.
    let status = unsafe {
        (boot_services.load_image)(
            Boolean::FALSE,
            current_image.as_ptr(),
            device_path_ptr,
            buffer.as_ptr().cast(),
            buffer.len(),
            &raw mut image_handle,
        )
    };

    if status == Status::SECURITY_VIOLATION && !image_handle.is_null() {
        // SAFETY: Firmware returned a valid loaded image handle with SECURITY_VIOLATION
        // that must be unloaded rather than started.
        let unload_status = unsafe { (boot_services.unload_image)(image_handle) };
        if !unload_status.is_success() {
            warn!(
                "unable to unload image rejected with SECURITY_VIOLATION: {}",
                unload_status
            );
        }
    }

    if !status.is_success() {
        return Err(uefi::Error::from(status)).context("unable to load image");
    }

    // SAFETY: On `Status::SUCCESS`, firmware guarantees `image_handle` is a valid handle.
    let handle = unsafe { Handle::from_ptr(image_handle) }
        .context("firmware returned a null image handle on LoadImage success")?;
    Ok(handle)
}

/// Installs `options` into `image_handle`'s [`LoadedImage`] protocol and synchronously starts
/// the image, ensuring the UTF-16 options buffer remains alive for the full execution window.
///
/// The [`LoadedImage`] protocol handle is dropped before calling `StartImage` so the child
/// image can open its own `LoadedImage` protocol exclusively.
pub fn start_image_with_options(image_handle: Handle, options: &CString16) -> Result<()> {
    let options_len =
        u32::try_from(options.num_bytes()).context("chainloader options too large")?;
    {
        let mut loaded_image_protocol =
            uefi::boot::open_protocol_exclusive::<LoadedImage>(image_handle)
                .context("unable to open loaded image protocol")?;
        // SAFETY: `options` is borrowed immutably across the synchronous `start_image` call
        // below, so its buffer remains valid and unmodified until the child returns (or
        // indefinitely if it exits Boot Services and never returns). `options_len` equals
        // `options.num_bytes()` and fits in `u32`.
        unsafe {
            loaded_image_protocol.set_load_options(options.as_ptr().cast(), options_len);
        }
    }
    uefi::boot::start_image(image_handle).context("unable to start image")
}
