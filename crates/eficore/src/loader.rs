use crate::loader::source::ImageSource;
use crate::secure::SecureBoot;
use crate::shim::hook::SecurityHook;
use crate::shim::{ShimInput, ShimSupport};
use alloc::format;
use anyhow::{Context, Result, bail};
use core::ffi::c_void;
use core::ptr;
use log::warn;
use uefi::proto::device_path::DevicePath;
use uefi::proto::loaded_image::LoadedImage;
use uefi::{CString16, Handle};
use uefi_raw::{Boolean, Status};

/// Represents EFI image sources generically.
pub mod source;

/// Handle to a loaded EFI image.
pub struct ImageHandle {
    /// Handle to the loaded image.
    handle: Handle,
}

impl ImageHandle {
    /// Create a new image handle based on a handle from the UEFI stack.
    pub fn new(handle: Handle) -> Self {
        Self { handle }
    }

    /// Retrieve the underlying handle.
    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}

/// Request to load an image from a source, with support for additional validation features.
pub struct ImageLoadRequest<'source> {
    /// Handle to the current image.
    current_image: Handle,
    /// Source of the image to load.
    source: ImageSource<'source>,
}

impl<'source> ImageLoadRequest<'source> {
    /// Create a new image load request with a current image and a source.
    pub fn new(current_image: Handle, source: ImageSource<'source>) -> Self {
        Self {
            current_image,
            source,
        }
    }

    /// Retrieve the current image.
    pub fn current_image(&self) -> &Handle {
        &self.current_image
    }

    /// Retrieve the source of the image to load.
    pub fn source(&'source self) -> &'source ImageSource<'source> {
        &self.source
    }

    /// Convert the request into a source.
    pub fn into_source(self) -> ImageSource<'source> {
        self.source
    }
}

/// EFI image loader.
pub struct ImageLoader;

impl ImageLoader {
    /// Loads a UEFI image from `buffer` via `EFI_BOOT_SERVICES.LoadImage`.
    ///
    /// Per UEFI specification §7.4.1, when Secure Boot rejects an image with
    /// `EFI_SECURITY_VIOLATION`, firmware still loads the image and returns a non-null
    /// `ImageHandle` that must not be started and must be unloaded by the caller.
    /// This helper unloads that handle immediately so rejected images do not leak memory.
    fn load_image_from_buffer(
        current_image: Handle,
        buffer: &[u8],
        file_path: Option<&DevicePath>,
    ) -> Result<Handle> {
        let system_table =
            uefi::table::system_table_raw().context("unable to access UEFI system table")?;
        // SAFETY: Boot services are active whenever `ImageLoader::load` is called.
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

    /// Load an image using the image `request` which allows
    pub fn load(request: ImageLoadRequest) -> Result<ImageHandle> {
        // Determine whether Secure Boot is enabled.
        let secure_boot =
            SecureBoot::enabled().context("unable to determine if secure boot is enabled")?;

        // Determine whether the shim is loaded.
        let shim_loaded = ShimSupport::loaded().context("unable to determine if shim is loaded")?;

        // Determine whether the shim loader is available.
        let shim_loader_available = ShimSupport::loader_available()
            .context("unable to determine if shim loader is available")?;

        // Determines whether LoadImage in Boot Services must be patched.
        // Version 16 of the shim doesn't require extra effort to load Secure Boot binaries.
        // If the image loader is installed, we can skip over the security hook.
        let requires_security_hook = secure_boot && shim_loaded && !shim_loader_available;

        // If the shim is loaded, we will need to retain the shim protocol to allow
        // loading multiple images.
        if shim_loaded {
            // Retain the shim protocol after loading the image.
            ShimSupport::retain()?;
        }

        // Clone the current image handle to use for loading the image.
        let current_image = *request.current_image();

        // Converts the source to a shim input with an owned data buffer.
        let input = ShimInput::from(request.into_source())
            .into_owned_data_buffer()
            .context("unable to convert input to loaded data buffer")?;

        let buffer = input.buffer().context("unable to get buffer from input")?;
        let file_path = input.file_path();

        // When Secure Boot is enforcing and SbatLevel is populated, enforce SBAT revocation
        // directly so custom-key (Shim-less) Secure Boot cannot load downgraded binaries.
        if SecureBoot::mode()
            .context("unable to determine secure boot mode")?
            .is_enforcing()
            && let Some(sbat_policy) =
                ShimSupport::sbat_level().context("unable to read SbatLevel EFI variable")?
        {
            edera_sprout_bls::verify_pe_sbat(buffer, &sbat_policy).map_err(|err| {
                anyhow::Error::from(uefi::Error::from(Status::SECURITY_VIOLATION))
                    .context(format!("SBAT policy rejected image: {:#}", err))
            })?;
        }

        // If the security hook is required, install it right before loading the image.
        // Installing it here ensures that an error while preparing the image can't
        // return without uninstalling the hook.
        if requires_security_hook {
            // Install the security hook, if possible. If it's not, this is necessary to continue,
            // so we should bail.
            let installed = SecurityHook::install().context("unable to install security hook")?;
            if !installed {
                bail!("unable to install security hook required for this platform");
            }
        }

        // Loads the image using Boot Services LoadImage function, cleaning up any handle
        // left behind on EFI_SECURITY_VIOLATION.
        let result = Self::load_image_from_buffer(current_image, buffer, file_path);

        // If the security override is required, we will uninstall the security hook.
        if requires_security_hook {
            let uninstall_result = crate::shim::hook::SecurityHook::uninstall();
            // Ensure we don't mask load image errors if uninstalling fails.
            if result.is_err()
                && let Err(uninstall_error) = &uninstall_result
            {
                // Warn on the error since the load image error is more important.
                warn!("unable to uninstall security hook: {}", uninstall_error);
            } else {
                // Otherwise, ensure we handle the original uninstallation result.
                uninstall_result?;
            }
        }

        // Assert the result and grab the handle.
        let handle = result?;

        // Retrieve the handle from the result and make a new image handle.
        Ok(ImageHandle::new(handle))
    }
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
