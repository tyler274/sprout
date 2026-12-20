use crate::loader::source::ImageSource;
use crate::secure::SecureBoot;
use crate::shim::hook::SecurityHook;
use crate::shim::{ShimInput, ShimSupport};
use alloc::format;
use anyhow::{Context, Result, bail};
use log::warn;
use uefi::Handle;
use uefi_raw::Status;

pub use eficore_abi::loader::start_image_with_options;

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
    /// Load an image using the image `request`.
    pub fn load(request: ImageLoadRequest) -> Result<ImageHandle> {
        let secure_boot =
            SecureBoot::enabled().context("unable to determine if secure boot is enabled")?;
        let shim_loaded = ShimSupport::loaded().context("unable to determine if shim is loaded")?;
        let shim_loader_available = ShimSupport::loader_available()
            .context("unable to determine if shim loader is available")?;

        // Version 16 of shim integrates with LoadImage directly and does not need the hook.
        let requires_security_hook = secure_boot && shim_loaded && !shim_loader_available;

        if shim_loaded {
            ShimSupport::retain()?;
        }

        let current_image = *request.current_image();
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

        if requires_security_hook {
            let installed = SecurityHook::install().context("unable to install security hook")?;
            if !installed {
                bail!("unable to install security hook required for this platform");
            }
        }

        let result = eficore_abi::loader::load_image_from_buffer(current_image, buffer, file_path);

        if requires_security_hook {
            let uninstall_result = SecurityHook::uninstall();
            if result.is_err()
                && let Err(uninstall_error) = &uninstall_result
            {
                warn!("unable to uninstall security hook: {}", uninstall_error);
            } else {
                uninstall_result?;
            }
        }

        Ok(ImageHandle::new(result?))
    }
}
