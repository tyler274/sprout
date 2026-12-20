use crate::loader::source::ImageSource;
use crate::secure::SecureBoot;
use crate::shim::hook::SecurityHook;
use crate::shim::{ShimInput, ShimSupport, ShimVerificationOutput};
use crate::variables::{VariableClass, VariableController};
use alloc::format;
use anyhow::{Context, Result, bail};
use edera_sprout_bls::{DriverBlocklist, DriverMetadata};
use log::warn;
use sha2::{Digest, Sha256};
use spin::Mutex;
use uefi::{Handle, guid};
use uefi_raw::Status;
use uefi_raw::table::runtime::VariableVendor;

pub use eficore_abi::loader::start_image_with_options;

/// Dedicated Sprout security EFI variable namespace for persistent anti-rollback state.
const SPROUT_SECURITY_VARIABLES: VariableController = VariableController::new(VariableVendor(
    guid!("7e3d4f90-2b6a-4c8f-9e12-5d0f8c3a6b41"),
));

/// Persistent NV EFI variable recording the highest accepted driver blocklist epoch.
pub const DRIVER_BLOCKLIST_MIN_EPOCH_VAR: &str = "SproutDriverBlocklistMinEpoch";

/// Reads and validates the persistent NV minimum driver blocklist epoch.
///
/// Returns `Ok(None)` when the variable has never been written (`EFI_NOT_FOUND`), or `Err`
/// if firmware read fails or the stored bytes fail `b"VDB1"` / non-zero validation.
pub fn read_nv_blocklist_min_epoch() -> Result<Option<u32>> {
    match SPROUT_SECURITY_VARIABLES.get_bytes(DRIVER_BLOCKLIST_MIN_EPOCH_VAR)? {
        None => Ok(None),
        Some(raw) => Ok(Some(edera_sprout_bls::decode_nv_epoch(&raw)?)),
    }
}

/// Persists `epoch` (`>= 1`) into `SproutDriverBlocklistMinEpoch` as a boot-services-only
/// non-volatile EFI variable (without `RUNTIME_ACCESS`).
pub fn persist_nv_blocklist_min_epoch(epoch: u32) -> Result<()> {
    if epoch == 0 {
        bail!("refusing to persist zero driver blocklist NV epoch");
    }
    let encoded = edera_sprout_bls::encode_nv_epoch(epoch);
    SPROUT_SECURITY_VARIABLES.set(
        DRIVER_BLOCKLIST_MIN_EPOCH_VAR,
        &encoded,
        VariableClass::BootPersistent,
    )
}

/// Active signature-verified vulnerable driver blocklist enforced on every image load.
static ACTIVE_DRIVER_BLOCKLIST: Mutex<Option<DriverBlocklist>> = Mutex::new(None);

/// Verifies `signature`, checks monotonicity against both `stored_min_epoch` and any currently
/// installed blocklist, and activates the parsed vulnerable driver blocklist.
pub fn install_verified_driver_blocklist<F>(
    raw: &[u8],
    signature: &[u8],
    stored_min_epoch: u32,
    verify_sig: F,
) -> Result<u32>
where
    F: FnOnce(&[u8], &[u8]) -> bool,
{
    let mut guard = ACTIVE_DRIVER_BLOCKLIST.lock();
    let effective_floor = guard.as_ref().map_or(stored_min_epoch, |active| {
        stored_min_epoch.max(active.list_epoch)
    });
    let parsed = DriverBlocklist::verify_and_parse(raw, signature, effective_floor, verify_sig)?;
    let epoch = parsed.list_epoch;
    *guard = Some(parsed);
    Ok(epoch)
}

/// Verifies an Authenticode-signed PE container carrying a `.vdb` section via `ShimLockProtocol`,
/// extracts `.vdb`, enforces anti-rollback monotonicity against `stored_min_epoch` and any active
/// blocklist, and installs the resulting rules.
///
/// Fails closed if Shim is unavailable, Authenticode verification fails, `.vdb` is missing or
/// malformed, or the blocklist epoch regresses.
pub fn install_verified_pe_driver_blocklist(pe_bytes: &[u8], stored_min_epoch: u32) -> Result<u32> {
    if !ShimSupport::loaded().context("unable to determine if shim is loaded")? {
        bail!("no Authenticode verifier available for driver blocklist PE (shim absent)");
    }
    match ShimSupport::verify(ShimInput::DataBuffer(None, pe_bytes))
        .context("unable to verify driver blocklist PE with shim")?
    {
        ShimVerificationOutput::VerifiedDataNotLoaded => {}
        ShimVerificationOutput::VerificationFailed(status) => {
            bail!("driver blocklist PE failed shim verification: {}", status);
        }
        ShimVerificationOutput::VerifiedDataBuffer(_) => {
            bail!("unexpected shim verification output for driver blocklist buffer");
        }
    }
    let Some(vdb_bytes) = edera_sprout_bls::extract_pe_vdb(pe_bytes)
        .context("unable to extract '.vdb' section from driver blocklist PE")?
    else {
        bail!("driver blocklist PE is missing required '.vdb' section");
    };
    // Authenticode signature of the enclosing PE was just verified by `ShimSupport::verify`.
    install_verified_driver_blocklist(
        &vdb_bytes,
        b"shim-authenticode",
        stored_min_epoch,
        |_, _| true,
    )
}

/// Checks full [`DriverMetadata`] against the active driver blocklist, failing closed with
/// `Status::SECURITY_VIOLATION` on any revocation match.
pub fn check_driver_metadata_against_active_blocklist(driver: &DriverMetadata<'_>) -> Result<()> {
    let guard = ACTIVE_DRIVER_BLOCKLIST.lock();
    let Some(list) = guard.as_ref() else {
        return Ok(());
    };
    list.check_driver(driver).map_err(|rejection| {
        anyhow::Error::from(uefi::Error::from(Status::SECURITY_VIOLATION)).context(format!(
            "vulnerable driver blocklist rejected image: {:?}",
            rejection
        ))
    })
}

/// Computes the SHA-256 digest of `buffer` and checks it against the active driver blocklist,
/// failing closed with `Status::SECURITY_VIOLATION` on match.
pub fn check_image_against_active_blocklist(buffer: &[u8]) -> Result<()> {
    if ACTIVE_DRIVER_BLOCKLIST.lock().is_none() {
        return Ok(());
    }
    let sha256: [u8; 32] = Sha256::digest(buffer).into();
    check_driver_metadata_against_active_blocklist(&DriverMetadata {
        sha256,
        signer_serial: &[],
        epoch: 0,
        build_id: "",
    })
}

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

        // Enforce any installed signature-verified vulnerable driver blocklist before loading.
        check_image_against_active_blocklist(buffer)?;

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
