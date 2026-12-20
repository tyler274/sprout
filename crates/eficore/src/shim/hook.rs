//! Pure-safe policy callbacks registered with [`eficore_abi::shim::hook::SecurityHook`].

use crate::shim::{ShimInput, ShimSupport, ShimVerificationOutput};
use anyhow::Result;
use log::warn;
use uefi::proto::device_path::DevicePath;
use uefi_raw::Status;

/// Security hook helper delegating raw protocol patching to `eficore-abi`.
pub struct SecurityHook;

impl SecurityHook {
    /// Shared verifier logic for both hook types.
    #[must_use]
    fn verify(input: ShimInput) -> bool {
        let status = match ShimSupport::verify(input) {
            Ok(output) => match output {
                ShimVerificationOutput::VerificationFailed(status) => status,
                ShimVerificationOutput::VerifiedDataNotLoaded => Status::SUCCESS,
                ShimVerificationOutput::VerifiedDataBuffer(_) => Status::SUCCESS,
            },
            Err(error) => {
                warn!("unable to verify image: {}", error);
                Status::ACCESS_DENIED
            }
        };

        if !status.is_success() {
            warn!("shim verification failed: {}", status);
        }
        status.is_success()
    }

    fn verify_path(path: &DevicePath) -> bool {
        let input = match ShimInput::SecurityHookPath(path).into_owned_data_buffer() {
            Ok(input) => input,
            Err(error) => {
                warn!("unable to read data to be authenticated: {}", error);
                return false;
            }
        };
        Self::verify(input)
    }

    fn verify_buffer(path: Option<&DevicePath>, buffer: &[u8]) -> bool {
        Self::verify(ShimInput::SecurityHookBuffer(path, buffer))
    }

    /// Installs the security hook if needed.
    pub fn install() -> Result<bool> {
        eficore_abi::shim::hook::SecurityHook::install(Self::verify_path, Self::verify_buffer)
    }

    /// Uninstalls the global security hook, if installed.
    pub fn uninstall() -> Result<()> {
        eficore_abi::shim::hook::SecurityHook::uninstall()
    }
}
