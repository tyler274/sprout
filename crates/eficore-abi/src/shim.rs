//! Raw `ShimLockProtocol` invocation and `EFI_SECURITY_ARCH{,2}` hook trampolines.

use crate::handle::{find_handle, open_shared};
use anyhow::{Context, Result};
use core::ffi::c_void;
use uefi::proto::unsafe_protocol;
use uefi_raw::{Guid, Status, guid};

/// Security hook support.
pub mod hook;

/// GUID for the shim lock protocol.
pub const SHIM_LOCK_GUID: Guid = guid!("605dab50-e046-4300-abb6-3dd810dd8b23");

/// The shim lock protocol as defined by the shim loader application.
#[unsafe_protocol(SHIM_LOCK_GUID)]
struct ShimLockProtocol {
    /// Verify the data in `buffer` with the size `buffer_size` to determine if it is valid.
    /// NOTE: On x86_64, this function uses SYSV calling conventions. On aarch64 it uses the
    /// efiapi calling convention. See https://github.com/rhboot/shim/blob/15.8/shim.h#L207-L212
    #[cfg(target_arch = "x86_64")]
    pub shim_verify: unsafe extern "sysv64" fn(buffer: *const c_void, buffer_size: u32) -> Status,
    #[cfg(target_arch = "aarch64")]
    pub shim_verify: unsafe extern "efiapi" fn(buffer: *const c_void, buffer_size: u32) -> Status,
    /// Unused function that is defined by the shim.
    _generate_header: *mut c_void,
    /// Unused function that is defined by the shim.
    _read_header: *mut c_void,
}

/// Calls `ShimLockProtocol::Verify` on `buffer` and returns the firmware/shim [`Status`].
pub fn verify_buffer(buffer: &[u8]) -> Result<Status> {
    let buffer_len = u32::try_from(buffer.len())
        .ok()
        .context("buffer is too large to verify with shim lock protocol")?;
    let handle = find_handle(&SHIM_LOCK_GUID)
        .context("unable to find shim lock protocol")?
        .context("unable to find shim lock protocol")?;
    // Acquire the protocol via GetProtocol so we do not forcibly disconnect other consumers.
    let protocol =
        open_shared::<ShimLockProtocol>(handle).context("unable to open shim lock protocol")?;
    // SAFETY: `buffer` is valid for `buffer_len` bytes across the synchronous `shim_verify`
    // call, and `protocol.shim_verify` is provided by the active `ShimLockProtocol`.
    Ok(unsafe { (protocol.shim_verify)(buffer.as_ptr().cast(), buffer_len) })
}
