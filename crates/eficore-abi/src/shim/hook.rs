//! `EFI_SECURITY_ARCH` and `EFI_SECURITY_ARCH2` protocol hook installation and trampolines.

use crate::handle::{find_handle, open_shared};
use anyhow::{Context, Result};
use core::slice;
use log::warn;
use spin::{LazyLock, Mutex};
use uefi::proto::device_path::{DevicePath, FfiDevicePath};
use uefi::proto::unsafe_protocol;
use uefi::{Guid, guid};
use uefi_raw::{Boolean, Status};

/// GUID for the `EFI_SECURITY_ARCH` protocol.
const SECURITY_ARCH_GUID: Guid = guid!("a46423e3-4617-49f1-b9ff-d1bfa9115839");
/// GUID for the `EFI_SECURITY_ARCH2` protocol.
const SECURITY_ARCH2_GUID: Guid = guid!("94ab2f58-1438-4ef1-9152-18941a3a0e68");

/// Safe verifier callback for `EFI_SECURITY_ARCH` (device-path-only verification).
pub type PathVerifier = fn(&DevicePath) -> bool;

/// Safe verifier callback for `EFI_SECURITY_ARCH2` (in-memory buffer verification).
pub type BufferVerifier = fn(Option<&DevicePath>, &[u8]) -> bool;

/// `EFI_SECURITY_ARCH` protocol definition.
#[unsafe_protocol(SECURITY_ARCH_GUID)]
pub struct SecurityArchProtocol {
    /// Determines the file authentication state.
    pub file_authentication_state: unsafe extern "efiapi" fn(
        this: *const SecurityArchProtocol,
        status: u32,
        path: *const FfiDevicePath,
    ) -> Status,
}

/// `EFI_SECURITY_ARCH2` protocol definition.
#[unsafe_protocol(SECURITY_ARCH2_GUID)]
pub struct SecurityArch2Protocol {
    /// Determines the file authentication.
    pub file_authentication: unsafe extern "efiapi" fn(
        this: *const SecurityArch2Protocol,
        path: *const FfiDevicePath,
        file_buffer: *const u8,
        file_size: usize,
        boot_policy: Boolean,
    ) -> Status,
}

/// Global state for the security hook.
struct SecurityHookState {
    original_hook: SecurityArchProtocol,
    original_hook2: SecurityArch2Protocol,
    verify_path: PathVerifier,
    verify_buffer: BufferVerifier,
}

/// Global state for the security hook, serialized by a spin mutex.
static GLOBAL_HOOK_STATE: LazyLock<Mutex<Option<SecurityHookState>>> =
    LazyLock::new(|| Mutex::new(None));

/// Security hook trampoline manager.
pub struct SecurityHook;

impl SecurityHook {
    /// Calls the original `EFI_SECURITY_ARCH` hook with `this`, `status`, and `path`.
    unsafe fn original_file_authentication_state(
        this: *const SecurityArchProtocol,
        status: u32,
        path: *const FfiDevicePath,
    ) -> Status {
        let function = match GLOBAL_HOOK_STATE.lock().as_ref() {
            Some(state) => state.original_hook.file_authentication_state,
            None => {
                warn!("global hook state is not available, unable to call original hook");
                return Status::LOAD_ERROR;
            }
        };

        // SAFETY: `function` is the firmware's original `file_authentication_state` pointer
        // captured before installing our hook; arguments are forwarded unchanged.
        unsafe { function(this, status, path) }
    }

    /// Calls the original `EFI_SECURITY_ARCH2` hook unchanged.
    unsafe fn original_file_authentication(
        this: *const SecurityArch2Protocol,
        path: *const FfiDevicePath,
        file_buffer: *const u8,
        file_size: usize,
        boot_policy: Boolean,
    ) -> Status {
        let function = match GLOBAL_HOOK_STATE.lock().as_ref() {
            Some(state) => state.original_hook2.file_authentication,
            None => {
                warn!("global hook state is not available, unable to call original hook");
                return Status::LOAD_ERROR;
            }
        };

        // SAFETY: `function` is the firmware's original `file_authentication` pointer
        // captured before installing our hook; arguments are forwarded unchanged.
        unsafe { function(this, path, file_buffer, file_size, boot_policy) }
    }

    /// File authentication state verifier for `EFI_SECURITY_ARCH`.
    unsafe extern "efiapi" fn arch_file_authentication_state(
        this: *const SecurityArchProtocol,
        status: u32,
        path: *const FfiDevicePath,
    ) -> Status {
        let verifier = GLOBAL_HOOK_STATE.lock().as_ref().map(|s| s.verify_path);
        let Some(verify_path) = verifier else {
            // SAFETY: Arguments are forwarded unchanged to the original firmware hook.
            return unsafe { Self::original_file_authentication_state(this, status, path) };
        };
        if path.is_null() {
            // SAFETY: Arguments are forwarded unchanged to the original firmware hook.
            return unsafe { Self::original_file_authentication_state(this, status, path) };
        }

        // SAFETY: `path` is non-null and firmware guarantees it remains valid for the
        // duration of this synchronous `file_authentication_state` call.
        let device_path = unsafe { DevicePath::from_ffi_ptr(path) };
        if !verify_path(device_path) {
            // SAFETY: Arguments are forwarded unchanged to the original firmware hook.
            unsafe { Self::original_file_authentication_state(this, status, path) }
        } else {
            Status::SUCCESS
        }
    }

    /// File authentication verifier for `EFI_SECURITY_ARCH2`.
    unsafe extern "efiapi" fn arch2_file_authentication(
        this: *const SecurityArch2Protocol,
        path: *const FfiDevicePath,
        file_buffer: *const u8,
        file_size: usize,
        boot_policy: Boolean,
    ) -> Status {
        let verifier = GLOBAL_HOOK_STATE.lock().as_ref().map(|s| s.verify_buffer);
        let Some(verify_buffer) = verifier else {
            // SAFETY: Arguments are forwarded unchanged to the original firmware hook.
            return unsafe {
                Self::original_file_authentication(this, path, file_buffer, file_size, boot_policy)
            };
        };
        if file_buffer.is_null() || file_size == 0 || bool::from(boot_policy) {
            // SAFETY: Arguments are forwarded unchanged to the original firmware hook.
            return unsafe {
                Self::original_file_authentication(this, path, file_buffer, file_size, boot_policy)
            };
        }

        // SAFETY: Checked above that `file_buffer` is non-null and `file_size > 0`;
        // `EFI_SECURITY2_ARCH_PROTOCOL` guarantees the buffer stays valid synchronously.
        let buffer = unsafe { slice::from_raw_parts(file_buffer, file_size) };
        let device_path = if path.is_null() {
            None
        } else {
            // SAFETY: `path` is non-null and remains valid for the synchronous hook call.
            Some(unsafe { DevicePath::from_ffi_ptr(path) })
        };

        if !verify_buffer(device_path, buffer) {
            // SAFETY: Arguments are forwarded unchanged to the original firmware hook.
            unsafe {
                Self::original_file_authentication(this, path, file_buffer, file_size, boot_policy)
            }
        } else {
            Status::SUCCESS
        }
    }

    /// Installs the security hooks using safe `verify_path` and `verify_buffer` callbacks.
    pub fn install(verify_path: PathVerifier, verify_buffer: BufferVerifier) -> Result<bool> {
        let Some(hook_arch) =
            find_handle(&SECURITY_ARCH_GUID).context("unable to check security arch existence")?
        else {
            return Ok(false);
        };
        let Some(hook_arch2) = find_handle(&SECURITY_ARCH2_GUID)
            .context("unable to check security arch2 existence")?
        else {
            return Ok(false);
        };

        let mut arch_protocol = open_shared::<SecurityArchProtocol>(hook_arch)
            .context("unable to open security arch protocol")?;
        let mut arch_protocol2 = open_shared::<SecurityArch2Protocol>(hook_arch2)
            .context("unable to open security arch2 protocol")?;

        let state = SecurityHookState {
            original_hook: SecurityArchProtocol {
                file_authentication_state: arch_protocol.file_authentication_state,
            },
            original_hook2: SecurityArch2Protocol {
                file_authentication: arch_protocol2.file_authentication,
            },
            verify_path,
            verify_buffer,
        };

        let mut global_state = GLOBAL_HOOK_STATE.lock();
        if global_state.is_some() {
            return Ok(true);
        }
        global_state.replace(state);

        arch_protocol.file_authentication_state = Self::arch_file_authentication_state;
        arch_protocol2.file_authentication = Self::arch2_file_authentication;

        Ok(true)
    }

    /// Uninstalls the global security hook, if installed.
    pub fn uninstall() -> Result<()> {
        let Some(hook_arch) =
            find_handle(&SECURITY_ARCH_GUID).context("unable to check security arch existence")?
        else {
            return Ok(());
        };
        let Some(hook_arch2) = find_handle(&SECURITY_ARCH2_GUID)
            .context("unable to check security arch2 existence")?
        else {
            return Ok(());
        };

        let mut arch_protocol = open_shared::<SecurityArchProtocol>(hook_arch)
            .context("unable to open security arch protocol")?;
        let mut arch_protocol2 = open_shared::<SecurityArch2Protocol>(hook_arch2)
            .context("unable to open security arch2 protocol")?;

        let mut global_state = GLOBAL_HOOK_STATE.lock();
        let Some(state) = global_state.take() else {
            return Ok(());
        };

        arch_protocol.file_authentication_state = state.original_hook.file_authentication_state;
        arch_protocol2.file_authentication = state.original_hook2.file_authentication;
        Ok(())
    }
}
