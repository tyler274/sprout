//! Test-only UEFI `ShimLockProtocol` stub loader for OVMF Secure Boot `.vdb` verification.
//!
//! Installs `SHIM_LOCK_GUID` backed directly by firmware `LoadImage` (enforcing RSA-2048
//! Authenticode verification against the enrolled Secure Boot `db` certificate), installs
//! `SHIM_IMAGE_LOADER_GUID` so Sprout delegates image loads directly to firmware instead of
//! recursing through `SecurityHook`, and chainloads `\EFI\sprout\sproutx64.efi`.
//!
//! Strictly a test fixture for `hack/dev/run/core-isolation-smoke.sh`; never shipped.
#![no_std]
#![no_main]

use core::{ffi::c_void, fmt::Write, ops::Deref, ptr};
use uefi::{
    boot::{self, LoadImageSource},
    entry,
    proto::device_path::LoadedImageDevicePath,
};
use uefi_raw::{Guid, Status, guid};

/// GUID for `ShimLockProtocol` (`crates/eficore-abi/src/shim.rs`).
const SHIM_LOCK_GUID: Guid = guid!("605dab50-e046-4300-abb6-3dd810dd8b23");
/// GUID for `SHIM_IMAGE_LOADER` (`crates/eficore/src/shim.rs`).
const SHIM_IMAGE_LOADER_GUID: Guid = guid!("1f492041-fadb-4e59-9e57-7cafe73a55ab");

#[repr(C)]
struct ShimLockProtocol {
    #[cfg(target_arch = "x86_64")]
    shim_verify: unsafe extern "sysv64" fn(buffer: *const c_void, buffer_size: u32) -> Status,
    #[cfg(target_arch = "aarch64")]
    shim_verify: unsafe extern "efiapi" fn(buffer: *const c_void, buffer_size: u32) -> Status,
    _generate_header: *mut c_void,
    _read_header: *mut c_void,
}

// SAFETY: `ShimLockProtocol` holds only an immutable function pointer and null pointers.
unsafe impl Sync for ShimLockProtocol {}

fn verify_via_firmware(buffer: *const c_void, buffer_size: u32) -> Status {
    if buffer.is_null() || buffer_size == 0 {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: Caller supplies a valid readable buffer of `buffer_size` bytes for the
    // duration of the synchronous `ShimLockProtocol::Verify` call.
    let slice = unsafe { core::slice::from_raw_parts(buffer.cast::<u8>(), buffer_size as usize) };
    let status = match boot::load_image(
        boot::image_handle(),
        LoadImageSource::FromBuffer {
            buffer: slice,
            file_path: None,
        },
    ) {
        Ok(handle) => {
            let _ = boot::unload_image(handle);
            Status::SUCCESS
        }
        Err(err) => err.status(),
    };
    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "SPROUT_TEST_SHIM_VERIFY={:?}", status);
    });
    status
}

#[cfg(target_arch = "x86_64")]
unsafe extern "sysv64" fn shim_verify(buffer: *const c_void, buffer_size: u32) -> Status {
    verify_via_firmware(buffer, buffer_size)
}

#[cfg(target_arch = "aarch64")]
unsafe extern "efiapi" fn shim_verify(buffer: *const c_void, buffer_size: u32) -> Status {
    verify_via_firmware(buffer, buffer_size)
}

static SHIM_LOCK_PROTOCOL: ShimLockProtocol = ShimLockProtocol {
    shim_verify,
    _generate_header: ptr::null_mut(),
    _read_header: ptr::null_mut(),
};

#[entry]
fn efi_main() -> Status {
    if eficore::setup::init().is_err() {
        return Status::ABORTED;
    }
    let self_handle = boot::image_handle();
    // SAFETY: `SHIM_LOCK_PROTOCOL` is `'static` and remains valid while this loader runs;
    // `SHIM_IMAGE_LOADER_GUID` is only queried for handle presence by `ShimSupport`.
    let install_res = unsafe {
        boot::install_protocol_interface(
            Some(self_handle),
            &SHIM_LOCK_GUID,
            (&raw const SHIM_LOCK_PROTOCOL).cast(),
        )
        .and_then(|_| {
            boot::install_protocol_interface(
                Some(self_handle),
                &SHIM_IMAGE_LOADER_GUID,
                ptr::null(),
            )
        })
    };
    if let Err(err) = install_res {
        return err.status();
    }

    let self_path = match boot::open_protocol_exclusive::<LoadedImageDevicePath>(self_handle) {
        Ok(dp) => dp.deref().to_boxed(),
        Err(err) => return err.status(),
    };
    let Ok(resolved) =
        eficore::path::resolve_path(Some(&self_path), "\\EFI\\sprout\\sproutx64.efi")
    else {
        return Status::NOT_FOUND;
    };
    let Ok(sprout_bytes) = resolved.read_file() else {
        return Status::LOAD_ERROR;
    };
    let child = match boot::load_image(
        self_handle,
        LoadImageSource::FromBuffer {
            buffer: &sprout_bytes,
            file_path: Some(&resolved.full_path),
        },
    ) {
        Ok(h) => h,
        Err(err) => return err.status(),
    };
    match boot::start_image(child) {
        Ok(()) => Status::SUCCESS,
        Err(err) => err.status(),
    }
}
