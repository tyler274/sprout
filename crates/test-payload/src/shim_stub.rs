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

use core::{
    ffi::c_void,
    fmt::Write,
    ops::Deref,
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};
use uefi::{
    boot::{self, LoadImageSource},
    entry,
    proto::device_path::{DevicePath, LoadedImageDevicePath},
};
use uefi_raw::{Boolean, Guid, Status, guid};

/// GUID for `ShimLockProtocol` (`crates/eficore-abi/src/shim.rs`).
const SHIM_LOCK_GUID: Guid = guid!("605dab50-e046-4300-abb6-3dd810dd8b23");
/// GUID for `SHIM_IMAGE_LOADER` (`crates/eficore/src/shim.rs`).
const SHIM_IMAGE_LOADER_GUID: Guid = guid!("1f492041-fadb-4e59-9e57-7cafe73a55ab");

/// Borrowed non-null device path passed to firmware `LoadImage` during `shim_verify`.
///
/// Older EDK2 OVMF builds (e.g. Ubuntu 24.04 `ovmf`) can return `EFI_INVALID_PARAMETER` when
/// `LoadImage(FromBuffer)` is invoked with a null `FilePath` under Secure Boot + TPM2.
static VERIFY_DEVICE_PATH: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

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
    let Some(system_table) = uefi::table::system_table_raw() else {
        return Status::UNSUPPORTED;
    };
    // SAFETY: Boot Services are active while `sproutx64.efi` invokes `ShimLockProtocol::Verify`.
    let boot_services = unsafe {
        let bt_ptr = (*system_table.as_ptr()).boot_services;
        if bt_ptr.is_null() {
            return Status::UNSUPPORTED;
        }
        &*bt_ptr
    };
    let device_path_ptr = VERIFY_DEVICE_PATH.load(Ordering::Acquire);
    let mut image_handle: *mut c_void = ptr::null_mut();
    // SAFETY: `buffer` is valid for `buffer_size` bytes across the synchronous `LoadImage` call,
    // `device_path_ptr` (when non-null) outlives `start_image(child)`, and `image_handle` is a
    // valid out-pointer.
    let status = unsafe {
        (boot_services.load_image)(
            Boolean::FALSE,
            boot::image_handle().as_ptr(),
            device_path_ptr.cast(),
            buffer.cast(),
            buffer_size as usize,
            &raw mut image_handle,
        )
    };
    // Per UEFI §7.4.1, `LoadImage` may return a handle on `SUCCESS` or `SECURITY_VIOLATION`
    // that must be unloaded rather than started or leaked.
    if !image_handle.is_null() {
        // SAFETY: Firmware populated a valid loaded image handle that we never start.
        unsafe {
            let _ = (boot_services.unload_image)(image_handle);
        }
    }
    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(
            stdout,
            "SPROUT_TEST_SHIM_VERIFY={:?} len={} fp={}",
            status,
            buffer_size,
            u8::from(!device_path_ptr.is_null())
        );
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

fn uninstall_protocols(handle: uefi::Handle) {
    VERIFY_DEVICE_PATH.store(ptr::null_mut(), Ordering::Release);
    // SAFETY: Both interfaces were installed by this image on `handle` immediately before
    // `start_image`; removing them before exit prevents dangling protocol pointers on BDS retry.
    unsafe {
        let _ = boot::uninstall_protocol_interface(handle, &SHIM_IMAGE_LOADER_GUID, ptr::null());
        let _ = boot::uninstall_protocol_interface(
            handle,
            &SHIM_LOCK_GUID,
            (&raw const SHIM_LOCK_PROTOCOL).cast(),
        );
    }
}

#[entry]
fn efi_main() -> Status {
    if eficore::setup::init().is_err() {
        return Status::ABORTED;
    }
    let self_handle = boot::image_handle();
    let self_path = match boot::open_protocol_exclusive::<LoadedImageDevicePath>(self_handle) {
        Ok(dp) => dp.deref().to_boxed(),
        Err(err) => return err.status(),
    };
    let Ok(resolved) =
        eficore::path::resolve_path(Some(&self_path), "\\EFI\\sprout\\sproutx64.efi")
    else {
        return Status::NOT_FOUND;
    };
    let verify_dp = eficore::path::resolve_path(Some(&self_path), "\\EFI\\sprout\\vdb.efi")
        .ok()
        .map(|r| r.full_path);
    let dp_ref: &DevicePath = verify_dp.as_deref().unwrap_or(&self_path);
    VERIFY_DEVICE_PATH.store(dp_ref.as_ffi_ptr().cast_mut().cast(), Ordering::Release);

    // SAFETY: `SHIM_LOCK_PROTOCOL` is `'static` and both protocols are uninstalled before this
    // loader returns; `SHIM_IMAGE_LOADER_GUID` is only queried for handle presence by `ShimSupport`.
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
        uninstall_protocols(self_handle);
        return err.status();
    }

    let Ok(sprout_bytes) = resolved.read_file() else {
        uninstall_protocols(self_handle);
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
        Err(err) => {
            uninstall_protocols(self_handle);
            return err.status();
        }
    };
    let status = match boot::start_image(child) {
        Ok(()) => Status::SUCCESS,
        Err(err) => err.status(),
    };
    uninstall_protocols(self_handle);
    status
}
