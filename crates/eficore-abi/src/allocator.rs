//! Hardened UEFI global allocator backed by `elymalloc-core` (`MI_SECURE` always on).
//!
//! Replaces `uefi`'s default `AllocatePool`-based global allocator with ElyMalloc's
//! 64 KiB-slice `EFI_LOADER_DATA` allocator featuring encoded free-lists, 8-byte
//! `{canary, delta}` trailers, `0xDE` slack fill, `EFI_RNG_PROTOCOL` + hardware entropy
//! seeding, and optional `EFI_MEMORY_ATTRIBUTE_PROTOCOL` (`RP`/`XP`) guard pages.

use anyhow::{Context, Result};
use core::ffi::c_void;
use core::ptr::NonNull;
use elymalloc_core::ElyMalloc;
use elymalloc_core::platform::uefi as elymalloc_uefi;
use log::warn;
use uefi::Event;
use uefi_raw::table::boot::{EventType, Tpl};

/// Global allocator for all Sprout UEFI binaries using `eficore`.
#[global_allocator]
static ALLOCATOR: ElyMalloc = ElyMalloc;

/// UEFI `EVT_SIGNAL_EXIT_BOOT_SERVICES` notification callback that severs ElyMalloc's
/// Boot Services and protocol pointers atomically at the `ExitBootServices` boundary.
unsafe extern "efiapi" fn on_exit_boot_services(_event: Event, _context: Option<NonNull<c_void>>) {
    elymalloc_uefi::exit_boot_services();
}

/// RAII guard for the `EVT_SIGNAL_EXIT_BOOT_SERVICES` notification event.
///
/// While held, firmware will invoke [`on_exit_boot_services`] if Sprout or a chainloaded
/// child image calls `ExitBootServices`. If Sprout returns control to firmware instead,
/// dropping this guard closes the event so firmware never invokes an unloaded callback.
pub struct ExitBootServicesGuard(Option<Event>);

impl Drop for ExitBootServicesGuard {
    fn drop(&mut self) {
        if let Some(event) = self.0.take()
            && let Err(error) = uefi::boot::close_event(event)
        {
            warn!(
                "unable to close ExitBootServices allocator event: {}",
                error
            );
        }
    }
}

/// Initializes ElyMalloc's UEFI Boot Services backend from the active `EFI_SYSTEM_TABLE`.
///
/// Must be called before any heap allocation occurs (invoked first inside [`crate::setup::init`]).
/// Returns a static error string on failure so the error path itself never allocates.
pub fn init() -> core::result::Result<(), &'static str> {
    let Some(system_table) = uefi::table::system_table_raw() else {
        return Err("unable to access UEFI system table");
    };
    // SAFETY: `system_table` is the live `EFI_SYSTEM_TABLE` installed by `#[uefi::entry]`.
    let ok = unsafe { elymalloc_uefi::init_from_system_table(system_table.as_ptr().cast()) };
    if !ok {
        return Err("unable to initialize ElyMalloc UEFI Boot Services backend");
    }
    elymalloc_core::init();
    Ok(())
}

/// Registers a firmware `EVT_SIGNAL_EXIT_BOOT_SERVICES` notification so ElyMalloc's Boot
/// Services pointers are severed atomically if `ExitBootServices` is invoked.
pub fn register_exit_boot_services_hook() -> Result<ExitBootServicesGuard> {
    // SAFETY: `on_exit_boot_services` is a valid `extern "efiapi"` callback with no context
    // pointer; the returned guard closes the event if the image returns before ExitBootServices.
    let event = unsafe {
        uefi::boot::create_event(
            EventType::SIGNAL_EXIT_BOOT_SERVICES,
            Tpl::CALLBACK,
            Some(on_exit_boot_services),
            None,
        )
        .context("unable to create ExitBootServices notification event")?
    };
    Ok(ExitBootServicesGuard(Some(event)))
}

/// Explicitly marks `ExitBootServices` as completed for ElyMalloc.
pub fn exit_boot_services() {
    elymalloc_uefi::exit_boot_services();
}

/// Returns `true` if ElyMalloc's UEFI Boot Services handle is currently active.
pub fn is_boot_services_active() -> bool {
    elymalloc_uefi::is_boot_services_active()
}

/// Returns `true` if firmware exposes `EFI_MEMORY_ATTRIBUTE_PROTOCOL` for hardware guard pages.
pub fn has_memory_attribute_protocol() -> bool {
    elymalloc_uefi::has_memory_attribute_protocol()
}
