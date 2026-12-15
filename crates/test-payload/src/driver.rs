//! Minimal loadable UEFI driver used to verify Secure Boot driver loading in OVMF.
//!
//! Writes a deterministic marker line to UEFI stdout and returns `Status::SUCCESS` so Sprout
//! continues booting. When unsigned under enforcing Secure Boot, OVMF refuses to load this
//! binary before its entry point ever runs.
#![no_std]
#![no_main]

use core::fmt::Write;
use eficore as _;
use uefi::entry;
use uefi_raw::Status;

#[entry]
fn efi_main() -> Status {
    uefi::system::with_stdout(|stdout| {
        let _ = writeln!(stdout, "SPROUT_TEST_DRIVER_OK");
    });
    Status::SUCCESS
}
