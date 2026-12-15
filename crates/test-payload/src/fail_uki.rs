//! Minimal UKI-structured UEFI payload that simulates a failing boot generation.
//!
//! Used by the OVMF + swtpm boot-counting E2E harness to verify `systemd-bless-boot`
//! `+tries-done` automatic fallback: when booted as a 1-try generation, Sprout decrements its
//! filename to `+0-1.efi`, sets `LoaderBootCountPath`, and chainloads this image. This image
//! logs the Boot Loader Interface state and triggers a cold reset without blessing the boot so
//! the subsequent boot falls back automatically to the last known-good generation.
#![no_std]
#![no_main]

extern crate alloc;

use eficore::secure::SecureBoot;
use eficore::setup;
use eficore::variables::VariableController;
use log::{error, info};
use uefi::runtime::ResetType;
use uefi::{entry, guid};
use uefi_raw::Status;
use uefi_raw::table::runtime::VariableVendor;

/// Boot Loader Interface vendor GUID (<https://systemd.io/BOOT_LOADER_INTERFACE>).
const BLI_VENDOR: VariableController = VariableController::new(VariableVendor(guid!(
    "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
)));

/// Embedded UKI `.osrel` section so Sprout's BLS Type #2 scanner recognizes this binary as a UKI.
/// Uses the same `ID=sprout-test` as `sprout-test-payload` with a higher `VERSION_ID` so BLS
/// version-descending sorting places this generation ahead of older generations (matching NixOS).
#[used]
#[unsafe(link_section = ".osrel")]
static UKI_OSREL: [u8; 64] =
    *b"ID=sprout-test\nPRETTY_NAME=\"Sprout Failing UKI\"\nVERSION_ID=99\n\0\0";

/// Embedded UKI `.cmdline` section.
#[used]
#[unsafe(link_section = ".cmdline")]
static UKI_CMDLINE: [u8; 32] = *b"sprout.selftest=fail-reboot\0\0\0\0\0";

/// Embedded UKI `.uname` section.
#[used]
#[unsafe(link_section = ".uname")]
static UKI_UNAME: [u8; 20] = *b"6.12.0-sprout-fail\0\0";

#[entry]
fn efi_main() -> Status {
    if let Err(err) = setup::init() {
        error!(
            "unable to initialize failing test payload environment: {:#}",
            err
        );
        return Status::ABORTED;
    }

    info!("SPROUT_TEST_FAIL_UKI_START");
    let mode = SecureBoot::mode().unwrap_or(eficore::secure::SecureBootMode::Disabled);
    info!("SB_ENFORCING={}", u8::from(mode.is_enforcing()));

    for (label, var) in [
        ("BLI_ENTRY_SELECTED", "LoaderEntrySelected"),
        ("BLI_BOOT_COUNT_PATH", "LoaderBootCountPath"),
    ] {
        let value = BLI_VENDOR
            .get_cstr16(var)
            .ok()
            .flatten()
            .unwrap_or_default();
        info!("{}={}", label, value);
    }

    info!("SPROUT_TEST_FAIL_UKI_REBOOTING");
    uefi::runtime::reset(ResetType::COLD, Status::SUCCESS, None);
    Status::SUCCESS
}
