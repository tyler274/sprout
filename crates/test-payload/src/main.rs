//! Minimal UKI-structured UEFI verification payload for the OVMF + swtpm Secure Boot harness.
//!
//! Embeds `.osrel`, `.cmdline`, and `.uname` PE sections so Sprout's BLS Type #2 UKI scanner
//! recognizes this binary as a Unified Kernel Image. When chainloaded by Sprout, it prints
//! Secure Boot variables, Boot Loader Interface variables, live TPM2 SHA-256 PCR values, and
//! Sprout's TCG2 event-log digests to UEFI stdout (mirrored to QEMU serial), then powers off
//! the virtual machine cleanly.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use eficore::handle::{find_handle, open_shared};
use eficore::platform::tpm::PlatformTpm;
use eficore::secure::SecureBoot;
use eficore::setup;
use eficore::variables::VariableController;
use log::{error, info};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::tcg::v2::Tcg;
use uefi::proto::tcg::{AlgorithmId, PcrIndex};
use uefi::runtime::ResetType;
use uefi::{entry, guid};
use uefi_raw::Status;
use uefi_raw::protocol::tcg::v2::Tcg2Protocol;
use uefi_raw::table::runtime::VariableVendor;

/// Boot Loader Interface vendor GUID (<https://systemd.io/BOOT_LOADER_INTERFACE>).
const BLI_VENDOR: VariableController = VariableController::new(VariableVendor(guid!(
    "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
)));

/// Embedded UKI `.osrel` section so Sprout's BLS Type #2 scanner recognizes this binary as a UKI.
#[used]
#[unsafe(link_section = ".osrel")]
static UKI_OSREL: [u8; 64] =
    *b"ID=sprout-test\nPRETTY_NAME=\"Sprout Test UKI\"\nVERSION_ID=1\n\0\0\0\0\0\0";

/// Embedded UKI `.cmdline` section.
#[used]
#[unsafe(link_section = ".cmdline")]
static UKI_CMDLINE: [u8; 32] = *b"sprout.selftest=1 console=ttyS0\0";

/// Embedded UKI `.uname` section.
#[used]
#[unsafe(link_section = ".uname")]
static UKI_UNAME: [u8; 20] = *b"6.12.0-sprout-test\0\0";

/// PCRs queried directly via `TPM2_PCR_Read` for attestation checks.
const INSPECTED_PCRS: [u32; 6] = [0, 4, 5, 7, 11, 12];

/// Reads the UTF-16LE load options passed to this image by the bootloader.
fn read_load_options() -> String {
    let Ok(loaded) = open_shared::<LoadedImage>(uefi::boot::image_handle()) else {
        return String::new();
    };
    let Some(bytes) = loaded.load_options_as_bytes() else {
        return String::new();
    };
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// Logs Secure Boot UEFI global variable posture.
fn report_secure_boot() {
    let enabled = SecureBoot::enabled().unwrap_or(false);
    let setup_mode = SecureBoot::setup_mode().unwrap_or(false);
    let audit_mode = SecureBoot::audit_mode().unwrap_or(false);
    let deployed_mode = SecureBoot::deployed_mode().unwrap_or(false);
    let mode = SecureBoot::mode().unwrap_or(eficore::secure::SecureBootMode::Disabled);
    let enforcing = mode.is_enforcing();

    info!("SB_ENABLED={}", u8::from(enabled));
    info!("SB_SETUP_MODE={}", u8::from(setup_mode));
    info!("SB_AUDIT_MODE={}", u8::from(audit_mode));
    info!("SB_DEPLOYED_MODE={}", u8::from(deployed_mode));
    info!("SB_MODE={}", mode);
    info!("SB_ENFORCING={}", u8::from(enforcing));
}

/// Logs systemd Boot Loader Interface variables written by Sprout.
fn report_bootloader_interface() {
    for (label, var) in [
        ("BLI_LOADER_INFO", "LoaderInfo"),
        ("BLI_ENTRY_SELECTED", "LoaderEntrySelected"),
        ("BLI_BOOT_COUNT_PATH", "LoaderBootCountPath"),
        ("BLI_TPM2_ACTIVE_PCR_BANKS", "LoaderTpm2ActivePcrBanks"),
    ] {
        let value = BLI_VENDOR
            .get_cstr16(var)
            .ok()
            .flatten()
            .unwrap_or_default();
        info!("{}={}", label, value);
    }
}

/// Reads live TPM2 SHA-256 PCR values and walks the TCG2 v2 event log.
fn report_tpm2() {
    let present = PlatformTpm::present().unwrap_or(false);
    let banks = PlatformTpm::active_pcr_banks().unwrap_or(0);
    info!("TPM2_PRESENT={}", u8::from(present));
    info!("TPM2_ACTIVE_PCR_BANKS=0x{:08x}", banks);

    if !present {
        return;
    }

    for pcr in INSPECTED_PCRS {
        match PlatformTpm::read_pcr_sha256(PcrIndex(pcr)) {
            Ok(Some(digest)) => {
                info!("TPM2_PCR_SHA256[{}]={}", pcr, hex::encode(digest));
            }
            Ok(None) => {
                info!("TPM2_PCR_SHA256[{}]=absent", pcr);
            }
            Err(err) => {
                error!("TPM2_PCR_SHA256[{}]=error:{:#}", pcr, err);
            }
        }
    }

    let Ok(Some(handle)) = find_handle(&Tcg2Protocol::GUID) else {
        return;
    };
    let Ok(mut tcg) = open_shared::<Tcg>(handle) else {
        error!("TCG2_EVENT_LOG=error:open_failed");
        return;
    };
    let Ok(log) = tcg.get_event_log_v2() else {
        error!("TCG2_EVENT_LOG=error:unavailable");
        return;
    };

    let mut total = 0u32;
    let mut pcr4 = 0u32;
    let mut pcr5 = 0u32;
    let mut pcr7 = 0u32;
    let mut pcr11 = 0u32;
    let mut pcr12 = 0u32;

    for event in log.iter() {
        total += 1;
        let idx = event.pcr_index().0;
        match idx {
            4 => pcr4 += 1,
            5 => pcr5 += 1,
            7 => pcr7 += 1,
            11 => pcr11 += 1,
            12 => pcr12 += 1,
            _ => {}
        }

        if let Ok(desc) = core::str::from_utf8(event.event_data())
            && (desc.starts_with("sprout:") || desc.starts_with("philia093:"))
        {
            for (alg, digest) in event.digests() {
                if alg == AlgorithmId::SHA256 {
                    info!(
                        "TCG2_EVENT pcr={} alg=sha256 digest={} desc={}",
                        idx,
                        hex::encode(digest),
                        desc
                    );
                }
            }
        }
    }

    info!(
        "TCG2_SUMMARY total={} pcr4={} pcr5={} pcr7={} pcr11={} pcr12={}",
        total, pcr4, pcr5, pcr7, pcr11, pcr12
    );
}

#[entry]
fn efi_main() -> Status {
    if let Err(err) = setup::init() {
        error!("unable to initialize test payload environment: {:#}", err);
        return Status::ABORTED;
    }

    info!("SPROUT_TEST_PAYLOAD_START");
    info!(
        "ALLOCATOR=elymalloc mem_attr={}",
        u8::from(eficore::allocator::has_memory_attribute_protocol())
    );
    report_secure_boot();
    report_bootloader_interface();
    eficore::philia::log_installed_handoff_report();
    info!("LOAD_OPTIONS={}", read_load_options());
    report_tpm2();
    info!("SPROUT_TEST_PAYLOAD_OK");

    // Shut down QEMU cleanly so headless tests exit immediately without waiting for timeout.
    uefi::runtime::reset(ResetType::SHUTDOWN, Status::SUCCESS, None);
    Status::SUCCESS
}
