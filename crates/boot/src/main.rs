#![no_std]
#![no_main]
#![deny(
    unsafe_code,
    unsafe_op_in_unsafe_fn,
    clippy::undocumented_unsafe_blocks
)]

use uefi::entry;
use uefi_raw::Status;

/// sbat: Secure Boot Attestation section (`#[unsafe(link_section = ".sbat")]`).
#[expect(
    unsafe_code,
    reason = "sbat.generated.rs uses #[unsafe(link_section = \".sbat\")] required by shim"
)]
mod sbat;

/// Thin UEFI entry trampoline delegating immediately to the `#![forbid(unsafe_code)]` library.
#[entry]
fn efi_main() -> Status {
    edera_sprout_boot::run_app(sbat::bytes())
}
