//! Audited low-level UEFI ABI, FFI, and hardware-register primitives for Sprout.
//!
//! All `unsafe` in `edera-sprout-eficore` lives in this crate behind documented,
//! minimal safe APIs so `edera-sprout-eficore` can enforce `#![forbid(unsafe_code)]`.

#![allow(rustdoc::bare_urls)]
#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]
#![no_std]
extern crate alloc;

/// Hardened UEFI global allocator backed by ElyMalloc.
pub mod allocator;

/// Low-level devicetree installation, firmware fixup, and page lifetime guard.
pub mod devicetree;

/// Safe RAII wrappers for UEFI timer events and bounded event waiting.
pub mod events;

/// EFI handle helpers.
pub mod handle;

/// Raw UEFI `LoadImage`/`UnloadImage` and `StartImage` load-options primitives.
pub mod loader;

/// Logging support for EFI applications.
pub mod logger;

/// Raw UEFI `LoadFile2` media loader protocol registration.
pub mod media_loader;

/// ACPI DMA-table probing and PhiLia093 binary configuration table installation.
pub mod philia;

/// Shim lock protocol call and `EFI_SECURITY_ARCH{,2}` hook trampoline.
pub mod shim;

/// Architecture-specific hardware cycle/counter register reads.
pub mod timer;
