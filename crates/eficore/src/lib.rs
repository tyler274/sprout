//! Sprout EFI core.
//! This crate provides core EFI functionality for Sprout.

// For some reason this triggers, and I can't figure out why.
#![allow(rustdoc::bare_urls)]
#![forbid(unsafe_code)]
#![no_std]
extern crate alloc;

/// Hardened UEFI global allocator backed by ElyMalloc (implemented in `eficore-abi`).
pub use eficore_abi::allocator;

/// Installing a devicetree for the image that is started.
pub mod devicetree;

/// Safe RAII wrappers for UEFI timer events and bounded event waiting (implemented in `eficore-abi`).
pub use eficore_abi::events;

/// RAII drop guard (compatible with Rust 1.100 `core::mem::DropGuard`).
pub mod guard;

/// EFI handle helpers (implemented in `eficore-abi`).
pub use eficore_abi::handle;

/// Load and start EFI images.
pub mod loader;

/// Logging support for EFI applications (implemented in `eficore-abi`).
pub use eficore_abi::logger;

/// Disk partitioning support infrastructure.
pub mod partition;

/// Path handling for UEFI.
pub mod path;

/// ACPI DMA-table probing and PhiLia093 configuration table installation.
pub mod philia;

/// platform: Integration or support code for specific hardware platforms.
pub mod platform;

/// Secure Boot support.
pub mod secure;

/// Finding the Extended Boot Loader Partition.
pub mod xbootldr;

/// Read-only OpenZFS access over UEFI BlockIO devices backed by moss-zfs.
pub mod zfs;

/// Support for the shim loader application that enables Secure Boot.
pub mod shim;

/// String utilities.
pub mod strings;

/// Implements support for the bootloader interface specification.
pub mod bootloader_interface;
/// Acquire arguments from UEFI environment.
pub mod env;
/// Support code for the EFI framebuffer.
pub mod framebuffer;
/// Support code for the media loader protocol.
pub mod media_loader;
/// setup: Code that initializes the UEFI environment for Sprout.
pub mod setup;
/// Support code for EFI variables.
pub mod variables;
