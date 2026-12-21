# Changelog

All notable changes to the `philia093` crate are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
this crate uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha.2] - 2026-12-20

### Added

- Wired `BootHandoffContract` across `crates/boot` stages with SLB `< 4 GiB` range
  validation, `.vdb` driver blocklist status/epoch tracking, and zero-`kani::assume`
  formal proofs (`#32`, `#33`).
- Defined and emitted the v1 64-byte binary UEFI Configuration Table
  (`PHILIA_HANDOFF_GUID = a393b963-0957-4bc2-a214-a0fd4489ebad`, `magic = "PL093HND"`,
  IEEE 802.3 CRC-32), added ACPI `IVRS`/`DMAR` table presence probing, and added
  Stage 0 smoke coverage (`#34`).

### Changed

- Updated `PHILIA_VERSION` and `Cargo.toml` version to `0.1.0-alpha.2`.

### Notes

- Non-publishing release preparation only; crate packaging is verified via `cargo package`.
- The parent `sprout` bootloader workspace version remains governed separately by `RELEASING.md`.

## [0.1.0-alpha.1] - 2026-12-19

### Added

- Initial `#![no_std]`, zero-dependency, `#![forbid(unsafe_code)]` `philia093`
  bootloader identity and handoff contract crate (`#29`).
