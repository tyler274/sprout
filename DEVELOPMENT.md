# Sprout Development Guide

This guide is a work in progress.

## Development Setup

You can use any Rust development environment to develop Sprout.
Rustup is recommended as the Rust toolchain manager to manage Rust versions and targets.
We currently only support `x86_64-unknown-uefi` and `aarch64-unknown-uefi` targets.

To test your changes in QEMU, please run `./hack/dev/boot.sh`, you can specify `x86_64` or `aarch64`
as an argument to boot.sh to boot the specified architecture.

On Nix, `nix develop` provides QEMU for both architectures, `swtpm` and the signing tools. On
`x86_64-linux` it also sets `OVMF_CODE_PATH` and `OVMF_VARS_PATH` to Secure Boot OVMF, which the
`./hack/dev/secureboot` harnesses use.

## Crate Structure

Sprout is split into multiple crates:

- `edera-sprout-boot` at `crates/boot`: Bootloader entrypoint for Sprout.
- `edera-sprout-bls` at `crates/bls`: Parsing and sorting of Boot Loader Specification entries.
- `edera-sprout-build` at `crates/build`: Build logic for Sprout.
- `edera-sprout-config` at `crates/config`: Serialization structures for the Sprout configuration file.
- `edera-sprout-eficore` at `crates/eficore`: Core library for Sprout EFI code.
- `edera-sprout-parsing` at `crates/parsing`: Value stamping and other parsing helpers for Sprout.

It is intended that overtime Sprout will be split into even more crates.

## Hack Scripts

You can use the `./hack` scripts to run common development tasks:

### ./hack/build.sh

Builds the Sprout binary for the target that would support your current machine.

### ./hack/assemble.sh

Builds both x86_64 and aarch64 binaries into `target/assemble`.

### ./hack/clean.sh

Cleans the target directory and any docker images that were built.

### ./hack/format.sh

Formats the code using `rustfmt` and shell scripts with `shfmt`.

### ./hack/autofix.sh

Applies Clippy and `rustfmt` fixes to the code, and formats shell scripts with `shfmt`.

## Dev Scripts

### ./hack/dev/build.sh

Build Sprout as OCI images using Docker, including a kernel, initramfs, xen, and other supporting files.

### ./hack/dev/boot.sh

Boot Sprout's dev environment using QEMU for testing. This will let you test your changes in a real environment booting
Alpine Linux with an initramfs.

### ./hack/dev/run

Scripts to drive the dev environment without a terminal or a window, which suits automation and
coding agents. QEMU runs in the background with a QMP socket, and its consoles are written to
`target/run/<arch>/`. Only one run per architecture at a time, and the scripts need `python3` or `socat`.

- `start.sh [arch]`: Builds and starts QEMU headless. `SPROUT_CONFIG_NAME` defaults to `graphical`.
- `screenshot.sh [out.png]`: Saves a PNG of the display (QEMU 7.1 or newer) and prints the path.
- `key.sh <qcode>...`: Presses keys such as `down`, `up`, `ret` or `ctrl+alt+delete`.
- `wait-serial.sh <regex> [seconds]`: Waits for text on the firmware or Linux console.
- `qmp.sh <json>...`: Sends raw QMP commands.
- `status.sh` and `stop.sh`: Show the state of QEMU, and stop it.
- `smoke.sh [arch]`: Starts, drives the graphical menu, waits for the Linux shell and stops.

`boot.sh` supports this with `QEMU_HEADLESS`, `QEMU_QMP`, `QEMU_SERIAL_FILE`, `QEMU_CONSOLE_FILE` and `QEMU_EXTRA_ARGS`.

### ./hack/dev/secureboot/test.sh

Fast, headless QEMU + OVMF (Secure Boot) + `swtpm` (virtual TPM 2.0) verification harness. It
generates ephemeral PK/KEK/db keys in a temporary workspace via `sbctl` (falling back to `openssl`
when `sbctl` is absent), enrolls them into an ephemeral `OVMF_VARS` copy using `virt-fw-vars`, and
runs positive direct custom-key signed-boot + TPM2 PCR/event-log assertions alongside negative
tamper-rejection tests (unsigned `sprout.efi`, unsigned target binary, and mutated signed UKI).

See [docs/security/secure-boot-tpm-audit.md](docs/security/secure-boot-tpm-audit.md) for the
Secure Boot, SBAT, and TPM2 PCR measurement architecture and audit notes.

### ./hack/dev/secureboot/test-nixos-tool.sh

End-to-end headless OVMF (Secure Boot) + `swtpm` verification for the declarative NixOS installer
(`crates/nixos-tool` / `sprout-nixos-tool`), testing atomic ESP installation, idempotent signing,
safe `configurationLimit` garbage collection, dual-kernel extra profiles, and live Secure Boot +
PCR 5 measurement of the generated `sprout.toml` and `loader.conf`.

### ./hack/dev/secureboot/test-beyond-lanzaboote.sh

End-to-end headless OVMF (Secure Boot) + `swtpm` verification for multi-kernel signed profiles
(Linux UKI + Elysia + rescue), signed loadable EFI drivers (plus negative unsigned-driver rejection),
live `systemd-bless-boot` (`+tries-done`) 1-try automatic fallback to a known-good generation, and
TPM2 PCR 4/5/7/11/12 stability across upgrades and fallback.

See [docs/security/tpm2-pcr-policy.md](docs/security/tpm2-pcr-policy.md) for the TPM2 PCR policy
compatibility guide.

## Formal Verification (Kani) and Toolchain Hygiene

Bounded Kani model-checking proofs (with matching host `#[cfg(test)]` twins) verify Sprout's
highest-consequence pure invariants:

- `edera-sprout-bls` (`crates/bls/src/verify.rs`): `+tries-done` boot-counter parsing/render
  round-trip, monotone decrement and bounded auto-reboot termination, `resolve_default_flags`
  never selecting an exhausted entry while a usable entry exists, and `compare_versions`
  total-order axioms (reflexivity, antisymmetry, transitivity) and panic-freedom.
- `edera-sprout-build` (`crates/build/src/lib.rs`): `.sbat` 512-byte alignment, zero-fill padding,
  required `sbat,1,` header validation, and trailing newline enforcement.
- `edera-sprout-nixos-tool` (`crates/nixos-tool/src/esp.rs`): ESP relative path traversal/absolute
  rejection, boot-counter stem parsing, `configurationLimit` preservation of current and booted
  generations, and GC planning never deleting active, foreign, or unsafe paths.

Run Kani proofs locally (also executed as Tier 2 CI in `.github/workflows/ci-secureboot.yml`):

```bash
cargo kani -p edera-sprout-bls
cargo kani -p edera-sprout-build
cargo kani --manifest-path crates/nixos-tool/Cargo.toml
```

Toolchain and dependency notes:

- `rust-toolchain.toml` is pinned to `1.99.1`. `crates/eficore/src/guard.rs` mirrors Rust 1.100's
  `core::mem::DropGuard` (`new` / `dismiss`) so callers can migrate with a single import change
  once `1.100.0` is available in both rustup and nixpkgs.
- When refreshing lockfiles with `cargo update` on Cargo 1.99+, prefer applying a supply-chain
  cooldown (for example, `min-publish-age` in your Cargo configuration or `--precise` pinning) to
  avoid pulling freshly published compromised releases.

## Releasing

Maintainers cut releases as described in [RELEASING.md](RELEASING.md).
