# Sprout TPM2 PCR Policy Compatibility Guide

This document describes the exact TPM 2.0 SHA-256 PCR measurements produced when booting NixOS and
multi-kernel systems through Sprout under enforcing UEFI Secure Boot, explains which PCRs stay
stable across routine generation upgrades and `systemd-bless-boot` fallbacks, and provides
recommended PCR binding policies for ZFS and LUKS automatic disk unlock.

## PCR Measurement Map

| PCR | Measured By | Contents | Stability Across NixOS Upgrades |
| --- | --- | --- | --- |
| **PCR 0** | Platform firmware (OVMF / UEFI) | Core firmware volume (CRTM / PEI / DXE) | Stable until firmware update |
| **PCR 4** | Firmware `LoadImage` | Authenticode PE/COFF hashes of `sprout.efi`, signed loadable EFI drivers, and the selected UKI / kernel PE binary | Changes whenever `sprout.efi`, a loaded driver, or the booted UKI binary changes |
| **PCR 5** | Firmware + Sprout | GPT partition table, `sprout: configuration file` (`sprout.toml`), `sprout: loader.conf` (`\loader\loader.conf`), optional `sprout: devicetree` (when Secure Boot is disabled), and `ExitBootServices` separator | **Stable across NixOS generation upgrades and boot-counter fallback** when `boot.sprout.tpm2.stablePcr5 = true` (the default) |
| **PCR 7** | Platform firmware | Secure Boot state (`SecureBoot`, `PK`, `KEK`, `db`, `dbx`) and the `db` certificate used to verify `sprout.efi`, signed drivers, and the UKI | **Stable across kernel, initrd, `sprout.efi`, and generation updates** as long as Secure Boot keys and signing authority stay unchanged |
| **PCR 9** | Sprout (`edera` action) / Linux | Combined dom0 initrd bytes (for Xen/Edera launches) or Linux-loaded initrds | Changes when initrd changes |
| **PCR 11** | `systemd-stub` (UKI) / Sprout (`edera`) | UKI PE sections (`.linux`, `.osrel`, `.cmdline`, `.initrd`, `.uname`) and `systemd-stub` boot phases (`enter-initrd`, `leave-initrd`, `sysinit`, `ready`), or dom0 kernel in `edera` mode | Changes per UKI; bind via **signed PCR 11 policies** (`systemd-measure` / `ukify`) rather than static hashes |
| **PCR 12** | Sprout (`chainload` / `edera`) / `systemd-stub` | Non-empty `sprout: chainload options` (UTF-8 load options passed on chainload), `edera` Xen + dom0 cmdline, and `systemd-stub` external credentials/cmdline overrides | **Stable** when load options / cmdline overrides are unchanged (zero extra Sprout events when UKI embeds its own `.cmdline`) |

## Eliminating Brittle PCR 5 Hash Drift

Sprout measures the exact raw bytes of `sprout.toml` (`sprout: configuration file`) and
`\loader\loader.conf` (`sprout: loader.conf`) into **PCR 5** (`PlatformTpm::PCR_BOOT_LOADER_CONFIG`)
before booting any entry.

If a bootloader installer hardcodes the active generation filename (`nixos-generation-42.efi` ->
`nixos-generation-43.efi`) into `sprout.toml` or `loader.conf` on every `nixos-rebuild switch`,
PCR 5 drifts on every single NixOS generation upgrade and invalidates static PCR 5 unseal policies.

When `boot.sprout.tpm2.stablePcr5 = true` (enabled by default in `nix/modules/sprout.nix` and
`crates/nixos-tool`):

1. Whenever the active generation is the highest-numbered non-specialisation generation,
   `sprout-nixos-tool` writes a stable wildcard default:
   - `sprout.toml`: `default-entry = "nixos-generation-*"`
   - `\loader\loader.conf`: `default nixos-generation-*.efi`
2. Sprout's BLS Type #2 scanner (`crates/boot/src/generators/bls.rs`) sorts UKIs in version-descending
   order, selects the highest usable generation automatically, and skips any boot-counted generation
   whose tries are exhausted (`+0-N`).
3. `sprout.toml` and `loader.conf` remain **byte-for-byte identical** across:
   - normal NixOS generation upgrades (`nixos-generation-2` -> `nixos-generation-3`), and
   - `systemd-bless-boot` automatic fallback (`nixos-generation-3+1.efi` -> `nixos-generation-3+0-1.efi` -> `nixos-generation-2.efi`).
4. Explicit NixOS rollbacks (`nixos-rebuild switch --rollback` where `current.id < max_kept_id`)
   and explicit `boot.sprout.defaultEntry` overrides still pin the exact entry name so rollbacks
   always boot the requested generation.

## Recommended TPM2 Auto-Unlock Policies (ZFS / LUKS)

- **Baseline (highest operational resilience): `PCR 7`**
  - Survives kernel upgrades, initrd rebuilds, `sprout.efi` updates, and `systemd-bless-boot`
    fallbacks automatically.
  - Protects against booting unsigned binaries or disabling Secure Boot, because every UKI,
    `sprout.efi`, and loadable EFI driver must carry a valid signature from your enrolled `db` key.
- **Hardened static config binding: `PCR 7 + PCR 5`**
  - Adds cryptographic binding to the GPT layout, `sprout.toml`, and `loader.conf` (preventing
    unauthorized `sprout.toml` tampering such as adding a malicious driver or modifying chainload
    options).
  - Remains **stable across NixOS generation upgrades and boot-counter fallbacks** thanks to
    `boot.sprout.tpm2.stablePcr5 = true`. Only requires re-enrollment when `sprout.toml` itself
    changes (for example, adding/removing a driver, changing timeout, or adding an extra profile).
- **Strictest phase-bound unlock: `PCR 7 + PCR 5 + PCR 12` + signed `PCR 11` policy**
  - Uses `systemd-cryptenroll --tpm2-pcrs=5+7+12 --tpm2-public-key=...` with `systemd-measure`
    signed PCR 11 phase digests embedded in each UKI (`.pcrsig`), preventing unsealing after
    `leave-initrd` while still surviving kernel upgrades without manual re-enrollment.
- **Avoid static `PCR 4` binding** for day-to-day ZFS/LUKS auto-unlock unless you re-enroll on
  every kernel or `sprout.efi` rebuild, because firmware measures the exact PE/COFF Authenticode
  digest of every loaded EFI binary into PCR 4.

## Automated Verification

`./hack/dev/secureboot/test-beyond-lanzaboote.sh` verifies these invariants live in headless QEMU
+ OVMF (enforcing Secure Boot) + `swtpm`:

- Asserts `sprout.toml` and `loader.conf` are byte-identical across generation 2 -> generation 3.
- Asserts live `TPM2_PCR_SHA256[5]` and `TPM2_PCR_SHA256[7]` are **identical** across generation
  upgrades and across live `systemd-bless-boot` 1-try fallback.
- Asserts live `TPM2_PCR_SHA256[4]`, `TPM2_PCR_SHA256[5]`, `TPM2_PCR_SHA256[7]`,
  `TPM2_PCR_SHA256[11]`, and `TPM2_PCR_SHA256[12]` are readable via `TPM2_PCR_Read` and verifies
  exact SHA-256 TCG2 event-log digests for `sprout: configuration file`, `sprout: loader.conf`, and
  `sprout: chainload options`.
