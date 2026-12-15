# Secure Boot, SBAT, and TPM2 Measurement Audit

This document records the security audit of `crates/eficore`, `crates/boot`, and `crates/build`
covering UEFI Secure Boot enforcement, SBAT compliance, direct custom-key (non-Shim,
Lanzaboote-style) vs. Shim boot flows, and TPM 2.0 PCR measurements.

## 1. Secure Boot State Machine (`crates/eficore/src/secure.rs`)

UEFI 2.5+ defines four global read-only variables (`EFI_GLOBAL_VARIABLE`) that govern platform
Secure Boot state: `SecureBoot`, `SetupMode`, `AuditMode`, and `DeployedMode`.

| Mode (`SecureBootMode`) | `AuditMode` | `SetupMode` | `SecureBoot` | `DeployedMode` | Enforcing? |
| --- | --- | --- | --- | --- | --- |
| `Audit` | `1` | any | any | any | No (logs failures only) |
| `Setup` | `0` | `1` | any | any | No (PK not enrolled) |
| `Disabled` | `0` | `0` | `0` | any | No |
| `User` | `0` | `0` | `1` | `0` | Yes |
| `Deployed` | `0` | `0` | `1` | `1` | Yes (hardened) |

### Findings and Remediation

- **Previous gap**: `SecureBoot` only exposed `SecureBoot::enabled()` (checking the `SecureBoot`
  variable in isolation), with no visibility into `SetupMode`, `AuditMode`, or `DeployedMode`.
- **Closed**: `SecureBoot` now exposes `setup_mode()`, `audit_mode()`, `deployed_mode()`,
  `mode() -> Result<SecureBootMode>`, and `enforcing() -> Result<bool>`. `crates/boot/src/main.rs`
  logs the detected Secure Boot mode, Shim presence, and active TPM2 PCR bank bitmap at boot.
- **Devicetree lockdown**: `crates/boot/src/actions/chainload.rs` refuses to install an external
  devicetree when `SecureBoot::enabled().unwrap_or(true)` is true (fail-closed on variable read
  error), matching `systemd-boot` policy because external DTBs are not Authenticode-signed.

## 2. Direct Custom-Key (Non-Shim) vs. Shim Verification Paths

`ImageLoader::load()` (`crates/eficore/src/loader.rs`) selects the verification path dynamically
at boot based on firmware state:

| Boot Path | `SecureBoot` | `ShimLockProtocol` | `ShimImageLoader` | Verification Mechanism |
| --- | --- | --- | --- | --- |
| Unsigned / Disabled | `0` | any | any | Firmware `LoadImage` without signature check |
| Direct Custom-Key (Lanzaboote-style) | `1` | absent | absent | Firmware `EFI_SECURITY2_ARCH_PROTOCOL` checks `db`/`dbx` directly |
| Shim 15.x | `1` | present | absent | Temporary `SecurityHook` on `EFI_SECURITY_ARCH` + `EFI_SECURITY_ARCH2` delegates to `ShimLockProtocol::Verify`, falling back to firmware `db`/`dbx` |
| Shim 16+ | `1` | present | present | Shim's native `EFI_SHIM_IMAGE_LOADER_PROTOCOL` integrates with `LoadImage` directly; no hook needed |

### Findings and Remediation

1. **Direct Custom-Key (Non-Shim) Compatibility**:
   - When `sprout.efi` is signed with a custom `db` key enrolled directly in platform PK/KEK/db
     (without Shim), `ShimSupport::loaded()` returns `Ok(false)`. `ImageLoader::load()` skips
     `ShimSupport::retain()` and `SecurityHook::install()`, and calls `BootServices::LoadImage`
     with the loaded image buffer and `DevicePath`.
   - Firmware validates the PE Authenticode signature against `db`/`dbx` and measures the image
     into PCR 4 and the verifying certificate into PCR 7.
2. **`EFI_SECURITY_VIOLATION` Image Handle Leak (Closed)**:
   - Per UEFI Specification §7.4.1 (`EFI_BOOT_SERVICES.LoadImage`), when Secure Boot rejects an
     image with `EFI_SECURITY_VIOLATION`, firmware still loads the image into boot-services memory
     and returns a non-null `ImageHandle` that the caller must unload via `UnloadImage`.
   - `uefi::boot::load_image()` discarded `image_handle` on any non-`SUCCESS` status, leaking the
     rejected image's pages on retry (notably impactful for multi-tens-of-MiB UKIs).
   - **Closed**: `ImageLoader::load_image_from_buffer()` calls raw `BootServices::load_image` and
     immediately invokes `BootServices::unload_image` whenever `status == Status::SECURITY_VIOLATION`
     and `image_handle` is non-null.
3. **Exclusive vs. Shared Protocol Opens (Closed)**:
   - `ShimSupport::verify()` (`crates/eficore/src/shim.rs`) and `SecurityHook::{install,uninstall}()`
     (`crates/eficore/src/shim/hook.rs`) previously opened global firmware/Shim protocols with
     `open_protocol_exclusive`, which instructs UEFI to disconnect other agents bound to those
     protocols.
   - **Closed**: Switched to `eficore::handle::open_shared` (`OpenProtocolAttributes::GetProtocol`).
4. **Buffer-Only Shim Verification (`SecurityHook::arch2_file_authentication`) (Closed)**:
   - `arch2_file_authentication` previously bailed out to the original firmware hook whenever `path`
     was null, even though `ShimLockProtocol::Verify` verifies `(file_buffer, file_size)` and does
     not require a device path. That prevented MOK-signed images loaded via
     `ImageSource::DataBuffer { path: None, .. }` from passing Shim verification.
   - **Closed**: Null `path` is now permitted in `arch2_file_authentication`; only null/empty
     `file_buffer` or `boot_policy == true` delegates directly to the original hook.
5. **TOCTOU vs. Peak Memory Trade-Off**:
   - `ImageLoader::load()` reads the target PE image into an owned buffer before calling
     `LoadImage`. Reading once into memory avoids TOCTOU between read/verify and load, at the cost
     of holding one copy of the image during `LoadImage`.

## 3. SBAT Section Compliance (`crates/boot/src/sbat.csv`, `crates/build/`)

Inspected compiled `sprout.efi` artifacts for both `x86_64-unknown-uefi` and `aarch64-unknown-uefi`
in both `dev` and `release` (`lto = "thin"`, `strip = "symbols"`) profiles:

- **Section presence**: `.sbat` survives thin LTO and symbol stripping via `#[used]` and
  `#[unsafe(link_section = ".sbat")]`.
- **PE attributes**: `0x40000040` (`IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ` — readable,
  non-writable, non-executable, W^X compliant). `DllCharacteristics` includes `NX_COMPAT` (`0x0100`).
- **Alignment & padding**: `crates/build/src/sbat.template.rs` now wraps the static payload in
  `#[repr(C, align(512))]` so 512-byte alignment is enforced at the Rust/LLVM level in addition to
  LLD's PE section alignment (`SectionAlignment = 0x1000`, `FileAlignment = 0x200`).
- **CSV validation**: `crates/build/src/lib.rs` asserts the required `sbat,1,` header record and
  guarantees a trailing `\n` before zero-padding to a multiple of 512 bytes.
- **Direct custom-key note**: Platform firmware does not parse `.sbat` (only `shim` evaluates
  `.sbat` against `SbatLevel`). In non-Shim custom-key deployments, revocation is handled through
  UEFI `dbx` or custom key rotation. Keeping a compliant `.sbat` section preserves seamless dual
  compatibility across both Shim and non-Shim deployments.

## 4. TPM 2.0 PCR Measurement Audit

### PCR Allocation Map

Measurements align with the TCG PC Client Platform Firmware Profile (PFP) and the
[UAPI Linux TPM PCR Registry](https://uapi-group.org/specifications/specs/linux_tpm_pcr_registry/):

| PCR | Producer | Measured Data | Event Type / Description |
| --- | --- | --- | --- |
| PCR 0–3 | UEFI Firmware | Platform firmware, configuration, option ROMs, EFI drivers | TCG2 firmware events |
| PCR 4 | UEFI Firmware | PE Authenticode hash of `sprout.efi` and each chainloaded EFI binary / UKI | `EV_EFI_BOOT_SERVICES_APPLICATION` |
| PCR 5 | UEFI Firmware + Sprout | GPT partition table (firmware); `sprout.toml`, `\loader\loader.conf`, and (when SB disabled) external devicetree (Sprout) | `EV_IPL`: `sprout: configuration file`, `sprout: loader.conf`, `sprout: devicetree` |
| PCR 7 | UEFI Firmware | `SecureBoot`, `PK`, `KEK`, `db`, `dbx`, and verifying `db` certificate authority | `EV_EFI_VARIABLE_DRIVER_CONFIG` / `EV_EFI_VARIABLE_AUTHORITY` |
| PCR 9 | Linux EFI Stub / Sprout (`edera`) | Linux initrd via `LINUX_EFI_INITRD_MEDIA_GUID` (Linux stub); dom0 initrd (`edera` action) | Linux `INITRD_EVENT_TAG_ID` / `sprout: dom0 initrd` |
| PCR 11 | UKI (`systemd-stub`) / Sprout (`edera`) | UKI sections (`.linux`, `.osrel`, `.cmdline`, `.initrd`, `.uname`, `.sbat`); dom0 kernel (`edera` action) | `systemd-stub` / `sprout: dom0 kernel` |
| PCR 12 | Sprout (`chainload` & `edera`) | Non-empty `chainload` load options (`options`); `edera` Xen options and dom0 cmdline | `EV_IPL`: `sprout: chainload options`, `sprout: xen options`, `sprout: dom0 cmdline` |

### Findings and Remediation

1. **Unmeasured `chainload` Load Options in PCR 12 (Closed)**:
   - Previously, only `crates/boot/src/actions/edera.rs` measured kernel command-line parameters
     into `PlatformTpm::PCR_KERNEL_PARAMETERS` (PCR 12); `crates/boot/src/actions/chainload.rs`
     passed `options` to `LoadedImage::set_load_options` without any TPM measurement.
   - **Closed**: `chainload.rs` now measures non-empty stamped `options` into PCR 12
     (`sprout: chainload options`) before handoff. Because `edera.rs` invokes `chainload()` with
     empty `options`, `edera` boots are not double-measured.
2. **Unmeasured External Devicetree When Secure Boot Is Disabled (Closed)**:
   - When Secure Boot is disabled, `chainload.rs` allows loading an external devicetree. It now
     measures the devicetree bytes into `PlatformTpm::PCR_BOOT_LOADER_CONFIG` (PCR 5,
     `sprout: devicetree`) prior to installation.
3. **Exclusive TCG2 Protocol Open (Closed)**:
   - `PlatformTpm::protocol()` (`crates/eficore/src/platform/tpm.rs`) previously opened
     `EFI_TCG2_PROTOCOL` with `open_protocol_exclusive`. Switched to `open_shared` (`GetProtocol`)
     to avoid disturbing firmware or Shim handles.
4. **Live SHA-256 PCR Inspection (`PlatformTpm::read_pcr_sha256`) (Added)**:
   - Added a compact `TPM2_PCR_Read` helper using `Tcg::submit_command` so verification tooling
     can assert live TPM2 SHA-256 register state directly alongside the TCG2 v2 event log.
5. **Remaining Follow-Up Items**:
   - **Unsigned initrds in BLS Type #1**: Separate `initrd` files loaded via `LoadFile2` are not
     Authenticode-signed; under Secure Boot, signed Unified Kernel Images (UKIs, BLS Type #2)
     should be preferred so kernel, initrd, and command line are covered by a single signature.
   - **`--autoconfigure` PCR 5 coverage**: When `--autoconfigure` skips `sprout.toml`, PCR 5 only
     records `\loader\loader.conf` (if present) and firmware GPT events; measuring a canonical
     summary of autoconfigured boot policy is a candidate future enhancement.
   - **BLS Type #1 raw `.conf` files**: Individual `\loader\entries\*.conf` files are not hashed
     into PCR 5 directly (their effective `options` are now measured into PCR 12 and their EFI
     target image is measured by firmware into PCR 4).

## 5. Automated Verification

The headless QEMU + OVMF (Secure Boot) + `swtpm` test harness in `hack/dev/secureboot/test.sh`
validates these invariants on every CI run:

- Ephemeral PK/KEK/db key generation via `sbctl` (or `openssl` fallback) without touching host
  keystores.
- Automated NVRAM enrollment into an ephemeral `OVMF_VARS.fd` with Secure Boot enforced in User
  Mode (direct custom-key, non-Shim).
- Positive signed boot of `sprout.efi` chainloading a signed UKI payload (`sprout-test-payload.efi`),
  asserting `SecureBoot=1`, `SetupMode=0`, Boot Loader Interface variables, non-zero SHA-256 PCR
  4/5/7/12 values, and exact SHA-256 event-log digest matches for `sprout: configuration file`
  (PCR 5) and `sprout: chainload options` (PCR 12).
- Negative tamper-rejection tests confirming refusal of:
  1. Unsigned `sprout.efi` (rejected by OVMF firmware).
  2. Unsigned target EFI binary chainloaded by signed `sprout.efi`.
  3. Mutated signed UKI (single-byte flip after signing) chainloaded by signed `sprout.efi`.
