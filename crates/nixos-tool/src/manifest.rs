//! Declarative NixOS boot manifest schema consumed by `sprout-nixos-tool`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Target UEFI CPU architecture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    /// Standard UEFI fallback filename under `\EFI\BOOT\`.
    pub const fn fallback_boot_filename(self) -> &'static str {
        match self {
            Self::X86_64 => "BOOTX64.EFI",
            Self::Aarch64 => "BOOTAA64.EFI",
        }
    }

    /// Standard Sprout filename under `\EFI\sprout\`.
    pub const fn sprout_filename(self) -> &'static str {
        match self {
            Self::X86_64 => "sproutx64.efi",
            Self::Aarch64 => "sproutaa64.efi",
        }
    }
}

/// Optional loadable UEFI driver (for example, an ext4 or zfs EFI driver).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriverSpec {
    pub name: String,
    pub path: PathBuf,
    #[serde(default)]
    pub provides: Option<String>,
}

/// `systemd-bless-boot` boot-counting configuration (`+tries-done` filename convention).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootCountingConfig {
    /// Enable boot counting on newly installed UKI generations.
    #[serde(default)]
    pub enable: bool,
    /// Number of boot tries granted to newly installed generations before automatic fallback.
    #[serde(default = "default_boot_tries")]
    pub tries: u32,
    /// Optional `reboot-on-error` setting written to `\loader\loader.conf` (`auto`, `yes`, `no`).
    #[serde(default)]
    pub reboot_on_error: Option<String>,
}

impl Default for BootCountingConfig {
    fn default() -> Self {
        Self {
            enable: false,
            tries: default_boot_tries(),
            reboot_on_error: None,
        }
    }
}

/// TPM2 PCR policy compatibility settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2Config {
    /// When true (the default), emit wildcard `nixos-generation-*` defaults whenever the active
    /// generation is the newest generation so `sprout.toml` and `loader.conf` remain byte-stable
    /// across upgrades and boot-counter fallback, keeping PCR 5 invariant.
    #[serde(default = "default_true")]
    pub stable_pcr5: bool,
}

impl Default for Tpm2Config {
    fn default() -> Self {
        Self { stable_pcr5: true }
    }
}

/// A single NixOS system generation (or specialisation) to install as a signed UKI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GenerationSpec {
    /// Monotonic NixOS generation number.
    pub id: u64,
    /// Optional NixOS specialisation name.
    #[serde(default)]
    pub profile: Option<String>,
    /// Display title (used in `.osrel` PRETTY_NAME).
    pub title: String,
    /// Generation version string.
    pub version: String,
    /// BLS sort key (defaults to `"nixos"`).
    #[serde(default = "default_sort_key")]
    pub sort_key: String,
    /// Path to Linux kernel image (`bzImage`/`Image`) or a pre-built UKI `.efi` binary.
    pub kernel: PathBuf,
    /// Optional primary initrd image (required when wrapping a raw kernel via `uki_stub`).
    #[serde(default)]
    pub initrd: Option<PathBuf>,
    /// Optional NixOS `append-initrd-secrets` script invoked to append encrypted/ZFS secrets.
    #[serde(default)]
    pub initrd_secrets_script: Option<PathBuf>,
    /// Optional microcode CPIO archives prepended to the initrd before UKI assembly.
    #[serde(default)]
    pub microcode: Vec<PathBuf>,
    /// Kernel command line embedded into the UKI `.cmdline` section.
    #[serde(default)]
    pub cmdline: String,
    /// Contents of `/etc/os-release` embedded into the UKI `.osrel` section.
    #[serde(default)]
    pub os_release: String,
    /// Kernel release string embedded into the UKI `.uname` section.
    #[serde(default)]
    pub uname: Option<String>,
    /// Optional systemd-stub PE binary (`linuxx64.efi.stub` / `linuxaa64.efi.stub`).
    /// When `None`, `kernel` is treated as an already-assembled PE/UKI binary to sign directly.
    #[serde(default)]
    pub uki_stub: Option<PathBuf>,
    /// True if this generation is the newly activated default generation.
    #[serde(default)]
    pub is_current: bool,
    /// Optional per-generation boot-counter try override (`Some(0)` installs blessed without `+N`).
    #[serde(default)]
    pub boot_tries: Option<u32>,
}

impl GenerationSpec {
    /// Canonical BLS entry stem (without boot-counter suffix or `.efi` extension).
    pub fn uki_stem(&self) -> String {
        match &self.profile {
            Some(profile) if !profile.is_empty() => {
                let sanitized = sanitize_filename_component(profile);
                format!("nixos-generation-{}-{}", self.id, sanitized)
            }
            _ => format!("nixos-generation-{}", self.id),
        }
    }

    /// Canonical blessed UKI filename installed under `EFI/Linux/`.
    pub fn uki_filename(&self) -> String {
        format!("{}.efi", self.uki_stem())
    }

    /// UKI filename with an optional `systemd-bless-boot` `+<tries>` suffix.
    pub fn uki_filename_with_tries(&self, tries: Option<u32>) -> String {
        match tries.filter(|&t| t > 0) {
            Some(t) => format!("{}+{}.efi", self.uki_stem(), t),
            None => self.uki_filename(),
        }
    }
}

/// Semantic kind of an extra signed boot profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileKind {
    /// Generic pre-built PE/EFI payload or UKI.
    #[default]
    Efi,
    /// Signed Linux Unified Kernel Image (assembled from kernel/initrd or pre-built).
    LinuxUki,
    /// Signed Elysia kernel EFI/UKI entry (preferred name).
    Elysia,
    /// Legacy alias for signed Elysia kernel EFI/UKI entry (`moss`).
    Moss,
    /// Signed rescue or ZFS-rollback entry.
    Rescue,
}

/// Extra boot profile hook supporting dual-kernel Linux + Elysia, rescue/ZFS-rollback, and custom
/// signed EFI/UKI payloads in one unified `sprout.toml` + BLS layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraProfileSpec {
    /// Stable profile identifier (used for action/entry names and ESP filename).
    pub id: String,
    /// Semantic profile kind (`efi`, `linux-uki`, `elysia`, `rescue`; legacy alias `moss`).
    #[serde(default)]
    pub kind: ProfileKind,
    /// Menu display title.
    pub title: String,
    /// Optional BLS/Sprout sort key.
    #[serde(default)]
    pub sort_key: Option<String>,
    /// Pre-built PE/EFI binary or UKI to sign and install onto the ESP.
    #[serde(default)]
    pub efi_binary: Option<PathBuf>,
    /// Optional Linux kernel image (`bzImage`/`Image`) used to assemble a signed UKI when
    /// `efi_binary` is not specified.
    #[serde(default)]
    pub kernel: Option<PathBuf>,
    /// Optional command-line options passed on chainload (for non-UKI or extra chainload args).
    #[serde(default)]
    pub options: Vec<String>,
    /// Optional initrd file (embedded into assembled UKI when `kernel` + `uki_stub` are set,
    /// otherwise copied to the ESP and attached via `linux-initrd`).
    #[serde(default)]
    pub initrd: Option<PathBuf>,
    /// Optional NixOS `append-initrd-secrets` script invoked when assembling a UKI profile.
    #[serde(default)]
    pub initrd_secrets_script: Option<PathBuf>,
    /// Optional microcode CPIO archives prepended when assembling a UKI profile.
    #[serde(default)]
    pub microcode: Vec<PathBuf>,
    /// Optional kernel command line embedded into the UKI `.cmdline` section.
    #[serde(default)]
    pub cmdline: String,
    /// Optional `/etc/os-release` contents embedded into the UKI `.osrel` section.
    #[serde(default)]
    pub os_release: String,
    /// Optional kernel release string embedded into the UKI `.uname` section.
    #[serde(default)]
    pub uname: Option<String>,
    /// Optional systemd-stub PE binary used when assembling a UKI profile from `kernel`.
    #[serde(default)]
    pub uki_stub: Option<PathBuf>,
    /// Optional devicetree blob copied to the ESP (ignored by Sprout when Secure Boot is enabled).
    #[serde(default)]
    pub devicetree: Option<PathBuf>,
    /// When true, install into `EFI/Linux/` so Sprout's BLS Type #2 scanner discovers this profile
    /// natively instead of emitting a static `[entries.profile-<id>]` table.
    #[serde(default)]
    pub install_as_bls_uki: bool,
    /// Optional boot-counter tries when `install_as_bls_uki` is true.
    #[serde(default)]
    pub boot_tries: Option<u32>,
}

impl ExtraProfileSpec {
    /// Canonical sanitized filename stem for this extra profile.
    pub fn esp_stem(&self) -> String {
        format!("sprout-profile-{}", sanitize_filename_component(&self.id))
    }

    /// Deterministic filename installed under `EFI/sprout/profiles/` (or `EFI/Linux/`).
    pub fn esp_efi_filename(&self) -> String {
        format!("{}.efi", self.esp_stem())
    }

    /// Profile filename with optional `+<tries>` boot-counter suffix (for BLS Type #2 profiles).
    pub fn esp_efi_filename_with_tries(&self, tries: Option<u32>) -> String {
        match tries.filter(|&t| t > 0) {
            Some(t) => format!("{}+{}.efi", self.esp_stem(), t),
            None => self.esp_efi_filename(),
        }
    }

    /// True when this profile assembles a UKI from `kernel` + `uki_stub` (so its `initrd` is
    /// embedded inside the UKI rather than installed as a separate ESP file).
    pub fn embeds_initrd_in_uki(&self) -> bool {
        self.efi_binary.is_none() && self.kernel.is_some() && self.uki_stub.is_some()
    }
}

/// Top-level JSON manifest produced by the NixOS `boot.sprout` module.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub arch: Arch,
    #[serde(default)]
    pub configuration_limit: Option<usize>,
    #[serde(default)]
    pub auto_generate_keys: bool,
    #[serde(default)]
    pub auto_enroll_keys: bool,
    #[serde(default)]
    pub auto_enroll_reboot: bool,
    #[serde(default = "default_true")]
    pub can_touch_efi_variables: bool,
    #[serde(default)]
    pub timeout: Option<u64>,
    #[serde(default)]
    pub console_mode: Option<String>,
    #[serde(default)]
    pub editor: Option<bool>,
    #[serde(default)]
    pub menu_style: Option<String>,
    #[serde(default)]
    pub bls_strict_mode: bool,
    #[serde(default)]
    pub default_entry: Option<String>,
    #[serde(default)]
    pub boot_counting: BootCountingConfig,
    #[serde(default)]
    pub tpm2: Tpm2Config,
    #[serde(default)]
    pub drivers: Vec<DriverSpec>,
    #[serde(default)]
    pub generations: Vec<GenerationSpec>,
    #[serde(default)]
    pub extra_profiles: Vec<ExtraProfileSpec>,
    /// Arbitrary extra top-level tables merged into generated `sprout.toml`.
    #[serde(default)]
    pub extra_sprout_settings: BTreeMap<String, toml::Value>,
}

fn sanitize_filename_component(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

fn default_sort_key() -> String {
    "nixos".to_string()
}

const fn default_boot_tries() -> u32 {
    3
}

const fn default_true() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifest_with_generations_drivers_and_extra_profiles() {
        let raw = r#"{
            "arch": "x86_64",
            "configuration_limit": 10,
            "timeout": 5,
            "menu_style": "graphical",
            "boot_counting": { "enable": true, "tries": 3, "reboot_on_error": "auto" },
            "tpm2": { "stable_pcr5": true },
            "drivers": [
                { "name": "ext4", "path": "/nix/store/abc-ext4.efi", "provides": "filesystems" }
            ],
            "generations": [
                {
                    "id": 42,
                    "title": "NixOS",
                    "version": "Generation 42",
                    "kernel": "/nix/store/abc-bzImage",
                    "initrd": "/nix/store/abc-initrd",
                    "microcode": ["/nix/store/abc-amd-ucode.img"],
                    "cmdline": "init=/nix/store/abc/init zfs.zfs_arc_max=0",
                    "os_release": "ID=nixos\nPRETTY_NAME=\"NixOS 25.11\"\n",
                    "uname": "7.3.0",
                    "is_current": true
                }
            ],
            "extra_profiles": [
                {
                    "id": "moss",
                    "kind": "moss",
                    "title": "Moss Kernel (x86_64)",
                    "efi_binary": "/nix/store/abc-moss.efi",
                    "options": ["console=ttyS0"]
                },
                {
                    "id": "rescue",
                    "kind": "rescue",
                    "title": "NixOS Rescue / ZFS Rollback",
                    "kernel": "/nix/store/abc-bzImage",
                    "initrd": "/nix/store/abc-initrd",
                    "uki_stub": "/nix/store/abc-linuxx64.efi.stub",
                    "cmdline": "boot.shell_on_fail systemd.unit=rescue.target"
                }
            ]
        }"#;

        let manifest: Manifest = serde_json::from_str(raw).expect("valid manifest JSON");
        assert_eq!(manifest.arch, Arch::X86_64);
        assert_eq!(manifest.configuration_limit, Some(10));
        assert!(manifest.boot_counting.enable);
        assert_eq!(manifest.boot_counting.tries, 3);
        assert!(manifest.tpm2.stable_pcr5);
        assert_eq!(manifest.generations.len(), 1);
        assert_eq!(
            manifest.generations[0].uki_filename(),
            "nixos-generation-42.efi"
        );
        assert_eq!(
            manifest.generations[0].uki_filename_with_tries(Some(3)),
            "nixos-generation-42+3.efi"
        );
        assert_eq!(manifest.extra_profiles.len(), 2);
        assert_eq!(manifest.extra_profiles[0].kind, ProfileKind::Moss);
        assert_eq!(
            manifest.extra_profiles[0].esp_efi_filename(),
            "sprout-profile-moss.efi"
        );
        assert_eq!(manifest.extra_profiles[1].kind, ProfileKind::Rescue);
        assert!(manifest.extra_profiles[1].embeds_initrd_in_uki());
    }

    #[test]
    fn elysia_profile_kind_parses_alongside_legacy_moss() {
        let json = r#"{
            "id": "elysia",
            "kind": "elysia",
            "title": "Elysia Kernel (x86_64)",
            "efi_binary": "/nix/store/abc-elysia.efi"
        }"#;
        let spec: ExtraProfileSpec = serde_json::from_str(json).expect("parse elysia profile");
        assert_eq!(spec.kind, ProfileKind::Elysia);
        assert_eq!(spec.esp_efi_filename(), "sprout-profile-elysia.efi");
    }

    #[test]
    fn sanitizes_profile_names_in_filenames() {
        let gen_spec = GenerationSpec {
            id: 7,
            profile: Some("debug/zfs+1".into()),
            title: "NixOS".into(),
            version: "7".into(),
            sort_key: "nixos".into(),
            kernel: PathBuf::from("/k"),
            initrd: None,
            initrd_secrets_script: None,
            microcode: vec![],
            cmdline: String::new(),
            os_release: String::new(),
            uname: None,
            uki_stub: None,
            is_current: false,
            boot_tries: None,
        };
        assert_eq!(
            gen_spec.uki_filename(),
            "nixos-generation-7-debug-zfs-1.efi"
        );
        assert_eq!(
            gen_spec.uki_filename_with_tries(Some(2)),
            "nixos-generation-7-debug-zfs-1+2.efi"
        );
    }
}
