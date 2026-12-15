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
}

impl GenerationSpec {
    /// Deterministic UKI filename installed under `EFI/Linux/`.
    pub fn uki_filename(&self) -> String {
        match &self.profile {
            Some(profile) if !profile.is_empty() => {
                let sanitized: String = profile
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                            c
                        } else {
                            '-'
                        }
                    })
                    .collect();
                format!("nixos-generation-{}-{}.efi", self.id, sanitized)
            }
            _ => format!("nixos-generation-{}.efi", self.id),
        }
    }
}

/// Extra boot profile hook (supports dual-kernel Linux + Moss or custom EFI payloads).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtraProfileSpec {
    /// Stable profile identifier (used for action/entry names and ESP filename).
    pub id: String,
    /// Menu display title.
    pub title: String,
    /// Optional BLS/Sprout sort key.
    #[serde(default)]
    pub sort_key: Option<String>,
    /// Source PE/EFI binary or UKI to sign and install onto the ESP.
    pub efi_binary: PathBuf,
    /// Optional command-line options passed on chainload.
    #[serde(default)]
    pub options: Vec<String>,
    /// Optional initrd file copied to the ESP and attached via `linux-initrd`.
    #[serde(default)]
    pub initrd: Option<PathBuf>,
    /// Optional devicetree blob copied to the ESP (ignored by Sprout when Secure Boot is enabled).
    #[serde(default)]
    pub devicetree: Option<PathBuf>,
}

impl ExtraProfileSpec {
    /// Deterministic filename installed under `EFI/sprout/profiles/`.
    pub fn esp_efi_filename(&self) -> String {
        let sanitized: String = self
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        format!("sprout-profile-{}.efi", sanitized)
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
    pub menu_style: Option<String>,
    #[serde(default)]
    pub bls_strict_mode: bool,
    #[serde(default)]
    pub default_entry: Option<String>,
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

fn default_sort_key() -> String {
    "nixos".to_string()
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
                    "title": "Moss Kernel (x86_64)",
                    "efi_binary": "/nix/store/abc-moss.efi",
                    "options": ["console=ttyS0"]
                }
            ]
        }"#;

        let manifest: Manifest = serde_json::from_str(raw).expect("valid manifest JSON");
        assert_eq!(manifest.arch, Arch::X86_64);
        assert_eq!(manifest.configuration_limit, Some(10));
        assert_eq!(manifest.generations.len(), 1);
        assert_eq!(
            manifest.generations[0].uki_filename(),
            "nixos-generation-42.efi"
        );
        assert_eq!(manifest.extra_profiles.len(), 1);
        assert_eq!(
            manifest.extra_profiles[0].esp_efi_filename(),
            "sprout-profile-moss.efi"
        );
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
        };
        assert_eq!(
            gen_spec.uki_filename(),
            "nixos-generation-7-debug-zfs-1.efi"
        );
    }
}
