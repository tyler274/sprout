//! Opt-in `elysian-eac` Unified Kernel Image (UKI) boot profile settings.
//!
//! Zero unsafe code, `#![no_std]`, and zero embedded cryptographic secrets.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

/// Firmware / CRTM measurement PCR index.
pub const EAC_PCR_FIRMWARE: u32 = 0;
/// Option ROM measurement PCR index.
pub const EAC_PCR_OPTION_ROMS: u32 = 2;
/// Bootloader measurement PCR index.
pub const EAC_PCR_BOOT_LOADER: u32 = 4;
/// UEFI Secure Boot policy PCR index.
pub const EAC_PCR_SECURE_BOOT: u32 = 7;
/// Elysia UKI profile measurement PCR index.
pub const EAC_PCR_UKI_PROFILE: u32 = 11;
/// Local CA / enrolled DB key measurement PCR index.
pub const EAC_PCR_LOCAL_CA_DB: u32 = 14;

/// Default required TPM2 PCR bitmask for the `elysian-eac` UKI profile.
pub const EAC_REQUIRED_PCR_MASK: u32 = (1u32 << EAC_PCR_FIRMWARE)
    | (1u32 << EAC_PCR_OPTION_ROMS)
    | (1u32 << EAC_PCR_BOOT_LOADER)
    | (1u32 << EAC_PCR_SECURE_BOOT)
    | (1u32 << EAC_PCR_UKI_PROFILE)
    | (1u32 << EAC_PCR_LOCAL_CA_DB);

/// Activation mode for the `elysian-eac` UKI profile.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EacProfileMode {
    /// Profile disabled (default; preserves standard Sprout boot behavior).
    #[default]
    Disabled,
    /// Emit and measure policy settings without aborting boot on missing invariants.
    Audit,
    /// Fail closed unless every mandatory `elysian-eac` invariant is satisfied.
    Enforce,
}

/// Requested kernel lockdown level for the `elysian-eac` UKI profile.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EacLockdownMode {
    /// `lockdown=integrity` (default minimum for `elysian-eac`).
    #[default]
    Integrity,
    /// `lockdown=confidentiality` (strictest mode).
    Confidentiality,
}

impl EacLockdownMode {
    /// Returns the matching kernel command-line token.
    #[must_use]
    pub const fn cmdline_token(self) -> &'static str {
        match self {
            Self::Integrity => "lockdown=integrity",
            Self::Confidentiality => "lockdown=confidentiality",
        }
    }
}

/// Validation failure returned by [`EacUkiProfile::validate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EacProfileError {
    /// `profile-name` is empty.
    EmptyProfileName,
    /// `module-sig-enforce` must be `true` when `mode = "enforce"`.
    ModuleSigEnforceRequired,
    /// `kexec-load-disabled` must be `true` when `mode = "enforce"`.
    KexecLoadDisabledRequired,
    /// `iommu-passthrough` must be `false` when `mode = "enforce"`.
    IommuPassthroughForbidden,
    /// `secure-boot-required` must be `true` when `mode = "enforce"`.
    SecureBootRequired,
    /// `tpm-pcr-policy-required` must be `true` when `mode = "enforce"`.
    TpmPcrPolicyRequired,
    /// `pcr-mask` omits one or more PCRs from [`EAC_REQUIRED_PCR_MASK`].
    IncompletePcrMask,
    /// `ca-min-epoch` must be at least `1`.
    InvalidCaMinEpoch,
}

/// Declarative `[security.eac]` configuration describing the opt-in
/// `elysian-eac` UKI profile.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EacUkiProfile {
    /// Whether the `elysian-eac` profile is disabled (default), auditing, or enforcing.
    #[serde(default)]
    pub mode: EacProfileMode,
    /// Logical profile identifier measured into PCR 11.
    #[serde(default = "default_profile_name", rename = "profile-name")]
    pub profile_name: String,
    /// Minimum kernel lockdown mode requested on the UKI command line.
    #[serde(default, rename = "lockdown-mode")]
    pub lockdown_mode: EacLockdownMode,
    /// Require `module.sig_enforce=1`.
    #[serde(default = "default_true", rename = "module-sig-enforce")]
    pub module_sig_enforce: bool,
    /// Require `kexec_load_disabled=1`.
    #[serde(default = "default_true", rename = "kexec-load-disabled")]
    pub kexec_load_disabled: bool,
    /// Allow `iommu.passthrough=1` (must remain `false` for `enforce`).
    #[serde(default, rename = "iommu-passthrough")]
    pub iommu_passthrough: bool,
    /// Require UEFI Secure Boot verification prior to handoff.
    #[serde(default = "default_true", rename = "secure-boot-required")]
    pub secure_boot_required: bool,
    /// Require TPM2 PCR policy sealing/attestation before launch.
    #[serde(default = "default_true", rename = "tpm-pcr-policy-required")]
    pub tpm_pcr_policy_required: bool,
    /// Bitmask of TPM2 PCRs bound by this UKI profile.
    #[serde(default = "default_pcr_mask", rename = "pcr-mask")]
    pub pcr_mask: u32,
    /// Minimum accepted local CA anti-rollback epoch (`>= 1`).
    #[serde(default = "default_epoch", rename = "ca-min-epoch")]
    pub ca_min_epoch: u32,
}

fn default_profile_name() -> String {
    String::from("elysian-eac")
}

fn default_true() -> bool {
    true
}

fn default_pcr_mask() -> u32 {
    EAC_REQUIRED_PCR_MASK
}

fn default_epoch() -> u32 {
    1
}

impl Default for EacUkiProfile {
    fn default() -> Self {
        Self {
            mode: EacProfileMode::Disabled,
            profile_name: default_profile_name(),
            lockdown_mode: EacLockdownMode::Integrity,
            module_sig_enforce: true,
            kexec_load_disabled: true,
            iommu_passthrough: false,
            secure_boot_required: true,
            tpm_pcr_policy_required: true,
            pcr_mask: EAC_REQUIRED_PCR_MASK,
            ca_min_epoch: 1,
        }
    }
}

impl EacUkiProfile {
    /// Returns the enforcing `elysian-eac` preset with all mandatory invariants enabled.
    #[must_use]
    pub fn elysian_eac() -> Self {
        Self {
            mode: EacProfileMode::Enforce,
            ..Self::default()
        }
    }

    /// Validates this profile. When `mode == EacProfileMode::Enforce`, every
    /// hardening invariant is checked fail-closed.
    pub fn validate(&self) -> Result<(), EacProfileError> {
        if self.mode == EacProfileMode::Disabled {
            return Ok(());
        }
        if self.profile_name.trim().is_empty() {
            return Err(EacProfileError::EmptyProfileName);
        }
        if self.ca_min_epoch == 0 {
            return Err(EacProfileError::InvalidCaMinEpoch);
        }
        if self.mode != EacProfileMode::Enforce {
            return Ok(());
        }
        if !self.module_sig_enforce {
            return Err(EacProfileError::ModuleSigEnforceRequired);
        }
        if !self.kexec_load_disabled {
            return Err(EacProfileError::KexecLoadDisabledRequired);
        }
        if self.iommu_passthrough {
            return Err(EacProfileError::IommuPassthroughForbidden);
        }
        if !self.secure_boot_required {
            return Err(EacProfileError::SecureBootRequired);
        }
        if !self.tpm_pcr_policy_required {
            return Err(EacProfileError::TpmPcrPolicyRequired);
        }
        if (self.pcr_mask & EAC_REQUIRED_PCR_MASK) != EAC_REQUIRED_PCR_MASK {
            return Err(EacProfileError::IncompletePcrMask);
        }
        Ok(())
    }

    /// Returns the mandatory kernel command-line tokens for this profile.
    #[must_use]
    pub fn required_cmdline_tokens(&self) -> Vec<&'static str> {
        let mut tokens = Vec::new();
        if self.mode == EacProfileMode::Disabled {
            return tokens;
        }
        tokens.push(self.lockdown_mode.cmdline_token());
        if self.module_sig_enforce {
            tokens.push("module.sig_enforce=1");
        }
        if self.kexec_load_disabled {
            tokens.push("kexec_load_disabled=1");
        }
        if !self.iommu_passthrough {
            tokens.push("iommu.passthrough=0");
        }
        tokens
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_disabled_profile_is_noop() {
        let p = EacUkiProfile::default();
        assert_eq!(p.mode, EacProfileMode::Disabled);
        assert_eq!(p.profile_name, "elysian-eac");
        assert_eq!(p.validate(), Ok(()));
        assert!(p.required_cmdline_tokens().is_empty());
    }

    #[test]
    fn enforcing_profile_emits_required_cmdline_and_fails_closed() {
        let p = EacUkiProfile::elysian_eac();
        assert_eq!(p.validate(), Ok(()));
        assert_eq!(
            p.required_cmdline_tokens(),
            alloc::vec![
                "lockdown=integrity",
                "module.sig_enforce=1",
                "kexec_load_disabled=1",
                "iommu.passthrough=0",
            ]
        );

        let mut bad = p.clone();
        bad.module_sig_enforce = false;
        assert_eq!(
            bad.validate(),
            Err(EacProfileError::ModuleSigEnforceRequired)
        );

        let mut bad = p.clone();
        bad.kexec_load_disabled = false;
        assert_eq!(
            bad.validate(),
            Err(EacProfileError::KexecLoadDisabledRequired)
        );

        let mut bad = p.clone();
        bad.iommu_passthrough = true;
        assert_eq!(
            bad.validate(),
            Err(EacProfileError::IommuPassthroughForbidden)
        );

        let mut bad = p.clone();
        bad.secure_boot_required = false;
        assert_eq!(bad.validate(), Err(EacProfileError::SecureBootRequired));

        let mut bad = p.clone();
        bad.tpm_pcr_policy_required = false;
        assert_eq!(bad.validate(), Err(EacProfileError::TpmPcrPolicyRequired));

        let mut bad = p.clone();
        bad.pcr_mask &= !(1u32 << EAC_PCR_UKI_PROFILE);
        assert_eq!(bad.validate(), Err(EacProfileError::IncompletePcrMask));

        let mut bad = p;
        bad.ca_min_epoch = 0;
        assert_eq!(bad.validate(), Err(EacProfileError::InvalidCaMinEpoch));
    }

    #[test]
    fn confidentiality_mode_emits_expected_token() {
        let mut p = EacUkiProfile::elysian_eac();
        p.lockdown_mode = EacLockdownMode::Confidentiality;
        assert_eq!(p.validate(), Ok(()));
        assert_eq!(p.required_cmdline_tokens()[0], "lockdown=confidentiality");
    }
}
