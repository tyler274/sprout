use crate::variables::VariableController;
use anyhow::Result;
use core::fmt;

/// The UEFI Secure Boot operating mode as defined by the UEFI specification.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SecureBootMode {
    /// Secure Boot is disabled and not in Setup or Audit mode.
    Disabled,
    /// Platform is in Setup Mode (`SetupMode == 1`); PK is not enrolled.
    Setup,
    /// Platform is in Audit Mode (`AuditMode == 1`); failures are logged, not enforced.
    Audit,
    /// Secure Boot is enabled and enforcing in User Mode.
    User,
    /// Secure Boot is enabled and enforcing in Deployed Mode.
    Deployed,
}

impl SecureBootMode {
    /// Returns `true` when firmware actively enforces Secure Boot signature checks.
    pub const fn is_enforcing(self) -> bool {
        matches!(self, Self::User | Self::Deployed)
    }

    /// Derives the Secure Boot mode from the standard UEFI global boolean variables.
    pub const fn from_flags(
        secure_boot: bool,
        setup_mode: bool,
        audit_mode: bool,
        deployed_mode: bool,
    ) -> Self {
        if audit_mode {
            Self::Audit
        } else if setup_mode {
            Self::Setup
        } else if secure_boot {
            if deployed_mode {
                Self::Deployed
            } else {
                Self::User
            }
        } else {
            Self::Disabled
        }
    }
}

impl fmt::Display for SecureBootMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("disabled"),
            Self::Setup => f.write_str("setup"),
            Self::Audit => f.write_str("audit"),
            Self::User => f.write_str("user (enforcing)"),
            Self::Deployed => f.write_str("deployed (enforcing)"),
        }
    }
}

/// Secure boot services.
pub struct SecureBoot;

impl SecureBoot {
    /// Checks if Secure Boot is enabled on the system.
    /// This might fail if retrieving the variable fails in an irrecoverable way.
    pub fn enabled() -> Result<bool> {
        // The SecureBoot variable will tell us whether Secure Boot is enabled at all.
        VariableController::GLOBAL.get_bool("SecureBoot")
    }

    /// Checks if the platform is in Secure Boot Setup Mode (no Platform Key enrolled).
    pub fn setup_mode() -> Result<bool> {
        VariableController::GLOBAL.get_bool("SetupMode")
    }

    /// Checks if the platform is in Secure Boot Audit Mode.
    pub fn audit_mode() -> Result<bool> {
        VariableController::GLOBAL.get_bool("AuditMode")
    }

    /// Checks if the platform is in Secure Boot Deployed Mode.
    pub fn deployed_mode() -> Result<bool> {
        VariableController::GLOBAL.get_bool("DeployedMode")
    }

    /// Determines the effective UEFI Secure Boot mode from firmware variables.
    pub fn mode() -> Result<SecureBootMode> {
        let secure_boot = Self::enabled()?;
        let setup_mode = Self::setup_mode()?;
        let audit_mode = Self::audit_mode()?;
        let deployed_mode = Self::deployed_mode()?;
        Ok(SecureBootMode::from_flags(
            secure_boot,
            setup_mode,
            audit_mode,
            deployed_mode,
        ))
    }

    /// Returns `true` if Secure Boot is actively enforcing signature verification
    /// (`User` or `Deployed` mode, not `Setup`, `Audit`, or `Disabled`).
    pub fn enforcing() -> Result<bool> {
        Ok(Self::mode()?.is_enforcing())
    }
}
