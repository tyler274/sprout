use crate::eac::EacUkiProfile;
use alloc::string::String;
use serde::{Deserialize, Serialize};

/// Enforcement policy mode for pre-boot DMA locking and AMD SKINIT DRTM.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityPolicyMode {
    /// Do not request or enforce this protection.
    #[default]
    Disabled,
    /// Engage when supported; log degraded status and continue otherwise.
    BestEffort,
    /// Refuse to boot unless hardware and firmware support are present and validated.
    Required,
}

impl SecurityPolicyMode {
    /// Converts this configuration mode into the [`philia093::DmaPolicy`] contract value.
    #[must_use]
    pub const fn to_dma_policy(self) -> philia093::DmaPolicy {
        match self {
            Self::Disabled => philia093::DmaPolicy::Disabled,
            Self::BestEffort => philia093::DmaPolicy::BestEffort,
            Self::Required => philia093::DmaPolicy::Required,
        }
    }

    /// Converts this configuration mode into the [`philia093::DrtmPolicy`] contract value.
    #[must_use]
    pub const fn to_drtm_policy(self) -> philia093::DrtmPolicy {
        match self {
            Self::Disabled => philia093::DrtmPolicy::Disabled,
            Self::BestEffort => philia093::DrtmPolicy::BestEffort,
            Self::Required => philia093::DrtmPolicy::Required,
        }
    }

    /// Converts a [`philia093::DmaPolicy`] contract value into a configuration mode.
    #[must_use]
    pub const fn from_dma_policy(policy: philia093::DmaPolicy) -> Self {
        match policy {
            philia093::DmaPolicy::Disabled => Self::Disabled,
            philia093::DmaPolicy::BestEffort => Self::BestEffort,
            philia093::DmaPolicy::Required => Self::Required,
        }
    }

    /// Converts a [`philia093::DrtmPolicy`] contract value into a configuration mode.
    #[must_use]
    pub const fn from_drtm_policy(policy: philia093::DrtmPolicy) -> Self {
        match policy {
            philia093::DrtmPolicy::Disabled => Self::Disabled,
            philia093::DrtmPolicy::BestEffort => Self::BestEffort,
            philia093::DrtmPolicy::Required => Self::Required,
        }
    }
}

/// Declarative pre-boot security settings controlling signed driver blocklist loading,
/// pre-boot DMA locking, and AMD SKINIT DRTM policy evaluation.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SecurityConfiguration {
    /// Optional ESP path to an Authenticode-signed PE container carrying a `.vdb` section
    /// (for example `"\\EFI\\sprout\\vdb.efi"`).
    #[serde(default, rename = "driver-blocklist")]
    pub driver_blocklist: Option<String>,
    /// When `true`, abort boot if the driver blocklist path is unset, missing, unsigned,
    /// fails verification, or violates `driver-blocklist-min-epoch`.
    #[serde(default, rename = "driver-blocklist-required")]
    pub driver_blocklist_required: bool,
    /// Minimum accepted anti-rollback blocklist epoch (`>= 1`).
    #[serde(default = "default_min_epoch", rename = "driver-blocklist-min-epoch")]
    pub driver_blocklist_min_epoch: u32,
    /// Policy controlling pre-boot DMA protection (IOMMU / firmware DMA lock).
    #[serde(default, rename = "dma-lock-policy")]
    pub dma_lock_policy: SecurityPolicyMode,
    /// Policy controlling AMD SKINIT Dynamic Root of Trust for Measurement (DRTM).
    #[serde(default, rename = "drtm-policy")]
    pub drtm_policy: SecurityPolicyMode,
    /// Opt-in `elysian-eac` UKI hardening profile settings (`[security.eac]`).
    #[serde(default)]
    pub eac: EacUkiProfile,
}

impl SecurityConfiguration {
    /// Builds a [`philia093::BootHandoffContract`] populated with the requested DMA and DRTM
    /// policies for `boot_pool`.
    ///
    /// Runtime confirmation flags (`dma_locked` and `drtm_active`) remain `false` so callers must
    /// explicitly record observed firmware state before [`philia093::BootHandoffContract::validate`]
    /// succeeds for `Required` policies.
    #[must_use]
    pub fn to_handoff_contract(
        &self,
        boot_pool: philia093::BootPoolKind,
    ) -> philia093::BootHandoffContract {
        let mut contract = philia093::BootHandoffContract::new(boot_pool);
        contract.dma_policy = self.dma_lock_policy.to_dma_policy();
        contract.drtm_policy = self.drtm_policy.to_drtm_policy();
        contract.driver_blocklist_required = self.driver_blocklist_required;
        contract
    }
}

fn default_min_epoch() -> u32 {
    1
}

impl Default for SecurityConfiguration {
    fn default() -> Self {
        Self {
            driver_blocklist: None,
            driver_blocklist_required: false,
            driver_blocklist_min_epoch: default_min_epoch(),
            dma_lock_policy: SecurityPolicyMode::Disabled,
            drtm_policy: SecurityPolicyMode::Disabled,
            eac: EacUkiProfile::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::value::{Error, MapDeserializer};
    use serde::de::{Deserializer, IntoDeserializer, Visitor};

    #[derive(Clone, Copy)]
    enum TestValue<'a> {
        Str(&'a str),
        Bool(bool),
        U32(u32),
    }

    impl<'de> Deserializer<'de> for TestValue<'de> {
        type Error = Error;

        fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            match self {
                Self::Str(s) => visitor.visit_borrowed_str(s),
                Self::Bool(b) => visitor.visit_bool(b),
                Self::U32(n) => visitor.visit_u32(n),
            }
        }

        fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
            visitor.visit_some(self)
        }

        fn deserialize_enum<V: Visitor<'de>>(
            self,
            _name: &'static str,
            _variants: &'static [&'static str],
            visitor: V,
        ) -> Result<V::Value, Self::Error> {
            match self {
                Self::Str(s) => visitor.visit_enum(s.into_deserializer()),
                other => other.deserialize_any(visitor),
            }
        }

        serde::forward_to_deserialize_any! {
            bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
            bytes byte_buf unit unit_struct newtype_struct seq tuple tuple_struct
            map struct identifier ignored_any
        }
    }

    impl<'de> IntoDeserializer<'de, Error> for TestValue<'de> {
        type Deserializer = Self;

        fn into_deserializer(self) -> Self::Deserializer {
            self
        }
    }

    #[test]
    fn security_defaults_are_optional_and_epoch_one() {
        let map = MapDeserializer::<_, Error>::new(core::iter::empty::<(&str, TestValue<'_>)>());
        let cfg =
            SecurityConfiguration::deserialize(map).expect("empty security config deserializes");
        assert_eq!(cfg, SecurityConfiguration::default());
        assert_eq!(cfg.driver_blocklist, None);
        assert!(!cfg.driver_blocklist_required);
        assert_eq!(cfg.driver_blocklist_min_epoch, 1);
        assert_eq!(cfg.dma_lock_policy, SecurityPolicyMode::Disabled);
        assert_eq!(cfg.drtm_policy, SecurityPolicyMode::Disabled);
    }

    #[test]
    fn security_accepts_blocklist_fields() {
        let items: &[(&str, TestValue<'_>)] = &[
            ("driver-blocklist", TestValue::Str("\\EFI\\sprout\\vdb.efi")),
            ("driver-blocklist-required", TestValue::Bool(true)),
            ("driver-blocklist-min-epoch", TestValue::U32(7)),
            ("dma-lock-policy", TestValue::Str("best-effort")),
            ("drtm-policy", TestValue::Str("required")),
        ];
        let map = MapDeserializer::<_, Error>::new(items.iter().copied());
        let cfg = SecurityConfiguration::deserialize(map).expect("security config deserializes");
        assert_eq!(
            cfg.driver_blocklist.as_deref(),
            Some("\\EFI\\sprout\\vdb.efi")
        );
        assert!(cfg.driver_blocklist_required);
        assert_eq!(cfg.driver_blocklist_min_epoch, 7);
        assert_eq!(cfg.dma_lock_policy, SecurityPolicyMode::BestEffort);
        assert_eq!(cfg.drtm_policy, SecurityPolicyMode::Required);
    }

    #[test]
    fn security_rejects_unknown_policy_mode() {
        let items: &[(&str, TestValue<'_>)] = &[("drtm-policy", TestValue::Str("always"))];
        let map = MapDeserializer::<_, Error>::new(items.iter().copied());
        assert!(SecurityConfiguration::deserialize(map).is_err());
    }

    #[test]
    fn policy_mode_round_trips_with_philia093() {
        for mode in [
            SecurityPolicyMode::Disabled,
            SecurityPolicyMode::BestEffort,
            SecurityPolicyMode::Required,
        ] {
            assert_eq!(
                SecurityPolicyMode::from_dma_policy(mode.to_dma_policy()),
                mode
            );
            assert_eq!(
                SecurityPolicyMode::from_drtm_policy(mode.to_drtm_policy()),
                mode
            );
        }
    }

    #[test]
    fn handoff_contract_fails_closed_until_runtime_flags_confirm() {
        let cfg = SecurityConfiguration {
            dma_lock_policy: SecurityPolicyMode::Required,
            drtm_policy: SecurityPolicyMode::Required,
            ..SecurityConfiguration::default()
        };
        let mut contract = cfg.to_handoff_contract(philia093::BootPoolKind::ZfsBootPool);
        assert_eq!(contract.dma_policy, philia093::DmaPolicy::Required);
        assert_eq!(contract.drtm_policy, philia093::DrtmPolicy::Required);
        assert_eq!(
            contract.validate(),
            Err(philia093::ContractError::DmaLockNotSatisfied)
        );
        contract.dma_locked = true;
        assert_eq!(
            contract.validate(),
            Err(philia093::ContractError::DrtmNotSatisfied)
        );
        contract.drtm_active = true;
        assert_eq!(
            contract.validate(),
            Err(philia093::ContractError::InvalidSlbRange)
        );
        assert_eq!(contract.record_slb(0x0010_0000, 32 * 1024), Ok(()));
        assert_eq!(contract.validate(), Ok(()));

        let mut vdb_cfg = cfg;
        vdb_cfg.driver_blocklist_required = true;
        let mut vdb_contract = vdb_cfg.to_handoff_contract(philia093::BootPoolKind::Fat32Esp);
        vdb_contract.dma_locked = true;
        vdb_contract.drtm_active = true;
        assert_eq!(vdb_contract.record_slb(0x0010_0000, 32 * 1024), Ok(()));
        assert_eq!(
            vdb_contract.validate(),
            Err(philia093::ContractError::DriverBlocklistNotLoaded)
        );
        vdb_contract.record_driver_blocklist(true, Some(3));
        assert_eq!(vdb_contract.validate(), Ok(()));
    }
}
