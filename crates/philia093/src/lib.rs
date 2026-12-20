//! Bootloader identity and handoff contract types for PhiLia093 (evolution of Sprout).
//!
//! Pure `no_std`, zero-dependency, `#![forbid(unsafe_code)]` definitions shared between
//! the UEFI bootloader, installer tooling, and downstream kernels.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::cmp::Ordering;
use core::fmt;

/// Canonical bootloader display name.
pub const PHILIA_BOOT_NAME: &str = "PhiLia093";

/// Current crate release version.
pub const PHILIA_VERSION: PhiliaVersion = PhiliaVersion::new(0, 1, 0, Some("alpha.1"));

/// Magic identifier tagging a serialized [`BootHandoffContract`] header (`"PL093HND"`).
pub const PHILIA_HANDOFF_MAGIC: [u8; 8] = *b"PL093HND";

/// Current schema version of [`BootHandoffContract`].
pub const PHILIA_HANDOFF_SCHEMA_VERSION: u16 = 1;

/// AMD SKINIT architectural maximum Secure Loader Block (SLB) size (64 KiB).
pub const SKINIT_MAX_SLB_BYTES: u32 = 64 * 1024;

/// Required physical alignment of the AMD SKINIT SLB base address (64 KiB).
pub const SKINIT_SLB_ALIGNMENT: u64 = 64 * 1024;

/// Exclusive upper bound for an AMD SKINIT SLB physical address (4 GiB).
pub const SKINIT_MAX_SLB_END_PHYS: u64 = 1u64 << 32;

/// Validates an AMD SKINIT SLB physical address range (`base_phys`, `size_bytes`):
/// non-zero 64 KiB-aligned base, size in `1..=65536`, overflow-free end `<= 4 GiB`.
#[must_use]
pub const fn validate_slb_range(base_phys: u64, size_bytes: u32) -> bool {
    if size_bytes == 0 || size_bytes > SKINIT_MAX_SLB_BYTES {
        return false;
    }
    if base_phys == 0 || !base_phys.is_multiple_of(SKINIT_SLB_ALIGNMENT) {
        return false;
    }
    match base_phys.checked_add(size_bytes as u64) {
        Some(end) => end <= SKINIT_MAX_SLB_END_PHYS,
        None => false,
    }
}

/// Semantic version descriptor for PhiLia093 releases.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PhiliaVersion {
    /// Major version component (breaking contract changes).
    pub major: u16,
    /// Minor version component (backward-compatible additions).
    pub minor: u16,
    /// Patch version component (fixes and internal updates).
    pub patch: u16,
    /// Optional SemVer pre-release tag (for example `"alpha.1"`).
    pub pre: Option<&'static str>,
}

impl PhiliaVersion {
    /// Constructs a new [`PhiliaVersion`].
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16, pre: Option<&'static str>) -> Self {
        Self {
            major,
            minor,
            patch,
            pre,
        }
    }

    /// Returns `true` if this version carries a pre-release identifier.
    #[must_use]
    pub const fn is_prerelease(self) -> bool {
        self.pre.is_some()
    }

    /// Checks whether a consumer compiled against `self` is compatible with `other`
    /// under SemVer major/minor compatibility (`self.major == other.major`).
    #[must_use]
    pub const fn is_compatible_with(self, other: Self) -> bool {
        self.major == other.major && (self.major != 0 || self.minor == other.minor)
    }
}

impl Ord for PhiliaVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| compare_prerelease(self.pre, other.pre))
    }
}

impl PartialOrd for PhiliaVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for PhiliaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

/// Compares two optional SemVer 2.0.0 pre-release strings (`None` > `Some(_)`).
fn compare_prerelease(lhs: Option<&str>, rhs: Option<&str>) -> Ordering {
    match (lhs, rhs) {
        (None, None) => Ordering::Equal,
        (None, Some(_)) => Ordering::Greater,
        (Some(_), None) => Ordering::Less,
        (Some(a), Some(b)) => {
            let mut ai = a.split('.');
            let mut bi = b.split('.');
            loop {
                match (ai.next(), bi.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(x), Some(y)) if x == y => continue,
                    (Some(x), Some(y)) => {
                        return match (parse_ascii_u64(x), parse_ascii_u64(y)) {
                            (Some(nx), Some(ny)) => nx.cmp(&ny),
                            (Some(_), None) => Ordering::Less,
                            (None, Some(_)) => Ordering::Greater,
                            (None, None) => x.cmp(y),
                        };
                    }
                }
            }
        }
    }
}

fn parse_ascii_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Execution phase reached during PhiLia093 boot orchestration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BootStage {
    /// Early firmware initialization, posture logging, and configuration loading.
    EarlyInit,
    /// Core Isolation evaluation (DMA lock, DRTM policy, and `.vdb` driver blocklist).
    CoreIsolation,
    /// Signed UEFI driver loading and controller reconnection.
    DriverLoad,
    /// Boot-pool resolution (FAT32 ESP or read-only OpenZFS pool/dataset/snapshot).
    PoolResolve,
    /// Boot entry selection, boot-counting update, and TPM2 measurement.
    EntrySelect,
    /// Final verified handoff to the target EFI binary or kernel.
    Handoff,
}

impl BootStage {
    /// Returns the static lowercase stage identifier suitable for structured logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EarlyInit => "early-init",
            Self::CoreIsolation => "core-isolation",
            Self::DriverLoad => "driver-load",
            Self::PoolResolve => "pool-resolve",
            Self::EntrySelect => "entry-select",
            Self::Handoff => "handoff",
        }
    }
}

impl fmt::Display for BootStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// UEFI Secure Boot posture reported to downstream kernels and diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SecureBootMode {
    /// Secure Boot is disabled.
    #[default]
    Disabled,
    /// Setup Mode (Platform Key not enrolled).
    Setup,
    /// Audit Mode (signature failures are logged, not enforced).
    Audit,
    /// User Mode (enforcing).
    UserEnforcing,
    /// Deployed Mode (enforcing).
    DeployedEnforcing,
}

impl SecureBootMode {
    /// Returns `true` when firmware actively enforces Secure Boot signatures.
    #[must_use]
    pub const fn is_enforcing(self) -> bool {
        matches!(self, Self::UserEnforcing | Self::DeployedEnforcing)
    }
}

/// Pre-boot DMA protection policy carried across the boot contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DmaPolicy {
    /// Do not request or enforce pre-boot DMA locking.
    #[default]
    Disabled,
    /// Engage DMA locking when supported; continue with explicit degradation otherwise.
    BestEffort,
    /// Refuse to boot unless pre-boot DMA locking is active.
    Required,
}

/// AMD SKINIT DRTM policy carried across the boot contract.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DrtmPolicy {
    /// Remain on static SRTM measured boot (PCR 0–15).
    #[default]
    Disabled,
    /// Engage SKINIT DRTM (PCR 17–19) when supported; degrade to static SRTM otherwise.
    BestEffort,
    /// Refuse to boot unless SKINIT DRTM and dynamic PCRs 17–19 are available.
    Required,
}

/// Storage backing kind resolved for the selected boot entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootPoolKind {
    /// Standard FAT32 EFI System Partition (Stage-1 or standalone boot).
    Fat32Esp,
    /// Read-only OpenZFS boot pool, dataset, or snapshot.
    ZfsBootPool,
}

/// Error returned when validating a [`BootHandoffContract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractError {
    /// Magic header does not match [`PHILIA_HANDOFF_MAGIC`].
    InvalidMagic,
    /// Schema version is unsupported (`0` or incompatible).
    UnsupportedSchema {
        /// Version supplied by the caller.
        found: u16,
    },
    /// Required DMA policy was requested without active DMA lock confirmation.
    DmaLockNotSatisfied,
    /// Required DRTM policy was requested without active DRTM confirmation.
    DrtmNotSatisfied,
    /// SKINIT SLB range is missing, misaligned, exceeds 64 KiB, or crosses 4 GiB.
    InvalidSlbRange,
    /// Required signed `.vdb` driver blocklist was not loaded and verified.
    DriverBlocklistNotLoaded,
    /// Contract claims a stage earlier than [`BootStage::Handoff`].
    IncompleteStage {
        /// Stage recorded in the contract.
        stage: BootStage,
    },
    /// Bootloader version is incompatible with [`PHILIA_VERSION`].
    IncompatibleVersion,
}

/// Validated metadata contract describing a PhiLia093 boot handoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootHandoffContract {
    /// Fixed magic header ([`PHILIA_HANDOFF_MAGIC`]).
    pub magic: [u8; 8],
    /// Schema version ([`PHILIA_HANDOFF_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Bootloader release version.
    pub version: PhiliaVersion,
    /// Boot stage reached at handoff time.
    pub stage: BootStage,
    /// Active UEFI Secure Boot mode.
    pub secure_boot: SecureBootMode,
    /// Requested pre-boot DMA protection policy.
    pub dma_policy: DmaPolicy,
    /// Whether pre-boot DMA locking is active.
    pub dma_locked: bool,
    /// Requested DRTM launch policy.
    pub drtm_policy: DrtmPolicy,
    /// Whether DRTM launch was engaged.
    pub drtm_active: bool,
    /// Storage backing kind for the selected boot artifact.
    pub boot_pool: BootPoolKind,
    /// Active TPM 2.0 PCR bank bitmask (`0` when absent).
    pub tpm2_pcr_banks: u32,
    /// Physical base address of the AMD SKINIT SLB (`0` when absent).
    pub slb_base_phys: u64,
    /// Size of the AMD SKINIT SLB in bytes (`0` when absent).
    pub slb_size_bytes: u32,
    /// Whether policy requires a verified signed `.vdb` driver blocklist.
    pub driver_blocklist_required: bool,
    /// Whether a verified signed `.vdb` driver blocklist was loaded.
    pub driver_blocklist_loaded: bool,
    /// Anti-rollback epoch of the loaded `.vdb` driver blocklist (`0` when unloaded).
    pub driver_blocklist_epoch: u32,
}

impl BootHandoffContract {
    /// Constructs a default handoff contract targeting `boot_pool` at [`BootStage::Handoff`].
    #[must_use]
    pub const fn new(boot_pool: BootPoolKind) -> Self {
        Self {
            magic: PHILIA_HANDOFF_MAGIC,
            schema_version: PHILIA_HANDOFF_SCHEMA_VERSION,
            version: PHILIA_VERSION,
            stage: BootStage::Handoff,
            secure_boot: SecureBootMode::Disabled,
            dma_policy: DmaPolicy::Disabled,
            dma_locked: false,
            drtm_policy: DrtmPolicy::Disabled,
            drtm_active: false,
            boot_pool,
            tpm2_pcr_banks: 0,
            slb_base_phys: 0,
            slb_size_bytes: 0,
            driver_blocklist_required: false,
            driver_blocklist_loaded: false,
            driver_blocklist_epoch: 0,
        }
    }

    /// Records verified `.vdb` driver blocklist policy and load status.
    pub const fn record_driver_blocklist(&mut self, required: bool, loaded_epoch: Option<u32>) {
        self.driver_blocklist_required = required;
        match loaded_epoch {
            Some(epoch) => {
                self.driver_blocklist_loaded = true;
                self.driver_blocklist_epoch = epoch;
            }
            None => {
                self.driver_blocklist_loaded = false;
                self.driver_blocklist_epoch = 0;
            }
        }
    }

    /// Validates and records an AMD SKINIT SLB physical address range.
    pub const fn record_slb(
        &mut self,
        base_phys: u64,
        size_bytes: u32,
    ) -> Result<(), ContractError> {
        if !validate_slb_range(base_phys, size_bytes) {
            return Err(ContractError::InvalidSlbRange);
        }
        self.slb_base_phys = base_phys;
        self.slb_size_bytes = size_bytes;
        Ok(())
    }

    /// Validates header integrity, version compatibility, stage completion, and
    /// fail-closed DMA/DRTM, SLB `< 4 GiB`, and `.vdb` driver blocklist invariants.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.magic != PHILIA_HANDOFF_MAGIC {
            return Err(ContractError::InvalidMagic);
        }
        if self.schema_version != PHILIA_HANDOFF_SCHEMA_VERSION {
            return Err(ContractError::UnsupportedSchema {
                found: self.schema_version,
            });
        }
        if !self.version.is_compatible_with(PHILIA_VERSION) {
            return Err(ContractError::IncompatibleVersion);
        }
        if self.stage != BootStage::Handoff {
            return Err(ContractError::IncompleteStage { stage: self.stage });
        }
        if self.dma_policy == DmaPolicy::Required && !self.dma_locked {
            return Err(ContractError::DmaLockNotSatisfied);
        }
        if self.drtm_policy == DrtmPolicy::Required && !self.drtm_active {
            return Err(ContractError::DrtmNotSatisfied);
        }
        let has_slb = self.slb_base_phys != 0 || self.slb_size_bytes != 0;
        if (self.drtm_active || has_slb)
            && !validate_slb_range(self.slb_base_phys, self.slb_size_bytes)
        {
            return Err(ContractError::InvalidSlbRange);
        }
        if self.driver_blocklist_required && !self.driver_blocklist_loaded {
            return Err(ContractError::DriverBlocklistNotLoaded);
        }
        Ok(())
    }

    /// Returns `true` when firmware TPM 2.0 reported at least one active PCR bank.
    #[must_use]
    pub const fn has_tpm2(&self) -> bool {
        self.tpm2_pcr_banks != 0
    }
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use alloc::string::ToString;

    #[test]
    fn version_display_and_semver_ordering() {
        assert_eq!(PHILIA_BOOT_NAME, "PhiLia093");
        assert_eq!(PHILIA_VERSION.to_string(), "0.1.0-alpha.1");
        assert!(PHILIA_VERSION.is_prerelease());

        let alpha2 = PhiliaVersion::new(0, 1, 0, Some("alpha.2"));
        let alpha10 = PhiliaVersion::new(0, 1, 0, Some("alpha.10"));
        let beta1 = PhiliaVersion::new(0, 1, 0, Some("beta.1"));
        let release = PhiliaVersion::new(0, 1, 0, None);
        let minor_bump = PhiliaVersion::new(0, 2, 0, None);
        let major_bump = PhiliaVersion::new(1, 0, 0, None);

        assert!(PHILIA_VERSION < alpha2);
        assert!(alpha2 < alpha10);
        assert!(alpha10 < beta1);
        assert!(beta1 < release);
        assert!(release < minor_bump);
        assert!(minor_bump < major_bump);

        assert!(PHILIA_VERSION.is_compatible_with(release));
        assert!(!PHILIA_VERSION.is_compatible_with(minor_bump));
        assert!(!PHILIA_VERSION.is_compatible_with(major_bump));
        assert!(major_bump.is_compatible_with(PhiliaVersion::new(1, 4, 2, None)));
    }

    #[test]
    fn prerelease_numeric_vs_alphanumeric_ordering() {
        let num = PhiliaVersion::new(1, 0, 0, Some("1"));
        let alpha = PhiliaVersion::new(1, 0, 0, Some("alpha"));
        let short = PhiliaVersion::new(1, 0, 0, Some("alpha"));
        let long = PhiliaVersion::new(1, 0, 0, Some("alpha.1"));

        assert!(num < alpha);
        assert!(short < long);
        assert_eq!(alpha.cmp(&short), Ordering::Equal);
    }

    #[test]
    fn boot_stage_ordering_and_labels() {
        let stages = [
            BootStage::EarlyInit,
            BootStage::CoreIsolation,
            BootStage::DriverLoad,
            BootStage::PoolResolve,
            BootStage::EntrySelect,
            BootStage::Handoff,
        ];
        for pair in stages.windows(2) {
            assert!(pair[0] < pair[1]);
        }
        assert_eq!(BootStage::CoreIsolation.to_string(), "core-isolation");
        assert_eq!(BootStage::Handoff.as_str(), "handoff");
    }

    #[test]
    fn secure_boot_mode_enforcement() {
        assert!(!SecureBootMode::Disabled.is_enforcing());
        assert!(!SecureBootMode::Setup.is_enforcing());
        assert!(!SecureBootMode::Audit.is_enforcing());
        assert!(SecureBootMode::UserEnforcing.is_enforcing());
        assert!(SecureBootMode::DeployedEnforcing.is_enforcing());
    }

    #[test]
    fn handoff_contract_validates_happy_path_and_fail_closed_policies() {
        let mut contract = BootHandoffContract::new(BootPoolKind::ZfsBootPool);
        contract.secure_boot = SecureBootMode::UserEnforcing;
        contract.tpm2_pcr_banks = 0x0000_000f;
        contract.dma_policy = DmaPolicy::BestEffort;
        contract.drtm_policy = DrtmPolicy::BestEffort;
        assert!(contract.has_tpm2());
        assert_eq!(contract.validate(), Ok(()));

        let mut bad_magic = contract;
        bad_magic.magic[0] = b'X';
        assert_eq!(bad_magic.validate(), Err(ContractError::InvalidMagic));

        let mut bad_schema = contract;
        bad_schema.schema_version = 99;
        assert_eq!(
            bad_schema.validate(),
            Err(ContractError::UnsupportedSchema { found: 99 })
        );

        let mut bad_version = contract;
        bad_version.version = PhiliaVersion::new(2, 0, 0, None);
        assert_eq!(
            bad_version.validate(),
            Err(ContractError::IncompatibleVersion)
        );

        let mut bad_stage = contract;
        bad_stage.stage = BootStage::DriverLoad;
        assert_eq!(
            bad_stage.validate(),
            Err(ContractError::IncompleteStage {
                stage: BootStage::DriverLoad
            })
        );

        let mut dma_req = contract;
        dma_req.dma_policy = DmaPolicy::Required;
        assert_eq!(dma_req.validate(), Err(ContractError::DmaLockNotSatisfied));
        dma_req.dma_locked = true;
        assert_eq!(dma_req.validate(), Ok(()));

        let mut drtm_req = dma_req;
        drtm_req.drtm_policy = DrtmPolicy::Required;
        assert_eq!(drtm_req.validate(), Err(ContractError::DrtmNotSatisfied));
        drtm_req.drtm_active = true;
        assert_eq!(drtm_req.validate(), Err(ContractError::InvalidSlbRange));
        assert_eq!(
            drtm_req.record_slb(0xFFFF_8000, SKINIT_MAX_SLB_BYTES),
            Err(ContractError::InvalidSlbRange)
        );
        assert_eq!(drtm_req.record_slb(0x0010_0000, 32 * 1024), Ok(()));
        assert_eq!(drtm_req.validate(), Ok(()));

        drtm_req.record_driver_blocklist(true, None);
        assert_eq!(
            drtm_req.validate(),
            Err(ContractError::DriverBlocklistNotLoaded)
        );
        drtm_req.record_driver_blocklist(true, Some(7));
        assert!(drtm_req.driver_blocklist_loaded);
        assert_eq!(drtm_req.driver_blocklist_epoch, 7);
        assert_eq!(drtm_req.validate(), Ok(()));
    }

    #[test]
    fn default_contract_uses_fat32_esp_without_tpm() {
        let contract = BootHandoffContract::new(BootPoolKind::Fat32Esp);
        assert!(!contract.has_tpm2());
        assert_eq!(contract.dma_policy, DmaPolicy::Disabled);
        assert_eq!(contract.drtm_policy, DrtmPolicy::Disabled);
        assert_eq!(contract.validate(), Ok(()));
    }

    #[test]
    fn slb_range_enforces_alignment_size_and_4gib_cap() {
        assert!(validate_slb_range(0x0010_0000, 1));
        assert!(validate_slb_range(0xFFFF_0000, SKINIT_MAX_SLB_BYTES));
        assert!(!validate_slb_range(0, 4096));
        assert!(!validate_slb_range(0x0010_0001, 4096));
        assert!(!validate_slb_range(0x0010_0000, 0));
        assert!(!validate_slb_range(0x0010_0000, SKINIT_MAX_SLB_BYTES + 1));
        assert!(!validate_slb_range(1u64 << 32, 4096));
        assert!(!validate_slb_range(u64::MAX - 0xFFF, SKINIT_MAX_SLB_BYTES));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_slb_range_under_4gib_and_aligned() {
        let base_phys: u64 = kani::any();
        let size_bytes: u32 = kani::any();
        if validate_slb_range(base_phys, size_bytes) {
            assert!(base_phys != 0);
            assert!(base_phys % SKINIT_SLB_ALIGNMENT == 0);
            assert!(size_bytes > 0 && size_bytes <= SKINIT_MAX_SLB_BYTES);
            let end = base_phys.checked_add(size_bytes as u64).unwrap();
            assert!(end <= SKINIT_MAX_SLB_END_PHYS);
        }
    }

    #[kani::proof]
    fn kani_handoff_contract_fail_closed_policies() {
        let dma_locked: bool = kani::any();
        let drtm_active: bool = kani::any();
        let vdb_loaded: bool = kani::any();
        let slb_base: u64 = kani::any();
        let slb_size: u32 = kani::any();

        let mut contract = BootHandoffContract::new(BootPoolKind::ZfsBootPool);
        contract.dma_policy = DmaPolicy::Required;
        contract.dma_locked = dma_locked;
        contract.drtm_policy = DrtmPolicy::Required;
        contract.drtm_active = drtm_active;
        contract.slb_base_phys = slb_base;
        contract.slb_size_bytes = slb_size;
        contract.driver_blocklist_required = true;
        contract.driver_blocklist_loaded = vdb_loaded;

        if contract.validate().is_ok() {
            assert!(dma_locked);
            assert!(drtm_active);
            assert!(vdb_loaded);
            assert!(validate_slb_range(slb_base, slb_size));
        }
    }
}
