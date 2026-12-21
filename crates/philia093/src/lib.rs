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
pub const PHILIA_VERSION: PhiliaVersion = PhiliaVersion::new(0, 1, 0, Some("alpha.2"));

/// Magic identifier tagging a serialized [`BootHandoffContract`] header (`"PL093HND"`).
pub const PHILIA_HANDOFF_MAGIC: [u8; 8] = *b"PL093HND";

/// Current schema version of [`BootHandoffContract`].
pub const PHILIA_HANDOFF_SCHEMA_VERSION: u16 = 1;

/// Canonical UUID string for the PhiLia093 UEFI Configuration Table entry.
pub const PHILIA_HANDOFF_GUID_STR: &str = "a393b963-0957-4bc2-a214-a0fd4489ebad";

/// UEFI mixed-endian byte representation (`EFI_GUID`) of [`PHILIA_HANDOFF_GUID_STR`].
pub const PHILIA_HANDOFF_GUID_BYTES: [u8; 16] = [
    0x63, 0xb9, 0x93, 0xa3, 0x57, 0x09, 0xc2, 0x4b, 0xa2, 0x14, 0xa0, 0xfd, 0x44, 0x89, 0xeb, 0xad,
];

/// Exact byte length of the serialized v1 [`BootHandoffContract`] wire table.
pub const PHILIA_HANDOFF_BINARY_LEN: usize = 64;

/// Wire flag bit indicating pre-boot DMA protection is actively locked.
pub const HANDOFF_FLAG_DMA_LOCKED: u8 = 0x01;
/// Wire flag bit indicating AMD SKINIT DRTM launch was engaged.
pub const HANDOFF_FLAG_DRTM_ACTIVE: u8 = 0x02;
/// Wire flag bit indicating policy requires a verified signed `.vdb` driver blocklist.
pub const HANDOFF_FLAG_DRIVER_BLOCKLIST_REQUIRED: u8 = 0x04;
/// Wire flag bit indicating a verified signed `.vdb` driver blocklist was loaded.
pub const HANDOFF_FLAG_DRIVER_BLOCKLIST_LOADED: u8 = 0x08;
/// Mask of all defined wire flag bits in v1 (bits `4..=7` must be zero).
pub const HANDOFF_FLAGS_KNOWN_MASK: u8 = 0x0f;

/// ACPI discovery bit indicating firmware advertised an AMD-Vi `IVRS` table.
pub const ACPI_FLAG_IVRS_PRESENT: u32 = 0x01;
/// ACPI discovery bit indicating firmware advertised an Intel VT-d `DMAR` table.
pub const ACPI_FLAG_DMAR_PRESENT: u32 = 0x02;
/// ACPI discovery bit indicating a valid ACPI RSDP was discovered.
pub const ACPI_FLAG_RSDP_FOUND: u32 = 0x04;
/// Mask of all defined ACPI discovery flag bits in v1 (bits `3..=31` must be zero).
pub const ACPI_FLAGS_KNOWN_MASK: u32 = 0x07;

/// Sanity upper bound on an ACPI RSDT/XSDT length (16 MiB).
pub const ACPI_MAX_SDT_LEN: usize = 16 * 1024 * 1024;

/// Sanity upper bound on the number of entries scanned in an ACPI RSDT/XSDT.
pub const ACPI_MAX_SDT_ENTRIES: usize = 4096;

/// Parsed ACPI root system descriptor table pointer from a validated RSDP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiRootTable {
    /// Physical address of `XSDT` (when `is_xsdt` is true) or `RSDT`.
    pub table_phys: u64,
    /// True when `table_phys` points to a 64-bit-entry `XSDT`; false for 32-bit `RSDT`.
    pub is_xsdt: bool,
}

/// Validates an ACPI byte checksum (wrapping byte sum equals `0`).
#[must_use]
pub const fn acpi_checksum_valid(bytes: &[u8]) -> bool {
    let mut sum = 0u8;
    let mut i = 0;
    while i < bytes.len() {
        sum = sum.wrapping_add(bytes[i]);
        i += 1;
    }
    sum == 0
}

/// Parses and validates an ACPI 1.0 (20-byte) RSDP header, returning `revision` and `rsdt_phys`.
#[must_use]
pub fn parse_acpi_rsdp_v1(rsdp_v1: &[u8]) -> Option<(u8, u32)> {
    if rsdp_v1.len() < 20 {
        return None;
    }
    let header = &rsdp_v1[..20];
    if &header[0..8] != b"RSD PTR " || !acpi_checksum_valid(header) {
        return None;
    }
    let rsdt = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    Some((header[15], rsdt))
}

/// Parses an ACPI 2.0+ RSDP extended length field (`36..=1024`).
#[must_use]
pub fn parse_acpi_rsdp_v2_length(rsdp_v2_hdr: &[u8]) -> Option<usize> {
    if rsdp_v2_hdr.len() < 36 {
        return None;
    }
    let len = u32::from_le_bytes([
        rsdp_v2_hdr[20],
        rsdp_v2_hdr[21],
        rsdp_v2_hdr[22],
        rsdp_v2_hdr[23],
    ]) as usize;
    if (36..=1024).contains(&len) {
        Some(len)
    } else {
        None
    }
}

/// Validates a full ACPI 2.0+ RSDP buffer and resolves the preferred `XSDT`/`RSDT` pointer.
#[must_use]
pub fn parse_acpi_rsdp_v2(full_rsdp: &[u8], fallback_rsdt: u32) -> Option<AcpiRootTable> {
    if full_rsdp.len() < 36 || !acpi_checksum_valid(full_rsdp) {
        return None;
    }
    let xsdt = u64::from_le_bytes([
        full_rsdp[24],
        full_rsdp[25],
        full_rsdp[26],
        full_rsdp[27],
        full_rsdp[28],
        full_rsdp[29],
        full_rsdp[30],
        full_rsdp[31],
    ]);
    if xsdt != 0 {
        Some(AcpiRootTable {
            table_phys: xsdt,
            is_xsdt: true,
        })
    } else if fallback_rsdt != 0 {
        Some(AcpiRootTable {
            table_phys: fallback_rsdt as u64,
            is_xsdt: false,
        })
    } else {
        None
    }
}

/// Validates an ACPI `RSDT`/`XSDT` 36-byte header and returns its bounded total length.
#[must_use]
pub fn parse_acpi_sdt_header(hdr: &[u8], is_xsdt: bool) -> Option<usize> {
    if hdr.len() < 36 {
        return None;
    }
    let expected = if is_xsdt { b"XSDT" } else { b"RSDT" };
    if &hdr[0..4] != expected {
        return None;
    }
    let len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if (36..=ACPI_MAX_SDT_LEN).contains(&len) {
        Some(len)
    } else {
        None
    }
}

/// Reads the `idx`-th table pointer from a validated `RSDT`/`XSDT` entry payload slice.
#[must_use]
pub fn read_acpi_sdt_entry(entries: &[u8], is_xsdt: bool, idx: usize) -> Option<u64> {
    let entry_size = if is_xsdt { 8 } else { 4 };
    let off = idx.checked_mul(entry_size)?;
    let end = off.checked_add(entry_size)?;
    if end > entries.len() || idx >= ACPI_MAX_SDT_ENTRIES {
        return None;
    }
    let ptr = if is_xsdt {
        u64::from_le_bytes([
            entries[off],
            entries[off + 1],
            entries[off + 2],
            entries[off + 3],
            entries[off + 4],
            entries[off + 5],
            entries[off + 6],
            entries[off + 7],
        ])
    } else {
        u32::from_le_bytes([
            entries[off],
            entries[off + 1],
            entries[off + 2],
            entries[off + 3],
        ]) as u64
    };
    (ptr != 0).then_some(ptr)
}

/// Classifies an ACPI table's 36-byte header into `ACPI_FLAG_IVRS_PRESENT` /
/// `ACPI_FLAG_DMAR_PRESENT` (or `0` for unrelated/invalid headers).
#[must_use]
pub fn classify_acpi_dma_signature(hdr: &[u8]) -> u32 {
    if hdr.len() < 36 {
        return 0;
    }
    let tbl_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if tbl_len < 36 {
        return 0;
    }
    match &hdr[0..4] {
        b"IVRS" => ACPI_FLAG_IVRS_PRESENT,
        b"DMAR" => ACPI_FLAG_DMAR_PRESENT,
        _ => 0,
    }
}

/// Computes the IEEE 802.3 CRC-32 checksum (reflected polynomial `0xEDB8_8320`).
#[must_use]
pub const fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Fixed 64-byte little-endian `#[repr(C)]` wire layout for v1 EFI Configuration Table handoff.
///
/// Pre-release version tags (`PhiliaVersion::pre`) are not encoded in the fixed v1 header and
/// decode as `None`. All reserved fields and unused flag bits must be zero.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawBootHandoffV1 {
    /// Magic header ([`PHILIA_HANDOFF_MAGIC`]).
    pub magic: [u8; 8],
    /// Schema version ([`PHILIA_HANDOFF_SCHEMA_VERSION`]).
    pub schema_version: u16,
    /// Total serialized byte length ([`PHILIA_HANDOFF_BINARY_LEN`]).
    pub table_len: u16,
    /// Bootloader major version.
    pub version_major: u16,
    /// Bootloader minor version.
    pub version_minor: u16,
    /// Bootloader patch version.
    pub version_patch: u16,
    /// Encoded [`BootStage`] discriminant.
    pub stage: u8,
    /// Encoded [`SecureBootMode`] discriminant.
    pub secure_boot: u8,
    /// Encoded [`DmaPolicy`] discriminant.
    pub dma_policy: u8,
    /// Encoded [`DrtmPolicy`] discriminant.
    pub drtm_policy: u8,
    /// Encoded [`BootPoolKind`] discriminant.
    pub boot_pool: u8,
    /// Boolean posture bitmask (`HANDOFF_FLAG_*`).
    pub flags: u8,
    /// Active TPM 2.0 PCR bank bitmask.
    pub tpm2_pcr_banks: u32,
    /// Loaded `.vdb` driver blocklist anti-rollback epoch.
    pub driver_blocklist_epoch: u32,
    /// Physical base address of the AMD SKINIT SLB.
    pub slb_base_phys: u64,
    /// Size of the AMD SKINIT SLB in bytes.
    pub slb_size_bytes: u32,
    /// ACPI table presence bitmask (`ACPI_FLAG_*`).
    pub acpi_table_flags: u32,
    /// Reserved (must be zero).
    pub reserved0: u32,
    /// Reserved (must be zero).
    pub reserved1: u32,
    /// Reserved (must be zero).
    pub reserved2: u32,
    /// IEEE 802.3 CRC-32 over bytes `[0..60]`.
    pub crc32: u32,
}

const _: () = assert!(core::mem::size_of::<RawBootHandoffV1>() == PHILIA_HANDOFF_BINARY_LEN);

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
    /// Serialized buffer length does not equal [`PHILIA_HANDOFF_BINARY_LEN`].
    InvalidLength {
        /// Byte length supplied by the caller.
        found: usize,
    },
    /// CRC-32 checksum over bytes `[0..60]` did not match the stored trailer.
    InvalidChecksum {
        /// Recomputed IEEE 802.3 CRC-32.
        expected: u32,
        /// Checksum read from bytes `[60..64]`.
        found: u32,
    },
    /// Reserved fields or undefined flag bits were non-zero.
    InvalidReservedBits,
    /// An encoded enum discriminant is not valid in schema version 1.
    InvalidEnumDiscriminant,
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
    /// Observed ACPI table presence bitmask (`ACPI_FLAG_*`).
    ///
    /// Presence of `IVRS` or `DMAR` only indicates firmware advertised an IOMMU table; it does
    /// not prove pre-boot DMA protection is locked.
    pub acpi_table_flags: u32,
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
            acpi_table_flags: 0,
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
        if self.acpi_table_flags & !ACPI_FLAGS_KNOWN_MASK != 0 {
            return Err(ContractError::InvalidReservedBits);
        }
        Ok(())
    }

    /// Validates this contract and serializes it into the canonical 64-byte little-endian v1
    /// wire format with a trailing IEEE 802.3 CRC-32 checksum.
    pub fn to_bytes(&self) -> Result<[u8; PHILIA_HANDOFF_BINARY_LEN], ContractError> {
        self.validate()?;

        let mut buf = [0u8; PHILIA_HANDOFF_BINARY_LEN];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..10].copy_from_slice(&self.schema_version.to_le_bytes());
        buf[10..12].copy_from_slice(&(PHILIA_HANDOFF_BINARY_LEN as u16).to_le_bytes());
        buf[12..14].copy_from_slice(&self.version.major.to_le_bytes());
        buf[14..16].copy_from_slice(&self.version.minor.to_le_bytes());
        buf[16..18].copy_from_slice(&self.version.patch.to_le_bytes());
        buf[18] = match self.stage {
            BootStage::EarlyInit => 0,
            BootStage::CoreIsolation => 1,
            BootStage::DriverLoad => 2,
            BootStage::PoolResolve => 3,
            BootStage::EntrySelect => 4,
            BootStage::Handoff => 5,
        };
        buf[19] = match self.secure_boot {
            SecureBootMode::Disabled => 0,
            SecureBootMode::Setup => 1,
            SecureBootMode::Audit => 2,
            SecureBootMode::UserEnforcing => 3,
            SecureBootMode::DeployedEnforcing => 4,
        };
        buf[20] = match self.dma_policy {
            DmaPolicy::Disabled => 0,
            DmaPolicy::BestEffort => 1,
            DmaPolicy::Required => 2,
        };
        buf[21] = match self.drtm_policy {
            DrtmPolicy::Disabled => 0,
            DrtmPolicy::BestEffort => 1,
            DrtmPolicy::Required => 2,
        };
        buf[22] = match self.boot_pool {
            BootPoolKind::Fat32Esp => 0,
            BootPoolKind::ZfsBootPool => 1,
        };
        let mut flags = 0u8;
        if self.dma_locked {
            flags |= HANDOFF_FLAG_DMA_LOCKED;
        }
        if self.drtm_active {
            flags |= HANDOFF_FLAG_DRTM_ACTIVE;
        }
        if self.driver_blocklist_required {
            flags |= HANDOFF_FLAG_DRIVER_BLOCKLIST_REQUIRED;
        }
        if self.driver_blocklist_loaded {
            flags |= HANDOFF_FLAG_DRIVER_BLOCKLIST_LOADED;
        }
        buf[23] = flags;
        buf[24..28].copy_from_slice(&self.tpm2_pcr_banks.to_le_bytes());
        buf[28..32].copy_from_slice(&self.driver_blocklist_epoch.to_le_bytes());
        buf[32..40].copy_from_slice(&self.slb_base_phys.to_le_bytes());
        buf[40..44].copy_from_slice(&self.slb_size_bytes.to_le_bytes());
        buf[44..48].copy_from_slice(&self.acpi_table_flags.to_le_bytes());
        // Bytes 48..60 are reserved and remain zero.
        let crc = crc32_ieee(&buf[0..60]);
        buf[60..64].copy_from_slice(&crc.to_le_bytes());
        Ok(buf)
    }

    /// Parses and fail-closed validates a 64-byte little-endian v1 wire table.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ContractError> {
        if bytes.len() != PHILIA_HANDOFF_BINARY_LEN {
            return Err(ContractError::InvalidLength { found: bytes.len() });
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&bytes[0..8]);
        if magic != PHILIA_HANDOFF_MAGIC {
            return Err(ContractError::InvalidMagic);
        }
        let schema_version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if schema_version != PHILIA_HANDOFF_SCHEMA_VERSION {
            return Err(ContractError::UnsupportedSchema {
                found: schema_version,
            });
        }
        let table_len = u16::from_le_bytes([bytes[10], bytes[11]]);
        if usize::from(table_len) != PHILIA_HANDOFF_BINARY_LEN {
            return Err(ContractError::InvalidLength {
                found: usize::from(table_len),
            });
        }
        let expected_crc = crc32_ieee(&bytes[0..60]);
        let found_crc = u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]);
        if expected_crc != found_crc {
            return Err(ContractError::InvalidChecksum {
                expected: expected_crc,
                found: found_crc,
            });
        }

        let flags = bytes[23];
        if flags & !HANDOFF_FLAGS_KNOWN_MASK != 0 {
            return Err(ContractError::InvalidReservedBits);
        }
        let acpi_table_flags = u32::from_le_bytes([bytes[44], bytes[45], bytes[46], bytes[47]]);
        if acpi_table_flags & !ACPI_FLAGS_KNOWN_MASK != 0 {
            return Err(ContractError::InvalidReservedBits);
        }
        if bytes[48..60].iter().any(|&b| b != 0) {
            return Err(ContractError::InvalidReservedBits);
        }

        let stage = match bytes[18] {
            0 => BootStage::EarlyInit,
            1 => BootStage::CoreIsolation,
            2 => BootStage::DriverLoad,
            3 => BootStage::PoolResolve,
            4 => BootStage::EntrySelect,
            5 => BootStage::Handoff,
            _ => return Err(ContractError::InvalidEnumDiscriminant),
        };
        let secure_boot = match bytes[19] {
            0 => SecureBootMode::Disabled,
            1 => SecureBootMode::Setup,
            2 => SecureBootMode::Audit,
            3 => SecureBootMode::UserEnforcing,
            4 => SecureBootMode::DeployedEnforcing,
            _ => return Err(ContractError::InvalidEnumDiscriminant),
        };
        let dma_policy = match bytes[20] {
            0 => DmaPolicy::Disabled,
            1 => DmaPolicy::BestEffort,
            2 => DmaPolicy::Required,
            _ => return Err(ContractError::InvalidEnumDiscriminant),
        };
        let drtm_policy = match bytes[21] {
            0 => DrtmPolicy::Disabled,
            1 => DrtmPolicy::BestEffort,
            2 => DrtmPolicy::Required,
            _ => return Err(ContractError::InvalidEnumDiscriminant),
        };
        let boot_pool = match bytes[22] {
            0 => BootPoolKind::Fat32Esp,
            1 => BootPoolKind::ZfsBootPool,
            _ => return Err(ContractError::InvalidEnumDiscriminant),
        };

        let contract = Self {
            magic,
            schema_version,
            version: PhiliaVersion::new(
                u16::from_le_bytes([bytes[12], bytes[13]]),
                u16::from_le_bytes([bytes[14], bytes[15]]),
                u16::from_le_bytes([bytes[16], bytes[17]]),
                None,
            ),
            stage,
            secure_boot,
            dma_policy,
            dma_locked: (flags & HANDOFF_FLAG_DMA_LOCKED) != 0,
            drtm_policy,
            drtm_active: (flags & HANDOFF_FLAG_DRTM_ACTIVE) != 0,
            boot_pool,
            tpm2_pcr_banks: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            slb_base_phys: u64::from_le_bytes([
                bytes[32], bytes[33], bytes[34], bytes[35], bytes[36], bytes[37], bytes[38],
                bytes[39],
            ]),
            slb_size_bytes: u32::from_le_bytes([bytes[40], bytes[41], bytes[42], bytes[43]]),
            driver_blocklist_required: (flags & HANDOFF_FLAG_DRIVER_BLOCKLIST_REQUIRED) != 0,
            driver_blocklist_loaded: (flags & HANDOFF_FLAG_DRIVER_BLOCKLIST_LOADED) != 0,
            driver_blocklist_epoch: u32::from_le_bytes([
                bytes[28], bytes[29], bytes[30], bytes[31],
            ]),
            acpi_table_flags,
        };
        contract.validate()?;
        Ok(contract)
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
        assert_eq!(PHILIA_VERSION.to_string(), "0.1.0-alpha.2");
        assert!(PHILIA_VERSION.is_prerelease());

        let alpha1 = PhiliaVersion::new(0, 1, 0, Some("alpha.1"));
        let alpha3 = PhiliaVersion::new(0, 1, 0, Some("alpha.3"));
        let alpha10 = PhiliaVersion::new(0, 1, 0, Some("alpha.10"));
        let beta1 = PhiliaVersion::new(0, 1, 0, Some("beta.1"));
        let release = PhiliaVersion::new(0, 1, 0, None);
        let minor_bump = PhiliaVersion::new(0, 2, 0, None);
        let major_bump = PhiliaVersion::new(1, 0, 0, None);

        assert!(alpha1 < PHILIA_VERSION);
        assert!(PHILIA_VERSION < alpha3);
        assert!(alpha3 < alpha10);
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

    #[test]
    fn crc32_ieee_matches_standard_vector() {
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn acpi_dma_helpers_parse_valid_and_reject_corrupt_tables() {
        let mut rsdp = [0u8; 36];
        rsdp[0..8].copy_from_slice(b"RSD PTR ");
        rsdp[15] = 2;
        rsdp[16..20].copy_from_slice(&0x1000u32.to_le_bytes());
        rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
        rsdp[24..32].copy_from_slice(&0x2000_0000u64.to_le_bytes());
        let sum1: u8 = rsdp[..20].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        rsdp[8] = 0u8.wrapping_sub(sum1);
        let sum2: u8 = rsdp.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        rsdp[32] = 0u8.wrapping_sub(sum2);

        let (rev, rsdt) = parse_acpi_rsdp_v1(&rsdp[..20]).unwrap();
        assert_eq!((rev, rsdt), (2, 0x1000));
        assert_eq!(parse_acpi_rsdp_v2_length(&rsdp), Some(36));
        assert_eq!(
            parse_acpi_rsdp_v2(&rsdp, rsdt),
            Some(AcpiRootTable {
                table_phys: 0x2000_0000,
                is_xsdt: true,
            })
        );
        rsdp[3] ^= 1;
        assert_eq!(parse_acpi_rsdp_v1(&rsdp[..20]), None);

        let mut xsdt = [0u8; 52];
        xsdt[0..4].copy_from_slice(b"XSDT");
        xsdt[4..8].copy_from_slice(&52u32.to_le_bytes());
        xsdt[36..44].copy_from_slice(&0x3000u64.to_le_bytes());
        xsdt[44..52].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(parse_acpi_sdt_header(&xsdt[..36], true), Some(52));
        assert_eq!(parse_acpi_sdt_header(&xsdt[..36], false), None);
        assert_eq!(read_acpi_sdt_entry(&xsdt[36..], true, 0), Some(0x3000));
        assert_eq!(read_acpi_sdt_entry(&xsdt[36..], true, 1), None);

        let mut ivrs = [0u8; 36];
        ivrs[0..4].copy_from_slice(b"IVRS");
        ivrs[4..8].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(classify_acpi_dma_signature(&ivrs), ACPI_FLAG_IVRS_PRESENT);
        ivrs[0..4].copy_from_slice(b"DMAR");
        assert_eq!(classify_acpi_dma_signature(&ivrs), ACPI_FLAG_DMAR_PRESENT);
        ivrs[0..4].copy_from_slice(b"FACP");
        assert_eq!(classify_acpi_dma_signature(&ivrs), 0);
        ivrs[4..8].copy_from_slice(&12u32.to_le_bytes());
        assert_eq!(classify_acpi_dma_signature(&ivrs), 0);
    }

    #[test]
    fn wire_roundtrip_and_rejection_checks() {
        let mut contract = BootHandoffContract::new(BootPoolKind::ZfsBootPool);
        contract.secure_boot = SecureBootMode::UserEnforcing;
        contract.dma_policy = DmaPolicy::Required;
        contract.dma_locked = true;
        contract.drtm_policy = DrtmPolicy::Required;
        contract.drtm_active = true;
        contract.tpm2_pcr_banks = 0x0000_0007;
        contract.record_slb(0x0020_0000, 64 * 1024).unwrap();
        contract.record_driver_blocklist(true, Some(3));
        contract.acpi_table_flags = ACPI_FLAG_RSDP_FOUND | ACPI_FLAG_IVRS_PRESENT;

        let wire = contract.to_bytes().unwrap();
        assert_eq!(wire.len(), PHILIA_HANDOFF_BINARY_LEN);
        assert_eq!(&wire[0..8], &PHILIA_HANDOFF_MAGIC);
        let decoded = BootHandoffContract::from_bytes(&wire).unwrap();
        let mut expected = contract;
        expected.version.pre = None;
        assert_eq!(decoded, expected);

        assert_eq!(
            BootHandoffContract::from_bytes(&wire[..63]),
            Err(ContractError::InvalidLength { found: 63 })
        );

        let mut bad_crc = wire;
        bad_crc[24] ^= 0x01;
        assert!(matches!(
            BootHandoffContract::from_bytes(&bad_crc),
            Err(ContractError::InvalidChecksum { .. })
        ));

        let mut bad_reserved = wire;
        bad_reserved[50] = 0x01;
        let crc = crc32_ieee(&bad_reserved[0..60]);
        bad_reserved[60..64].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            BootHandoffContract::from_bytes(&bad_reserved),
            Err(ContractError::InvalidReservedBits)
        );

        let mut bad_flag = wire;
        bad_flag[23] |= 0x80;
        let crc = crc32_ieee(&bad_flag[0..60]);
        bad_flag[60..64].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            BootHandoffContract::from_bytes(&bad_flag),
            Err(ContractError::InvalidReservedBits)
        );

        let mut bad_acpi = wire;
        bad_acpi[44..48].copy_from_slice(&0x0000_0008u32.to_le_bytes());
        let crc = crc32_ieee(&bad_acpi[0..60]);
        bad_acpi[60..64].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            BootHandoffContract::from_bytes(&bad_acpi),
            Err(ContractError::InvalidReservedBits)
        );

        let mut bad_enum = wire;
        bad_enum[19] = 9;
        let crc = crc32_ieee(&bad_enum[0..60]);
        bad_enum[60..64].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            BootHandoffContract::from_bytes(&bad_enum),
            Err(ContractError::InvalidEnumDiscriminant)
        );

        let mut bad_len = wire;
        bad_len[10..12].copy_from_slice(&32u16.to_le_bytes());
        assert_eq!(
            BootHandoffContract::from_bytes(&bad_len),
            Err(ContractError::InvalidLength { found: 32 })
        );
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

    #[kani::proof]
    fn kani_wire_roundtrip_preserves_security_posture() {
        let secure_boot_idx: u8 = kani::any();
        let boot_pool_idx: u8 = kani::any();
        let dma_locked: bool = kani::any();
        let acpi_table_flags: u32 = kani::any();
        let epoch: u32 = kani::any();

        let mut contract = BootHandoffContract::new(if boot_pool_idx & 1 == 0 {
            BootPoolKind::Fat32Esp
        } else {
            BootPoolKind::ZfsBootPool
        });
        contract.secure_boot = match secure_boot_idx % 5 {
            0 => SecureBootMode::Disabled,
            1 => SecureBootMode::Setup,
            2 => SecureBootMode::Audit,
            3 => SecureBootMode::UserEnforcing,
            _ => SecureBootMode::DeployedEnforcing,
        };
        contract.dma_policy = DmaPolicy::BestEffort;
        contract.dma_locked = dma_locked;
        contract.acpi_table_flags = acpi_table_flags;
        contract.record_driver_blocklist(false, Some(epoch));

        if let Ok(wire) = contract.to_bytes() {
            assert_eq!(wire[48..60], [0u8; 12]);
            assert_eq!(wire[23] & !HANDOFF_FLAGS_KNOWN_MASK, 0);
            assert_eq!(acpi_table_flags & !ACPI_FLAGS_KNOWN_MASK, 0);
            let decoded = BootHandoffContract::from_bytes(&wire).unwrap();
            assert_eq!(decoded.dma_locked, dma_locked);
            assert_eq!(decoded.acpi_table_flags, acpi_table_flags);
            assert_eq!(decoded.driver_blocklist_epoch, epoch);
            assert_eq!(decoded.secure_boot, contract.secure_boot);
            assert_eq!(decoded.boot_pool, contract.boot_pool);
        } else {
            assert!(acpi_table_flags & !ACPI_FLAGS_KNOWN_MASK != 0);
        }
    }
}
