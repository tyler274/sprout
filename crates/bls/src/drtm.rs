//! Pre-boot DMA-lock policy, AMD SKINIT DRTM capability state machine, and PCR 17–19 metadata.
//!
//! Pure-safe `#![no_std]` policy evaluator supporting fail-closed `Required` mode
//! and graceful `BestEffort` degradation when hardware IOMMU/DRTM is absent.

/// TPM 2.0 dynamic PCR 17: DRTM Secure Loader Block (SLB) measurement.
pub const PCR_DRTM_EVENT_LOG: u8 = 17;
/// TPM 2.0 dynamic PCR 18: DRTM launched kernel/VMM and policy measurement.
pub const PCR_DRTM_KERNEL: u8 = 18;
/// TPM 2.0 dynamic PCR 19: DRTM OS configuration/initrd/cmdline measurement.
pub const PCR_DRTM_CONFIG: u8 = 19;
/// Bitmask covering dynamic TPM 2.0 PCRs 17, 18, and 19.
pub const DRTM_PCR_MASK: u32 =
    (1u32 << PCR_DRTM_EVENT_LOG) | (1u32 << PCR_DRTM_KERNEL) | (1u32 << PCR_DRTM_CONFIG);

/// AMD SKINIT architectural maximum Secure Loader Block (SLB) size (64 KiB).
pub const SKINIT_MAX_SLB_BYTES: u32 = 64 * 1024;
/// Required physical alignment of the AMD SKINIT SLB base address (64 KiB).
pub const SKINIT_SLB_ALIGNMENT: u64 = 64 * 1024;
/// Exclusive upper bound for an AMD SKINIT SLB physical address (4 GiB).
///
/// Per AMD64 APM Vol 2 §15.27, `SKINIT` passes the 64 KiB-aligned SLB base
/// physical address in 32-bit `EAX`, so the entire SLB must reside below 4 GiB.
pub const SKINIT_MAX_SLB_END_PHYS: u64 = 1u64 << 32;

/// Policy controlling pre-boot DMA protection (IOMMU / firmware DMA lock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaLockPolicy {
    /// Do not request or enforce pre-boot DMA locking.
    Disabled,
    /// Enable DMA lock when supported; degrade explicitly otherwise.
    BestEffort,
    /// Refuse to boot unless pre-boot DMA locking is active.
    Required,
}

/// Policy controlling AMD SKINIT Dynamic Root of Trust for Measurement (DRTM).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmPolicy {
    /// Stay on static SRTM boot path (PCR 0–15).
    Disabled,
    /// Use SKINIT DRTM (PCR 17–19) when supported; degrade gracefully to static SRTM otherwise.
    BestEffort,
    /// Refuse to boot unless SKINIT DRTM and TPM2 PCRs 17–19 are available and SLB validates.
    Required,
}

/// Observed platform hardware capabilities relevant to pre-boot DMA lock and DRTM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareCapabilities {
    /// Platform exposes IOMMU DMA remapping tables (e.g. AMD-Vi IVRS / Intel DMAR).
    pub iommu_dma_remap: bool,
    /// Firmware/bootloader can assert pre-boot DMA lock prior to untrusted device access.
    pub preboot_dma_lock: bool,
    /// CPU advertises AMD SKINIT / SVM dynamic launch capability.
    pub amd_skinit: bool,
    /// Active TPM 2.0 device is present.
    pub tpm2_present: bool,
    /// TPM 2.0 exposes writable dynamic launch PCRs 17–19.
    pub tpm2_drtm_pcrs_available: bool,
}

/// Resulting pre-boot DMA-lock state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaLockState {
    /// Pre-boot DMA locking is enforced.
    Locked,
    /// Policy was `BestEffort` and hardware lacked DMA-lock support.
    UnprotectedDegraded,
    /// Disabled by policy.
    DisabledByPolicy,
    /// Policy was `Required` and DMA lock was unavailable (blocks boot).
    Refused,
}

/// Reason SKINIT DRTM could not be engaged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmUnavailableReason {
    /// CPU does not support AMD SKINIT.
    NoSkinitSupport,
    /// No TPM 2.0 device is present.
    NoTpm2,
    /// TPM 2.0 does not expose dynamic PCRs 17–19.
    NoDrtmPcrs,
    /// Secure Loader Block metadata is missing, misaligned, or exceeds 64 KiB.
    InvalidSlb,
}

/// Resulting DRTM launch state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrtmState {
    /// Ready to invoke `SKINIT` with dynamic PCRs enabled.
    Ready {
        /// Active dynamic PCR bitmask ([`DRTM_PCR_MASK`]).
        pcr_mask: u32,
    },
    /// Policy was `BestEffort`; continuing on static SRTM boot path.
    DegradedToStatic {
        /// Why dynamic launch was skipped.
        reason: DrtmUnavailableReason,
    },
    /// Disabled by policy.
    DisabledByPolicy,
    /// Policy was `Required` and DRTM could not be engaged (blocks boot).
    Refused {
        /// Why dynamic launch was refused.
        reason: DrtmUnavailableReason,
    },
}

/// Validated metadata for an AMD SKINIT Secure Loader Block (SLB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlbMetadata {
    /// Physical base address of the SLB (must be 64 KiB aligned).
    pub base_phys: u64,
    /// SLB image length in bytes (`1..=65536`).
    pub size_bytes: u32,
}

impl SlbMetadata {
    /// Validates SLB alignment, non-zero bounded size, overflow-free end, and 32-bit `EAX`
    /// (`< 4 GiB`) architectural addressability per AMD64 APM Vol 2 §15.27.
    pub fn validate(&self) -> bool {
        if self.size_bytes == 0 || self.size_bytes > SKINIT_MAX_SLB_BYTES {
            return false;
        }
        if self.base_phys == 0 || !self.base_phys.is_multiple_of(SKINIT_SLB_ALIGNMENT) {
            return false;
        }
        match self.base_phys.checked_add(u64::from(self.size_bytes)) {
            Some(end) => end <= SKINIT_MAX_SLB_END_PHYS,
            None => false,
        }
    }
}

/// Metadata record for a TPM 2.0 dynamic PCR (17–19) measurement event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrtmMeasurement {
    /// Target dynamic PCR index (must be in `17..=19`).
    pub pcr_index: u8,
    /// SHA-256 measurement digest.
    pub digest: [u8; 32],
    /// Static descriptive label recorded in the TCG2 event log.
    pub event_label: &'static str,
}

impl DrtmMeasurement {
    /// Constructs a DRTM measurement record if `pcr_index` is in `17..=19`.
    pub const fn new(pcr_index: u8, digest: [u8; 32], event_label: &'static str) -> Option<Self> {
        if pcr_index < PCR_DRTM_EVENT_LOG || pcr_index > PCR_DRTM_CONFIG {
            return None;
        }
        Some(Self {
            pcr_index,
            digest,
            event_label,
        })
    }

    /// Returns the single-bit TPM2 PCR mask for this measurement.
    pub const fn pcr_bit(&self) -> u32 {
        1u32 << self.pcr_index
    }
}

/// Combined outcome of evaluating pre-boot DMA lock and AMD SKINIT DRTM policies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityLaunchPlan {
    /// DMA-lock decision.
    pub dma_state: DmaLockState,
    /// DRTM decision.
    pub drtm_state: DrtmState,
    /// Whether boot is permitted to continue under the requested policies.
    pub should_boot: bool,
    /// Active dynamic PCR mask (`0` when DRTM is not engaged).
    pub drtm_pcr_mask: u32,
}

/// Evaluates DMA-lock and DRTM launch readiness deterministically and fail-closed.
pub fn evaluate_security_plan(
    dma_policy: DmaLockPolicy,
    drtm_policy: DrtmPolicy,
    caps: HardwareCapabilities,
    slb: Option<SlbMetadata>,
) -> SecurityLaunchPlan {
    let dma_supported = caps.iommu_dma_remap && caps.preboot_dma_lock;
    let dma_state = match dma_policy {
        DmaLockPolicy::Disabled => DmaLockState::DisabledByPolicy,
        DmaLockPolicy::BestEffort => {
            if dma_supported {
                DmaLockState::Locked
            } else {
                DmaLockState::UnprotectedDegraded
            }
        }
        DmaLockPolicy::Required => {
            if dma_supported {
                DmaLockState::Locked
            } else {
                DmaLockState::Refused
            }
        }
    };

    let drtm_unavailable = if !caps.amd_skinit {
        Some(DrtmUnavailableReason::NoSkinitSupport)
    } else if !caps.tpm2_present {
        Some(DrtmUnavailableReason::NoTpm2)
    } else if !caps.tpm2_drtm_pcrs_available {
        Some(DrtmUnavailableReason::NoDrtmPcrs)
    } else if !slb.is_some_and(|s| s.validate()) {
        Some(DrtmUnavailableReason::InvalidSlb)
    } else {
        None
    };

    let (drtm_state, drtm_pcr_mask) = match drtm_policy {
        DrtmPolicy::Disabled => (DrtmState::DisabledByPolicy, 0),
        DrtmPolicy::BestEffort => match drtm_unavailable {
            None => (
                DrtmState::Ready {
                    pcr_mask: DRTM_PCR_MASK,
                },
                DRTM_PCR_MASK,
            ),
            Some(reason) => (DrtmState::DegradedToStatic { reason }, 0),
        },
        DrtmPolicy::Required => match drtm_unavailable {
            None => (
                DrtmState::Ready {
                    pcr_mask: DRTM_PCR_MASK,
                },
                DRTM_PCR_MASK,
            ),
            Some(reason) => (DrtmState::Refused { reason }, 0),
        },
    };

    let should_boot =
        dma_state != DmaLockState::Refused && !matches!(drtm_state, DrtmState::Refused { .. });

    SecurityLaunchPlan {
        dma_state,
        drtm_state,
        should_boot,
        drtm_pcr_mask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_CAPS: HardwareCapabilities = HardwareCapabilities {
        iommu_dma_remap: true,
        preboot_dma_lock: true,
        amd_skinit: true,
        tpm2_present: true,
        tpm2_drtm_pcrs_available: true,
    };

    const VALID_SLB: SlbMetadata = SlbMetadata {
        base_phys: 0x0010_0000,
        size_bytes: 32 * 1024,
    };

    #[test]
    fn required_policies_succeed_with_full_hardware() {
        let plan = evaluate_security_plan(
            DmaLockPolicy::Required,
            DrtmPolicy::Required,
            FULL_CAPS,
            Some(VALID_SLB),
        );
        assert!(plan.should_boot);
        assert_eq!(plan.dma_state, DmaLockState::Locked);
        assert_eq!(
            plan.drtm_state,
            DrtmState::Ready {
                pcr_mask: DRTM_PCR_MASK
            }
        );
        assert_eq!(plan.drtm_pcr_mask, DRTM_PCR_MASK);
    }

    #[test]
    fn best_effort_degrades_gracefully_without_hardware() {
        let no_hw = HardwareCapabilities {
            iommu_dma_remap: false,
            preboot_dma_lock: false,
            amd_skinit: false,
            tpm2_present: false,
            tpm2_drtm_pcrs_available: false,
        };
        let plan = evaluate_security_plan(
            DmaLockPolicy::BestEffort,
            DrtmPolicy::BestEffort,
            no_hw,
            None,
        );
        assert!(plan.should_boot);
        assert_eq!(plan.dma_state, DmaLockState::UnprotectedDegraded);
        assert_eq!(
            plan.drtm_state,
            DrtmState::DegradedToStatic {
                reason: DrtmUnavailableReason::NoSkinitSupport
            }
        );
        assert_eq!(plan.drtm_pcr_mask, 0);
    }

    #[test]
    fn required_policies_refuse_boot_when_unsupported() {
        let no_pcr = HardwareCapabilities {
            tpm2_drtm_pcrs_available: false,
            ..FULL_CAPS
        };
        let plan = evaluate_security_plan(
            DmaLockPolicy::Required,
            DrtmPolicy::Required,
            no_pcr,
            Some(VALID_SLB),
        );
        assert!(!plan.should_boot);
        assert_eq!(
            plan.drtm_state,
            DrtmState::Refused {
                reason: DrtmUnavailableReason::NoDrtmPcrs
            }
        );

        let bad_dma = HardwareCapabilities {
            iommu_dma_remap: false,
            ..FULL_CAPS
        };
        let plan2 =
            evaluate_security_plan(DmaLockPolicy::Required, DrtmPolicy::Disabled, bad_dma, None);
        assert!(!plan2.should_boot);
        assert_eq!(plan2.dma_state, DmaLockState::Refused);
    }

    #[test]
    fn slb_and_measurement_validation() {
        assert!(VALID_SLB.validate());
        assert!(
            !SlbMetadata {
                base_phys: 0,
                size_bytes: 4096
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: 0x1001,
                size_bytes: 4096
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: 0x0010_0000,
                size_bytes: 0
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: 0x0010_0000,
                size_bytes: SKINIT_MAX_SLB_BYTES + 1
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: u64::MAX - 0xffff,
                size_bytes: 65536
            }
            .validate()
        );
        // Exactly reaching 4 GiB fits in 32-bit `EAX`; starting at or crossing 4 GiB must fail.
        assert!(
            SlbMetadata {
                base_phys: SKINIT_MAX_SLB_END_PHYS - SKINIT_SLB_ALIGNMENT,
                size_bytes: SKINIT_MAX_SLB_BYTES
            }
            .validate()
        );
        assert!(
            !SlbMetadata {
                base_phys: SKINIT_MAX_SLB_END_PHYS,
                size_bytes: 4096
            }
            .validate()
        );

        assert!(DrtmMeasurement::new(16, [0; 32], "bad").is_none());
        assert!(DrtmMeasurement::new(20, [0; 32], "bad").is_none());
        let m = DrtmMeasurement::new(18, [0x11; 32], "sprout: drtm kernel").unwrap();
        assert_eq!(m.pcr_bit(), 1 << 18);
        assert_ne!(m.pcr_bit() & DRTM_PCR_MASK, 0);
    }
}
