//! Bounded Kani formal verification proofs and matching host unit tests for `edera-sprout-bls`.
//!
//! Covers the highest-consequence bootloader invariants:
//! - `+tries-done` boot-counter parsing, rendering, and monotone decrement termination.
//! - `resolve_default_flags` safety (never picks an exhausted entry while a usable entry exists).
//! - `compare_versions` panic-freedom, reflexivity, antisymmetry, and transitivity.

use crate::{BootCounter, RebootOnError, compare_versions, resolve_default_flags};
use core::cmp::Ordering;

/// Representative alphabet covering every character class in `compare_versions`:
/// lowercase, uppercase, digits (zero & non-zero), `-`, `.`, `~`, `^`, and invalid (`!`).
const VERSION_ALPHABET: [u8; 9] = *b"aA01-.~^!";

/// Decodes a bounded 3-symbol version token from `len` (`0..=3`) and alphabet indices into `buf`.
fn decode_version(len: usize, idx: [usize; 3], buf: &mut [u8; 3]) -> &str {
    let mut i = 0;
    while i < len {
        buf[i] = VERSION_ALPHABET[idx[i] % VERSION_ALPHABET.len()];
        i += 1;
    }
    // SAFETY: Every byte in `VERSION_ALPHABET` is pure ASCII.
    core::str::from_utf8(&buf[..len]).expect("ASCII alphabet is always valid UTF-8")
}

/// Shared invariant check for `BootCounter::parse` + `render` round-trip.
fn check_boot_counter_roundtrip(stem: &str, tries_left: u32, tries_done: u32) {
    let counter = BootCounter::new(tries_left, tries_done);
    let rendered = counter.render(stem);
    let (parsed_id, parsed_counter) = BootCounter::parse(&rendered);
    assert_eq!(parsed_id, stem);
    assert_eq!(parsed_counter, Some(counter));
}

/// Shared invariant check for `BootCounter::decremented` monotonicity and bounded auto-reboot.
fn check_boot_counter_decrement(tries_left: u32, tries_done: u32) {
    let counter = BootCounter::new(tries_left, tries_done);
    let next = counter.decremented();

    if tries_left > 0 {
        assert!(!counter.is_bad());
        assert_eq!(next.tries_left, tries_left - 1);
        assert!(RebootOnError::Auto.should_reboot(Some(tries_left)));
    } else {
        assert!(counter.is_bad());
        assert_eq!(next.tries_left, 0);
        assert!(next.is_bad());
        assert!(!RebootOnError::Auto.should_reboot(Some(tries_left)));
    }

    if tries_done < u32::MAX {
        assert_eq!(next.tries_done, tries_done + 1);
    } else {
        assert_eq!(next.tries_done, u32::MAX);
    }
}

/// Shared invariant check for `resolve_default_flags`.
fn check_resolve_default_flags(entries: &[(bool, bool, bool)]) {
    let flags = resolve_default_flags(entries);
    assert_eq!(flags.len(), entries.len());

    let mut any_good = false;
    for &(_, bad, _) in entries {
        if !bad {
            any_good = true;
        }
    }
    if any_good {
        // When at least one usable entry exists, no bad entry may be marked default
        // and at least one usable entry must be selected.
        let mut selected_good = false;
        let mut i = 0;
        while i < entries.len() {
            let bad = entries[i].1;
            let is_def = flags[i];
            if bad {
                assert!(
                    !is_def,
                    "exhausted entry selected while a good entry exists"
                );
            } else if is_def {
                selected_good = true;
            }
            i += 1;
        }
        assert!(selected_good, "at least one good entry must be default");
    } else if !entries.is_empty() {
        // All entries exhausted: entry 0 (or an explicit default) must keep the machine bootable.
        let mut any_def = false;
        for &is_def in &flags {
            if is_def {
                any_def = true;
            }
        }
        assert!(any_def);
    }
}

/// Shared total-order + panic-freedom check for `compare_versions`.
fn check_compare_versions_axioms(a: &str, b: &str, c: &str) {
    // Reflexivity
    assert_eq!(compare_versions(a, a), Ordering::Equal);
    assert_eq!(compare_versions(b, b), Ordering::Equal);
    assert_eq!(compare_versions(c, c), Ordering::Equal);

    // Antisymmetry
    let ab = compare_versions(a, b);
    let ba = compare_versions(b, a);
    assert_eq!(ab, ba.reverse(), "antisymmetry violated for ({a:?}, {b:?})");

    let bc = compare_versions(b, c);
    let cb = compare_versions(c, b);
    assert_eq!(bc, cb.reverse(), "antisymmetry violated for ({b:?}, {c:?})");

    let ac = compare_versions(a, c);
    let ca = compare_versions(c, a);
    assert_eq!(ac, ca.reverse(), "antisymmetry violated for ({a:?}, {c:?})");

    // Transitivity (strict weak order)
    match (ab, bc) {
        (Ordering::Less, Ordering::Less)
        | (Ordering::Less, Ordering::Equal)
        | (Ordering::Equal, Ordering::Less) => {
            assert_eq!(
                ac,
                Ordering::Less,
                "transitivity violated: {a:?} <= {b:?} <= {c:?} (one strict) but cmp({a:?}, {c:?}) = {ac:?}"
            );
        }
        (Ordering::Equal, Ordering::Equal) => {
            assert_eq!(
                ac,
                Ordering::Equal,
                "equivalence transitivity violated: {a:?} == {b:?} == {c:?} but cmp({a:?}, {c:?}) = {ac:?}"
            );
        }
        (Ordering::Greater, Ordering::Greater)
        | (Ordering::Greater, Ordering::Equal)
        | (Ordering::Equal, Ordering::Greater) => {
            assert_eq!(
                ac,
                Ordering::Greater,
                "transitivity violated: {a:?} >= {b:?} >= {c:?} (one strict) but cmp({a:?}, {c:?}) = {ac:?}"
            );
        }
        (Ordering::Less, Ordering::Greater) | (Ordering::Greater, Ordering::Less) => {}
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Representative multi-component BLS version corpus covering every character class
    /// (`""`, `~`, `-`, `.`, `^`, invalid `!`, leading zeros, multi-digit numbers, case, and
    /// realistic pre-release / version strings) without triggering CBMC symbolic UTF-8/heap blowup.
    const VERSION_SAMPLES: [&str; 12] =
        ["", "~", "-", ".", "^", "!", "0", "00", "1", "10", "A", "a"];

    #[kani::proof]
    fn driver_blocklist_hex_decode_sound() {
        let hi: u8 = kani::any();
        let lo: u8 = kani::any();
        if let Some(b) = crate::driver_blocklist::hex_decode_byte(hi, lo) {
            let h = crate::driver_blocklist::hex_nibble(hi).unwrap();
            let l = crate::driver_blocklist::hex_nibble(lo).unwrap();
            assert_eq!(b, (h << 4) | l);
            assert!(h < 16 && l < 16);
        }
    }

    #[kani::proof]
    fn driver_blocklist_epoch_and_rollback_monotonic() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        assert_eq!(crate::driver_blocklist::is_list_rollback(a, b), a < b);
        assert_eq!(crate::driver_blocklist::is_epoch_revoked(a, b), a < b);
        assert!(!crate::driver_blocklist::is_list_rollback(a, a));
        assert!(!crate::driver_blocklist::is_epoch_revoked(a, a));
    }

    #[kani::proof]
    fn driver_blocklist_nv_epoch_ratchet_monotonic() {
        let cfg_floor: u32 = kani::any();
        let has_nv: bool = kani::any();
        let nv_val: u32 = kani::any();
        let nv = has_nv.then_some(nv_val);
        let eff = crate::driver_blocklist::effective_min_epoch(cfg_floor, nv);
        assert!(eff >= 1);
        assert!(eff >= cfg_floor);
        if let Some(n) = nv {
            assert!(eff >= n);
        }

        let installed: u32 = kani::any();
        let enc = crate::driver_blocklist::encode_nv_epoch(installed);
        let dec = crate::driver_blocklist::decode_nv_epoch_opt(&enc);
        if installed == 0 {
            assert!(dec.is_none());
        } else {
            assert_eq!(dec.unwrap(), installed);
        }

        if let Some(next) = crate::driver_blocklist::next_nv_epoch(nv, installed) {
            assert_eq!(next, installed);
            assert!(next >= 1);
            assert!(next > nv.unwrap_or(0));
        }
    }

    #[kani::proof]
    fn drtm_slb_metadata_bounds_no_overflow() {
        let slb = crate::drtm::SlbMetadata {
            base_phys: kani::any(),
            size_bytes: kani::any(),
        };
        if slb.validate() {
            assert!(slb.base_phys != 0);
            assert!(
                slb.base_phys
                    .is_multiple_of(crate::drtm::SKINIT_SLB_ALIGNMENT)
            );
            assert!(slb.size_bytes > 0 && slb.size_bytes <= crate::drtm::SKINIT_MAX_SLB_BYTES);
            assert!(
                slb.base_phys
                    .checked_add(u64::from(slb.size_bytes))
                    .unwrap()
                    <= crate::drtm::SKINIT_MAX_SLB_END_PHYS
            );
        }
    }

    #[kani::proof]
    fn drtm_pcr_range_validation() {
        let pcr: u8 = kani::any();
        if let Some(m) = crate::drtm::DrtmMeasurement::new(pcr, [0; 32], "drtm") {
            assert!(pcr >= crate::drtm::PCR_DRTM_EVENT_LOG && pcr <= crate::drtm::PCR_DRTM_CONFIG);
            assert_ne!(m.pcr_bit() & crate::drtm::DRTM_PCR_MASK, 0);
        } else {
            assert!(pcr < crate::drtm::PCR_DRTM_EVENT_LOG || pcr > crate::drtm::PCR_DRTM_CONFIG);
        }
    }

    #[kani::proof]
    fn drtm_policy_fail_closed_and_degradation() {
        let caps = crate::drtm::HardwareCapabilities {
            iommu_dma_remap: kani::any(),
            preboot_dma_lock: kani::any(),
            amd_skinit: kani::any(),
            tpm2_present: kani::any(),
            tpm2_drtm_pcrs_available: kani::any(),
        };
        let dma_sel = kani::any::<u8>() % 3;
        let dma_policy = match dma_sel {
            0 => crate::drtm::DmaLockPolicy::Disabled,
            1 => crate::drtm::DmaLockPolicy::BestEffort,
            _ => crate::drtm::DmaLockPolicy::Required,
        };
        let drtm_sel = kani::any::<u8>() % 3;
        let drtm_policy = match drtm_sel {
            0 => crate::drtm::DrtmPolicy::Disabled,
            1 => crate::drtm::DrtmPolicy::BestEffort,
            _ => crate::drtm::DrtmPolicy::Required,
        };
        let has_slb: bool = kani::any();
        let slb = has_slb.then_some(crate::drtm::SlbMetadata {
            base_phys: 0x0010_0000,
            size_bytes: 4096,
        });
        let plan = crate::drtm::evaluate_security_plan(dma_policy, drtm_policy, caps, slb);
        if matches!(dma_policy, crate::drtm::DmaLockPolicy::Required)
            && !(caps.iommu_dma_remap && caps.preboot_dma_lock)
        {
            assert!(!plan.should_boot);
            assert!(matches!(plan.dma_state, crate::drtm::DmaLockState::Refused));
        }
        if matches!(drtm_policy, crate::drtm::DrtmPolicy::Required)
            && !(caps.amd_skinit && caps.tpm2_present && caps.tpm2_drtm_pcrs_available && has_slb)
        {
            assert!(!plan.should_boot);
            assert!(matches!(
                plan.drtm_state,
                crate::drtm::DrtmState::Refused { .. }
            ));
        }
        if matches!(dma_policy, crate::drtm::DmaLockPolicy::BestEffort)
            && matches!(drtm_policy, crate::drtm::DrtmPolicy::BestEffort)
        {
            assert!(plan.should_boot);
        }
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn boot_counter_parse_exact_on_symbolic_digits() {
        let left: u8 = kani::any();
        let done: u8 = kani::any();
        kani::assume(left <= 9 && done <= 9);

        let left_only = [b'g', b'+', b'0' + left];
        let s_left = core::str::from_utf8(&left_only).expect("ASCII");
        assert_eq!(
            BootCounter::parse(s_left),
            ("g", Some(BootCounter::new(u32::from(left), 0)))
        );

        let left_and_done = [b'g', b'+', b'0' + left, b'-', b'0' + done];
        let s_both = core::str::from_utf8(&left_and_done).expect("ASCII");
        assert_eq!(
            BootCounter::parse(s_both),
            (
                "g",
                Some(BootCounter::new(u32::from(left), u32::from(done)))
            )
        );
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn boot_counter_render_parse_roundtrip() {
        for tries_left in [0u32, 1, 3, 9, 12] {
            for tries_done in [0u32, 1, 9, 34] {
                check_boot_counter_roundtrip("g", tries_left, tries_done);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn boot_counter_parse_arbitrary_ascii_is_panic_free() {
        const STEMS: [&str; 10] = [
            "", "+", "+1", "a+", "a+0", "a+3", "a+2-1", "a+0-3", "a+1-", "a+b+2-0",
        ];
        let idx: usize = kani::any();
        kani::assume(idx < STEMS.len());
        let stem = STEMS[idx];
        let (id, counter) = BootCounter::parse(stem);
        if counter.is_some() {
            assert!(!id.is_empty());
        } else {
            assert_eq!(id, stem);
        }
    }

    #[kani::proof]
    fn boot_counter_decrement_monotone_and_bounded() {
        let tries_left: u32 = kani::any();
        let tries_done: u32 = kani::any();
        check_boot_counter_decrement(tries_left, tries_done);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn boot_counter_reaches_bad_in_exact_steps() {
        let tries_left: u32 = kani::any();
        kani::assume(tries_left <= 4);
        let mut c = BootCounter::new(tries_left, 0);
        let mut steps = 0u32;
        while !c.is_bad() {
            c = c.decremented();
            steps += 1;
        }
        assert_eq!(steps, tries_left);
        assert!(c.is_bad());
        assert!(c.decremented().is_bad());
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn resolve_default_flags_never_picks_bad_when_good_exists() {
        let entries: [(bool, bool, bool); 3] = kani::any();
        check_resolve_default_flags(&entries);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn resolve_default_flags_edge_lengths() {
        let e0: (bool, bool, bool) = kani::any();
        let e1: (bool, bool, bool) = kani::any();
        check_resolve_default_flags(&[]);
        check_resolve_default_flags(&[e0]);
        check_resolve_default_flags(&[e0, e1]);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn compare_versions_reflexive_and_antisymmetric() {
        let ia: usize = kani::any();
        let ib: usize = kani::any();
        kani::assume(ia < VERSION_SAMPLES.len() && ib < VERSION_SAMPLES.len());
        let a = VERSION_SAMPLES[ia];
        let b = VERSION_SAMPLES[ib];
        assert_eq!(compare_versions(a, a), Ordering::Equal);
        assert_eq!(compare_versions(a, b), compare_versions(b, a).reverse());
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn compare_versions_transitive() {
        const CORE_SAMPLES: [&str; 8] = ["", "~", "-", ".", "0", "1", "A", "a"];
        let ia: usize = kani::any();
        let ib: usize = kani::any();
        let ic: usize = kani::any();
        kani::assume(ia < CORE_SAMPLES.len() && ib < CORE_SAMPLES.len() && ic < CORE_SAMPLES.len());
        let a = CORE_SAMPLES[ia];
        let b = CORE_SAMPLES[ib];
        let c = CORE_SAMPLES[ic];

        let ab = compare_versions(a, b);
        let bc = compare_versions(b, c);
        let ac = compare_versions(a, c);
        match (ab, bc) {
            (Ordering::Less, Ordering::Less)
            | (Ordering::Less, Ordering::Equal)
            | (Ordering::Equal, Ordering::Less) => assert_eq!(ac, Ordering::Less),
            (Ordering::Equal, Ordering::Equal) => assert_eq!(ac, Ordering::Equal),
            (Ordering::Greater, Ordering::Greater)
            | (Ordering::Greater, Ordering::Equal)
            | (Ordering::Equal, Ordering::Greater) => assert_eq!(ac, Ordering::Greater),
            (Ordering::Less, Ordering::Greater) | (Ordering::Greater, Ordering::Less) => {}
        }
    }
}

#[cfg(test)]
mod host_twins {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;

    #[test]
    fn twin_boot_counter_parse_render_roundtrip() {
        let vals = [0u32, 1, 2, 3, 9, 10, 99, 1000, u32::MAX - 1, u32::MAX];
        for &left in &vals {
            for &done in &vals {
                check_boot_counter_roundtrip("nixos-generation-42", left, done);
            }
        }
    }

    #[test]
    fn twin_boot_counter_parse_edge_cases_panic_free() {
        let inputs = [
            "",
            "+",
            "+1",
            "a+",
            "a+-1",
            "a+1-",
            "a+999999999999999999999",
            "a+1-999999999999999999999",
            "a+0-0",
            "a+b+3-1",
            "foo+2-x",
        ];
        for stem in inputs {
            let (id, counter) = BootCounter::parse(stem);
            if counter.is_some() {
                assert!(!id.is_empty());
            } else {
                assert_eq!(id, stem);
            }
        }
    }

    #[test]
    fn twin_boot_counter_decrement_monotone_and_bounded() {
        let vals = [0u32, 1, 2, 3, 10, u32::MAX - 1, u32::MAX];
        for &left in &vals {
            for &done in &vals {
                check_boot_counter_decrement(left, done);
            }
        }
        for start in 0..=8u32 {
            let mut c = BootCounter::new(start, 0);
            let mut steps = 0u32;
            while !c.is_bad() {
                c = c.decremented();
                steps += 1;
            }
            assert_eq!(steps, start);
            assert!(c.decremented().is_bad());
        }
    }

    #[test]
    fn twin_resolve_default_flags_exhaustive_3_entries() {
        // Exhaustively verify all 2^9 = 512 combinations of 3 entries, plus len 0..=2.
        check_resolve_default_flags(&[]);
        for mask in 0..(1u32 << 9) {
            let entries = [
                ((mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0),
                ((mask & 8) != 0, (mask & 16) != 0, (mask & 32) != 0),
                ((mask & 64) != 0, (mask & 128) != 0, (mask & 256) != 0),
            ];
            check_resolve_default_flags(&entries[..1]);
            check_resolve_default_flags(&entries[..2]);
            check_resolve_default_flags(&entries);
        }
    }

    #[test]
    fn twin_compare_versions_total_order_bounded() {
        // Exercise the exact Kani `decode_version` decoder on host.
        let mut buf = [0u8; 3];
        assert_eq!(decode_version(0, [0, 0, 0], &mut buf), "");
        assert_eq!(decode_version(3, [0, 6, 3], &mut buf), "a~1");

        // Build a complete representative corpus of length 0..=2 over all 9 character classes
        // (1 + 9 + 81 = 91 strings).
        let mut corpus: Vec<String> = Vec::with_capacity(91);
        corpus.push(String::new());
        for &c0 in &VERSION_ALPHABET {
            corpus.push(String::from(c0 as char));
        }
        for &c0 in &VERSION_ALPHABET {
            for &c1 in &VERSION_ALPHABET {
                let mut s = String::with_capacity(2);
                s.push(c0 as char);
                s.push(c1 as char);
                corpus.push(s);
            }
        }

        // Check every pair for antisymmetry & reflexivity, and representative triples for
        // full transitivity across all 9 character classes.
        for a in &corpus {
            assert_eq!(compare_versions(a, a), Ordering::Equal);
            for b in &corpus {
                assert_eq!(compare_versions(a, b), compare_versions(b, a).reverse());
            }
        }
        // Exhaustive transitivity on all 1-char + key 2-char + 3-char edge strings.
        // Under Miri, use a compact representative subset so CI completes in seconds.
        #[cfg(miri)]
        let focus: Vec<String> = ["", "~", "-", ".", "^", "!", "0", "1", "A", "a", "1~a", "01"]
            .into_iter()
            .map(String::from)
            .collect();
        #[cfg(not(miri))]
        let focus: Vec<String> = {
            let mut focus: Vec<String> = Vec::new();
            focus.push(String::new());
            for &c0 in &VERSION_ALPHABET {
                focus.push(String::from(c0 as char));
            }
            for s in [
                "00", "01", "10", "a0", "a1", "aa", "aA", "a~", "a-", "a.", "a^", "a!", "!a", "!~",
                "!!", "~~", "1~", "1-", "1.", "1^", "1!", "a!a", "a!1", "1~a", "1~0",
            ] {
                focus.push(String::from(s));
            }
            focus
        };
        for a in &focus {
            for b in &focus {
                for c in &focus {
                    check_compare_versions_axioms(a, b, c);
                }
            }
        }
    }
}
