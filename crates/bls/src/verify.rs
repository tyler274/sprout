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

    let any_good = entries.iter().any(|(_, bad, _)| !bad);
    if any_good {
        // When at least one usable entry exists, no bad entry may be marked default
        // and at least one usable entry must be selected.
        let mut selected_good = false;
        for ((_, bad, _), &is_def) in entries.iter().zip(flags.iter()) {
            if *bad {
                assert!(
                    !is_def,
                    "exhausted entry selected while a good entry exists"
                );
            } else if is_def {
                selected_good = true;
            }
        }
        assert!(selected_good, "at least one good entry must be default");
    } else if !entries.is_empty() {
        // All entries exhausted: entry 0 (or an explicit default) must keep the machine bootable.
        assert!(flags.iter().any(|&is_def| is_def));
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

    fn decode_1<'a>(len: usize, idx: u8, alpha: &[u8], buf: &'a mut [u8; 1]) -> &'a str {
        if len == 1 {
            let k = idx as usize;
            kani::assume(k < alpha.len());
            buf[0] = alpha[k];
        }
        core::str::from_utf8(&buf[..len]).expect("ASCII alphabet is valid UTF-8")
    }

    fn decode_2<'a>(len: usize, idx: [u8; 2], alpha: &[u8], buf: &'a mut [u8; 2]) -> &'a str {
        let mut i = 0;
        while i < len {
            let k = idx[i] as usize;
            kani::assume(k < alpha.len());
            buf[i] = alpha[k];
            i += 1;
        }
        core::str::from_utf8(&buf[..len]).expect("ASCII alphabet is valid UTF-8")
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn boot_counter_parse_render_roundtrip() {
        let tries_left: u32 = kani::any();
        let tries_done: u32 = kani::any();
        // Cover zero, single-digit (1..=9), and two-digit (10..=15) decimal formatting cleanly
        // without triggering CBMC SAT blowup inside `core::fmt` multi-digit division loops.
        kani::assume(tries_left <= 15 && tries_done <= 15);
        check_boot_counter_roundtrip("g", tries_left, tries_done);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn boot_counter_parse_arbitrary_ascii_is_panic_free() {
        const ALPHA: [u8; 6] = *b"a09+-!";
        let len: usize = kani::any();
        kani::assume(len <= 5);
        let mut raw = [0u8; 5];
        let mut i = 0;
        while i < len {
            let k: u8 = kani::any();
            kani::assume((k as usize) < ALPHA.len());
            raw[i] = ALPHA[k as usize];
            i += 1;
        }
        let stem = core::str::from_utf8(&raw[..len]).unwrap();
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
    #[kani::unwind(6)]
    fn resolve_default_flags_never_picks_bad_when_good_exists() {
        let entries: [(bool, bool, bool); 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= entries.len());
        check_resolve_default_flags(&entries[..len]);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn compare_versions_reflexive() {
        let la: usize = kani::any();
        kani::assume(la <= 2);
        let ia: [u8; 2] = kani::any();
        let mut ba = [0u8; 2];
        let a = decode_2(la, ia, &VERSION_ALPHABET, &mut ba);
        assert_eq!(compare_versions(a, a), Ordering::Equal);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn compare_versions_antisymmetric() {
        let la: usize = kani::any();
        let lb: usize = kani::any();
        kani::assume(la <= 2 && lb <= 2);

        let ia: [u8; 2] = kani::any();
        let ib: [u8; 2] = kani::any();

        let mut ba = [0u8; 2];
        let mut bb = [0u8; 2];
        let a = decode_2(la, ia, &VERSION_ALPHABET, &mut ba);
        let b = decode_2(lb, ib, &VERSION_ALPHABET, &mut bb);

        assert_eq!(compare_versions(a, b), compare_versions(b, a).reverse());
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn compare_versions_transitive() {
        let la: usize = kani::any();
        let lb: usize = kani::any();
        let lc: usize = kani::any();
        kani::assume(la <= 1 && lb <= 1 && lc <= 1);

        let ia: u8 = kani::any();
        let ib: u8 = kani::any();
        let ic: u8 = kani::any();

        let mut ba = [0u8; 1];
        let mut bb = [0u8; 1];
        let mut bc = [0u8; 1];
        let a = decode_1(la, ia, &VERSION_ALPHABET, &mut ba);
        let b = decode_1(lb, ib, &VERSION_ALPHABET, &mut bb);
        let c = decode_1(lc, ic, &VERSION_ALPHABET, &mut bc);

        let ab = compare_versions(a, b);
        let bc_ord = compare_versions(b, c);
        let ac = compare_versions(a, c);
        match (ab, bc_ord) {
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
        for a in &focus {
            for b in &focus {
                for c in &focus {
                    check_compare_versions_axioms(a, b, c);
                }
            }
        }
    }
}
