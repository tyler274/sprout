//! Atomic ESP file operations, ownership tracking, boot-counter variant resolution, and safe
//! `configurationLimit` GC.

use crate::manifest::GenerationSpec;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Relative path inside the ESP where Sprout tracks files it owns and their source digests.
pub const STATE_FILE_REL: &str = "EFI/sprout/managed-files.json";

/// Persistent ownership and idempotency metadata stored on the ESP.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EspState {
    /// Relative ESP path (or canonical `stem:<dir>/<stem>`) -> SHA-256 hex digest of the unsigned
    /// source artifact.
    #[serde(default)]
    pub source_digests: BTreeMap<String, String>,
    /// Set of relative ESP paths created and owned by `sprout-nixos-tool`.
    #[serde(default)]
    pub managed_files: BTreeSet<String>,
}

impl EspState {
    /// Loads existing ESP state, returning empty state if the file does not exist yet.
    pub fn load(esp_root: &Path) -> Result<Self> {
        let path = esp_root.join(STATE_FILE_REL);
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("unable to read ESP state {}", path.display()))?;
        serde_json::from_str(&raw)
            .with_context(|| format!("unable to parse ESP state {}", path.display()))
    }

    /// Saves ESP state atomically.
    pub fn save(&self, esp_root: &Path) -> Result<()> {
        let path = esp_root.join(STATE_FILE_REL);
        let json = serde_json::to_vec_pretty(self).context("unable to serialize ESP state")?;
        write_bytes_atomic(&path, &json)
    }
}

/// Computes the lowercase SHA-256 hex digest of `path`.
pub fn sha256_file(path: &Path) -> Result<String> {
    let bytes =
        fs::read(path).with_context(|| format!("unable to read {} for hashing", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

/// Validates that `rel` is a safe relative path confined inside the ESP root.
///
/// Rejects empty paths, leading `/` or `\` (absolute paths), NUL bytes, drive-letter prefixes
/// (`:`), and any `..` or `.` traversal path segment across both POSIX and UEFI separators.
pub fn is_safe_esp_rel_path(rel: &str) -> bool {
    let bytes = rel.as_bytes();
    if bytes.is_empty() || bytes[0] == b'/' || bytes[0] == b'\\' {
        return false;
    }
    let mut seg_start = 0;
    let mut i = 0;
    while i <= bytes.len() {
        let is_sep = i == bytes.len() || bytes[i] == b'/' || bytes[i] == b'\\';
        if is_sep {
            let seg = &bytes[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return false;
            }
            seg_start = i + 1;
        } else if bytes[i] == 0 || bytes[i] == b':' {
            return false;
        }
        i += 1;
    }
    true
}

fn split_once_ascii(s: &str, delim: u8) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == delim {
            return Some((&s[..i], &s[i + 1..]));
        }
        i += 1;
    }
    None
}

fn rsplit_once_ascii(s: &str, delim: u8) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == delim {
            return Some((&s[..i], &s[i + 1..]));
        }
    }
    None
}

/// Parses a BLS Type #2 UKI filename (`<stem>.efi`, `<stem>+<tries>.efi`, or
/// `<stem>+<tries>-<done>.efi`) and returns its canonical `<stem>` without extension or counter.
pub fn parse_boot_counter_stem(file_name: &str) -> Option<&str> {
    let split = file_name.len().checked_sub(4)?;
    if split == 0
        || !file_name.is_char_boundary(split)
        || !file_name[split..].eq_ignore_ascii_case(".efi")
    {
        return None;
    }
    let without_ext = &file_name[..split];
    if let Some((stem, counter)) = rsplit_once_ascii(without_ext, b'+')
        && !stem.is_empty()
        && is_valid_boot_counter(counter)
    {
        return Some(stem);
    }
    Some(without_ext)
}

fn is_valid_boot_counter(counter: &str) -> bool {
    if let Some((left, done)) = split_once_ascii(counter, b'-') {
        !left.is_empty()
            && !done.is_empty()
            && left.bytes().all(|b| b.is_ascii_digit())
            && done.bytes().all(|b| b.is_ascii_digit())
    } else {
        !counter.is_empty() && counter.bytes().all(|b| b.is_ascii_digit())
    }
}

/// Splits a relative ESP path (`EFI/Linux/foo+3.efi`) into `(parent_dir, stem)` when it refers to
/// an `.efi` file.
pub fn split_efi_parent_and_stem(rel: &str) -> Option<(&str, &str)> {
    let (parent, file_name) = match rsplit_once_ascii(rel, b'/') {
        Some((p, f)) => (p, f),
        None => ("", rel),
    };
    let stem = parse_boot_counter_stem(file_name)?;
    Some((parent, stem))
}

/// Returns all `.efi` filenames in `dir` that match the canonical boot-counter `stem`.
pub fn find_boot_counted_variants(dir: &Path, stem: &str) -> Result<Vec<String>> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut matches = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("unable to read directory {}", dir.display()))?
    {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if parse_boot_counter_stem(&name) == Some(stem) {
            matches.push(name);
        }
    }
    matches.sort();
    Ok(matches)
}

/// Resolves a recorded managed ESP relative path to its live path on disk, accounting for in-place
/// `systemd-bless-boot` / Sprout boot-counter renames (e.g., `+3.efi` -> `+2-1.efi` -> `.efi`).
pub fn resolve_existing_rel_path(esp_root: &Path, recorded_rel: &str) -> Result<Option<String>> {
    if !is_safe_esp_rel_path(recorded_rel) {
        return Ok(None);
    }
    if esp_root.join(recorded_rel).is_file() {
        return Ok(Some(recorded_rel.to_string()));
    }
    let Some((parent, stem)) = split_efi_parent_and_stem(recorded_rel) else {
        return Ok(None);
    };
    let dir = if parent.is_empty() {
        esp_root.to_path_buf()
    } else {
        esp_root.join(parent)
    };
    let variants = find_boot_counted_variants(&dir, stem)?;
    Ok(variants.into_iter().next().map(|name| {
        if parent.is_empty() {
            name
        } else {
            format!("{}/{}", parent, name)
        }
    }))
}

/// Atomically writes `data` to `target` by creating a sibling temp file, syncing it to disk,
/// and renaming it over `target`.
pub fn write_bytes_atomic(target: &Path, data: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .context("atomic write target has no parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("unable to create directory {}", parent.display()))?;

    let file_name = target
        .file_name()
        .and_then(|name| name.to_str())
        .context("atomic write target has invalid filename")?;
    let tmp_path = parent.join(format!(".{}.tmp.{}", file_name, std::process::id()));

    let write_res = (|| -> Result<()> {
        let mut file = File::create(&tmp_path)
            .with_context(|| format!("unable to create temp file {}", tmp_path.display()))?;
        file.write_all(data)
            .with_context(|| format!("unable to write temp file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("unable to sync temp file {}", tmp_path.display()))?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    fs::rename(&tmp_path, target).with_context(|| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "unable to atomically rename {} to {}",
            tmp_path.display(),
            target.display()
        )
    })?;

    Ok(())
}

/// Selects the generations to retain under `configuration_limit`.
///
/// Guarantees:
/// - Newest generations (highest `id`) are kept first up to `limit`.
/// - Any generation marked `is_current` is always kept.
/// - Any generation matching `booted_generation` is always kept so the currently running
///   system can never be deleted out from under the operator.
pub fn select_kept_generations(
    generations: &[GenerationSpec],
    configuration_limit: Option<usize>,
    booted_generation: Option<u64>,
) -> Vec<&GenerationSpec> {
    let mut sorted: Vec<&GenerationSpec> = Vec::with_capacity(generations.len());
    for g in generations {
        sorted.push(g);
    }
    // Stable insertion sort descending by `id`, then ascending by `profile`.
    // Keeps CBMC proof verification tractable (no driftsort) and is fast for typical ESP counts.
    for i in 1..sorted.len() {
        let mut j = i;
        while j > 0 {
            let ord = sorted[j - 1]
                .id
                .cmp(&sorted[j].id)
                .reverse()
                .then_with(|| sorted[j - 1].profile.cmp(&sorted[j].profile));
            if ord == std::cmp::Ordering::Greater {
                sorted.swap(j - 1, j);
                j -= 1;
            } else {
                break;
            }
        }
    }

    let Some(limit) = configuration_limit.filter(|&l| l > 0) else {
        return sorted;
    };

    // Determine the top `limit` distinct generation IDs, always preserving current and booted IDs.
    let mut kept_ids: Vec<u64> = Vec::with_capacity(sorted.len() + 1);
    for gen_spec in &sorted {
        if kept_ids.len() < limit && !kept_ids.contains(&gen_spec.id) {
            kept_ids.push(gen_spec.id);
        }
    }
    for gen_spec in &sorted {
        if gen_spec.is_current && !kept_ids.contains(&gen_spec.id) {
            kept_ids.push(gen_spec.id);
        }
    }
    if let Some(booted) = booted_generation
        && !kept_ids.contains(&booted)
    {
        kept_ids.push(booted);
    }

    let mut out = Vec::with_capacity(sorted.len());
    for gen_spec in sorted {
        if kept_ids.contains(&gen_spec.id) {
            out.push(gen_spec);
        }
    }
    out
}

/// Core allocation-free GC eligibility predicate deciding whether `candidate` on disk may be
/// removed.
///
/// Guarantees:
/// - Rejects any unsafe / traversal path (`!is_safe_esp_rel_path`).
/// - Rejects any path present in `active_managed`.
/// - Rejects any `.efi` path whose `(parent, boot_counter_stem)` matches any safe `active_managed`
///   path (preserving live `systemd-bless-boot` `+tries-done` renames).
/// - Accepts `candidate` only if `candidate` itself, or its `(parent, boot_counter_stem)`, was
///   previously tracked in `previous_managed` (never touching foreign/untracked ESP files).
pub fn should_gc_candidate(
    candidate: &str,
    previous_managed: &[&str],
    active_managed: &[&str],
) -> bool {
    if !is_safe_esp_rel_path(candidate) {
        return false;
    }
    if active_managed.contains(&candidate) {
        return false;
    }
    let cand_stem = split_efi_parent_and_stem(candidate);
    if let Some(c_pair) = cand_stem {
        for &act in active_managed {
            if is_safe_esp_rel_path(act) && split_efi_parent_and_stem(act) == Some(c_pair) {
                return false;
            }
        }
    }
    for &prev in previous_managed {
        if !is_safe_esp_rel_path(prev) {
            continue;
        }
        if prev == candidate {
            return true;
        }
        if let Some(c_pair) = cand_stem
            && split_efi_parent_and_stem(prev) == Some(c_pair)
        {
            return true;
        }
    }
    false
}

/// Pure GC planner deciding which relative ESP paths may be removed given:
/// - `previous_managed`: relative paths previously owned by `sprout-nixos-tool`,
/// - `active_managed`: relative paths owned by the current install, and
/// - `disk_files`: relative paths currently present on disk.
pub fn plan_gc_removals(
    previous_managed: &BTreeSet<String>,
    active_managed: &BTreeSet<String>,
    disk_files: &BTreeSet<String>,
) -> BTreeSet<String> {
    let prev_refs: Vec<&str> = previous_managed.iter().map(String::as_str).collect();
    let active_refs: Vec<&str> = active_managed.iter().map(String::as_str).collect();
    disk_files
        .iter()
        .filter(|candidate| should_gc_candidate(candidate, &prev_refs, &active_refs))
        .cloned()
        .collect()
}

/// Garbage-collects stale files previously owned by `sprout-nixos-tool` that are no longer in
/// `active_managed_files`, including boot-counter-renamed variants (`+tries-done`) of stale
/// managed UKI stems. Foreign/untracked ESP files are never removed.
pub fn gc_stale_managed_files(
    esp_root: &Path,
    previous_managed: &BTreeSet<String>,
    active_managed: &BTreeSet<String>,
    dry_run: bool,
) -> Result<Vec<PathBuf>> {
    // Collect candidate files present on disk within the directories touched by `previous_managed`.
    let mut disk_files = BTreeSet::new();
    let mut scanned_dirs = BTreeSet::new();

    for rel in previous_managed.difference(active_managed) {
        if !is_safe_esp_rel_path(rel) {
            continue;
        }
        if esp_root.join(rel).is_file() {
            disk_files.insert(rel.clone());
        }
        if let Some((parent, stem)) = split_efi_parent_and_stem(rel)
            && scanned_dirs.insert((parent, stem))
        {
            let dir = if parent.is_empty() {
                esp_root.to_path_buf()
            } else {
                esp_root.join(parent)
            };
            for variant in find_boot_counted_variants(&dir, stem)? {
                let candidate_rel = if parent.is_empty() {
                    variant
                } else {
                    format!("{}/{}", parent, variant)
                };
                disk_files.insert(candidate_rel);
            }
        }
    }

    let planned = plan_gc_removals(previous_managed, active_managed, &disk_files);
    let mut removed = Vec::new();
    for rel in planned {
        let full = esp_root.join(&rel);
        if full.is_file() {
            if !dry_run {
                fs::remove_file(&full).with_context(|| {
                    format!("unable to remove stale ESP file {}", full.display())
                })?;
            }
            removed.push(full);
        }
    }
    Ok(removed)
}

#[cfg(any(kani, test))]
mod verify_helpers {
    use super::*;

    pub fn make_gen(id: u64, is_current: bool) -> GenerationSpec {
        GenerationSpec {
            id,
            profile: None,
            title: String::new(),
            version: String::new(),
            sort_key: String::new(),
            kernel: PathBuf::new(),
            initrd: None,
            initrd_secrets_script: None,
            microcode: vec![],
            cmdline: String::new(),
            os_release: String::new(),
            uname: None,
            uki_stub: None,
            is_current,
            boot_tries: None,
        }
    }

    pub fn check_safe_path_invariants(path: &str) {
        if is_safe_esp_rel_path(path) {
            let bytes = path.as_bytes();
            assert!(!bytes.is_empty());
            assert!(bytes[0] != b'/' && bytes[0] != b'\\');
            assert!(bytes[bytes.len() - 1] != b'/' && bytes[bytes.len() - 1] != b'\\');
            let mut seg_start = 0;
            let mut i = 0;
            while i <= bytes.len() {
                if i == bytes.len() || bytes[i] == b'/' || bytes[i] == b'\\' {
                    let seg = &bytes[seg_start..i];
                    assert!(!seg.is_empty() && seg != b"." && seg != b"..");
                    seg_start = i + 1;
                } else {
                    assert!(bytes[i] != 0 && bytes[i] != b':');
                }
                i += 1;
            }
        }
    }

    pub fn check_select_kept_invariants(
        gens: &[GenerationSpec],
        limit: Option<usize>,
        booted: Option<u64>,
    ) {
        let kept = select_kept_generations(gens, limit, booted);
        for g in gens {
            if g.is_current {
                assert!(
                    kept.iter().any(|k| k.id == g.id),
                    "current generation was pruned"
                );
            }
            if Some(g.id) == booted {
                assert!(
                    kept.iter().any(|k| k.id == g.id),
                    "booted generation was pruned"
                );
            }
        }
        assert!(kept.len() <= gens.len());
    }

    #[cfg(test)]
    pub fn check_gc_plan_invariants(
        previous_managed: &BTreeSet<String>,
        active_managed: &BTreeSet<String>,
        foreign_files: &BTreeSet<String>,
        disk_files: &BTreeSet<String>,
    ) {
        let active_stems: BTreeSet<(&str, &str)> = active_managed
            .iter()
            .filter(|r| is_safe_esp_rel_path(r))
            .filter_map(|r| split_efi_parent_and_stem(r))
            .collect();

        let removals = plan_gc_removals(previous_managed, active_managed, disk_files);
        for rem in &removals {
            assert!(
                is_safe_esp_rel_path(rem),
                "unsafe path scheduled for GC: {rem}"
            );
            assert!(
                !active_managed.contains(rem),
                "active path scheduled for GC: {rem}"
            );
            if let Some(pair) = split_efi_parent_and_stem(rem) {
                assert!(
                    !active_stems.contains(&pair),
                    "active stem scheduled for GC: {rem}"
                );
            }
            assert!(
                !foreign_files.contains(rem),
                "foreign ESP file scheduled for GC: {rem}"
            );
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::verify_helpers::*;
    use super::*;

    #[kani::proof]
    #[kani::unwind(16)]
    fn safe_esp_rel_path_rejects_traversal_and_absolute() {
        const PATHS: [&str; 14] = [
            "", "/", "\\", "/etc/a", "\\EFI\\a", "..", "../x", "a/../x", "a\\..\\x", "a/./b",
            "a//b", "C:/a", "a\0b", "a/b.efi",
        ];
        let idx: usize = kani::any();
        kani::assume(idx < PATHS.len());
        check_safe_path_invariants(PATHS[idx]);
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn parse_boot_counter_stem_is_panic_free_on_bounded_ascii() {
        const NAMES: [&str; 10] = [
            "",
            ".efi",
            "a.efi",
            "a+3.efi",
            "a+2-1.efi",
            "a+0-3.efi",
            "a+bad.efi",
            "a+1-.efi",
            "+3.efi",
            "a.conf",
        ];
        let idx: usize = kani::any();
        kani::assume(idx < NAMES.len());
        if let Some(stem) = parse_boot_counter_stem(NAMES[idx]) {
            assert!(!stem.is_empty());
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn select_kept_generations_preserves_current_and_booted() {
        let id0: u64 = kani::any();
        let id1: u64 = kani::any();
        let id2: u64 = kani::any();
        kani::assume(id0 <= 4 && id1 <= 4 && id2 <= 4);
        let cur0: bool = kani::any();
        let cur1: bool = kani::any();
        let cur2: bool = kani::any();
        let limit_val: usize = kani::any();
        kani::assume(limit_val <= 3);
        let booted_present: bool = kani::any();
        let booted_id: u64 = kani::any();
        kani::assume(booted_id <= 4);

        let gens = [
            make_gen(id0, cur0),
            make_gen(id1, cur1),
            make_gen(id2, cur2),
        ];
        let limit = (limit_val > 0).then_some(limit_val);
        let booted = booted_present.then_some(booted_id);
        check_select_kept_invariants(&gens, limit, booted);
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn gc_plan_never_deletes_active_foreign_or_traversal_paths() {
        const CANDIDATES: [&str; 6] = [
            "a/g1+2-1.efi",
            "a/g2.efi",
            "a/for.efi",
            "b/win.efi",
            "../x",
            "/y",
        ];
        let keep_g1: bool = kani::any();
        let keep_g2: bool = kani::any();
        let include_traversal: bool = kani::any();
        let idx: usize = kani::any();
        kani::assume(idx < CANDIDATES.len());

        let prev_all: [&str; 4] = ["a/g1+3.efi", "a/g2+3.efi", "../x", "/y"];
        let prev = if include_traversal {
            &prev_all[..]
        } else {
            &prev_all[..2]
        };

        let mut active_buf = [""; 2];
        let mut active_len = 0;
        if keep_g1 {
            active_buf[active_len] = "a/g1+3.efi";
            active_len += 1;
        }
        if keep_g2 {
            active_buf[active_len] = "a/g2.efi";
            active_len += 1;
        }
        let active = &active_buf[..active_len];

        let candidate = CANDIDATES[idx];
        let remove = should_gc_candidate(candidate, prev, active);

        // Unsafe / traversal paths are never removed.
        if !is_safe_esp_rel_path(candidate) {
            assert!(!remove);
        }
        // Foreign files (not in `prev` by path or stem) are never removed.
        if candidate == "a/for.efi" || candidate == "b/win.efi" {
            assert!(!remove);
        }
        // Active stems (even under in-place `+tries-done` rename) are never removed.
        if keep_g1 && candidate == "a/g1+2-1.efi" {
            assert!(!remove);
        }
        if keep_g2 && candidate == "a/g2.efi" {
            assert!(!remove);
        }
        // Stale managed stems ARE cleaned up when no longer active.
        if !keep_g1 && candidate == "a/g1+2-1.efi" {
            assert!(remove);
        }
        if !keep_g2 && candidate == "a/g2.efi" {
            assert!(remove);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::verify_helpers::*;
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sprout-nixos-tool-esp-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn safe_esp_rel_path_rejects_traversal_absolute_and_control_paths() {
        for bad in [
            "",
            "/",
            "\\",
            "/etc/passwd",
            "\\EFI\\BOOT\\BOOTX64.EFI",
            "..",
            "../outside",
            "EFI/../outside",
            "EFI\\..\\outside",
            "EFI/./sprout.efi",
            "EFI//Linux/a.efi",
            "EFI/Linux/",
            "C:/Windows/System32",
            "EFI/Linux/a\0b.efi",
        ] {
            assert!(!is_safe_esp_rel_path(bad), "should reject {bad:?}");
            check_safe_path_invariants(bad);
        }

        for good in [
            "sprout.toml",
            "loader/loader.conf",
            "EFI/Linux/nixos-generation-42+3-1.efi",
            "EFI/Linux/foo..bar.efi",
            "EFI/sprout/sproutx64.efi",
        ] {
            assert!(is_safe_esp_rel_path(good), "should accept {good:?}");
            check_safe_path_invariants(good);
        }
    }

    #[test]
    fn parses_boot_counter_stems_accurately() {
        assert_eq!(
            parse_boot_counter_stem("nixos-generation-42.efi"),
            Some("nixos-generation-42")
        );
        assert_eq!(
            parse_boot_counter_stem("nixos-generation-42+3.efi"),
            Some("nixos-generation-42")
        );
        assert_eq!(
            parse_boot_counter_stem("nixos-generation-42+2-1.efi"),
            Some("nixos-generation-42")
        );
        assert_eq!(
            parse_boot_counter_stem("nixos-generation-42+0-3.efi"),
            Some("nixos-generation-42")
        );
        assert_eq!(
            parse_boot_counter_stem("custom+bad.efi"),
            Some("custom+bad")
        );
        assert_eq!(parse_boot_counter_stem("not-efi.conf"), None);
    }

    #[test]
    fn configuration_limit_keeps_newest_current_and_booted_generations() {
        let gens = vec![
            make_gen(1, false),
            make_gen(2, false),
            make_gen(3, false),
            make_gen(4, false),
            make_gen(5, true),
        ];

        // Limit 2 normally keeps [5, 4], plus booted generation 2 must never be pruned.
        let kept = select_kept_generations(&gens, Some(2), Some(2));
        let ids: Vec<u64> = kept.iter().map(|g| g.id).collect();
        assert_eq!(ids, vec![5, 4, 2]);
        check_select_kept_invariants(&gens, Some(1), Some(1));
        check_select_kept_invariants(&gens, Some(2), Some(2));
        check_select_kept_invariants(&gens, None, Some(3));
    }

    #[test]
    fn twin_gc_plan_never_deletes_active_foreign_or_traversal_paths() {
        for keep_g1 in [false, true] {
            for keep_g2 in [false, true] {
                let prev: BTreeSet<String> = [
                    "EFI/Linux/nixos-generation-1+3.efi".to_string(),
                    "EFI/Linux/nixos-generation-2+3.efi".to_string(),
                    "../etc/passwd".to_string(),
                    "/etc/shadow".to_string(),
                    "EFI\\..\\secret".to_string(),
                ]
                .into_iter()
                .collect();

                let mut active = BTreeSet::new();
                if keep_g1 {
                    active.insert("EFI/Linux/nixos-generation-1+2-1.efi".to_string());
                }
                if keep_g2 {
                    active.insert("EFI/Linux/nixos-generation-2.efi".to_string());
                }

                let foreign: BTreeSet<String> = [
                    "EFI/Linux/foreign.efi".to_string(),
                    "EFI/Microsoft/Boot/bootmgfw.efi".to_string(),
                ]
                .into_iter()
                .collect();

                let mut disk = foreign.clone();
                disk.insert("EFI/Linux/nixos-generation-1+2-1.efi".to_string());
                disk.insert("EFI/Linux/nixos-generation-2.efi".to_string());
                disk.insert("../etc/passwd".to_string());
                disk.insert("/etc/shadow".to_string());

                check_gc_plan_invariants(&prev, &active, &foreign, &disk);

                let removals = plan_gc_removals(&prev, &active, &disk);
                assert_eq!(
                    removals.contains("EFI/Linux/nixos-generation-1+2-1.efi"),
                    !keep_g1
                );
                assert_eq!(
                    removals.contains("EFI/Linux/nixos-generation-2.efi"),
                    !keep_g2
                );
            }
        }
    }

    #[test]
    fn gc_only_removes_stale_managed_files_and_preserves_foreign_files() {
        let esp = temp_dir("gc");
        let linux_dir = esp.join("EFI/Linux");
        fs::create_dir_all(&linux_dir).unwrap();

        let stale = linux_dir.join("nixos-generation-1+0-3.efi");
        let active = linux_dir.join("nixos-generation-2+2-1.efi");
        let foreign = linux_dir.join("foreign-third-party.efi");
        fs::write(&stale, b"stale").unwrap();
        fs::write(&active, b"active").unwrap();
        fs::write(&foreign, b"foreign").unwrap();

        // Previously recorded with initial `+3`, then renamed on disk by Sprout before GC.
        let prev: BTreeSet<String> = [
            "EFI/Linux/nixos-generation-1+3.efi".to_string(),
            "EFI/Linux/nixos-generation-2+3.efi".to_string(),
        ]
        .into_iter()
        .collect();
        let curr: BTreeSet<String> = ["EFI/Linux/nixos-generation-2+2-1.efi".to_string()]
            .into_iter()
            .collect();

        let removed = gc_stale_managed_files(&esp, &prev, &curr, false).unwrap();
        assert_eq!(removed, vec![stale.clone()]);
        assert!(!stale.exists());
        assert!(active.exists());
        assert!(foreign.exists());

        let _ = fs::remove_dir_all(&esp);
    }

    #[test]
    fn atomic_write_replaces_file_without_leaving_temp_files() {
        let esp = temp_dir("atomic");
        let target = esp.join("sprout.toml");
        write_bytes_atomic(&target, b"version = 1\n").unwrap();
        write_bytes_atomic(&target, b"version = 1\n# updated\n").unwrap();

        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "version = 1\n# updated\n"
        );
        let entries: Vec<_> = fs::read_dir(&esp)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["sprout.toml".to_string()]);
        let _ = fs::remove_dir_all(&esp);
    }
}
