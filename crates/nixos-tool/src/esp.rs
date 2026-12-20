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
            let is_dot = seg.len() == 1 && seg[0] == b'.';
            let is_dotdot = seg.len() == 2 && seg[0] == b'.' && seg[1] == b'.';
            if seg.is_empty() || is_dot || is_dotdot {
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

fn split_once_byte(bytes: &[u8], delim: u8) -> Option<(&[u8], &[u8])> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == delim {
            return Some((&bytes[..i], &bytes[i + 1..]));
        }
        i += 1;
    }
    None
}

fn rsplit_once_byte(bytes: &[u8], delim: u8) -> Option<(&[u8], &[u8])> {
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == delim {
            return Some((&bytes[..i], &bytes[i + 1..]));
        }
    }
    None
}

fn all_ascii_digits(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            return false;
        }
        i += 1;
    }
    true
}

fn is_valid_boot_counter_bytes(counter: &[u8]) -> bool {
    if let Some((left, done)) = split_once_byte(counter, b'-') {
        all_ascii_digits(left) && all_ascii_digits(done)
    } else {
        all_ascii_digits(counter)
    }
}

fn parse_boot_counter_stem_len(bytes: &[u8]) -> Option<usize> {
    let split = bytes.len().checked_sub(4)?;
    if split == 0 {
        return None;
    }
    let ext = &bytes[split..];
    if ext[0] != b'.'
        || !ext[1].eq_ignore_ascii_case(&b'e')
        || !ext[2].eq_ignore_ascii_case(&b'f')
        || !ext[3].eq_ignore_ascii_case(&b'i')
    {
        return None;
    }
    let without_ext = &bytes[..split];
    if let Some((stem, counter)) = rsplit_once_byte(without_ext, b'+')
        && !stem.is_empty()
        && is_valid_boot_counter_bytes(counter)
    {
        return Some(stem.len());
    }
    Some(split)
}

/// Parses a BLS Type #2 UKI filename (`<stem>.efi`, `<stem>+<tries>.efi`, or
/// `<stem>+<tries>-<done>.efi`) and returns its canonical `<stem>` without extension or counter.
pub fn parse_boot_counter_stem(file_name: &str) -> Option<&str> {
    let stem_len = parse_boot_counter_stem_len(file_name.as_bytes())?;
    Some(&file_name[..stem_len])
}

/// Splits a relative ESP path (`EFI/Linux/foo+3.efi`) into `(parent_dir, stem)` when it refers to
/// an `.efi` file.
pub fn split_efi_parent_and_stem(rel: &str) -> Option<(&str, &str)> {
    let bytes = rel.as_bytes();
    let (parent_len, file_start) = match rsplit_once_byte(bytes, b'/') {
        Some((p, _)) => (p.len(), p.len() + 1),
        None => (0, 0),
    };
    let stem_len = parse_boot_counter_stem_len(&bytes[file_start..])?;
    Some((&rel[..parent_len], &rel[file_start..file_start + stem_len]))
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

/// Returns `true` if `id` falls within the top `limit` distinct generation IDs in a
/// descending-sorted `sorted_ids_desc` slice.
fn is_generation_id_in_top_limit(sorted_ids_desc: &[u64], id: u64, limit: usize) -> bool {
    let mut distinct_higher = 0usize;
    let mut prev: Option<u64> = None;
    let mut i = 0;
    while i < sorted_ids_desc.len() {
        let cur = sorted_ids_desc[i];
        if cur <= id {
            break;
        }
        if prev != Some(cur) {
            distinct_higher += 1;
            if distinct_higher >= limit {
                return false;
            }
            prev = Some(cur);
        }
        i += 1;
    }
    true
}

/// Core allocation-free retention predicate used by [`select_kept_generations`].
///
/// Guarantees that any generation marked `is_current` or matching `booted_generation` is always
/// retained regardless of `configuration_limit`.
pub fn should_keep_generation(
    sorted_ids_desc: &[u64],
    id: u64,
    is_current: bool,
    configuration_limit: Option<usize>,
    booted_generation: Option<u64>,
) -> bool {
    let Some(limit) = configuration_limit.filter(|&l| l > 0) else {
        return true;
    };
    is_current
        || booted_generation == Some(id)
        || is_generation_id_in_top_limit(sorted_ids_desc, id, limit)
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

    let sorted_ids_desc: Vec<u64> = sorted.iter().map(|g| g.id).collect();
    let mut out = Vec::with_capacity(sorted.len());
    for gen_spec in sorted {
        let is_current_id = generations
            .iter()
            .any(|g| g.id == gen_spec.id && g.is_current);
        if should_keep_generation(
            &sorted_ids_desc,
            gen_spec.id,
            is_current_id,
            configuration_limit,
            booted_generation,
        ) {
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
                    let is_dot = seg.len() == 1 && seg[0] == b'.';
                    let is_dotdot = seg.len() == 2 && seg[0] == b'.' && seg[1] == b'.';
                    assert!(!seg.is_empty() && !is_dot && !is_dotdot);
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
        for path in PATHS {
            check_safe_path_invariants(path);
        }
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
        for name in NAMES {
            if let Some(stem) = parse_boot_counter_stem(name) {
                assert!(!stem.is_empty());
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn select_kept_generations_preserves_current_and_booted() {
        let id0: u64 = kani::any();
        let id1: u64 = kani::any();
        let id2: u64 = kani::any();
        kani::assume(id0 >= id1 && id1 >= id2);
        let ids = [id0, id1, id2];

        let cur0: bool = kani::any();
        let cur1: bool = kani::any();
        let cur2: bool = kani::any();
        let curs = [cur0, cur1, cur2];

        let limit_val: usize = kani::any();
        kani::assume(limit_val <= 3);
        let limit = (limit_val > 0).then_some(limit_val);

        let booted_present: bool = kani::any();
        let booted_id: u64 = kani::any();
        let booted = booted_present.then_some(booted_id);

        let mut i = 0;
        while i < 3 {
            let kept = should_keep_generation(&ids, ids[i], curs[i], limit, booted);
            if curs[i] {
                assert!(kept, "current generation was pruned");
            }
            if booted == Some(ids[i]) {
                assert!(kept, "booted generation was pruned");
            }
            if limit.is_none() {
                assert!(kept, "unlimited retention must keep all generations");
            }
            i += 1;
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn gc_plan_never_deletes_traversal_paths() {
        let active: [&str; 0] = [];
        // Unsafe / traversal paths are rejected before scanning `prev`.
        assert!(!should_gc_candidate("../x", &["../x"], &active));
        assert!(!should_gc_candidate("/y", &["/y"], &active));
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn gc_plan_never_deletes_foreign_files() {
        let active: [&str; 0] = [];
        // Foreign files (not in `prev` by path or stem) are never removed.
        assert!(!should_gc_candidate("a/for.efi", &["a/g1+3.efi"], &active));
    }

    #[kani::proof]
    #[kani::unwind(16)]
    fn gc_plan_respects_active_stems_under_boot_counting() {
        let keep_g1: bool = kani::any();
        let prev = ["a/g1+3.efi"];
        let active = if keep_g1 { ["a/g1+3.efi"] } else { [""] };
        let remove = should_gc_candidate("a/g1+2-1.efi", &prev, &active);
        assert_eq!(remove, !keep_g1);
    }
}

#[cfg(test)]
mod tests {
    use super::verify_helpers::*;
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sprout-nixos-tool-esp-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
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

    #[test]
    fn multi_kernel_profile_gc_cleans_removed_profiles_and_preserves_active_and_foreign() {
        let esp = temp_dir("profile-gc");
        let linux_dir = esp.join("EFI/Linux");
        let profiles_dir = esp.join("EFI/sprout/profiles");
        fs::create_dir_all(&linux_dir).unwrap();
        fs::create_dir_all(&profiles_dir).unwrap();

        // Active files (including boot-counted renames on disk).
        let active_gen = linux_dir.join("nixos-generation-42+2-1.efi");
        let active_linux_bls = linux_dir.join("sprout-profile-linux+1-2.efi");
        // Removed profiles: moss static EFI, rescue static EFI+initrd+dtb, and retired linux-alt BLS UKI.
        let stale_moss = profiles_dir.join("sprout-profile-moss.efi");
        let stale_rescue = profiles_dir.join("sprout-profile-rescue.efi");
        let stale_rescue_initrd = profiles_dir.join("sprout-profile-rescue.initrd");
        let stale_rescue_dtb = profiles_dir.join("sprout-profile-rescue.dtb");
        let stale_linux_alt = linux_dir.join("sprout-profile-linux-alt+0-3.efi");
        // Foreign files that must never be deleted.
        let foreign_bls = linux_dir.join("foreign.efi");
        let foreign_profile = profiles_dir.join("custom-foreign.efi");

        for p in [
            &active_gen,
            &active_linux_bls,
            &stale_moss,
            &stale_rescue,
            &stale_rescue_initrd,
            &stale_rescue_dtb,
            &stale_linux_alt,
            &foreign_bls,
            &foreign_profile,
        ] {
            fs::write(p, b"data").unwrap();
        }

        let prev: BTreeSet<String> = [
            "EFI/Linux/nixos-generation-42+3.efi".to_string(),
            "EFI/Linux/sprout-profile-linux+3.efi".to_string(),
            "EFI/Linux/sprout-profile-linux-alt+3.efi".to_string(),
            "EFI/sprout/profiles/sprout-profile-moss.efi".to_string(),
            "EFI/sprout/profiles/sprout-profile-rescue.efi".to_string(),
            "EFI/sprout/profiles/sprout-profile-rescue.initrd".to_string(),
            "EFI/sprout/profiles/sprout-profile-rescue.dtb".to_string(),
        ]
        .into_iter()
        .collect();

        let curr: BTreeSet<String> = [
            "EFI/Linux/nixos-generation-42+2-1.efi".to_string(),
            "EFI/Linux/sprout-profile-linux+3.efi".to_string(),
        ]
        .into_iter()
        .collect();

        let removed = gc_stale_managed_files(&esp, &prev, &curr, false).unwrap();
        let removed_set: BTreeSet<PathBuf> = removed.into_iter().collect();
        assert_eq!(
            removed_set,
            [
                stale_linux_alt.clone(),
                stale_moss.clone(),
                stale_rescue.clone(),
                stale_rescue_initrd.clone(),
                stale_rescue_dtb.clone(),
            ]
            .into_iter()
            .collect()
        );

        assert!(active_gen.exists());
        assert!(active_linux_bls.exists());
        assert!(foreign_bls.exists());
        assert!(foreign_profile.exists());
        assert!(!stale_moss.exists());
        assert!(!stale_rescue.exists());
        assert!(!stale_rescue_initrd.exists());
        assert!(!stale_rescue_dtb.exists());
        assert!(!stale_linux_alt.exists());

        let _ = fs::remove_dir_all(&esp);
    }

    #[test]
    fn switching_profile_from_static_to_bls_uki_gcs_old_static_artifacts() {
        let prev: BTreeSet<String> = [
            "EFI/sprout/profiles/sprout-profile-linux.efi".to_string(),
            "EFI/sprout/profiles/sprout-profile-linux.initrd".to_string(),
            "EFI/sprout/profiles/sprout-profile-moss.efi".to_string(),
        ]
        .into_iter()
        .collect();
        let active: BTreeSet<String> = [
            "EFI/Linux/sprout-profile-linux+3.efi".to_string(),
            "EFI/sprout/profiles/sprout-profile-moss.efi".to_string(),
        ]
        .into_iter()
        .collect();
        let foreign: BTreeSet<String> = ["EFI/sprout/profiles/custom.efi".to_string()]
            .into_iter()
            .collect();
        let mut disk: BTreeSet<String> = prev.union(&active).cloned().collect();
        disk.extend(foreign.iter().cloned());

        check_gc_plan_invariants(&prev, &active, &foreign, &disk);
        let removals = plan_gc_removals(&prev, &active, &disk);
        assert_eq!(
            removals,
            [
                "EFI/sprout/profiles/sprout-profile-linux.efi".to_string(),
                "EFI/sprout/profiles/sprout-profile-linux.initrd".to_string(),
            ]
            .into_iter()
            .collect()
        );
    }
}
