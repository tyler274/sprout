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

/// Parses a BLS Type #2 UKI filename (`<stem>.efi`, `<stem>+<tries>.efi`, or
/// `<stem>+<tries>-<done>.efi`) and returns its canonical `<stem>` without extension or counter.
pub fn parse_boot_counter_stem(file_name: &str) -> Option<&str> {
    let lower = file_name.to_ascii_lowercase();
    if !lower.ends_with(".efi") || file_name.len() <= 4 {
        return None;
    }
    let without_ext = &file_name[..file_name.len() - 4];
    if let Some((stem, counter)) = without_ext.rsplit_once('+')
        && !stem.is_empty()
        && is_valid_boot_counter(counter)
    {
        return Some(stem);
    }
    Some(without_ext)
}

fn is_valid_boot_counter(counter: &str) -> bool {
    if let Some((left, done)) = counter.split_once('-') {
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
pub fn split_efi_parent_and_stem(rel: &str) -> Option<(String, String)> {
    let (parent, file_name) = match rel.rsplit_once('/') {
        Some((p, f)) => (p.to_string(), f),
        None => (String::new(), rel),
    };
    let stem = parse_boot_counter_stem(file_name)?;
    Some((parent, stem.to_string()))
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
    if recorded_rel.starts_with('/') || recorded_rel.contains("..") {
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
        esp_root.join(&parent)
    };
    let variants = find_boot_counted_variants(&dir, &stem)?;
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
    let mut sorted: Vec<&GenerationSpec> = generations.iter().collect();
    sorted.sort_by(|a, b| b.id.cmp(&a.id).then_with(|| a.profile.cmp(&b.profile)));

    let Some(limit) = configuration_limit.filter(|&l| l > 0) else {
        return sorted;
    };

    // Determine the top `limit` distinct generation IDs, always preserving current and booted IDs.
    let mut kept_ids = BTreeSet::new();
    for gen_spec in &sorted {
        if kept_ids.len() < limit {
            kept_ids.insert(gen_spec.id);
        }
    }
    for gen_spec in &sorted {
        if gen_spec.is_current {
            kept_ids.insert(gen_spec.id);
        }
    }
    if let Some(booted) = booted_generation {
        kept_ids.insert(booted);
    }

    sorted
        .into_iter()
        .filter(|gen_spec| kept_ids.contains(&gen_spec.id))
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
    let active_stems: BTreeSet<(String, String)> = active_managed
        .iter()
        .filter_map(|rel| split_efi_parent_and_stem(rel))
        .collect();

    let mut removed = Vec::new();
    let mut seen_removed = BTreeSet::new();

    for rel in previous_managed.difference(active_managed) {
        // Refuse any path traversal or absolute path even if state file was corrupted.
        if rel.starts_with('/') || rel.contains("..") {
            continue;
        }
        let full = esp_root.join(rel);
        if full.is_file() && seen_removed.insert(full.clone()) {
            if !dry_run {
                fs::remove_file(&full).with_context(|| {
                    format!("unable to remove stale ESP file {}", full.display())
                })?;
            }
            removed.push(full);
        }

        // If a previously managed UKI was renamed in place by Sprout or `systemd-bless-boot`
        // (e.g. `foo+3.efi` -> `foo+0-3.efi` or `foo.efi`) and its stem is no longer active,
        // prune the renamed variant as well.
        if let Some((parent, stem)) = split_efi_parent_and_stem(rel)
            && !active_stems.contains(&(parent.clone(), stem.clone()))
        {
            let dir = if parent.is_empty() {
                esp_root.to_path_buf()
            } else {
                esp_root.join(&parent)
            };
            for variant in find_boot_counted_variants(&dir, &stem)? {
                let candidate = dir.join(&variant);
                if candidate.is_file() && seen_removed.insert(candidate.clone()) {
                    if !dry_run {
                        fs::remove_file(&candidate).with_context(|| {
                            format!(
                                "unable to remove stale boot-counted ESP file {}",
                                candidate.display()
                            )
                        })?;
                    }
                    removed.push(candidate);
                }
            }
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_gen(id: u64, is_current: bool) -> GenerationSpec {
        GenerationSpec {
            id,
            profile: None,
            title: "NixOS".into(),
            version: format!("Generation {}", id),
            sort_key: "nixos".into(),
            kernel: PathBuf::from(format!("/nix/store/{}-bzImage", id)),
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
