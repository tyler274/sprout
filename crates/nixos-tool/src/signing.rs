//! Idempotent PE Authenticode signing and verification (`sbsign` / `sbverify`).

use crate::esp::{sha256_file, write_bytes_atomic};
use crate::pki::PkiBundle;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Outcome of an idempotent sign-and-install operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignOutcome {
    /// Existing target matched the source digest and passed `sbverify`; left untouched.
    SkippedUpToDate,
    /// Target was signed, verified, and atomically installed.
    SignedAndInstalled,
}

/// Verifies that `efi_path` carries a valid Authenticode signature matching `pki.db_cert`.
pub fn verify_pe_signature(efi_path: &Path, pki: &PkiBundle) -> Result<bool> {
    let output = Command::new("sbverify")
        .arg("--cert")
        .arg(&pki.db_cert)
        .arg(efi_path)
        .output()
        .with_context(|| format!("unable to invoke sbverify on {}", efi_path.display()))?;
    Ok(output.status.success())
}

/// Signs `src_efi` with `pki` and atomically installs it to `dst_efi`, skipping work when
/// `dst_efi` already exists, its recorded source digest in `source_digests` matches, and
/// `sbverify` confirms a valid signature against `pki.db_cert`.
pub fn sign_and_install_idempotent(
    src_efi: &Path,
    dst_efi: &Path,
    rel_key: &str,
    pki: &PkiBundle,
    previous_digests: &BTreeMap<String, String>,
    new_digests: &mut BTreeMap<String, String>,
    dry_run: bool,
) -> Result<SignOutcome> {
    let src_digest = sha256_file(src_efi)?;
    new_digests.insert(rel_key.to_string(), src_digest.clone());

    if dst_efi.is_file()
        && previous_digests.get(rel_key) == Some(&src_digest)
        && verify_pe_signature(dst_efi, pki)?
    {
        return Ok(SignOutcome::SkippedUpToDate);
    }

    if dry_run {
        return Ok(SignOutcome::SignedAndInstalled);
    }

    if let Some(parent) = dst_efi.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("unable to create directory {}", parent.display()))?;
    }

    let tmp_signed = dst_efi.with_extension(format!("tmp-sign-{}.efi", std::process::id()));
    let output = Command::new("sbsign")
        .arg("--key")
        .arg(&pki.db_key)
        .arg("--cert")
        .arg(&pki.db_cert)
        .arg("--output")
        .arg(&tmp_signed)
        .arg(src_efi)
        .output()
        .with_context(|| format!("unable to invoke sbsign on {}", src_efi.display()))?;

    if !output.status.success() {
        let _ = fs::remove_file(&tmp_signed);
        bail!(
            "sbsign failed for {}: {}",
            src_efi.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }

    if !verify_pe_signature(&tmp_signed, pki)? {
        let _ = fs::remove_file(&tmp_signed);
        bail!(
            "sbverify rejected freshly signed binary {}",
            src_efi.display()
        );
    }

    let signed_bytes = fs::read(&tmp_signed)
        .with_context(|| format!("unable to read signed temp file {}", tmp_signed.display()))?;
    let _ = fs::remove_file(&tmp_signed);
    write_bytes_atomic(dst_efi, &signed_bytes)?;

    Ok(SignOutcome::SignedAndInstalled)
}
