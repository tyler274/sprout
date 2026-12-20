//! Secure Boot PKI bundle resolution (`sbctl`-compatible layouts).

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Resolved Secure Boot `db` signing keypair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiBundle {
    pub root: PathBuf,
    pub db_key: PathBuf,
    pub db_cert: PathBuf,
}

impl PkiBundle {
    /// Resolves `db.key` and `db.pem` inside `pki_root`.
    ///
    /// Supports:
    /// 1. Canonical `sbctl >= 0.15` layout: `<pki>/keys/db/db.{key,pem}`
    /// 2. Legacy/nested layout: `<pki>/db/db.{key,pem}`
    /// 3. Flat layout: `<pki>/db.{key,pem}`
    pub fn discover(pki_root: &Path) -> Result<Self> {
        let candidates = [
            (
                pki_root.join("keys/db/db.key"),
                pki_root.join("keys/db/db.pem"),
            ),
            (pki_root.join("db/db.key"), pki_root.join("db/db.pem")),
            (pki_root.join("db.key"), pki_root.join("db.pem")),
        ];

        for (key, cert) in candidates {
            if key.is_file() && cert.is_file() {
                return Ok(Self {
                    root: pki_root.to_path_buf(),
                    db_key: key,
                    db_cert: cert,
                });
            }
        }

        bail!(
            "unable to locate Secure Boot db keypair (db.key / db.pem) under {}",
            pki_root.display()
        )
    }

    /// Generates Secure Boot keys in `pki_root` using `sbctl` when `auto_generate_keys` is enabled
    /// and no keypair exists yet. Uses an isolated temporary config pointing strictly at `pki_root`
    /// so unrelated host keystores are never modified.
    pub fn ensure_keys(pki_root: &Path, auto_generate: bool) -> Result<Self> {
        if let Ok(bundle) = Self::discover(pki_root) {
            return Ok(bundle);
        }
        if !auto_generate {
            return Self::discover(pki_root);
        }

        std::fs::create_dir_all(pki_root)
            .with_context(|| format!("unable to create PKI directory {}", pki_root.display()))?;
        let conf_path = pki_root.join(".sprout-sbctl.conf");
        let conf_body = format!(
            "keydir: {}/keys\nguid: {}/GUID\nfiles_db: {}/files.db\nbundles_db: {}/bundles.db\n",
            pki_root.display(),
            pki_root.display(),
            pki_root.display(),
            pki_root.display()
        );
        std::fs::write(&conf_path, conf_body).with_context(|| {
            format!(
                "unable to write temporary sbctl config {}",
                conf_path.display()
            )
        })?;

        let status = Command::new("sbctl")
            .arg("--disable-landlock")
            .arg("--config")
            .arg(&conf_path)
            .arg("create-keys")
            .status()
            .context("unable to invoke sbctl create-keys")?;
        let _ = std::fs::remove_file(&conf_path);

        if !status.success() {
            bail!("sbctl create-keys failed with status {}", status);
        }

        Self::discover(pki_root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sprout-nixos-tool-pki-{}-{}-{}",
            tag,
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discovers_canonical_sbctl_layout() {
        let root = temp_dir("canonical");
        let db_dir = root.join("keys/db");
        fs::create_dir_all(&db_dir).unwrap();
        fs::write(db_dir.join("db.key"), b"key").unwrap();
        fs::write(db_dir.join("db.pem"), b"cert").unwrap();

        let pki = PkiBundle::discover(&root).unwrap();
        assert_eq!(pki.db_key, db_dir.join("db.key"));
        assert_eq!(pki.db_cert, db_dir.join("db.pem"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn discovers_flat_layout() {
        let root = temp_dir("flat");
        fs::write(root.join("db.key"), b"key").unwrap();
        fs::write(root.join("db.pem"), b"cert").unwrap();

        let pki = PkiBundle::discover(&root).unwrap();
        assert_eq!(pki.db_key, root.join("db.key"));
        assert_eq!(pki.db_cert, root.join("db.pem"));
        let _ = fs::remove_dir_all(&root);
    }
}
