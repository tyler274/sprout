//! SBAT-style signed Vulnerable Driver Blocklist parser, anti-rollback checker, and matcher.
//!
//! Pure-safe `#![no_std]` implementation without external crypto dependencies:
//! callers supply a detached signature verification callback so signature checks
//! always run before parsed revocation rules are trusted.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use anyhow::{Result, bail};

use crate::pe::read_pe;

/// Maximum accepted blocklist payload size in bytes.
pub const MAX_BLOCKLIST_BYTES: usize = 64 * 1024;
/// Maximum number of revocation rules accepted in a single blocklist.
pub const MAX_BLOCKLIST_ENTRIES: usize = 1024;
/// Supported blocklist CSV format version (`vdb,1,<epoch>`).
pub const BLOCKLIST_FORMAT_VERSION: u32 = 1;
/// Encoded byte length of the persistent NV anti-rollback epoch record (`b"VDB1"` + `u32` LE).
pub const BLOCKLIST_NV_EPOCH_BYTES: usize = 8;
/// Magic prefix guarding persistent NV anti-rollback epoch storage against uninitialized garbage.
const BLOCKLIST_NV_EPOCH_MAGIC: [u8; 4] = *b"VDB1";

/// Encodes a non-zero blocklist epoch into the 8-byte persistent NV format (`b"VDB1"` + LE `u32`).
#[inline]
pub fn encode_nv_epoch(epoch: u32) -> [u8; BLOCKLIST_NV_EPOCH_BYTES] {
    let e = epoch.to_le_bytes();
    [
        BLOCKLIST_NV_EPOCH_MAGIC[0],
        BLOCKLIST_NV_EPOCH_MAGIC[1],
        BLOCKLIST_NV_EPOCH_MAGIC[2],
        BLOCKLIST_NV_EPOCH_MAGIC[3],
        e[0],
        e[1],
        e[2],
        e[3],
    ]
}

/// Allocation-free decoder for the 8-byte persistent NV anti-rollback epoch record.
///
/// Returns `None` on wrong length, bad magic, or zero epoch.
#[inline]
pub const fn decode_nv_epoch_opt(raw: &[u8]) -> Option<u32> {
    if raw.len() != BLOCKLIST_NV_EPOCH_BYTES {
        return None;
    }
    if raw[0] != BLOCKLIST_NV_EPOCH_MAGIC[0]
        || raw[1] != BLOCKLIST_NV_EPOCH_MAGIC[1]
        || raw[2] != BLOCKLIST_NV_EPOCH_MAGIC[2]
        || raw[3] != BLOCKLIST_NV_EPOCH_MAGIC[3]
    {
        return None;
    }
    let epoch = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if epoch == 0 {
        return None;
    }
    Some(epoch)
}

/// Decodes and validates an 8-byte persistent NV anti-rollback epoch record.
///
/// Rejects wrong length, bad magic, or zero epoch fail-closed.
#[inline]
pub fn decode_nv_epoch(raw: &[u8]) -> Result<u32> {
    decode_nv_epoch_opt(raw).ok_or_else(|| {
        anyhow::anyhow!(
            "corrupt driver blocklist NV epoch record (expected 8-byte 'VDB1' + non-zero u32 LE)"
        )
    })
}

/// Computes the strictest effective minimum blocklist epoch from config and persistent NV storage.
#[inline]
pub const fn effective_min_epoch(config_min_epoch: u32, nv_min_epoch: Option<u32>) -> u32 {
    let nv = match nv_min_epoch {
        Some(v) => v,
        None => 1,
    };
    let floor = if config_min_epoch > nv {
        config_min_epoch
    } else {
        nv
    };
    if floor == 0 { 1 } else { floor }
}

/// Returns the new persistent NV epoch when `installed_epoch` strictly advances past `current_nv`.
#[inline]
pub const fn next_nv_epoch(current_nv: Option<u32>, installed_epoch: u32) -> Option<u32> {
    let cur = match current_nv {
        Some(v) => v,
        None => 0,
    };
    if installed_epoch > cur && installed_epoch > 0 {
        Some(installed_epoch)
    } else {
        None
    }
}

/// Returns `true` if `new_epoch` would roll back below `stored_min_epoch`.
#[inline]
pub const fn is_list_rollback(new_epoch: u32, stored_min_epoch: u32) -> bool {
    new_epoch < stored_min_epoch
}

/// Returns `true` if a driver's declared `driver_epoch` is revoked by `min_epoch`.
#[inline]
pub const fn is_epoch_revoked(driver_epoch: u32, min_epoch: u32) -> bool {
    driver_epoch < min_epoch
}

/// Decodes a single ASCII hexadecimal nibble (`0-9`, `a-f`, `A-F`).
#[inline]
pub const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes a pair of ASCII hex nibbles into one byte.
#[inline]
pub const fn hex_decode_byte(hi: u8, lo: u8) -> Option<u8> {
    let Some(h) = hex_nibble(hi) else {
        return None;
    };
    let Some(l) = hex_nibble(lo) else {
        return None;
    };
    Some((h << 4) | l)
}

/// Decodes an even-length ASCII hex string into bytes.
fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        bail!("invalid hex value '{}': must be non-empty even length", s);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let b = hex_decode_byte(bytes[i], bytes[i + 1])
            .ok_or_else(|| anyhow::anyhow!("invalid hex byte in '{}'", s))?;
        out.push(b);
        i += 2;
    }
    Ok(out)
}

/// Decodes an exact 64-character ASCII hex string into a 32-byte SHA-256 digest.
fn decode_sha256_hex(s: &str) -> Result<[u8; 32]> {
    let decoded = decode_hex(s)?;
    decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("SHA-256 digest '{}' must be exactly 32 bytes (64 hex)", s))
}

fn is_valid_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

/// Driver identity metadata checked against a [`DriverBlocklist`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverMetadata<'a> {
    /// SHA-256 digest of the driver binary.
    pub sha256: [u8; 32],
    /// Raw Authenticode signer certificate serial bytes (non-empty when signed).
    pub signer_serial: &'a [u8],
    /// Security generation / epoch claimed by the driver.
    pub epoch: u32,
    /// Component or build identifier (SBAT-style ASCII token).
    pub build_id: &'a str,
}

/// Individual revocation entry parsed from a vulnerable driver blocklist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlocklistRule {
    /// Exact driver binary SHA-256 digest revocation.
    Sha256([u8; 32]),
    /// Signer certificate serial number revocation.
    SignerSerial(Vec<u8>),
    /// Minimum allowed security epoch for a given `build_id`.
    EpochFloor {
        /// Driver component/build identifier.
        build_id: String,
        /// Strict minimum allowed epoch (`epoch < min_epoch` is rejected).
        min_epoch: u32,
    },
    /// Exact `build_id` revocation regardless of epoch.
    BuildId(String),
}

/// Reason a driver was rejected by [`DriverBlocklist::check_driver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlocklistRejection {
    /// Driver image SHA-256 digest matched a revocation rule.
    RevokedSha256([u8; 32]),
    /// Driver signer certificate serial matched a revocation rule.
    RevokedSignerSerial,
    /// Driver security epoch is below the required floor for `build_id`.
    EpochTooOld {
        /// Matching driver build identifier.
        build_id: String,
        /// Epoch declared by the driver.
        driver_epoch: u32,
        /// Minimum epoch permitted by the blocklist.
        min_epoch: u32,
    },
    /// Driver `build_id` is unconditionally revoked.
    RevokedBuildId(String),
}

/// Parsed and validated SBAT-style Vulnerable Driver Blocklist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriverBlocklist {
    /// Format version (always [`BLOCKLIST_FORMAT_VERSION`]).
    pub format_version: u32,
    /// Monotonic blocklist security epoch (`>= 1`).
    pub list_epoch: u32,
    /// Parsed revocation rules.
    pub rules: Vec<BlocklistRule>,
}

impl DriverBlocklist {
    /// Verifies the detached `signature` via `verify_sig`, enforces anti-rollback against
    /// `stored_min_epoch`, and parses the blocklist fail-closed.
    pub fn verify_and_parse<F>(
        raw: &[u8],
        signature: &[u8],
        stored_min_epoch: u32,
        verify_sig: F,
    ) -> Result<Self>
    where
        F: FnOnce(&[u8], &[u8]) -> bool,
    {
        if signature.is_empty() {
            bail!("driver blocklist signature is empty");
        }
        if !verify_sig(raw, signature) {
            bail!("driver blocklist signature verification failed");
        }
        let parsed = Self::parse_unsigned(raw)?;
        if is_list_rollback(parsed.list_epoch, stored_min_epoch) {
            bail!(
                "driver blocklist epoch {} is older than stored minimum {}",
                parsed.list_epoch,
                stored_min_epoch
            );
        }
        Ok(parsed)
    }

    /// Parses a NUL-padded UTF-8 blocklist CSV without checking signatures.
    ///
    /// Prefer [`Self::verify_and_parse`] for untrusted inputs.
    pub fn parse_unsigned(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_BLOCKLIST_BYTES {
            bail!(
                "driver blocklist exceeds maximum size ({} bytes)",
                MAX_BLOCKLIST_BYTES
            );
        }
        let trimmed = match raw.iter().position(|&b| b == 0) {
            Some(nul_pos) => {
                if raw[nul_pos..].iter().any(|&b| b != 0) {
                    bail!("driver blocklist contains non-zero bytes after NUL terminator");
                }
                &raw[..nul_pos]
            }
            None => raw,
        };
        let text = core::str::from_utf8(trimmed)
            .map_err(|_| anyhow::anyhow!("driver blocklist is not valid UTF-8"))?;

        let mut format_version: Option<u32> = None;
        let mut list_epoch: Option<u32> = None;
        let mut rules: Vec<BlocklistRule> = Vec::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split(',').map(str::trim).collect();
            if format_version.is_none() {
                if fields.len() != 3 || fields[0] != "vdb" {
                    bail!("driver blocklist must begin with 'vdb,1,<epoch>' header");
                }
                let version: u32 = fields[1]
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid blocklist version '{}'", fields[1]))?;
                if version != BLOCKLIST_FORMAT_VERSION {
                    bail!("unsupported driver blocklist version {}", version);
                }
                let epoch: u32 = fields[2]
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid blocklist epoch '{}'", fields[2]))?;
                if epoch == 0 {
                    bail!("driver blocklist epoch must be >= 1");
                }
                format_version = Some(version);
                list_epoch = Some(epoch);
                continue;
            }

            if rules.len() >= MAX_BLOCKLIST_ENTRIES {
                bail!(
                    "driver blocklist exceeds maximum rule count ({})",
                    MAX_BLOCKLIST_ENTRIES
                );
            }

            match fields.as_slice() {
                ["sha256", digest_hex] => {
                    rules.push(BlocklistRule::Sha256(decode_sha256_hex(digest_hex)?));
                }
                ["serial", serial_hex] => {
                    rules.push(BlocklistRule::SignerSerial(decode_hex(serial_hex)?));
                }
                ["epoch", build_id, min_epoch_raw] => {
                    if !is_valid_token(build_id) {
                        bail!("invalid build_id '{}' in epoch rule", build_id);
                    }
                    let min_epoch: u32 = min_epoch_raw
                        .parse()
                        .map_err(|_| anyhow::anyhow!("invalid min_epoch '{}'", min_epoch_raw))?;
                    if min_epoch == 0 {
                        bail!("epoch rule min_epoch must be >= 1 for '{}'", build_id);
                    }
                    // Duplicate build_id epoch floors take the strictest (maximum) floor.
                    if let Some(BlocklistRule::EpochFloor {
                        min_epoch: existing,
                        ..
                    }) = rules.iter_mut().find(|r| {
                        matches!(r, BlocklistRule::EpochFloor { build_id: id, .. } if id == build_id)
                    }) {
                        *existing = (*existing).max(min_epoch);
                    } else {
                        rules.push(BlocklistRule::EpochFloor {
                            build_id: (*build_id).to_string(),
                            min_epoch,
                        });
                    }
                }
                ["build_id", build_id] => {
                    if !is_valid_token(build_id) {
                        bail!("invalid build_id '{}' in build_id rule", build_id);
                    }
                    rules.push(BlocklistRule::BuildId((*build_id).to_string()));
                }
                _ => bail!("invalid or unrecognized blocklist record '{}'", line),
            }
        }

        match (format_version, list_epoch) {
            (Some(format_version), Some(list_epoch)) => Ok(Self {
                format_version,
                list_epoch,
                rules,
            }),
            _ => bail!("driver blocklist contains no header record"),
        }
    }

    /// Evaluates `driver` against all rules, returning the first matching [`BlocklistRejection`].
    pub fn check_driver(&self, driver: &DriverMetadata<'_>) -> Result<(), BlocklistRejection> {
        for rule in &self.rules {
            match rule {
                BlocklistRule::Sha256(revoked) if *revoked == driver.sha256 => {
                    return Err(BlocklistRejection::RevokedSha256(*revoked));
                }
                BlocklistRule::SignerSerial(serial)
                    if !driver.signer_serial.is_empty()
                        && serial.as_slice() == driver.signer_serial =>
                {
                    return Err(BlocklistRejection::RevokedSignerSerial);
                }
                BlocklistRule::BuildId(id) if id == driver.build_id => {
                    return Err(BlocklistRejection::RevokedBuildId(id.clone()));
                }
                BlocklistRule::EpochFloor {
                    build_id,
                    min_epoch,
                } if build_id == driver.build_id && is_epoch_revoked(driver.epoch, *min_epoch) => {
                    return Err(BlocklistRejection::EpochTooOld {
                        build_id: build_id.clone(),
                        driver_epoch: driver.epoch,
                        min_epoch: *min_epoch,
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Extracts a single `.vdb` vulnerable driver blocklist section from an in-memory PE image.
///
/// Returns `Ok(None)` if the PE carries no `.vdb` section. Rejects oversized or duplicate `.vdb`
/// sections so ambiguous containers fail closed.
pub fn extract_pe_vdb(mut pe_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
    let pe = read_pe(&mut pe_bytes, &[".vdb"])?;
    match pe.sections.as_slice() {
        [] => Ok(None),
        [section] => {
            let Some(data) = section.data.as_ref() else {
                bail!("PE '.vdb' section exceeds maximum readable size");
            };
            Ok(Some(data.clone()))
        }
        _ => bail!("PE image contains multiple '.vdb' sections"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SHA: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn sample_digest() -> [u8; 32] {
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = (i as u8) + 1;
        }
        d
    }

    #[test]
    fn parses_verifies_and_matches_all_rule_kinds() {
        let csv = alloc::format!(
            "vdb,1,5\n\
             # vulnerable sample entries\n\
             sha256,{TEST_SHA}\n\
             serial,deadbeef\n\
             epoch,nvme-drv,3\n\
             epoch,nvme-drv,7\n\
             build_id,bad-drv-2024\n\0\0"
        );
        let list = DriverBlocklist::verify_and_parse(csv.as_bytes(), b"sig", 5, |raw, sig| {
            !raw.is_empty() && sig == b"sig"
        })
        .unwrap();
        assert_eq!(list.list_epoch, 5);
        assert_eq!(list.rules.len(), 4);

        // SHA-256 match
        assert_eq!(
            list.check_driver(&DriverMetadata {
                sha256: sample_digest(),
                signer_serial: &[],
                epoch: 99,
                build_id: "clean",
            }),
            Err(BlocklistRejection::RevokedSha256(sample_digest()))
        );
        // Serial match
        assert_eq!(
            list.check_driver(&DriverMetadata {
                sha256: [0xff; 32],
                signer_serial: &[0xde, 0xad, 0xbe, 0xef],
                epoch: 99,
                build_id: "clean",
            }),
            Err(BlocklistRejection::RevokedSignerSerial)
        );
        // Epoch floor keeps max(3, 7) = 7
        assert_eq!(
            list.check_driver(&DriverMetadata {
                sha256: [0xaa; 32],
                signer_serial: &[],
                epoch: 6,
                build_id: "nvme-drv",
            }),
            Err(BlocklistRejection::EpochTooOld {
                build_id: "nvme-drv".to_string(),
                driver_epoch: 6,
                min_epoch: 7,
            })
        );
        assert!(
            list.check_driver(&DriverMetadata {
                sha256: [0xaa; 32],
                signer_serial: &[],
                epoch: 7,
                build_id: "nvme-drv",
            })
            .is_ok()
        );
        // Build ID match
        assert_eq!(
            list.check_driver(&DriverMetadata {
                sha256: [0xbb; 32],
                signer_serial: &[],
                epoch: 99,
                build_id: "bad-drv-2024",
            }),
            Err(BlocklistRejection::RevokedBuildId(
                "bad-drv-2024".to_string()
            ))
        );
    }

    #[test]
    fn fails_closed_on_bad_signature_rollback_and_corruption() {
        let csv =
            b"vdb,1,4\nsha256,0000000000000000000000000000000000000000000000000000000000000000\n";
        assert!(DriverBlocklist::verify_and_parse(csv, b"", 1, |_, _| true).is_err());
        assert!(DriverBlocklist::verify_and_parse(csv, b"sig", 1, |_, _| false).is_err());
        assert!(DriverBlocklist::verify_and_parse(csv, b"sig", 5, |_, _| true).is_err());
        assert!(DriverBlocklist::parse_unsigned(b"vdb,2,1\n").is_err());
        assert!(DriverBlocklist::parse_unsigned(b"vdb,1,0\n").is_err());
        assert!(DriverBlocklist::parse_unsigned(b"vdb,1,1\n\0X").is_err());
        assert!(DriverBlocklist::parse_unsigned(b"vdb,1,1\nunknown,foo\n").is_err());
        assert!(DriverBlocklist::parse_unsigned(b"vdb,1,1\nsha256,abcd\n").is_err());
        assert!(DriverBlocklist::parse_unsigned(b"vdb,1,1\nepoch,foo,0\n").is_err());
    }

    #[test]
    fn extracts_single_vdb_section_from_pe() {
        let payload = b"vdb,1,3\nserial,deadbeef\n\0";
        let mut img = alloc::vec![0u8; 0x200];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x84..0x86].copy_from_slice(&crate::pe::PE_MACHINE_X86_64.to_le_bytes());
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        let sec = 0x80 + 24;
        img[sec..sec + 4].copy_from_slice(b".vdb");
        let len = payload.len() as u32;
        img[sec + 8..sec + 12].copy_from_slice(&len.to_le_bytes());
        img[sec + 16..sec + 20].copy_from_slice(&len.to_le_bytes());
        img[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        img.extend_from_slice(payload);

        let extracted = extract_pe_vdb(&img)
            .expect("valid PE .vdb extracts")
            .expect("section present");
        assert_eq!(extracted.as_slice(), payload);
        let parsed = DriverBlocklist::parse_unsigned(&extracted).unwrap();
        assert_eq!(parsed.list_epoch, 3);
    }

    #[test]
    fn nv_epoch_codec_and_ratchet_enforces_monotonicity() {
        let enc = encode_nv_epoch(9);
        assert_eq!(decode_nv_epoch(&enc).unwrap(), 9);
        assert!(decode_nv_epoch(&[0; 4]).is_err());
        assert!(decode_nv_epoch(b"BAD1\x01\x00\x00\x00").is_err());
        assert!(decode_nv_epoch(&encode_nv_epoch(0)).is_err());

        assert_eq!(effective_min_epoch(0, None), 1);
        assert_eq!(effective_min_epoch(5, None), 5);
        assert_eq!(effective_min_epoch(3, Some(8)), 8);
        assert_eq!(effective_min_epoch(10, Some(8)), 10);

        assert_eq!(next_nv_epoch(None, 0), None);
        assert_eq!(next_nv_epoch(None, 1), Some(1));
        assert_eq!(next_nv_epoch(Some(8), 8), None);
        assert_eq!(next_nv_epoch(Some(8), 7), None);
        assert_eq!(next_nv_epoch(Some(8), 9), Some(9));
    }
}
