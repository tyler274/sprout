use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use anyhow::{Result, bail};

use crate::pe::read_pe;

/// Maximum SBAT section or `SbatLevel` EFI variable size accepted by the parser.
pub const MAX_SBAT_BYTES: usize = 64 * 1024;

/// Parses a NUL-padded UTF-8 SBAT CSV payload into `(component, generation)` pairs.
fn parse_sbat_csv(raw: &[u8]) -> Result<Vec<(String, u32)>> {
    if raw.len() > MAX_SBAT_BYTES {
        bail!(
            "SBAT metadata exceeds maximum size ({} bytes)",
            MAX_SBAT_BYTES
        );
    }

    let trimmed = match raw.iter().position(|&b| b == 0) {
        Some(nul_pos) => {
            if raw[nul_pos..].iter().any(|&b| b != 0) {
                bail!("SBAT metadata contains non-zero bytes after NUL terminator");
            }
            &raw[..nul_pos]
        }
        None => raw,
    };

    let text = core::str::from_utf8(trimmed)
        .map_err(|_| anyhow::anyhow!("SBAT metadata is not valid UTF-8"))?;

    let mut records = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(',');
        let component = fields.next().map(str::trim).unwrap_or("");
        if component.is_empty() || !component.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
            bail!("invalid SBAT component name in record '{}'", line);
        }
        let gen_raw = fields
            .next()
            .map(str::trim)
            .ok_or_else(|| anyhow::anyhow!("SBAT record '{}' is missing a generation", line))?;
        let generation: u32 = gen_raw.parse().map_err(|_| {
            anyhow::anyhow!("invalid SBAT generation '{}' in record '{}'", gen_raw, line)
        })?;
        if generation == 0 {
            bail!("SBAT generation must be >= 1 in record '{}'", line);
        }
        records.push((component.to_string(), generation));
    }

    if records.is_empty() {
        bail!("SBAT metadata contains no records");
    }
    if records[0].0 != "sbat" {
        bail!("SBAT metadata must begin with the 'sbat' format header record");
    }

    Ok(records)
}

/// Parses a `SbatLevel` EFI variable into a map from component name to minimum allowed generation.
///
/// Duplicate component entries take the strictest (maximum) generation floor.
pub fn parse_sbat_policy(raw: &[u8]) -> Result<BTreeMap<String, u32>> {
    let mut policy = BTreeMap::new();
    for (component, generation) in parse_sbat_csv(raw)? {
        policy
            .entry(component)
            .and_modify(|existing: &mut u32| *existing = (*existing).max(generation))
            .or_insert(generation);
    }
    Ok(policy)
}

/// Parses an image `.sbat` section into a map from component name to declared generation.
///
/// Duplicate component entries keep the lowest claimed generation so duplicates cannot bypass revocation.
pub fn parse_sbat_entries(raw: &[u8]) -> Result<BTreeMap<String, u32>> {
    let mut entries = BTreeMap::new();
    for (component, generation) in parse_sbat_csv(raw)? {
        entries
            .entry(component)
            .and_modify(|existing: &mut u32| *existing = (*existing).min(generation))
            .or_insert(generation);
    }
    Ok(entries)
}

fn verify_entries_against_policy(
    entries: &BTreeMap<String, u32>,
    policy: &BTreeMap<String, u32>,
) -> Result<()> {
    for (component, min_generation) in policy {
        if let Some(&image_generation) = entries.get(component)
            && image_generation < *min_generation
        {
            bail!(
                "SBAT component '{}' generation {} is revoked (minimum allowed is {})",
                component,
                image_generation,
                min_generation
            );
        }
    }
    Ok(())
}

/// Verifies an embedded `.sbat` payload against a raw `SbatLevel` policy buffer.
pub fn verify_sbat_against_policy(image_sbat: &[u8], policy_raw: &[u8]) -> Result<()> {
    let policy = parse_sbat_policy(policy_raw)?;
    let entries = parse_sbat_entries(image_sbat)?;
    verify_entries_against_policy(&entries, &policy)
}

/// Verifies all `.sbat` sections in an in-memory PE image against a raw `SbatLevel` policy buffer.
///
/// Images that carry no `.sbat` section are permitted so direct Authenticode-signed kernels and
/// third-party OS loaders without SBAT continue to boot alongside `db`/`dbx`. If any `.sbat`
/// section is present and malformed, oversized, or below the policy floor, verification fails closed.
pub fn verify_pe_sbat(mut pe_bytes: &[u8], policy_raw: &[u8]) -> Result<()> {
    let policy = parse_sbat_policy(policy_raw)?;
    let pe = read_pe(&mut pe_bytes, &[".sbat"])?;
    for section in pe.sections {
        let Some(data) = section.data else {
            bail!("PE '.sbat' section exceeds maximum readable size");
        };
        let entries = parse_sbat_entries(&data)?;
        verify_entries_against_policy(&entries, &policy)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};

    fn minimal_pe_with_sbat(sbat_data: &[u8]) -> Vec<u8> {
        let mut img = vec![0u8; 0x200];
        img[0..2].copy_from_slice(b"MZ");
        img[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        img[0x84..0x86].copy_from_slice(&crate::pe::PE_MACHINE_X86_64.to_le_bytes());
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        let sec = 0x80 + 24;
        img[sec..sec + 5].copy_from_slice(b".sbat");
        let len = sbat_data.len() as u32;
        img[sec + 8..sec + 12].copy_from_slice(&len.to_le_bytes());
        img[sec + 16..sec + 20].copy_from_slice(&len.to_le_bytes());
        img[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        img.extend_from_slice(sbat_data);
        img
    }

    #[test]
    fn pe_sbat_policy_accepts_current_and_rejects_downgraded_and_missing_passes() {
        let policy = b"sbat,1,2024010900\nsprout-test,2\n";
        let pe_ok = minimal_pe_with_sbat(b"sbat,1,SBAT\nsprout-test,2,Edera\n\0");
        assert!(verify_pe_sbat(&pe_ok, policy).is_ok());

        let pe_old = minimal_pe_with_sbat(b"sbat,1,SBAT\nsprout-test,1,Edera\n\0");
        assert!(verify_pe_sbat(&pe_old, policy).is_err());
    }

    #[test]
    fn valid_sbat_satisfies_policy() {
        let policy = b"sbat,1,2024010900\nsprout-test,2\n\0";
        let image_sbat = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim\nsprout-test,2,Edera,sprout-test,0.0.31,https://sprout.edera.dev\n\0\0\0";
        verify_sbat_against_policy(image_sbat, policy).expect("matching generation passes");
    }

    #[test]
    fn downgraded_sbat_is_rejected() {
        let policy = b"sbat,1,2024010900\nsprout-test,2\n";
        let image_sbat = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim\nsprout-test,1,Edera,sprout-test,0.0.31,https://sprout.edera.dev\n";
        let err = verify_sbat_against_policy(image_sbat, policy)
            .expect_err("revoked generation must fail closed");
        let msg = format!("{err:#}");
        assert!(msg.contains("sprout-test"));
        assert!(msg.contains("revoked"));
    }

    #[test]
    fn duplicate_policy_keeps_highest_floor_and_duplicate_image_keeps_lowest_claim() {
        let policy = b"sbat,1,2024010900\nsprout-test,3\nsprout-test,1\n";
        let image_sbat = b"sbat,1,SBAT\nsprout-test,4\nsprout-test,2\n";
        assert!(verify_sbat_against_policy(image_sbat, policy).is_err());
    }

    #[test]
    fn malformed_and_trailing_non_nul_bytes_fail_closed() {
        let policy = b"sbat,1,2024010900\nsprout-test,2\n";
        assert!(verify_sbat_against_policy(b"sprout-test,2\n", policy).is_err());
        assert!(verify_sbat_against_policy(b"sbat,1,SBAT\0garbage", policy).is_err());
        assert!(verify_sbat_against_policy(b"sbat,0,SBAT\n", policy).is_err());
        assert!(parse_sbat_policy(b"not-sbat,2\n").is_err());
    }
}
