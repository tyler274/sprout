#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::{env, fs};

pub use philia093::{
    BootHandoffContract, BootPoolKind, ContractError, DmaPolicy, DrtmPolicy, PHILIA_BOOT_NAME,
    PHILIA_HANDOFF_MAGIC, PHILIA_HANDOFF_SCHEMA_VERSION, PHILIA_VERSION,
};

/// Validates a [`BootHandoffContract`] and formats a deterministic key=value metadata summary
/// suitable for build diagnostics and installer manifests.
pub fn format_handoff_metadata(contract: &BootHandoffContract) -> Result<String, ContractError> {
    contract.validate()?;
    let pool = match contract.boot_pool {
        BootPoolKind::Fat32Esp => "fat32-esp",
        BootPoolKind::ZfsBootPool => "zfs-boot-pool",
    };
    let dma = match contract.dma_policy {
        DmaPolicy::Disabled => "disabled",
        DmaPolicy::BestEffort => "best-effort",
        DmaPolicy::Required => "required",
    };
    let drtm = match contract.drtm_policy {
        DrtmPolicy::Disabled => "disabled",
        DrtmPolicy::BestEffort => "best-effort",
        DrtmPolicy::Required => "required",
    };
    Ok(format!(
        "name={PHILIA_BOOT_NAME}\n\
         version={}\n\
         schema_version={}\n\
         stage={}\n\
         boot_pool={pool}\n\
         dma_policy={dma}\n\
         dma_locked={}\n\
         drtm_policy={drtm}\n\
         drtm_active={}\n\
         slb_base_phys=0x{:016x}\n\
         slb_size_bytes={}\n\
         driver_blocklist_required={}\n\
         driver_blocklist_loaded={}\n\
         driver_blocklist_epoch={}\n\
         tpm2_pcr_banks=0x{:08x}\n",
        contract.version,
        contract.schema_version,
        contract.stage,
        contract.dma_locked,
        contract.drtm_active,
        contract.slb_base_phys,
        contract.slb_size_bytes,
        contract.driver_blocklist_required,
        contract.driver_blocklist_loaded,
        contract.driver_blocklist_epoch,
        contract.tpm2_pcr_banks,
    ))
}

/// Block size of the sbat section.
const SBAT_BLOCK_SIZE: usize = 512;

/// Template contents for the sbat.generated.rs file.
const SBAT_RS_TEMPLATE: &str = include_str!("sbat.template.rs");

/// Template contents for the logo.generated.rs file.
#[cfg(not(target_os = "uefi"))]
const LOGO_RS_TEMPLATE: &str = include_str!("logo.template.rs");

/// The factor that the logo is shrunk by, as the source image is larger than the menu needs.
#[cfg(not(target_os = "uefi"))]
const LOGO_DOWNSCALE: usize = 2;

/// Pad with zeros the given `data` to a multiple of `block_size`.
#[cfg(any(kani, test))]
fn block_pad(data: &mut Vec<u8>, block_size: usize) {
    let needed = data.len().div_ceil(block_size).max(1) * block_size;

    if needed != data.len() {
        data.resize(needed, 0);
    }
}

#[inline]
fn matches_version_needle(bytes: &[u8], i: usize) -> bool {
    i + 9 <= bytes.len()
        && bytes[i] == b'{'
        && bytes[i + 1] == b'v'
        && bytes[i + 2] == b'e'
        && bytes[i + 3] == b'r'
        && bytes[i + 4] == b's'
        && bytes[i + 5] == b'i'
        && bytes[i + 6] == b'o'
        && bytes[i + 7] == b'n'
        && bytes[i + 8] == b'}'
}

#[inline]
fn starts_with_sbat_header(bytes: &[u8]) -> bool {
    bytes.len() >= 7
        && bytes[0] == b's'
        && bytes[1] == b'b'
        && bytes[2] == b'a'
        && bytes[3] == b't'
        && bytes[4] == b','
        && bytes[5] == b'1'
        && bytes[6] == b','
}

/// Allocation-free SBAT CSV encoder writing into caller-provided `out` and returning the padded
/// byte length.
///
/// Validates the required `sbat,1,` header record, substitutes `{version}`, guarantees a trailing
/// newline before padding, and zero-pads to a non-zero `block_size` multiple.
fn encode_sbat_into(
    sbat_template: &[u8],
    version: &[u8],
    block_size: usize,
    out: &mut [u8],
) -> Result<usize, &'static str> {
    let mut pos = 0;
    let mut i = 0;
    while i < sbat_template.len() {
        if matches_version_needle(sbat_template, i) {
            if pos + version.len() > out.len() {
                return Err("sbat output buffer too small");
            }
            let mut j = 0;
            while j < version.len() {
                out[pos] = version[j];
                pos += 1;
                j += 1;
            }
            i += 9;
        } else {
            if pos >= out.len() {
                return Err("sbat output buffer too small");
            }
            out[pos] = sbat_template[i];
            pos += 1;
            i += 1;
        }
    }
    if !starts_with_sbat_header(&out[..pos]) {
        return Err("sbat.csv must start with the sbat,1 header record");
    }
    if out[pos - 1] != b'\n' {
        if pos >= out.len() {
            return Err("sbat output buffer too small");
        }
        out[pos] = b'\n';
        pos += 1;
    }
    let needed = pos.div_ceil(block_size).max(1) * block_size;
    if needed > out.len() {
        return Err("sbat output buffer too small");
    }
    let mut z = pos;
    while z < needed {
        out[z] = 0;
        z += 1;
    }
    Ok(needed)
}

/// Fallible SBAT CSV encoder used by [`encode_sbat`].
fn try_encode_sbat(sbat_template: &str, version: &str) -> Result<Vec<u8>, &'static str> {
    let tmpl = sbat_template.as_bytes();
    let ver = version.as_bytes();
    // Upper bound on substituted length before newline + block padding.
    let max_subst = tmpl
        .len()
        .saturating_add(tmpl.len().saturating_mul(ver.len()));
    let cap = max_subst
        .saturating_add(1)
        .div_ceil(SBAT_BLOCK_SIZE)
        .max(1)
        .saturating_mul(SBAT_BLOCK_SIZE);
    let mut buf = vec![0u8; cap];
    let len = encode_sbat_into(tmpl, ver, SBAT_BLOCK_SIZE, &mut buf)?;
    buf.truncate(len);
    Ok(buf)
}

/// Formats and pads an SBAT CSV template with `version` to a 512-byte multiple,
/// validating the required `sbat,1,` header and trailing newline.
fn encode_sbat(sbat_template: &str, version: &str) -> Vec<u8> {
    try_encode_sbat(sbat_template, version).unwrap_or_else(|msg| panic!("{msg}"))
}

/// Generate an .sbat link section module. This should be coupled with including the sbat module in
/// the crate that intends to embed the sbat section.
/// We intake a sbat.template.csv file in the calling crate and output a sbat.dat
/// which is included by a generated sbat.generated.rs file.
pub fn generate_sbat_module() {
    // Notify Cargo that if the version changes, we need to regenerate the sbat.out file.
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");

    // The version of the package.
    let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION not set");

    // The output directory to place the sbat.csv into.
    let output_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));

    // The output path to the sbat.out file.
    let out_file = output_dir.join("sbat.out");

    // The output path to the sbat.generated.rs file.
    let rs_file = output_dir.join("sbat.generated.rs");

    // The path to the root of the crate.
    let crate_root =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));

    // The path to the sbat.template.tsv file is in the source directory of the crate.
    let sbat_template_file = crate_root.join("src/sbat.csv");

    // Notify Cargo that if sbat.csv changes, we need to regenerate the sbat.out file.
    println!(
        "cargo:rerun-if-changed={}",
        sbat_template_file
            .to_str()
            .expect("unable to convert sbat template path file to a string")
    );

    // Read the sbat.csv template file.
    let sbat_template =
        fs::read_to_string(&sbat_template_file).expect("unable to read sbat.csv file");

    // Format, validate, and pad the SBAT section to a multiple of 512 bytes.
    let encoded = encode_sbat(&sbat_template, &version);

    // Write the sbat.out file to the output directory.
    fs::write(&out_file, &encoded).expect("unable to write sbat.out");

    // Generate the contents of the sbat.generated.rs file.
    // The size must tbe size of the encoded sbat.out file.
    let sbat_rs = SBAT_RS_TEMPLATE.replace("{size}", &encoded.len().to_string());

    // Write the sbat.generated.rs file to the output directory.
    fs::write(&rs_file, sbat_rs).expect("unable to write sbat.generated.rs");
}

/// Generate a logo module from the Love Elf mark in the assets directory of the workspace.
/// The logo is shrunk by averaging blocks of pixels and is stored as RGBA with premultiplied
/// alpha, which keeps the work done at boot to blending the pixels onto the framebuffer.
/// The output is included by a generated logo.generated.rs file.
/// The source image is 300x233 8-bit RGBA, the same size as `assets/logo-small.png`.
#[cfg(not(target_os = "uefi"))]
pub fn generate_logo_module() {
    use std::fs::File;
    use std::io::BufReader;

    // The output directory to place the logo files into.
    let output_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));

    // The path to the root of the crate.
    let crate_root =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));

    // The logo is in the assets directory at the root of the workspace.
    // The original Sprout mark stays in assets/logo-small.png; the graphical
    // menu draws the Love Elf mark added by this fork.
    let logo_file = crate_root.join("../../assets/logo-elysia-love-elf.png");

    // Notify Cargo that if the logo changes, we need to regenerate the logo files.
    println!(
        "cargo:rerun-if-changed={}",
        logo_file
            .to_str()
            .expect("unable to convert logo path file to a string")
    );

    // Decode the logo as 8-bit RGBA, which is how the logo is stored.
    let decoder = png::Decoder::new(BufReader::new(
        File::open(&logo_file).expect("unable to open logo"),
    ));
    let mut reader = decoder.read_info().expect("unable to read logo");
    let mut source = vec![0; reader.output_buffer_size().expect("logo is too large")];
    let info = reader
        .next_frame(&mut source)
        .expect("unable to decode logo");
    assert_eq!(info.color_type, png::ColorType::Rgba, "logo is not RGBA");
    assert_eq!(info.bit_depth, png::BitDepth::Eight, "logo is not 8-bit");

    // Any pixels on the right and bottom that don't fill a block are dropped.
    let width = info.width as usize / LOGO_DOWNSCALE;
    let height = info.height as usize / LOGO_DOWNSCALE;
    let block = (LOGO_DOWNSCALE * LOGO_DOWNSCALE) as u32;

    let mut pixels = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        for x in 0..width {
            // Sum the premultiplied channels of every pixel in the block.
            let mut sum = [0u32; 4];
            for by in 0..LOGO_DOWNSCALE {
                for bx in 0..LOGO_DOWNSCALE {
                    let index =
                        ((y * LOGO_DOWNSCALE + by) * info.width as usize + x * LOGO_DOWNSCALE + bx)
                            * 4;
                    let alpha = source[index + 3] as u32;
                    for channel in 0..3 {
                        sum[channel] += source[index + channel] as u32 * alpha / 255;
                    }
                    sum[3] += alpha;
                }
            }
            pixels.extend(sum.map(|channel| (channel / block) as u8));
        }
    }

    // Write the logo.rgba file to the output directory.
    fs::write(output_dir.join("logo.rgba"), &pixels).expect("unable to write logo.rgba");

    // Generate the contents of the logo.generated.rs file.
    let logo_rs = LOGO_RS_TEMPLATE
        .replace("{width}", &width.to_string())
        .replace("{height}", &height.to_string());

    // Write the logo.generated.rs file to the output directory.
    fs::write(output_dir.join("logo.generated.rs"), logo_rs)
        .expect("unable to write logo.generated.rs");
}

#[cfg(test)]
fn check_block_pad_invariants(initial_len: usize, fill: u8) {
    let mut data = vec![fill; initial_len];
    block_pad(&mut data, SBAT_BLOCK_SIZE);
    assert!(data.len() >= SBAT_BLOCK_SIZE);
    assert!(data.len() >= initial_len);
    assert_eq!(data.len() % SBAT_BLOCK_SIZE, 0);
    assert!(data.len() - initial_len <= SBAT_BLOCK_SIZE);
    assert!(data[..initial_len].iter().all(|&b| b == fill));
    assert!(data[initial_len..].iter().all(|&b| b == 0));
}

#[cfg(test)]
fn check_sbat_valid_template(suffix: &str, version: &str) {
    let template = format!("sbat,1,{suffix}");
    let encoded = try_encode_sbat(&template, version).expect("valid sbat,1, header must succeed");
    assert!(encoded.len() >= SBAT_BLOCK_SIZE);
    assert_eq!(encoded.len() % SBAT_BLOCK_SIZE, 0);
    assert!(encoded.starts_with(b"sbat,1,"));
    let trimmed = std::str::from_utf8(&encoded)
        .expect("ASCII/UTF-8 template produces valid UTF-8")
        .trim_end_matches('\0');
    assert!(trimmed.ends_with('\n'));
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(12)]
    fn block_pad_alignment_and_zero_fill() {
        const BLOCK: usize = 4;
        let fill: u8 = kani::any();

        for initial_len in [0usize, 1, 3, 4, 5, 7, 8] {
            let mut data = vec![fill; initial_len];
            block_pad(&mut data, BLOCK);
            assert!(data.len() >= BLOCK);
            assert!(data.len() >= initial_len);
            assert_eq!(data.len() & (BLOCK - 1), 0);
            assert!(data.len() - initial_len <= BLOCK);
            assert!(data[..initial_len].iter().all(|&b| b == fill));
            assert!(data[initial_len..].iter().all(|&b| b == 0));
        }
    }

    #[kani::proof]
    fn sbat_block_size_512_rounding_is_nonzero_multiple() {
        let len: usize = kani::any();
        kani::assume(len <= 4096);
        let needed = len.div_ceil(SBAT_BLOCK_SIZE).max(1) * SBAT_BLOCK_SIZE;
        assert!(needed >= SBAT_BLOCK_SIZE);
        assert!(needed >= len);
        assert_eq!(needed & (SBAT_BLOCK_SIZE - 1), 0);
        assert!(needed - len <= SBAT_BLOCK_SIZE);
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn try_encode_sbat_rejects_missing_header() {
        const BAD: [&[u8]; 6] = [
            b"",
            b"sbat",
            b"sbat,2,x",
            b"SBAT,1,x",
            b" sbat,1,",
            b"sprout,1",
        ];
        let mut buf = [0u8; 16];
        for template in BAD {
            assert!(encode_sbat_into(template, b"1", 16, &mut buf).is_err());
        }
    }

    #[kani::proof]
    #[kani::unwind(20)]
    fn try_encode_sbat_enforces_newline_and_block_multiple() {
        const BLOCK: usize = 16;
        const TEMPLATES: [&[u8]; 4] = [
            b"sbat,1,a",
            b"sbat,1,a\n",
            b"sbat,1,{version}",
            b"sbat,1,{version}\n",
        ];
        let mut buf = [0xAAu8; BLOCK];
        for template in TEMPLATES {
            let len =
                encode_sbat_into(template, b"1", BLOCK, &mut buf).expect("valid sbat,1, header");
            assert_eq!(len, BLOCK);
            assert!(starts_with_sbat_header(&buf[..len]));
            assert_eq!(buf[BLOCK - 1], 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_sbat_replaces_version_adds_newline_and_pads_to_512() {
        let template = "sbat,1,SBAT Version,sbat,1,https://example.com\nsprout,1,Edera,sprout,{version},https://sprout.edera.dev";
        let encoded = encode_sbat(template, "0.0.31");
        assert_eq!(encoded.len(), SBAT_BLOCK_SIZE);
        let text = std::str::from_utf8(&encoded)
            .unwrap()
            .trim_end_matches('\0');
        assert!(text.ends_with('\n'));
        assert!(text.contains("sprout,1,Edera,sprout,0.0.31,https://sprout.edera.dev\n"));
    }

    #[test]
    #[should_panic(expected = "sbat,1 header")]
    fn encode_sbat_rejects_missing_header() {
        let _ = encode_sbat(
            "sprout,1,Edera,sprout,{version},https://sprout.edera.dev\n",
            "0.0.31",
        );
    }

    #[test]
    fn twin_block_pad_boundary_lengths() {
        for len in [0usize, 1, 2, 511, 512, 513, 1023, 1024, 1025] {
            check_block_pad_invariants(len, 0xA5);
        }
    }

    #[test]
    fn twin_try_encode_sbat_header_and_alignment() {
        for bad in ["", "sbat", "sbat,2,foo", "SBAT,1,foo", " sbat,1,foo"] {
            assert!(try_encode_sbat(bad, "0.0.31").is_err(), "{bad:?}");
        }
        for suffix in [
            "",
            "\n",
            "SBAT\nsprout,1,Edera,sprout,{version}",
            &"a".repeat(600),
        ] {
            check_sbat_valid_template(suffix, "0.0.31");
        }
    }

    #[test]
    fn format_handoff_metadata_validates_and_emits_deterministic_fields() {
        let mut contract = BootHandoffContract::new(BootPoolKind::ZfsBootPool);
        contract.dma_policy = DmaPolicy::Required;
        assert_eq!(
            format_handoff_metadata(&contract),
            Err(ContractError::DmaLockNotSatisfied)
        );
        contract.dma_locked = true;
        contract.drtm_policy = DrtmPolicy::BestEffort;
        contract.tpm2_pcr_banks = 0x0000_000f;
        contract.record_driver_blocklist(true, Some(5));
        let rendered = format_handoff_metadata(&contract).expect("valid contract formats");
        assert!(rendered.contains("name=PhiLia093\n"));
        assert!(rendered.contains("boot_pool=zfs-boot-pool\n"));
        assert!(rendered.contains("dma_policy=required\n"));
        assert!(rendered.contains("dma_locked=true\n"));
        assert!(rendered.contains("drtm_policy=best-effort\n"));
        assert!(rendered.contains("driver_blocklist_required=true\n"));
        assert!(rendered.contains("driver_blocklist_loaded=true\n"));
        assert!(rendered.contains("driver_blocklist_epoch=5\n"));
        assert!(rendered.contains("tpm2_pcr_banks=0x0000000f\n"));
    }
}
