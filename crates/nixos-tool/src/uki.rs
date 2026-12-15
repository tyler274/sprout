//! Unified Kernel Image (UKI) assembly with microcode and NixOS `append-initrd-secrets` support.

use crate::manifest::GenerationSpec;
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Appends a CPIO archive to `combined`, padding the existing buffer to a 4-byte boundary first
/// per the Linux initramfs concatenation specification.
pub fn append_cpio_aligned(combined: &mut Vec<u8>, archive: &[u8]) {
    let rem = combined.len() % 4;
    if rem != 0 {
        combined.resize(combined.len() + (4 - rem), 0);
    }
    combined.extend_from_slice(archive);
}

/// Prepares an unsigned UKI file ready for Authenticode signing.
///
/// - When `gen_spec.uki_stub` is `None`, `gen_spec.kernel` is treated as an already-assembled
///   PE/UKI binary and returned directly (no temporary copy needed).
/// - When `gen_spec.uki_stub` is `Some(stub)`, builds a combined initrd (microcode + initrd +
///   optional `append-initrd-secrets`) and assembles a PE UKI into `work_dir` using `ukify`
///   (if available) or `objcopy`.
pub fn prepare_unsigned_uki(gen_spec: &GenerationSpec, work_dir: &Path) -> Result<PathBuf> {
    let Some(stub_path) = &gen_spec.uki_stub else {
        if !gen_spec.kernel.is_file() {
            bail!(
                "kernel/UKI binary does not exist: {}",
                gen_spec.kernel.display()
            );
        }
        return Ok(gen_spec.kernel.clone());
    };

    if !stub_path.is_file() {
        bail!("UKI stub does not exist: {}", stub_path.display());
    }
    if !gen_spec.kernel.is_file() {
        bail!("kernel image does not exist: {}", gen_spec.kernel.display());
    }

    fs::create_dir_all(work_dir)
        .with_context(|| format!("unable to create UKI work dir {}", work_dir.display()))?;

    let gen_tag = gen_spec.uki_filename();
    let out_uki = work_dir.join(format!("unsigned-{}", gen_tag));

    // Assemble combined initrd (microcode cpios + primary initrd + optional NixOS initrd secrets).
    let combined_initrd_path = if !gen_spec.microcode.is_empty()
        || gen_spec.initrd.is_some()
        || gen_spec.initrd_secrets_script.is_some()
    {
        let mut combined = Vec::new();
        for ucode in &gen_spec.microcode {
            let bytes = fs::read(ucode)
                .with_context(|| format!("unable to read microcode {}", ucode.display()))?;
            append_cpio_aligned(&mut combined, &bytes);
        }
        if let Some(initrd) = &gen_spec.initrd {
            let bytes = fs::read(initrd)
                .with_context(|| format!("unable to read initrd {}", initrd.display()))?;
            append_cpio_aligned(&mut combined, &bytes);
        }

        let initrd_tmp = work_dir.join(format!("initrd-{}", gen_tag));
        fs::write(&initrd_tmp, &combined)
            .with_context(|| format!("unable to write combined initrd {}", initrd_tmp.display()))?;

        if let Some(secrets_script) = &gen_spec.initrd_secrets_script {
            let status = Command::new(secrets_script)
                .arg(&initrd_tmp)
                .status()
                .with_context(|| {
                    format!(
                        "unable to run initrd secrets script {}",
                        secrets_script.display()
                    )
                })?;
            if !status.success() {
                bail!(
                    "initrd secrets script {} failed with status {}",
                    secrets_script.display(),
                    status
                );
            }
        }
        Some(initrd_tmp)
    } else {
        None
    };

    let osrel_tmp = work_dir.join(format!("osrel-{}", gen_tag));
    let os_release = if gen_spec.os_release.is_empty() {
        format!(
            "ID={}\nPRETTY_NAME=\"{} {}\"\nVERSION_ID={}\n",
            gen_spec.sort_key, gen_spec.title, gen_spec.version, gen_spec.id
        )
    } else {
        gen_spec.os_release.clone()
    };
    fs::write(&osrel_tmp, os_release.as_bytes())
        .with_context(|| format!("unable to write temp os-release {}", osrel_tmp.display()))?;

    let cmdline_tmp = work_dir.join(format!("cmdline-{}", gen_tag));
    fs::write(&cmdline_tmp, gen_spec.cmdline.as_bytes())
        .with_context(|| format!("unable to write temp cmdline {}", cmdline_tmp.display()))?;

    let uname_tmp = if let Some(uname) = &gen_spec.uname {
        let p = work_dir.join(format!("uname-{}", gen_tag));
        fs::write(&p, uname.as_bytes())
            .with_context(|| format!("unable to write temp uname {}", p.display()))?;
        Some(p)
    } else {
        None
    };

    // Prefer `ukify build` when installed; fall back to `objcopy` PE section packing.
    if Command::new("ukify")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let mut cmd = Command::new("ukify");
        cmd.arg("build")
            .arg("--stub")
            .arg(stub_path)
            .arg("--linux")
            .arg(&gen_spec.kernel)
            .arg("--os-release")
            .arg(format!("@{}", osrel_tmp.display()))
            .arg("--cmdline")
            .arg(format!("@{}", cmdline_tmp.display()))
            .arg("--output")
            .arg(&out_uki);
        if let Some(initrd) = &combined_initrd_path {
            cmd.arg("--initrd").arg(initrd);
        }
        if let Some(uname) = &gen_spec.uname {
            cmd.arg("--uname").arg(uname);
        }

        let output = cmd.output().context("unable to invoke ukify build")?;
        if !output.status.success() {
            bail!(
                "ukify build failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        return Ok(out_uki);
    }

    build_uki_with_objcopy(
        stub_path,
        &gen_spec.kernel,
        combined_initrd_path.as_deref(),
        &osrel_tmp,
        &cmdline_tmp,
        uname_tmp.as_deref(),
        &out_uki,
    )?;

    Ok(out_uki)
}

/// Computes the next 4 KiB-aligned VMA above the highest existing PE section in `stub_bytes`.
fn next_pe_vma(stub_bytes: &[u8]) -> Result<u64> {
    if stub_bytes.len() < 0x40 || &stub_bytes[0..2] != b"MZ" {
        bail!("UKI stub is not a valid PE binary");
    }
    let pe_off = u32::from_le_bytes(stub_bytes[0x3c..0x40].try_into().unwrap()) as usize;
    if stub_bytes.len() < pe_off + 24 || &stub_bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        bail!("UKI stub missing PE signature");
    }
    let num_sections =
        u16::from_le_bytes(stub_bytes[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
    let opt_size =
        u16::from_le_bytes(stub_bytes[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
    let opt_off = pe_off + 24;
    if stub_bytes.len() < opt_off + 32 {
        bail!("UKI stub optional header truncated");
    }
    let image_base = u64::from_le_bytes(stub_bytes[opt_off + 24..opt_off + 32].try_into().unwrap());
    let sec_off = opt_off + opt_size;

    let mut highest_rva: u64 = 0x1000;
    for i in 0..num_sections {
        let off = sec_off + i * 40;
        if stub_bytes.len() < off + 40 {
            bail!("UKI stub section table truncated");
        }
        let vsize = u32::from_le_bytes(stub_bytes[off + 8..off + 12].try_into().unwrap()) as u64;
        let vaddr = u32::from_le_bytes(stub_bytes[off + 12..off + 16].try_into().unwrap()) as u64;
        let rsize = u32::from_le_bytes(stub_bytes[off + 16..off + 20].try_into().unwrap()) as u64;
        highest_rva = highest_rva.max(vaddr + vsize.max(rsize));
    }

    let aligned = (highest_rva + 0xfff) & !0xfff;
    Ok(image_base + aligned)
}

fn align_4k(size: u64) -> u64 {
    (size.max(1) + 0xfff) & !0xfff
}

fn build_uki_with_objcopy(
    stub_path: &Path,
    kernel_path: &Path,
    initrd_path: Option<&Path>,
    osrel_path: &Path,
    cmdline_path: &Path,
    uname_path: Option<&Path>,
    out_uki: &Path,
) -> Result<()> {
    let stub_bytes = fs::read(stub_path)
        .with_context(|| format!("unable to read UKI stub {}", stub_path.display()))?;
    let mut vma = next_pe_vma(&stub_bytes)?;

    let mut sections: Vec<(&str, &Path)> = vec![(".osrel", osrel_path), (".cmdline", cmdline_path)];
    if let Some(uname) = uname_path {
        sections.push((".uname", uname));
    }
    sections.push((".linux", kernel_path));
    if let Some(initrd) = initrd_path {
        sections.push((".initrd", initrd));
    }

    let mut cmd = Command::new("objcopy");
    for (name, path) in sections {
        let len = fs::metadata(path)
            .with_context(|| format!("unable to stat UKI section {}", path.display()))?
            .len();
        cmd.arg("--add-section")
            .arg(format!("{}={}", name, path.display()))
            .arg("--change-section-vma")
            .arg(format!("{}=0x{:x}", name, vma));
        vma += align_4k(len);
    }
    cmd.arg(stub_path).arg(out_uki);

    let output = cmd.output().context("unable to invoke objcopy for UKI")?;
    if !output.status.success() {
        bail!(
            "objcopy failed building UKI: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_cpio_aligned_pads_to_4_bytes() {
        let mut buf = vec![1u8, 2, 3];
        append_cpio_aligned(&mut buf, &[9, 8]);
        assert_eq!(buf, vec![1, 2, 3, 0, 9, 8]);
    }
}
