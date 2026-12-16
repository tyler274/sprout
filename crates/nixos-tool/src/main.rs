//! `sprout-nixos-tool`: declarative NixOS installer, UKI builder, and Secure Boot signer.
#![forbid(unsafe_code)]

mod config_gen;
mod esp;
mod manifest;
mod pki;
mod signing;
mod uki;

use crate::config_gen::{render_loader_conf, render_sprout_toml};
use crate::esp::{
    EspState, find_boot_counted_variants, gc_stale_managed_files, resolve_existing_rel_path,
    select_kept_generations, sha256_file, write_bytes_atomic,
};
use crate::manifest::Manifest;
use crate::pki::PkiBundle;
use crate::signing::{SignOutcome, sign_and_install_idempotent, verify_pe_signature};
use crate::uki::{prepare_unsigned_profile, prepare_unsigned_uki};
use anyhow::{Context, Result, bail};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct InstallArgs {
    esp: PathBuf,
    pki: PathBuf,
    sprout_efi: PathBuf,
    config: PathBuf,
    current_generation: Option<u64>,
    dry_run: bool,
    no_efibootmgr: bool,
}

fn usage() -> &'static str {
    "Usage:\n\
     \tsprout-nixos-tool install --esp <DIR> --pki <DIR> --sprout-efi <PATH> --config <MANIFEST.json> [--current-generation <N>] [--dry-run] [--no-efibootmgr]\n\
     \tsprout-nixos-tool verify --esp <DIR> --pki <DIR>\n\
     \tsprout-nixos-tool generate-config --config <MANIFEST.json> --output <PATH>"
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    args.next()
        .with_context(|| format!("missing value for {}", flag))
}

fn parse_install_args(mut args: impl Iterator<Item = String>) -> Result<InstallArgs> {
    let mut esp = None;
    let mut pki = None;
    let mut sprout_efi = None;
    let mut config = None;
    let mut current_generation = None;
    let mut dry_run = false;
    let mut no_efibootmgr = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--esp" => esp = Some(PathBuf::from(next_arg(&mut args, "--esp")?)),
            "--pki" => pki = Some(PathBuf::from(next_arg(&mut args, "--pki")?)),
            "--sprout-efi" => {
                sprout_efi = Some(PathBuf::from(next_arg(&mut args, "--sprout-efi")?))
            }
            "--config" => config = Some(PathBuf::from(next_arg(&mut args, "--config")?)),
            "--current-generation" => {
                let raw = next_arg(&mut args, "--current-generation")?;
                current_generation = Some(
                    raw.parse::<u64>()
                        .with_context(|| format!("invalid --current-generation '{}'", raw))?,
                );
            }
            "--dry-run" => dry_run = true,
            "--no-efibootmgr" => no_efibootmgr = true,
            other => bail!("unknown argument '{}' for install\n{}", other, usage()),
        }
    }

    Ok(InstallArgs {
        esp: esp.context("--esp is required")?,
        pki: pki.context("--pki is required")?,
        sprout_efi: sprout_efi.context("--sprout-efi is required")?,
        config: config.context("--config is required")?,
        current_generation,
        dry_run,
        no_efibootmgr,
    })
}

fn load_manifest(path: &Path) -> Result<Manifest> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("unable to read manifest {}", path.display()))?;
    serde_json::from_str(&raw)
        .with_context(|| format!("unable to parse manifest {}", path.display()))
}

/// Checks if the host is currently booted in UEFI Setup Mode (`SetupMode == 1`).
fn is_uefi_setup_mode() -> bool {
    let path =
        Path::new("/sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c");
    fs::read(path)
        .ok()
        .is_some_and(|bytes| bytes.len() >= 5 && bytes[4] == 1)
}

/// Runs `sbctl enroll-keys` when `auto_enroll_keys` is explicitly enabled and firmware is in Setup Mode.
fn maybe_auto_enroll_keys(manifest: &Manifest, dry_run: bool) -> Result<()> {
    if !manifest.auto_enroll_keys || !is_uefi_setup_mode() {
        return Ok(());
    }
    if dry_run {
        println!("[dry-run] would enroll Secure Boot keys via sbctl enroll-keys");
        return Ok(());
    }
    let status = Command::new("sbctl")
        .arg("enroll-keys")
        .arg("--yes-this-might-brick-my-machine")
        .status()
        .context("unable to invoke sbctl enroll-keys")?;
    if !status.success() {
        bail!("sbctl enroll-keys failed with status {}", status);
    }
    Ok(())
}

/// Best-effort UEFI boot entry registration via `efibootmgr` when running on a live UEFI host.
fn maybe_register_efibootmgr(args: &InstallArgs, manifest: &Manifest) {
    if args.no_efibootmgr || args.dry_run || !manifest.can_touch_efi_variables {
        return;
    }
    if !Path::new("/sys/firmware/efi/efivars").is_dir() {
        return;
    }
    let Ok(output) = Command::new("efibootmgr").output() else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let loader_path = format!("\\EFI\\sprout\\{}", manifest.arch.sprout_filename());
    if stdout.contains("Sprout") || stdout.contains(&loader_path) {
        return;
    }
    println!(
        "[info] UEFI NVRAM entry for '{}' not yet present; run efibootmgr to register if needed",
        loader_path
    );
}

/// Installs and signs a BLS Type #2 UKI under `EFI/Linux/` while preserving any live
/// `systemd-bless-boot` / Sprout boot-counter state on disk (`.efi`, `+tries.efi`, `+tries-done.efi`)
/// whenever the unsigned UKI source digest is unchanged and its signature verifies cleanly.
#[allow(clippy::too_many_arguments)]
fn install_bls_uki_with_boot_counting(
    esp: &Path,
    unsigned_uki: &Path,
    stem: &str,
    default_filename: &str,
    pki: &PkiBundle,
    prev_digests: &BTreeMap<String, String>,
    new_digests: &mut BTreeMap<String, String>,
    dry_run: bool,
) -> Result<(String, SignOutcome)> {
    let linux_dir = esp.join("EFI/Linux");
    let stem_key = format!("stem:EFI/Linux/{}", stem);
    let source_digest = sha256_file(unsigned_uki)?;
    let existing_variants = find_boot_counted_variants(&linux_dir, stem)?;

    // If an existing variant on disk matches the unchanged source digest and passes sbverify,
    // keep its exact boot-counter filename intact (do not reset blessed or failed boot counters).
    if existing_variants.len() == 1 {
        let existing_rel = format!("EFI/Linux/{}", existing_variants[0]);
        let existing_dst = esp.join(&existing_rel);
        let digest_matches = prev_digests.get(&existing_rel) == Some(&source_digest)
            || prev_digests.get(&stem_key) == Some(&source_digest);
        if digest_matches && verify_pe_signature(&existing_dst, pki)? {
            new_digests.insert(existing_rel.clone(), source_digest.clone());
            new_digests.insert(stem_key, source_digest);
            return Ok((existing_rel, SignOutcome::SkippedUpToDate));
        }
    }

    let target_rel = format!("EFI/Linux/{}", default_filename);
    let target_dst = esp.join(&target_rel);
    let outcome = sign_and_install_idempotent(
        unsigned_uki,
        &target_dst,
        &target_rel,
        pki,
        prev_digests,
        new_digests,
        dry_run,
    )?;
    new_digests.insert(stem_key, source_digest);

    // Ensure no duplicate boot-counter variants for the same stem coexist under EFI/Linux/.
    if !dry_run {
        for variant in existing_variants {
            if variant != default_filename {
                let stale = linux_dir.join(&variant);
                if stale.is_file() {
                    fs::remove_file(&stale).with_context(|| {
                        format!(
                            "unable to remove superseded boot-counter variant {}",
                            stale.display()
                        )
                    })?;
                }
            }
        }
    }

    Ok((target_rel, outcome))
}

/// Executes the declarative install, signing, config generation, and safe GC flow.
fn run_install(args: &InstallArgs) -> Result<()> {
    let manifest = load_manifest(&args.config)?;
    let pki = PkiBundle::ensure_keys(&args.pki, manifest.auto_generate_keys)?;
    let prev_state = EspState::load(&args.esp)?;

    let mut new_digests: BTreeMap<String, String> = BTreeMap::new();
    let mut active_managed: BTreeSet<String> = BTreeSet::new();

    // 1. Install and sign Sprout at both \EFI\sprout\<arch>.efi and \EFI\BOOT\BOOT<ARCH>.EFI.
    let sprout_rel = format!("EFI/sprout/{}", manifest.arch.sprout_filename());
    let fallback_rel = format!("EFI/BOOT/{}", manifest.arch.fallback_boot_filename());
    for rel in [&sprout_rel, &fallback_rel] {
        let dst = args.esp.join(rel);
        let outcome = sign_and_install_idempotent(
            &args.sprout_efi,
            &dst,
            rel,
            &pki,
            &prev_state.source_digests,
            &mut new_digests,
            args.dry_run,
        )?;
        active_managed.insert(rel.clone());
        println!("[sprout] {} ({:?})", rel, outcome);
    }

    // 2. Sign and install configured UEFI drivers.
    for drv in &manifest.drivers {
        let rel = format!("EFI/sprout/drivers/{}.efi", drv.name);
        let dst = args.esp.join(&rel);
        let outcome = sign_and_install_idempotent(
            &drv.path,
            &dst,
            &rel,
            &pki,
            &prev_state.source_digests,
            &mut new_digests,
            args.dry_run,
        )?;
        active_managed.insert(rel.clone());
        println!("[driver] {} ({:?})", rel, outcome);
    }

    // 3. Select NixOS generations respecting configurationLimit while protecting current & booted.
    let kept = select_kept_generations(
        &manifest.generations,
        manifest.configuration_limit,
        args.current_generation,
    );

    let uki_work_dir = args
        .esp
        .join(format!(".sprout-uki-work-{}", std::process::id()));

    let uki_res = (|| -> Result<()> {
        for gen_spec in &kept {
            let initial_tries = gen_spec.boot_tries.or_else(|| {
                manifest
                    .boot_counting
                    .enable
                    .then_some(manifest.boot_counting.tries)
            });
            let stem = gen_spec.uki_stem();
            let default_name = gen_spec.uki_filename_with_tries(initial_tries);
            let unsigned_uki = prepare_unsigned_uki(gen_spec, &uki_work_dir)?;
            let (rel, outcome) = install_bls_uki_with_boot_counting(
                &args.esp,
                &unsigned_uki,
                &stem,
                &default_name,
                &pki,
                &prev_state.source_digests,
                &mut new_digests,
                args.dry_run,
            )?;
            active_managed.insert(rel.clone());
            println!("[uki] {} ({:?})", rel, outcome);
        }

        // 4. Sign and install extra profiles (Linux UKI, Moss x86_64 EFI/UKI, rescue/ZFS-rollback).
        for profile in &manifest.extra_profiles {
            let unsigned_bin = prepare_unsigned_profile(profile, &uki_work_dir)?;
            if profile.install_as_bls_uki {
                let stem = profile.esp_stem();
                let default_name = profile.esp_efi_filename_with_tries(profile.boot_tries);
                let (rel, outcome) = install_bls_uki_with_boot_counting(
                    &args.esp,
                    &unsigned_bin,
                    &stem,
                    &default_name,
                    &pki,
                    &prev_state.source_digests,
                    &mut new_digests,
                    args.dry_run,
                )?;
                active_managed.insert(rel.clone());
                println!("[profile] {} ({:?})", rel, outcome);
            } else {
                let rel = format!("EFI/sprout/profiles/{}", profile.esp_efi_filename());
                let dst = args.esp.join(&rel);
                let outcome = sign_and_install_idempotent(
                    &unsigned_bin,
                    &dst,
                    &rel,
                    &pki,
                    &prev_state.source_digests,
                    &mut new_digests,
                    args.dry_run,
                )?;
                active_managed.insert(rel.clone());
                println!("[profile] {} ({:?})", rel, outcome);

                if let Some(initrd) = &profile.initrd
                    && !profile.embeds_initrd_in_uki()
                {
                    let initrd_rel = format!("EFI/sprout/profiles/{}.initrd", profile.esp_stem());
                    if !args.dry_run {
                        let bytes = fs::read(initrd).with_context(|| {
                            format!("unable to read profile initrd {}", initrd.display())
                        })?;
                        write_bytes_atomic(&args.esp.join(&initrd_rel), &bytes)?;
                    }
                    active_managed.insert(initrd_rel);
                }

                if let Some(dtb) = &profile.devicetree {
                    let dtb_rel = format!("EFI/sprout/profiles/{}.dtb", profile.esp_stem());
                    if !args.dry_run {
                        let bytes = fs::read(dtb).with_context(|| {
                            format!("unable to read profile devicetree {}", dtb.display())
                        })?;
                        write_bytes_atomic(&args.esp.join(&dtb_rel), &bytes)?;
                    }
                    active_managed.insert(dtb_rel);
                }
            }
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&uki_work_dir);
    uki_res?;

    // 5. Atomically write sprout.toml and loader/loader.conf.
    let sprout_toml = render_sprout_toml(&manifest, &kept)?;
    let loader_conf = render_loader_conf(&manifest, &kept);
    if !args.dry_run {
        write_bytes_atomic(&args.esp.join("sprout.toml"), sprout_toml.as_bytes())?;
        write_bytes_atomic(&args.esp.join("loader/loader.conf"), loader_conf.as_bytes())?;
    }
    active_managed.insert("sprout.toml".into());
    active_managed.insert("loader/loader.conf".into());

    // 6. Garbage-collect stale managed files (including renamed boot-counted UKIs) without touching
    // foreign ESP files.
    let removed = gc_stale_managed_files(
        &args.esp,
        &prev_state.managed_files,
        &active_managed,
        args.dry_run,
    )?;
    for path in &removed {
        println!("[gc] removed {}", path.display());
    }

    // 7. Persist updated ownership and source digest state.
    if !args.dry_run {
        let state = EspState {
            source_digests: new_digests,
            managed_files: active_managed,
        };
        state.save(&args.esp)?;
    }

    maybe_auto_enroll_keys(&manifest, args.dry_run)?;
    maybe_register_efibootmgr(args, &manifest);

    Ok(())
}

/// Verifies every managed `.efi` binary on `esp` against `pki.db_cert`, resolving any in-place
/// `systemd-bless-boot` boot-counter renames (`+tries-done` or blessed `.efi`).
fn run_verify(esp: &Path, pki_root: &Path) -> Result<()> {
    let pki = PkiBundle::discover(pki_root)?;
    let state = EspState::load(esp)?;
    let mut checked = 0usize;
    let mut failed = 0usize;

    for rel in &state.managed_files {
        if !rel.to_ascii_lowercase().ends_with(".efi") {
            continue;
        }
        checked += 1;
        let Some(live_rel) = resolve_existing_rel_path(esp, rel)? else {
            eprintln!("MISSING: {}", rel);
            failed += 1;
            continue;
        };
        let full = esp.join(&live_rel);
        if verify_pe_signature(&full, &pki)? {
            println!("OK: {}", live_rel);
        } else {
            eprintln!("INVALID SIGNATURE: {}", live_rel);
            failed += 1;
        }
    }

    if checked == 0 {
        bail!(
            "no managed EFI binaries recorded in {}",
            esp.join(esp::STATE_FILE_REL).display()
        );
    }
    if failed > 0 {
        bail!(
            "{} of {} managed EFI binaries failed verification",
            failed,
            checked
        );
    }
    println!("verified {} managed EFI binaries", checked);
    Ok(())
}

fn run_generate_config(config_path: &Path, output_path: &Path) -> Result<()> {
    let manifest = load_manifest(config_path)?;
    let kept = select_kept_generations(&manifest.generations, manifest.configuration_limit, None);
    let rendered = render_sprout_toml(&manifest, &kept)?;
    write_bytes_atomic(output_path, rendered.as_bytes())
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        bail!("{}", usage());
    };

    match cmd.as_str() {
        "install" => {
            let parsed = parse_install_args(args)?;
            run_install(&parsed)
        }
        "verify" => {
            let mut esp = None;
            let mut pki = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--esp" => esp = Some(PathBuf::from(next_arg(&mut args, "--esp")?)),
                    "--pki" => pki = Some(PathBuf::from(next_arg(&mut args, "--pki")?)),
                    other => bail!("unknown argument '{}' for verify\n{}", other, usage()),
                }
            }
            run_verify(
                &esp.context("--esp is required")?,
                &pki.context("--pki is required")?,
            )
        }
        "generate-config" => {
            let mut config = None;
            let mut output = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--config" => config = Some(PathBuf::from(next_arg(&mut args, "--config")?)),
                    "--output" => output = Some(PathBuf::from(next_arg(&mut args, "--output")?)),
                    other => bail!(
                        "unknown argument '{}' for generate-config\n{}",
                        other,
                        usage()
                    ),
                }
            }
            run_generate_config(
                &config.context("--config is required")?,
                &output.context("--output is required")?,
            )
        }
        "-h" | "--help" => {
            println!("{}", usage());
            Ok(())
        }
        other => bail!("unknown subcommand '{}'\n{}", other, usage()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        Arch, BootCountingConfig, ExtraProfileSpec, GenerationSpec, ProfileKind, Tpm2Config,
    };
    use crate::signing::SignOutcome;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = env::temp_dir().join(format!(
            "sprout-nixos-tool-e2e-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn cmd_exists(cmd: &str) -> bool {
        Command::new(cmd)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "invokes external openssl/sbsign/sbverify subprocesses unsupported by Miri"
    )]
    fn idempotent_signing_boot_counting_and_safe_gc_with_ephemeral_pki() {
        if !cmd_exists("sbsign") || !cmd_exists("sbverify") || !cmd_exists("openssl") {
            return;
        }
        // Reuse prebuilt sprout-test-payload.efi if present; otherwise skip gracefully.
        let sample_efi = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/x86_64-unknown-uefi/debug/sprout-test-payload.efi");
        if !sample_efi.is_file() {
            return;
        }

        let work = temp_dir("idempotent");
        let pki_dir = work.join("pki");
        let db_dir = pki_dir.join("keys/db");
        fs::create_dir_all(&db_dir).unwrap();

        let status = Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                db_dir.join("db.key").to_str().unwrap(),
                "-new",
                "-x509",
                "-sha256",
                "-days",
                "1",
                "-subj",
                "/CN=Sprout Unit Test db/",
                "-out",
                db_dir.join("db.pem").to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let esp_dir = work.join("esp");
        fs::create_dir_all(esp_dir.join("EFI/Linux")).unwrap();
        let foreign = esp_dir.join("EFI/Linux/foreign.efi");
        fs::write(&foreign, b"foreign-binary").unwrap();

        let make_gen = |id: u64, is_current: bool, boot_tries: Option<u32>| GenerationSpec {
            id,
            profile: None,
            title: "NixOS".into(),
            version: format!("Generation {}", id),
            sort_key: "nixos".into(),
            kernel: sample_efi.clone(),
            initrd: None,
            initrd_secrets_script: None,
            microcode: vec![],
            cmdline: String::new(),
            os_release: String::new(),
            uname: None,
            uki_stub: None,
            is_current,
            boot_tries,
        };

        let manifest_path = work.join("manifest.json");
        let manifest_v1 = Manifest {
            arch: Arch::X86_64,
            configuration_limit: Some(1),
            auto_generate_keys: false,
            auto_enroll_keys: false,
            auto_enroll_reboot: false,
            can_touch_efi_variables: false,
            timeout: Some(0),
            console_mode: None,
            editor: None,
            menu_style: None,
            bls_strict_mode: false,
            default_entry: None,
            boot_counting: BootCountingConfig {
                enable: true,
                tries: 3,
                reboot_on_error: Some("auto".into()),
            },
            tpm2: Tpm2Config::default(),
            drivers: vec![],
            generations: vec![make_gen(1, false, Some(0)), make_gen(2, true, None)],
            extra_profiles: vec![ExtraProfileSpec {
                id: "moss".into(),
                kind: ProfileKind::Moss,
                title: "Moss Kernel".into(),
                sort_key: Some("moss".into()),
                efi_binary: Some(sample_efi.clone()),
                kernel: None,
                options: vec!["console=ttyS0".into()],
                initrd: None,
                initrd_secrets_script: None,
                microcode: vec![],
                cmdline: String::new(),
                os_release: String::new(),
                uname: None,
                uki_stub: None,
                devicetree: None,
                install_as_bls_uki: false,
                boot_tries: None,
            }],
            extra_sprout_settings: BTreeMap::new(),
        };
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest_v1).unwrap(),
        )
        .unwrap();

        let install_args = InstallArgs {
            esp: esp_dir.clone(),
            pki: pki_dir.clone(),
            sprout_efi: sample_efi.clone(),
            config: manifest_path.clone(),
            current_generation: Some(1),
            dry_run: false,
            no_efibootmgr: true,
        };

        // First install: gen 1 installed blessed (`boot_tries=0`), gen 2 installed with `+3`.
        run_install(&install_args).unwrap();
        assert!(esp_dir.join("EFI/Linux/nixos-generation-1.efi").is_file());
        assert!(esp_dir.join("EFI/Linux/nixos-generation-2+3.efi").is_file());
        assert!(
            esp_dir
                .join("EFI/sprout/profiles/sprout-profile-moss.efi")
                .is_file()
        );
        assert!(foreign.is_file());
        run_verify(&esp_dir, &pki_dir).unwrap();

        // Simulate Sprout decrementing gen 2 (`+3` -> `+2-1`): verify and re-install must preserve
        // `+2-1` without resetting the counter or re-signing.
        fs::rename(
            esp_dir.join("EFI/Linux/nixos-generation-2+3.efi"),
            esp_dir.join("EFI/Linux/nixos-generation-2+2-1.efi"),
        )
        .unwrap();
        run_verify(&esp_dir, &pki_dir).unwrap();

        let pki = PkiBundle::discover(&pki_dir).unwrap();
        let state = EspState::load(&esp_dir).unwrap();
        let mut new_digests = BTreeMap::new();
        let (rel, outcome) = install_bls_uki_with_boot_counting(
            &esp_dir,
            &sample_efi,
            "nixos-generation-2",
            "nixos-generation-2+3.efi",
            &pki,
            &state.source_digests,
            &mut new_digests,
            false,
        )
        .unwrap();
        assert_eq!(rel, "EFI/Linux/nixos-generation-2+2-1.efi");
        assert_eq!(outcome, SignOutcome::SkippedUpToDate);

        // Now boot switched to gen 2: gen 1 is garbage-collected while gen 2 (`+2-1`) and
        // foreign.efi stay intact.
        let install_args_gc = InstallArgs {
            current_generation: Some(2),
            ..install_args
        };
        run_install(&install_args_gc).unwrap();
        assert!(!esp_dir.join("EFI/Linux/nixos-generation-1.efi").exists());
        assert!(
            esp_dir
                .join("EFI/Linux/nixos-generation-2+2-1.efi")
                .is_file()
        );
        assert!(foreign.is_file());

        let _ = fs::remove_dir_all(&work);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "invokes external openssl/sbsign/sbverify subprocesses unsupported by Miri"
    )]
    fn multi_kernel_linux_moss_rescue_install_default_and_profile_gc_e2e() {
        if !cmd_exists("sbsign") || !cmd_exists("sbverify") || !cmd_exists("openssl") {
            return;
        }
        let sample_efi = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/x86_64-unknown-uefi/debug/sprout-test-payload.efi");
        if !sample_efi.is_file() {
            return;
        }

        let work = temp_dir("multi-kernel");
        let pki_dir = work.join("pki");
        let db_dir = pki_dir.join("keys/db");
        fs::create_dir_all(&db_dir).unwrap();

        let status = Command::new("openssl")
            .args([
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                db_dir.join("db.key").to_str().unwrap(),
                "-new",
                "-x509",
                "-sha256",
                "-days",
                "1",
                "-subj",
                "/CN=Sprout Multi-Kernel Test db/",
                "-out",
                db_dir.join("db.pem").to_str().unwrap(),
            ])
            .status()
            .unwrap();
        assert!(status.success());

        let initrd_blob = work.join("rescue.cpio");
        let dtb_blob = work.join("board.dtb");
        fs::write(&initrd_blob, b"dummy-initrd").unwrap();
        fs::write(&dtb_blob, b"dummy-dtb").unwrap();

        let esp_dir = work.join("esp");
        fs::create_dir_all(esp_dir.join("EFI/sprout/profiles")).unwrap();
        let foreign_profile = esp_dir.join("EFI/sprout/profiles/foreign.efi");
        fs::write(&foreign_profile, b"foreign-profile").unwrap();

        let gen10 = GenerationSpec {
            id: 10,
            profile: None,
            title: "NixOS".into(),
            version: "Generation 10".into(),
            sort_key: "nixos".into(),
            kernel: sample_efi.clone(),
            initrd: None,
            initrd_secrets_script: None,
            microcode: vec![],
            cmdline: String::new(),
            os_release: String::new(),
            uname: None,
            uki_stub: None,
            is_current: true,
            boot_tries: Some(0),
        };

        let linux_bls = ExtraProfileSpec {
            id: "linux".into(),
            kind: ProfileKind::LinuxUki,
            title: "Linux Mainline UKI".into(),
            sort_key: Some("01-linux".into()),
            efi_binary: Some(sample_efi.clone()),
            kernel: None,
            options: vec![],
            initrd: None,
            initrd_secrets_script: None,
            microcode: vec![],
            cmdline: String::new(),
            os_release: String::new(),
            uname: None,
            uki_stub: None,
            devicetree: None,
            install_as_bls_uki: true,
            boot_tries: Some(3),
        };
        let moss = ExtraProfileSpec {
            id: "moss".into(),
            kind: ProfileKind::Moss,
            title: "Moss Kernel (x86_64)".into(),
            sort_key: Some("02-moss".into()),
            efi_binary: Some(sample_efi.clone()),
            kernel: None,
            options: vec!["console=ttyS0".into()],
            initrd: None,
            initrd_secrets_script: None,
            microcode: vec![],
            cmdline: String::new(),
            os_release: String::new(),
            uname: None,
            uki_stub: None,
            devicetree: None,
            install_as_bls_uki: false,
            boot_tries: None,
        };
        let rescue = ExtraProfileSpec {
            id: "rescue".into(),
            kind: ProfileKind::Rescue,
            title: "NixOS Rescue / ZFS Rollback".into(),
            sort_key: Some("zzz-rescue".into()),
            efi_binary: Some(sample_efi.clone()),
            kernel: None,
            options: vec!["systemd.unit=rescue.target".into()],
            initrd: Some(initrd_blob),
            initrd_secrets_script: None,
            microcode: vec![],
            cmdline: String::new(),
            os_release: String::new(),
            uname: None,
            uki_stub: None,
            devicetree: Some(dtb_blob),
            install_as_bls_uki: false,
            boot_tries: None,
        };

        let manifest_path = work.join("manifest.json");
        let manifest_v1 = Manifest {
            arch: Arch::X86_64,
            configuration_limit: Some(5),
            auto_generate_keys: false,
            auto_enroll_keys: false,
            auto_enroll_reboot: false,
            can_touch_efi_variables: false,
            timeout: Some(3),
            console_mode: None,
            editor: None,
            menu_style: Some("graphical".into()),
            bls_strict_mode: false,
            default_entry: Some("profile-moss".into()),
            boot_counting: BootCountingConfig::default(),
            tpm2: Tpm2Config::default(),
            drivers: vec![],
            generations: vec![gen10.clone()],
            extra_profiles: vec![linux_bls.clone(), moss, rescue.clone()],
            extra_sprout_settings: BTreeMap::new(),
        };
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest_v1).unwrap(),
        )
        .unwrap();

        let install_args = InstallArgs {
            esp: esp_dir.clone(),
            pki: pki_dir.clone(),
            sprout_efi: sample_efi.clone(),
            config: manifest_path.clone(),
            current_generation: Some(10),
            dry_run: false,
            no_efibootmgr: true,
        };

        run_install(&install_args).unwrap();
        assert!(esp_dir.join("EFI/Linux/nixos-generation-10.efi").is_file());
        assert!(
            esp_dir
                .join("EFI/Linux/sprout-profile-linux+3.efi")
                .is_file()
        );
        assert!(
            esp_dir
                .join("EFI/sprout/profiles/sprout-profile-moss.efi")
                .is_file()
        );
        assert!(
            esp_dir
                .join("EFI/sprout/profiles/sprout-profile-rescue.efi")
                .is_file()
        );
        assert!(
            esp_dir
                .join("EFI/sprout/profiles/sprout-profile-rescue.initrd")
                .is_file()
        );
        assert!(
            esp_dir
                .join("EFI/sprout/profiles/sprout-profile-rescue.dtb")
                .is_file()
        );
        let toml_v1 = fs::read_to_string(esp_dir.join("sprout.toml")).unwrap();
        assert!(toml_v1.contains("default-entry = \"profile-moss\""));
        assert!(toml_v1.contains("sort-key = \"02-moss\""));
        assert!(toml_v1.contains("sort-key = \"zzz-rescue\""));
        assert!(!toml_v1.contains("[entries.profile-linux]"));
        run_verify(&esp_dir, &pki_dir).unwrap();

        // Simulate boot-counter decrement on the BLS-UKI `linux` profile (`+3` -> `+2-1`),
        // remove `moss`, and switch default to `profile-rescue`.
        fs::rename(
            esp_dir.join("EFI/Linux/sprout-profile-linux+3.efi"),
            esp_dir.join("EFI/Linux/sprout-profile-linux+2-1.efi"),
        )
        .unwrap();
        let manifest_v2 = Manifest {
            default_entry: Some("profile-rescue".into()),
            extra_profiles: vec![linux_bls, rescue],
            ..manifest_v1
        };
        fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest_v2).unwrap(),
        )
        .unwrap();

        run_install(&install_args).unwrap();
        assert!(
            !esp_dir
                .join("EFI/sprout/profiles/sprout-profile-moss.efi")
                .exists()
        );
        assert!(
            esp_dir
                .join("EFI/Linux/sprout-profile-linux+2-1.efi")
                .is_file()
        );
        assert!(
            esp_dir
                .join("EFI/sprout/profiles/sprout-profile-rescue.efi")
                .is_file()
        );
        assert!(foreign_profile.is_file());
        let toml_v2 = fs::read_to_string(esp_dir.join("sprout.toml")).unwrap();
        assert!(toml_v2.contains("default-entry = \"profile-rescue\""));
        run_verify(&esp_dir, &pki_dir).unwrap();

        let _ = fs::remove_dir_all(&work);
    }
}
