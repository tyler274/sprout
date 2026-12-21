//! Deterministic `sprout.toml` and `\loader\loader.conf` configuration generation.

use crate::manifest::{GenerationSpec, Manifest};
use anyhow::{Context, Result};
use toml::Value;
use toml::map::Map;

/// Recursively merges `overlay` into `base`, allowing user `boot.sprout.settings` overrides.
fn merge_toml_tables(base: &mut Map<String, Value>, overlay: &Map<String, Value>) {
    for (k, v) in overlay {
        match (base.get_mut(k), v) {
            (Some(Value::Table(base_tbl)), Value::Table(overlay_tbl)) => {
                merge_toml_tables(base_tbl, overlay_tbl);
            }
            _ => {
                base.insert(k.clone(), v.clone());
            }
        }
    }
}

/// Computes `(sprout_default_entry, loader_conf_default)` with TPM2 PCR 5 stability awareness.
///
/// When `manifest.tpm2.stable_pcr5` is true and the active generation is the highest-numbered
/// non-specialisation generation, we emit a wildcard pattern (`nixos-generation-*` /
/// `nixos-generation-*.efi`) instead of hardcoding the generation number. Sprout's BLS version
/// sorting picks the newest usable generation automatically and skips exhausted boot-counted
/// entries (`+0-N`), keeping `sprout.toml`, `loader.conf`, and TPM2 PCR 5 byte-identical across
/// upgrades and boot-counter fallbacks.
fn resolve_default_entries(
    manifest: &Manifest,
    kept_generations: &[&GenerationSpec],
) -> (Option<String>, Option<String>) {
    if let Some(explicit) = &manifest.default_entry {
        return (Some(explicit.clone()), Some(explicit.clone()));
    }

    let Some(current) = kept_generations.iter().find(|g| g.is_current) else {
        return (None, None);
    };

    let highest_id = kept_generations.iter().map(|g| g.id).max();
    let has_unstubbed_specialisation_on_highest = kept_generations
        .iter()
        .any(|g| Some(g.id) == highest_id && g.profile.is_some() && g.uki_stub.is_none());
    if manifest.tpm2.stable_pcr5
        && current.profile.is_none()
        && Some(current.id) == highest_id
        && !has_unstubbed_specialisation_on_highest
    {
        return (
            Some("nixos-generation-*".to_string()),
            Some("nixos-generation-*.efi".to_string()),
        );
    }

    // Explicit rollback to an older generation, specialisation default, or stable_pcr5 disabled:
    // pin the exact entry name (`sprout.toml` matches entry name without `.efi`; `loader.conf`
    // matches entry id with `.efi`).
    (Some(current.uki_stem()), Some(current.uki_filename()))
}

/// Renders a deterministic `version = 1` `sprout.toml` from `manifest` and the active
/// `kept_generations`.
pub fn render_sprout_toml(
    manifest: &Manifest,
    kept_generations: &[&GenerationSpec],
) -> Result<String> {
    let mut root = Map::new();
    root.insert("version".into(), Value::Integer(1));

    // [options]
    let mut options = Map::new();
    if let Some(timeout) = manifest.timeout {
        options.insert("menu-timeout".into(), Value::Integer(timeout as i64));
    }
    if let Some(style) = &manifest.menu_style {
        options.insert("menu-style".into(), Value::String(style.clone()));
    }
    if manifest.bls_strict_mode {
        options.insert("bls-strict-mode".into(), Value::Boolean(true));
    }

    let (sprout_default, _) = resolve_default_entries(manifest, kept_generations);
    if let Some(default_entry) = sprout_default {
        options.insert("default-entry".into(), Value::String(default_entry));
    }
    if !options.is_empty() {
        root.insert("options".into(), Value::Table(options));
    }

    // [drivers.<name>]
    if !manifest.drivers.is_empty() {
        let mut drivers = Map::new();
        for drv in &manifest.drivers {
            let mut drv_tbl = Map::new();
            drv_tbl.insert(
                "path".into(),
                Value::String(format!("\\EFI\\sprout\\drivers\\{}.efi", drv.name)),
            );
            if let Some(provides) = &drv.provides {
                drv_tbl.insert("provides".into(), Value::String(provides.clone()));
            }
            drivers.insert(drv.name.clone(), Value::Table(drv_tbl));
        }
        root.insert("drivers".into(), Value::Table(drivers));
    }

    // [actions.*]
    let mut actions = Map::new();
    {
        let mut chainload = Map::new();
        chainload.insert("path".into(), Value::String("\\$chainload".into()));
        chainload.insert(
            "options".into(),
            Value::Array(vec![Value::String("$options".into())]),
        );
        let mut action = Map::new();
        action.insert("chainload".into(), Value::Table(chainload));
        actions.insert("nixos-bls-chainload".into(), Value::Table(action));
    }

    // [generators.nixos-bls.bls] — discovers all signed NixOS Type #2 UKIs under \EFI\Linux\.
    let mut generators = Map::new();
    {
        let mut entry = Map::new();
        entry.insert("title".into(), Value::String("$title".into()));
        entry.insert(
            "actions".into(),
            Value::Array(vec![Value::String("nixos-bls-chainload".into())]),
        );

        let mut bls = Map::new();
        bls.insert("path".into(), Value::String("\\loader".into()));
        bls.insert("pin-names".into(), Value::Boolean(true));
        bls.insert("entry".into(), Value::Table(entry));

        let mut gen_decl = Map::new();
        gen_decl.insert("bls".into(), Value::Table(bls));
        generators.insert("nixos-bls".into(), Value::Table(gen_decl));
    }

    // Extra profiles (dual-kernel Linux + Elysia, rescue/ZFS-rollback, custom UEFI payloads).
    // Profiles installed directly into \EFI\Linux\ (`install_as_bls_uki = true`) are discovered
    // natively by the BLS Type #2 generator and do not need duplicate static entries here.
    let mut entries = Map::new();
    for profile in &manifest.extra_profiles {
        if profile.install_as_bls_uki {
            continue;
        }
        let action_name = format!("profile-{}", profile.id);
        let mut chainload = Map::new();
        chainload.insert(
            "path".into(),
            Value::String(format!(
                "\\EFI\\sprout\\profiles\\{}",
                profile.esp_efi_filename()
            )),
        );
        if !profile.options.is_empty() {
            chainload.insert(
                "options".into(),
                Value::Array(profile.options.iter().cloned().map(Value::String).collect()),
            );
        }
        if profile.initrd.is_some() && !profile.embeds_initrd_in_uki() {
            chainload.insert(
                "linux-initrd".into(),
                Value::String(format!(
                    "\\EFI\\sprout\\profiles\\{}.initrd",
                    profile.esp_stem()
                )),
            );
        }
        if profile.devicetree.is_some() {
            chainload.insert(
                "devicetree".into(),
                Value::String(format!(
                    "\\EFI\\sprout\\profiles\\{}.dtb",
                    profile.esp_stem()
                )),
            );
        }

        let mut action_tbl = Map::new();
        action_tbl.insert("chainload".into(), Value::Table(chainload));
        actions.insert(action_name.clone(), Value::Table(action_tbl));

        let mut entry_tbl = Map::new();
        entry_tbl.insert("title".into(), Value::String(profile.title.clone()));
        if let Some(sort_key) = &profile.sort_key {
            entry_tbl.insert("sort-key".into(), Value::String(sort_key.clone()));
        }
        entry_tbl.insert(
            "actions".into(),
            Value::Array(vec![Value::String(action_name)]),
        );
        entries.insert(format!("profile-{}", profile.id), Value::Table(entry_tbl));
    }

    root.insert("actions".into(), Value::Table(actions));
    root.insert("generators".into(), Value::Table(generators));
    if !entries.is_empty() {
        root.insert("entries".into(), Value::Table(entries));
    }

    // Merge arbitrary user settings overrides cleanly.
    if !manifest.extra_sprout_settings.is_empty() {
        let overlay: Map<String, Value> = manifest
            .extra_sprout_settings
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        merge_toml_tables(&mut root, &overlay);
    }

    toml::to_string_pretty(&Value::Table(root)).context("unable to render sprout.toml")
}

/// Renders `\loader\loader.conf` matching the configured timeout, default entry,
/// `reboot-on-error`, `console-mode`, and `editor` policy.
pub fn render_loader_conf(manifest: &Manifest, kept_generations: &[&GenerationSpec]) -> String {
    let mut lines = Vec::new();
    if let Some(timeout) = manifest.timeout {
        lines.push(format!("timeout {}", timeout));
    }
    if let Some(console_mode) = manifest
        .console_mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        lines.push(format!("console-mode {}", console_mode));
    }
    if let Some(editor) = manifest.editor {
        lines.push(format!("editor {}", if editor { "yes" } else { "no" }));
    }
    let (_, loader_default) = resolve_default_entries(manifest, kept_generations);
    if let Some(default_entry) = loader_default {
        lines.push(format!("default {}", default_entry));
    }
    if let Some(mode) = &manifest.boot_counting.reboot_on_error {
        lines.push(format!("reboot-on-error {}", mode));
    } else if manifest.boot_counting.enable {
        lines.push("reboot-on-error auto".to_string());
    }
    if lines.is_empty() {
        lines.push("timeout 5".to_string());
    }
    lines.push(String::new());
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{
        Arch, BootCountingConfig, DriverSpec, ExtraProfileSpec, ProfileKind, Tpm2Config,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn make_gen(id: u64, is_current: bool) -> GenerationSpec {
        GenerationSpec {
            id,
            profile: None,
            title: "NixOS".into(),
            version: format!("Generation {}", id),
            sort_key: "nixos".into(),
            kernel: PathBuf::from("/k"),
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

    fn base_manifest(generations: Vec<GenerationSpec>) -> Manifest {
        Manifest {
            arch: Arch::X86_64,
            configuration_limit: Some(10),
            auto_generate_keys: false,
            auto_enroll_keys: false,
            auto_enroll_reboot: false,
            can_touch_efi_variables: true,
            timeout: Some(3),
            console_mode: None,
            editor: None,
            menu_style: Some("graphical".into()),
            bls_strict_mode: false,
            default_entry: None,
            boot_counting: BootCountingConfig::default(),
            tpm2: Tpm2Config::default(),
            drivers: vec![DriverSpec {
                name: "ext4".into(),
                path: PathBuf::from("/drv/ext4.efi"),
                provides: Some("filesystems".into()),
            }],
            generations,
            extra_profiles: vec![ExtraProfileSpec {
                id: "moss".into(),
                kind: ProfileKind::Moss,
                title: "Moss Kernel (x86_64)".into(),
                sort_key: Some("moss".into()),
                efi_binary: Some(PathBuf::from("/moss/moss.efi")),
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
        }
    }

    #[test]
    fn generates_valid_sprout_toml_with_stable_pcr5_wildcard_across_upgrades() {
        let gen42 = make_gen(42, true);
        let gen43 = make_gen(43, true);
        let gen42_old = make_gen(42, false);

        let m1 = base_manifest(vec![gen42.clone()]);
        let m2 = base_manifest(vec![gen42_old.clone(), gen43.clone()]);

        let rendered_42 = render_sprout_toml(&m1, &[&gen42]).unwrap();
        let rendered_43 = render_sprout_toml(&m2, &[&gen43, &gen42_old]).unwrap();
        // PCR 5 stability: sprout.toml and loader.conf remain byte-for-byte identical on upgrade.
        assert_eq!(rendered_42, rendered_43);
        assert_eq!(
            render_loader_conf(&m1, &[&gen42]),
            render_loader_conf(&m2, &[&gen43, &gen42_old])
        );

        let parsed: Value = toml::from_str(&rendered_43).expect("rendered sprout.toml must parse");
        assert_eq!(parsed["version"].as_integer(), Some(1));
        assert_eq!(parsed["options"]["menu-timeout"].as_integer(), Some(3));
        assert_eq!(
            parsed["options"]["default-entry"].as_str(),
            Some("nixos-generation-*")
        );
        assert_eq!(
            parsed["drivers"]["ext4"]["path"].as_str(),
            Some("\\EFI\\sprout\\drivers\\ext4.efi")
        );
        assert_eq!(
            parsed["actions"]["profile-moss"]["chainload"]["path"].as_str(),
            Some("\\EFI\\sprout\\profiles\\sprout-profile-moss.efi")
        );
        assert_eq!(
            parsed["entries"]["profile-moss"]["title"].as_str(),
            Some("Moss Kernel (x86_64)")
        );
    }

    #[test]
    fn pins_exact_generation_on_explicit_rollback_and_emits_reboot_on_error() {
        let gen42 = make_gen(42, true);
        let gen43 = make_gen(43, false);
        let mut manifest = base_manifest(vec![gen42.clone(), gen43.clone()]);
        manifest.boot_counting.enable = true;

        let rendered = render_sprout_toml(&manifest, &[&gen43, &gen42]).unwrap();
        let parsed: Value = toml::from_str(&rendered).unwrap();
        assert_eq!(
            parsed["options"]["default-entry"].as_str(),
            Some("nixos-generation-42")
        );

        let loader_conf = render_loader_conf(&manifest, &[&gen43, &gen42]);
        assert!(loader_conf.contains("default nixos-generation-42.efi\n"));
        assert!(loader_conf.contains("reboot-on-error auto\n"));
    }

    fn make_extra_profile(
        id: &str,
        kind: ProfileKind,
        title: &str,
        sort_key: Option<&str>,
    ) -> ExtraProfileSpec {
        ExtraProfileSpec {
            id: id.into(),
            kind,
            title: title.into(),
            sort_key: sort_key.map(str::to_string),
            efi_binary: Some(PathBuf::from(format!("/boot/{id}.efi"))),
            kernel: None,
            options: vec![format!("{id}.arg=1")],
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
        }
    }

    #[test]
    fn multi_kernel_linux_moss_rescue_ordering_and_bls_dedup() {
        let gen42 = make_gen(42, true);
        let mut manifest = base_manifest(vec![gen42.clone()]);

        let mut linux_static = make_extra_profile(
            "linux",
            ProfileKind::LinuxUki,
            "Linux Mainline",
            Some("01-linux"),
        );
        linux_static.initrd = Some(PathBuf::from("/boot/linux.initrd"));
        linux_static.devicetree = Some(PathBuf::from("/boot/board.dtb"));

        let moss = make_extra_profile("moss", ProfileKind::Moss, "Moss Kernel", Some("02-moss"));

        let mut rescue_uki = make_extra_profile(
            "rescue",
            ProfileKind::Rescue,
            "NixOS Rescue / ZFS Rollback",
            Some("zzz-rescue"),
        );
        rescue_uki.efi_binary = None;
        rescue_uki.kernel = Some(PathBuf::from("/boot/bzImage"));
        rescue_uki.initrd = Some(PathBuf::from("/boot/rescue.initrd"));
        rescue_uki.uki_stub = Some(PathBuf::from("/boot/linuxx64.efi.stub"));

        manifest.extra_profiles = vec![linux_static, moss, rescue_uki];

        let rendered = render_sprout_toml(&manifest, &[&gen42]).unwrap();
        let parsed: Value = toml::from_str(&rendered).unwrap();

        assert_eq!(
            parsed["entries"]["profile-linux"]["sort-key"].as_str(),
            Some("01-linux")
        );
        assert_eq!(
            parsed["entries"]["profile-moss"]["sort-key"].as_str(),
            Some("02-moss")
        );
        assert_eq!(
            parsed["entries"]["profile-rescue"]["sort-key"].as_str(),
            Some("zzz-rescue")
        );
        // Non-UKI static linux profile gets linux-initrd + devicetree chainload keys.
        assert_eq!(
            parsed["actions"]["profile-linux"]["chainload"]["linux-initrd"].as_str(),
            Some("\\EFI\\sprout\\profiles\\sprout-profile-linux.initrd")
        );
        assert_eq!(
            parsed["actions"]["profile-linux"]["chainload"]["devicetree"].as_str(),
            Some("\\EFI\\sprout\\profiles\\sprout-profile-linux.dtb")
        );
        // Assembled UKI rescue profile embeds its initrd inside the UKI, so no linux-initrd key.
        assert!(
            parsed["actions"]["profile-rescue"]["chainload"]
                .get("linux-initrd")
                .is_none()
        );

        // When linux is installed directly as a BLS Type #2 UKI, no duplicate static entry is emitted.
        manifest.extra_profiles[0].install_as_bls_uki = true;
        let rendered_bls = render_sprout_toml(&manifest, &[&gen42]).unwrap();
        let parsed_bls: Value = toml::from_str(&rendered_bls).unwrap();
        assert!(parsed_bls["entries"].get("profile-linux").is_none());
        assert!(parsed_bls["actions"].get("profile-linux").is_none());
        assert_eq!(
            parsed_bls["entries"]["profile-moss"]["sort-key"].as_str(),
            Some("02-moss")
        );
        assert_eq!(
            parsed_bls["entries"]["profile-rescue"]["sort-key"].as_str(),
            Some("zzz-rescue")
        );
    }

    #[test]
    fn multi_kernel_default_entry_overrides_and_empty_generations_handling() {
        let gen42 = make_gen(42, true);
        let gen42_old = make_gen(42, false);
        let gen43 = make_gen(43, true);

        let linux = make_extra_profile(
            "linux",
            ProfileKind::LinuxUki,
            "Linux UKI",
            Some("01-linux"),
        );
        let moss = make_extra_profile("moss", ProfileKind::Moss, "Moss Kernel", Some("02-moss"));
        let rescue = make_extra_profile(
            "rescue",
            ProfileKind::Rescue,
            "Rescue Shell",
            Some("zzz-rescue"),
        );

        // Explicit default_entry targeting Moss stays invariant across NixOS upgrades.
        let mut m_v1 = base_manifest(vec![gen42.clone()]);
        m_v1.extra_profiles = vec![linux.clone(), moss.clone(), rescue.clone()];
        m_v1.default_entry = Some("profile-moss".into());

        let mut m_v2 = base_manifest(vec![gen42_old.clone(), gen43.clone()]);
        m_v2.extra_profiles = vec![linux.clone(), moss.clone(), rescue.clone()];
        m_v2.default_entry = Some("profile-moss".into());

        let toml_v1 = render_sprout_toml(&m_v1, &[&gen42]).unwrap();
        let toml_v2 = render_sprout_toml(&m_v2, &[&gen43, &gen42_old]).unwrap();
        assert_eq!(toml_v1, toml_v2);
        assert_eq!(
            render_loader_conf(&m_v1, &[&gen42]),
            render_loader_conf(&m_v2, &[&gen43, &gen42_old])
        );

        let parsed: Value = toml::from_str(&toml_v2).unwrap();
        assert_eq!(
            parsed["options"]["default-entry"].as_str(),
            Some("profile-moss")
        );
        assert!(
            render_loader_conf(&m_v2, &[&gen43, &gen42_old]).contains("default profile-moss\n")
        );

        // Empty generations with explicit rescue default works cleanly.
        let mut m_empty_rescue = base_manifest(vec![]);
        m_empty_rescue.extra_profiles = vec![linux.clone(), moss.clone(), rescue.clone()];
        m_empty_rescue.default_entry = Some("profile-rescue".into());
        let rescue_toml = render_sprout_toml(&m_empty_rescue, &[]).unwrap();
        let rescue_parsed: Value = toml::from_str(&rescue_toml).unwrap();
        assert_eq!(
            rescue_parsed["options"]["default-entry"].as_str(),
            Some("profile-rescue")
        );
        assert!(render_loader_conf(&m_empty_rescue, &[]).contains("default profile-rescue\n"));

        // Empty generations with unset default omits default-entry cleanly.
        m_empty_rescue.default_entry = None;
        let unset_toml = render_sprout_toml(&m_empty_rescue, &[]).unwrap();
        let unset_parsed: Value = toml::from_str(&unset_toml).unwrap();
        assert!(unset_parsed["options"].get("default-entry").is_none());
        assert!(!render_loader_conf(&m_empty_rescue, &[]).contains("default "));

        // stable_pcr5 = false with generations + extra profiles pins the exact current generation.
        let mut m_no_pcr5 = base_manifest(vec![gen42.clone()]);
        m_no_pcr5.tpm2.stable_pcr5 = false;
        m_no_pcr5.extra_profiles = vec![linux, moss, rescue];
        let no_pcr5_toml = render_sprout_toml(&m_no_pcr5, &[&gen42]).unwrap();
        let no_pcr5_parsed: Value = toml::from_str(&no_pcr5_toml).unwrap();
        assert_eq!(
            no_pcr5_parsed["options"]["default-entry"].as_str(),
            Some("nixos-generation-42")
        );
        assert!(
            render_loader_conf(&m_no_pcr5, &[&gen42]).contains("default nixos-generation-42.efi\n")
        );
    }

    #[test]
    fn renders_loader_conf_console_mode_editor_and_specialisation_defaults() {
        let mut gen10 = make_gen(10, true);
        gen10.uki_stub = Some(PathBuf::from("/stub.efi"));
        let mut gen10_spec = make_gen(10, false);
        gen10_spec.profile = Some("zfs-debug".into());
        gen10_spec.uki_stub = Some(PathBuf::from("/stub.efi"));

        let mut manifest = base_manifest(vec![gen10.clone(), gen10_spec.clone()]);
        manifest.console_mode = Some("max".into());
        manifest.editor = Some(false);

        let lc = render_loader_conf(&manifest, &[&gen10, &gen10_spec]);
        assert!(lc.contains("console-mode max\n"));
        assert!(lc.contains("editor no\n"));
        assert!(lc.contains("default nixos-generation-*.efi\n"));

        // When an unstubbed prebuilt specialisation shares the highest ID, pin exact base ID
        // so the specialisation filename cannot out-sort `nixos-generation-*`.
        gen10_spec.uki_stub = None;
        let pinned = render_loader_conf(&manifest, &[&gen10, &gen10_spec]);
        assert!(pinned.contains("default nixos-generation-10.efi\n"));
    }
}
