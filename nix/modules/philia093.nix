{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.boot.philia093;
  tomlFormat = pkgs.formats.toml { };

  hostSystem = pkgs.stdenv.hostPlatform;
  efiArch =
    if hostSystem.isx86_64 then
      "x64"
    else if hostSystem.isAarch64 then
      "aa64"
    else
      throw "boot.philia093 only supports x86_64 and aarch64 UEFI platforms";

  manifestArch =
    if hostSystem.isx86_64 then
      "x86_64"
    else if hostSystem.isAarch64 then
      "aarch64"
    else
      throw "boot.philia093 only supports x86_64 and aarch64 UEFI platforms";

  defaultUkiStub = "${config.systemd.package}/lib/systemd/boot/efi/linux${efiArch}.efi.stub";

  microcodeImages =
    lib.optional config.hardware.cpu.amd.updateMicrocode "${pkgs.microcode-amd}/amd-ucode.img"
    ++ lib.optional config.hardware.cpu.intel.updateMicrocode "${pkgs.microcode-intel}/intel-ucode.img";

  staticConfigJson = pkgs.writeText "philia093-nixos-static.json" (
    builtins.toJSON {
      arch = manifestArch;
      configuration_limit = cfg.configurationLimit;
      auto_generate_keys = cfg.autoGenerateKeys.enable;
      auto_enroll_keys = cfg.autoEnrollKeys.enable;
      auto_enroll_reboot = cfg.autoEnrollKeys.autoReboot;
      can_touch_efi_variables = config.boot.loader.efi.canTouchEfiVariables;
      timeout = config.boot.loader.timeout;
      console_mode = cfg.consoleMode;
      editor = cfg.editor;
      menu_style = cfg.menuStyle;
      bls_strict_mode = cfg.blsStrictMode;
      default_entry = cfg.defaultEntry;
      sort_key = cfg.sortKey;
      uki_stub = if cfg.ukiStub != null then toString cfg.ukiStub else defaultUkiStub;
      microcode = microcodeImages;
      boot_counting = {
        enable = cfg.bootCounting.enable;
        tries = cfg.bootCounting.tries;
        reboot_on_error = cfg.bootCounting.rebootOnError;
      };
      tpm2 = {
        stable_pcr5 = cfg.tpm2.stablePcr5;
      };
      rescue_profile = {
        enable = cfg.rescueProfile.enable;
        id = cfg.rescueProfile.id;
        title = cfg.rescueProfile.title;
        sort_key = cfg.rescueProfile.sortKey;
        extra_kernel_params = cfg.rescueProfile.extraKernelParams;
        install_as_bls_uki = cfg.rescueProfile.installAsBlsUki;
      };
      drivers = lib.mapAttrsToList (name: drv: {
        inherit name;
        path = toString drv.path;
        provides = drv.provides;
      }) cfg.drivers;
      extra_profiles = lib.mapAttrsToList (id: prof: {
        inherit id;
        kind = prof.kind;
        title = prof.title;
        sort_key = prof.sortKey;
        efi_binary = if prof.efiBinary != null then toString prof.efiBinary else null;
        kernel = if prof.kernel != null then toString prof.kernel else null;
        options = prof.options;
        initrd = if prof.initrd != null then toString prof.initrd else null;
        initrd_secrets_script =
          if prof.initrdSecretsScript != null then toString prof.initrdSecretsScript else null;
        microcode = map toString prof.microcode;
        cmdline = prof.cmdline;
        os_release = prof.osRelease;
        uname = prof.uname;
        uki_stub =
          if prof.ukiStub != null then
            toString prof.ukiStub
          else if prof.kernel != null && prof.efiBinary == null then
            (if cfg.ukiStub != null then toString cfg.ukiStub else defaultUkiStub)
          else
            null;
        devicetree = if prof.devicetree != null then toString prof.devicetree else null;
        install_as_bls_uki = prof.installAsBlsUki;
        boot_tries = prof.bootTries;
      }) cfg.extraProfiles;
      extra_sprout_settings = cfg.settings;
    }
  );

  sproutEfiPath =
    if cfg.efiBinaryPath != null then
      toString cfg.efiBinaryPath
    else
      "${cfg.package}/share/sprout/sprout-${manifestArch}.efi";

  installScript = pkgs.writers.writePython3 "install-sprout-bootloader" {
    flakeIgnore = [ "E501" ];
  } ''
    import glob
    import json
    import os
    import re
    import subprocess
    import sys
    import tempfile


    def read_bootspec(toplevel):
        boot_json = os.path.join(toplevel, "boot.json")
        if not os.path.isfile(boot_json):
            return None
        with open(boot_json, "r", encoding="utf-8") as fh:
            return json.load(fh)


    def read_os_release(toplevel, label, gen_id):
        for candidate in (
            os.path.join(toplevel, "etc", "os-release"),
            "/etc/os-release",
        ):
            if os.path.isfile(candidate):
                with open(candidate, "r", encoding="utf-8") as fh:
                    return fh.read()
        return f'ID=nixos\nPRETTY_NAME="{label}"\nVERSION_ID={gen_id}\n'


    def gen_from_bootspec(gen_id, profile, toplevel, spec_v1, static_cfg, is_current):
        params = list(spec_v1.get("kernelParams", []))
        init_path = spec_v1.get("init")
        if init_path:
            params.insert(0, f"init={init_path}")
        label = spec_v1.get("label", f"NixOS Generation {gen_id}")
        return {
            "id": gen_id,
            "profile": profile,
            "title": "NixOS",
            "version": f"Generation {gen_id} ({label})",
            "sort_key": static_cfg["sort_key"],
            "kernel": spec_v1["kernel"],
            "initrd": spec_v1.get("initrd"),
            "initrd_secrets_script": spec_v1.get("initrdSecrets"),
            "microcode": static_cfg["microcode"],
            "cmdline": " ".join(params),
            "os_release": read_os_release(toplevel, label, gen_id),
            "uname": spec_v1.get("kernelVersion"),
            "uki_stub": static_cfg["uki_stub"],
            "is_current": is_current,
        }


    def synthesize_rescue_profile(static_cfg, default_gen):
        rescue = static_cfg.get("rescue_profile", {})
        if not rescue.get("enable") or default_gen is None:
            return None
        extra_params = " ".join(rescue.get("extra_kernel_params", []))
        base_cmdline = default_gen.get("cmdline", "")
        cmdline = f"{base_cmdline} {extra_params}".strip()
        return {
            "id": rescue["id"],
            "kind": "rescue",
            "title": rescue["title"],
            "sort_key": rescue.get("sort_key"),
            "efi_binary": None,
            "kernel": default_gen["kernel"],
            "options": [],
            "initrd": default_gen.get("initrd"),
            "initrd_secrets_script": default_gen.get("initrd_secrets_script"),
            "microcode": default_gen.get("microcode", []),
            "cmdline": cmdline,
            "os_release": f'ID=nixos-rescue\nPRETTY_NAME="{rescue["title"]}"\n',
            "uname": default_gen.get("uname"),
            "uki_stub": default_gen.get("uki_stub"),
            "devicetree": None,
            "install_as_bls_uki": rescue.get("install_as_bls_uki", False),
            "boot_tries": None,
        }


    def main():
        if len(sys.argv) < 2:
            sys.stderr.write("usage: install-sprout-bootloader <toplevel>\n")
            sys.exit(2)

        default_toplevel = os.path.realpath(sys.argv[1])
        booted_toplevel = (
            os.path.realpath("/run/booted-system")
            if os.path.exists("/run/booted-system")
            else None
        )

        with open("${staticConfigJson}", "r", encoding="utf-8") as fh:
            static_cfg = json.load(fh)

        generations = []
        booted_gen_id = None
        seen_default = False
        default_gen = None
        pattern = re.compile(r"system-(\d+)-link$")

        for link in sorted(glob.glob("/nix/var/nix/profiles/system-*-link")):
            match = pattern.search(link)
            if not match:
                continue
            gen_id = int(match.group(1))
            toplevel = os.path.realpath(link)
            if booted_toplevel and toplevel == booted_toplevel:
                booted_gen_id = gen_id
            is_current = toplevel == default_toplevel
            if is_current:
                seen_default = True

            doc = read_bootspec(toplevel)
            if not doc or "org.nixos.bootspec.v1" not in doc:
                continue
            v1 = doc["org.nixos.bootspec.v1"]
            gen_entry = gen_from_bootspec(
                gen_id, None, toplevel, v1, static_cfg, is_current
            )
            generations.append(gen_entry)
            if is_current:
                default_gen = gen_entry
            for spec_name, spec_doc in doc.get("org.nixos.specialisation.v1", {}).items():
                spec_v1 = spec_doc.get("org.nixos.bootspec.v1")
                if spec_v1:
                    generations.append(
                        gen_from_bootspec(
                            gen_id, spec_name, toplevel, spec_v1, static_cfg, False
                        )
                    )

        if not seen_default:
            doc = read_bootspec(default_toplevel)
            if doc and "org.nixos.bootspec.v1" in doc:
                next_id = max((g["id"] for g in generations), default=0) + 1
                v1 = doc["org.nixos.bootspec.v1"]
                default_gen = gen_from_bootspec(
                    next_id, None, default_toplevel, v1, static_cfg, True
                )
                generations.append(default_gen)

        extra_profiles = list(static_cfg["extra_profiles"])
        rescue_entry = synthesize_rescue_profile(static_cfg, default_gen)
        if rescue_entry is not None and not any(
            p.get("id") == rescue_entry["id"] for p in extra_profiles
        ):
            extra_profiles.append(rescue_entry)

        manifest = {
            "arch": static_cfg["arch"],
            "configuration_limit": static_cfg["configuration_limit"],
            "auto_generate_keys": static_cfg["auto_generate_keys"],
            "auto_enroll_keys": static_cfg["auto_enroll_keys"],
            "auto_enroll_reboot": static_cfg["auto_enroll_reboot"],
            "can_touch_efi_variables": static_cfg["can_touch_efi_variables"],
            "timeout": static_cfg["timeout"],
            "console_mode": static_cfg["console_mode"],
            "editor": static_cfg["editor"],
            "menu_style": static_cfg["menu_style"],
            "bls_strict_mode": static_cfg["bls_strict_mode"],
            "default_entry": static_cfg["default_entry"],
            "boot_counting": static_cfg["boot_counting"],
            "tpm2": static_cfg["tpm2"],
            "drivers": static_cfg["drivers"],
            "generations": generations,
            "extra_profiles": extra_profiles,
            "extra_sprout_settings": static_cfg["extra_sprout_settings"],
        }

        env = os.environ.copy()
        tool_bins = "${
          lib.makeBinPath [
            cfg.nixosToolPackage
            pkgs.sbsigntool
            pkgs.sbctl
            pkgs.binutils-unwrapped
            pkgs.efibootmgr
            config.systemd.package
          ]
        }"
        cur_path = env.get("PATH", "")
        env["PATH"] = f"{tool_bins}:{cur_path}"

        with tempfile.NamedTemporaryFile(
            mode="w", prefix="sprout-manifest-", suffix=".json", delete=False
        ) as tmp:
            json.dump(manifest, tmp, indent=2)
            manifest_path = tmp.name

        try:
            cmd = [
                "${lib.getExe cfg.nixosToolPackage}",
                "install",
                "--esp",
                "${config.boot.loader.efi.efiSysMountPoint}",
                "--pki",
                "${toString cfg.pkiBundle}",
                "--sprout-efi",
                "${sproutEfiPath}",
                "--config",
                manifest_path,
            ]
            if booted_gen_id is not None:
                cmd.extend(["--current-generation", str(booted_gen_id)])
            subprocess.run(cmd, env=env, check=True)
        finally:
            try:
                os.unlink(manifest_path)
            except OSError:
                pass


    if __name__ == "__main__":
        main()
  '';
in
{
  options.boot.philia093 = {
    enable = lib.mkEnableOption "PhiLia093 UEFI bootloader with Secure Boot UKI signing";

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = ''
        Package providing `share/sprout/sprout-<arch>.efi`. Ignored when
        `boot.philia093.efiBinaryPath` is explicitly set.
      '';
    };

    efiBinaryPath = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Direct path to a prebuilt `philia093.efi` binary (overrides `boot.philia093.package`).
      '';
    };

    nixosToolPackage = lib.mkOption {
      type = lib.types.package;
      description = "Package providing the `philia093-nixos-tool` installer and signer CLI.";
    };

    pkiBundle = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/sbctl";
      description = ''
        Directory holding the Secure Boot signing keys (`sbctl`-compatible layout,
        such as `/var/lib/sbctl` containing `keys/db/db.{key,pem}`).
      '';
    };

    configurationLimit = lib.mkOption {
      type = lib.types.nullOr lib.types.ints.positive;
      default = null;
      description = ''
        Maximum number of NixOS generations to keep on the ESP. The newly activated
        and currently booted generations are always retained.
      '';
    };

    autoGenerateKeys = {
      enable = lib.mkEnableOption "automatic Secure Boot key generation via sbctl if missing";
    };

    autoEnrollKeys = {
      enable = lib.mkEnableOption ''
        automatic Secure Boot key enrollment via sbctl when firmware is in Setup Mode
      '';
      autoReboot = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Whether to note reboot preference after key enrollment.";
      };
    };

    bootCounting = {
      enable = lib.mkEnableOption ''
        systemd-bless-boot boot counting (`+tries-done`) with automatic fallback to the last
        known-good generation on failed boot
      '';

      tries = lib.mkOption {
        type = lib.types.ints.positive;
        default = 3;
        description = ''
          Number of boot attempts granted to each newly installed UKI generation before Sprout
          treats it as failed and falls back automatically.
        '';
      };

      rebootOnError = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "no"
            "auto"
            "yes"
          ]
        );
        default = null;
        description = ''
          Optional `reboot-on-error` directive written to `\loader\loader.conf`. When `null` and
          `boot.philia093.bootCounting.enable` is true, defaults to `"auto"`.
        '';
      };

      enableBlessBootService = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Ensure `systemd-bless-boot.service` runs after `boot-complete.target` so successful boots
          rename the active UKI to drop its `+tries-done` suffix.
        '';
      };
    };

    tpm2 = {
      stablePcr5 = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Emit wildcard `nixos-generation-*` default patterns when the active generation is the
          newest generation so `philia093.toml` and `loader.conf` stay byte-identical across upgrades
          and boot-counter fallbacks, preventing TPM2 PCR 5 drift for ZFS/LUKS auto-unlock.
        '';
      };
    };

    rescueProfile = {
      enable = lib.mkEnableOption ''
        signed NixOS rescue / ZFS-rollback UKI profile synthesized from the active generation
      '';

      id = lib.mkOption {
        type = lib.types.str;
        default = "rescue";
        description = "Identifier for the synthesized rescue profile.";
      };

      title = lib.mkOption {
        type = lib.types.str;
        default = "NixOS Rescue / ZFS Rollback";
        description = "Display title for the rescue profile in Sprout's boot menu.";
      };

      sortKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = "zzz-rescue";
        description = "Sort key placing the rescue profile after normal generations.";
      };

      extraKernelParams = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "boot.shell_on_fail"
          "systemd.unit=rescue.target"
        ];
        description = "Extra kernel command-line parameters appended to the rescue UKI.";
      };

      installAsBlsUki = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Install the rescue UKI directly into `EFI/Linux/` for BLS autodiscovery.";
      };
    };

    sortKey = lib.mkOption {
      type = lib.types.str;
      default = "nixos";
      description = "BLS sort key assigned to generated NixOS UKIs.";
    };

    menuStyle = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "basic"
          "simple"
          "graphical"
        ]
      );
      default = null;
      description = "Boot menu style written to `philia093.toml`.";
    };

    consoleMode = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = ''
        Optional `console-mode` directive written to `\loader\loader.conf`
        (`"0"`, `"1"`, `"2"`, `"auto"`, `"max"`, or `"keep"`).
      '';
    };

    editor = lib.mkOption {
      type = lib.types.nullOr lib.types.bool;
      default = null;
      description = ''
        Optional `editor` directive written to `\loader\loader.conf` (`true` -> `yes`,
        `false` -> `no`). PhiLia093 disables interactive boot-time command-line editing.
      '';
    };

    blsStrictMode = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable strict BLS / systemd-boot compatibility mode in Sprout.";
    };

    defaultEntry = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional default entry pattern overriding the active NixOS generation.";
    };

    ukiStub = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Path to the UEFI UKI stub (`linuxx64.efi.stub` / `linuxaa64.efi.stub`).
        Defaults to the stub shipped with `config.systemd.package`.
      '';
    };

    drivers = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            path = lib.mkOption {
              type = lib.types.path;
              description = "Path to the unsigned UEFI driver `.efi` binary.";
            };
            provides = lib.mkOption {
              type = lib.types.nullOr (
                lib.types.enum [
                  "any"
                  "filesystems"
                ]
              );
              default = null;
              description = "Driver controller reconnection scope.";
            };
          };
        }
      );
      default = { };
      description = "UEFI drivers signed and loaded by PhiLia093 prior to boot discovery.";
    };

    extraProfiles = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            kind = lib.mkOption {
              type = lib.types.enum [
                "efi"
                "linux-uki"
                "elysia"
                "moss"
                "rescue"
              ];
              default = "efi";
              description = "Profile kind (`efi`, `linux-uki`, `elysia`, `rescue`; legacy alias `moss` retained for backward compatibility).";
            };
            title = lib.mkOption {
              type = lib.types.str;
              description = "Display title for this profile in Sprout's boot menu.";
            };
            efiBinary = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = ''
                Pre-built PE/EFI binary or UKI (e.g., Elysia kernel `x86_64` EFI/UKI or custom rescue
                binary) to sign and install. Mutually optional with `kernel`.
              '';
            };
            kernel = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = ''
                Linux kernel image used to assemble a signed UKI when `efiBinary` is not specified.
              '';
            };
            sortKey = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "Optional sort key controlling menu ordering.";
            };
            options = lib.mkOption {
              type = lib.types.listOf lib.types.str;
              default = [ ];
              description = "Load options passed to the chainloaded EFI binary.";
            };
            initrd = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "Optional initrd file (embedded in UKI when assembling from `kernel`).";
            };
            initrdSecretsScript = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "Optional NixOS `append-initrd-secrets` script for assembled UKIs.";
            };
            microcode = lib.mkOption {
              type = lib.types.listOf lib.types.path;
              default = [ ];
              description = "Optional microcode CPIO archives prepended when assembling a UKI.";
            };
            cmdline = lib.mkOption {
              type = lib.types.str;
              default = "";
              description = "Kernel command line embedded into `.cmdline` when assembling a UKI.";
            };
            osRelease = lib.mkOption {
              type = lib.types.str;
              default = "";
              description = "Optional `/etc/os-release` text embedded into `.osrel`.";
            };
            uname = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
              description = "Optional kernel release string embedded into `.uname`.";
            };
            ukiStub = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "Optional systemd-stub PE binary for assembled UKI profiles.";
            };
            devicetree = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "Optional devicetree blob (ignored by PhiLia093 when Secure Boot is enabled).";
            };
            installAsBlsUki = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = ''
                Install directly under `EFI/Linux/` for BLS Type #2 autodiscovery instead of
                emitting a static `[entries.profile-<name>]` section in `philia093.toml`.
              '';
            };
            bootTries = lib.mkOption {
              type = lib.types.nullOr lib.types.ints.unsigned;
              default = null;
              description = "Optional boot-counter tries when `installAsBlsUki` is enabled.";
            };
          };
        }
      );
      default = { };
      description = ''
        Additional signed EFI/UKI boot profiles installed alongside NixOS Linux generations
        (supporting signed Linux UKIs, signed Elysia `x86_64` EFI/UKI entries, and signed
        rescue/ZFS-rollback entries in one unified `philia093.toml` + BLS layout).
      '';
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      description = "Additional configuration tables merged into generated `philia093.toml`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.efiBinaryPath != null || cfg.package != null;
        message = "boot.philia093 requires either boot.philia093.package or boot.philia093.efiBinaryPath to be set.";
      }
      {
        assertion = cfg.pkiBundle != "";
        message = "boot.philia093.pkiBundle must be a non-empty path (e.g. /var/lib/sbctl).";
      }
      {
        assertion = !config.boot.loader.grub.enable;
        message = "boot.philia093 cannot be enabled together with boot.loader.grub.";
      }
    ]
    ++ lib.mapAttrsToList (name: prof: {
      assertion = prof.efiBinary != null || prof.kernel != null;
      message = "boot.philia093.extraProfiles.${name} must specify either efiBinary or kernel.";
    }) cfg.extraProfiles;

    # PhiLia093 replaces systemd-boot and GRUB with signed UKIs and philia093.toml.
    boot.loader.systemd-boot.enable = lib.mkForce false;
    boot.loader.grub.enable = lib.mkDefault false;
    boot.loader.supportsInitrdSecrets = true;

    # When boot counting is enabled, ensure systemd-bless-boot marks healthy boots as good.
    systemd.services.systemd-bless-boot =
      lib.mkIf (cfg.bootCounting.enable && cfg.bootCounting.enableBlessBootService)
        {
          wantedBy = [ "multi-user.target" ];
        };

    environment.systemPackages = [
      pkgs.sbctl
      cfg.nixosToolPackage
    ];

    system.build.installBootLoader = installScript;
  };
}
