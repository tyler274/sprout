{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.boot.sprout;
  tomlFormat = pkgs.formats.toml { };

  hostSystem = pkgs.stdenv.hostPlatform;
  efiArch =
    if hostSystem.isx86_64 then
      "x64"
    else if hostSystem.isAarch64 then
      "aa64"
    else
      throw "boot.sprout only supports x86_64 and aarch64 UEFI platforms";

  manifestArch =
    if hostSystem.isx86_64 then
      "x86_64"
    else if hostSystem.isAarch64 then
      "aarch64"
    else
      throw "boot.sprout only supports x86_64 and aarch64 UEFI platforms";

  defaultUkiStub = "${config.systemd.package}/lib/systemd/boot/efi/linux${efiArch}.efi.stub";

  microcodeImages =
    lib.optional config.hardware.cpu.amd.updateMicrocode "${pkgs.microcode-amd}/amd-ucode.img"
    ++ lib.optional config.hardware.cpu.intel.updateMicrocode "${pkgs.microcode-intel}/intel-ucode.img";

  staticConfigJson = pkgs.writeText "sprout-nixos-static.json" (
    builtins.toJSON {
      arch = manifestArch;
      configuration_limit = cfg.configurationLimit;
      auto_generate_keys = cfg.autoGenerateKeys.enable;
      auto_enroll_keys = cfg.autoEnrollKeys.enable;
      auto_enroll_reboot = cfg.autoEnrollKeys.autoReboot;
      can_touch_efi_variables = config.boot.loader.efi.canTouchEfiVariables;
      timeout = config.boot.loader.timeout;
      menu_style = cfg.menuStyle;
      bls_strict_mode = cfg.blsStrictMode;
      default_entry = cfg.defaultEntry;
      sort_key = cfg.sortKey;
      uki_stub = if cfg.ukiStub != null then toString cfg.ukiStub else defaultUkiStub;
      microcode = microcodeImages;
      drivers = lib.mapAttrsToList (name: drv: {
        inherit name;
        path = toString drv.path;
        provides = drv.provides;
      }) cfg.drivers;
      extra_profiles = lib.mapAttrsToList (id: prof: {
        inherit id;
        title = prof.title;
        sort_key = prof.sortKey;
        efi_binary = toString prof.efiBinary;
        options = prof.options;
        initrd = if prof.initrd != null then toString prof.initrd else null;
        devicetree = if prof.devicetree != null then toString prof.devicetree else null;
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
            generations.append(
                gen_from_bootspec(gen_id, None, toplevel, v1, static_cfg, is_current)
            )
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
                generations.append(
                    gen_from_bootspec(
                        next_id, None, default_toplevel, v1, static_cfg, True
                    )
                )

        manifest = {
            "arch": static_cfg["arch"],
            "configuration_limit": static_cfg["configuration_limit"],
            "auto_generate_keys": static_cfg["auto_generate_keys"],
            "auto_enroll_keys": static_cfg["auto_enroll_keys"],
            "auto_enroll_reboot": static_cfg["auto_enroll_reboot"],
            "can_touch_efi_variables": static_cfg["can_touch_efi_variables"],
            "timeout": static_cfg["timeout"],
            "menu_style": static_cfg["menu_style"],
            "bls_strict_mode": static_cfg["bls_strict_mode"],
            "default_entry": static_cfg["default_entry"],
            "drivers": static_cfg["drivers"],
            "generations": generations,
            "extra_profiles": static_cfg["extra_profiles"],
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
  options.boot.sprout = {
    enable = lib.mkEnableOption "Sprout UEFI bootloader with Secure Boot UKI signing";

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = ''
        Package providing `share/sprout/sprout-<arch>.efi`. Ignored when
        `boot.sprout.efiBinaryPath` is explicitly set.
      '';
    };

    efiBinaryPath = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = ''
        Direct path to a prebuilt `sprout.efi` binary (overrides `boot.sprout.package`).
      '';
    };

    nixosToolPackage = lib.mkOption {
      type = lib.types.package;
      description = "Package providing the `sprout-nixos-tool` installer and signer CLI.";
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
      description = "Boot menu style written to `sprout.toml`.";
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
      description = "UEFI drivers signed and loaded by Sprout prior to boot discovery.";
    };

    extraProfiles = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            title = lib.mkOption {
              type = lib.types.str;
              description = "Display title for this profile in Sprout's boot menu.";
            };
            efiBinary = lib.mkOption {
              type = lib.types.path;
              description = "PE/EFI binary or UKI (e.g., Moss kernel EFI stub) to sign and install.";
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
              description = "Optional initrd file copied to the ESP for this profile.";
            };
            devicetree = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "Optional devicetree blob (ignored by Sprout when Secure Boot is enabled).";
            };
          };
        }
      );
      default = { };
      description = ''
        Additional signed EFI/UKI boot profiles installed alongside NixOS Linux generations
        (for example, dual-kernel Linux + Moss boot profiles).
      '';
    };

    settings = lib.mkOption {
      type = tomlFormat.type;
      default = { };
      description = "Additional configuration tables merged into generated `sprout.toml`.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.efiBinaryPath != null || cfg.package != null;
        message = "boot.sprout requires either boot.sprout.package or boot.sprout.efiBinaryPath to be set.";
      }
      {
        assertion = cfg.pkiBundle != "";
        message = "boot.sprout.pkiBundle must be a non-empty path (e.g. /var/lib/sbctl).";
      }
      {
        assertion = !config.boot.loader.grub.enable;
        message = "boot.sprout cannot be enabled together with boot.loader.grub.";
      }
    ];

    # Sprout replaces systemd-boot and GRUB with signed UKIs and sprout.toml.
    boot.loader.systemd-boot.enable = lib.mkForce false;
    boot.loader.grub.enable = lib.mkDefault false;
    boot.loader.supportsInitrdSecrets = true;

    environment.systemPackages = [
      pkgs.sbctl
      cfg.nixosToolPackage
    ];

    system.build.installBootLoader = installScript;
  };
}
