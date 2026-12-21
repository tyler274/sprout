{
  description = "PhiLia093 UEFI bootloader (fork of Edera Sprout) with declarative NixOS Secure Boot integration";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      supportedSystems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          philia093-nixos-tool = pkgs.rustPlatform.buildRustPackage {
            pname = "philia093-nixos-tool";
            version = "0.0.31";
            src = ./crates/nixos-tool;
            cargoLock.lockFile = ./crates/nixos-tool/Cargo.lock;
            meta = {
              description = "Declarative NixOS installer, UKI builder, and Secure Boot signer for PhiLia093";
              mainProgram = "philia093-nixos-tool";
              license = pkgs.lib.licenses.asl20;
            };
          };
          # Backward-compatibility alias for consumers referencing sprout-nixos-tool.
          sprout-nixos-tool = self.packages.${system}.philia093-nixos-tool;
          default = self.packages.${system}.philia093-nixos-tool;
        }
      );

      nixosModules = {
        philia093 =
          {
            lib,
            pkgs,
            ...
          }:
          {
            imports = [ ./nix/modules/philia093.nix ];
            boot.philia093.nixosToolPackage =
              lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.philia093-nixos-tool;
          };
        # Backward-compatibility alias forwarding boot.sprout -> boot.philia093.
        sprout =
          {
            lib,
            pkgs,
            ...
          }:
          {
            imports = [ ./nix/modules/sprout.nix ];
            boot.philia093.nixosToolPackage =
              lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.philia093-nixos-tool;
          };
        default = self.nixosModules.philia093;
      };

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          default = pkgs.mkShell (
            {
              packages = with pkgs; [
                dosfstools
                mtools
                openssl
                parted
                python3
                python3Packages.virt-firmware
                qemu
                sbctl
                sbsigntool
                swtpm
              ];
            }
            # The Secure Boot harnesses in hack/dev/secureboot boot x86_64 q35 with this firmware.
            // pkgs.lib.optionalAttrs (system == "x86_64-linux") {
              OVMF_CODE_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd";
              OVMF_VARS_PATH = "${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd";
            }
          );
        }
      );

      checks = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          dummySproutEfi = pkgs.writeText "dummy-sprout.efi" "placeholder";
          dummyMossEfi = pkgs.writeText "dummy-moss.efi" "placeholder";
          dummyLinuxKernel = pkgs.writeText "dummy-bzImage" "placeholder";
          dummyDriverEfi = pkgs.writeText "dummy-driver.efi" "placeholder";

          evaledSystem = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.sprout
              (
                { lib, ... }:
                {
                  fileSystems."/" = {
                    device = "rpool/root";
                    fsType = "zfs";
                  };
                  networking.hostId = "69e5e3ea";
                  boot.zfs.requestEncryptionCredentials = [ "rpool" ];
                  boot.loader.efi.efiSysMountPoint = "/boot";
                  boot.loader.systemd-boot.enable = lib.mkDefault true;

                  boot.sprout = {
                    enable = true;
                    efiBinaryPath = dummySproutEfi;
                    pkiBundle = "/var/lib/sbctl";
                    configurationLimit = 20;
                    menuStyle = "graphical";
                    bootCounting = {
                      enable = true;
                      tries = 3;
                    };
                    tpm2.stablePcr5 = true;
                    rescueProfile.enable = true;
                    drivers.ext4 = {
                      path = dummyDriverEfi;
                      provides = "filesystems";
                    };
                    extraProfiles = {
                      elysia = {
                        kind = "elysia";
                        title = "Elysia Kernel (x86_64)";
                        efiBinary = dummyMossEfi;
                        sortKey = "elysia";
                        options = [ "console=ttyS0" ];
                      };
                      moss = {
                        kind = "moss";
                        title = "Elysia Kernel (legacy alias)";
                        efiBinary = dummyMossEfi;
                        sortKey = "moss";
                        options = [ "console=ttyS0" ];
                      };
                      linux-alt = {
                        kind = "linux-uki";
                        title = "Linux Alternate UKI";
                        kernel = dummyLinuxKernel;
                        cmdline = "console=ttyS0";
                      };
                    };
                  };

                  system.stateVersion = "25.11";
                }
              )
            ];
          };
        in
        {
          nixos-module-eval =
            assert evaledSystem.config.boot.sprout.enable == true;
            assert evaledSystem.config.boot.loader.systemd-boot.enable == false;
            assert evaledSystem.config.boot.zfs.requestEncryptionCredentials == [ "rpool" ];
            assert evaledSystem.config.boot.sprout.pkiBundle == "/var/lib/sbctl";
            assert evaledSystem.config.boot.sprout.configurationLimit == 20;
            assert evaledSystem.config.boot.sprout.bootCounting.enable == true;
            assert evaledSystem.config.boot.sprout.bootCounting.tries == 3;
            assert evaledSystem.config.boot.sprout.tpm2.stablePcr5 == true;
            assert evaledSystem.config.boot.sprout.rescueProfile.enable == true;
            assert evaledSystem.config.boot.sprout.extraProfiles.elysia.kind == "elysia";
            assert evaledSystem.config.boot.sprout.extraProfiles.moss.kind == "moss";
            assert evaledSystem.config.boot.sprout.extraProfiles.linux-alt.kind == "linux-uki";
            pkgs.runCommand "sprout-nixos-module-eval-check" { } ''
              test -x "${evaledSystem.config.system.build.installBootLoader}"
              touch "$out"
            '';
        }
      );
    };
}
