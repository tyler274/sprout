{ lib, ... }:
{
  imports = [
    ./philia093.nix
    (lib.mkAliasOptionModule [ "boot" "sprout" ] [ "boot" "philia093" ])
  ];
}
