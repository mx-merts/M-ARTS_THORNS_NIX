{ config, lib, pkgs, ... }:
let
  sundayOnly = pkgs.writeShellScript "sunday-only"
    ''[ "$(${pkgs.coreutils}/bin/date +%u)" = 7 ]'';
in
{
  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  nix.settings.auto-optimise-store = true;
  # Eski nesilleri temizleme: Pazar 15:00, Pazartesi'ye sarkarsa atlanir
  # (scanning.nix'teki PAZAR KURALI ile ayni).
  nix.gc = {
    automatic = true;
    dates = "Sun 15:00";
    options = "--delete-older-than 14d";
  };
  systemd.services.nix-gc.serviceConfig = {
    ExecCondition = sundayOnly;
    Nice = 19;
    IOSchedulingClass = "idle";
  };

  # Derleme ve indirmeler (nix-daemon): kullanici bir sey yaparken geri
  # cekilsin. "batch": CPU'yu yine kullanir ama etkilesimli islere (oyun,
  # tarayici) hep yol verir; "idle" rebuild'i oyun acikken tamamen
  # durdurabilirdi. Disk: sadece bos oldugunda.
  nix.daemonCPUSchedPolicy = "batch";
  nix.daemonIOSchedClass = "idle";
  nixpkgs.config.allowUnfree = true;
}
