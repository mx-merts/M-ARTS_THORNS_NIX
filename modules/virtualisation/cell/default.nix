# CELL: THORNS'un izole hucreleri (kontrolu kullanicida olan distrobox).
# Plan ve gerekceler: Project "podman-kutu-plan.md"; kullanim: README.md.
#
#   BARE zar = crun  : THORNS cekirdegini paylasir, tam hiz.
#   WALL zar = krun  : ayni podman, ama konteyner KVM microVM icinde kendi
#                      cekirdeginde calisir (crun'in libkrun isleyicisi).
#
# Neden rootless podman: konteynerden kacan biri root degil m-arts olur.
# Neden daemon yok: podman her komutta ayri surec; arka planda servis yok.
# Ag: rootless podman varsayilani pasta (BARE) / TSI (WALL); trafik
# THORNS'un kullanici soketlerinden cikar -> SKIN (kill switch, WARP, LAN)
# hucrelere de uygulanir (30 Kasim 2026'da dogrulandi: UID=1000 tutuldu).
{ config, lib, pkgs, ... }:

let
  cfg = config.programs.cell;
  cell = pkgs.callPackage ./package.nix { };
in
{
  options.programs.cell.enable =
    lib.mkEnableOption "CELL, isolated cells for THORNS (rootless podman, BARE/WALL membranes)";

  config = lib.mkIf cfg.enable {
    virtualisation.podman = {
      enable = true;
      # "docker" komutu / soketi yok: sadece podman. Docker soketi =
      # root'a esdeger bir kapi, istemiyoruz.
      dockerCompat = false;
    };

    # Rootless icin alt kullanici/grup araligi (/etc/subuid, /etc/subgid).
    # Hucredeki root (0) -> m-arts, diger kimlikler bu araliga eslenir.
    users.users."m-arts".autoSubUidGidRange = true;

    # Otomatik imaj/konteyner temizligi YOK (autoPrune varsayilan kapali):
    # hucreler kullanicinin kontrolunde.

    environment.systemPackages = [ cell ];
  };
}
