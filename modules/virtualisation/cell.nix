# AMAC: CELL'in NixOS temeli (asama 1). CELL = kontrolu kullanicida olan,
# izole distrobox alternatifimiz (plan: Project "podman-kutu-plan.md").
# Bu dosya sadece zemini kurar; CELL komutu (Rust) sonraki asamada gelir.
#
#   BARE zar = crun  : THORNS cekirdegini paylasir, tam hiz.
#   WALL zar = krun  : ayni podman, ama konteyner KVM microVM icinde kendi
#                      cekirdeginde calisir (crun'in libkrun isleyicisi).
#
# Neden rootless podman: konteynerden kacan biri root degil m-arts olur.
# Neden daemon yok: podman her komutta ayri surec; arka planda servis yok.
# Ag: rootless podman 5.x varsayilani pasta; trafik THORNS'un kullanici
# soketlerinden cikar -> SKIN (kill switch, WARP, LAN) uygulanmali
# (asama 2 prototipinde dogrulanacak).

{ config, lib, pkgs, ... }:

{
  virtualisation.podman = {
    enable = true;
    # "docker" komutu / soketi yok: sadece podman. Docker soketi =
    # root'a esdeger bir kapi, istemiyoruz.
    dockerCompat = false;
  };

  # Rootless icin alt kullanici/grup araligi (/etc/subuid, /etc/subgid).
  # Konteynerdeki root (0) -> m-arts, diger kimlikler bu araliga eslenir.
  users.users."m-arts".autoSubUidGidRange = true;

  # Otomatik imaj/konteyner temizligi YOK (autoPrune varsayilan kapali):
  # hucreler ve snapshot'lar kullanicinin kontrolunde.
}
