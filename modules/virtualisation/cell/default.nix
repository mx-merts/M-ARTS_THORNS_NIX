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

    # AUD / MIC kanallari: hucreye ana PipeWire soketi DEGIL, pw-container'in
    # actigi kisitli soket verilir (pipewire.access=restricted). Kisitli
    # istemcinin varsayilani "rx her seye" ve bu yetmez: adapter fabrikasiyla
    # sunucuda dogrudan ALSA mikrofon / v4l2 kamera dugumu acabilir. Bu yuzden
    # IZIN LISTESI: varsayilan hicbir sey; sadece cekirdek, akis acmaya yarayan
    # client-node fabrikasi, hoparlorler (+ MIC'te mikrofonlar) gorunur.
    # Baglanti kontrolu PipeWire cekirdeginde: goremedigin dugume baglanamazsin.
    # Monitor portlari (calan sesi dinleme) her iki profilde de gizli.
    # pipewire.sec.* etiketlerini istemci degistiremez (impl-client.c).
    services.pipewire.wireplumber.extraConfig."90-cell-access" =
      let
        rule = m: p: { matches = [ m ]; actions.set-permissions = p; };
        # Her profilde: akis acmak (client-node) + varsayilan cihaz bilgisi.
        base = [
          (rule { "factory.name" = "client-node"; } "rx")
          (rule { "metadata.name" = "default"; } "r")
        ];
        # Hoparlor: cikis cihazlari ve giris portlari (monitor portlari haric).
        out = [
          (rule { "media.class" = "Audio/Sink"; } "rx")
          (rule { "port.direction" = "in"; "port.monitor" = "!true"; } "r")
        ];
        # Mikrofon: giris cihazlari ve cikis portlari (monitor portlari haric).
        inp = [
          (rule { "media.class" = "Audio/Source"; } "rx")
          (rule { "media.class" = "Audio/Source/Virtual"; } "rx")
          (rule { "port.direction" = "out"; "port.monitor" = "!true"; } "r")
        ];
        pm = name: rules: {
          inherit name rules;
          default_permissions = "-";
          core_permissions = "rx";
        };
        # Profil, pw-container'in -P ile verdigi pipewire.sec.app-id ile secilir
        # (CELL: AUD -> cell.aud, MIC -> cell.mic, ikisi -> cell.aud-mic).
        use = id: {
          matches = [ { "pipewire.access" = "restricted"; "pipewire.sec.app-id" = id; } ];
          actions.update-props.permission_manager_name = id;
        };
      in
      {
        "access.permission-managers" = [
          (pm "cell.aud" (base ++ out))
          (pm "cell.mic" (base ++ inp))
          (pm "cell.aud-mic" (base ++ out ++ inp))
        ];
        "access.rules" = map use [ "cell.aud" "cell.mic" "cell.aud-mic" ];
      };
  };
}
