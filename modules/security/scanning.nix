{ config, lib, pkgs, ... }:
let
  # Bugun Pazar degilse cikis 1: systemd birimi "skipped" sayar (hata degil).
  sundayOnly = pkgs.writeShellScript "sunday-only"
    ''[ "$(${pkgs.coreutils}/bin/date +%u)" = 7 ]'';
in
{
  # PAZAR KURALI (29 Kasim 2026): haftalik/aylik isler Pazar evde calisir.
  # "weekly" systemd'de Pazartesi 00:00 demek; bilgisayar o saatte kapali
  # oldugu icin Persistent=true kacirilan isi Pazartesi ILK acilista, yani
  # okul bilgisayarinda calistiriyordu. Simdi: Pazar ogleden sonra; Pazar
  # gec acilirsa ayni gun yine calisir (Persistent), ama Pazartesi'ye
  # sarkan is sundayOnly kosuluyla ATLANIR (birim "skipped", hata degil),
  # bir sonraki Pazar yapilir.
  # AMAC: ClamAV gercek-zamanli koruma (sadece risk giris noktalari:
  # Downloads, Desktop, USB). Oyun/Steam klasorleri izlenmez.
  # Haftalik tarama home'u tarar (clamd uzerinden, hizli). Lynis haftalik log.
  # Aylik: Nix store butunluk dogrulamasi. Hepsi Pazar (asagidaki PAZAR KURALI).
  # fangfrisch: resmi ClamAV imzalarina ek, topluluk imza kaynaklari.

  environment.systemPackages = with pkgs; [ clamav lynis ];

  services.clamav = {
    updater.enable = true;
    updater.interval = "daily";
    daemon.enable = true;
    clamonacc.enable = true;
    daemon.settings = {
      # i5-13420H: 12 is parcacigi (4P+HT, 4E). Yarisi: tarama sirasinda
      # sistem akici kalir. (Eski yorum 16 diyordu, deger 8'di = 2/3.)
      MaxThreads = 6;
      MaxQueue = 200;

      MaxFileSize = "4000M";
      MaxScanSize = "4000M";
      MaxScanTime = 0;
      MaxFiles = 1000000;

      OnAccessIncludePath = [
        "/home/m-arts/Downloads"
        "/home/m-arts/Desktop"
        "/run/media"
      ];
      # Asenkron anlik tarama: Dolphin'i bloklamaz, zararliyi SPINE'a bildirir.
      # Engellemeyi SPINE yapar (spine-gate, HOLD). Buradaki engelleme bilerek
      # KAPALI: dosyayi HER okuma adiminda bastan tarar ve tek siradan gecirir
      # (23 Aralik 2026 olcumu, 1.5.5: 20 MB temiz dosya 0.005 sn -> 4 sn).
      OnAccessPrevention = false;
      OnAccessExcludeUname = "clamav";
      OnAccessExcludeRootUID = true;
      OnAccessMaxFileSize = "25M";   # anlik tarama siniri (buyuk arsivler kuyrugu tikamasin)
      ConcurrentDatabaseReload = true;

    };

    # fangfrisch: resmi imzalara EK imza kaynaklari indirir (saatlik).
    # nixpkgs'in kendi ClamAV modulunun parcasi; root yetkisi gerektirmez,
    # clamav kullanicisi olarak calisir. clamd yeni imzalari SelfCheck ile
    # (varsayilan 10 dk) kendiliginden yukler, yeniden baslatma gerekmez.
    # Sanesecurity: varsayilan olarak acik (zararli/phishing/dolandiricilik).
    # URLhaus burada KAPALI: otomatik indirilmez (asagidaki thorns-urlhaus).
    fangfrisch.enable = true;
  };

  # URLhaus (abuse.ch): su an AKTIF dagitilan zararlilarin ClamAV imzalari.
  # Liste buyuk (1 Aralik 2026: 29.4 MB) ve baglanti yavas, bu yuzden saatlik
  # fangfrisch'e EKLENMEDI: sadece elle indirilir. rebuild.sh guncelleme
  # adiminda boyutu ve son indirmeyi gosterip sorar; elle de:
  #   sudo systemctl start thorns-urlhaus
  # Anahtar /var/lib/secrets/urlhaus.key (root, 0600; repoda ve Nix store'da
  # DEGIL): servise LoadCredential ile verilir, sadece calisma anindaki
  # yapilandirma kopyasina yazilir. Dosya yoksa servis calismaz (atlanir).
  # Ayri veritabani: saatlik fangfrisch'te urlhaus kapali oldugu icin, ayni
  # veritabanini kullansaydi "kapali saglayici" diye listeyi silerdi
  # (fangfrisch cleanup = automatic).
  systemd.tmpfiles.rules = [ "d /var/lib/secrets 0700 root root -" ];

  systemd.services.thorns-urlhaus = let
    template = pkgs.writeText "thorns-urlhaus.conf" ''
      [DEFAULT]
      db_url = sqlite:////var/lib/clamav/fangfrisch-urlhaus.sqlite
      local_directory = /var/lib/clamav
      log_level = INFO

      [urlhaus]
      enabled = yes
      max_size = 60MB
      interval = 1m
    '';
  in {
    description = "URLhaus ClamAV list, manual download (abuse.ch)";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    unitConfig.ConditionPathExists = "/var/lib/secrets/urlhaus.key";
    script = ''
      set -euo pipefail
      umask 0077
      conf="$RUNTIME_DIRECTORY/fangfrisch.conf"
      { cat ${template}
        printf 'auth_key = %s\n' "$(head -n1 "$CREDENTIALS_DIRECTORY/urlhaus-auth-key")"
      } > "$conf"
      if [ ! -f /var/lib/clamav/fangfrisch-urlhaus.sqlite ]; then
        ${pkgs.fangfrisch}/bin/fangfrisch --conf "$conf" initdb
      fi
      ${pkgs.fangfrisch}/bin/fangfrisch --conf "$conf" refresh
    '';
    serviceConfig = {
      Type = "oneshot";
      User = "clamav";
      Group = "clamav";
      StateDirectory = "clamav";
      RuntimeDirectory = "thorns-urlhaus";
      RuntimeDirectoryMode = "0700";
      LoadCredential = "urlhaus-auth-key:/var/lib/secrets/urlhaus.key";
      PrivateTmp = true;
      PrivateDevices = true;
      Nice = 19;
      IOSchedulingClass = "idle";
    };
  };

  # Acilis: nixpkgs'in modulu clamd'yi imza guncellemesinin (freshclam) BITMESINE
  # siraliyor; freshclam acilista internetten indirme yapiyor (29 Kasim 2026
  # olcumu: 22 sn) ve multi-user.target clamd'yi bekledigi icin acilis ~30 sn
  # uzuyordu. Artik clamd diskteki MEVCUT imzalarla hemen baslar, freshclam
  # arka planda yine calisir (wants korunuyor); yeni imzalari clamd SelfCheck
  # ile (10 dk) kendisi yukler. Hic imza yokken (ilk kurulum) clamd baslayamaz:
  # 30 sn'de bir yeniden dener, freshclam bitince ayaga kalkar.
  systemd.services.clamav-daemon = {
    after = lib.mkForce [ ];
    serviceConfig = {
      Restart = "on-failure";
      RestartSec = "30s";
    };
  };

  # freshclam basarisiz olursa yeniden dene. Acilista DNS / WARP daha hazir
  # degilken basliyor, 10 sn'de pes ediyordu; gunluk zamanlayici gece 00:00'da
  # ve kacirilani telafi etmiyor, yani o gun hic guncelleme olmuyordu
  # (21-22 Aralik 2026: 5 acilis). 2 dk arayla, bir saatte en fazla 5 deneme;
  # hepsi basarisizsa birim "failed" kalir.
  systemd.services.clamav-freshclam = {
    startLimitIntervalSec = 3600;
    startLimitBurst = 5;
    serviceConfig = {
      Restart = "on-failure";
      RestartSec = "2min";
    };
  };

  # Yanlis alarm listesi (.ign2): buradaki imza ADLARI tum taramalarda yok sayilir.
  # Sadece dogrulanmis yanlis alarmlar eklenir; her satira neden + tarih yazilir.
  #   Porcupine.Malware.58887 (Sanesecurity, UNOFFICIAL): Valve'in Proton
  #     Experimental'indaki wine-mono .NET araclarini (sgen.exe, wsdl.exe) ve
  #     GOG'un Quake II Enhanced exe'sini isaretliyor. 2026-11-09.
  # clamd yeni listeyi SelfCheck ile (10 dk) kendiliginden yukler.
  systemd.tmpfiles.settings."10-clamav-ignore"."/var/lib/clamav/thorns.ign2"."L+".argument =
    toString (pkgs.writeText "thorns.ign2" ''
      Porcupine.Malware.58887
    '');

  systemd.services.clamav-weekly-scan = {
    description = "Haftalik ClamAV home taramasi (sadece log)";
    after = [ "clamav-daemon.service" ];
    requires = [ "clamav-daemon.service" ];
    script = ''
      list="$(${pkgs.coreutils}/bin/mktemp)"
      trap '${pkgs.coreutils}/bin/rm -f "$list"' EXIT
      ${pkgs.findutils}/bin/find /home/m-arts -xdev '(' -path /home/m-arts/.local/share/cell -o -path /home/m-arts/.local/share/Trash -o -path /home/m-arts/.cache -o -path /home/m-arts/Games -o -path /home/m-arts/OYUNLAR -o -path /home/m-arts/GAMES -o -path /home/m-arts/.local/share/Steam -o -path /home/m-arts/.var/app ')' -prune -o -type f -print > "$list" 2>/dev/null || true
      if [ -s "$list" ]; then
        ${pkgs.clamav}/bin/clamdscan --config-file=/etc/clamav/clamd.conf --fdpass --infected --file-list="$list" || true
      fi
    '';
    serviceConfig = {
      Type = "oneshot";
      ExecCondition = sundayOnly;
      Nice = 19;
      IOSchedulingClass = "idle";
    };
  };
  systemd.timers.clamav-weekly-scan = {
    wantedBy = [ "timers.target" ];
    timerConfig = { OnCalendar = "Sun 14:00"; Persistent = true; };
  };

  systemd.services.lynis-audit = {
    description = "Haftalik Lynis guvenlik denetimi (sadece log)";
    script = "${pkgs.lynis}/bin/lynis audit system --quiet || true";
    serviceConfig = {
      Type = "oneshot";
      ExecCondition = sundayOnly;
      Nice = 19;
      IOSchedulingClass = "idle";
    };
  };
  systemd.timers.lynis-audit = {
    wantedBy = [ "timers.target" ];
    timerConfig = { OnCalendar = "Sun 14:30"; Persistent = true; };
  };

  systemd.services.nix-store-verify = {
    description = "Aylik Nix store butunluk dogrulamasi (ayin ilk Pazari, sadece log)";
    script = "${config.nix.package}/bin/nix-store --verify --check-contents || true";
    serviceConfig = {
      Type = "oneshot";
      ExecCondition = sundayOnly;
      Nice = 19;
      IOSchedulingClass = "idle";
      # Butun /nix/store'u okur: onbellek GB'larca sisebilir. Tavanin
      # ustundeki onbellek once bosaltilir (gercek kullanim kucuk).
      MemoryHigh = "1G";
    };
  };
  systemd.timers.nix-store-verify = {
    wantedBy = [ "timers.target" ];
    # Ayin ilk Pazari (1-7 arasindaki Pazar)
    timerConfig = { OnCalendar = "Sun *-*-01..07 15:30"; Persistent = true; };
  };
}
