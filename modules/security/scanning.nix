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
      OnAccessPrevention = true;
      OnAccessExcludeUname = "clamav";
      OnAccessExcludeRootUID = true;
      OnAccessMaxFileSize = "100M";  # anlik tarama siniri (ClamAV varsayilani 5M)

    };

    # fangfrisch: resmi imzalara EK imza kaynaklari indirir (saatlik).
    # nixpkgs'in kendi ClamAV modulunun parcasi; root yetkisi gerektirmez,
    # clamav kullanicisi olarak calisir. clamd yeni imzalari SelfCheck ile
    # (varsayilan 10 dk) kendiliginden yukler, yeniden baslatma gerekmez.
    # Sanesecurity: varsayilan olarak acik (zararli/phishing/dolandiricilik).
    # URLhaus (abuse.ch, aktif dagitilan zararlilar): ucretsiz Auth-Key ister.
    # Anahtar /var/lib/secrets/urlhaus.key dosyasinda (root, 0600): repoda ve
    # Nix store'da DEGIL. nixpkgs onu LoadCredential ile servise verir ve
    # sadece calisma anindaki kopyaya yazar. Dosya yoksa fangfrisch baslamaz
    # (Sanesecurity de durur): anahtari degistirirken dosyayi silme, uzerine yaz.
    fangfrisch.enable = true;
    fangfrisch.urlhaus.authKeyFile = "/var/lib/secrets/urlhaus.key";
    # URLhaus listesi fangfrisch'in varsayilan 10 MB sinirini asabiliyor.
    # Yavas baglanti: liste 6 saatte bir indirilir (her saat degil).
    fangfrisch.settings.urlhaus = { max_size = "25MB"; interval = "6h"; };
  };

  systemd.tmpfiles.rules = [ "d /var/lib/secrets 0700 root root -" ];

  # nixpkgs hatasi (e713fda5, 1 Aralik 2026): anahtar dosyasi verilince modul
  # ExecStart'a "--conf $RUNTIME_DIRECTORY/fangfrisch.conf" yaziyor. systemd
  # kelimenin ICINDEKI degiskeni sadece ${...} bicimiyle acar; bu yazimda
  # "RUNTIME_DIRECTORY/fangfrisch.conf"un tamamini degisken adi sanip bos
  # birakiyor, fangfrisch "action required" deyip cikiyordu (status=2).
  # nixpkgs duzeltince bu satir silinebilir (zarari yok, ayni komut).
  systemd.services.clamav-fangfrisch.serviceConfig.ExecStart = lib.mkForce
    "${pkgs.fangfrisch}/bin/fangfrisch --conf \${RUNTIME_DIRECTORY}/fangfrisch.conf refresh";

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
      ${pkgs.clamav}/bin/clamdscan --config-file=/etc/clamav/clamd.conf \
        --fdpass --multiscan --infected /home/m-arts || true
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
