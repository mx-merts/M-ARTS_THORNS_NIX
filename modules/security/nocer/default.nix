{ config, lib, pkgs, ... }:

let
  cfg = config.programs.nocer;
  inherit (lib) mkIf mkEnableOption mkOption types;

  nocer = pkgs.callPackage ./package.nix {};

  # Nix'in Firefox politikalari (programs.firefox.policies: telemetri, uBlock,
  # HTTPS-Only vb.). NOCER bunlari bozmadan sadece "Certificates" ekler.
  firefoxBasePolicy = (pkgs.formats.json { }).generate "firefox-base-policies.json" {
    inherit (config.programs.firefox) policies;
  };

  # Yollar tek yerden: hem servisler hem kullanicinin oturumu ayni yerlere bakar.
  paths = {
    NOCER_STATE_DIR = cfg.stateDir;
    NOCER_BUNDLE_PATH = cfg.bundlePath;
  };
in
{
  options.programs.nocer = {
    enable = mkEnableOption "NOCER — NixOS runtime certificate manager";

    stateDir = mkOption {
      type = types.str;
      default = "/var/lib/nocer";
      description = "Sertifikaların ve metadata'nın tutulduğu dizin.";
    };

    bundlePath = mkOption {
      type = types.str;
      default = "/run/nocer-ca-bundle.crt";
      description = "Runtime'da üretilen birleşik CA bundle.";
    };

    setGlobalEnv = mkOption {
      type = types.bool;
      default = true;
      description = "SSL_CERT_FILE ve benzeri env değişkenlerini ve nix-daemon'u NOCER listesine bağla.";
    };

    manageFirefoxPolicy = mkOption {
      type = types.bool;
      default = true;
      description = ''
        /etc/firefox/policies/policies.json'ı NOCER'in urettigi dosyaya bagla.
        Dosya = programs.firefox.policies (Nix) + aktif sertifikalar (NOCER),
        yani Nix politikalari kaybolmaz.
      '';
    };
  };

  config = mkIf cfg.enable {
    environment.systemPackages = [ nocer pkgs.fzf pkgs.openssl ];

    # GUVENLIK: Tum state SADECE root'a yazilabilir.
    # Onceden 0775 root:wheel idi -- kullanici yetkisiyle calisan HERHANGI bir
    # program sudo'suz sahte CA ekleyebiliyor veya Firefox politikalarini
    # (zorunlu eklenti, proxy vb.) degistirebiliyordu. Artik degisiklik icin
    # root gerekir (nocer sifreyi kendisi sorar); okuma (nocer list) herkese acik.
    # "Z" satiri: daha once kullanici tarafindan olusturulmus dosyalarin
    # sahipligini de geriye donuk olarak root'a cevirir.
    systemd.tmpfiles.rules = [
      "d ${cfg.stateDir}              0755 root root -"
      "d ${cfg.stateDir}/certs        0755 root root -"
      "d ${cfg.stateDir}/enabled      0755 root root -"
      "f ${cfg.stateDir}/index.json   0644 root root -"
      "f ${cfg.stateDir}/firefox-policies.json 0644 root root -"
      "Z ${cfg.stateDir}              -    root root -"
    ];

    # Firefox politikalari: eskiden tmpfiles "L+" ile /etc dosyasinin USTUNE
    # yaziliyordu ve programs.firefox'un kendi politikalari (DisableAppUpdate
    # vb.) sessizce kayboluyordu. Artik:
    #   /etc/nocer/firefox-base-policies.json  <- Nix politikalari (salt-okunur)
    #   /etc/firefox/policies/policies.json    -> NOCER'in birlestirdigi dosya
    environment.etc = lib.mkIf cfg.manageFirefoxPolicy {
      "nocer/firefox-base-policies.json".source = firefoxBasePolicy;
      "firefox/policies/policies.json".source = lib.mkForce "${cfg.stateDir}/firefox-policies.json";
    };

    # Acilista, Nix politikalari ya da sistemin CA listesi degisince: butun
    # dosyalari (bundle, Firefox politikasi, Nix ayari) iki klasorden yeniden
    # uretir. switch sadece AKTIF birimleri yeniden baslatir, bu yuzden
    # RemainAfterExit + restartTriggers.
    systemd.services.nocer-sync = {
      description = "NOCER: trust what is on (boot / system change)";
      wantedBy = [ "multi-user.target" ];
      before = [ "multi-user.target" "nix-daemon.service" ];
      after = [ "systemd-tmpfiles-setup.service" ];
      environment = paths;
      restartTriggers = [ firefoxBasePolicy config.environment.etc."ssl/certs/ca-certificates.crt".source ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        ExecStart = "${nocer}/bin/nocer sync";
      };
    };

    # enabled/ klasoru NOCER disinda degisirse (elle ya da geri yuklemeyle).
    # RemainAfterExit YOK: aktif kalsaydi .path birimi onu bir daha baslatamazdi.
    systemd.services.nocer-rebuild = {
      description = "NOCER: trust what is on (folder changed)";
      environment = paths;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nocer}/bin/nocer sync";
      };
    };

    systemd.paths.nocer-rebuild = {
      wantedBy = [ "multi-user.target" ];
      pathConfig = {
        PathChanged = "${cfg.stateDir}/enabled";
        PathModified = "${cfg.stateDir}/enabled";
        Unit = "nocer-rebuild.service";
      };
    };

    # Her giriste: acik sertifika varsa bildirim; kapali olan Firefox'ta ya da
    # baska bir depoda kalmissa (o sirada acikti) temizler.
    systemd.user.services.nocer-login = {
      description = "NOCER: what is on, and nothing left of what is off";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      environment = paths;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nocer}/bin/nocer login";
      };
    };

    # Hazir paketleri nix-daemon indirir ve o, oturumun ortam degiskenlerini
    # gormez. "!include": dosya yoksa (NOCER hic calismadiysa) Nix sessizce
    # kendi listesiyle devam eder, indirmeler durmaz.
    nix.extraOptions = lib.mkIf cfg.setGlobalEnv ''
      !include /run/nocer-nix.conf
    '';

    # PAM üzerinden TÜM shell'lere dağıt (login olsun olmasın)
    environment.sessionVariables = lib.mkMerge [
      paths
      (lib.mkIf cfg.setGlobalEnv {
        SSL_CERT_FILE       = cfg.bundlePath;
        NIX_SSL_CERT_FILE   = cfg.bundlePath;
        CURL_CA_BUNDLE      = cfg.bundlePath;
        GIT_SSL_CAINFO      = cfg.bundlePath;
        REQUESTS_CA_BUNDLE  = cfg.bundlePath;
        NODE_EXTRA_CA_CERTS = cfg.bundlePath;
        DENO_CERT           = cfg.bundlePath;
        AWS_CA_BUNDLE       = cfg.bundlePath;
        PIP_CERT            = cfg.bundlePath;
      })
    ];
  };
}
