{ config, lib, pkgs, serpantinum, ... }:
{
  # AMAÇ: Serpantinum shell'i. Yalnızca paket + sistem önkoşulları (PAM servisi,
  # i2c, font). Hiçbir şey kendiliğinden başlamaz: Hyprland içinden
  # `serpantinumd start` ile çalışır. SDDM/GRUB/KDE'ye dokunmaz.
  imports = [ serpantinum.nixosModules.default ];

  programs.serpantinum.enable = true;

  environment.systemPackages = [
    serpantinum.packages.${pkgs.stdenv.hostPlatform.system}.default
  ];

  # Ski (Serpantinum'un dosya yoneticisi, programs.ski) Hyprland'de kalir ama
  # KDE'yi ele gecirmesin. Ski modulu iki seyi GLOBAL yapiyor:
  #  - /etc/xdg/xdg-desktop-portal/portals.conf: FileChooser = ski. /etc/xdg,
  #    Plasma'nin kendi kde-portals.conf'unun durdugu share/'den ONCE aranir,
  #    yani KDE'de de "Ac / Farkli kaydet" diyalogu Ski oluyordu.
  #  - /etc/xdg/mimeapps.list: inode/directory = ski.desktop.
  # Ayni klasorde masaustune ozel dosya genel dosyadan once okunur
  # (portals.conf(5), XDG mime-apps spec). KDE oturumu (XDG_CURRENT_DESKTOP=KDE)
  # Plasma'nin kendi portal ayarini ve Dolphin'i alir; Hyprland degismez.
  environment.etc = lib.mkIf config.services.desktopManager.plasma6.enable {
    "xdg/xdg-desktop-portal/kde-portals.conf".source =
      "${pkgs.kdePackages.plasma-workspace}/share/xdg-desktop-portal/kde-portals.conf";
    "xdg/kde-mimeapps.list".text = ''
      [Default Applications]
      inode/directory=org.kde.dolphin.desktop
    '';
  };
}
