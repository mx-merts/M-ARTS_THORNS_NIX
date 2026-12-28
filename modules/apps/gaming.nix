# AMAC: Oyun altyapisi. Steam icin ozel NixOS modulu (32-bit OpenGL/audio
# otomatik ayarlanir), ProtonUp-Qt, Wine (bagimsiz kullanim), RetroArch +
# konsol-ozel emulatorler.
# Lutris ve Heroic Flatpak olarak flatpak.nix'te (ev dizini kapali, sadece oyun
# klasorleri; kalkan disina komut calistiramazlar, ayrintilar orada).
# Native Heroic ve Bottles KALDIRILDI: native olduklari icin calistirdiklari
# .exe'ler tum ev dizinini (Discord token, Firefox profili) gorebiliyordu.
# Ayni sebeple: asagidaki native "wine" ve Steam oyunlari ev dizinini GORUR.
# Kaynagi bilinmeyen .exe -> Lutris/Heroic (Flatpak) veya CELL; native wine
# sadece guvenilen programlar icin. (LRUN/JRUN kalkanli: run-shield.nix)
#
# FANG = nixpkgs'in duz Lutris'i, KALKANSIZ: guvenilen oyunlar icin, ev dizinini
# GORUR. Kalkanli olan "Lutris" (flatpak.nix) aynen durur. Tek fark ad ve kimlik:
# ikisi de "net.lutris.Lutris" olsaydi menude biri gorunur, biri acikken digeri
# acilmazdi. lutris: baglantilari kalkanli olanda kalir (FANG'da MimeType yok).
# Ayarlari ~/.config/lutris ve ~/.local/share/lutris; oyunlar ikisinde ~/OYUNLAR.

{ config, lib, pkgs, ... }:

let
  # --replace-fail: Lutris bu satirlari degistirirse rebuild burada durur,
  # yanlis kimlikle kurulmaz.
  fang-unwrapped = pkgs.lutris-unwrapped.overrideAttrs (old: {
    postPatch = (old.postPatch or "") + ''
      substituteInPlace lutris/gui/application.py \
        --replace-fail 'application_id="net.lutris.Lutris"' 'application_id="net.lutris.Fang"' \
        --replace-fail 'set_prgname("net.lutris.Lutris")' 'set_prgname("net.lutris.Fang")'
      substituteInPlace lutris/gui/lutriswindow.py \
        --replace-fail 'set_wmclass("net.lutris.Lutris", "net.lutris.Lutris")' 'set_wmclass("net.lutris.Fang", "net.lutris.Fang")'
      substituteInPlace share/lutris/ui/lutris-window.ui \
        --replace-fail '<property name="title" translatable="yes">Lutris</property>' '<property name="title">FANG</property>'

      # Olusturdugu oyun kisayollari "lutris" degil "fang" komutunu cagirsin.
      substituteInPlace lutris/util/xdgshortcuts.py \
        --replace-fail 'return "lutris"' 'return "fang"'
      substituteInPlace lutris/util/steam/shortcut.py \
        --replace-fail 'which("lutris")' 'which("fang")' \
        --replace-fail 'lutris_binary = "lutris"' 'lutris_binary = "fang"'

      # Varsayilan oyun klasoru
      substituteInPlace lutris/sysoptions.py lutris/gui/config/storage_box.py \
        --replace-fail '"~/Games"' '"~/OYUNLAR"'

      # Tema: Serpantinum'un sectigi adw-gtk3-dark sistemde kurulu degil; GTK o
      # zaman hep acik temaya dusuyor ve Lutris'in Theme ayari (Light / Dark)
      # calismiyordu. FANG GTK'nin kendi temasini (Adwaita) kullanir. Koyu istegi
      # once kapatilir: Lutris acilista "Light" secimini uygulanmis sayip atliyor.
      substituteInPlace lutris/style_manager.py \
        --replace-fail 'self.gtksettings = Gtk.Settings.get_default()' 'self.gtksettings = Gtk.Settings.get_default()
              self.gtksettings.set_property("gtk-theme-name", "Adwaita")
              self.gtksettings.set_property("gtk-application-prefer-dark-theme", False)'
    '';
  });

  fang-lutris = pkgs.lutris.override { lutris-unwrapped = fang-unwrapped; };

  fang = pkgs.runCommandLocal "fang-${fang-lutris.version}" { } ''
    mkdir -p $out/bin $out/share/applications
    ln -s ${fang-lutris}/bin/lutris $out/bin/fang
    ln -s ${fang-unwrapped}/share/icons $out/share/icons
    substitute ${fang-unwrapped}/share/applications/net.lutris.Lutris.desktop \
      $out/share/applications/net.lutris.Fang.desktop \
      --replace-fail 'Name=Lutris' 'Name=FANG' \
      --replace-fail 'StartupWMClass=net.lutris.Lutris' 'StartupWMClass=net.lutris.Fang' \
      --replace-fail 'Exec=lutris %U' 'Exec=fang %U' \
      --replace-fail 'MimeType=x-scheme-handler/lutris;application/x-lutris;' ""
  '';
in
{
  programs.steam.enable = true;

  environment.systemPackages = with pkgs; [
    protonup-qt
    fang

    wineWow64Packages.stable
    winetricks

    # nixpkgs'teki "retroarch" cekirdeksiz gelir ve icindeki cekirdek
    # indirici derlemede kapatilmistir; cekirdekler burada secilir.
    # PS2 / GameCube-Wii / PS3 asagidaki ayri emulatorlerde.
    (retroarch.withCores (cores: with cores; [
      mesen            # NES / Famicom
      snes9x           # SNES
      mgba             # Game Boy / Color / Advance
      genesis-plus-gx  # Sega Master System / Mega Drive / Game Gear / Sega CD
      mupen64plus      # Nintendo 64
      swanstation      # PlayStation 1
      ppsspp           # PSP
      melonds          # Nintendo DS
    ]))
    pcsx2
    dolphin-emu
    rpcs3
  ];
}
