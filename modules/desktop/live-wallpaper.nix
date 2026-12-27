# Videos as the wallpaper and the lock screen of KDE: Smart Video Wallpaper Reborn.
# Right click on the desktop > Desktop and Wallpaper > Wallpaper type.
# https://github.com/luisbocanegra/plasma-smart-video-wallpaper-reborn
#
# Not in nixpkgs. Only the QML part is installed: the optional C++ plugin is there for
# the day/night cycle of Plasma alone.
#
# If a video ever crashes the desktop: Ctrl+Alt+F3, log in, take the video out, restart:
#   sed -i 's/^VideoUrls=.*$/VideoUrls=/' ~/.config/plasma-org.kde.plasma.desktop-appletsrc ~/.config/kscreenlockerrc
{ lib, pkgs, ... }:

let
  id = "luisbocanegra.smart.video.wallpaper.reborn";

  smart-video-wallpaper = pkgs.stdenvNoCC.mkDerivation {
    pname = "plasma-smart-video-wallpaper-reborn";
    version = "2.18.0";

    src = pkgs.fetchFromGitHub {
      owner = "luisbocanegra";
      repo = "plasma-smart-video-wallpaper-reborn";
      rev = "b066e7c9042e962f18ddbd8f1842db41f49d4667"; # v2.18.0
      hash = "sha256-X0MaX9XQVoXpI4/uKmZfIjUDNYebpd/r6CMxsh2ONgs=";
    };

    # Pausing for windows, battery and lock screen listens on D-Bus with gdbus.
    postPatch = ''
      substituteInPlace package/contents/ui/DBusFallback.qml \
        --replace-fail '"gdbus call' '"${lib.getExe' pkgs.glib "gdbus"} call'
      substituteInPlace package/contents/ui/tools/gdbus_get_signal.sh \
        --replace-fail '<(gdbus monitor' '<(${lib.getExe' pkgs.glib "gdbus"} monitor'
      patchShebangs --host package/contents/ui/tools
    '';

    buildInputs = [ pkgs.bash ];
    strictDeps = true;
    dontBuild = true;

    installPhase = ''
      runHook preInstall
      mkdir -p $out/share/plasma/wallpapers
      cp -r package $out/share/plasma/wallpapers/${id}
      runHook postInstall
    '';

    meta = {
      description = "Videos as the wallpaper of KDE Plasma";
      homepage = "https://github.com/luisbocanegra/plasma-smart-video-wallpaper-reborn";
      license = lib.licenses.gpl2Plus;
      platforms = lib.platforms.linux;
    };
  };
in
{
  environment.systemPackages = [
    smart-video-wallpaper
    # What its QML imports and Plasma does not put into the system path.
    pkgs.kdePackages.qtmultimedia
    pkgs.kdePackages.qt5compat
    pkgs.kdePackages.plasma5support
    pkgs.kdePackages.kdeclarative
  ];
}
