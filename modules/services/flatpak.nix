# AMAC: Flathub destegi + deklaratif flatpak paketleri. Sober (Roblox Linux
# istemcisi) nixpkgs'te paket olarak yok, resmi kurulum yontemi Flathub --
# bu yuzden burada tanimli, git'e kayitli, her rebuild'de garantili kurulu.
# Oyun baslaticilari (Lutris, Heroic) Flatpak: internetten gelen .exe'leri
# calistirdiklari icin ev dizininden ayrilmis bir sandbox'ta durmalari gerekir.
#
# "!home" TEK BASINA YETMEZ (1 Aralik 2026 denetimi). Flatpak'te bir izni
# kaldirmak daha DAR bir izni kaldirmaz: Heroic'in manifesti ayrica
# ~/.local/share/applications (menudeki programlarin yerine gecen .desktop),
# ~/.steam (kalkan disindaki Steam'in klasoru), Belgeler ve Masaustu'nu
# acikca veriyor, "!home" bunlari kapatmiyordu. Lutris'in manifesti de
# org.freedesktop.Flatpak'a konusma izni veriyor: "flatpak-spawn --host" ile
# kalkanin DISINDA, m-arts yetkisiyle komut calistirilabiliyordu.
# Kontrol: flatpak info --show-permissions <uygulama>
#
# nix-flatpak "merge" modunda calisir: buradan SILINEN bir ayar
# /var/lib/flatpak/overrides/<uygulama> dosyasinda KALIR (git checkout ya da
# onceki nesil onu geri almaz). Geri almak icin elle:
#   sudo flatpak override --talk-name=org.freedesktop.Flatpak net.lutris.Lutris
#   sudo flatpak override --reset com.heroicgameslauncher.hgl

{ config, lib, pkgs, ... }:

let
  # Lutris'in kurali: ev dizininin TAMAMI kapali ("!home"); Lutris'in
  # manifesti zaten sadece ~/Games, umu, MangoHud gibi dar yollar veriyor.
  # Bir oyun/mod/hile kiliginda gelen token calici (or. RedTiger) Discord
  # token'larini, Firefox profilini, ~/.ssh'i GOREMEZ. Baslaticilarin kendi
  # verisi ~/.var/app/<id> altinda durur, bu kuraldan etkilenmez.
  # Heroic'in manifesti cok daha genis: onun icin asagida "!host:reset".
  gameSandbox = gamesDir: extra: [
    "!home"                   # ev dizininin tamami: KAPALI
    "${gamesDir}:create"      # sadece kendi oyun klasoru (yoksa olusturulur)
    "/run/media"              # USB / harici diskler
    "/media"
    "/run/nocer-ca-bundle.crt:ro"
  ] ++ extra;
in
{
  services.flatpak = {
    enable = true;
    remotes = [
      {
        name = "flathub";
        location = "https://dl.flathub.org/repo/flathub.flatpakrepo";
      }
    ];
    packages = [
      "org.vinegarhq.Sober"
      "net.lutris.Lutris"
      "com.heroicgameslauncher.hgl"
    ];

    overrides.settings = {

      # NOCER SSL_CERT_FILE'i /run/nocer-ca-bundle.crt'ye yonlendiriyor ama /run
      # Flatpak'in icinden gorunmuyor: dosya yoksa HTTPS hic calismiyor (Lutris
      # 7 Kas, Sober 22 Kas 2026: "Failed to fetch remote manifest"). global:
      # her Flatpak'e (simdiki ve ileride kurulacak) sadece bu dosya, salt okunur.
      global.Context.filesystems = [ "/run/nocer-ca-bundle.crt:ro" ];
      # Lutris: oyunlar ~/OYUNLAR'da; indirilen kurulum dosyalari salt-okunur.
      "net.lutris.Lutris".Context.filesystems =
        gameSandbox "~/OYUNLAR" [ "xdg-download:ro" ];
      # Kalkanin disina komut calistirma (flatpak-spawn --host) KAPALI.
      # Lutris bunu sadece Flatpak runner'i, emulatorlerin Flatpak surumleri,
      # AntiMicroX ve Flathub oyun listesi icin kullaniyor (lutris kaynagi,
      # 30 Kasim 2026); Wine (setup.exe kurulumu) ve GE-Proton (umu)
      # kullanmiyor. Acilista log'a "flatpak list ... failed" yazar, Lutris
      # yine acilir; Flatpak surumu olmayan emulatoru kendisi indirir.
      "net.lutris.Lutris"."Session Bus Policy"."org.freedesktop.Flatpak" = "none";

      # Heroic (Epic/GOG/Amazon): oyunlar ~/GAMES'te.
      # Ilk acilista Ayarlar > Varsayilan kurulum yolu = /home/m-arts/GAMES yapilmali.
      # "!host:reset": manifestten (ve global ayardan) gelen BUTUN dosya
      # izinleri sifirlanir, sonra sadece asagidakiler acilir (Flatpak 1.18
      # kaynagi: flatpak_context_merge). NOCER sertifikasi bu yuzden burada
      # da var. Kapanan: ~/.local/share/applications (masaustu kisayolu),
      # ~/.steam + Steam Flatpak klasoru ("Steam'e ekle"), ~/.local/share/lutris,
      # Belgeler, Masaustu, /mnt. Heroic'in kendi verisi (indirdigi Wine /
      # GE-Proton dahil) ~/.var/app/com.heroicgameslauncher.hgl'de: hep acik.
      "com.heroicgameslauncher.hgl".Context.filesystems = [
        "!host:reset"
        "~/GAMES:create"          # oyunlar (bizim klasor)
        "~/Games/Heroic:create"   # Heroic'in varsayilani: ayar unutulursa da kurulsun
        "xdg-data/umu:create"     # umu: GE-Proton'u calistiran arac
        "/run/udev:ro"            # sonradan takilan oyun kolu
        "xdg-run/gamescope-0"
        "xdg-config/MangoHud:ro"
        "xdg-run/app/com.discordapp.Discord:create"  # Discord'da "oynuyor" durumu
        "/run/media"              # USB / harici diskler
        "/media"
        "/run/nocer-ca-bundle.crt:ro"
      ];
    };
  };
}
