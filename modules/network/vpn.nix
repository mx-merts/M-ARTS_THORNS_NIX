# AMAC: ProtonVPN resmi GUI istemcisi (sistray, kolay ac/kapa). NixOS'ta bilinen
# "baglaniyor ama trafik gecmiyor" sorunu icin reverse-path filtering kapatildi
# (WireGuard'in asimetrik routing'i ile checkReversePath cakisiyor, kaynak:
# NixOS Discourse #65837). Otomatik baglanma yok -- sen ac/kapa kontrolundesin.
# Kill switch burada degil, SKIN'de (modules/network/skin): Proton'un tuneli de
# izinli arayuz sayilir, uc noktasi otomatik taninir (WARP'tan Proton'a gecis:
# README "Ag" bolumu). Not: proton-vpn kendi IPv6 kill-switch'ini de ekliyor;
# bizim eklemedigimiz ama zararsiz/faydali bir davranis.
#
# NOT: VPN acikken DNS sorgulari kasitli olarak Proton'un kendi sunucusuna
# (10.2.0.1) gidiyor, bizim dnscrypt-proxy zincirimizi degil. Bu bir sizinti
# DEGIL -- tum trafik zaten WireGuard tuneli icinde sifreli, ISP hicbir sey
# goremiyor. VPN kapaliyken DNS otoritesi yine dnscrypt-proxy'de (dns.nix).
# Bunu zorla degistirmeye calismak (dispatcher script vb.) NetworkManager'in
# kendi senkronizasyonuyla surekli cakisiyor ve kararsiz davraniyor, bu yuzden
# bilincli olarak Proton'un varsayilan davranisina birakildi.

{ config, lib, pkgs, ... }:

let
  # Since 4.22.0 the package stops its own build: nixpkgs looks for Python metadata named
  # "proton-vpn", the project calls itself "proton-vpn-gtk-app" (nixpkgs issue 607228, 25 Dec
  # 2026). This is the fix of nixpkgs itself (commit 2fbe668), until it reaches nixos-unstable.
  # As soon as the package brings it along, the package is used as it is.
  brokenCheck = lib.versionAtLeast pkgs.proton-vpn.version "4.22.0"
    && !(pkgs.proton-vpn.dontCheckPythonMetadata or false);
  proton-vpn =
    if brokenCheck
    then pkgs.proton-vpn.overrideAttrs { dontCheckPythonMetadata = true; }
    else pkgs.proton-vpn;
in
{
  environment.systemPackages = [
    proton-vpn
    pkgs.wireguard-tools
    pkgs.networkmanagerapplet
  ];

  # WireGuard'in asimetrik routing'i reverse-path filtering ile cakisiyor,
  # bu olmadan ProtonVPN GUI baglanir ama hicbir paket disari cikmaz.
  networking.firewall.checkReversePath = false;

  # Proton protocols (Stealth dahil), NetworkManager eklentisi "nm-protun"
  # uzerinden calisir. nixpkgs paketi eklentiyi icerir ama kaydetmez:
  # plugins listesine verilince NetworkManager ve libnm onu bulur, D-Bus
  # izinleri de kurulur. Bu olmadan uygulama Stealth'i hic gostermez.
  networking.networkmanager.plugins = [ pkgs.python3Packages.proton-vpn-api-core ];
}
