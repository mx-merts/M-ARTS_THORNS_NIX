{ config, lib, pkgs, ... }:
{
  # AMAC: Uygulama izolasyonu.
  # Firejail KALDIRILDI: setuid-root calisan buyuk bir binary, gecmisinde
  # yetki yukseltme CVE'leri var (or. CVE-2022-31214) ve hicbir uygulamaya
  # uygulanmiyordu -- koruma vermeden saldiri yuzeyi ekliyordu.
  # Izolasyon: Flatpak (bubblewrap), LRUN/JRUN bubblewrap kalkani
  # (modules/programs/run-shield.nix), CELL (podman), VM (libvirt).
  programs.firejail.enable = false;
}
