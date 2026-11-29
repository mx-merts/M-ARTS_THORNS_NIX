# AMAC: PRIME girdisi. SADECE bu laptop (Casper Excalibur: RTX 4050 Max-Q +
# Intel Raptor Lake-P). NVIDIA girdisinin (nvidia.nix) uzerine bu makinenin
# PCI adresleriyle tam PRIME offload ayari eklenir (X11 oturumu dahil).
# Bus ID'ler prime-bus.nix'te, bu makinenin PCI yerlesimine sabittir, baska makinede gecersizdir;
# baska bir NVIDIA'li laptopta NVIDIA girdisini kullan.
# nvidia-offload komutu nvidia-common.nix'ten gelir.
# nvidia_uvm (Flatpak oyunlarinin Vulkan'i icin) acik modulde NixOS'un
# NVIDIA modulu tarafindan acilista zaten yukleniyor.

{ config, lib, pkgs, ... }:

let
  bus = import ./prime-bus.nix;
in

{
  imports = [ ./nvidia.nix ];

  hardware.nvidia.prime = {
    offload.enable = true;
    intelBusId = bus.intel;
    nvidiaBusId = bus.nvidia;
  };

  # PS/2 fare girisi (i8042 AUX) bu laptopta bos: touchpad I2C'de (SYN1B8B,
  # Synaptics). Cekirdek yine de orada fare arar; bazi acilislarda 15 sn
  # zaman asimi bekleyip "psmouse serio1: Failed to enable mouse" diyerek
  # vazgeciyordu ve NVIDIA modulunun yuklenmesi (dolayisiyla butun acilis)
  # o kadar gecikiyordu (29 Kasim 2026: modules-load 17.9 sn). Sadece PRIME:
  # touchpad'i PS/2 olan eski bir laptopta bu ayar touchpad'i kapatirdi.
  # Klavye (i8042 KBD portu) etkilenmez.
  boot.kernelParams = [ "i8042.noaux" ];
}
