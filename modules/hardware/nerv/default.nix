# NERV: the hardware nervous system of THORNS.
#   nerv-boot     once per boot (root): binds parts that have no driver yet,
#                 writes the result to /run/nerv/boot
#   nerv-rescue   once per boot (root): resets an Ethernet card that came up
#                 dead (link up, nothing received)
#   nerv-notify   once per login (user): recommended session, parts that could
#                 not be bound, fingerprint reader; silent when all is well
#   nerv-watch    every 2 minutes (user): tells about stuck parts
#   NERV          report and control command (see README.md)
{ config, lib, pkgs, ... }:

let
  cfg = config.programs.nerv;
  nerv = pkgs.callPackage ./package.nix { };

  # PCI addresses of the PRIME entry (the file prime.nix uses). NERV compares
  # them with the cards of the computer and recommends PRIME only on this laptop.
  primeBus = import ../gpu/prime-bus.nix;

  # Which GRUB entry is this configuration? Every specialisation gets its own
  # value, because this module is evaluated again in each of them.
  nv = config.hardware.nvidia;
  session =
    if nv.prime.offload.enable then "PRIME"
    else if lib.elem "nvidia" config.services.xserver.videoDrivers then
      (if nv.open then "NVIDIA" else "NVIDIA-L")
    else "DESK";
in
{
  options.programs.nerv.enable =
    lib.mkEnableOption "NERV, the THORNS hardware nervous system";

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ nerv ];

    environment.etc."nerv/nerv.conf".text = ''
      session=${session}
      prime_igpu=${primeBus.intel}
      prime_dgpu=${primeBus.nvidia}
    '';

    # Boot scan. It only ADDS: loads and binds drivers, detaches nothing, and
    # never loads a driver blacklisted in hardening.nix (modprobe -b). It does
    # not delay the login (multi-user.target does not wait for it).
    systemd.services.nerv-boot = {
      description = "NERV boot hardware scan";
      wantedBy = [ "multi-user.target" ];
      after = [ "systemd-udev-trigger.service" "systemd-modules-load.service" ];
      # Not again during a rebuild: the report should show the scan at BOOT.
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # First let udev finish its round (30 s at most), then look for gaps.
        ExecStartPre = "-${pkgs.systemd}/bin/udevadm settle --timeout=30";
        ExecStart = "${nerv}/bin/NERV boot";
        # /run/nerv: tmpfs, gone after a reboot (no memory of the computer)
        RuntimeDirectory = "nerv";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
      };
    };

    # Rescue: looks at the wired PCI network cards for up to 2 minutes and
    # resets one that is dead (link up, at least 5 packets sent, none received,
    # seen twice in a row): RTL8168h on some boots, 29 Nov and 23 Dec 2026. At
    # most once per card and boot. Early enough for NetworkManager-wait-online
    # (60 s). Type=exec: booting does not wait for it.
    systemd.services.nerv-rescue = {
      description = "NERV rescue of a stuck Ethernet card";
      wantedBy = [ "multi-user.target" ];
      after = [ "NetworkManager.service" "nerv-boot.service" ];
      restartIfChanged = false;
      serviceConfig = {
        Type = "exec";
        ExecStart = "${nerv}/bin/NERV RESCUE";
        RuntimeDirectory = "nerv";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        # Needs /sys (writable with "strict") and /run/nerv, nothing else.
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
      };
    };

    # Watcher: 45 s after login, then every 2 minutes, it looks for STUCK parts
    # and tells about each one ONCE. It does not repair them itself (that is
    # what nerv-rescue does, at boot only); the notification has the command
    # (sudo NERV ETH 1 RESET). It also tells once what nerv-rescue did. Only
    # reads sysfs, needs no root.
    systemd.user.services.nerv-watch = {
      description = "NERV stuck-part watch";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nerv}/bin/NERV WATCH";
      };
    };
    systemd.user.timers.nerv-watch = {
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      timerConfig = {
        OnActiveSec = "45s";
        OnUnitActiveSec = "2min";
      };
    };

    # Login notifications: a channel of its own, independent of SPINE.
    systemd.user.services.nerv-notify = {
      description = "NERV login notifications";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${nerv}/bin/NERV notify";
      };
    };
  };
}
