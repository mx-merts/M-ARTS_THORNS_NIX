# CHANGES (changes.rs): what changed in /boot and among the things that start by
# themselves? Looks after every start and once a day, and tells every change once.
# `sudo SPINE CHANGES` shows them, `sudo SPINE ACCEPT` says "that was me".
{ config, lib, pkgs, ... }:

let
  cfg = config.programs.spine;
  spine = pkgs.callPackage ./package.nix { };
in
{
  options.programs.spine.changes = {
    places = lib.mkOption {
      default = [ ];
      example = [ { path = "/home/alice/.config/autostart"; kind = "session"; } ];
      description = ''
        Files and folders (with everything below them) that are compared with what
        they were. A place that is new on this list is taken as it is.
      '';
      type = lib.types.listOf (lib.types.submodule {
        options = {
          path = lib.mkOption {
            type = lib.types.strMatching "/.+";
            description = "A missing one is fine: it is told as soon as it exists.";
          };
          kind = lib.mkOption {
            type = lib.types.enum [ "boot" "system" "session" ];
            description = ''
              How serious a change is: boot = critical, system (runs as root) = high,
              session (runs at login) = medium.
            '';
          };
          without = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [ ];
            description = "Single files in there that change all the time and start nothing.";
          };
        };
      });
    };

    busy = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/my-rebuild.lock";
      description = ''
        Somebody locks this file (flock) while a rebuild runs: a check waits for it, for
        six hours at the most. Only root may be able to open it.
      '';
    };
  };

  config = lib.mkIf (cfg.enable && cfg.changes.places != [ ]) {
    environment.etc."spine/places.json".text = builtins.toJSON { inherit (cfg.changes) places busy; };

    systemd.services.spine-changes = {
      description = "SPINE looks for changes in /boot and among the things that start by themselves";
      unitConfig.RequiresMountsFor = map (p: p.path) cfg.changes.places;
      # A rebuild must not cut it off; the next one uses the new program.
      restartIfChanged = false;
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${spine}/bin/spine changes-check";
        Nice = 19;
        IOSchedulingClass = "idle";
        MemoryHigh = "512M";
        # It waits up to six hours for a rebuild.
        TimeoutStartSec = "7h";
        # It reads names and files that anybody may have put there.
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/var/lib/spine" ];
        ProtectHome = "read-only";
        PrivateNetwork = true;
        # Not PrivateDevices: it would see another /dev than `sudo SPINE CHANGES`, and a link
        # into it would be a change every time.
        DevicePolicy = "closed";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        # DAC_READ_SEARCH: every file. CHOWN: the log stays readable by wheel.
        CapabilityBoundingSet = [ "CAP_DAC_READ_SEARCH" "CAP_CHOWN" ];
      };
    };

    systemd.timers.spine-changes = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        # After every start (and right after the rebuild that brings it), and daily.
        OnBootSec = "2min";
        OnCalendar = "daily";
      };
    };
  };
}
