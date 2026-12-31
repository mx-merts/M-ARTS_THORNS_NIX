{ config, lib, pkgs, utils, ... }:

let
  spine = config.programs.spine;
  clam = config.services.clamav.daemon;
  vein = pkgs.callPackage ./package.nix { nix = config.nix.package.out; };
  systemctl = "${config.systemd.package}/bin/systemctl";
  socket = "/run/vein-yara.sock";

  # A window cannot bring itself to the front in KDE, a script of KWin can.
  front = pkgs.writeText "vein-front.js" ''
    for (const w of workspace.windowList()) {
      if (w.resourceClass == "vein" || w.caption.startsWith("VEIN")) {
        if (w.desktops.length > 0) workspace.currentDesktop = w.desktops[0];
        w.minimized = false;
        workspace.activeWindow = w;
      }
    }
  '';
  sound = name: "${pkgs.sound-theme-freedesktop}/share/sounds/freedesktop/stereo/${name}.oga";
in
{
  options.programs.vein.enable = lib.mkEnableOption "VEIN, a fast virus scanner that is started by hand";

  config = lib.mkIf config.programs.vein.enable {
    assertions = [{
      assertion = spine.enable && clam.enable;
      message = "VEIN needs programs.spine (locks files, holds the YARA rules) and services.clamav.daemon.";
    }];

    environment.systemPackages = [ vein ];

    # Written by root, readable by wheel (the 2: new files get the group as well).
    systemd.tmpfiles.rules = [
      "d /var/lib/vein 2750 root wheel -"
      "d /var/lib/vein/logs 2750 root wheel -"
      "d /run/vein 2750 root wheel -"
    ];

    # The scan. Only VEIN starts it, and closing the window does not end it.
    systemd.services.vein-scan = {
      description = "VEIN scan";
      after = [ "clamav-daemon.socket" "vein-yara.socket" ];
      path = [ config.nix.package.out config.systemd.package ];
      environment.NIX_REMOTE = "daemon";
      restartIfChanged = false;
      startLimitIntervalSec = 0;
      serviceConfig = {
        ExecStart = utils.escapeSystemdExecArgs (
          [ "${vein}/bin/vein" "scan" "--clamd" clam.settings.LocalSocket "--mounts" spine.mounts "--urls" spine.urlList ]
          ++ lib.optionals spine.yara.enable [ "--yara" socket "--yara-info" spine.yara.info ]
        );
        # ACCELERATE raises it (scan.rs); also after a crash it has to go down again.
        ExecStopPost = "${systemctl} set-property --runtime scanners.slice CPUWeight=${toString config.systemd.slices.scanners.sliceConfig.CPUWeight}";
        Slice = "scanners.slice";
        LimitNOFILE = 65536;
        MemoryHigh = "6G";
        TimeoutStopSec = 30;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        # /var/lib/spine: the list of locked files.
        ReadWritePaths = [ "/var/lib/vein" "/run/vein" "/var/lib/spine" ];
        ProtectHome = "read-only";
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectClock = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        # DAC_READ_SEARCH: every file. SYS_PTRACE: which program runs from a file. KILL:
        # stop it. FOWNER: read without touching atime. CHOWN: lists stay readable by wheel.
        CapabilityBoundingSet = [ "CAP_DAC_READ_SEARCH" "CAP_SYS_PTRACE" "CAP_KILL" "CAP_FOWNER" "CAP_CHOWN" ];
      };
    };

    # A YARA engine of its own with more threads: the gate of SPINE must not wait behind
    # a whole scan. Same rules, same walls; it ends after a minute without work.
    systemd.sockets.vein-yara = lib.mkIf spine.yara.enable {
      description = "VEIN asks YARA";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = socket;
        SocketMode = "0600";
      };
    };
    systemd.services.vein-yara = lib.mkIf spine.yara.enable {
      description = "VEIN YARA engine (runs only during a scan)";
      startLimitIntervalSec = 0;
      serviceConfig = config.systemd.services.spine-yara.serviceConfig // {
        ExecStart = "${config.systemd.services.spine-yara.serviceConfig.ExecStart} --workers 16 --memory-mb 2048";
        MemoryMax = "4G";
        TasksMax = 64;
      };
    };

    # In the session of the user: notification, sound, and the result to the front.
    systemd.user.paths.vein-tell = {
      description = "VEIN has something to say";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      pathConfig.PathChanged = "/run/vein/tell.json";
    };
    systemd.user.services.vein-tell = {
      description = "VEIN notification";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = utils.escapeSystemdExecArgs [
          "${vein}/bin/vein" "tell" front (sound "complete") (sound "dialog-warning")
          # sudo, when a decision is made in the log.
          "${pkgs.coreutils}/bin/env" "PATH=/run/wrappers/bin:/run/current-system/sw/bin"
          "${pkgs.kitty}/bin/kitty" "--class" "vein" "--title" "VEIN"
          "-o" "remember_window_size=no" "-o" "initial_window_width=112c" "-o" "initial_window_height=36c"
          "${vein}/bin/VEIN" "LOG"
        ];
      };
    };
  };
}
