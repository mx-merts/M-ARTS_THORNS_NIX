{ config, lib, pkgs, utils, ... }:

let
  cfg = config.programs.spine;
  spine = pkgs.callPackage ./package.nix { };
  clam = config.services.clamav.daemon;
  # Who is asked about a file: the same for everything that reads files.
  team = [ "--clamd" clam.settings.LocalSocket "--mounts" cfg.mounts "--max-mb" cfg.maxFileSizeMB "--urls" cfg.urlList ]
    ++ lib.optionals cfg.yara.enable [ "--yara" cfg.yara.socket "--yara-info" cfg.yara.info ];
  # Everything that examines files shares one part of the processor, next to the part
  # of the users: see systemd.slices.scanners.
  slice = "scanners.slice";
  threads = [ "--threads" clam.settings.MaxThreads ];
  # Reads everything, changes nothing. It gets no other rights than that, because
  # the files it reads can be hostile.
  reader = {
    Slice = slice;
    IOSchedulingClass = "best-effort";
    IOSchedulingPriority = 7;
    LimitNOFILE = 65536;
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    ReadWritePaths = [ "/var/lib/spine" ];
    ProtectHome = "read-only";
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectClock = true;
    RestrictSUIDSGID = true;
    RestrictNamespaces = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    RestrictAddressFamilies = [ "AF_UNIX" ];
    # It also sees whether somebody uses the keyboard or the mouse, never which key
    # (pace.rs): then it steps back. DAC_READ_SEARCH: every file. SYS_PTRACE: which files a program uses. FOWNER:
    # read without touching atime. CHOWN: the log stays readable by wheel.
    CapabilityBoundingSet = [ "CAP_DAC_READ_SEARCH" "CAP_SYS_PTRACE" "CAP_FOWNER" "CAP_CHOWN" ];
  };

  # What both services that move files into quarantine may do.
  mover = {
    Nice = 10;
    # NOT "strict" with ReadWritePaths: every such path becomes a mount of its
    # own, and a folder cannot be moved from one mount to another (EXDEV, even
    # on the same disk). So /home and /var/lib stay on one mount, and the rest
    # is closed piece by piece.
    ProtectSystem = "full";
    ReadOnlyPaths = [ "/nix" ];
    InaccessiblePaths = [ "-/var/lib/secrets" "-/root" "-/boot" ];
    PrivateTmp = true;
    PrivateDevices = true;
    PrivateNetwork = true;
    NoNewPrivileges = true;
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
    # DAC_*: the user's folders. CHOWN, FOWNER: lock the file up. SYS_PTRACE:
    # which programs were started from it. LEASE: is somebody still writing?
    CapabilityBoundingSet = [
      "CAP_DAC_OVERRIDE" "CAP_DAC_READ_SEARCH" "CAP_CHOWN" "CAP_FOWNER" "CAP_SYS_PTRACE" "CAP_LEASE"
    ];
  };
in
{
  imports = [ ./yara.nix ./decoys.nix ./panic.nix ./paste.nix ./changes.nix ];

  options.programs.spine = {
    enable = lib.mkEnableOption "SPINE, a local security event hub and notifier";

    folders = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "/home/alice/Downloads" ];
      description = "Folders (with everything below them) where malware cannot be opened in HOLD.";
    };

    mounts = lib.mkOption {
      type = lib.types.str;
      default = "/run/media";
      description = "Every drive mounted below this folder is guarded as well.";
    };

    maxFileSizeMB = lib.mkOption {
      type = lib.types.ints.positive;
      default = 25;
      description = ''
        Above this a file counts as big. It is read in the background as soon as it
        is complete, however big it is. Whoever opens it earlier: a program waits up
        to two minutes, any other file opens at once and is shut again if something
        turns up. (PANIC: everything waits.)
      '';
    };

    urlList = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/urlhaus/urlhaus_clamav.ndb";
      description = ''
        List of addresses that spread malware (URLhaus, in ClamAV's format). A
        file that contains one of them counts as malware. The list may be
        missing, and a new one is loaded without a restart.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ spine ];

    # Event log and state: readable by the wheel group, writable by root only.
    systemd.tmpfiles.rules = [
      "d /var/lib/spine 0750 root wheel -"
      "f /var/lib/spine/events.jsonl 0640 root wheel -"
      # Quarantine: the list for wheel, the files themselves for root only.
      "d /var/lib/spine/quarantine 0750 root wheel -"
      "d /var/lib/spine/quarantine/files 0700 root root -"
    ];

    # Root-side collector. It only observes: blocking is the job of spine-gate.
    systemd.services.spined = {
      description = "SPINE security event collector";
      wantedBy = [ "multi-user.target" ];
      after = [ "auditd.service" ];
      serviceConfig = {
        ExecStart = "${spine}/bin/spine daemon";
        # Left behind only when power is cut: the next start then reports
        # "The last shutdown was not clean" (flaws.rs).
        ExecStopPost = "${pkgs.coreutils}/bin/rm -f /var/lib/spine/alive";
        Restart = "on-failure";
        RestartSec = 10;
        Nice = 10;
        # 29 Nov 2026: 0 GB of real use, 2.3 GB of file cache (the logs it
        # reads). Harmless, but system monitors show "2.3 GB"; above this limit
        # the cache is emptied first. The program itself needs about 1 MB.
        MemoryHigh = "512M";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/var/lib/spine" ];
        ProtectHome = true;
        PrivateTmp = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
      };
    };

    # The gate: when a program opens a file in the guarded folders, the kernel
    # asks this service first (fanotify). In every doubt the file opens; if the
    # service hangs, the watchdog kills it and the kernel lets everything pass
    # (gate.rs explains the rules). The mode: sudo SPINE WATCH|HOLD|FIX.
    systemd.services.spine-gate = lib.mkIf clam.enable {
      description = "SPINE gate: malware cannot be opened (HOLD, FIX)";
      wantedBy = [ "multi-user.target" ];
      after = [ "clamav-daemon.socket" "spine-yara.socket" ];
      startLimitIntervalSec = 0;
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        ExecStart = utils.escapeSystemdExecArgs ([
          "${spine}/bin/spine" "gate"
        ] ++ team ++ lib.concatMap (f: [ "--folder" f ]) cfg.folders
          ++ lib.concatMap (p: [ "--decoys" p ]) cfg.decoys.places);
        Restart = "always";
        RestartSec = 2;
        WatchdogSec = 20;
        # /run/spine: what is true for this boot. A rebuild restarts the gate but
        # keeps it (Preserve). The mode is in /var/lib/spine and outlives a restart.
        RuntimeDirectory = "spine";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        # Every waiting program holds one file open.
        LimitNOFILE = 65536;
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/var/lib/spine" ];
        ProtectHome = "read-only";
        PrivateTmp = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        # SYS_ADMIN: fanotify. DAC_READ_SEARCH: the user's files. SYS_PTRACE:
        # name of the program that asked. KILL: freeze a program that rewrites a
        # decoy (FIX); a service of its own would come too late. FOWNER: read
        # without touching atime. CHOWN: the log stays readable by wheel.
        CapabilityBoundingSet = [
          "CAP_SYS_ADMIN" "CAP_DAC_READ_SEARCH" "CAP_SYS_PTRACE" "CAP_KILL" "CAP_FOWNER" "CAP_CHOWN"
        ];
      };
    };

    # If everybody wants the processor, the scanners get a sixth of it and the users the
    # rest. If nobody else wants it, they get as much as they like. For the gate that
    # is enough: one file needs one thread. (The slice of the ClamAV module lies inside
    # system.slice, and a weight there only counts against other services.)
    systemd.slices.scanners = {
      description = "Virus scanners";
      sliceConfig.CPUWeight = 20;
    };
    systemd.services.clamav-daemon = lib.mkIf clam.enable { serviceConfig.Slice = lib.mkForce slice; };

    # PANIC: reads every file and says what may open (sweep.rs). It opens nothing
    # itself, that is up to spine-panic. When PANIC is over it ends by itself.
    systemd.services.spine-panic-scan = lib.mkIf (clam.enable && cfg.panic.enable) {
      description = "SPINE PANIC reads everything";
      wantedBy = [ "spine-panic.service" ];
      after = [ "spine-panic.service" "clamav-daemon.socket" "spine-yara.socket" ];
      unitConfig.ConditionPathExists = "/var/lib/spine/panic-on";
      restartIfChanged = false;
      startLimitIntervalSec = 0;
      path = [ config.nix.package.out ];
      environment.NIX_REMOTE = "daemon";
      serviceConfig = reader // {
        ExecStart = utils.escapeSystemdExecArgs (
          [ "${spine}/bin/spine" "panic-scan" ] ++ team ++ threads ++ lib.concatMap (p: [ "--first" p ]) cfg.panic.first
        );
        ReadWritePaths = [ "/var/lib/spine" "/run/spine" ];
        # Not "always": systemd does not look at the condition above again.
        Restart = "on-failure";
        RestartSec = 2;
        TimeoutStopSec = 30;
        Nice = 5;
        # The pieces of big files are in memory. With 3G it was held back all the time
        # and had to swap (25 Dec 2026).
        MemoryHigh = "5G";
      };
    };

    # PANIC: asks the user about what stays shut, and moves it into quarantine if he
    # says so or nobody answers (decide.rs). The screen only shows it.
    systemd.services.spine-panic-decide = lib.mkIf (clam.enable && cfg.panic.enable) {
      description = "SPINE PANIC asks, and locks away";
      wantedBy = [ "spine-panic.service" ];
      after = [ "spine-panic.service" ];
      unitConfig.ConditionPathExists = "/var/lib/spine/panic-on";
      restartIfChanged = false;
      startLimitIntervalSec = 0;
      serviceConfig = mover // {
        ExecStart = "${spine}/bin/spine panic-decide --wait ${toString (cfg.panic.wait * 60)}";
        # When PANIC is over it ends by itself.
        Restart = "on-failure";
        RestartSec = 1;
      };
    };

    # Once a week the same for the whole computer, in the background. What it finds
    # is reported; what it finds clean, PANIC does not have to read again.
    systemd.services.spine-scan-all = lib.mkIf clam.enable {
      description = "SPINE reads every file (weekly, reports only)";
      after = [ "clamav-daemon.service" ];
      path = [ config.nix.package.out ];
      environment.NIX_REMOTE = "daemon";
      # A rebuild must not cut off hours of work.
      restartIfChanged = false;
      serviceConfig = reader // {
        Type = "oneshot";
        ExecStart = utils.escapeSystemdExecArgs ([ "${spine}/bin/spine" "scan-all" ] ++ team ++ threads);
        Nice = 19;
        IOSchedulingClass = "idle";
        MemoryHigh = "3G";
      };
    };

    # FIX: the gate leaves a request, systemd starts the worker, which moves the
    # file into quarantine and ends. No process while there is nothing to do.
    systemd.paths.spine-fix = lib.mkIf clam.enable {
      description = "SPINE: requests to quarantine malware (FIX)";
      wantedBy = [ "paths.target" ];
      pathConfig = {
        DirectoryNotEmpty = "/run/spine/fix";
        MakeDirectory = true;
        DirectoryMode = "0755";
      };
    };

    systemd.services.spine-fix = lib.mkIf clam.enable {
      description = "SPINE moves malware into quarantine (FIX)";
      startLimitIntervalSec = 0;
      serviceConfig = mover // {
        Type = "oneshot";
        ExecStart = utils.escapeSystemdExecArgs (
          [ "${spine}/bin/spine" "fix-worker" ] ++ lib.concatMap (f: [ "--folder" f ]) cfg.folders
        );
      };
    };

    # Session-side notifier: turns new events into desktop notifications.
    systemd.user.services.spine-notify = {
      description = "SPINE desktop notifications";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      serviceConfig = {
        ExecStart = "${spine}/bin/spine notify";
        Restart = "on-failure";
        RestartSec = 10;
      };
    };
  };
}
