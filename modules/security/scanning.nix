{ config, lib, pkgs, ... }:
let
  # Exit code 1 if today is not Sunday: systemd then calls the unit "skipped",
  # which is not a failure.
  sundayOnly = pkgs.writeShellScript "sunday-only"
    ''[ "$(${pkgs.coreutils}/bin/date +%u)" = 7 ]'';
in
{
  # SUNDAY RULE (29 Nov 2026): weekly and monthly jobs run on Sunday, at home.
  # In systemd "weekly" means Monday 00:00. The computer is off at that hour,
  # so Persistent=true started the missed job at the FIRST boot on Monday, on
  # the school computer. Now: Sunday afternoon. If the computer is switched on
  # later on Sunday the job still runs that day (Persistent), but a job left
  # over for Monday is SKIPPED by sundayOnly (the unit is "skipped", not failed)
  # and runs next Sunday.
  # PURPOSE: real-time protection only where danger comes in: Downloads, Desktop,
  # USB. Game and Steam folders are not watched. SPINE stands at the door
  # (spine-gate) and asks ClamAV and its other witnesses. The weekly scan reads
  # every file. Lynis writes a weekly log. Monthly:
  # the integrity of the Nix store. All on Sunday (see SUNDAY RULE).
  # fangfrisch: community signatures in addition to the official ones.

  environment.systemPackages = with pkgs; [ clamav lynis ];

  services.clamav = {
    updater.enable = true;
    updater.interval = "daily";
    daemon.enable = true;
    daemon.settings = {
      # Only an upper limit, also for bigger computers. How many are really used is up
      # to whoever asks: VEIN up to 14, SPINE between a sixth and two thirds of the processor
      # (spine/source/src/pace.rs). Until SPINE 0.6.2 it was 6.
      MaxThreads = 16;
      MaxQueue = 200;

      # ClamAV cannot do more than 2 GB (minus one byte) in one file. SPINE hands
      # bigger ones over in pieces of 64 MB (spine/source/src/scan.rs).
      MaxFileSize = "2047M";
      MaxScanSize = "4000M";
      MaxScanTime = 0;
      MaxFiles = 1000000;
      ConcurrentDatabaseReload = true;
      # Above these sizes ClamAV leaves out a part of its work without a word (40, 40,
      # 8 and 20 MB by default). A piece has to fit.
      MaxEmbeddedPE = "65M";
      MaxHTMLNormalize = "65M";
      MaxHTMLNoTags = "65M";
      MaxScriptNormalize = "65M";
      # "I could not look inside" is an answer too. SPINE and VEIN know that these
      # names (Heuristics.Encrypted, Heuristics.Limits.Exceeded) are no viruses.
      AlertEncrypted = true;
      AlertExceedsMax = true;
    };

    # ClamAV's own folder watcher (clamonacc) is OFF on purpose since SPINE
    # 0.4.1: spine-gate covers the same folders and the same sizes, examines a
    # file once instead of at every opening, and also sees files that nobody has
    # opened yet. As a blocker it was worse still: it scans the file from the
    # start at EVERY read and sends all scans through one queue (measured on
    # 23 Dec 2026 with 1.5.5: a clean 20 MB file went from 0.005 s to 4 s).

    # fangfrisch: downloads signature sources in ADDITION to the official ones
    # (hourly). Part of the ClamAV module of nixpkgs; needs no root, runs as the
    # clamav user. clamd loads new signatures by itself (SelfCheck, every 10
    # minutes), no restart needed.
    # Sanesecurity: on by default (malware, phishing, scam).
    # URLhaus is OFF here: never downloaded by itself (thorns-urlhaus below).
    fangfrisch.enable = true;
    # Two lists of Sanesecurity are off: they call every .zip with a small .js
    # file inside malware (Foxhole.JS_Zip). They are made for e-mail filters. Here
    # that is every Firefox add-on (4 false alarms on 24 Dec 2026), and HOLD would
    # block them. Worse: ClamAV stops at the first match, so such a name could
    # stand in front of a real virus.
    fangfrisch.settings.sanesecurity = {
      url_foxhole_js_cdb = "disabled";
      url_foxhole_js_ndb = "disabled";
    };
  };

  # Where malware cannot be opened. USB drives (/run/media) always belong to it.
  programs.spine.folders = [
    "/home/m-arts/Downloads"
    "/home/m-arts/Desktop"
  ];
  # Decoy files that reveal ransomware (spine/decoys.nix).
  programs.spine.decoys.documents = "/home/m-arts/Documents";
  programs.spine.decoys.pictures = "/home/m-arts/Pictures";

  # URLhaus (abuse.ch): addresses that spread malware RIGHT NOW. ClamAV does not
  # load this list any more, SPINE searches it (urls.rs): all 288,000 entries
  # begin with "http", and that alone was 9/10 of ClamAV's scan time (23 Dec
  # 2026: 2.3 s of 2.5 s for 5 MB). It therefore has its own folder.
  # The list is big (23 Dec 2026: 66 MB) and the connection slow, so it is only
  # downloaded by hand: rebuild.sh does it with an update, when the list is
  # older than a day, or:
  #   sudo systemctl start thorns-urlhaus
  # The key is in /var/lib/secrets/urlhaus.key (root, 0600; NOT in the repo or
  # the Nix store). The service gets it through LoadCredential and writes it
  # only into a copy of the configuration that lives while it runs. Without the
  # key file the service does not run (skipped).
  # Its own database: the hourly fangfrisch has urlhaus turned off and would
  # delete the list as "provider disabled" (fangfrisch cleanup = automatic).
  systemd.tmpfiles.rules = [
    "d /var/lib/secrets 0700 root root -"
    # fangfrisch leaves a list in place that was turned off later (see above).
    "r /var/lib/clamav/foxhole_js.cdb"
    "r /var/lib/clamav/foxhole_js.ndb"
  ];

  systemd.services.thorns-urlhaus = let
    template = pkgs.writeText "thorns-urlhaus.conf" ''
      [DEFAULT]
      db_url = sqlite:////var/lib/urlhaus/fangfrisch.sqlite
      local_directory = /var/lib/urlhaus
      log_level = INFO

      [urlhaus]
      enabled = yes
      max_size = 200MB
      interval = 1m
    '';
  in {
    description = "URLhaus list for SPINE, manual download (abuse.ch)";
    after = [ "network-online.target" ];
    wants = [ "network-online.target" ];
    unitConfig.ConditionPathExists = "/var/lib/secrets/urlhaus.key";
    script = ''
      set -euo pipefail
      umask 0077
      conf="$RUNTIME_DIRECTORY/fangfrisch.conf"
      { cat ${template}
        printf 'auth_key = %s\n' "$(head -n1 "$CREDENTIALS_DIRECTORY/urlhaus-auth-key")"
      } > "$conf"
      if [ ! -f /var/lib/urlhaus/fangfrisch.sqlite ]; then
        ${pkgs.fangfrisch}/bin/fangfrisch --conf "$conf" initdb
      fi
      ${pkgs.fangfrisch}/bin/fangfrisch --conf "$conf" refresh
    '';
    serviceConfig = {
      Type = "oneshot";
      User = "clamav";
      Group = "clamav";
      StateDirectory = "urlhaus";
      RuntimeDirectory = "thorns-urlhaus";
      RuntimeDirectoryMode = "0700";
      LoadCredential = "urlhaus-auth-key:/var/lib/secrets/urlhaus.key";
      PrivateTmp = true;
      PrivateDevices = true;
      Nice = 19;
      IOSchedulingClass = "idle";
    };
  };

  # Boot: the nixpkgs module starts clamd only after the signature update
  # (freshclam) has FINISHED. freshclam downloads from the internet (29 Nov
  # 2026: 22 s), and multi-user.target waits for clamd, so booting took ~30 s
  # longer. Now clamd starts at once with the signatures ON DISK; freshclam
  # still runs in the background (wants is kept) and clamd loads what is new by
  # itself (SelfCheck, 10 minutes). Without any signatures (first install) clamd
  # cannot start: it tries again every 30 s and comes up once freshclam is done.
  systemd.services.clamav-daemon = {
    after = lib.mkForce [ ];
    serviceConfig = {
      Restart = "on-failure";
      RestartSec = "30s";
    };
  };

  # Try freshclam again when it fails. At boot it starts before DNS / WARP are
  # ready and gave up after 10 s; the daily timer runs at 00:00 and does not
  # make up for a missed run, so that day had no update at all (21-22 Dec 2026:
  # 5 boots). Every 2 minutes, at most 5 tries an hour; if all of them fail the
  # unit stays "failed".
  systemd.services.clamav-freshclam = {
    startLimitIntervalSec = 3600;
    startLimitBurst = 5;
    serviceConfig = {
      Restart = "on-failure";
      RestartSec = "2min";
    };
  };

  # False alarms (.ign2): the signature NAMES in this list are ignored by every
  # scan. Only confirmed false alarms, each with a reason and a date.
  #   Porcupine.Malware.58887 (Sanesecurity, UNOFFICIAL): flags the wine-mono
  #     .NET tools (sgen.exe, wsdl.exe) in Valve's Proton Experimental and the
  #     Quake II Enhanced exe from GOG. 2026-11-09.
  # clamd loads a changed list by itself (SelfCheck, 10 minutes).
  systemd.tmpfiles.settings."10-clamav-ignore"."/var/lib/clamav/thorns.ign2"."L+".argument =
    toString (pkgs.writeText "thorns.ign2" ''
      Porcupine.Malware.58887
    '');

  # Every file of the computer, of any size and in every folder, by all witnesses of
  # SPINE (sweep.rs). Until SPINE 0.6.1 this was clamdscan over the home folder: it
  # left out games, Steam, Flatpaks, the trash and caches, and ClamAV silently calls
  # everything above 2 GB clean (25 Dec 2026: 38 files, 290 GB). The first run takes
  # hours; big files that have not changed are read again after 30 days.
  systemd.services.spine-scan-all.serviceConfig.ExecCondition = sundayOnly;
  systemd.timers.spine-scan-all = {
    wantedBy = [ "timers.target" ];
    timerConfig = { OnCalendar = "Sun 14:00"; Persistent = true; };
  };

  systemd.services.lynis-audit = {
    description = "Weekly Lynis security audit (log only)";
    script = "${pkgs.lynis}/bin/lynis audit system --quiet || true";
    serviceConfig = {
      Type = "oneshot";
      ExecCondition = sundayOnly;
      Nice = 19;
      IOSchedulingClass = "idle";
    };
  };
  systemd.timers.lynis-audit = {
    wantedBy = [ "timers.target" ];
    timerConfig = { OnCalendar = "Sun 14:30"; Persistent = true; };
  };

  systemd.services.nix-store-verify = {
    description = "Monthly integrity check of the Nix store (first Sunday, log only)";
    script = "${config.nix.package}/bin/nix-store --verify --check-contents || true";
    serviceConfig = {
      Type = "oneshot";
      ExecCondition = sundayOnly;
      Nice = 19;
      IOSchedulingClass = "idle";
      # Reads all of /nix/store: the file cache can grow by gigabytes. Above
      # this limit the cache is emptied first (real memory use is small).
      MemoryHigh = "1G";
    };
  };
  systemd.timers.nix-store-verify = {
    wantedBy = [ "timers.target" ];
    # First Sunday of the month (a Sunday between the 1st and the 7th)
    timerConfig = { OnCalendar = "Sun *-*-01..07 15:30"; Persistent = true; };
  };
}
