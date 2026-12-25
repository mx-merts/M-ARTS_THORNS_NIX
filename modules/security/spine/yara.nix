# YARA for SPINE (yara.rs, engine.rs): rules that describe families of malware.
# The rules are the "core" set of YARA Forge (https://yarahq.github.io), about
# 2 MB. They are only downloaded by hand: rebuild.sh offers them in the update
# step, or:
#   sudo systemctl start thorns-yara
# Without them SPINE works as before, just without this witness.
{ config, lib, pkgs, ... }:

let
  cfg = config.programs.spine;
  spine = pkgs.callPackage ./package.nix { };
  library = spine.yaraLibrary;
  # Compiled rules fit one version of the engine, so the version is in the name:
  # an update compiles them again, and an older generation still finds its own.
  compiled = "${cfg.yara.directory}/rules-${spine.yara-x.version}";

  # For everything that handles files or rules from the internet.
  locked = {
    NoNewPrivileges = true;
    CapabilityBoundingSet = "";
    ProtectSystem = "strict";
    ProtectHome = true;
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectClock = true;
    ProtectHostname = true;
    ProtectKernelLogs = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    ProtectControlGroups = true;
    ProtectProc = "invisible";
    ProcSubset = "pid";
    RestrictNamespaces = true;
    RestrictRealtime = true;
    RestrictSUIDSGID = true;
    LockPersonality = true;
    SystemCallArchitectures = "native";
    SystemCallFilter = [ "@system-service" "~@privileged" ];
    # MemoryDenyWriteExecute is missing on purpose: YARA-X turns the rules into
    # machine code while it loads them.
  };
in
{
  options.programs.spine.yara = {
    enable = lib.mkEnableOption "YARA as a witness of SPINE" // { default = true; };

    directory = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/spine-yara";
      readOnly = true;
      description = "Where the rules are kept.";
    };

    socket = lib.mkOption {
      type = lib.types.str;
      default = "/run/spine-yara.sock";
      readOnly = true;
      description = "Where the gate asks the engine.";
    };

    info = lib.mkOption {
      type = lib.types.str;
      default = "${compiled}.json";
      readOnly = true;
      description = "Number and date of the rules in use.";
    };
  };

  config = lib.mkIf (cfg.enable && cfg.yara.enable) {
    users.users.spine-yara = {
      isSystemUser = true;
      group = "spine-yara";
      description = "Downloads and compiles the YARA rules of SPINE";
    };
    users.groups.spine-yara = { };

    # systemd holds the socket and starts the engine when the gate (root) asks.
    systemd.sockets.spine-yara = {
      description = "SPINE asks YARA";
      wantedBy = [ "sockets.target" ];
      socketConfig = {
        ListenStream = cfg.yara.socket;
        SocketMode = "0600";
      };
    };

    # The engine: about 50 MB while it works, ends after a minute without work.
    # It has no user of its own, no network and no view of any folder; the gate
    # hands over the open file.
    systemd.services.spine-yara = {
      description = "SPINE YARA engine (runs only while files are examined)";
      # A file that crashes the engine must not lock the next ones out.
      startLimitIntervalSec = 0;
      serviceConfig = locked // {
        ExecStart = "${spine}/bin/spine yara --lib ${library} --rules ${compiled}.yarc";
        Slice = "scanners.slice"; # see default.nix
        DynamicUser = true;
        PrivateNetwork = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        InaccessiblePaths = [ "-/run/media" "-/mnt" "-/media" "-/boot" ];
        MemoryMax = "1G";
        TasksMax = 32;
      };
    };

    # After an update of YARA-X: compile the rules that are already here again.
    systemd.services.spine-yara-rules = {
      description = "Compile the YARA rules for this YARA-X version";
      wantedBy = [ "multi-user.target" ];
      unitConfig.ConditionPathExists = [ "${cfg.yara.directory}/core.yar" "!${compiled}.yarc" ];
      serviceConfig = locked // {
        Type = "oneshot";
        User = "spine-yara";
        Group = "spine-yara";
        StateDirectory = "spine-yara";
        PrivateNetwork = true;
        Nice = 19;
        ExecStart = "${spine}/bin/spine yara-build --lib ${library} --source ${cfg.yara.directory}/core.yar --out ${compiled}.yarc";
      };
    };

    systemd.services.thorns-yara = {
      description = "YARA rules for SPINE, manual download (YARA Forge)";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      path = [ pkgs.curl pkgs.unzip ];
      script = ''
        set -euo pipefail
        umask 0022
        releases=https://github.com/YARAHQ/yara-forge/releases
        zip=yara-forge-rules-core.zip
        new="$(mktemp -d "$STATE_DIRECTORY/new.XXXXXX")"
        trap 'rm -rf "$new"' EXIT

        # ".../releases/download/20261220/yara-forge-rules-core.zip"
        latest="$(curl -fsSI --retry 3 --max-time 60 -o /dev/null -w '%{redirect_url}' "$releases/latest/download/$zip")"
        tag="''${latest%/*}"
        tag="''${tag##*/}"
        case "$tag" in
          "" | *[!0-9A-Za-z._-]*) echo "GitHub gave no release name: '$latest'" >&2; exit 1 ;;
        esac

        echo "Downloading YARA Forge core, release $tag"
        curl -fsSL --proto '=https' --retry 3 --max-time 900 -o "$new/$zip" "$releases/download/$tag/$zip"
        unzip -p "$new/$zip" packages/core/yara-rules-core.yar > "$new/core.yar"
        # Refuses an incomplete set. Nothing old was touched until here.
        ${spine}/bin/spine yara-build --lib ${library} --source "$new/core.yar" --out "$new/rules.yarc"

        mv -f "$new/core.yar" "$STATE_DIRECTORY/core.yar"
        rm -f "$STATE_DIRECTORY"/rules-*
        mv -f "$new/rules.yarc" ${compiled}.yarc
        mv -f "$new/rules.json" ${compiled}.json
        echo "$tag" > "$STATE_DIRECTORY/release"
      '';
      serviceConfig = locked // {
        Type = "oneshot";
        User = "spine-yara";
        Group = "spine-yara";
        StateDirectory = "spine-yara";
        RestrictAddressFamilies = [ "AF_UNIX" "AF_INET" "AF_INET6" "AF_NETLINK" ];
        Nice = 19;
        IOSchedulingClass = "idle";
      };
    };
  };
}
