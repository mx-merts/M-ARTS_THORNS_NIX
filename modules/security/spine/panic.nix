# PANIC (panic.rs): holds the whole computer where it is, until SPINE HOLD.
#
# The service does the holding, this script the opening, and nothing else does. (A
# program that was read and is clean goes on earlier; spine-panic-scan in default.nix
# reads.) It needs nothing of SPINE, only the lists in /run/spine/panic. By hand:
# sudo spine-panic-open
#
# /var/lib/spine/panic-on says that PANIC is wanted; only SPINE HOLD (or this script
# by hand) removes it. While it is there nothing opens: not after a crash, kill -9
# or a hang (the kernel goes on holding, systemd starts the service again), and not
# after a restart of the computer (the service is there before the network).
#
# No way in any more? Ctrl+Alt+F3, log in, sudo SPINE HOLD. If even that fails: in
# GRUB press e, add spine.hold to the end of the line that starts with "linux", F10.
{ config, lib, pkgs, utils, ... }:

let
  cfg = config.programs.spine;
  spine = pkgs.callPackage ./package.nix { };

  # What hide_windows (panic.rs) has minimised, and nothing else, has this mark.
  showWindows = pkgs.writeText "spine-show-windows.js" ''
    for (const w of workspace.windowList()) {
      if (w.normalWindow && w.minimized && w.skipSwitcher) {
        w.skipSwitcher = false;
        w.minimized = false;
      }
    }
  '';

  # Every step stands for itself: if one fails, the next ones still run.
  open = pkgs.writeShellScriptBin "spine-panic-open" ''
    PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.nftables pkgs.util-linux config.systemd.package ]}
    dir=/run/spine/panic
    wanted=/var/lib/spine/panic-on

    # systemd sets SERVICE_RESULT: the service has just ended. Still wanted? Then
    # it was a crash or somebody who wants out: everything stays as it is.
    if [ -n "$SERVICE_RESULT" ] && [ -e "$wanted" ]; then
      [ -d "$dir" ] && echo "$SERVICE_RESULT, $EXIT_CODE $EXIT_STATUS" >> "$dir/ended"
      exit 0
    fi
    # By hand: the service has to go first, or it goes on holding.
    if [ -z "$SERVICE_RESULT" ]; then
      rm -f "$wanted"
      systemctl stop spine-panic.service || systemctl kill --signal=KILL spine-panic.service
    fi

    # 1. The programs, if they are still the same ones: field 22 of stat is the
    #    time a process was started. The name in it can contain anything.
    if [ -r "$dir/stopped" ]; then
      while read -r pid start _; do
        stat=""
        read -r -d "" stat < "/proc/$pid/stat"
        [ -n "$stat" ] || continue
        read -r -a field <<< "''${stat##*) }"
        [ "''${field[19]}" = "$start" ] && kill -CONT "$pid"
      done < "$dir/stopped" 2> /dev/null
    fi

    # Whole groups (cgroups) that were frozen at once.
    if [ -r "$dir/groups" ]; then
      while read -r group; do
        case "$group" in
          /user.slice/*)
            # As its owner: the service may not write to files of others.
            file="/sys/fs/cgroup$group/cgroup.freeze"
            owner="$(stat -c %u "$file")"
            echo 0 | setpriv --reuid "$owner" --regid "$owner" --clear-groups tee "$file" > /dev/null
            ;;
        esac
      done < "$dir/groups"
    fi

    # 2. The internet.
    timeout 10 nft delete table inet spine_panic 2> /dev/null

    # 3. USB: "<file of the kernel> <what was in it>", the last one first.
    if [ -r "$dir/usb" ]; then
      tac "$dir/usb" | while read -r file value; do
        case "$file" in
          /sys/*/authorized | /sys/*/authorized_default) [ -e "$file" ] && echo "$value" > "$file" ;;
        esac
      done
    fi

    # 4. Bluetooth.
    if [ -r "$dir/bluetooth" ]; then
      while read -r hci; do
        timeout 5 busctl --auto-start=no set-property org.bluez "/org/bluez/$hci" org.bluez.Adapter1 Pairable b true
      done < "$dir/bluetooth"
    fi

    # 5. The windows (KDE). The lists go away before that: from here on it is over.
    users="$(cat "$dir/users" 2> /dev/null)"
    rm -rf "$dir"
    while read -r uid gid; do
      [ -n "$gid" ] || continue
      kwin() {
        timeout 5 setpriv --reuid "$uid" --regid "$gid" --clear-groups env -u DBUS_SESSION_BUS_ADDRESS \
          XDG_RUNTIME_DIR="/run/user/$uid" busctl --user --timeout=3 --auto-start=no call org.kde.KWin "$@"
      }
      kwin /Scripting org.kde.kwin.Scripting unloadScript s spine-panic-open > /dev/null
      id="$(kwin /Scripting org.kde.kwin.Scripting loadScript ss ${showWindows} spine-panic-open)"
      [ -n "$id" ] && kwin "/Scripting/Script''${id#i }" org.kde.kwin.Script run
      kwin /Scripting org.kde.kwin.Scripting unloadScript s spine-panic-open > /dev/null
    done <<< "$users"
    exit 0
  '';
in
{
  options.programs.spine.panic = {
    enable = lib.mkEnableOption "PANIC, which holds the whole computer until SPINE HOLD" // { default = true; };

    first = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "firefox" ];
      description = ''
        Programs that are read before all others, so that they open first. After
        them whoever has the least to read is next.
      '';
    };

    wait = lib.mkOption {
      type = lib.types.ints.positive;
      default = 10;
      description = ''
        Minutes a question of PANIC waits for an answer. After that the files it is
        about go into quarantine. Nothing is deleted.
      '';
    };

    terminal = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      # No --title: the screen changes it when there is a question.
      default = [ "${pkgs.kitty}/bin/kitty" ];
      defaultText = lib.literalExpression ''[ "''${pkgs.kitty}/bin/kitty" ]'';
      description = ''
        Opens by itself after the login while PANIC is on, and when PANIC has a
        question while its screen is closed. The command to run is put behind it.
      '';
    };
  };

  config = lib.mkIf (cfg.enable && cfg.panic.enable) {
    environment.systemPackages = [ open ];

    systemd.services.spine-panic = {
      description = "SPINE PANIC: everything is held where it is";
      # `sudo SPINE PANIC` starts it, or the boot if PANIC was on before. A rebuild
      # leaves it alone.
      restartIfChanged = false;
      wantedBy = [ "multi-user.target" ];
      # The network waits until everything is held.
      before = [ "network-pre.target" ];
      wants = [ "network-pre.target" ];
      after = [ "systemd-udev-trigger.service" ];
      unitConfig.ConditionPathExists = "/var/lib/spine/panic-on";
      # Never give up: whoever crashes it ten times must not be rid of it.
      startLimitIntervalSec = 0;
      path = [ pkgs.nftables config.nix.package.out config.systemd.package ];
      environment.NIX_REMOTE = "daemon";
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        # At boot: mouse, keyboard and Bluetooth have to be there before new
        # devices are refused.
        ExecStartPre = "-${config.systemd.package}/bin/udevadm settle --timeout=10";
        ExecStart = "${spine}/bin/spine panic-worker";
        ExecStopPost = "${open}/bin/spine-panic-open";
        TimeoutStartSec = 60;
        TimeoutStopSec = 60;
        WatchdogSec = 20;
        WatchdogSignal = "SIGKILL";
        Restart = "always";
        RestartSec = 1;
        OOMScoreAdjust = -900;
        # Shared with spine-gate; the files have to survive the end of the service.
        RuntimeDirectory = "spine";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ReadWritePaths = [ "/var/lib/spine" ];
        # Read-only is enough to talk to the desktop (/run/user).
        ProtectHome = "read-only";
        PrivateTmp = true;
        ProtectKernelModules = true;
        # NOT ProtectControlGroups: it freezes the group of a program that copies
        # itself all the time to get away (panic.rs, may_freeze_group).
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" "AF_NETLINK" ];
        # KILL: stop and wake programs. NET_ADMIN: the firewall. SYS_PTRACE and
        # DAC_READ_SEARCH: which program holds which connection. SETUID, SETGID:
        # ask the user's desktop to minimise windows. CHOWN, FOWNER: the report
        # and the log stay readable by wheel.
        CapabilityBoundingSet = [
          "CAP_KILL" "CAP_NET_ADMIN" "CAP_SYS_PTRACE" "CAP_DAC_READ_SEARCH" "CAP_SETUID" "CAP_SETGID" "CAP_CHOWN" "CAP_FOWNER"
        ];
      };
    };

    # Every new program is stopped before its first step, and spine-panic decides
    # (catch.rs). While it thinks nothing can be started, so it does nothing else, and
    # if it hangs it is ended: then PANIC looks for new programs once a second.
    systemd.services.spine-panic-catch = {
      description = "SPINE PANIC stops new programs before their first step";
      wantedBy = [ "spine-panic.service" ];
      after = [ "spine-panic.service" ];
      # At boot: before anybody can log in.
      before = [ "display-manager.service" ];
      unitConfig.ConditionPathExists = "/var/lib/spine/panic-on";
      restartIfChanged = false;
      startLimitIntervalSec = 0;
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        ExecStart = "${spine}/bin/spine panic-catch";
        # When PANIC is over it ends by itself.
        Restart = "on-failure";
        RestartSec = 1;
        TimeoutStartSec = 15;
        WatchdogSec = 10;
        WatchdogSignal = "SIGKILL";
        OOMScoreAdjust = -900;
        # One open file for every program that starts at this moment.
        LimitNOFILE = 65536;
        RuntimeDirectory = "spine";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        RestrictAddressFamilies = [ "AF_UNIX" ];
        # SYS_ADMIN: ask the kernel (fanotify). KILL: stop. SYS_PTRACE and
        # DAC_READ_SEARCH: who is that, and who has started it?
        CapabilityBoundingSet = [ "CAP_SYS_ADMIN" "CAP_KILL" "CAP_SYS_PTRACE" "CAP_DAC_READ_SEARCH" ];
      };
    };

    # The way out when nothing else works: spine.hold on the kernel's command line.
    systemd.services.spine-panic-rescue = {
      description = "SPINE starts with HOLD (spine.hold)";
      wantedBy = [ "multi-user.target" ];
      before = [ "spine-panic.service" "spine-gate.service" ];
      unitConfig.ConditionKernelCommandLine = "spine.hold";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${pkgs.coreutils}/bin/rm -f /var/lib/spine/panic-on /var/lib/spine/mode";
      };
    };

    # PANIC was on when the computer went down: the first thing on the screen after
    # the login is a terminal that shows it.
    systemd.user.services.spine-panic-screen = {
      description = "SPINE shows that PANIC is still on";
      wantedBy = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      unitConfig.ConditionPathExists = "/run/spine/panic/on";
      restartIfChanged = false;
      # The shell in this window needs the PATH of the login, not that of a service.
      enableDefaultPath = false;
      serviceConfig.ExecStart = utils.escapeSystemdExecArgs (cfg.panic.terminal ++ [ "${spine}/bin/spine" "panic" "live" "--stay" ]);
    };

    # PANIC has a question (panic.rs, call_the_user). The screen, if nobody has it open:
    systemd.user.services.spine-panic-question = {
      description = "SPINE PANIC has a question";
      requisite = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      unitConfig.ConditionPathExists = "/run/spine/panic/on";
      restartIfChanged = false;
      enableDefaultPath = false;
      serviceConfig.ExecStart = utils.escapeSystemdExecArgs (cfg.panic.terminal ++ [ "${spine}/bin/spine" "panic" "live" ]);
    };

    # And a sound. In session.slice: there PANIC lets it play.
    systemd.user.services.spine-panic-sound = {
      description = "SPINE PANIC has a question (sound)";
      unitConfig.ConditionPathExists = "/run/spine/panic/on";
      serviceConfig = {
        Type = "oneshot";
        Slice = "session.slice";
        TimeoutStartSec = 10;
        ExecStart = "${pkgs.pipewire}/bin/pw-play ${pkgs.sound-theme-freedesktop}/share/sounds/freedesktop/stereo/dialog-warning.oga";
      };
    };
  };
}
