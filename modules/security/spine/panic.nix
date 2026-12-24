# PANIC (panic.rs): holds the whole computer where it is, until SPINE HOLD.
#
# The service does the holding, this script the opening, and nothing else does.
# systemd (PID 1) runs it whenever the service ends, no matter why: SPINE HOLD, a
# crash, kill -9, or no sign of life for a minute (watchdog). It needs nothing of
# SPINE: only the lists in /run/spine/panic. By hand: sudo spine-panic-open
{ config, lib, pkgs, ... }:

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

    # By hand while it is still on: end the service first, or it goes on holding.
    # (systemd sets SERVICE_RESULT, and then the service has ended already.)
    if [ -z "$SERVICE_RESULT" ] && systemctl --quiet is-active spine-panic.service; then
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
  options.programs.spine.panic.enable =
    lib.mkEnableOption "PANIC, which holds the whole computer until SPINE HOLD" // { default = true; };

  config = lib.mkIf (cfg.enable && cfg.panic.enable) {
    environment.systemPackages = [ open ];

    systemd.services.spine-panic = {
      description = "SPINE PANIC: everything is held where it is";
      # Only `sudo SPINE PANIC` starts it. A rebuild leaves it alone.
      restartIfChanged = false;
      path = [ pkgs.nftables config.nix.package.out config.systemd.package ];
      environment.NIX_REMOTE = "daemon";
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        ExecStart = "${spine}/bin/spine panic-worker";
        ExecStopPost = "${open}/bin/spine-panic-open";
        TimeoutStartSec = 60;
        TimeoutStopSec = 60;
        WatchdogSec = 60;
        WatchdogSignal = "SIGKILL";
        Restart = "no";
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
        ProtectControlGroups = true;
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
  };
}
