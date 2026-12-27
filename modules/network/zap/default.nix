# ZAP: opens sites that the network blocks by looking into the traffic, without a tunnel.
# zapret2 does the work (nfqws2 changes the first packets of a connection so that the blocker
# does not recognise the name of the site); ZAP finds out how and keeps it in a book.
#
#   ZAP FIND     blockcheck2 tries strategies on one site, ZAP keeps 3 to 7 of them
#   zap.service  ZAP ON / OFF. Never starts by itself: off after every boot
#   the book     /var/lib/zap/book, not in git
#
# It hides nothing (real address), and it changes nothing in SKIN: what SKIN holds stays held.
# See README.md.
{ config, lib, pkgs, ... }:

let
  zap = pkgs.callPackage ./package.nix { };
in
{
  options.programs.zap.enable = lib.mkEnableOption "ZAP, zapret2 strategies for single sites";

  config = lib.mkIf config.programs.zap.enable {
    environment.systemPackages = [ zap ];

    systemd.tmpfiles.rules = [ "d /var/lib/zap 0755 root root -" ];

    # nfqws2 with the book. It runs without root: only the firewall and raw packets are open to
    # it (the same limits as services.zapret2 of nixpkgs, and a few more).
    systemd.services.zap = {
      description = "ZAP: nfqws2 with the strategies of the book";
      # Not wanted by anything: only ZAP ON starts it.
      after = [ "network.target" "skin-watch.service" ];
      unitConfig.ConditionPathExists = "/var/lib/zap/book";
      startLimitIntervalSec = 60;
      startLimitBurst = 5;
      serviceConfig = {
        # nfqws2 says when it is ready; ZAP RUN loads the firewall and becomes nfqws2.
        Type = "notify";
        NotifyAccess = "main";
        ExecStart = "${zap}/bin/ZAP RUN";
        # Also after a crash. Until then the packets pass unchanged ("bypass" in run.rs).
        ExecStopPost = "${zap}/bin/ZAP CLEAR";
        Restart = "on-failure";
        RestartSec = 2;
        DynamicUser = true;
        AmbientCapabilities = [ "CAP_NET_ADMIN" "CAP_NET_RAW" ];
        CapabilityBoundingSet = [ "CAP_NET_ADMIN" "CAP_NET_RAW" ];
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        RestrictAddressFamilies = [ "AF_NETLINK" "AF_UNIX" "AF_INET" "AF_INET6" ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = "@system-service";
        # MemoryDenyWriteExecute is missing on purpose: LuaJIT makes machine code.
      };
    };
  };
}
