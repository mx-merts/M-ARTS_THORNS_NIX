# ZAP: gets through a network that blocks by looking into the traffic. Two ways:
#   WARP    the tunnel itself is brought through. SKIN stays in SEAL, everything is hidden like
#           always, Firefox works
#   sites   whatever is blocked, without a tunnel and with the real address: the sites of the
#           book, and what ZAP finds blocked while it is on. ZAP takes SKIN to SEVER for that and
#           back to SEAL afterwards
# zapret2 does the work (nfqws2 changes the first packets of a connection so that the blocker
# does not recognise it); ZAP finds out how and keeps it in a book.
#
#   ZAP FIND     tries strategies on WARP or on one site, keeps up to 7 of them
#   zap.service  ZAP ON / OFF. Never starts by itself: off after every boot
#   zap-back     at boot: if ZAP was on for WARP, WARP gets its own settings back
#   the book     /var/lib/zap/book, not in git
#   learned      /var/lib/zap/learned, the names it has found out by itself, not in git either
#
# See README.md.
{ config, lib, pkgs, ... }:

let
  zap = pkgs.callPackage ./package.nix {
    warp = config.services.cloudflare-warp.package;
  };
in
{
  options.programs.zap.enable = lib.mkEnableOption "ZAP, zapret2 strategies for WARP and single sites";

  config = lib.mkIf config.programs.zap.enable {
    environment.systemPackages = [ zap ];

    # The one file that the service may write into. It has a group of its own, because the
    # service has no fixed user. The group must not be called "zap": that is the name systemd
    # takes for the user of the service.
    users.groups.zap-learned = { };
    systemd.tmpfiles.rules = [
      "d /var/lib/zap 0755 root root -"
      "f /var/lib/zap/learned 0664 root zap-learned -"
    ];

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
        SupplementaryGroups = [ "zap-learned" ];
        # "-": without the file it starts as well, and learns nothing.
        ReadWritePaths = [ "-/var/lib/zap/learned" ];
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

    # WARP keeps its settings over a restart, ZAP does not stay on. Without this WARP would only
    # speak TCP after a restart, and alone it does not get through where ZAP was needed.
    systemd.services.zap-back = {
      description = "ZAP: gives WARP its own settings back";
      wantedBy = [ "multi-user.target" ];
      wants = [ "cloudflare-warp.service" ];
      after = [ "cloudflare-warp.service" ];
      before = [ "warp-autoconnect.service" ];
      # Written by ZAP before it touches the first setting, gone when all are back.
      unitConfig.ConditionPathExists = "/var/lib/zap/loan";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = "${zap}/bin/ZAP BACK";
        TimeoutStartSec = 90;
      };
    };
  };
}
