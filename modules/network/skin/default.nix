# SKIN: the network membrane of THORNS. Five layers, each in one of three modes:
#   SEAL   closed (every boot starts here)
#   SEVER  closed, except what is on the exception list
#   ROT    open, the last resort; all layers together seal themselves after 30 min
# Layers: DNS, TUNNEL (TUN), KILLSWITCH (KS), LAN, IDENTITY (ID).
#
#   skin-watch    (root) keeps the rules in line with the state, moves WARP for the
#                 exceptions, keeps a way for it (ip rule 733, 734, 7734), watches the tunnel and DNS, writes /run/skin
#   skin-notify   (user) turns what happened into notifications
#   SKIN          state and commands (README.md)
{ config, lib, pkgs, ... }:

let
  cfg = config.programs.skin;
  skin = pkgs.callPackage ./package.nix {
    warp = config.services.cloudflare-warp.package;
  };
  list = lib.types.listOf lib.types.str;
  lines = key: lib.concatMapStrings (v: "${key}=${v}\n");
in
{
  options.programs.skin = {
    enable = lib.mkEnableOption "SKIN, the THORNS network membrane";

    knownNetworks = lib.mkOption {
      type = list;
      default = [ ];
      example = [ "Home-5G" ];
      description = ''
        SSIDs: in these networks LAN stays open (printer, phone).
        CAREFUL: a home SSID written here goes to git, and Wi-Fi maps (WiGLE) are
        enough to find the house with it. Better: `sudo SKIN TRUST`, which keeps
        the list on this machine only (/var/lib/skin/known).
      '';
    };

    exceptions = lib.mkOption {
      type = list;
      default = [ "interface proton0" "app proton.vpn.app.gtk" ];
      example = [ "interface wg0" "address 192.168.1.40" "address 203.0.113.7 udp 51820" "service x.service" "app org.example.vpn" ];
      description = ''
        What may pass in SEVER, one per line, written like after `SKIN EXCEPT ADD`.
        For more on this machine only: `sudo SKIN EXCEPT ADD ...` (no rebuild).
      '';
    };

    # Addresses that belong to others. When they change, only these lines change.
    tunnel = {
      interface = lib.mkOption {
        type = lib.types.str;
        default = "CloudflareWARP";
        description = "The interface of WARP.";
      };
      servers = lib.mkOption {
        type = list;
        # developers.cloudflare.com, "Cloudflare One Client with firewall": orchestration
        # API, consumer WARP (192), Zero Trust WireGuard (193) and MASQUE (197,
        # connectivity checks included), consumer MASQUE (198) and their IPv6 ranges.
        default = [
          "162.159.137.105" "162.159.138.105"
          "162.159.192.0/24" "162.159.193.0/24" "162.159.197.0/24" "162.159.198.0/24"
          "2606:4700:7::a29f:8969" "2606:4700:7::a29f:8a69"
          "2606:4700:d0::/48" "2606:4700:d1::/48"
          "2606:4700:100::/48" "2606:4700:102::/48" "2606:4700:103::/48"
        ];
        description = "Where WARP itself connects to.";
      };
      checks = lib.mkOption {
        type = list;
        # WARP's own connectivity / captive-portal checks: plain HTTP from warp-svc (root),
        # before and while it connects. Held by the kill switch, WARP sometimes gave up at
        # boot with "Status update: Unable" (kernel log, 22 Nov 2026: skin-ks UID=0
        # DPT=80). Only port 80 to exactly these hosts: they sit in Cloudflare ranges that
        # also serve websites, so the whole range is not opened.
        default = [ "162.159.137.65" "104.24.0.1" "172.64.1.0" ];
        description = "IPv4 addresses that WARP asks over HTTP whether the internet is there.";
      };
    };

    dnsServers = lib.mkOption {
      type = list;
      # The resolvers of dns.nix (cloudflare-security DoH, Quad9 DNSCrypt) and the
      # bootstrap resolver of dnscrypt-proxy. Already encrypted: they may go out while the
      # tunnel is down, so WARP itself can resolve names.
      default = [
        "1.1.1.2" "1.0.0.2" "9.9.9.9" "149.112.112.9" "149.112.112.112" "9.9.9.11"
        "2606:4700:4700::1112" "2606:4700:4700::1002"
      ];
      description = "The encrypted DNS servers (single addresses).";
    };
  };

  config = lib.mkIf cfg.enable {
    # nftables: for the way out in an emergency, "sudo nft delete table inet skin" (README)
    environment.systemPackages = [ skin pkgs.nftables ];

    environment.etc."skin/skin.conf".text =
      "tunnel=${cfg.tunnel.interface}\n"
      + lines "warp" cfg.tunnel.servers
      + lines "warpcheck" cfg.tunnel.checks
      + lines "dns" cfg.dnsServers
      + lines "except" cfg.exceptions
      + lines "known" cfg.knownNetworks;

    # The root watcher. It loads the rules BEFORE the network comes up (Before=network-pre:
    # NetworkManager waits for it, and Type=notify says when it is ready), so the KILLSWITCH
    # is there from the first packet. The rules are NOT removed when the service stops: it
    # stays closed even if the watcher crashes (way out in an emergency: README).
    systemd.services.skin-watch = {
      description = "SKIN network membrane watcher";
      wantedBy = [ "multi-user.target" ];
      before = [ "network-pre.target" ];
      wants = [ "network-pre.target" ];
      after = [ "systemd-udev-trigger.service" "systemd-modules-load.service" ];
      restartTriggers = [ config.environment.etc."skin/skin.conf".source ];
      serviceConfig = {
        Type = "notify";
        NotifyAccess = "main";
        # Wi-Fi / Ethernet cards have to show up in sysfs (10 s at most);
        # a card that comes later is held as well, and found when it appears.
        ExecStartPre = "-${pkgs.systemd}/bin/udevadm settle --timeout=10";
        ExecStart = "${skin}/bin/SKIN WATCH";
        Restart = "always";
        RestartSec = 2;
        # /run/skin: tmpfs, every boot starts in SEAL.
        # A rebuild restarts the watcher, but the state stays (Preserve).
        RuntimeDirectory = "skin";
        RuntimeDirectoryMode = "0755";
        RuntimeDirectoryPreserve = "yes";
        # /var/lib/skin: known networks, exceptions, log (kept, not in git)
        StateDirectory = "skin";
        StateDirectoryMode = "0755";
      };
    };

    # Notifications for the user: a channel of its own, independent of NERV / SPINE.
    systemd.user.services.skin-notify = {
      description = "SKIN notifications";
      wantedBy = [ "graphical-session.target" ];
      partOf = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      serviceConfig = {
        ExecStart = "${skin}/bin/SKIN NOTIFY";
        Restart = "on-failure";
        RestartSec = 5;
      };
    };
  };
}
