{ lib
, rustPlatform
, makeWrapper
, iproute2
, nftables
, networkmanager
, systemd
, wireguard-tools
, libnotify
, warp
}:

rustPlatform.buildRustPackage {
  pname = "skin";
  version = "0.3.2";

  src = ./source;
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # Commands it calls:
  #   ip                      routes, rules for WARP, permanent MAC (iproute2)
  #   nft                     the table "inet skin" (nftables)
  #   nmcli                   connection, SSID, MAC for one session, end of a VPN (networkmanager)
  #   systemctl, resolvectl   dnscrypt-proxy on/off, DNS of the network (systemd)
  #   systemd-run             SKIN RUN, SKIN LOGIN (systemd)
  #   wg, nmcli -g vpn.data   where a VPN on the exception list connects to
  #   warp-cli                TUNNEL (the WARP package of the system, warp.nix)
  #   notify-send             notifications (libnotify)
  # sudo and firefox (SKIN LIVE, SKIN LOGIN) are those of the user.
  # The command is "SKIN"; the link makes "skin" work too.
  postInstall = ''
    wrapProgram $out/bin/SKIN \
      --prefix PATH : ${lib.makeBinPath [ iproute2 nftables networkmanager systemd wireguard-tools libnotify warp ]}
    ln -s SKIN $out/bin/skin
  '';

  meta = with lib; {
    description = "SKIN-0.3.2: network membrane for THORNS (SEAL, SEVER, ROT per layer)";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "SKIN";
  };
}
