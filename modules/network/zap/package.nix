{ lib
, rustPlatform
, makeWrapper
, zapret2
, nftables
, systemd
, curl
, host
, util-linux
, procps
, coreutils
, gnugrep
, gnused
, gawk
}:

rustPlatform.buildRustPackage {
  pname = "zap";
  version = "0.1.0";

  src = ./source;
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # Commands it calls:
  #   nfqws2, blockcheck2   the work itself, the search (zapret2)
  #   nft                   the table "ip zap" (nftables)
  #   systemctl             zap.service (systemd)
  #   curl                  does the site open?
  # The others are for blockcheck2, a shell script that takes them from the PATH: host (it
  # does not start without it), hexdump (util-linux), pidof (procps), awk, sed, grep.
  # ZAP_ZAPRET2: the Lua files of zapret2 are read from there.
  # The command is "ZAP"; the link makes "zap" work too.
  postInstall = ''
    wrapProgram $out/bin/ZAP \
      --prefix PATH : ${lib.makeBinPath [ zapret2 nftables systemd curl host util-linux procps coreutils gnugrep gnused gawk ]} \
      --set ZAP_ZAPRET2 ${zapret2}/share/zapret2
    ln -s ZAP $out/bin/zap
  '';

  meta = with lib; {
    description = "ZAP-0.1.0: finds and runs zapret2 strategies for THORNS";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "ZAP";
  };
}
