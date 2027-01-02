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
, warp
, luajit
}:

rustPlatform.buildRustPackage {
  pname = "zap";
  version = "0.3.0";

  src = ./source;
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # zap.lua is tried with the "circular" of the zapret2 that will run it (source/lua_test.lua).
  nativeCheckInputs = [ luajit ];
  preCheck = ''
    export ZAP_ZAPRET2=${zapret2}/share/zapret2
  '';

  # Commands it calls:
  #   nfqws2, blockcheck2   the work itself, the search (zapret2)
  #   nft                   the tables "ip zap" and "ip6 zap" (nftables)
  #   systemctl             zap.service (systemd)
  #   curl                  does the site open? does WARP carry something?
  #   warp-cli              WARP over TCP (the WARP package of the system, warp.nix)
  # The others are for blockcheck2, a shell script that takes them from the PATH: host (it
  # does not start without it), hexdump (util-linux), pidof (procps), awk, sed, grep.
  # ZAP_ZAPRET2: the Lua files and a decoy of zapret2 are read from there.
  # SKIN (SEAL, SEVER) is the one of the system: ZAP uses it like the user does.
  # The command is "ZAP"; the link makes "zap" work too.
  postInstall = ''
    wrapProgram $out/bin/ZAP \
      --prefix PATH : ${lib.makeBinPath [ zapret2 nftables systemd curl host util-linux procps coreutils gnugrep gnused gawk warp ]} \
      --set ZAP_ZAPRET2 ${zapret2}/share/zapret2
    ln -s ZAP $out/bin/zap
  '';

  meta = with lib; {
    description = "ZAP-0.3.0: gets WARP and single sites through a network that blocks them (zapret2)";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "ZAP";
  };
}
