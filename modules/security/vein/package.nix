{ lib
, rustPlatform
, makeWrapper
, systemd
, libnotify
, pipewire
, nix
}:

rustPlatform.buildRustPackage {
  pname = "vein";
  version = "0.1.1";

  # The reading of files and the witnesses are SPINE's library.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ./source/Cargo.toml
      ./source/Cargo.lock
      ./source/src
      ../spine/source
    ];
  };
  sourceRoot = "source/vein/source";
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # The unit tests (cargo test, 7 of them) were run during development, like
  # those of SPINE.
  doCheck = false;

  # systemctl and busctl, notify-send, pw-play (the sound), nix-store (packages).
  postInstall = ''
    wrapProgram $out/bin/vein \
      --prefix PATH : ${lib.makeBinPath [ systemd libnotify pipewire nix ]}
    ln -s vein $out/bin/VEIN
  '';

  meta = with lib; {
    description = "VEIN: fast virus scanner with a screen, started by hand";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "vein";
  };
}
