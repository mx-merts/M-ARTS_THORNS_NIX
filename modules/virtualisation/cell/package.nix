{ lib
, rustPlatform
, makeWrapper
, coreutils
, gnutar
}:

rustPlatform.buildRustPackage {
  pname = "cell";
  version = "0.1.1";

  src = ./source;
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # podman BILINCLI OLARAK sarilmiyor: sistemdeki podman (NixOS modulunun
  # krun/pasta yardimcilariyla kurdugu) kullanilmali. stty (menuler) ve tar
  # ("podman unshare tar": imaji hucre klasorune acar) buradan gelir.
  postInstall = ''
    wrapProgram $out/bin/CELL --prefix PATH : ${lib.makeBinPath [ coreutils gnutar ]}
    ln -s CELL $out/bin/cell
  '';

  meta = with lib; {
    description = "CELL-0.1.1: isolated cells for THORNS (rootless podman, BARE/WALL membranes, channels)";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "CELL";
  };
}
