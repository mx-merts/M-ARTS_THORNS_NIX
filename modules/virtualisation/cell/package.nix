{ lib
, rustPlatform
, makeWrapper
, coreutils
, gnutar
, zstd
, util-linux
}:

rustPlatform.buildRustPackage {
  pname = "cell";
  version = "0.3.2";

  src = ./source;
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # podman BILINCLI OLARAK sarilmiyor: sistemdeki podman (NixOS modulunun
  # krun/pasta yardimcilariyla kurdugu) kullanilmali. stty (menuler), cp,
  # tar + zstd ("podman unshare tar": imaji acar, SNAP/RESET arsivleri)
  # buradan gelir; stdbuf + kill (coreutils) ve setpriv (util-linux)
  # AUD/MIC icin pw-container'i yonetir. pw-container sistemdeki
  # PipeWire'dan gelir (surum uyumu).
  postInstall = ''
    wrapProgram $out/bin/CELL --prefix PATH : ${lib.makeBinPath [ coreutils gnutar zstd util-linux ]}
    ln -s CELL $out/bin/cell
  '';

  meta = with lib; {
    description = "CELL-0.3.2: isolated cells for THORNS (rootless podman, BARE/WALL membranes, channels)";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "CELL";
  };
}
