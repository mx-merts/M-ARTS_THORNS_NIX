{ lib
, rustPlatform
, makeWrapper
, systemd
, libnotify
, yara-x
, curl
}:

let
  # The C library of the yara-x package; only `spine yara` loads it (engine.rs).
  yaraLibrary = "${yara-x}/lib/libyara_x_capi.so";
in

rustPlatform.buildRustPackage {
  pname = "spine";
  version = "0.6.7";

  src = ./source;
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # The unit tests (cargo test, 186 of them) were run during development. They
  # read /etc/passwd and use temp directories, which the Nix build sandbox does
  # not reliably provide, so they are not part of the package build.
  doCheck = false;

  # journalctl, systemctl (failed services), notify-send (notifications) and curl
  # (SPINE ASK).
  # SPINE = spine, written like SKIN and NERV.
  postInstall = ''
    wrapProgram $out/bin/spine \
      --prefix PATH : ${lib.makeBinPath [ systemd libnotify curl ]}
    ln -s spine $out/bin/SPINE
  '';

  # Tries the YARA library this build was given: 1000 small rules, one of which
  # matches. A yara-x update that changed something breaks the build here, not
  # the protection later.
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    for i in $(seq 1000); do
      echo "rule check_$i { meta: score = $i strings: \$a = \"spine-check-$i;\" condition: \$a }"
    done > check.yar
    echo "a spine-check-77; b" > check.txt
    $out/bin/spine yara-build --lib ${yaraLibrary} --source check.yar --out check.yarc
    answer="$($out/bin/spine yara-scan --lib ${yaraLibrary} --rules check.yarc --file check.txt)"
    echo "YARA says: $answer"
    [ "$answer" = "77 check_77" ]
    runHook postInstallCheck
  '';

  passthru = { inherit yaraLibrary yara-x; };

  meta = with lib; {
    description = "SPINE: local security event hub (reports everything, can refuse to open malware)";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "spine";
  };
}
