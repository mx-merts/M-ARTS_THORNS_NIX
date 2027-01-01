{ lib
, rustPlatform
, makeWrapper
, openssl
, fzf
, nssTools
, util-linux
, libnotify
}:

rustPlatform.buildRustPackage {
  pname = "nocer";
  version = "0.1.0";

  src = ./source;

  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # Birim testleri (cargo test, 5 tane) derlemede calisir; ag ya da root istemez.

  # Calisma aninda cagrilan komutlar:
  #   fzf          dosya secici
  #   openssl      DER -> PEM cevirme, sahibi, bitisi, parmak izi
  #   certutil     Firefox profilleri ve ~/.pki/nssdb (NSS depolari)
  #   setpriv      certutil'i sudo altinda kullanicinin kimligiyle calistirma
  #   notify-send  giriste "acik" bildirimi
  # Kutuphane olarak openssl'e baglanmaz.
  postInstall = ''
    wrapProgram $out/bin/nocer \
      --prefix PATH : ${lib.makeBinPath [ fzf openssl nssTools util-linux libnotify ]}
    ln -s nocer $out/bin/NOCER
  '';

  meta = with lib; {
    description = "NOCER-0.1.0: turns network certificates on and off without a rebuild";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "nocer";
  };
}
