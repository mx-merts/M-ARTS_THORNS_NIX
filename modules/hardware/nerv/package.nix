{ lib
, rustPlatform
, makeWrapper
, kmod
, coreutils
, bluez
, networkmanager
, udisks
, libnotify
, hwdata
}:

rustPlatform.buildRustPackage {
  pname = "nerv";
  version = "0.0.5";

  src = ./source;
  cargoLock.lockFile = ./source/Cargo.lock;

  nativeBuildInputs = [ makeWrapper ];

  # Commands called at run time:
  #   modprobe       find a driver (-R), blacklist (-c), load (-b)
  #   date           time of the boot scan
  #   bluetoothctl   is Bluetooth on / switch it on or off
  #   nmcli          which connection Wi-Fi / Ethernet uses
  #   udisksctl      safe removal of a USB disk (DISABLE)
  #   notify-send    login notifications
  # NERV_HWDATA: pci.ids and usb.ids (names of the parts) are read from there.
  # The command is "NERV"; a link makes the lower-case "nerv" work as well.
  postInstall = ''
    wrapProgram $out/bin/NERV \
      --prefix PATH : ${lib.makeBinPath [ kmod coreutils bluez networkmanager udisks libnotify ]} \
      --set NERV_HWDATA ${hwdata}/share/hwdata
    ln -s NERV $out/bin/nerv
  '';

  meta = with lib; {
    description = "NERV-0.0.5: hardware nervous system for THORNS (scan, report, bind, control)";
    homepage = "https://github.com/mx-merts/M-ARTS_THORNS_NIX";
    license = licenses.cc-by-nc-sa-40;
    mainProgram = "NERV";
  };
}
