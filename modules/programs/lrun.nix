{ config, lib, pkgs, ... }:
let
  gtkSchemaPaths = [
    "${pkgs.gsettings-desktop-schemas}/share/gsettings-schemas/${pkgs.gsettings-desktop-schemas.name}"
    "${pkgs.gtk3}/share/gsettings-schemas/${pkgs.gtk3.name}"
  ];
  shield = import ./run-shield.nix;

  lrun = pkgs.writeShellApplication {
    name = "LRUN";
    runtimeInputs = [ pkgs.steam-run pkgs.coreutils pkgs.bubblewrap ];
    text = shield + ''
      FULL=0
      if [ "''${1:-}" = "--full" ]; then
        FULL=1
        shift
      fi
      if [ $# -lt 1 ]; then
        echo "usage: LRUN [--full] <binary> [args...]" >&2
        echo "  default: shielded (no access to your home, see run-shield.nix)" >&2
        echo "  --full : old behaviour, whole home visible (trusted files only)" >&2
        exit 1
      fi

      BIN="$1"
      shift

      # Göreli yolu mutlak yola çevir
      case "$BIN" in
        /*) ;;
        *) BIN="$(realpath "$BIN")" ;;
      esac

      if [ ! -f "$BIN" ]; then
        echo "LRUN: not a file: $BIN" >&2
        exit 1
      fi

      # Sadece program calistirilir: ELF (AppImage dahil) ya da "#!" betigi.
      # Eskiden her dosyaya once chmod +x yapiliyordu: yanlis yol verilince
      # (1 Aralik 2026, bos komut ikamesi -> LRUN ~/.zshrc) .zshrc 755 oldu.
      MAGIC=""
      IFS= read -r -n 4 MAGIC < "$BIN" || true
      case "$MAGIC" in
        $'\x7f'ELF*|'#!'*) chmod +x "$BIN" 2>/dev/null || true ;;
        *)
          echo "LRUN: not a program (no ELF or #! header): $BIN" >&2
          exit 1
          ;;
      esac

      # GTK şemaları + mevcut XDG_DATA_DIRS
      export XDG_DATA_DIRS="${lib.concatStringsSep ":" gtkSchemaPaths}:''${XDG_DATA_DIRS:-}"

      NAME="$(basename "$BIN")"
      NAME="''${NAME%.*}"
      DIR="$(dirname "$BIN")"
      cd /tmp

      # AppImage ise extract-and-run kullan (FUSE olmadan çalışır)
      case "$BIN" in
        *.AppImage|*.appimage)
          shield_exec "$NAME" "$DIR" steam-run "$BIN" --appimage-extract-and-run "$@"
          ;;
        *)
          shield_exec "$NAME" "$DIR" steam-run "$BIN" "$@"
          ;;
      esac
    '';
  };
in
{
  environment.systemPackages = [ lrun ];
}
