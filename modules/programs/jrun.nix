{ config, lib, pkgs, ... }:
let
  gtkSchemaPaths = [
    "${pkgs.gsettings-desktop-schemas}/share/gsettings-schemas/${pkgs.gsettings-desktop-schemas.name}"
    "${pkgs.gtk3}/share/gsettings-schemas/${pkgs.gtk3.name}"
  ];
  shield = import ./run-shield.nix;

  jrun = pkgs.writeShellApplication {
    name = "JRUN";
    runtimeInputs = [ pkgs.steam-run pkgs.jdk21 pkgs.coreutils pkgs.bubblewrap ];
    text = shield + ''
      FULL=0
      if [ "''${1:-}" = "--full" ]; then
        FULL=1
        shift
      fi
      if [ $# -lt 1 ]; then
        echo "usage: JRUN [--full] <file.jar> [args...]" >&2
        echo "  default: shielded (no access to your home, see run-shield.nix)" >&2
        echo "  --full : old behaviour, whole home visible (trusted files only)" >&2
        exit 1
      fi

      JAR="$1"
      shift

      case "$JAR" in
        /*) ;;
        *) JAR="$(realpath "$JAR")" ;;
      esac

      if [ ! -f "$JAR" ]; then
        echo "JRUN: not a file: $JAR" >&2
        exit 1
      fi

      export XDG_DATA_DIRS="${lib.concatStringsSep ":" gtkSchemaPaths}:''${XDG_DATA_DIRS:-}"

      cd /tmp
      NAME="$(basename "$JAR" .jar)"
      shield_exec "$NAME" "$(dirname "$JAR")" steam-run java -jar "$JAR" "$@"
    '';
  };
in
{
  environment.systemPackages = [ jrun ];

  environment.sessionVariables.XDG_DATA_DIRS = gtkSchemaPaths;
}
