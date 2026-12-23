{ config, lib, pkgs, ... }:
let
  cfg = config.hardware.excaliburRgb;
  inherit (lib) mkIf mkEnableOption mkOption types;
in
{
  # PURPOSE: applies the Casper Excalibur keyboard lighting at every boot and
  # after every resume. Needs the excalibur-wmi driver. Without the driver
  # (another computer) it does nothing.
  #
  # NOTE: the driver cannot read the brightness back from the firmware and
  # assumes 0, so the order is always: brightness, then colour, then effect.

  options.hardware.excaliburRgb = {
    enable = mkEnableOption "Casper Excalibur keyboard lighting";

    mode = mkOption {
      type = types.enum [ "off" "static" "blink" "fade" "heartbeat" "wave" "random" "rainbow" ];
      default = "rainbow";
      description = "Keyboard effect.";
    };

    color = mkOption {
      type = types.strMatching "[0-9A-Fa-f]{6}";
      default = "FFFFFF";
      description = "Colour as RRGGBB hex, without #. No effect with rainbow and random.";
    };

    brightness = mkOption {
      type = types.ints.between 0 2;
      default = 2;
      description = "0 = off, 1 = half, 2 = full.";
    };
  };

  config = mkIf cfg.enable {
    systemd.services.excalibur-rgb = {
      description = "Apply the Casper Excalibur keyboard lighting";
      wantedBy = [ "multi-user.target" "post-resume.target" ];
      after = [ "systemd-modules-load.service" "post-resume.target" ];
      serviceConfig.Type = "oneshot";
      path = [ pkgs.coreutils ];
      script = ''
        base=/sys/class/leds/excalibur::kbd_backlight

        # Wait up to 10 s until the driver has created its LED devices
        for _ in $(seq 50); do
          [ -e "$base-left/brightness" ] && break
          sleep 0.2
        done
        if [ ! -e "$base-left/brightness" ]; then
          echo "no excalibur LED device, nothing to do"
          exit 0
        fi

        # The driver's scale has changed once (0-2, since 23 Dec 2026 0-255):
        # ask for its maximum instead of writing a fixed number.
        for z in left corners; do
          max=$(cat "$base-$z/max_brightness")
          echo $(( ${toString cfg.brightness} * max / 2 )) > "$base-$z/brightness"
        done
        for z in left middle right corners; do
          echo ${cfg.color} > "$base-$z/color"
          echo ${cfg.mode}  > "$base-$z/mode"
        done
      '';
    };
  };
}
