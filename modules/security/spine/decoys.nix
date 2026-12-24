# Decoys of SPINE (decoy.rs): five ordinary looking files in Documents and
# Pictures that nobody has a reason to change. A program that does is most
# likely ransomware.
#   Documents   Accounts 2025.xlsx, Insurance policy.pdf, Work contract.docx
#   Pictures    Anniversary.jpg, Winter trip.png
# They are made here by a script (decoys/make.py) and contain nothing private.
{ config, lib, pkgs, utils, ... }:

let
  cfg = config.programs.spine;
  spine = pkgs.callPackage ./package.nix { };

  originals = pkgs.runCommand "spine-decoys" {
    nativeBuildInputs = [ (pkgs.python3.withPackages (p: [ p.pillow ])) ];
  } "python3 ${./decoys/make.py} $out";
in
{
  options.programs.spine.decoys = {
    enable = lib.mkEnableOption "decoy files that reveal ransomware" // { default = true; };

    documents = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/home/alice/Documents";
      description = "Folder for the decoy documents. A missing folder is not created.";
    };

    pictures = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/home/alice/Pictures";
      description = "Folder for the decoy pictures. A missing folder is not created.";
    };

    places = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      internal = true;
      readOnly = true;
      default = lib.optionals cfg.decoys.enable (
        lib.optional (cfg.decoys.documents != null) "${originals}/documents:${cfg.decoys.documents}"
        ++ lib.optional (cfg.decoys.pictures != null) "${originals}/pictures:${cfg.decoys.pictures}"
      );
      description = "<originals>:<folder>, for the gate and the user service.";
    };
  };

  # The gate (root) only watches. The files are put in place by the user's own
  # session, at every login, if they are missing; nothing is ever overwritten.
  config = lib.mkIf (cfg.enable && cfg.decoys.places != [ ]) {
    systemd.user.services.spine-decoys = {
      description = "SPINE decoy files";
      wantedBy = [ "graphical-session.target" ];
      after = [ "graphical-session.target" ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = utils.escapeSystemdExecArgs ([ "${spine}/bin/spine" "decoys" ] ++ cfg.decoys.places);
      };
    };
  };
}
