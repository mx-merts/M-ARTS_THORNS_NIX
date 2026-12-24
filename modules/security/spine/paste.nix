# Pastes (paste.rs): asks before a command goes into the terminal that downloads
# something and runs it at once, unpacks hidden code, or lets somebody outside
# use this computer. Pages with a fake "I am not a robot" work this way.
#
# This hangs on zsh and not on the terminal, so it works in every terminal, on a
# TTY and over SSH. It runs only when something is pasted; nothing is recorded.
{ config, lib, pkgs, ... }:

let
  cfg = config.programs.spine;
  spine = pkgs.callPackage ./package.nix { };
in
{
  options.programs.spine.pasteGuard.enable =
    lib.mkEnableOption "the question before a dangerous command is pasted into zsh" // { default = true; };

  config = lib.mkIf (cfg.enable && cfg.pasteGuard.enable) {
    programs.zsh.interactiveShellInit = ''
      # SPINE: looks at every paste before it reaches the command line.
      # Off for one terminal:  zle -A .bracketed-paste bracketed-paste
      _spine_paste() {
        emulate -L zsh
        local text says key
        integer answer start
        zle .bracketed-paste text || return
        says="$(print -rn -- "$text" | ${spine}/bin/spine paste 2>/dev/null)"
        answer=$?
        # 3 = ask, 4 = only tell (WATCH). Anything else: nothing to say, or SPINE
        # does not work, and then the text goes in as it always did.
        if (( answer == 3 || answer == 4 )); then
          zle -I
          print -r -- $'\e[1;31m'"SPINE: this paste $says"$'\e[0m'
          if (( answer == 3 )); then
            # The question stands under a fresh prompt. What was typed or pasted
            # before it is no answer.
            zle -R "Paste it anyway? [y/N]"
            while read -t -k 1 key; do :; done
            read -k 1 key
            if [[ $key != [yY] ]]; then
              zle -M "Nothing was pasted."
              return 0
            fi
          fi
        fi
        # Like zsh does it: replaces what is selected, and marks what came in.
        (( REGION_ACTIVE )) && zle .kill-region
        start=$#LBUFFER
        LBUFFER+="$text"
        YANK_START=$start
        YANK_END=$#LBUFFER
        zle -f yank
      }
      zle -N bracketed-paste _spine_paste
    '';
  };
}
