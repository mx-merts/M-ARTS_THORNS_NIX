{ config, lib, pkgs, ... }:

{
  # ─── Starship (end-4/dots-hyprland style) ───
  # Settings are read from starship.toml in this folder (copied with cp, not
  # by hand, so the powerline icons stay intact).
  # Source: https://github.com/end-4/dots-hyprland
  programs.starship = {
    enable = true;
    settings = lib.importTOML ./starship.toml;
  };

  environment.systemPackages = [ pkgs.kitty ];

  # ─── Kitty (Kanagawa Dragon, brighter + transparency + blur) ───
  environment.etc."xdg/kitty/kitty.conf".text = ''
    font_family      JetBrainsMono Nerd Font
    font_size        12.0
    # 0.65 let the wallpaper wash the text out (red fell below a 4.5 contrast).
    # Live change: ctrl+shift+a, then m (more), l (less) or d (default).
    background_opacity 0.75
    dynamic_background_opacity yes
    background_blur  64
    window_padding_width 10
    # Ask before closing only while a command is running (a rebuild was one
    # stray click away from being cut off when this was 0).
    confirm_os_window_close -1
    cursor_shape     beam
    cursor_trail     1
    enable_audio_bell no
    tab_bar_style    powerline
    tab_powerline_style slanted

    # History. Scrolling: 10000 lines (a cell takes 32 bytes, so 50000 lines
    # would cost ~300 MB in one wide window). Older output goes to a compact
    # 100 MB text archive (~1 million plain lines), used by:
    #   ctrl+shift+g   output of the last command, in a pager (q = quit)
    #   ctrl+shift+h   the whole history, in a pager
    scrollback_lines 10000
    scrollback_pager_history_size 100

    # Desktop notification when a command that took over 30 s ends while
    # another window has the focus.
    notify_on_cmd_finish unfocused 30

    # Kanagawa Dragon (MIT, https://github.com/rebelot/kanagawa.nvim) with
    # brighter, more saturated colors for reading in low light. color8 is
    # darker than the original so zsh suggestions stand apart from typed text.
    foreground            #dce0dc
    background            #181616
    selection_foreground  #dce0dc
    selection_background  #2d4f67
    cursor                #d8d0a3
    cursor_text_color     #181616
    url_color             #75cbed
    active_border_color   #d8d0a3
    inactive_border_color #625e5a
    bell_border_color     #ffd36b
    active_tab_foreground   #181616
    active_tab_background   #d8d0a3
    active_tab_font_style   bold
    inactive_tab_foreground #dce0dc
    inactive_tab_background #282727
    inactive_tab_font_style normal

    # Shortcuts (from end-4/dots-hyprland)
    map ctrl+c           copy_or_interrupt
    map page_up          scroll_page_up
    map page_down        scroll_page_down
    map ctrl+plus        change_font_size all +1
    map ctrl+equal       change_font_size all +1
    map ctrl+kp_add      change_font_size all +1
    map ctrl+minus       change_font_size all -1
    map ctrl+underscore  change_font_size all -1
    map ctrl+kp_subtract change_font_size all -1
    map ctrl+0           change_font_size all 0
    map ctrl+kp_0        change_font_size all 0

    color0  #0d0c0c
    color8  #8a8a82
    color1  #f0756e
    color9  #ff7a8c
    color2  #9cb484
    color10 #8cc18d
    color3  #e0c485
    color11 #ffd36b
    color4  #92b9cb
    color12 #75cbed
    color5  #baa1bc
    color13 #b0a2d2
    color6  #97b9b6
    color14 #76c0b3
    color7  #d8d0a3
    color15 #dce0dc

    # NERV (ƝΞᚱꝞ) and SKIN (ᛊᛕᛁȠ) titles: these letters are drawn from
    # Junicode so their heights match (U+16A0-U+16F8: all runes)
    symbol_map U+019D,U+039E,U+A75E,U+0220,U+16A0-U+16F8 Junicode
  '';

  # ─── Nerd Fonts ───
  fonts.packages = with pkgs; [
    nerd-fonts.jetbrains-mono
    nerd-fonts.fira-code
    junicode   # NERV and SKIN titles (medieval letters + runes)
  ];
}
