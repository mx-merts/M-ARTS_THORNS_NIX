# AMAC: Terminal araclarinin TEK adresi. Prompt: starship (terminal.nix),
# shell: zsh (shell.nix). Baska modullerde ayni paketleri tekrar yazma.

{ config, lib, pkgs, ... }:

{
  environment.systemPackages = with pkgs; [
    micro
    eza
    bat
    ripgrep
    fd
    btop
    yazi
    delta
    tealdeer
    atuin
    jq

    # Sistem/dosya bilgisi
    dust          # klasor boyutlari (du yerine)
    ncdu          # diski gezip temizleme (d = sil)
    duf           # disk durumu (df yerine)
    procs         # surec listesi (ps yerine)

    # Gunluk yardimcilar
    ouch          # tek komutla arsiv ac/olustur
    glow          # terminalde markdown oku
    trash-cli     # rm yerine cop kutusu
    pay-respects  # yanlis komutu duzeltir
    hyperfine     # komut hiz olcumu
    tokei         # kod satiri istatistigi
    gping         # grafikli ping

    # NixOS araclari
    nvd           # iki nesil arasi paket farki
    nix-output-monitor  # build ilerleme agaci (nom)
  ];

  programs.nh = {
    enable = true;
    flake = "/etc/nixos";
  };

  programs.direnv = {
    enable = true;
    nix-direnv.enable = true;
  };

  programs.zoxide.enable = true;

  programs.fzf = {
    keybindings = true;
    fuzzyCompletion = true;
  };

  programs.git = {
    enable = true;
    config = {
      core.pager = "delta";
      interactive.diffFilter = "delta --color-only";
      delta = { navigate = true; line-numbers = true; };
      merge.conflictStyle = "zdiff3";
      init.defaultBranch = "main";
      # /etc/nixos root'a ait: git, normal kullaniciyla "dubious ownership"
      # deyip calismiyordu. Klasore yalnizca root yazabildigi icin guvenli.
      safe.directory = "/etc/nixos";
      # Commit'lerde gercek e-posta yerine GitHub'in gizli adresi (herkese
      # acik repoda her commit yazarin e-postasini gosterir). 272584130 =
      # mx-merts'in GitHub hesap numarasi; GitHub bu adresi hesaba baglar,
      # commit'ler profilde yine gorunur. ~/.gitconfig'teki user.email bunu
      # EZER: orada e-posta olmamali (git config --global --unset user.email).
      user = {
        name = "M-ARTS";
        email = "272584130+mx-merts@users.noreply.github.com";
      };
    };
  };


  # atuin (Ctrl+R): fzf'in kisayollarindan SONRA yuklenmeli; ikisi de
  # Ctrl+R'yi bagliyor, sonra gelen kazaniyor. 1200 = fzf'ten sonra,
  # syntax-highlighting'den once.
  programs.zsh.interactiveShellInit = lib.mkOrder 1200 ''
    eval "$(${pkgs.atuin}/bin/atuin init zsh --disable-up-arrow)"
  '';


}

