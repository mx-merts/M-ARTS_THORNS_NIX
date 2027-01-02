{ config, lib, pkgs, ... }:
let
  sundayOnly = pkgs.writeShellScript "sunday-only"
    ''[ "$(${pkgs.coreutils}/bin/date +%u)" = 7 ]'';
in
{
  nix.settings.experimental-features = [ "nix-command" "flakes" ];
  nix.settings.auto-optimise-store = true;
  # Paketi "gecerli" diye kaydetmeden once diske gercekten yazdir. 21 Aralik
  # 2026: SSD rebuild sirasinda koptu, son yazilan 72 paketin icindeki
  # dosyalar 0 bayt kaldi ama Nix onlari saglam saniyordu. Bedeli: indirme ve
  # derleme biraz yavaslar.
  nix.settings.fsync-store-paths = true;
  # Eski nesilleri temizleme: Pazar 15:00, Pazartesi'ye sarkarsa atlanir
  # (scanning.nix'teki PAZAR KURALI ile ayni).
  nix.gc = {
    automatic = true;
    dates = "Sun 15:00";
  };
  # 14 gunden yeni butun sistem nesilleri VE her durumda en yeni 10 tanesi kalir.
  # nix-collect-garbage ("--delete-older-than 14d", 2 Ocak 2027'ye kadar) sayi
  # bilmiyor: birkac hafta rebuild yapilmazsa geriye tek nesil kalirdi, GRUB'daki
  # eski girdiler de acilmazdi (GRUB menusu ancak rebuild'de yenilenir). Sayi
  # GRUB'un gosterdigi kadar: menude olan her nesil diskte de vardir.
  # "clean profile": sadece sistem nesilleri ("clean all" kisisel nix profiline
  # ve direnv / result baglantilarina da dokunur).
  # Once bakmak icin: sudo nh clean profile /nix/var/nix/profiles/system --keep 10 --keep-since 14d --dry
  systemd.services.nix-gc = {
    path = [ config.nix.package ];
    script = lib.mkForce ''
      exec ${lib.getExe config.programs.nh.package} clean profile /nix/var/nix/profiles/system \
        --keep ${toString config.boot.loader.grub.configurationLimit} --keep-since 14d
    '';
    serviceConfig = {
      ExecCondition = sundayOnly;
      Nice = 19;
      IOSchedulingClass = "idle";
    };
  };

  # Derleme ve indirmeler (nix-daemon): kullanici bir sey yaparken geri
  # cekilsin. "batch": CPU'yu yine kullanir ama etkilesimli islere (oyun,
  # tarayici) hep yol verir; "idle" rebuild'i oyun acikken tamamen
  # durdurabilirdi. Disk: sadece bos oldugunda.
  nix.daemonCPUSchedPolicy = "batch";
  nix.daemonIOSchedClass = "idle";
  nixpkgs.config.allowUnfree = true;
}
