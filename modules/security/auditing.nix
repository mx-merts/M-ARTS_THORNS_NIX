{ config, lib, pkgs, ... }:
let
  home = "/home/m-arts";
  auditctl = "${pkgs.audit}/bin/auditctl";

  # Idempotent watch: remove it if already loaded ("not found" is fine), then
  # add it. Otherwise a restart while the old rules are still loaded fails with
  # "Rule exists".
  watch = path: key: "watch ${lib.escapeShellArgs [ path key ]}";

  # Where something has to lie that wants to be there again after a restart.
  # ONE list for two watchers:
  #   SPINE CHANGES  compares all of it with what it was, at every start and daily
  #   auditd         says at once who touched it, where `live` has a key. Not where
  #                  NixOS or an installer writes a lot, and only where the folder
  #                  above always exists (see the NOTE below)
  # /nix/store is not here: read-only, and verified monthly (scanning.nix). What
  # NixOS itself puts into /etc is recognised and no change.
  at = kind: live: path: { inherit path kind live; };
  inHome = live: path: at "session" live "${home}/${path}";

  places = [
    # Boot chain. auditd watches two folders in it (see audit-rules-late).
    (at "boot" null "/boot" // { without = [ "/boot/grub/grubenv" ]; })
  ]
  # Read as root, and not made by NixOS: nobody has a reason to create them.
  ++ map (at "system" "system-start") [
    "/etc/ld-nix.so.preload" # loaded into every program
    "/etc/ld.so.preload"
    "/etc/profile.local"
    "/etc/bashrc.local"
    "/etc/zshenv.local"
    "/etc/zprofile.local"
    "/etc/zshrc.local"
    "/root/.profile"
    "/root/.bashrc"
    "/root/.bash_profile"
    "/root/.bash_login"
    "/root/.zshenv"
    "/root/.zprofile"
    "/root/.zshrc"
    "/root/.zlogin"
  ]
  ++ map (at "system" null) [
    "/root/.ssh" # its live watch is in security.audit.rules below
    "/root/.config/systemd"
    "/root/.gitconfig"
    # Made by NixOS. Something else in there is a surprise.
    "/etc/NetworkManager/dispatcher.d"
    "/etc/binfmt.d"
    "/etc/dbus-1"
    "/etc/modprobe.d"
    "/etc/modules-load.d"
    "/etc/pam.d"
    "/etc/polkit-1"
    "/etc/security"
    "/etc/sudoers"
    "/etc/sudoers.d"
    "/etc/sysctl.d"
    "/etc/systemd"
    "/etc/tmpfiles.d"
    "/etc/udev"
    "/etc/xdg"
    "/etc/profile"
    "/etc/set-environment"
    "/etc/bashrc"
    "/etc/zshenv"
    "/etc/zprofile"
    "/etc/zshrc"
    # rebuild.sh runs git as root: a hook in here would be root as well.
    "/etc/nixos/.git/hooks"
    "/etc/nixos/.git/config"
  ]
  # Things that run at login, or when a shell or a program is opened
  ++ map (inHome "autostart") [
    ".config/autostart"
    ".config/autostart-scripts" # KDE, old
    ".local/share/autostart"
    ".config/hypr" # Hyprland runs every exec-once line
    ".config/environment.d"
    ".config/plasma-workspace/env"
    ".config/plasma-workspace/shutdown"
    ".local/share/dbus-1/services" # started when somebody asks for the name
    ".profile"
    ".bashrc"
    ".bash_profile"
    ".bash_login"
    ".bash_logout"
    ".zshenv"
    ".zprofile"
    ".zshrc"
    ".zlogin"
    ".zlogout"
    ".xprofile"
    ".xsession"
  ]
  ++ [
    # .desktop files here shadow the system ones (a fake firefox.desktop runs
    # something else from the menu). CELL EXPORT and Steam write here too: those
    # changes are expected, accept them.
    (inHome "autostart" ".local/share/applications"
      // { without = [ "${home}/.local/share/applications/mimeinfo.cache" ]; })
    # user units and the settings of systemd --user. Units can also live in
    # XDG_DATA_HOME; beside them is nothing but the stamps of user timers.
    (inHome null ".config/systemd")
    (inHome "user-systemd" ".config/systemd/user")
    (inHome "user-systemd" ".local/share/systemd/user")
    # Every new server adds a line to known_hosts, and that starts nothing.
    (inHome "user-ssh" ".ssh"
      // { without = map (f: "${home}/.ssh/${f}") [ "known_hosts" "known_hosts.old" ]; })
  ]
  ++ map (inHome null) [
    ".config/user-tmpfiles.d"
    ".config/fish/config.fish"
    ".config/fish/conf.d"
    ".config/fish/functions"
    ".config/zsh"
    ".xinitrc"
    ".pam_environment"
    # Code that runs inside the desktop or the terminal
    ".local/share/plasma"
    ".local/share/kwin"
    ".config/kitty"
    # Programs installed for this user alone come first when a name is looked up
    ".nix-profile"
    ".local/state/nix/profile"
    # git can be told to run something
    ".gitconfig"
    ".config/git/config"
  ];
in
{
  # PURPOSE: Kernel-level audit trail. Records "who touched what, and when"
  # for a few high-signal targets. Blocks nothing, changes no behavior.
  # The log (/var/log/audit/audit.log) is read by SPINE.

  programs.spine.changes = {
    places = map (p: removeAttrs p [ "live" ]) places;
    busy = "/run/thorns-rebuild.lock"; # held by rebuild.sh
  };

  # journald (sistem gunlugu) en fazla 500 MB yer kaplasin; eskiler silinir.
  # SPINE ve SKIN canli olaylari okur, aylarca geriye gerek yok.
  # WARP'in gunlugu ayri, 50 MB (warp.nix).
  services.journald.settings.Journal.SystemMaxUse = "500M";

  security.auditd.enable = true;
  security.audit = {
    enable = true;
    backlogLimit = 8192;
    # NOTE: auditctl -R aborts at the first rule that fails, and a watch only
    # loads if its PARENT directory exists. This runs very early in boot
    # (before sysinit.target), so only paths whose parent always exists are
    # here (/root, /var/lib). Everything else is in audit-rules-late below.
    rules = [
      # Kernel module load/unload, for 64-bit AND 32-bit callers (32-bit
      # programs can run here: Steam/Wine need IA32 emulation). udev-triggered
      # loads (USB, Bluetooth, GPU) show up too; SPINE only counts those.
      "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel-modules"
      "-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -k kernel-modules"

      # Persistence points
      "-w /root/.ssh -p wa -k ssh"
      "-w /var/lib/nocer -p wa -k nocer"
    ];
  };

  # Watches that need /boot mounted or directories created by tmpfiles
  # (on a fresh install ~/.config/systemd does not exist at first boot).
  # Runs after sysinit (tmpfiles done). PartOf makes it reload whenever the
  # main rules service restarts (that one flushes all rules first with -D).
  systemd.services.audit-rules-late = {
    description = "Load audit watches for /boot and everything that starts by itself";
    wantedBy = [ "multi-user.target" ];
    after = [ "audit-rules-nixos.service" ];
    partOf = [ "audit-rules-nixos.service" ];
    unitConfig.RequiresMountsFor = [ "/boot" home ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      # One that cannot be loaded (somebody put a file where its folder should be)
      # does not keep the others out; the unit fails at the end, and SPINE tells it.
      ExecStart = pkgs.writeShellScript "audit-watches" (lib.concatStringsSep "\n" ([
        ''
          bad=0
          watch() {
            ${auditctl} -W "$1" -p wa -k "$2" 2>/dev/null || true
            ${auditctl} -w "$1" -p wa -k "$2" || { echo "not watched: $1"; bad=1; }
          }
        ''
        # Boot chain: ESP fallback EFI binary and GRUB files
        (watch "/boot/EFI/BOOT" "boot")
        (watch "/boot/grub" "boot")
      ]
      # Everything else from the list at the top
      ++ map (p: watch p.path p.live) (lib.filter (p: p.live != null) places)
      ++ [ "exit $bad" "" ]));
    };
  };

  # The watched directories must exist for their rules to load.
  systemd.tmpfiles.rules = [
    "d /root/.ssh                       0700 root   root  -"
    "d ${home}/.ssh                     0700 m-arts users -"
    "d ${home}/.config/autostart        0755 m-arts users -"
    "d ${home}/.config/systemd          0755 m-arts users -"
    "d ${home}/.config/systemd/user     0755 m-arts users -"
    "d ${home}/.config/hypr             0755 m-arts users -"
    "d ${home}/.config/environment.d    0755 m-arts users -"
    "d ${home}/.config/plasma-workspace 0755 m-arts users -"
    "d ${home}/.config/plasma-workspace/env      0755 m-arts users -"
    "d ${home}/.config/plasma-workspace/shutdown 0755 m-arts users -"
    "d ${home}/.local                   0755 m-arts users -"
    "d ${home}/.local/share             0755 m-arts users -"
    "d ${home}/.local/share/applications 0755 m-arts users -"
    "d ${home}/.local/share/dbus-1      0755 m-arts users -"
    "d ${home}/.local/share/dbus-1/services 0755 m-arts users -"
    "d ${home}/.local/share/systemd     0755 m-arts users -"
    "d ${home}/.local/share/systemd/user 0755 m-arts users -"
  ];
}
