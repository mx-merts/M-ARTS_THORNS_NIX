# MODUL DEGIL: jrun.nix ve lrun.nix import eder. Bash metni dondurur.
#
# KALKAN (varsayilan): LRUN/JRUN ile calisan program ev dizinini GORMEZ.
#  - $HOME yerine kendi kutusu: ~/.local/share/thorns-run/<ad>/ (ayarlari,
#    kayitlari orada kalici). Discord token'i, Firefox profili, SSH anahtari,
#    belgeler gorunmez.
#  - Dosyanin kendi klasoru (okuma-yazma) gorunur: oyun kaydi / ayar dosyasi
#    yanina yazan programlar calisir.
#  - Oturum D-Bus'i ve /run/user/<uid> GIZLI: systemd --user'a "disarida
#    calistir" diyemez, KWallet'tan sifre isteyemez. Sadece Wayland, X11
#    yetki dosyasi (XAUTHORITY), PipeWire ve Pulse soketleri verilir.
#    PipeWire/Pulse kisitsiz: program ses calar, MIKROFONU da kaydedebilir
#    (LRUN ile acilan oyunlarda sesli sohbet calissin diye; CELL'deki gibi
#    kisitli soket yok, README "Bilerek acik birakilanlar").
#  - Ag, GPU, /tmp, USB diskler (/run/media) acik: oyun ve araclar calissin.
# --full: eski davranis (tam ev erisimi), sadece guvenilen dosyalar icin.
# Bu bir dosya kalkani; tam izolasyon (ayri cekirdek / ag) icin CELL veya VM.
''
  # shield_exec NAME DIR CMD... (FULL=1: kalkansiz)
  shield_exec() {
    local name="$1" dir="$2" s
    shift 2
    # Kutu adi temizligi: "..", "." veya "/" iceren dosya adlari
    # ~/.local/share/thorns-run/$name yolundan disari tasmasin.
    name="''${name//[^A-Za-z0-9._-]/_}"
    while [ "''${name#.}" != "$name" ]; do name="''${name#.}"; done
    [ -n "$name" ] || name=app
    dir="$(realpath "$dir")"
    if [ "$FULL" = 1 ]; then
      echo ">>> FULL: $name sees your whole home directory." >&2
      exec "$@"
    fi
    case "$HOME/" in
      "$dir"/*)
        echo ">>> $dir contains your home directory: move the file into its" >&2
        echo "    own folder (e.g. ~/Apps/$name/), or use --full if you trust it." >&2
        exit 1
        ;;
    esac
    if [ "$dir" = / ]; then
      echo ">>> refusing to share / ; move the file into its own folder." >&2
      exit 1
    fi
    local box="$HOME/.local/share/thorns-run/$name"
    mkdir -p "$box"
    local args=(
      --dev-bind / /
      --tmpfs "$HOME"
      --bind "$box" "$HOME"
      --bind "$dir" "$dir"
      --unsetenv DBUS_SESSION_BUS_ADDRESS
      --die-with-parent
    )
    if [ -n "''${XDG_RUNTIME_DIR:-}" ]; then
      args+=(--tmpfs "$XDG_RUNTIME_DIR")
      for s in "''${WAYLAND_DISPLAY:-wayland-0}" pipewire-0 pulse; do
        args+=(--bind-try "$XDG_RUNTIME_DIR/$s" "$XDG_RUNTIME_DIR/$s")
      done
    fi
    if [ -n "''${XAUTHORITY:-}" ]; then
      args+=(--ro-bind-try "$XAUTHORITY" "$XAUTHORITY")
    fi
    echo ">>> SHIELD: $name sees only $dir (home = $box)" >&2
    exec bwrap "''${args[@]}" -- "$@"
  }
''
