#!/usr/bin/env bash
# /etc/nixos/rebuild.sh: update, build, install and push THORNS.
#   sudo /etc/nixos/rebuild.sh [-m "commit message"] [options for nixos-rebuild]
#
# One screen at the beginning with everything that can be chosen, one question
# at the end. In between nobody has to be there: a question makes a sound and
# brings its window to the front (KDE).
# Rules:
#   - What nix and the others say goes into /var/log/thorns-rebuild.log (the run
#     before it: .1); the screen shows values only. An error is shown.
#   - An update is all flake inputs + Flatpak + the lists of SPINE. flake.lock is
#     backed up first and RESTORED if the update is not installed (build fails,
#     user says no, Ctrl+C, the terminal window is closed), so a broken update
#     never stays behind in the repo or reaches GitHub.
#   - If the NEW versions do not build, the broken packages are named and your
#     own changes are built with the OLD versions in the same run.
#   - New files are staged automatically (avoids the flake "does not exist" trap)
#   - Nothing is installed and nothing is pushed unless the whole system builds.
#   - Enter = no, everywhere.
#   - The lock (/run/thorns-rebuild.lock): only one rebuild may touch /boot
#     or flake.lock at a time. Held until exit.
#   - GRUB is ALWAYS installed from the BASE config ("nixos-rebuild boot"), so
#     the main menu keeps every entry (NixOS, PRIME, NVIDIA-DESKTOP). The
#     chosen target is then activated live with "switch-to-configuration test",
#     which never touches the boot loader.
#     NEVER use "switch --specialisation": it installs GRUB from the
#     specialisation's point of view, so the main menu loses the PRIME /
#     NVIDIA-DESKTOP entries and plain "NixOS" boots the specialisation
#     (happened 2026-11-02 with T-97/T-98).
# NOTE: set -e is deliberately OMITTED: errors are caught, so the end is always shown.

[ "$(id -u)" = 0 ] || { echo " sudo /etc/nixos/rebuild.sh"; exit 1; }

COMMIT_MSG=""
if [ "${1:-}" = "-m" ]; then
  COMMIT_MSG="${2:-}"
  shift 2
fi

COUNT_FILE=/etc/nixos/.rebuild-count
LOCK_FILE=/run/thorns-rebuild.lock
REBUILD_LOG=/var/log/thorns-rebuild.log
REPO=/etc/nixos

# ── The screen ───────────────────────────────────────────────────────────────
# Everything that is printed the normal way lands in the log; the screen is fd 3.
# The log is opened once the lock is there: until then another run may own it.
exec 3>&1 >/dev/null 2>&1
start_log() {
  [ -f "$REBUILD_LOG" ] && mv -f "$REBUILD_LOG" "$REBUILD_LOG.1"
  (umask 077 && : >"$REBUILD_LOG")
  exec >>"$REBUILD_LOG" 2>&1
  echo "=== $(date '+%F %T') rebuild.sh"
}
LIVE=0
[ -t 3 ] && [ -t 0 ] && LIVE=1

GREEN=32 YELLOW=33 RED=31 DIM=2 BOLD=1
paint() { if [ "$LIVE" = 1 ]; then printf '\e[%sm%s\e[0m' "$1" "$2"; else printf '%s' "$2"; fi; }
# Below the rows it counts its line: the next drawing takes them away again, except where
# DRAWN=0 says that they stay.
DRAWN=0
say() {
  printf '%s\n' "$*" >&3
  [ "$DRAWN" -gt 0 ] && DRAWN=$((DRAWN + 1))
  return 0
}
# " NAME     : value"
value() { say " $(paint $DIM "$(printf '%-9s:' "$1")") ${2}"; }

STEPS=(UPDATE LISTS BUILD INSTALL PUSH)
declare -A MARK NOTE
for s in "${STEPS[@]}"; do MARK[$s]="wait"; NOTE[$s]=""; done
TICKER=""

row() {
  local mark color width=80
  [ "$LIVE" = 1 ] && width="$(stty size </dev/tty 2>/dev/null | cut -d' ' -f2)"
  width=$((${width:-80} > 40 ? ${width:-80} - 18 : 80))
  case "${MARK[$1]}" in
    ok) mark="●" color=$GREEN ;;
    run) mark="◐" color=$YELLOW ;;
    bad) mark="✖" color=$RED ;;
    off) mark="-" color=$DIM ;;
    *) mark="○" color=$DIM ;;
  esac
  printf '  %s  %-10s  %s' "$(paint "$color" "$mark")" "$1" "${NOTE[$1]:0:$width}"
}

# All rows in one write, over the old ones and what stood below them: whoever is stopped in
# between leaves no half screen.
draw() {
  local out="" s
  [ "$LIVE" = 1 ] || return 0
  [ "$DRAWN" -gt 0 ] && out=$'\e['"${DRAWN}A"
  for s in "${STEPS[@]}"; do out+="$(row "$s")"$'\e[K\n'; done
  printf '%s\e[J' "$out" >&3
  DRAWN=${#STEPS[@]}
}

# What nix is doing now, from this step's part of the log: "GET 231/535 NAME",
# "MAKE 3/16 NAME".
LOG_FROM=1
nix_now() {
  tail -n "+$LOG_FROM" "$REBUILD_LOG" | awk '
    /^(this|these).* will be built/ { makes = $2 ~ /^[0-9]+$/ ? $2 : 1 }
    /^(this|these).* will be fetched/ { gets = $2 ~ /^[0-9]+$/ ? $2 : 1 }
    /^building .\/nix\/store\// { make++; word = "MAKE"; name = $2 }
    /^copying path .\/nix\/store\// { get++; word = "GET"; name = $3 }
    END {
      if (!word) exit
      n = word == "GET" ? get : make
      all = word == "GET" ? gets : makes
      gsub(/^.\/nix\/store\/[a-z0-9]+-|(\.drv)?.(\.\.\.)?$/, "", name)
      printf "%s %d/%d %s", word, n, (all > n ? all : n), name
    }'
}

tick() {
  local base="${NOTE[$1]}" t=$SECONDS now
  trap - INT TERM HUP
  trap '' INT
  while :; do
    now=$((SECONDS - t))
    NOTE[$1]="${base:+$base  }$(printf '%02d:%02d' $((now / 60)) $((now % 60)))  $(nix_now)"
    draw
    sleep 1
  done
}

stop_ticker() {
  [ -n "$TICKER" ] || return 0
  kill "$TICKER" 2>/dev/null
  wait "$TICKER" 2>/dev/null
  TICKER=""
}

# begin STEP note / finish STEP mark note
begin() {
  stop_ticker
  MARK[$1]=run
  NOTE[$1]="${2:-}"
  LOG_FROM=$(($(wc -l <"$REBUILD_LOG") + 1))
  echo "=== $(date '+%T') $1 ${2:-}"
  draw
  [ "$LIVE" = 1 ] || return 0
  tick "$1" 9>&- &
  TICKER=$!
}
finish() {
  stop_ticker
  MARK[$1]="$2"
  NOTE[$1]="${3:-}"
  if [ "$LIVE" = 1 ]; then draw; else say "$(row "$1")"; fi
}

# The user of this terminal hears a sound, and the window it runs in comes to the front of all
# others: the way SPINE PANIC does it (panic.rs, call_the_user). Not KDE: only the sound.
call_user() {
  local uid="${SUDO_UID:-}" gid="${SUDO_GID:-}" pid=$$ above="" id js=/run/thorns-question.js
  [ -n "$uid" ] && [ -d "/run/user/$uid" ] || return 0
  as_user() {
    timeout 5 setpriv --reuid "$uid" --regid "$gid" --clear-groups \
      env -u DBUS_SESSION_BUS_ADDRESS XDG_RUNTIME_DIR="/run/user/$uid" "$@" </dev/null
  }
  # modules/core/rebuild.nix
  as_user systemctl --user --no-block start thorns-question.service
  while [ "${pid:-0}" -gt 1 ]; do
    above+="$pid,"
    pid="$(awk '/^PPid:/ { print $2 }' "/proc/$pid/status" 2>/dev/null)"
  done
  cat >"$js" <<JS
for (const pid of [${above%,}]) {
  const w = workspace.windowList().find(w => w.normalWindow && w.pid === pid);
  if (!w) continue;
  w.minimized = false;
  if (w.desktops && w.desktops.length > 0 && !w.desktops.includes(workspace.currentDesktop)) workspace.currentDesktop = w.desktops[0];
  workspace.activeWindow = w;
  break;
}
JS
  chmod 644 "$js"
  kwin() { as_user busctl --user --timeout=3 --auto-start=no call org.kde.KWin "$@"; }
  kwin /Scripting org.kde.kwin.Scripting unloadScript s thorns-question || return 0
  id="$(kwin /Scripting org.kde.kwin.Scripting loadScript ss "$js" thorns-question)" # "i 7"
  [ -n "$id" ] && kwin "/Scripting/Script${id#i }" org.kde.kwin.Script run
  kwin /Scripting org.kde.kwin.Scripting unloadScript s thorns-question
}

# 0 = yes, 1 = no. Enter = no. Keys that were pressed before the question do not count.
ask() {
  local answer=""
  call_user
  while read -r -s -t 0.05 -n 256 answer; do :; done
  printf ' %s  %s ' "$(paint $BOLD "$1 ?")" "$(paint $DIM "Y / ENTER NO")" >&3
  read -r answer
  echo "QUESTION: $1 -> ${answer:-no}"
  [ "$DRAWN" -gt 0 ] && DRAWN=$((DRAWN + 1))
  say ""
  case "$answer" in
    y | Y | yes | Yes | YES) return 0 ;;
    *) return 1 ;;
  esac
}

# ── What happened, for the end ───────────────────────────────────────────────
RESULT="NOTHING CHANGED"
UPDATE_RESULT=""
WARP_RESULT=""
PUSH_RESULT=""
BOOT_BEFORE="-"
BOOT_RESULT="-"
RESTART=""
WARP_PAUSED=0
DONE=0

# Update bookkeeping: LOCK_BACKUP holds the pre-update flake.lock while an
# update is pending; UPDATE_KEPT=1 once a generation built from it is in GRUB.
LOCK_BACKUP=""
UPDATE_KEPT=0

# Put the pre-update flake.lock back unless the update made it into GRUB.
# Called from the end, which every exit path runs, so no path can leave a
# half-applied update behind.
revert_update() {
  [ -n "$LOCK_BACKUP" ] || return 0
  if [ "$UPDATE_KEPT" -eq 0 ]; then
    cp -f "$LOCK_BACKUP" $REPO/flake.lock
    git -C $REPO add flake.lock
    UPDATE_RESULT="${UPDATE_RESULT:+$UPDATE_RESULT  }NOT INSTALLED, OLD VERSIONS BACK"
    echo ">>> Update was not installed: flake.lock restored to the previous version."
  fi
  rm -f "$LOCK_BACKUP"
  LOCK_BACKUP=""
}

# Bring WARP + the kill switch back if the update paused them. Called from
# the end, which every exit path runs (success, failure, Ctrl+C).
warp_restore() {
  [ "$WARP_PAUSED" = 1 ] || return 0
  WARP_PAUSED=0
  if SKIN SEAL TUN KS </dev/null; then
    WARP_RESULT="$(paint $GREEN BACK)"
  else
    WARP_RESULT="$(paint $RED "NOT BACK")  sudo SKIN SEAL"
  fi
}

# The old versions are back, so the tunnel can come back too.
use_old_versions() {
  revert_update
  warp_restore
}

# end: every way out leads through here, once.
end() {
  [ "$DONE" = 0 ] || return 0
  DONE=1
  stop_ticker
  revert_update
  warp_restore
  say ""
  value RESULT "$RESULT"
  [ -n "$UPDATE_RESULT" ] && value UPDATE "$UPDATE_RESULT"
  [ -n "$WARP_RESULT" ] && value WARP "$WARP_RESULT"
  [ -n "$PUSH_RESULT" ] && value PUSH "$PUSH_RESULT"
  [ -n "$RESTART" ] && value RESTART "$RESTART"
  value LOG "$REBUILD_LOG"
  say ""
  echo "=== END: $RESULT | update: $UPDATE_RESULT | push: $PUSH_RESULT | /boot: $BOOT_RESULT"
}

# What went wrong, on the screen: from the first error of this step on, else its end.
show_error() {
  local text
  text="$(tail -n "+$LOG_FROM" "$REBUILD_LOG" | grep -vE "^(building|copying path|warning: Git tree)|^ +/nix/store/")"
  grep -q 'error' <<<"$text" && text="$(sed -n '/error/,$p' <<<"$text")"
  say ""
  tail -n "${1:-22}" <<<"$text" | cut -c1-160 | sed 's/^/   /' >&3
  say ""
  DRAWN=0
}

# Ctrl+C / kill / closed terminal: still run the end, which reverts a
# pending update and brings WARP + the kill switch back.
# HUP (1 Dec 2026): closing the terminal window sends SIGHUP. It was not
# trapped, so the script died on the spot: flake.lock stayed updated and a
# paused WARP + kill switch stayed OFF until the next boot ("SKIN ROT TUN
# KS" has no timer; only ROT for the whole membrane has one).
# With the terminal gone every write to it fails, and a tool that cannot
# print can stop before doing its job, so the screen goes to the log then.
# Further signals are ignored meanwhile (also by the commands of the end),
# so a second Ctrl+C cannot cut the restore of WARP in half.
on_signal() {
  trap '' INT TERM HUP
  [ "$1" = HUP ] && exec 3>&1 && LIVE=0
  echo ">>> Interrupted ($1)."
  # Once T-N is in GRUB that stays the result (boot_installed).
  [ "$BOOT_INSTALLED" = 1 ] || RESULT="$(paint $YELLOW INTERRUPTED)"
  end
  exit 130
}
BOOT_INSTALLED=0
trap 'on_signal INT' INT
trap 'on_signal TERM' TERM
trap 'on_signal HUP' HUP

# Which specialisation was this machine booted into? Prints its name, or
# nothing for the base config. Compares /run/booted-system against the
# specialisation toplevels of every system generation still on disk.
detect_specialisation() {
  local booted link
  booted="$(readlink -f /run/booted-system 2>/dev/null)" || return 0
  [ -n "$booted" ] || return 0
  for link in /nix/var/nix/profiles/system-*-link/specialisation/*; do
    [ -e "$link" ] || continue
    if [ "$(readlink -f "$link")" = "$booted" ]; then
      basename "$link"
      return 0
    fi
  done
}

# SPINE knows how /boot was left (modules/security/spine, changes.rs).
#   before: 0 = as it was left, 1 = it was changed since, 3 = it has no list yet
#   after:  takes over what the rebuild did; 1 = something is not fine
# A generation from before SPINE 0.8 (1 Jan 2027) has thorns-aide instead: the rebuild that
# brings 0.8 still runs on it, and so does one after going back to such a generation.
boot_watch() {
  if [ -e /etc/spine/places.json ]; then
    if [ "$1" = before ]; then spine boot-check; else spine boot-accept; fi
  elif command -v thorns-aide >/dev/null 2>&1; then
    if [ "$1" = before ]; then thorns-aide pre-rebuild --alert; else thorns-aide post-rebuild; fi
  else
    return 3
  fi
}

# Runs once, right after "nixos-rebuild boot" put T-N into GRUB (do_rebuild),
# BEFORE the live activation: if that is interrupted (Ctrl+C, or the
# terminal dying while the session restarts) the new generation is still
# in GRUB, so flake.lock must stay (GRUB boots what was built from it), the
# counter must be consumed (else the next rebuild reuses T-N for another
# generation) and SPINE must take over what changed in /boot (else the next
# check reports /boot as changed outside a rebuild).
boot_installed() {
  [ "$BOOT_INSTALLED" = 1 ] && return 0
  BOOT_INSTALLED=1
  echo "$N" >"$COUNT_FILE"
  # Overwritten below once the live activation ends; stays if interrupted.
  RESULT="T-${N}  $(paint $YELLOW "IN GRUB, NOT ACTIVE YET")"
  RESTART="$(paint $YELLOW NEEDED)"
  # The updated flake.lock is now what GRUB boots: keep it (it gets pushed).
  UPDATE_KEPT=1
  local said rc
  said="$(boot_watch after 2>&1)"
  rc=$?
  echo "$said"
  case "$rc" in
    0) BOOT_RESULT="before: ${BOOT_BEFORE}, after: accepted" ;;
    3) BOOT_RESULT="nobody watches it" ;;
    *)
      BOOT_RESULT="before: ${BOOT_BEFORE}, after: NOT FINE ($rc)"
      stop_ticker
      say " $(paint $RED "/BOOT IS NOT FINE")   $([ -e /etc/spine/places.json ] && echo "sudo SPINE CHANGES" || echo "sudo thorns-aide check boot")"
      tail -n 15 <<<"$said" | sed 's/^/   /' >&3
      DRAWN=0
      ;;
  esac
}

# The real rebuild.
#   return 0: built + GRUB installed (+ live activation done, unless GRUB only)
#   return 1: build or GRUB install failed -> nothing changed
#   return 2: GRUB installed (new generation exists) but live activation
#             failed -> a reboot applies it
do_rebuild() {
  # 1) Build + set the profile + install GRUB from the BASE config. /boot is looked at once
  # more first: an update can take an hour, and what somebody changes in that time is not
  # the work of this rebuild. It is told, and stays on SPINE's list.
  [ -e /etc/spine/places.json ] && boot_watch before
  NIXOS_LABEL_VERSION=":-:-:T-${N}:-:-:" nixos-rebuild boot --flake $REPO#portable --impure "$@" </dev/null || return 1
  boot_installed

  [ "$TARGET" = "@boot" ] && return 0

  # 2) Activate the chosen config of the NEW generation, live only.
  local top target
  top="$(readlink -f /nix/var/nix/profiles/system)"
  if [ -z "$TARGET" ]; then
    target="$top/bin/switch-to-configuration"
  else
    target="$top/specialisation/${TARGET}/bin/switch-to-configuration"
  fi
  if [ ! -x "$target" ]; then
    echo "error: '${TARGET}' not found in the new generation."
    return 2
  fi
  # Same isolation nixos-rebuild uses: survives if the terminal or session restarts.
  systemd-run -E LOCALE_ARCHIVE --collect --no-ask-password --pipe --quiet \
    --service-type=exec --unit=nixos-rebuild-switch-to-configuration \
    "$target" test </dev/null || return 2
  return 0
}

dry_rebuild() {
  NIXOS_LABEL_VERSION=":-:-:T-${N}:-:-:" nixos-rebuild dry-activate --flake $REPO#portable --impure "$@" </dev/null
}

# ── The update ───────────────────────────────────────────────────────────────
# One quiet try of the whole update. If GitHub does not answer for one input
# (24 Nov 2026: 504 on Elegant-grub2-themes, plus ~250 lines of HTML error
# page in the log), the inputs are updated one by one and the ones that do
# not answer are skipped: the rest still gets updated, no waiting. nix's own
# output goes to a temp file; only "Updated input" lines and one short line
# per failure go into the log. Skipped inputs: $SKIPPED.
SKIPPED=""
# Names are not resolved for a few seconds after WARP was paused. Nix does not
# fail then: it takes the versions it still remembers, and that looked like
# "already up to date" (24 Dec 2026). So wait first, and look at what Nix says.
FLAKE_UNCHECKED=0
wait_for_github() {
  local i
  for i in $(seq 1 30); do
    getent ahosts api.github.com >/dev/null 2>&1 && return 0
    [ "$i" = 1 ] && echo ">>> Waiting for the network (up to 30 s)..."
    sleep 1
  done
  echo ">>> No answer yet; trying anyway."
  return 1
}

flake_update() {
  local log i err ok=0
  log="$(mktemp)"
  wait_for_github
  if nix flake update --flake /etc/nixos >"$log" 2>&1; then
    if grep -q "using cached version" "$log"; then
      echo ">>> GitHub did not answer for every input. Once more:"
      wait_for_github
      if ! nix flake update --flake /etc/nixos >"$log" 2>&1 || grep -q "using cached version" "$log"; then
        FLAKE_UNCHECKED=1
      fi
    fi
    grep -v "^warning: Git tree" "$log"
    rm -f "$log"
    [ "$FLAKE_UNCHECKED" = 1 ] && echo ">>> GitHub did not answer: some inputs were NOT checked for updates."
    return 0
  fi
  err="$(grep -o "HTTP error [0-9]*" "$log" | head -n1)"
  echo ">>> Full update failed (${err:-see: nix flake update}). Updating inputs one by one:"
  for i in $(nix eval --raw --impure --expr 'builtins.concatStringsSep " " (builtins.attrNames (builtins.fromJSON (builtins.readFile /etc/nixos/flake.lock)).nodes.root.inputs)'); do
    if nix flake update --flake /etc/nixos "$i" >"$log" 2>&1; then
      echo "  + $i"
      ok=1
    else
      err="$(grep -o "HTTP error [0-9]*" "$log" | head -n1)"
      echo "  - $i  skipped (${err:-no answer})"
      SKIPPED="$SKIPPED $i"
    fi
  done
  rm -f "$log"
  [ "$ok" = 1 ]
}

# Third-party inputs = every input except nixpkgs. They run code as root or
# in the kernel: serpantinum and nix-flatpak are NixOS modules, Ski ships a
# prebuilt release binary, excalibur-wmi is a kernel module. A plain update
# would pull whatever their authors pushed last, unreviewed. So their changes
# are listed (old -> new commit, commit date, compare link) and need a second
# "y"; Enter keeps their old versions and updates only nixpkgs (reviewed
# upstream, passes Hydra before nixos-unstable moves). New inputs added later
# are reviewed automatically (the list is read from flake.lock).
# One line per changed third-party input: name, owner/repo, old, new, date.
third_party_changes() {
  OLD_LOCK="$1" nix eval --raw --impure --expr '
    let
      nodes = f: (builtins.fromJSON (builtins.readFile f)).nodes;
      o = nodes (builtins.getEnv "OLD_LOCK");
      n = nodes "/etc/nixos/flake.lock";
      lk = s: k: (s.${k} or { }).locked or null;
      changed = builtins.filter
        (k: k != "root" && k != "nixpkgs" && lk o k != lk n k)
        (builtins.attrNames n);
      line = k:
        let a = lk o k; b = lk n k; in
        builtins.concatStringsSep "\t" [
          k
          "${b.owner or "?"}/${b.repo or "?"}"
          (if a == null then "-" else a.rev or "-")
          (b.rev or "-")
          (toString (b.lastModified or 0))
        ];
    in builtins.concatStringsSep "\n" (map line changed)' 2>/dev/null
}

# 0 = accept (or nothing third-party changed), 1 = keep the old versions.
review_third_party() {
  local changes name repo old new lm age
  changes="$(third_party_changes "$1")"
  [ -n "$changes" ] || return 0
  stop_ticker
  DRAWN=0
  say ""
  say " $(paint $YELLOW "THIRD-PARTY CODE")  $(paint $DIM "RUNS AS ROOT")"
  while IFS=$'\t' read -r name repo old new lm; do
    age=$((($(date +%s) - lm) / 86400))
    say "   $(printf '%-14s %s -> %s  %s DAYS OLD' "$name" "${old:0:7}" "${new:0:7}" "$age")"
    [ "$old" != "-" ] && say "     $(paint $DIM "https://github.com/$repo/compare/${old:0:12}...${new:0:12}")"
  done <<<"$changes"
  say ""
  ask "TAKE THE NEW VERSIONS"
}

nixpkgs_only_update() {
  local log
  log="$(mktemp)"
  if nix flake update --flake /etc/nixos nixpkgs >"$log" 2>&1; then
    grep -v "^warning: Git tree" "$log"
    rm -f "$log"
    return 0
  fi
  echo ">>> nixpkgs update FAILED ($(grep -o "HTTP error [0-9]*" "$log" | head -n1))."
  rm -f "$log"
  return 1
}

# On 25 and 27 Dec 2026 updates failed after up to 20 minutes, because one
# package of nixpkgs was broken (python3-doc, proton-vpn), and every time the
# user's own changes were not installed either. A broken update no longer stops
# the rest.

# What Nix would do for this configuration, without doing it.
# (stderr is the list, so it goes into the pipe and stdout does not.)
# shellcheck disable=SC2069
nix_plan() {
  NIXOS_LABEL_VERSION=":-:-:T-${N}:-:-:" nix build --dry-run --no-link --impure \
    "/etc/nixos#nixosConfigurations.portable.config.system.build.toplevel" 2>&1 >/dev/null
}

# .drv files -> those that are real packages: not the small files of the
# configuration (no pname) and not the sources (their outputHash is known).
only_packages() {
  xargs -r grep -lE '"pname","|\\"pname\\":' | xargs -r grep -LE '"outputHash","[^"]|\\"outputHash\\":'
}

drv_names() { sed -E 's|.*/[a-z0-9]{32}-||; s|\.drv$||' | sort -u; }

# PRICE: what is downloaded, and how many packages are compiled here (their names: log).
# 0 = the new versions can be evaluated, 1 = not even that.
PRICE=""
update_price() {
  local plan names count
  plan="$(nix_plan)" || {
    echo "$plan"
    return 1
  }
  names="$(grep -oE '/nix/store/[^ ]+\.drv$' <<<"$plan" | only_packages | drv_names)"
  count="$(grep -c . <<<"$names")"
  PRICE="$(grep -m1 'will be fetched' <<<"$plan" | grep -oE '[0-9.]+ [KMGT]iB' | head -n 1)"
  PRICE="${PRICE:-0 MiB}   COMPILE $count"
  echo "--- compiled here: $(paste -sd ' ' <<<"$names")"
}

# After a build with --keep-going everything that can be built is there. What
# is left and waits for nothing else that is left, is what is broken.
broken_packages() {
  local left d
  left="$(nix_plan | grep -oE '/nix/store/[^ ]+\.drv$')"
  while read -r d; do
    [ -f "$d" ] || continue
    grep -oE '/nix/store/[^"\\]+\.drv' "$d" | grep -vxF "$d" | grep -qxFf <(echo "$left") || echo "$d"
  done <<< "$left" | drv_names
}

# URLhaus (abuse.ch): addresses that spread malware right now, searched by
# SPINE. Big (23 Dec 2026: 66 MB, the whole list every time) and the connection
# is slow, so it is never downloaded on a timer: only here, with an update, and
# not when the list is younger than a day. Unit: thorns-urlhaus (scanning.nix).
# fangfrisch exits 0 even when a download fails, so success = the file's
# modification time changed.
URLHAUS_FILE=/var/lib/urlhaus/urlhaus_clamav.ndb
URLHAUS_KEY=/var/lib/secrets/urlhaus.key
mb() { echo $((($1 + 500000) / 1000000)); }
fsize() { stat -c %s "$1" 2>/dev/null || echo 0; }
urlhaus_step() {
  local before after
  [ -f "$URLHAUS_KEY" ] || return 0
  # Before 0.3.1 the unit wrote into ClamAV's folder, which made every scan slow.
  systemctl cat thorns-urlhaus 2>/dev/null | grep '^StateDirectory=urlhaus$' >/dev/null || return 0
  before=$(stat -c %Y "$URLHAUS_FILE" 2>/dev/null || echo 0)
  if [ $(($(date +%s) - before)) -lt 86400 ]; then
    LISTS+="URLHAUS TODAY   "
    return 0
  fi
  systemctl start thorns-urlhaus || true
  after=$(stat -c %Y "$URLHAUS_FILE" 2>/dev/null || echo 0)
  if [ "$after" != "$before" ] && [ "$after" != 0 ]; then
    LISTS+="URLHAUS $(mb "$(fsize "$URLHAUS_FILE")") MB   "
  else
    # Log: sudo journalctl -u thorns-urlhaus (its URLs contain the key: mask it).
    LISTS+="URLHAUS FAILED   "
    LISTS_MARK=bad
  fi
}

# YARA rules for SPINE (YARA Forge "core"): about 2 MB, a new release every
# week. Unit: thorns-yara (modules/security/spine/yara.nix).
YARA_DIR=/var/lib/spine-yara
YARA_LATEST=https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip
yara_step() {
  local have latest
  systemctl cat thorns-yara >/dev/null 2>&1 || return 0
  command -v curl >/dev/null 2>&1 || return 0
  have=$(head -n1 "$YARA_DIR/release" 2>/dev/null || true)
  # ".../releases/download/20261220/yara-forge-rules-core.zip"
  latest=$(curl -sfI --max-time 15 -o /dev/null -w '%{redirect_url}' "$YARA_LATEST" 2>/dev/null || true)
  latest=${latest%/*}
  latest=${latest##*/}
  if [ -z "$latest" ]; then
    LISTS+="YARA NO ANSWER"
  elif [ "$have" = "$latest" ] || systemctl start thorns-yara; then
    LISTS+="YARA $(head -n1 "$YARA_DIR/release" 2>/dev/null || true)"
  else
    LISTS+="YARA FAILED"
    LISTS_MARK=bad
  fi
}

# "NIXPKGS 26 DEC   SERPANTINUM 27 DEC": the inputs that are new.
new_inputs() {
  OLD_LOCK="$1" nix eval --raw --impure --expr '
    let
      nodes = f: (builtins.fromJSON (builtins.readFile f)).nodes;
      o = nodes (builtins.getEnv "OLD_LOCK");
      n = nodes "/etc/nixos/flake.lock";
      lk = s: k: (s.${k} or { }).locked or null;
    in builtins.concatStringsSep "\n" (map (k: "${k} ${toString ((lk n k).lastModified or 0)}")
      (builtins.filter (k: k != "root" && lk o k != lk n k) (builtins.attrNames n)))' 2>/dev/null \
    | while read -r name time; do printf '%s %s   ' "$name" "$(LC_ALL=C date -d "@$time" '+%d %b')"; done \
    | tr '[:lower:]' '[:upper:]'
}

do_update() {
  local new mark=ok
  begin UPDATE
  # Downloads over WARP are slow (new connections stall for seconds;
  # 29 Nov 2026: crates.io 4.5 s per file, a 773-package update timed out).
  # Nix checks the hash of every download, so skipping the tunnel costs only
  # privacy of WHICH hosts are contacted (cache.nixos.org, github, crates.io).
  # Restored automatically at the end (warp_restore).
  if [ "$PAUSE_WARP" = 1 ] && [ "$WARP_ON" = 1 ]; then
    if SKIN ROT TUN KS </dev/null; then WARP_PAUSED=1; else WARP_RESULT="STAYED ON"; fi
  fi
  LOCK_BACKUP="$(mktemp /run/thorns-flake.lock.XXXXXX)"
  cp -f $REPO/flake.lock "$LOCK_BACKUP"
  if flake_update; then
    if ! cmp -s "$LOCK_BACKUP" $REPO/flake.lock; then
      if review_third_party "$LOCK_BACKUP"; then
        begin UPDATE
      else
        begin UPDATE
        cp -f "$LOCK_BACKUP" $REPO/flake.lock
        nixpkgs_only_update
      fi
    fi
    git -C $REPO add flake.lock
    new="$(new_inputs "$LOCK_BACKUP")"
    if cmp -s "$LOCK_BACKUP" $REPO/flake.lock; then
      new="NOTHING NEW"
      rm -f "$LOCK_BACKUP"
      LOCK_BACKUP=""
    fi
    [ "$FLAKE_UNCHECKED" = 1 ] && new+="  SOME NOT CHECKED"
    [ -n "$SKIPPED" ] && new+="  NO ANSWER:${SKIPPED^^}"
    UPDATE_RESULT="$new"
  else
    # No internet / GitHub rate limit etc.: put the old lock back right away
    # and carry on with the current versions.
    revert_update
    UPDATE_RESULT="GITHUB DID NOT ANSWER, OLD VERSIONS"
    mark=bad
  fi
  # Flatpak apps are not part of the Nix generation, so a failed rebuild
  # cannot roll them back; Flathub updates them independently anyway.
  if command -v flatpak >/dev/null 2>&1; then
    flatpak update -y --noninteractive </dev/null || UPDATE_RESULT+="  FLATPAK FAILED"
  fi
  finish UPDATE "$mark" "$UPDATE_RESULT"

  begin LISTS
  LISTS="" LISTS_MARK=ok
  urlhaus_step
  yara_step
  finish LISTS "$LISTS_MARK" "$LISTS"
}

# 0 = the system builds, with the new versions or, if they are broken, with the old ones.
do_build() {
  local broken
  begin BUILD
  if [ -n "$LOCK_BACKUP" ]; then
    if ! update_price; then
      broken="DOES NOT EVALUATE"
    else
      begin BUILD "$PRICE"
      # --keep-going: one run finds every broken package, not one per day.
      if dry_rebuild --keep-going "$@"; then
        finish BUILD ok "$PRICE"
        return 0
      fi
      broken="$(broken_packages | head -n 10 | paste -sd ' ')"
      broken="BROKEN: ${broken:-SEE THE LOG}"
    fi
    finish UPDATE bad "$broken"
    show_error 12
    UPDATE_RESULT="$(paint $RED "$broken")"
    use_old_versions
    if git -C $REPO diff --cached --quiet HEAD; then
      finish BUILD off "NOTHING ELSE CHANGED"
      return 1
    fi
    begin BUILD "OLD VERSIONS"
  fi
  if dry_rebuild "$@"; then
    finish BUILD ok
    return 0
  fi
  finish BUILD bad FAILED
  show_error
  return 1
}

# ── Before the screen ────────────────────────────────────────────────────────
# Guarantees that no second rebuild mutates /boot or flake.lock between the
# look at /boot before and after it (the 2026-10-25 race, back
# when an automatic weekly upgrade existed; removed 29 Nov 2026: updates are
# only done here, by hand). /run is tmpfs: no stale locks.
# For root alone: whoever can open the file can hold the lock, and SPINE waits for it too.
(umask 077 && : >>"$LOCK_FILE")
chmod 600 "$LOCK_FILE"
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  say " $(paint $YELLOW "ANOTHER REBUILD IS RUNNING")"
  if ! ask "WAIT UP TO 10 MINUTES" || ! flock -w 600 9; then
    RESULT="ANOTHER REBUILD IS RUNNING"
    end
    exit 1
  fi
fi
start_log

$REPO/push.sh --sync-nvim-only </dev/null || true
git -C $REPO add -A
git -C $REPO status
git -C $REPO diff --cached --stat
mapfile -t CHANGED < <(git -C $REPO diff --cached --name-only HEAD)

# Is /boot as it was left? Looked at BEFORE touching it. A rebuild changes
# /boot legitimately, so anything that differs now happened outside a rebuild.
BOOT_SAID="$(boot_watch before 2>&1)"
BOOT_RC=$?
echo "$BOOT_SAID"
case "$BOOT_RC" in
  0)
    BOOT_BEFORE=clean
    BOOT_SHOWN="$(paint $GREEN CLEAN)"
    ;;
  3)
    BOOT_BEFORE="no list"
    BOOT_SHOWN="$(paint $YELLOW "NOT KNOWN YET")"
    ;;
  *)
    BOOT_BEFORE=DIFFERS
    BOOT_SHOWN="$(paint $RED "CHANGED OUTSIDE A REBUILD")"
    [ "$BOOT_RC" = 1 ] || BOOT_SHOWN="$(paint $RED "COULD NOT BE CHECKED")"
    tail -n 15 <<<"$BOOT_SAID" | sed 's/^/   /' >&3
    if ! ask "/BOOT: $([ "$BOOT_RC" = 1 ] && echo "CHANGED OUTSIDE A REBUILD" || echo "COULD NOT BE CHECKED"), GO ON"; then
      BOOT_RESULT="$BOOT_BEFORE - aborted"
      end
      exit 0
    fi
    ;;
esac

SPEC="$(detect_specialisation)"
N=$(($(cat "$COUNT_FILE" 2>/dev/null || echo 0) + 1))
WARP_ON=0
warp-cli --accept-tos status 2>/dev/null | grep -q "Connected" && WARP_ON=1

# The list of specialisations is read from the current system profile, so a new one shows up
# here by itself. TARGET: "" = base config (DESK), "<name>" = that specialisation, both
# activated live; "@boot" = GRUB only, the running system stays untouched.
TARGETS=("")
for link in /nix/var/nix/profiles/system/specialisation/*; do
  [ -e "$link" ] && TARGETS+=("$(basename "$link")")
done
TARGETS+=("@boot")
AT=0
for i in "${!TARGETS[@]}"; do [ "${TARGETS[$i]}" = "$SPEC" ] && AT=$i; done

DO_UPDATE=1
PAUSE_WARP=1
DO_PUSH=1

# ── The one screen ───────────────────────────────────────────────────────────
target_name() {
  case "$1" in
    "") echo DESK ;;
    "@boot") echo "GRUB ONLY, AT THE NEXT START" ;;
    *) echo "$1" ;;
  esac
}
on_off() { if [ "$1" = 1 ]; then paint $GREEN ON; else paint $DIM OFF; fi; }
choice() { printf '  %s  %-11s %s\e[K\n' "$(paint $BOLD "$1")" "$2" "$3"; }

say ""
say " $(paint $BOLD "THORNS REBUILD")   $(paint $DIM "T-$N")"
say ""
if [ "${#CHANGED[@]}" -eq 0 ]; then
  value CHANGES NONE
else
  [ "${#CHANGED[@]}" -eq 1 ] && files=FILE || files=FILES
  value CHANGES "${#CHANGED[@]} $files   $(paint $DIM "$(basename -a "${CHANGED[@]}" | head -n 6 | paste -sd ' ')")"
fi
value BOOTED "$(target_name "$SPEC")"
value /BOOT "$BOOT_SHOWN"
say ""

HIGH=0
while :; do
  TARGET="${TARGETS[$AT]}"
  if [ "$DO_UPDATE" = 0 ]; then
    warp="$(paint $DIM -)"
  elif [ "$WARP_ON" = 0 ]; then
    warp="$(paint $DIM "NOT CONNECTED")"
  elif [ "$PAUSE_WARP" = 1 ]; then
    warp="$(paint $YELLOW "OFF DURING THE UPDATE")"
  else
    warp="$(paint $GREEN "STAYS ON")"
  fi
  shown="$(
    [ "$LIVE" = 1 ] && [ "$HIGH" -gt 0 ] && printf '\e[%dA' "$HIGH"
    choice 1 UPDATE "$(on_off $DO_UPDATE)"
    choice 2 WARP "$warp"
    choice 3 "INSTALL TO" "$(target_name "$TARGET")"
    choice 4 PUSH "$(on_off $DO_PUSH)"
    printf '\e[K\n %s\e[K' "$(paint $DIM "Y START    1-4 CHANGE    ENTER QUIT")"
  )"
  printf '%s\n' "$shown" >&3
  HIGH=6
  IFS= read -r -s -n 1 key || key=""
  case "$key" in
    1) DO_UPDATE=$((1 - DO_UPDATE)) ;;
    2) PAUSE_WARP=$((1 - PAUSE_WARP)) ;;
    3) AT=$(((AT + 1) % ${#TARGETS[@]})) ;;
    4) DO_PUSH=$((1 - DO_PUSH)) ;;
    y | Y) break ;;
    "" | q | Q)
      end
      exit 0
      ;;
  esac
done
say ""
DRAWN=0
echo "CHOSEN: update=$DO_UPDATE pause_warp=$PAUSE_WARP target=${TARGET:-DESK} push=$DO_PUSH"

# GPU drivers (NVIDIA / PRIME) cannot be swapped cleanly in a running session; the change is
# only complete after a restart. Safer: "GRUB ONLY", and choose the entry there.
if [ "$TARGET" != "@boot" ] && [ "$TARGET" != "$SPEC" ]; then
  say " $(paint $YELLOW "$(target_name "$SPEC") -> $(target_name "$TARGET"): COMPLETE ONLY AFTER A RESTART")"
  if ! ask "SWITCH THE RUNNING SESSION"; then
    end
    exit 0
  fi
fi

# ── Work ─────────────────────────────────────────────────────────────────────
[ "$DO_PUSH" = 1 ] || MARK[PUSH]=off
if [ "$DO_UPDATE" = 1 ]; then
  do_update
else
  MARK[UPDATE]=off
  MARK[LISTS]=off
  draw
fi

if ! do_build "$@"; then
  RESULT="$(paint $RED "NOT BUILT"), SYSTEM UNCHANGED"
  call_user
  end
  exit 1
fi

# "Done. The new configuration is /nix/store/..."
NEW_TOP="$(grep -oE 'The new configuration is /nix/store/[^ ]+' "$REBUILD_LOG" | tail -n 1 | sed 's/.* //')"
[ -n "$TARGET" ] && [ -d "$NEW_TOP/specialisation/$TARGET" ] && NEW_TOP="$NEW_TOP/specialisation/$TARGET"
if [ -n "$NEW_TOP" ] && [ "$(readlink -f "$NEW_TOP/kernel")" != "$(readlink -f /run/booted-system/kernel)" ]; then
  RESTART="$(paint $YELLOW "NEEDED, NEW KERNEL")"
fi
say ""
value READY "T-$N   $(target_name "$TARGET")${RESTART:+   RESTART $RESTART}"
if ! ask "INSTALL"; then
  RESTART=""
  end
  exit 0
fi
NEEDS_RESTART="$RESTART"

begin INSTALL
do_rebuild "$@"
RC=$?
if [ "$RC" -eq 1 ]; then
  finish INSTALL bad "FAILED"
  show_error
  RESULT="$(paint $RED "NOT INSTALLED"), SYSTEM UNCHANGED"
  RESTART=""
  call_user
  end
  exit 1
fi
# RC 0 or 2: a new generation with label T-N is in GRUB. The counter,
# flake.lock and the list of /boot were already handled by boot_installed.
if [ "$RC" -eq 2 ]; then
  MARK[PUSH]=off # the change is not pushed before it ran
  finish INSTALL bad "IN GRUB, BUT NOT ACTIVE"
  show_error
  call_user
  end
  exit 1
fi
finish INSTALL ok "$(target_name "$TARGET")"
RESULT="$(paint $GREEN "T-$N INSTALLED")"
RESTART="$NEEDS_RESTART"
[ "$TARGET" = "@boot" ] && RESTART="$(paint $YELLOW NEEDED)"

if [ "$DO_PUSH" = 1 ]; then
  begin PUSH
  if $REPO/push.sh --no-nvim-sync ${COMMIT_MSG:+"$COMMIT_MSG"} </dev/null; then
    PUSH_RESULT="$(git -C $REPO log -1 --format=%h)"
    finish PUSH ok "$PUSH_RESULT"
  else
    PUSH_RESULT="$(paint $RED FAILED)  sudo /etc/nixos/push.sh"
    finish PUSH bad FAILED
    show_error
  fi
fi
end
