#!/usr/bin/env bash
# /etc/nixos/rebuild.sh — Smart rebuild module
# Flow: git add -A -> status + confirm -> [lock] -> update? -> its price
#       + confirm -> dry rebuild
#       -> confirm -> pick switch target -> rebuild -> confirm -> push -> summary
# Rules:
#   - Update (optional, Enter = skip): "nix flake update" (all inputs) +
#     "flatpak update". flake.lock is backed up first and RESTORED if the
#     update is not installed (dry fails, rebuild fails, user aborts, Ctrl+C,
#     the terminal window is closed), so a broken update never stays behind
#     in the repo or reaches GitHub.
#   - Before the build with new versions: how much is downloaded and which
#     packages are COMPILED here (Enter = keep the old versions).
#   - If the NEW versions do not build, the broken packages are named and your
#     own changes are built with the OLD versions in the same run.
#   - New files are staged automatically (avoids the flake "does not exist" trap)
#   - Full output of every stage is shown in the terminal
#   - If dry fails (with the old versions too): no switch, no push
#   - If the rebuild fails: counter is not consumed, no push
#   - Enter = No on all y/N prompts (safe default); Enter on the target menu
#     = stay in the config you booted (safe default)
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
# NOTE: set -e is deliberately OMITTED — errors are caught so the summary can still be shown

COUNT_FILE=/etc/nixos/.rebuild-count
LOCK_FILE=/run/thorns-rebuild.lock

CONFIRM="not given"
DRY_RESULT="not run"
REBUILD_RESULT="not run"
PUSH_RESULT="not run"
GRUB_LABEL="-"
AIDE_RESULT="not run"
LOCK_RESULT="not acquired"
SPEC_RESULT="-"
TARGET_RESULT="-"
UPDATE_RESULT="not run"
WARP_RESULT="-"
WARP_PAUSED=0

# Update bookkeeping: LOCK_BACKUP holds the pre-update flake.lock while an
# update is pending; UPDATE_KEPT=1 once a generation built from it is in GRUB.
LOCK_BACKUP=""
UPDATE_KEPT=0

# Put the pre-update flake.lock back unless the update made it into GRUB.
# Called from summary(), which every exit path runs, so no path can leave a
# half-applied update behind.
revert_update() {
  [ -n "$LOCK_BACKUP" ] || return 0
  if [ "$UPDATE_KEPT" -eq 0 ]; then
    cp -f "$LOCK_BACKUP" /etc/nixos/flake.lock
    git -C /etc/nixos add flake.lock
    UPDATE_RESULT="${UPDATE_RESULT} -> flake.lock REVERTED (not installed)"
    echo ""
    echo ">>> Update was not installed: flake.lock restored to the previous version."
  fi
  rm -f "$LOCK_BACKUP"
  LOCK_BACKUP=""
}

# Bring WARP + the kill switch back if the update paused them. Called from
# summary(), which every exit path runs (success, failure, Ctrl+C).
warp_restore() {
  [ "$WARP_PAUSED" = 1 ] || return 0
  WARP_PAUSED=0
  echo ""
  echo "--- restoring WARP + kill switch ---"
  if SKIN SEAL TUN KS; then
    WARP_RESULT="paused for the update, restored"
  else
    WARP_RESULT="paused, RESTORE FAILED: run 'sudo SKIN SEAL'"
  fi
}

summary() {
  revert_update
  warp_restore
  echo ""
  echo "================= REBUILD SUMMARY ================="
  printf "%-16s: %s\n" "git add -A" "done"
  printf "%-16s: %s\n" "confirmation" "$CONFIRM"
  printf "%-16s: %s\n" "rebuild lock" "$LOCK_RESULT"
  printf "%-16s: %s\n" "booted" "$SPEC_RESULT"
  printf "%-16s: %s\n" "switch target" "$TARGET_RESULT"
  printf "%-16s: %s\n" "update" "$UPDATE_RESULT"
  printf "%-16s: %s\n" "WARP" "$WARP_RESULT"
  printf "%-16s: %s\n" "dry rebuild" "$DRY_RESULT"
  printf "%-16s: %s\n" "real rebuild" "$REBUILD_RESULT"
  printf "%-16s: %s\n" "GRUB label" "$GRUB_LABEL"
  printf "%-16s: %s\n" "AIDE (boot)" "$AIDE_RESULT"
  printf "%-16s: %s\n" "git push" "$PUSH_RESULT"
  echo "==================================================="
}

ask() {
  # 0 = yes, 1 = no. Enter = no (safe default)
  local answer
  read -r -p "$1 [y/N]: " answer
  case "$answer" in
    y|Y|yes|Yes|YES) return 0 ;;
    *) return 1 ;;
  esac
}

# Ctrl+C / kill / closed terminal: still run the summary, which reverts a
# pending update and brings WARP + the kill switch back.
# HUP (1 Dec 2026): closing the terminal window sends SIGHUP. It was not
# trapped, so the script died on the spot: flake.lock stayed updated and a
# paused WARP + kill switch stayed OFF until the next boot ("SKIN ROT TUN
# KS" has no timer; only ROT for the whole membrane has one).
# With the terminal gone every write to it fails, and a tool that cannot
# print can stop before doing its job (SKIN is Rust: println! panics and
# panic = "abort"), so the output goes to a log file first. Further
# signals are ignored meanwhile (also by the commands the summary runs),
# so a second Ctrl+C cannot cut the restore of WARP in half.
REBUILD_LOG=/var/log/thorns-rebuild.log
on_signal() {
  trap '' INT TERM HUP
  if [ "$1" = HUP ]; then
    exec >>"$REBUILD_LOG" 2>&1 </dev/null
    echo "=== $(date '+%F %T') rebuild.sh: terminal closed (SIGHUP) ==="
  fi
  echo ""
  echo ">>> Interrupted ($1)."
  summary
  exit 130
}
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

# Interactive target menu. Sets TARGET and TARGET_LABEL:
#   TARGET=""        -> base config (DESK), activated live
#   TARGET="<name>"  -> that specialisation, activated live
#   TARGET="@boot"   -> GRUB only, running system untouched
#   TARGET="@cancel" -> abort
# The list of specialisations is read from the current system profile, so a
# new specialisation shows up here automatically.
choose_target() {
  local link i choice mark default=1
  TARGET_NAMES=("")
  TARGET_LABELS=("DESK (base config)")
  for link in /nix/var/nix/profiles/system/specialisation/*; do
    [ -e "$link" ] || continue
    TARGET_NAMES+=("$(basename "$link")")
    TARGET_LABELS+=("$(basename "$link")")
  done
  TARGET_NAMES+=("@boot")
  TARGET_LABELS+=("GRUB only: change nothing now, apply at next reboot")

  for i in "${!TARGET_NAMES[@]}"; do
    if [ "${TARGET_NAMES[$i]}" = "$SPEC" ]; then default=$((i + 1)); fi
  done

  while true; do
    echo ""
    echo "=============== SWITCH TARGET ==============="
    echo "GRUB is always installed from the base config (all entries stay in the menu)."
    echo "Choose what the RUNNING session switches to:"
    for i in "${!TARGET_NAMES[@]}"; do
      mark=""
      if [ $((i + 1)) -eq "$default" ]; then mark="   <- booted (Enter)"; fi
      printf "  %d) %s%s\n" $((i + 1)) "${TARGET_LABELS[$i]}" "$mark"
    done
    echo "  0) cancel"
    read -r -p "Target [${default}]: " choice
    [ -z "$choice" ] && choice="$default"
    case "$choice" in
      0) TARGET="@cancel"; TARGET_LABEL="cancel"; return 0 ;;
      *[!0-9]*) echo "Invalid choice: $choice"; continue ;;
    esac
    if [ "$choice" -lt 1 ] || [ "$choice" -gt "${#TARGET_NAMES[@]}" ]; then
      echo "Invalid choice: $choice"
      continue
    fi
    TARGET="${TARGET_NAMES[$((choice - 1))]}"
    TARGET_LABEL="${TARGET_LABELS[$((choice - 1))]}"
    if [ "$TARGET" != "@boot" ] && [ "$TARGET" != "$SPEC" ]; then
      echo ""
      echo "WARNING: you booted '${SPEC:-DESK}' but picked '${TARGET_LABEL}'."
      echo "         GPU drivers (NVIDIA / PRIME) cannot be swapped cleanly in a"
      echo "         running session; the change is only complete after a reboot."
      echo "         Safer: pick 'GRUB only' and choose the entry in GRUB."
      if ! ask "Switch the running session to '${TARGET_LABEL}' anyway?"; then
        continue
      fi
    fi
    return 0
  done
}

# Runs once, right after "nixos-rebuild boot" put T-N into GRUB (do_rebuild),
# BEFORE the live activation: if that is interrupted (Ctrl+C, or the
# terminal dying while the session restarts) the new generation is still
# in GRUB, so flake.lock must stay (GRUB boots what was built from it), the
# counter must be consumed (else the next rebuild reuses T-N for another
# generation) and AIDE must take /boot as its new baseline (else the next
# pre-check reports /boot as changed outside a rebuild).
BOOT_INSTALLED=0
boot_installed() {
  [ "$BOOT_INSTALLED" = 1 ] && return 0
  BOOT_INSTALLED=1
  echo "$N" > "$COUNT_FILE"
  GRUB_LABEL="T-${N}"
  # Overwritten below once the live activation ends; stays if interrupted.
  REBUILD_RESULT="in GRUB, live activation not finished: reboot to apply"
  # The updated flake.lock is now what GRUB boots: keep it (it gets pushed).
  UPDATE_KEPT=1
  if command -v thorns-aide >/dev/null 2>&1; then
    if thorns-aide post-rebuild; then
      AIDE_RESULT="pre-check ${AIDE_CHECK}, baseline refreshed"
    else
      AIDE_RESULT="pre-check ${AIDE_CHECK}, baseline refresh FAILED"
    fi
  fi
}

# The real rebuild.
#   return 0: built + GRUB installed (+ live activation done, unless GRUB only)
#   return 1: build or GRUB install failed -> nothing changed
#   return 2: GRUB installed (new generation exists) but live activation
#             failed -> a reboot applies it
do_rebuild() {
  # 1) Build + set the profile + install GRUB from the BASE config.
  NIXOS_LABEL_VERSION=":-:-:T-${N}:-:-:" nixos-rebuild boot --flake /etc/nixos#portable --impure "$@" || return 1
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
    echo ">>> '${TARGET_LABEL}' not found in the new generation." >&2
    return 2
  fi
  echo ""
  echo ">>> GRUB installed from the base config. Activating '${TARGET_LABEL}' in the running session (test)..."
  # Same isolation nixos-rebuild uses: survives if the terminal or session restarts.
  systemd-run -E LOCALE_ARCHIVE --collect --no-ask-password --pipe --quiet \
    --service-type=exec --unit=nixos-rebuild-switch-to-configuration \
    "$target" test || return 2
  return 0
}

echo ""
echo "=============== 1/6 GIT PREP ==============="
/etc/nixos/push.sh --sync-nvim-only || true
git -C /etc/nixos add -A
echo "--- git status ---"
git -C /etc/nixos status
echo ""
echo "--- staged changes stat ---"
git -C /etc/nixos diff --cached --stat
echo ""

if ! ask "Continue with these changes?"; then
  CONFIRM="DENIED — aborted"
  summary
  exit 0
fi
CONFIRM="given"

# ── Rebuild lock ─────────────────────────────────────────────────────────────
# Guarantees that no second rebuild mutates /boot or flake.lock between the
# AIDE pre-check and the post-rebuild re-baseline (the 2026-10-25 race, back
# when an automatic weekly upgrade existed; removed 29 Nov 2026: updates are
# only done here, by hand). /run is tmpfs: no stale locks.
exec 9>"$LOCK_FILE"
if flock -n 9; then
  LOCK_RESULT="acquired"
else
  echo ""
  echo "=============== REBUILD LOCK BUSY ==============="
  echo "Another rebuild is running right now."
  if ask "Wait up to 10 minutes for the lock?"; then
    if flock -w 600 9; then
      LOCK_RESULT="acquired after wait"
    else
      LOCK_RESULT="timeout (10 min)"
      REBUILD_RESULT="skipped (lock timeout)"
      summary
      exit 1
    fi
  else
    LOCK_RESULT="busy — aborted"
    REBUILD_RESULT="skipped (user)"
    summary
    exit 0
  fi
fi

# AIDE: compare /boot with its baseline BEFORE touching it. A rebuild changes
# /boot legitimately, so anything that differs now happened outside a rebuild.
AIDE_CHECK="skipped"
if command -v thorns-aide >/dev/null 2>&1; then
  echo ""
  echo "=============== AIDE PRE-CHECK (/boot) ==============="
  if thorns-aide pre-rebuild --alert; then
    AIDE_CHECK="clean"
  else
    AIDE_CHECK="DIFFERS"
    if ! ask "AIDE: /boot changed outside a rebuild (see above). Continue anyway?"; then
      CONFIRM="aborted (AIDE /boot differs)"
      AIDE_RESULT="DIFFERS - aborted"
      summary
      exit 0
    fi
  fi
fi

# ── Booted config ────────────────────────────────────────────────────────────
SPEC="$(detect_specialisation)"
SPEC_RESULT="${SPEC:-DESK (base)}"
echo ""
echo "Booted: ${SPEC:-DESK (base)}"

# ── Optional update ──────────────────────────────────────────────────────────
# One quiet try of the whole update. If GitHub does not answer for one input
# (24 Nov 2026: 504 on Elegant-grub2-themes, plus ~250 lines of HTML error
# page in the log), the inputs are updated one by one and the ones that do
# not answer are skipped: the rest still gets updated, no waiting. nix's own
# output goes to a temp file; only "Updated input" lines and one short line
# per failure are shown. Skipped inputs: $SKIPPED (shown in the summary).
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
  local changes name repo old new lm age flag
  changes="$(third_party_changes "$1")"
  [ -n "$changes" ] || return 0
  echo ""
  echo "--- third-party inputs changed (their code runs as root / in the kernel) ---"
  while IFS=$'\t' read -r name repo old new lm; do
    age=$(( ($(date +%s) - lm) / 86400 ))
    flag=""
    [ "$age" -lt 14 ] && flag="  <-- only ${age} day(s) old"
    printf "  %-22s %s  %s -> %s  (%s)%s\n" "$name" "$repo" "${old:0:7}" \
      "${new:0:7}" "$(date -d "@$lm" +%F)" "$flag"
    [ "$old" != "-" ] && echo "      https://github.com/$repo/compare/$old...$new"
  done <<< "$changes"
  echo "Open the links to see what changed. Enter = keep the OLD versions of"
  echo "these inputs (nixpkgs is still updated)."
  ask "Accept these third-party updates?"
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
# user's own changes were not installed either. So the price is shown first,
# and a broken update no longer stops the rest.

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

# 0 = the new versions can be evaluated, 1 = not even that.
update_price() {
  local plan names count
  plan="$(nix_plan)" || {
    tail -n 20 <<< "$plan"
    return 1
  }
  names="$(grep -oE '/nix/store/[^ ]+\.drv$' <<< "$plan" | only_packages | drv_names)"
  count="$(grep -c . <<< "$names")"
  echo "DOWNLOAD : $(grep -m1 'will be fetched' <<< "$plan" | grep -oE '\(.*\)' | tr -d '()' | grep . || echo nothing)"
  echo "COMPILE  : ${count} packages on this computer"
  if [ "$count" -gt 0 ]; then
    head -n 24 <<< "$names" | paste -sd ' ' | fold -s -w 66 | sed 's/^/           /'
    [ "$count" -gt 24 ] && echo "           ... and $((count - 24)) more"
  fi
  return 0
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
# is slow, so it is never downloaded on a timer: only here, when asked, after
# showing the sizes. Unit: thorns-urlhaus (scanning.nix).
#   CURRENTLY = all virus lists on disk now (ClamAV + URLhaus)
#   NEW       = this download (asked from the server; else the last size)
#   WILL BE   = after it: the old list is REPLACED, not added
# The size request carries the key in its URL: curl reads that URL from
# stdin (--config -), so it never appears in the process list.
# fangfrisch exits 0 even when a download fails, so success = the file's
# modification time changed.
URLHAUS_FILE=/var/lib/urlhaus/urlhaus_clamav.ndb
URLHAUS_KEY=/var/lib/secrets/urlhaus.key
mb() { echo $(( ($1 + 500000) / 1000000 )); }
fsize() { stat -c %s "$1" 2>/dev/null || echo 0; }
lists_size() { du -scb /var/lib/clamav /var/lib/urlhaus 2>/dev/null | tail -n1 | cut -f1; }
urlhaus_remote_size() {
  command -v curl >/dev/null 2>&1 || return 1
  printf 'url = "https://urlhaus-api.abuse.ch/v2/files/exports/%s/urlhaus_clamav.ndb"\n' \
    "$(head -n1 "$URLHAUS_KEY")" \
    | curl -sfIL --max-time 15 --config - 2>/dev/null \
    | tr -d '\r' | awk 'tolower($1) == "content-length:" { n = $2 } END { if (n) print n; else exit 1 }'
}
urlhaus_step() {
  local before after old new total age note nnote
  [ -f "$URLHAUS_KEY" ] || return 0
  # Before 0.3.1 the unit wrote into ClamAV's folder, which made every scan slow.
  if ! systemctl cat thorns-urlhaus 2>/dev/null | grep '^StateDirectory=urlhaus$' >/dev/null; then
    return 0  # the new unit arrives with this rebuild; asked from the next one on
  fi
  old=$(fsize "$URLHAUS_FILE")
  before=$(stat -c %Y "$URLHAUS_FILE" 2>/dev/null || echo 0)
  total=$(lists_size)
  note="never downloaded"
  if [ "$before" != 0 ]; then
    age=$(( ($(date +%s) - before) / 86400 ))
    note="list now $(mb "$old") MB, ${age} day(s) old"
  fi
  if new=$(urlhaus_remote_size); then
    nnote="download"
  else
    new=$(( old > 0 ? old : 30000000 ))
    nnote="download, estimate: server did not say"
  fi
  echo ""
  echo "=============== URLHAUS (ABUSE.CH) UPDATE ==============="
  printf "CURRENTLY : %4s MB   (all virus lists; %s)\n" "$(mb "$total")" "$note"
  printf "NEW       : %4s MB   (%s)\n" "$(mb "$new")" "$nnote"
  printf "WILL BE   : %4s MB   (the old list is replaced, not added)\n" "$(mb $(( total - old + new )))"
  if ! ask "Update URLhaus?"; then
    UPDATE_RESULT="${UPDATE_RESULT}, urlhaus: skipped"
    return 0
  fi
  systemctl start thorns-urlhaus || true
  after=$(stat -c %Y "$URLHAUS_FILE" 2>/dev/null || echo 0)
  if [ "$after" != "$before" ] && [ "$after" != 0 ]; then
    total=$(lists_size)
    echo ">>> URLhaus updated: $(mb "$(fsize "$URLHAUS_FILE")") MB downloaded, all virus lists now $(mb "$total") MB."
    UPDATE_RESULT="${UPDATE_RESULT}, urlhaus: $(mb "$(fsize "$URLHAUS_FILE")") MB"
  else
    echo ">>> URLhaus NOT updated. Log: sudo journalctl -u thorns-urlhaus"
    echo "    (its URLs contain the key: mask it before sharing the log)"
    UPDATE_RESULT="${UPDATE_RESULT}, urlhaus: FAILED"
  fi
}

# YARA rules for SPINE (YARA Forge "core"): about 2 MB, a new release every
# week. Asked only when there is a release that is not here yet.
# Unit: thorns-yara (modules/security/spine/yara.nix).
YARA_DIR=/var/lib/spine-yara
YARA_LATEST=https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip
yara_step() {
  local have latest size
  # The unit arrives with the rebuild that brings SPINE 0.4.1.
  systemctl cat thorns-yara >/dev/null 2>&1 || return 0
  command -v curl >/dev/null 2>&1 || return 0
  have=$(head -n1 "$YARA_DIR/release" 2>/dev/null || true)
  # ".../releases/download/20261220/yara-forge-rules-core.zip"
  latest=$(curl -sfI --max-time 15 -o /dev/null -w '%{redirect_url}' "$YARA_LATEST" 2>/dev/null || true)
  latest=${latest%/*}
  latest=${latest##*/}
  echo ""
  echo "=============== YARA RULES (YARA FORGE) UPDATE ==============="
  if [ -z "$latest" ]; then
    echo ">>> GitHub did not answer; keeping release ${have:-none}."
    UPDATE_RESULT="${UPDATE_RESULT}, yara: no answer"
    return 0
  fi
  if [ "$have" = "$latest" ]; then
    echo ">>> Up to date (release $have)."
    UPDATE_RESULT="${UPDATE_RESULT}, yara: already up to date"
    return 0
  fi
  size=$(curl -sfIL --max-time 15 "$YARA_LATEST" 2>/dev/null \
    | tr -d '\r' | awk 'tolower($1) == "content-length:" { n = $2 } END { print n + 0 }' || true)
  printf "CURRENTLY : %s\n" "${have:-none}"
  printf "NEW       : %s   (download: %s MB)\n" "$latest" "$(awk -v b="${size:-0}" 'BEGIN { printf "%.1f", b / 1e6 }')"
  if ! ask "Update the YARA rules?"; then
    UPDATE_RESULT="${UPDATE_RESULT}, yara: skipped"
    return 0
  fi
  if systemctl start thorns-yara; then
    have=$(head -n1 "$YARA_DIR/release" 2>/dev/null || true)
    echo ">>> YARA rules updated: release $have."
    UPDATE_RESULT="${UPDATE_RESULT}, yara: $have"
  else
    echo ">>> YARA rules NOT updated, the old ones stay. Log: sudo journalctl -u thorns-yara"
    UPDATE_RESULT="${UPDATE_RESULT}, yara: FAILED"
  fi
}

# Runs inside the rebuild lock.
# Enter = skip: the rebuild uses exactly the versions already in flake.lock.
echo ""
echo "=============== 2/6 UPDATE (optional) ==============="
echo "y     : update ALL flake inputs (nixpkgs, nix-flatpak, serpantinum,"
echo "        excalibur-wmi...) + Flatpak apps, then build with the new versions."
echo "        Third-party inputs (all but nixpkgs) are listed and need a 2nd y."
echo "        URLhaus list (SPINE, ~66 MB) is offered separately, with sizes."
echo "        YARA rules (SPINE, ~2 MB) too, if there is a new release."
echo "Enter : skip, build with the current versions (nothing is downloaded)."
if ask "Update packages before building?"; then
  # Optional: downloads over WARP are slow (new connections stall for seconds;
  # 29 Nov 2026: crates.io 4.5 s per file, a 773-package update timed out).
  # Nix checks the hash of every download, so skipping the tunnel costs only
  # privacy of WHICH hosts are contacted (cache.nixos.org, github, crates.io).
  # Enter = keep WARP. Restored automatically at the end (warp_restore).
  if warp-cli --accept-tos status 2>/dev/null | grep -q "Connected"; then
    echo ""
    echo "WARP is on. Big downloads over WARP are slow; every download is"
    echo "hash-checked by Nix either way. Paused WARP + kill switch come back"
    echo "automatically at the end (also on failure or Ctrl+C)."
    if ask "Pause WARP + kill switch during the update and build?"; then
      if SKIN ROT TUN KS; then
        WARP_PAUSED=1
        WARP_RESULT="paused for the update"
      else
        WARP_RESULT="pause FAILED, stayed on WARP"
      fi
    else
      WARP_RESULT="kept on (user)"
    fi
  fi
  LOCK_BACKUP="$(mktemp /run/thorns-flake.lock.XXXXXX)"
  cp -f /etc/nixos/flake.lock "$LOCK_BACKUP"
  echo ""
  echo "--- nix flake update ---"
  if flake_update; then
    TP_NOTE=""
    if ! cmp -s "$LOCK_BACKUP" /etc/nixos/flake.lock \
      && ! review_third_party "$LOCK_BACKUP"; then
      cp -f "$LOCK_BACKUP" /etc/nixos/flake.lock
      TP_NOTE=", third-party: KEPT old (not accepted)"
      echo ""
      echo "--- nix flake update nixpkgs (third-party inputs stay as they were) ---"
      nixpkgs_only_update || TP_NOTE="${TP_NOTE}, nixpkgs: FAILED"
    fi
    git -C /etc/nixos add flake.lock
    if cmp -s "$LOCK_BACKUP" /etc/nixos/flake.lock; then
      UPDATE_RESULT="flake: already up to date${TP_NOTE}"
      rm -f "$LOCK_BACKUP"
      LOCK_BACKUP=""
    else
      UPDATE_RESULT="flake: updated${TP_NOTE}"
    fi
    if [ "$FLAKE_UNCHECKED" = 1 ]; then
      UPDATE_RESULT="${UPDATE_RESULT/already up to date/NOT CHECKED, GitHub did not answer}"
      UPDATE_RESULT="${UPDATE_RESULT/flake: updated/flake: updated, some inputs NOT CHECKED}"
    fi
    [ -n "$SKIPPED" ] && UPDATE_RESULT="${UPDATE_RESULT} (skipped:${SKIPPED})"
  else
    # No internet / GitHub rate limit etc.: put the old lock back right away
    # and carry on with the current versions.
    cp -f "$LOCK_BACKUP" /etc/nixos/flake.lock
    rm -f "$LOCK_BACKUP"
    LOCK_BACKUP=""
    UPDATE_RESULT="flake: FAILED (kept current versions)"
    echo ">>> nix flake update FAILED. Continuing with the current versions."
  fi

  # Flatpak apps are not part of the Nix generation, so a failed rebuild
  # cannot roll them back; Flathub updates them independently anyway.
  if command -v flatpak >/dev/null 2>&1; then
    echo ""
    echo "--- flatpak update ---"
    if flatpak update -y --noninteractive; then
      UPDATE_RESULT="${UPDATE_RESULT}, flatpak: updated"
    else
      UPDATE_RESULT="${UPDATE_RESULT}, flatpak: FAILED"
      echo ">>> flatpak update FAILED (the rebuild continues)."
    fi
  fi
  urlhaus_step
  yara_step
else
  UPDATE_RESULT="skipped (user)"
fi

# Candidate GRUB label (written to file only if the rebuild succeeds)
N=$(( $(cat "$COUNT_FILE" 2>/dev/null || echo 0) + 1 ))

# The old versions are back, so the tunnel can come back too.
use_old_versions() {
  revert_update
  warp_restore
}

if [ -n "$LOCK_BACKUP" ]; then
  echo ""
  echo "=============== PRICE OF THE UPDATE ==============="
  if ! update_price; then
    echo ">>> The new versions do not even evaluate."
    UPDATE_RESULT="${UPDATE_RESULT}, does not evaluate"
    use_old_versions
  else
    echo "Enter = keep the OLD versions; your own changes are built with them."
    if ! ask "Build with the NEW versions?"; then
      UPDATE_RESULT="${UPDATE_RESULT}, not wanted"
      use_old_versions
    fi
  fi
fi

dry_rebuild() {
  NIXOS_LABEL_VERSION=":-:-:T-${N}:-:-:" nixos-rebuild dry-activate --flake /etc/nixos#portable --impure "$@"
}

echo ""
echo "=============== 3/6 DRY REBUILD ================"
echo "dry-activate: fully builds the config + prints a change report."
echo "NOTHING is applied: counter, GRUB and the running system stay untouched."
echo "Candidate GRUB label: T-${N} (dry and real rebuild use the same label)"
echo "NOTE: the dry report is computed for the BASE config (DESK). The real"
echo "      rebuild installs GRUB from it and then activates the target you pick."
echo ""
DRY_OK=0
if [ -z "$LOCK_BACKUP" ]; then
  dry_rebuild "$@" && DRY_OK=1
# --keep-going: one run finds every broken package, not one per day.
elif dry_rebuild --keep-going "$@"; then
  DRY_OK=1
else
  echo ""
  echo ">>> The NEW versions do not build. Looking for the broken packages..."
  BROKEN="$(broken_packages)"
  BROKEN="$(head -n 10 <<< "$BROKEN" | paste -sd ' ')"
  echo "BROKEN   : ${BROKEN:-see the error above}"
  UPDATE_RESULT="${UPDATE_RESULT}, BROKEN: ${BROKEN:-see the error}"
  use_old_versions
  if git -C /etc/nixos diff --cached --quiet HEAD; then
    echo ">>> Nothing else has changed: there is nothing to build."
  else
    echo ""
    echo "======== 3/6 DRY REBUILD, WITH THE OLD VERSIONS ========"
    dry_rebuild "$@" && DRY_OK=1
  fi
fi
if [ "$DRY_OK" = 1 ]; then
  DRY_RESULT="SUCCESS"
  echo ""
  echo ">>> Dry rebuild PASSED."
else
  DRY_RESULT="FAILED"
  echo ""
  echo ">>> Dry rebuild FAILED! Inspect the error above. System unchanged."
  summary
  exit 1
fi

if ! ask "Proceed with the real rebuild?"; then
  REBUILD_RESULT="skipped (user)"
  summary
  exit 0
fi

choose_target
if [ "$TARGET" = "@cancel" ]; then
  TARGET_RESULT="cancelled"
  REBUILD_RESULT="skipped (user)"
  summary
  exit 0
fi
case "$TARGET" in
  "")     TARGET_RESULT="DESK (live)" ;;
  "@boot") TARGET_RESULT="GRUB only (apply at next reboot)" ;;
  *)      TARGET_RESULT="${TARGET} (live)" ;;
esac

echo ""
echo "============ 4/6 REAL REBUILD + SWITCH ============"
echo ""
do_rebuild "$@"
RC=$?

if [ "$RC" -eq 1 ]; then
  REBUILD_RESULT="FAILED"
  GRUB_LABEL="T-${N} (not consumed)"
  echo ""
  echo ">>> Rebuild FAILED! Counter not written (T-${N} not consumed)."
  echo ">>> System keeps running the previous config. No push will be made."
  summary
  exit 1
fi

# RC 0 or 2: a new generation with label T-N is in GRUB. The counter,
# flake.lock and the AIDE baseline were already handled by boot_installed
# (called from do_rebuild right after the GRUB install).

if [ "$RC" -eq 2 ]; then
  REBUILD_RESULT="PARTIAL: in GRUB, live activation FAILED"
  echo ""
  echo ">>> T-${N} is installed in GRUB, but activating '${TARGET_LABEL}' live FAILED."
  echo ">>> Reboot and pick it in GRUB to apply. No push will be made."
  summary
  exit 1
fi

REBUILD_RESULT="SUCCESS"
echo ""
if [ "$TARGET" = "@boot" ]; then
  echo ">>> T-${N} installed in GRUB. Running system unchanged: reboot to apply."
else
  echo ">>> Rebuild PASSED, running session is now '${TARGET_LABEL}'. Counter written: T-${N}"
fi

if ! ask "Push to GitHub?"; then
  PUSH_RESULT="skipped (user)"
  summary
  exit 0
fi

echo ""
echo "=============== 5/6 GIT PUSH ================"
read -r -p "Commit message (empty = automatic date-time): " COMMIT_MSG
echo ""
if [ -n "$COMMIT_MSG" ]; then
  if /etc/nixos/push.sh --no-nvim-sync "$COMMIT_MSG"; then
    PUSH_RESULT="SUCCESS"
  else
    PUSH_RESULT="FAILED"
  fi
else
  if /etc/nixos/push.sh --no-nvim-sync; then
    PUSH_RESULT="SUCCESS"
  else
    PUSH_RESULT="FAILED"
  fi
fi

echo ""
echo "================= 6/6 DONE ================="
summary
