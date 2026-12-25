{ config, lib, pkgs, ... }:
let
  cscan = pkgs.writeShellApplication {
    name = "CSCAN";
    excludeShellChecks = [ "SC2016" "SC2002" ];
    runtimeInputs = with pkgs; [ clamav findutils coreutils gnugrep gawk ];
    text = ''
      CHUNK="''${CSCAN_CHUNK:-200}"
      JOBS="''${CSCAN_JOBS:-6}"
      LOG=/var/log/cscan.log

      usage() {
        echo "Usage: sudo CSCAN <mode|path...> [--SKIP <path>]... [--FAST] [--TERMINATE]"
        echo ""
        echo "Modes:"
        echo "  -ROT          Scan root (/), excluding /home"
        echo "  -BOT          Scan /boot"
        echo "  -HOME         Scan /home"
        echo "  -RAW          Scan everything: / + /home + /boot + removable media"
        echo "  <path...>     Scan specific file(s) or directory(ies)"
        echo ""
        echo "Options:"
        echo "  --SKIP <path> Skip path and its subtree (repeatable)"
        echo "  --FAST        Skip /nix/store and Flatpak install directories"
        echo "  --TERMINATE   Permanently delete detected threats after scan"
      }

      if [ "$(id -u)" -ne 0 ]; then
        echo "CSCAN: root required (run: sudo CSCAN ...)" >&2
        exit 1
      fi

      TERMINATE=0
      FAST=0
      SKIPS=()
      ARGS=()
      while [ $# -gt 0 ]; do
        case "''${1^^}" in
          --TERMINATE|-TERMINATE) TERMINATE=1 ;;
          --FAST|-FAST) FAST=1 ;;
          --SKIP=*|-SKIP=*) SKIPS+=("''${1#*=}") ;;
          --SKIP|-SKIP)
            if [ $# -lt 2 ]; then
              echo "CSCAN: --SKIP requires a path." >&2
              exit 1
            fi
            SKIPS+=("$2")
            shift
            ;;
          *) ARGS+=("$1") ;;
        esac
        shift
      done

      if [ "$FAST" -eq 1 ]; then
        for d in /nix/store /var/lib/flatpak /home/*/.local/share/flatpak; do
          if [ -e "$d" ]; then SKIPS+=("$d"); fi
        done
      fi

      if [ ''${#ARGS[@]} -eq 0 ]; then
        usage
        exit 1
      fi
      set -- "''${ARGS[@]}"

      SKIPREAL=()
      for s in "''${SKIPS[@]}"; do
        if [ ! -e "$s" ]; then
          echo "CSCAN: warning: skip path not found, ignored: $s" >&2
          continue
        fi
        r="$(realpath "$s")"
        if [ "$r" = "/" ]; then
          echo "CSCAN: --SKIP / would scan nothing, refused." >&2
          exit 1
        fi
        SKIPREAL+=("$r")
      done

      MODE="''${1^^}"
      MODE="''${MODE#-}"
      MODE="''${MODE#-}"

      TMP="$(mktemp -d)"
      trap 'rm -rf "$TMP"' EXIT

      media_dirs() {
        for m in /run/media/*/*; do
          if [ -d "$m" ]; then echo "$m"; fi
        done
      }

      case "$MODE" in
        H|HELP)
          usage
          exit 0
          ;;
        ROT)
          LABEL="ROT (/ excluding /home)"
          find / -xdev -path /home -prune -o -type f -print > "$TMP/all" 2>/dev/null || true
          ;;
        BOT)
          LABEL="BOT (/boot)"
          find /boot -xdev -type f -print > "$TMP/all" 2>/dev/null || true
          ;;
        HOME)
          LABEL="HOME (/home)"
          find /home -xdev -type f -print > "$TMP/all" 2>/dev/null || true
          ;;
        RAW)
          LABEL="RAW (/ + /home + /boot + removable media)"
          {
            find / -xdev -type f -print 2>/dev/null || true
            find /boot -xdev -type f -print 2>/dev/null || true
            media_dirs | while read -r m; do
              find "$m" -xdev -type f -print 2>/dev/null || true
            done
          } > "$TMP/all"
          ;;
        *)
          TARGETS=()
          for t in "$@"; do
            if [ ! -e "$t" ]; then
              echo "CSCAN: path not found: $t" >&2
              usage
              exit 1
            fi
            TARGETS+=("$(realpath "$t")")
          done
          LABEL="CUSTOM (''${TARGETS[*]})"
          find "''${TARGETS[@]}" -xdev -type f -print > "$TMP/all" 2>/dev/null || true
          ;;
      esac

      SKIPPED=0
      if [ ''${#SKIPREAL[@]} -gt 0 ]; then
        BEFORE="$(wc -l < "$TMP/all")"
        printf '%s\n' "''${SKIPREAL[@]}" > "$TMP/skip"
        awk -v skipfile="$TMP/skip" -v cntfile="$TMP/skipcount" '
          BEGIN {
            while ((getline line < skipfile) > 0) {
              sub(/\/+$/, "", line)
              if (line != "") { n++; skip[n] = line; cnt[n] = 0 }
            }
            close(skipfile)
          }
          {
            for (i = 1; i <= n; i++) {
              if ($0 == skip[i] || index($0, skip[i] "/") == 1) { cnt[i]++; next }
            }
            print
          }
          END {
            for (i = 1; i <= n; i++) print cnt[i], skip[i] > cntfile
          }
        ' "$TMP/all" > "$TMP/kept"
        mv "$TMP/kept" "$TMP/all"
        SKIPPED=$(( BEFORE - $(wc -l < "$TMP/all") ))
      fi

      TOTAL="$(wc -l < "$TMP/all")"
      echo "CSCAN ── $LABEL"
      printf '  %-10s %d files  |  %d workers  |  %d skipped\n' "Target:" "$TOTAL" "$JOBS" "$SKIPPED"
      if [ -f "$TMP/skipcount" ]; then
        while read -r c p; do
          printf '  %-10s %s (%d files)\n' "Skipped:" "$p" "$c"
        done < "$TMP/skipcount"
      fi
      if [ "$TERMINATE" -eq 1 ]; then
        echo "  WARNING:   --TERMINATE active; detected threats will be deleted."
      fi
      echo ""

      if [ "$TOTAL" -eq 0 ]; then
        echo "Nothing to scan."
        exit 0
      fi

      split -l "$CHUNK" -d -a 5 "$TMP/all" "$TMP/chunk."
      START="$(date +%s)"
      START_DATE="$(date '+%Y-%m-%d %H:%M:%S')"

      # "Encrypted" and "limit exceeded" are no viruses: ClamAV only says that it could
      # not look inside (scanning.nix). Such a file must never be reported here, and
      # above all never be deleted by --TERMINATE.
      (
        find "$TMP" -maxdepth 1 -name 'chunk.[0-9]*' ! -name '*.*.*' -print0 |
          xargs -0 -P "$JOBS" -I{} sh -c \
            'clamdscan --fdpass --infected --no-summary --file-list="$1" > "$1.raw" 2>&1; echo $? > "$1.code"; grep -vE ": Heuristics\.(Encrypted|Limits\.Exceeded)\..* FOUND$" "$1.raw" > "$1.out"; mv "$1.code" "$1.rc"' _ {}
      ) &
      BG=$!

      SHOWPATH=0
      if [ -t 1 ]; then SHOWPATH=1; fi
      FRONT=0
      CURPATH=""
      DONE=0
      INFECTED=0
      declare -A SEEN=()

      current_path() {
        local cf
        while :; do
          printf -v cf '%s/chunk.%05d' "$TMP" "$FRONT"
          [ -e "$cf.rc" ] || break
          FRONT=$((FRONT + 1))
        done
        CURPATH=""
        if [ -f "$cf" ]; then read -r CURPATH < "$cf" || true; fi
      }

      progress() {
        local rc base hit now elapsed rate pct filled bar
        for rc in "$TMP"/chunk.*.rc; do
          [ -e "$rc" ] || continue
          if [ -z "''${SEEN["$rc"]:-}" ]; then
            SEEN["$rc"]=1
            base="''${rc%.rc}"
            DONE=$((DONE + $(wc -l < "$base")))
            hit="$(grep -c ' FOUND$' "$base.out" 2>/dev/null || true)"
            INFECTED=$((INFECTED + hit))
          fi
        done
        now="$(date +%s)"
        elapsed=$((now - START))
        if [ "$elapsed" -gt 0 ]; then rate=$((DONE / elapsed)); else rate=0; fi
        pct=$((DONE * 100 / TOTAL))
        filled=$((pct * 30 / 100))
        bar="$(printf '%*s' "$filled" "" | tr ' ' '#')"
        printf '\r\033[K[%-30s] %3d%%  %d/%d  %d/s  threats: %d  %ds' \
          "$bar" "$pct" "$DONE" "$TOTAL" "$rate" "$INFECTED" "$elapsed"
        if [ "$SHOWPATH" -eq 1 ]; then
          current_path
          read -r _ COLS < <(stty size 2>/dev/null || echo "0 80")
          if [ "$COLS" -lt 30 ]; then COLS=80; fi
          WMAX=$((COLS - 12))
          P="''${CURPATH//[[:cntrl:]]/}"
          if [ ''${#P} -gt "$WMAX" ]; then
            P="...''${P: -$((WMAX - 3))}"
          fi
          printf '\n\033[K  current: %s\033[A' "$P"
        fi
      }

      while kill -0 "$BG" 2>/dev/null; do
        progress
        sleep 0.5
      done
      wait "$BG" || true
      progress
      if [ "$SHOWPATH" -eq 1 ]; then printf '\n\033[K'; fi
      echo ""

      END_DATE="$(date '+%Y-%m-%d %H:%M:%S')"
      ELAPSED=$(( $(date +%s) - START ))

      ERRORS=0
      for rc in "$TMP"/chunk.*.rc; do
        [ -e "$rc" ] || continue
        if [ "$(cat "$rc")" -ge 2 ]; then
          ERRORS=$((ERRORS + 1))
        fi
      done

      cat "$TMP"/chunk.*.out 2>/dev/null | grep ' FOUND$' > "$TMP/found" || true
      cat "$TMP"/chunk.*.out 2>/dev/null | grep '^ERROR' > "$TMP/errlines" || true
      FOUND_COUNT="$(wc -l < "$TMP/found")"
      ERR_FILES="$(wc -l < "$TMP/errlines")"

      echo ""
      if [ "$FOUND_COUNT" -gt 0 ]; then
        echo "--- DETECTED THREATS ---"
        cat "$TMP/found"
        while IFS= read -r line; do
          printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$line" >> "$LOG"
        done < "$TMP/found"
        echo ""
      fi

      REMOVED=0
      REMOVE_FAILED=0
      if [ "$TERMINATE" -eq 1 ] && [ "$FOUND_COUNT" -gt 0 ]; then
        echo "--- TERMINATE: REMOVING THREATS ---"
        while IFS= read -r line; do
          f="''${line%: *}"
          if rm -f -- "$f" 2>/dev/null && [ ! -e "$f" ]; then
            REMOVED=$((REMOVED + 1))
            echo "REMOVED : $f"
            printf '%s  REMOVED %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$f" >> "$LOG"
          else
            REMOVE_FAILED=$((REMOVE_FAILED + 1))
            echo "FAILED  : $f (read-only filesystem or permission denied)" >&2
          fi
        done < "$TMP/found"
        echo ""
      fi

      if [ "$ERR_FILES" -gt 0 ]; then
        echo "--- INACCESSIBLE FILES (first 5) ---"
        head -n 5 "$TMP/errlines"
        echo ""
      fi

      DATA="$(tr '\n' '\0' < "$TMP/all" | xargs -0 stat -c %s 2>/dev/null | awk '{s+=$1} END{printf "%.2f MiB", s/1048576}' || true)"
      ENGINE="$(clamdscan --version 2>/dev/null | head -n 1 || true)"

      echo "----------- SCAN SUMMARY -----------"
      printf '%-20s %s\n' "Engine:" "''${ENGINE:-unknown}"
      printf '%-20s %d\n' "Scanned files:" "$TOTAL"
      printf '%-20s %d\n' "Skipped files:" "$SKIPPED"
      printf '%-20s %d\n' "Infected files:" "$FOUND_COUNT"
      if [ "$TERMINATE" -eq 1 ]; then
        printf '%-20s %d\n' "Removed files:" "$REMOVED"
        printf '%-20s %d\n' "Remove failed:" "$REMOVE_FAILED"
      fi
      printf '%-20s %d\n' "Inaccessible files:" "$ERR_FILES"
      printf '%-20s %d\n' "Failed chunks:" "$ERRORS"
      printf '%-20s %s\n' "Data scanned:" "''${DATA:-?}"
      printf '%-20s %ds (%dm %ds)\n' "Elapsed:" "$ELAPSED" "$((ELAPSED / 60))" "$((ELAPSED % 60))"
      printf '%-20s %s\n' "Started:" "$START_DATE"
      printf '%-20s %s\n' "Finished:" "$END_DATE"

      if [ "$FOUND_COUNT" -gt 0 ] && [ "$TERMINATE" -eq 0 ]; then
        echo ""
        echo "To delete detected threats, re-run the same command with --TERMINATE."
      fi

      if [ "$FOUND_COUNT" -gt 0 ]; then exit 1; fi
      if [ "$ERRORS" -gt 0 ]; then exit 2; fi
    '';
  };
in
{
  environment.systemPackages = [ cscan ];
}
