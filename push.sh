#!/usr/bin/env bash
# /etc/nixos/push.sh - Git add + commit + push (single command)
# Usage:
#   sudo /etc/nixos/push.sh                  -> automatic message (date-time)
#   sudo /etc/nixos/push.sh "feat: new mod"  -> custom message
#   sudo /etc/nixos/push.sh --sync-nvim-only -> only mirror ~/.config/nvim
#   sudo /etc/nixos/push.sh --no-nvim-sync   -> skip nvim mirror, commit + push
set -e

cd /etc/nixos

SYNC_ONLY=0
NO_NVIM_SYNC=0
case "${1:-}" in
  --sync-nvim-only) SYNC_ONLY=1; shift ;;
  --no-nvim-sync)   NO_NVIM_SYNC=1; shift ;;
esac

# Nvim config yedegi (repo disindaki ~/.config/nvim'i dotfiles/ altina kopyalar)
# GUVENLIK (1 Aralik 2026): betik root calisir, kaynak ise kullanicinin
# klasoru. Kaynak bir sembolik baglanti olsaydi (or. ln -s /etc/nixos
# ~/.config/nvim, ya da nvim'i repodaki dotfiles/nvim'e baglamak) cp
# baglantinin KENDISINI kopyalar, sonraki "rm -rf .../.git" de baglantinin
# HEDEFINDEKI .git'i silerdi (/etc/nixos/.git dahil). Simdi:
#   - kaynak baglantiysa: yedek atlanir, gercek hedef gosterilir, eski
#     dotfiles/nvim yerinde kalir, push devam eder
#   - kopya once root'un /run altindaki gecici klasorune yapilir ve orada
#     tekrar bakilir (kontrol ile cp arasinda baglantiya cevrilirse yine
#     atlanir); .git sadece o kopyadan silinir, sonra yerine tasinir
if [ "$NO_NVIM_SYNC" -eq 0 ]; then
  NVIM_SRC=/home/m-arts/.config/nvim
  NVIM_DST=/etc/nixos/dotfiles/nvim
  if [ -L "$NVIM_SRC" ]; then
    echo "WARNING: $NVIM_SRC is a symbolic link -> $(readlink -f "$NVIM_SRC")"
    echo "         nvim backup SKIPPED (as root it could delete the link's target)."
    echo "         The old backup in dotfiles/nvim is kept. Push continues."
    echo ""
  elif [ -d "$NVIM_SRC" ]; then
    NVIM_TMP="$(mktemp -d /run/thorns-nvim.XXXXXX)"
    trap 'rm -rf "$NVIM_TMP"' EXIT
    cp -r "$NVIM_SRC" "$NVIM_TMP/nvim"
    if [ -L "$NVIM_TMP/nvim" ] || [ ! -d "$NVIM_TMP/nvim" ]; then
      echo "WARNING: $NVIM_SRC turned into a link while copying: nvim backup SKIPPED."
      echo "         The old backup in dotfiles/nvim is kept. Push continues."
      echo ""
    else
      rm -rf "$NVIM_TMP/nvim/.git"
      mkdir -p /etc/nixos/dotfiles
      rm -rf "$NVIM_DST"
      mv "$NVIM_TMP/nvim" "$NVIM_DST"
    fi
  fi
fi

[ "$SYNC_ONLY" -eq 1 ] && exit 0

MSG="${1:-"update: $(date '+%Y-%m-%d %H:%M')"}"

# Working-tree changes? Commit them first.
if [ -n "$(git status --porcelain)" ]; then
  echo "=== Changed files ==="
  git status --short
  echo ""
  git add -A
  git commit -m "$MSG"
fi

# Count AFTER committing, so this number is always accurate.
UNPUSHED=$(git rev-list --count '@{u}..HEAD' 2>/dev/null || echo 0)

if [ "$UNPUSHED" -eq 0 ]; then
  echo "No changes, push skipped."
  exit 0
fi

echo "=== $UNPUSHED unpushed commit(s), pushing ==="
git push

echo ""
echo "Push completed."
