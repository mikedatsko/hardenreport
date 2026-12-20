#!/usr/bin/env bash
# update-security.sh - install the scripts from this folder into /usr/local/sbin
#
#   audit.sh            -> /usr/local/sbin/security-check.sh   (the audit)
#   security-report.sh  -> /usr/local/sbin/security-report.sh  (the cron wrapper, runs 06:00)
#
# For each file it: checks the syntax, skips it if nothing changed, backs up the
# installed copy, then installs the new one (root:root, mode 700).
#
# Usage:
#   sudo bash update-security.sh             # install both
#   sudo bash update-security.sh --dry-run   # show what would change, change nothing
#   sudo bash update-security.sh --only check|report
#
# Note: the files in this folder are run by root from cron after this. Keep the
# folder writable only by trusted users.

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)."; exit 1; }

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DEST=/usr/local/sbin
BACKUP=$DEST/backup
DRY=0; ONLY="check,report"
while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY=1; shift ;;
    --only)    ONLY="$2"; shift 2 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

# name  source (in this folder)  destination
FILES="check|audit.sh|security-check.sh report|security-report.sh|security-report.sh"
STAMP=$(date +%Y%m%d-%H%M%S); RC=0; CHANGED=0

install_one() {   # $1 = source file, $2 = destination file
  local src="$HERE/$1" dst="$DEST/$2"
  if [ ! -f "$src" ]; then echo "SKIP  $2: $1 not found in $HERE"; RC=1; return; fi
  if ! bash -n "$src" 2>/dev/null; then echo "FAIL  $2: syntax error in $1 (nothing installed)"; bash -n "$src"; RC=1; return; fi
  head -1 "$src" | grep -q '^#!' || { echo "FAIL  $2: $1 has no #! line (nothing installed)"; RC=1; return; }
  if [ -f "$dst" ] && cmp -s "$src" "$dst"; then echo "OK    $2: already up to date"; return; fi
  if [ "$DRY" -eq 1 ]; then
    echo "WOULD install $1 -> $dst ($(wc -c < "$src") bytes; installed: $([ -f "$dst" ] && wc -c < "$dst" || echo none))"
    return
  fi
  if [ -f "$dst" ]; then
    mkdir -p "$BACKUP" && chmod 700 "$BACKUP"
    cp -p "$dst" "$BACKUP/$2.$STAMP" || { echo "FAIL  $2: backup failed (nothing installed)"; RC=1; return; }
  fi
  local tmp; tmp=$(mktemp "$DEST/.$2.XXXXXX") || { RC=1; return; }
  if install -m 700 -o root -g root "$src" "$tmp" && mv -f "$tmp" "$dst"; then
    echo "DONE  $2 updated$([ -f "$BACKUP/$2.$STAMP" ] && echo " (backup: $BACKUP/$2.$STAMP)")"
    CHANGED=1
  else
    rm -f "$tmp"; echo "FAIL  $2: install failed"; RC=1
  fi
}

for entry in $FILES; do
  IFS='|' read -r name src dst <<< "$entry"
  [[ ",$ONLY," == *",$name,"* ]] && install_one "$src" "$dst"
done

[ "$DRY" -eq 1 ] && echo "(dry run: nothing was changed)"
[ "$CHANGED" -eq 1 ] && echo "Tip: test now with: sudo $DEST/security-report.sh"
exit $RC
