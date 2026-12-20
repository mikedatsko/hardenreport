#!/usr/bin/env bash
# setup-security.sh - first-time setup of the security report on a server
#
# It does, in order:
#   1. (optional) installs jq, curl and sysstat and enables sysstat
#   2. creates /etc/security-report.env (asks for the Resend key and addresses)
#   3. installs audit.sh and security-report.sh into /usr/local/sbin (update-security.sh)
#   4. creates the cron job /etc/cron.d/security-check and a logrotate rule
#   5. (optional) sends a test report
#
# Usage:
#   sudo bash setup-security.sh                       # asks for what it needs
#   sudo bash setup-security.sh --install-packages    # also apt install jq curl sysstat
#   sudo bash setup-security.sh --time 07:30          # daily run time, UTC server time (default 06:00)
#   sudo bash setup-security.sh --test                # send a test report at the end, without asking
#   sudo bash setup-security.sh --no-test             # do not send one, without asking
#   sudo bash setup-security.sh --keep-env            # keep an existing /etc/security-report.env as it is
#
# Values can also be passed as environment variables (for automation, no prompts):
#   RESEND_API_KEY=re_... MAIL_FROM="Name <a@b.com>" MAIL_TO=you@example.com sudo -E bash setup-security.sh
#
# It is safe to run again: the env file and the cron file are backed up first.

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)."; exit 1; }

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ENV_FILE=/etc/security-report.env
CRON_FILE=/etc/cron.d/security-check
LOGROTATE_FILE=/etc/logrotate.d/security-report
LOG=/var/log/security-report.log
BACKUP=/usr/local/sbin/backup
STAMP=$(date +%Y%m%d-%H%M%S)

PKGS=0; RUNTIME="06:00"; TEST=ask; KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --install-packages) PKGS=1; shift ;;
    --time)             RUNTIME="$2"; shift 2 ;;
    --test)             TEST=yes; shift ;;
    --no-test)          TEST=no; shift ;;
    --keep-env)         KEEP=1; shift ;;
    -h|--help)          sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

say()  { printf '\n== %s ==\n' "$1"; }
die()  { echo "ERROR: $1" >&2; exit 1; }
tty_in() { [ -t 0 ]; }

# Validate the run time and turn it into cron fields
[[ "$RUNTIME" =~ ^([01]?[0-9]|2[0-3]):([0-5][0-9])$ ]] || die "--time must look like HH:MM (24 hour), got '$RUNTIME'"
CRON_H=$((10#${BASH_REMATCH[1]})); CRON_M=$((10#${BASH_REMATCH[2]}))

for f in audit.sh security-report.sh update-security.sh; do
  [ -f "$HERE/$f" ] || die "$f not found in $HERE (copy all scripts into one folder first)"
done

# ---------------------------------------------------------------- 1. packages
say "1. Packages"
if [ "$PKGS" -eq 1 ]; then
  apt-get update -qq && apt-get install -y jq curl sysstat || die "apt install failed"
  if [ -f /etc/default/sysstat ]; then sed -i 's/^ENABLED="false"/ENABLED="true"/' /etc/default/sysstat; fi
  systemctl enable --now sysstat >/dev/null 2>&1 && echo "sysstat enabled"
else
  for c in jq curl; do command -v "$c" >/dev/null 2>&1 || die "$c is not installed (run again with --install-packages, or: apt install $c)"; done
  command -v sadf >/dev/null 2>&1 || echo "NOTE: sysstat is not installed, so the 24-hour usage section will be empty (use --install-packages)."
  echo "jq and curl are installed."
fi

# ---------------------------------------------------------------- 2. env file
say "2. $ENV_FILE"
# Existing values become the defaults (read in a subshell, so nothing leaks into this shell)
if [ -r "$ENV_FILE" ]; then
  OLD_KEY=$( . "$ENV_FILE" 2>/dev/null; printf '%s' "$RESEND_API_KEY")
  OLD_FROM=$(. "$ENV_FILE" 2>/dev/null; printf '%s' "$MAIL_FROM")
  OLD_TO=$(  . "$ENV_FILE" 2>/dev/null; printf '%s' "$MAIL_TO")
fi

if [ "$KEEP" -eq 1 ] && [ -r "$ENV_FILE" ]; then
  echo "Keeping the existing file (--keep-env)."
else
  KEY=${RESEND_API_KEY:-}; FROM=${MAIL_FROM:-}; TO=${MAIL_TO:-}
  if [ -z "$KEY" ] || [ -z "$FROM" ] || [ -z "$TO" ]; then
    tty_in || die "Missing values and no terminal to ask. Set RESEND_API_KEY, MAIL_FROM and MAIL_TO in the environment."
  fi
  if [ -z "$KEY" ]; then
    if [ -n "$OLD_KEY" ]; then
      read -r -s -p "Resend API key [Enter keeps the current one ending ...${OLD_KEY: -4}]: " KEY; echo
      KEY=${KEY:-$OLD_KEY}
    else
      read -r -s -p "Resend API key (input hidden): " KEY; echo
    fi
  fi
  [ -z "$FROM" ] && { read -r -p "From address, e.g. Security Report <security@yourdomain.com> [${OLD_FROM}]: " FROM; FROM=${FROM:-$OLD_FROM}; }
  [ -z "$TO" ]   && { read -r -p "Send the report to (one address) [${OLD_TO}]: " TO; TO=${TO:-$OLD_TO}; }

  [[ "$KEY" =~ ^re_[A-Za-z0-9_]+$ ]] || die "The API key should start with re_ (copy it from the Resend dashboard)."
  [[ "$FROM" == *?@?*.?* ]] || die "From address does not look like an email address."
  [[ "$TO" =~ ^[^[:space:]@,]+@[^[:space:]@,]+$ ]] || die "Recipient must be exactly one email address."

  if [ -e "$ENV_FILE" ]; then
    mkdir -p "$BACKUP" && chmod 700 "$BACKUP"
    cp -p "$ENV_FILE" "$BACKUP/security-report.env.$STAMP" && echo "Backed up the old file to $BACKUP/security-report.env.$STAMP"
  fi
  # %q quotes every value, so spaces and <> in the From address are safe when the file is sourced
  TMP=$(umask 077; mktemp "$(dirname "$ENV_FILE")/.security-report.env.XXXXXX") || die "cannot create temp file"
  { printf '# Used by /usr/local/sbin/security-report.sh (sourced by bash). Keep this file root-only (600).\n'
    printf 'RESEND_API_KEY=%q\nMAIL_FROM=%q\nMAIL_TO=%q\n' "$KEY" "$FROM" "$TO"; } > "$TMP"
  chown root:root "$TMP"; chmod 600 "$TMP"; mv -f "$TMP" "$ENV_FILE"
  echo "Written: $ENV_FILE (mode 600, root only). Key ends ...${KEY: -4}, from: $FROM, to: $TO"
fi
# Check the file loads and has all three values (without printing them)
( . "$ENV_FILE" 2>/dev/null && [ -n "$RESEND_API_KEY" ] && [ -n "$MAIL_FROM" ] && [ -n "$MAIL_TO" ] ) || die "$ENV_FILE does not define all of RESEND_API_KEY, MAIL_FROM, MAIL_TO"
unset KEY OLD_KEY

# ---------------------------------------------------------------- 3. scripts
say "3. Install the scripts"
bash "$HERE/update-security.sh" || die "update-security.sh failed (see above)"

# ---------------------------------------------------------------- 4. cron + logrotate
say "4. Cron job and log rotation"
if [ -e "$CRON_FILE" ]; then
  mkdir -p "$BACKUP" && chmod 700 "$BACKUP"
  cp -p "$CRON_FILE" "$BACKUP/security-check.cron.$STAMP" && echo "Backed up the old cron file to $BACKUP/security-check.cron.$STAMP"
fi
printf '%s %s * * * root /usr/local/sbin/security-report.sh >> %s 2>&1\n' "$CRON_M" "$CRON_H" "$LOG" > "$CRON_FILE"
chown root:root "$CRON_FILE"; chmod 644 "$CRON_FILE"
echo "Cron: $(cat "$CRON_FILE")"
touch "$LOG"; chmod 640 "$LOG"
cat > "$LOGROTATE_FILE" <<EOF
$LOG {
    weekly
    rotate 8
    compress
    missingok
    notifempty
    create 640 root root
}
EOF
chmod 644 "$LOGROTATE_FILE"
echo "Logrotate: $LOGROTATE_FILE (weekly, 8 kept)"
systemctl is-active cron >/dev/null 2>&1 || echo "WARNING: the cron service is not active (systemctl enable --now cron)."

# ---------------------------------------------------------------- 5. test
say "5. Test"
if [ "$TEST" = "ask" ]; then
  if tty_in; then read -r -p "Send a test report now? [y/N] " a; [[ "$a" =~ ^[Yy] ]] && TEST=yes || TEST=no; else TEST=no; fi
fi
if [ "$TEST" = "yes" ]; then
  /usr/local/sbin/security-report.sh && echo "Test sent. Check the inbox (and spam)." || echo "Test FAILED. Read the message above, or: tail $LOG"
else
  echo "Skipped. Test later with: sudo /usr/local/sbin/security-report.sh"
fi

printf '\nDone. The report runs daily at %02d:%02d (server time). Log: %s\n' "$CRON_H" "$CRON_M" "$LOG"
