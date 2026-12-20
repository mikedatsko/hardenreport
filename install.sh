#!/usr/bin/env bash
# install.sh - unattended installer for the security report (cloud-init / user-data / Dockerfile / VM image)
#
# It runs with no terminal and no questions. It does, in order:
#   1. waits for apt locks, installs jq, curl, sysstat, ca-certificates, cron
#   2. gets the scripts: from the folder next to this file, or downloads a tarball
#   3. runs setup-security.sh (env file, /usr/local/sbin scripts, cron, logrotate)
#
# Settings (environment variables):
#   RESEND_API_KEY   MANDATORY  Resend API key (re_...)
#   MAIL_FROM        MANDATORY   e.g. "Security Report <security@yourdomain.com>"
#   MAIL_TO          MANDATORY   one address
#   HR_TIME          optional   daily run time HH:MM, server time (default 06:00)
#   HR_TEST          optional   1 = send a test email at the end (default 0)
#   HR_REPO          GitHub "owner/repo"; mandatory unless HR_SOURCE_URL is set or the scripts are next to install.sh
#   HR_REF           optional   branch, tag or commit (default main). Use a tag or commit for repeatable builds.
#   HR_TOKEN         optional   GitHub token, only for a private repo (read-only, short life)
#   HR_SOURCE_URL    optional   direct URL of a .tar.gz of this folder; replaces HR_REPO/HR_REF
#   HR_SHA256        optional   expected SHA-256 of the tarball; the install stops if it differs
#
# Examples:
#   # cloud-init user-data (EC2, droplet, VM): the first line must be #!/bin/bash
#   #!/bin/bash
#   export RESEND_API_KEY=re_xxx MAIL_FROM="Security <sec@example.com>" MAIL_TO=me@example.com
#   curl -fsSL https://raw.githubusercontent.com/OWNER/REPO/REF/install.sh | bash
#
#   # Dockerfile / image build (no systemd: cron is installed, but only runs if the container runs cron)
#   RUN RESEND_API_KEY=... bash install.sh
#
# If a mandatory variable is missing or empty, it stops with an error before it changes anything.
# Safe to run again (the old env file is backed up, then replaced). Output goes to the screen and to /var/log/security-install.log.
# The key is never printed (only its last 4 characters, by setup-security.sh).
# Note: user-data can be read from the cloud metadata service. Use a key made for this server.

set -uo pipefail

[ "$(id -u)" -eq 0 ] || { echo "install.sh ERROR: run as root" >&2; exit 1; }
LOG=/var/log/security-install.log
if [ "${HR_LOGGING:-0}" != 1 ]; then
  export HR_LOGGING=1
  exec > >(tee -a "$LOG") 2>&1
fi

die() { echo "install.sh ERROR: $1" >&2; exit 1; }
say() { printf '\n== %s ==\n' "$1"; }

echo "install.sh started $(date -u +%FT%TZ)"

: "${RESEND_API_KEY:=}" "${MAIL_FROM:=}" "${MAIL_TO:=}"
HR_TIME=${HR_TIME:-06:00}
HR_TEST=${HR_TEST:-0}
HR_REPO=${HR_REPO:-}
HR_REF=${HR_REF:-main}
HR_TOKEN=${HR_TOKEN:-}
HR_SOURCE_URL=${HR_SOURCE_URL:-}
HR_SHA256=${HR_SHA256:-}

# The three variables are mandatory. Stop before any change if one is missing or empty.
# Set them as secrets / environment variables of your platform (never in this file).
missing=()
for v in RESEND_API_KEY MAIL_FROM MAIL_TO; do
  [ -n "${!v}" ] || missing+=("$v")
done
[ "${#missing[@]}" -eq 0 ] || die "mandatory variable(s) not set: ${missing[*]}"
[ -z "$HR_REPO" ] || [[ "$HR_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die "HR_REPO must look like owner/repo"
[[ "$HR_REF" =~ ^[A-Za-z0-9._/-]+$ ]] || die "HR_REF has characters that are not allowed"

export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------- 1. packages
say "1. Packages"
command -v apt-get >/dev/null 2>&1 || die "apt-get not found: only Debian and Ubuntu are supported"

# At first boot, cloud-init or unattended-upgrades can hold the apt lock. Wait for it.
if command -v cloud-init >/dev/null 2>&1; then
  timeout 300 cloud-init status --wait >/dev/null 2>&1 || true
fi
APT=(apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold -y -qq)
tries=0
until "${APT[@]}" update; do
  tries=$((tries + 1)); [ "$tries" -ge 5 ] && die "apt-get update failed 5 times"
  echo "apt-get update failed, retry $tries in 10 s"; sleep 10
done
"${APT[@]}" install --no-install-recommends jq curl sysstat ca-certificates cron tar gzip coreutils \
  || die "apt-get install failed"

# ---------------------------------------------------------------- 2. get the scripts
say "2. Scripts"
NEED="audit.sh security-report.sh update-security.sh setup-security.sh"
SELF_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
fi

have_all() { local f; for f in $NEED; do [ -f "$1/$f" ] || return 1; done; }

# Work folder: new, empty, root-only. Downloaded files stay in here and are passed by path.
WORK=$(mktemp -d /var/tmp/security-install.XXXXXX) || die "cannot create work folder"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

if [ -n "$SELF_DIR" ] && have_all "$SELF_DIR" && [ -z "$HR_SOURCE_URL" ]; then
  echo "Using the scripts next to install.sh: $SELF_DIR"
  SRC=$SELF_DIR
else
  TARBALL=$WORK/src.tar.gz
  if [ -n "$HR_SOURCE_URL" ]; then
    URL=$HR_SOURCE_URL
    AUTH=()
  elif [ -z "$HR_REPO" ]; then
    die "no source: set HR_REPO (owner/repo) or HR_SOURCE_URL, or put the scripts next to install.sh"
  elif [ -n "$HR_TOKEN" ]; then
    URL="https://api.github.com/repos/$HR_REPO/tarball/$HR_REF"
    AUTH=(-H "Authorization: Bearer $HR_TOKEN" -H "Accept: application/vnd.github+json")
  else
    URL="https://codeload.github.com/$HR_REPO/tar.gz/$HR_REF"
    AUTH=()
  fi
  echo "Downloading ${URL}"
  curl -fsSL --retry 5 --retry-delay 5 --retry-connrefused --connect-timeout 20 --max-time 180 \
    "${AUTH[@]}" -o "$TARBALL" "$URL" || die "download failed (private repo? set HR_TOKEN)"
  unset HR_TOKEN AUTH

  if [ -n "$HR_SHA256" ]; then
    echo "$HR_SHA256  $TARBALL" | sha256sum -c --quiet - || die "SHA-256 of the download does not match HR_SHA256"
    echo "SHA-256 matches."
  else
    echo "NOTE: HR_SHA256 is not set, so the download is not verified. Pin HR_REF to a tag or commit and set HR_SHA256 for production."
  fi

  mkdir "$WORK/src"
  tar -xzf "$TARBALL" -C "$WORK/src" --strip-components=1 --no-same-owner --no-same-permissions \
    || die "cannot extract the download"
  SRC=$WORK/src
  have_all "$SRC" || die "the download does not contain: $NEED"
fi

# ---------------------------------------------------------------- 3. setup
say "3. Setup"
ARGS=(--time "$HR_TIME")
[ "$HR_TEST" = 1 ] && ARGS+=(--test) || ARGS+=(--no-test)

# Run by path with a clean working folder. No terminal: setup-security.sh never asks.
( cd / && bash "$SRC/setup-security.sh" "${ARGS[@]}" < /dev/null ) || die "setup-security.sh failed (see above)"

# Cron must run. In a container without systemd this does nothing, and that is normal.
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl enable --now cron >/dev/null 2>&1 || systemctl enable --now crond >/dev/null 2>&1 || true
fi

say "Done"
echo "Installed. Daily report at $HR_TIME (server time). Install log: $LOG, report log: /var/log/security-report.log"
