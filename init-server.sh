#!/usr/bin/env bash
# init-server.sh - first-boot setup of an Ubuntu server (user-data / cloud-init, EC2, droplet, VM)
#
# It runs with no terminal and no questions. It does, in order:
#   1. checks the settings (stops before any change if one is wrong)
#   2. apt update + full upgrade, installs the base packages
#   3. creates the admin user (key login, sudo)
#   4. removes legacy insecure packages, sets kernel (sysctl) hardening
#   5. fail2ban for SSH, unattended-upgrades
#   6. (optional) joins Tailscale
#   7. hardens SSH (no root login, no passwords, AllowUsers) - checked with sshd -t
#   8. enables the firewall (ufw: deny incoming, SSH allowed or rate-limited)
#   9. installs the security report (install.sh)
#  10. reboots if the upgrade needs it
#
# Settings (environment variables):
#   ADMIN_SSH_KEY         optional   public key(s) for the admin user (one per line). If not set, the keys
#                                    in authorized_keys of the sudo user, root, or the admin user are copied
#                                    (plain keys only). The script stops if none is found.
#   RESEND_API_KEY        MANDATORY* Resend API key       (* only when INSTALL_REPORT=1)
#   MAIL_FROM             MANDATORY* e.g. "Security Report <security@example.com>"
#   MAIL_TO               MANDATORY* one address
#   ADMIN_USER            optional   admin user name (default ubuntu)
#   ADMIN_SUDO_NOPASSWD   optional   1 = sudo without password (default 1)
#   ADMIN_PASSWORD_HASH   MANDATORY if ADMIN_SUDO_NOPASSWD=0: crypt hash (mkpasswd -m sha-512)
#   SSH_ALLOW_FROM        optional   comma list of CIDRs allowed to reach SSH. Empty = any address,
#                                    but rate-limited (ufw limit)
#   TAILSCALE_AUTH_KEY    optional   joins Tailscale; all traffic on tailscale0 is allowed
#   INSTALL_REPORT        optional   1 = install the security report (default 1)
#   REBOOT_IF_REQUIRED    optional   1 = reboot after 1 minute if needed (default 1)
#   HR_REPO, HR_REF, HR_TOKEN, HR_TIME, HR_TEST, HR_SOURCE_URL, HR_SHA256: passed to install.sh
#
# Example (user-data):
#   #!/bin/bash
#   set -euo pipefail
#   # export ADMIN_SSH_KEY='ssh-ed25519 AAAA... me@laptop'   # optional: root's keys are copied if not set
#   export RESEND_API_KEY='re_xxx' MAIL_FROM='Security <sec@example.com>' MAIL_TO='me@example.com'
#   curl -fsSL https://raw.githubusercontent.com/OWNER/REPO/REF/init-server.sh | bash
#
# Safe to run again. For virtual machines and instances only (not containers).
# Log: /var/log/server-init.log. Secrets are never printed.

set -uo pipefail

[ "$(id -u)" -eq 0 ] || { echo "init-server.sh ERROR: run as root" >&2; exit 1; }
LOG=/var/log/server-init.log
if [ "${INIT_LOGGING:-0}" != 1 ]; then
  export INIT_LOGGING=1
  exec > >(tee -a "$LOG") 2>&1
fi

die()  { echo "init-server.sh ERROR: $1" >&2; exit 1; }
say()  { printf '\n== %s ==\n' "$1"; }
echo "init-server.sh started $(date -u +%FT%TZ)"

# ---------------------------------------------------------------- 1. settings
say "1. Check the settings"
ADMIN_USER=${ADMIN_USER:-ubuntu}
ADMIN_SUDO_NOPASSWD=${ADMIN_SUDO_NOPASSWD:-1}
ADMIN_PASSWORD_HASH=${ADMIN_PASSWORD_HASH:-}
ADMIN_SSH_KEY=${ADMIN_SSH_KEY:-}
SSH_ALLOW_FROM=${SSH_ALLOW_FROM:-}
TAILSCALE_AUTH_KEY=${TAILSCALE_AUTH_KEY:-}
INSTALL_REPORT=${INSTALL_REPORT:-1}
REBOOT_IF_REQUIRED=${REBOOT_IF_REQUIRED:-1}
HR_REPO=${HR_REPO:-mikedatsko/hardenreport}
HR_REF=${HR_REF:-main}
HR_TOKEN=${HR_TOKEN:-}
RESEND_API_KEY=${RESEND_API_KEY:-}; MAIL_FROM=${MAIL_FROM:-}; MAIL_TO=${MAIL_TO:-}

command -v apt-get >/dev/null 2>&1 || die "apt-get not found: only Debian and Ubuntu are supported"
if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt -cq; then
  die "this is a container. Use install.sh for the report only; this script is for VMs and instances"
fi

missing=()
if [ "$INSTALL_REPORT" = 1 ]; then
  for v in RESEND_API_KEY MAIL_FROM MAIL_TO; do [ -n "${!v}" ] || missing+=("$v"); done
fi
if [ "$ADMIN_SUDO_NOPASSWD" != 1 ] && [ -z "$ADMIN_PASSWORD_HASH" ]; then missing+=(ADMIN_PASSWORD_HASH); fi
[ "${#missing[@]}" -eq 0 ] || die "mandatory variable(s) not set: ${missing[*]}"

[[ "$ADMIN_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] && [ "$ADMIN_USER" != root ] || die "ADMIN_USER is not a valid user name (and not root)"
[[ "$ADMIN_SUDO_NOPASSWD" =~ ^[01]$ ]] || die "ADMIN_SUDO_NOPASSWD must be 0 or 1"
[ -z "$ADMIN_PASSWORD_HASH" ] || [[ "$ADMIN_PASSWORD_HASH" =~ ^\$[0-9a-z]+\$[^[:space:]]+$ ]] || die "ADMIN_PASSWORD_HASH is not a crypt hash"
[[ "$HR_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || die "HR_REPO must look like owner/repo"
[[ "$HR_REF" =~ ^[A-Za-z0-9._/-]+$ ]] || die "HR_REF has characters that are not allowed"

CIDRS=()
if [ -n "$SSH_ALLOW_FROM" ]; then
  IFS=',' read -r -a CIDRS <<< "${SSH_ALLOW_FROM// /}"
  for c in "${CIDRS[@]}"; do
    [[ "$c" =~ ^[0-9a-fA-F:.]+(/[0-9]{1,3})?$ ]] || die "SSH_ALLOW_FROM: '$c' is not an address or CIDR"
  done
fi

# SSH keys for the admin user. ssh-keygen validates them (installed below if missing).
command -v ssh-keygen >/dev/null 2>&1 || { apt-get -o DPkg::Lock::Timeout=300 -y -qq install openssh-client >/dev/null || die "cannot install openssh-client"; }
KT=$(mktemp); trap 'rm -f "$KT"' EXIT
is_pubkey() { printf '%s\n' "$1" > "$KT"; ssh-keygen -l -f "$KT" >/dev/null 2>&1; }
KEYS=(); KEY_SOURCE=""

# collect_keys TEXT MODE: fills KEYS. MODE strict = a bad line stops the script;
# MODE loose = bad lines and keys with options (command=..., from=...) are skipped.
collect_keys() {
  local line
  KEYS=()
  while IFS= read -r line; do
    line=${line%$'\r'}; line=${line#"${line%%[![:space:]]*}"}
    [ -z "$line" ] && continue
    [[ "$line" == \#* ]] && continue
    if [[ "$line" =~ ^(ssh-|ecdsa-|sk-) ]] && is_pubkey "$line"; then KEYS+=("$line")
    elif [ "$2" = strict ]; then die "ADMIN_SSH_KEY has a line that is not a valid public key"
    else echo "Skipped a line (not a plain public key, or it has options such as command=)."; fi
  done <<< "$1"
}

if [ -n "$ADMIN_SSH_KEY" ]; then
  collect_keys "$ADMIN_SSH_KEY" strict; KEY_SOURCE="ADMIN_SSH_KEY"
else
  # No key given: reuse the keys of the user who runs this script (root, or the sudo user),
  # then the admin user's own file. Only authorized_keys is read; nothing else from .ssh is copied.
  CANDIDATES=()
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    h=$(getent passwd "$SUDO_USER" | cut -d: -f6); [ -n "$h" ] && CANDIDATES+=("$h/.ssh/authorized_keys")
  fi
  CANDIDATES+=(/root/.ssh/authorized_keys)
  if id "$ADMIN_USER" >/dev/null 2>&1; then
    h=$(getent passwd "$ADMIN_USER" | cut -d: -f6); [ -n "$h" ] && CANDIDATES+=("$h/.ssh/authorized_keys")
  fi
  for f in "${CANDIDATES[@]}"; do
    [ -r "$f" ] || continue
    collect_keys "$(cat "$f")" loose
    if [ "${#KEYS[@]}" -gt 0 ]; then KEY_SOURCE=$f; break; fi
  done
  [ "${#KEYS[@]}" -gt 0 ] || die "ADMIN_SSH_KEY is not set and no usable key was found in: ${CANDIDATES[*]}. Set ADMIN_SSH_KEY."
fi
[ "${#KEYS[@]}" -gt 0 ] || die "ADMIN_SSH_KEY has no key"
for k in "${KEYS[@]}"; do printf '%s\n' "$k" > "$KT"; echo "Key: $(ssh-keygen -l -f "$KT" | awk '{print $1, $2, $NF}')"; done
echo "Keys taken from: $KEY_SOURCE"
echo "Settings OK: user=$ADMIN_USER, ${#KEYS[@]} key(s), ssh from=${SSH_ALLOW_FROM:-any (rate-limited)}, report=$INSTALL_REPORT"

# ---------------------------------------------------------------- 2. packages
say "2. apt update and upgrade"
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a NEEDRESTART_SUSPEND=1
if command -v cloud-init >/dev/null 2>&1; then timeout 300 cloud-init status --wait >/dev/null 2>&1 || true; fi
APT=(apt-get -o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef -y -qq)
tries=0
until "${APT[@]}" update; do
  tries=$((tries + 1)); [ "$tries" -ge 5 ] && die "apt-get update failed 5 times"
  echo "apt-get update failed, retry $tries in 10 s"; sleep 10
done
"${APT[@]}" full-upgrade || die "apt-get full-upgrade failed"
"${APT[@]}" install --no-install-recommends openssh-server ufw fail2ban unattended-upgrades needrestart \
  curl jq sysstat ca-certificates cron sudo || die "apt-get install failed"
"${APT[@]}" autoremove || true

# ---------------------------------------------------------------- 3. admin user
say "3. Admin user: $ADMIN_USER"
if id "$ADMIN_USER" >/dev/null 2>&1; then
  echo "User exists."
else
  adduser --disabled-password --gecos "" "$ADMIN_USER" || die "cannot create user $ADMIN_USER"
fi
usermod -aG sudo "$ADMIN_USER" || die "cannot add $ADMIN_USER to group sudo"

HOME_DIR=$(getent passwd "$ADMIN_USER" | cut -d: -f6)
[ -n "$HOME_DIR" ] && [ -d "$HOME_DIR" ] || die "no home folder for $ADMIN_USER"
install -d -m 700 -o "$ADMIN_USER" -g "$ADMIN_USER" "$HOME_DIR/.ssh"
AK=$HOME_DIR/.ssh/authorized_keys
touch "$AK"
for k in "${KEYS[@]}"; do grep -qxF -- "$k" "$AK" || printf '%s\n' "$k" >> "$AK"; done
chown "$ADMIN_USER:$ADMIN_USER" "$AK"; chmod 600 "$AK"
for k in "${KEYS[@]}"; do grep -qxF -- "$k" "$AK" || die "key was not written to $AK"; done
echo "Keys installed in $AK"

SUDOERS=/etc/sudoers.d/91-admin-$ADMIN_USER
TMP=$(umask 077; mktemp /etc/sudoers.d/.tmp-admin.XXXXXX)
if [ "$ADMIN_SUDO_NOPASSWD" = 1 ]; then
  printf '%s ALL=(ALL) NOPASSWD:ALL\n' "$ADMIN_USER" > "$TMP"
  echo "NOTE: passwordless sudo is on; the audit reports it as WARN. Set ADMIN_SUDO_NOPASSWD=0 and ADMIN_PASSWORD_HASH to avoid that."
else
  printf '%s ALL=(ALL) ALL\n' "$ADMIN_USER" > "$TMP"
  usermod -p "$ADMIN_PASSWORD_HASH" "$ADMIN_USER" || { rm -f "$TMP"; die "cannot set the password hash"; }
fi
chmod 440 "$TMP"
visudo -cf "$TMP" >/dev/null || { rm -f "$TMP"; die "sudoers file is not valid"; }
mv -f "$TMP" "$SUDOERS"
echo "sudo rule: $SUDOERS"

# ---------------------------------------------------------------- 4. packages and kernel
say "4. Legacy packages and kernel hardening"
BAD="telnetd rsh-server nis tftpd tftpd-hpa xinetd vsftpd proftpd-basic talkd ntalkd"
FP=""; for p in $BAD; do dpkg -s "$p" >/dev/null 2>&1 && FP="$FP $p"; done
if [ -n "$FP" ]; then echo "Removing:$FP"; "${APT[@]}" purge $FP || echo "WARNING: could not remove:$FP"; else echo "No legacy packages."; fi

cat > /etc/sysctl.d/99-hardening.conf <<'EOF'
# Written by init-server.sh. ip_forward is not set here (Docker and Tailscale need it).
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
EOF
chmod 644 /etc/sysctl.d/99-hardening.conf
sysctl --system >/dev/null 2>&1 && echo "sysctl applied" || echo "WARNING: sysctl --system reported errors (some keys may not exist on this kernel)"

# ---------------------------------------------------------------- 5. fail2ban, auto updates
say "5. fail2ban and unattended-upgrades"
install -d -m 755 /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/sshd-hardening.conf <<'EOF'
[sshd]
enabled  = true
backend  = systemd
maxretry = 4
findtime = 10m
bantime  = 1h
EOF
systemctl enable fail2ban >/dev/null 2>&1; systemctl restart fail2ban || echo "WARNING: fail2ban did not start (see: journalctl -u fail2ban)"

cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
EOF
systemctl enable --now unattended-upgrades >/dev/null 2>&1 || echo "WARNING: unattended-upgrades not enabled"

# ---------------------------------------------------------------- 6. tailscale
say "6. Tailscale"
TS_UP=0
if [ -n "$TAILSCALE_AUTH_KEY" ]; then
  if ! command -v tailscale >/dev/null 2>&1; then
    curl -fsSL --retry 5 --retry-delay 5 https://tailscale.com/install.sh -o /var/tmp/tailscale-install.sh \
      && sh /var/tmp/tailscale-install.sh >/dev/null; rm -f /var/tmp/tailscale-install.sh
  fi
  if command -v tailscale >/dev/null 2>&1; then
    systemctl enable --now tailscaled >/dev/null 2>&1
    if tailscale up --auth-key="$TAILSCALE_AUTH_KEY" >/dev/null 2>&1; then TS_UP=1; echo "Tailscale is connected."
    else echo "WARNING: tailscale up failed (key expired or used?). Continuing without it."; fi
  else
    echo "WARNING: Tailscale install failed. Continuing without it."
  fi
  unset TAILSCALE_AUTH_KEY
else
  echo "Skipped (TAILSCALE_AUTH_KEY not set)."
fi

# ---------------------------------------------------------------- 7. ssh
say "7. SSH hardening"
SSH_PORT=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}'); SSH_PORT=${SSH_PORT:-22}
mkdir -p /run/sshd
# Drop-in files need an Include line (Ubuntu 22.04 and newer have it). The first value wins, so ours is named 00-.
grep -qE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config \
  || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
install -d -m 755 /etc/ssh/sshd_config.d
SSH_DROPIN=/etc/ssh/sshd_config.d/00-hardening.conf
[ -e "$SSH_DROPIN" ] && cp -p "$SSH_DROPIN" "$SSH_DROPIN.bak"
cat > "$SSH_DROPIN" <<EOF
# Written by init-server.sh
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
AllowUsers $ADMIN_USER
EOF
chmod 644 "$SSH_DROPIN"
rollback_ssh() { if [ -e "$SSH_DROPIN.bak" ]; then mv -f "$SSH_DROPIN.bak" "$SSH_DROPIN"; else rm -f "$SSH_DROPIN"; fi; }
if ! sshd -t; then rollback_ssh; die "sshd -t failed; the SSH change was undone"; fi
EFF=$(sshd -T 2>/dev/null)
echo "$EFF" | grep -qx 'permitrootlogin no' && echo "$EFF" | grep -qx 'passwordauthentication no' \
  && echo "$EFF" | grep -qx "allowusers $ADMIN_USER" \
  || { rollback_ssh; die "another SSH file overrides the hardening (check sshd -T); the SSH change was undone"; }
rm -f "$SSH_DROPIN.bak"
systemctl reload ssh 2>/dev/null || systemctl reload sshd || die "cannot reload sshd"
echo "SSH: root login off, passwords off, AllowUsers $ADMIN_USER (port $SSH_PORT)"

# ---------------------------------------------------------------- 8. firewall
say "8. Firewall (ufw)"
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
if [ "${#CIDRS[@]}" -gt 0 ]; then
  for c in "${CIDRS[@]}"; do ufw allow from "$c" to any port "$SSH_PORT" proto tcp >/dev/null || die "ufw rejected the SSH rule for '$c' (firewall not enabled, to avoid a lock-out)"; echo "ufw: SSH allowed from $c"; done
else
  ufw limit "$SSH_PORT/tcp" >/dev/null || die "ufw rejected the SSH rule (firewall not enabled, to avoid a lock-out)"
  echo "ufw: SSH ($SSH_PORT/tcp) open to any address, rate-limited"
fi
[ "$TS_UP" = 1 ] && ufw allow in on tailscale0 >/dev/null && echo "ufw: all traffic allowed on tailscale0"
ufw --force enable >/dev/null || die "ufw could not be enabled"
ufw status verbose | sed -n '1,12p'

# ---------------------------------------------------------------- 9. security report
say "9. Security report"
if [ "$INSTALL_REPORT" = 1 ]; then
  SELF_DIR=""
  [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ] && SELF_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
  if [ -n "$SELF_DIR" ] && [ -f "$SELF_DIR/install.sh" ]; then
    INSTALLER=$SELF_DIR/install.sh
  else
    WORK=$(mktemp -d /var/tmp/server-init.XXXXXX); chmod 700 "$WORK"; INSTALLER=$WORK/install.sh
    if [ -n "$HR_TOKEN" ]; then
      curl -fsSL --retry 5 --retry-delay 5 -H "Authorization: Bearer $HR_TOKEN" -H "Accept: application/vnd.github.raw+json" \
        -o "$INSTALLER" "https://api.github.com/repos/$HR_REPO/contents/install.sh?ref=$HR_REF"
    else
      curl -fsSL --retry 5 --retry-delay 5 -o "$INSTALLER" "https://raw.githubusercontent.com/$HR_REPO/$HR_REF/install.sh"
    fi || die "cannot download install.sh from $HR_REPO@$HR_REF"
  fi
  export RESEND_API_KEY MAIL_FROM MAIL_TO HR_REPO HR_REF HR_TOKEN
  ( cd / && bash "$INSTALLER" < /dev/null ) || echo "WARNING: install.sh failed. The server is set up; run the report install again later."
  [ -n "${WORK:-}" ] && rm -rf "$WORK"
else
  echo "Skipped (INSTALL_REPORT=0)."
fi

# ---------------------------------------------------------------- 10. reboot
say "Done"
echo "Server init finished $(date -u +%FT%TZ). Log: $LOG"
echo "Log in with: ssh $ADMIN_USER@<server address>   (root and password login are off)"
if [ -f /var/run/reboot-required ] && [ "$REBOOT_IF_REQUIRED" = 1 ]; then
  echo "A reboot is required (new kernel or libraries). Rebooting in 1 minute."
  shutdown -r +1 "init-server.sh: reboot after upgrade" >/dev/null 2>&1 || true
fi
