#!/usr/bin/env bash
# audit.sh - read-only security check for an Ubuntu droplet
# Parts: audit (configuration), vuln (known vulnerabilities), malware (intrusion signs)
# Output: one table with all results.
#
# Usage:
#   sudo bash audit.sh                     # all three parts
#   sudo bash audit.sh --only audit,vuln   # choose parts (audit, vuln, malware, usage)
#   sudo bash audit.sh --quiet             # show only WARN and FAIL (good for cron)
#   sudo bash audit.sh --html              # output an HTML email body instead of a text table
#   sudo bash audit.sh --quick             # skip slow checks (package verify, modules)
#   sudo bash audit.sh --days 14           # "recent change" window (default 7)
#   sudo bash audit.sh --app /srv/myapp    # also run "npm audit" on Node apps
#   sudo bash audit.sh --trivy             # also run Trivy CVE scan (OS + Docker)
#   sudo bash audit.sh --lynis             # also run Lynis (slow)
#   sudo bash audit.sh --clamav [--full]   # also run ClamAV (key dirs, or whole system)
#   sudo bash audit.sh --rkhunter          # also run rkhunter
#   sudo bash audit.sh --chkrootkit        # also run chkrootkit
# Exit code: 0 = no FAIL, 2 = at least one FAIL.

[ "$(id -u)" -eq 0 ] || { echo "Run as root (sudo)."; exit 1; }

ONLY="audit,vuln,malware,usage"; QUIET=0; DAYS=7; QUICK=0; APP_DIR=""
USE_TRIVY=0; USE_LYNIS=0; CLAM=0; FULL=0; RKH=0; CHK=0; HTML=0
while [ $# -gt 0 ]; do
  case "$1" in
    --only)       ONLY="$2"; shift 2 ;;
    --quiet)      QUIET=1; shift ;;
    --html)       HTML=1; shift ;;
    --quick)      QUICK=1; shift ;;
    --days)       DAYS="$2"; shift 2 ;;
    --app)        APP_DIR="$2"; shift 2 ;;
    --trivy)      USE_TRIVY=1; shift ;;
    --lynis)      USE_LYNIS=1; shift ;;
    --clamav)     CLAM=1; shift ;;
    --full)       FULL=1; shift ;;
    --rkhunter)   RKH=1; shift ;;
    --chkrootkit) CHK=1; shift ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done
[[ "$DAYS" =~ ^[0-9]+$ ]] || { echo "--days needs a number"; exit 1; }
part() { [[ ",$ONLY," == *",$1,"* ]]; }

TMPD=$(mktemp -d); trap 'rm -rf "$TMPD"' EXIT

# ---------- Output helpers (results are stored, then printed as a table) ----------
PFX=""; CUR=""; ROWS="$TMPD/rows"; : > "$ROWS"; USAGE="$TMPD/usage.tsv"; : > "$USAGE"
clean() { local s=${1//$'\t'/ }; printf '%s' "${s//$'\n'/ }"; }
row()   { printf '%s\t%s\t%s\n' "$1" "$CUR" "$(clean "$2")" >> "$ROWS"; }
# If the previous section wrote no row at all (tool missing, nothing to report),
# say so instead of letting the section vanish from the table.
sect_check() {
  [ -n "$CUR" ] || return 0
  grep -qF -- "$(printf '\t%s\t' "$CUR")" "$ROWS" || row INFO "No output from this check (tool missing or not applicable)"
}
title() { sect_check; CUR="$PFX$1"; [ -t 2 ] && printf '\r\033[K  checking: %s' "$CUR" >&2; return 0; }
pass()  { row OK   "$1"; }
info()  { row INFO "$1"; }
warn()  { row WARN "$1"; }
fail()  { row FAIL "$1"; }
indent(){ local l; while read -r l; do [ -n "$l" ] && row D "$l"; done; }

render() {
  local cols color=0
  cols=$(tput cols 2>/dev/null || echo 120)
  [ "$cols" -lt 80 ] && cols=80; [ "$cols" -gt 200 ] && cols=200
  [ -t 1 ] && color=1
  # mawk counts bytes, not characters. Replace non-ASCII bytes with '?' so the
  # column widths stay correct (the HTML output keeps the original text).
  LC_ALL=C tr -c '\11\12\40-\176' '?' < "$ROWS" | LC_ALL=C awk -F'\t' -v W="$cols" -v Q="$QUIET" -v C="$color" '
  function rep(ch,n,  s,i){ s=""; for(i=0;i<n;i++) s=s ch; return s }
  function pad(s,w){ return sprintf("%-" w "s", s) }
  function wrap(s,w,out,  n,cut,i){
    split("",out); n=0
    while (length(s)>w) {
      cut=w
      for(i=w;i>w/2;i--) if (substr(s,i,1)==" ") { cut=i; break }
      n++; out[n]=substr(s,1,cut); s=substr(s,cut+1); sub(/^ +/,"",s)
    }
    n++; out[n]=s
    for(i=1;i<=n;i++) sub(/ +$/,"",out[i])
    return n
  }
  function colr(st,txt){
    if (!C || st=="") return txt
    if (st=="OK")   return "\033[32m" txt "\033[0m"
    if (st=="WARN") return "\033[33m" txt "\033[0m"
    if (st=="FAIL") return "\033[1;31m" txt "\033[0m"
    if (st=="INFO") return "\033[36m" txt "\033[0m"
    return txt
  }
  function line(l,m,r){ return l rep("─",SW+2) m rep("─",SEW+2) m rep("─",MW+2) r }
  function start(){
    print line("┌","┬","┐")
    print "│ " pad("STATUS",SW) " │ " pad("SECTION",SEW) " │ " pad("RESULT",MW) " │"
    print line("├","┼","┤")
    started=1
  }
  BEGIN { SW=6; SEW=28; MW=W-SW-SEW-10; if (MW<30) MW=30; last="@"; show=0 }
  {
    st=$1; sec=$2; msg=$3
    if (st=="D") { if (!show) next; label=""; msg="> " msg }
    else { show=(Q==0 || st=="WARN" || st=="FAIL"); if (!show) next; label=st }
    if (!started) start()
    if (sec!=last) { if (printed) print line("├","┼","┤"); secshow=sec; last=sec } else secshow=""
    nm=wrap(msg,MW,M); ns=wrap(secshow,SEW,S); n=(nm>ns?nm:ns)
    for(i=1;i<=n;i++){
      stt=(i==1?label:"")
      print "│ " colr(stt,pad(stt,SW)) " │ " pad(S[i],SEW) " │ " pad(M[i],MW) " │"
    }
    printed=1
  }
  END {
    if (printed) print line("└","┴","┘"); else print "No WARN or FAIL results."
  }'
}

# HTML version of the table, for email. Inline styles only (many mail clients
# drop <style> blocks) and a table layout. Status is always written as text,
# so it does not depend on colour.
render_html() {
  awk -F'\t' -v Q="$QUIET" -v HOST="$(hostname)" -v WHEN="$(date '+%Y-%m-%d %H:%M %Z')" -v UF="$USAGE" \
      -v NF_="$NFAIL" -v NW="$NWARN" -v NO="$NOK" -v NI="$NINFO" '
  function esc(s){ gsub(/&/,"\\&amp;",s); gsub(/</,"\\&lt;",s); gsub(/>/,"\\&gt;",s); return s }
  function badge(st,  bg,fg){
    if (st=="OK")   { bg="#dafbe1"; fg="#1a7f37" }
    else if (st=="WARN") { bg="#fff8c5"; fg="#7d4e00" }
    else if (st=="FAIL") { bg="#ffebe9"; fg="#cf222e" }
    else { bg="#ddf4ff"; fg="#0550ae" }
    return "<span style=\"display:inline-block;min-width:44px;text-align:center;padding:2px 6px;border-radius:4px;font-weight:bold;font-size:12px;background:" bg ";color:" fg "\">" st "</span>"
  }
  function stat(n,label,fg,bg){
    return "<td style=\"padding:8px 14px;background:" bg ";color:" fg ";font-weight:bold;text-align:center;border-radius:4px\">" n "<br><span style=\"font-size:11px;font-weight:normal\">" label "</span></td><td width=\"6\"></td>"
  }
  function vol(kb){ return (kb>=1048576) ? sprintf("%.1f GB", kb/1048576) : sprintf("%.0f MB", kb/1024) }
  function usage_table(  nu,i,f,ln,k,hv,sc,h,col,bars,val,pk,last,avg,tot){
    nu=0
    while ((getline ln < UF) > 0) { nu++; Ur[nu]=ln }
    close(UF)
    if (nu==0) return
    print "<h3 style=\"margin:0 0 4px 0\">Resource usage, last 24 hours</h3>"
    print "<div style=\"color:#57606a;font-size:12px;margin-bottom:6px\">Times are UTC. Samples are 10-minute averages. Each bar is one hour (oldest on the left, newest on the right).</div>"
    print "<table cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;width:100%;max-width:900px;border:1px solid #d0d7de;margin-bottom:16px\">"
    print "<tr style=\"background:#f6f8fa;font-size:12px;color:#57606a;text-align:left\"><th style=\"padding:6px 10px\">Metric</th><th style=\"padding:6px 10px\">Average</th><th style=\"padding:6px 10px\">Peak</th><th style=\"padding:6px 10px\">Latest</th><th style=\"padding:6px 10px\">Per hour</th></tr>"
    for (i=1;i<=nu;i++) {
      split(Ur[i],f,"\t")
      un=(f[2]=="%") ? "%" : ((f[2]=="" || f[2]=="-") ? "" : " " f[2])
      avg=f[3] un; pk=f[4] un; last=f[6] un
      tot=""
      if (f[2]=="KB/s") tot="<br><span style=\"color:#57606a;font-size:11px\">24 h total: " vol(f[8]) "</span>"
      split(f[7],hv,","); sc=f[9]+0; if (sc<=0) sc=1
      bars=""
      for (k=1;k<=24;k++) {
        h=int(28*hv[k]/sc+0.5); col="#0969da"
        if (h<1) { h=1; col="#d0d7de" }
        bars=bars "<td valign=\"bottom\" style=\"padding:0 1px\"><table cellspacing=\"0\" cellpadding=\"0\"><tr><td width=\"6\" height=\"" h "\" bgcolor=\"" col "\" style=\"width:6px;height:" h "px;font-size:0;line-height:0\">&nbsp;</td></tr></table></td>"
      }
      print "<tr style=\"border-top:1px solid #d0d7de\"><td style=\"padding:6px 10px\">" esc(f[1]) tot "</td><td style=\"padding:6px 10px;white-space:nowrap\">" esc(avg) "</td><td style=\"padding:6px 10px;white-space:nowrap\">" esc(pk) " <span style=\"color:#57606a;font-size:11px\">at " esc(f[5]) "</span></td><td style=\"padding:6px 10px;white-space:nowrap\">" esc(last) "</td><td style=\"padding:6px 10px\"><table cellspacing=\"0\" cellpadding=\"0\" height=\"30\"><tr>" bars "</tr></table></td></tr>"
    }
    print "</table>"
  }
  BEGIN {
    last="@"; show=0
    print "<!DOCTYPE html><html><body style=\"margin:0;padding:16px;background:#ffffff;font-family:-apple-system,Segoe UI,Arial,sans-serif;font-size:14px;color:#24292f\">"
    print "<h2 style=\"margin:0 0 4px 0\">Security check: " esc(HOST) "</h2>"
    print "<div style=\"color:#57606a;margin-bottom:12px\">" esc(WHEN) "</div>"
    print "<table role=\"presentation\" cellspacing=\"0\" cellpadding=\"0\" style=\"margin-bottom:16px\"><tr>"
    print stat(NF_,"FAIL","#cf222e","#ffebe9") stat(NW,"WARN","#7d4e00","#fff8c5") stat(NO,"OK","#1a7f37","#dafbe1") stat(NI,"INFO","#0550ae","#ddf4ff")
    print "</tr></table>"
    usage_table()
    print "<table cellspacing=\"0\" cellpadding=\"0\" style=\"border-collapse:collapse;width:100%;max-width:900px;border:1px solid #d0d7de\">"
  }
  {
    st=$1; sec=$2; msg=$3
    if (st=="INFO" && index(sec,"usage: Resource usage")==1) next   # shown in the usage table above
    if (st=="D") { if (!show) next }
    else { show=(Q==0 || st=="WARN" || st=="FAIL"); if (!show) next }
    if (sec!=last) {
      print "<tr><td colspan=\"2\" style=\"background:#f6f8fa;border-top:1px solid #d0d7de;padding:6px 10px;font-weight:bold\">" esc(sec) "</td></tr>"
      last=sec
    }
    if (st=="D")
      print "<tr><td style=\"width:60px\"></td><td style=\"padding:2px 10px 2px 18px;font-family:Menlo,Consolas,monospace;font-size:12px;color:#57606a;word-break:break-all\">" esc(msg) "</td></tr>"
    else
      print "<tr><td style=\"width:60px;padding:4px 10px;vertical-align:top\">" badge(st) "</td><td style=\"padding:4px 10px 4px 0\">" esc(msg) "</td></tr>"
    printed=1
  }
  END {
    if (!printed) print "<tr><td style=\"padding:10px\">No WARN or FAIL results.</td></tr>"
    print "</table>"
    print "<p style=\"color:#57606a;font-size:12px\">A clean result does not prove the server is clean. A root-level attacker can hide from these checks.</p>"
    print "</body></html>"
    # Machine-readable copy of the summary (the report wrapper reads it for the email subject)
    print "<!-- Summary: " NF_ " FAIL | " NW " WARN | " NO " OK | " NI " INFO -->"
  }' "$ROWS"
}

# ---------- Shared data ----------
SSHD_OK=0; SSHD_T=""
if command -v sshd >/dev/null 2>&1; then
  mkdir -p /run/sshd   # needed by "sshd -T" when ssh uses socket activation
  SSHD_T=$(sshd -T 2>&1)
  echo "$SSHD_T" | grep -qiE 'error|missing|bad configuration|no such file' || SSHD_OK=1
fi
sval() { echo "$SSHD_T" | awk -v k="$1" '$1==k {print $2; exit}'; }

UFW_ACTIVE=0
command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active" && UFW_ACTIVE=1
ufw_allows_public() { ufw status 2>/dev/null | grep -Eq "^$1(/tcp|/udp)? +ALLOW +Anywhere"; }

UP=$(apt-get -s dist-upgrade 2>/dev/null | grep '^Inst ')

########################################################################
# PART 1: CONFIGURATION AUDIT
########################################################################
audit_part() {
PFX="audit: "

title "SSH configuration"
if [ "$SSHD_OK" -eq 1 ]; then
  v=$(sval permitrootlogin);  [ "$v" = "no" ] && pass "Root login disabled" || fail "PermitRootLogin is '$v' (set to no)"
  v=$(sval passwordauthentication); [ "$v" = "no" ] && pass "Password login disabled" || fail "PasswordAuthentication is '$v' (set to no)"
  v=$(sval kbdinteractiveauthentication); [ "$v" = "no" ] && pass "Keyboard-interactive login disabled" || warn "KbdInteractiveAuthentication is '$v'"
  v=$(sval pubkeyauthentication); [ "$v" = "yes" ] && pass "Public key login enabled" || fail "PubkeyAuthentication is '$v' (set to yes)"
  v=$(sval maxauthtries); if [ -n "$v" ] && [ "$v" -le 4 ]; then pass "MaxAuthTries=$v"; else warn "MaxAuthTries=$v (use 3 or 4)"; fi
  echo "$SSHD_T" | grep -q '^allowusers ' && pass "AllowUsers is set: $(echo "$SSHD_T" | awk '$1=="allowusers"{$1="";print}' | xargs)" || warn "AllowUsers is not set"
elif command -v sshd >/dev/null 2>&1; then
  fail "sshd -T failed: $(echo "$SSHD_T" | head -1). Run 'sudo sshd -t'."
else
  warn "sshd not installed"
fi

title "Listening network ports"
SENSITIVE=" 22 3306 5432 6379 27017 9200 11211 2375 2376 "
FOUND=0
while read -r proto state rq sq local peer proc; do
  addr=${local%:*}; port=${local##*:}
  case "$addr" in 127.*|"[::1]"|::1|100.*|"[fd7a:"*|"[fe80:"*) continue ;; esac
  case "$proc" in *tailscaled*) continue ;; esac   # Tailscale UDP port is normal
  FOUND=1
  line="$proto $local ${proc:-}"
  if [[ "$SENSITIVE" == *" $port "* ]]; then
    if [ "$UFW_ACTIVE" -eq 1 ] && ! ufw_allows_public "$port"; then
      warn "Port $port is bound publicly but ufw has no public allow rule: $line"
    else
      fail "Sensitive port $port is reachable on a public address: $line"
    fi
  else
    warn "Service on a public address (check it): $line"
  fi
done < <(ss -H -tulnp 2>/dev/null)
[ "$FOUND" -eq 0 ] && pass "No service listens on a public address"

title "Firewall"
if command -v ufw >/dev/null 2>&1; then
  [ "$UFW_ACTIVE" -eq 1 ] && pass "ufw is active" || fail "ufw is not active"
  ufw status verbose 2>/dev/null | grep -qi "Default: deny (incoming)" && pass "Default incoming policy: deny" || fail "Default incoming policy is not deny"
  ufw_allows_public 22 && fail "ufw allows SSH (22) from anywhere"
else
  warn "ufw not installed (check iptables/nftables)"
fi
info "Check the DigitalOcean Cloud Firewall in the control panel (cannot test from here)."

title "Docker"
if command -v docker >/dev/null 2>&1 && docker ps >/dev/null 2>&1; then
  D=$(docker ps --format '{{.Names}} {{.Ports}}' | grep -E '(0\.0\.0\.0|\[::\]):[0-9]+->')
  if [ -n "$D" ]; then warn "Containers publish ports on all interfaces (this bypasses ufw):"; echo "$D" | indent
  else pass "No container publishes ports on all interfaces"; fi
else
  info "Docker not installed or not running"
fi

title "Tailscale"
if command -v tailscale >/dev/null 2>&1; then
  tailscale status >/dev/null 2>&1 && pass "Tailscale is connected" || fail "Tailscale is not connected"
  systemctl is-enabled tailscaled >/dev/null 2>&1 && pass "tailscaled starts at boot" || fail "tailscaled is not enabled at boot"
  tailscale debug prefs 2>/dev/null | tr -d '\n ' | grep -q '"AdvertiseRoutes":\["' && warn "This node advertises subnet routes or is an exit node"
  info "Check ACLs, MFA and key expiry in the Tailscale admin console."
else
  fail "Tailscale is not installed"
fi

title "Automatic updates"
dpkg -s unattended-upgrades >/dev/null 2>&1 && pass "unattended-upgrades installed" || fail "unattended-upgrades not installed"
systemctl is-enabled unattended-upgrades >/dev/null 2>&1 && pass "unattended-upgrades enabled" || warn "unattended-upgrades service not enabled"

title "Accounts"
EMPTY=$(awk -F: '($2=="") {print $1}' /etc/shadow)
[ -z "$EMPTY" ] && pass "No account has an empty password" || fail "Empty password: $EMPTY"
UID0=$(awk -F: '($3==0 && $1!="root") {print $1}' /etc/passwd)
[ -z "$UID0" ] && pass "Only root has UID 0" || fail "Extra UID 0 accounts: $UID0"
info "Sudo group members: $(getent group sudo | cut -d: -f4)"
# Ignore commented lines. The cloud-init default file is expected on cloud images: INFO, not WARN.
NP=$(grep -rHsE '^[^#]*NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null)
NPC=$(printf '%s\n' "$NP" | grep '^/etc/sudoers.d/90-cloud-init-users:')
NPO=$(printf '%s\n' "$NP" | grep -v '^/etc/sudoers.d/90-cloud-init-users:' | grep .)
[ -n "$NPO" ] && { warn "NOPASSWD sudo rule found:"; echo "$NPO" | indent; }
[ -n "$NPC" ] && info "NOPASSWD in the cloud-init default sudoers file (normal on cloud images; remove it if you do not need it)"
[ -z "$NP" ] && pass "No NOPASSWD sudo rules"

title "Sensitive files"
ENVS=$(find /home /opt /srv /var/www /root -maxdepth 5 -name '.env*' -type f -perm /o+r 2>/dev/null)
[ -z "$ENVS" ] && pass "No world-readable .env files" || { warn "World-readable .env files:"; echo "$ENVS" | indent; }
[ "$(stat -c %a /etc/shadow)" -le 640 ] && pass "/etc/shadow permissions OK" || fail "/etc/shadow permissions too open"

title "Other"
systemctl is-active fail2ban >/dev/null 2>&1 && pass "fail2ban is active" || info "fail2ban not active (needed only if a public login exists)"
timedatectl show -p NTPSynchronized --value 2>/dev/null | grep -q yes && pass "Clock is synchronized" || warn "Clock is not synchronized"
info "Swap devices: $(swapon --show --noheadings | wc -l)"
}

########################################################################
# PART 2: VULNERABILITY SCAN
########################################################################
chk() {  # sysctl key, minimum value, description
  local cur; cur=$(sysctl -n "$1" 2>/dev/null)
  [ -z "$cur" ] && { info "$1 not available"; return; }
  if [ "$cur" -ge "$2" ] 2>/dev/null; then pass "$1 = $cur"; else warn "$1 = $cur (want >= $2) - $3"; fi
}

vuln_part() {
PFX="vuln: "

title "Operating system support"
. /etc/os-release 2>/dev/null
info "OS: ${PRETTY_NAME:-unknown}"
if command -v ubuntu-distro-info >/dev/null 2>&1 && [ -n "$VERSION_CODENAME" ]; then
  if   ubuntu-distro-info --supported 2>/dev/null | grep -qx "$VERSION_CODENAME"; then pass "Release '$VERSION_CODENAME' has standard security support"
  elif ubuntu-distro-info --supported-esm 2>/dev/null | grep -qx "$VERSION_CODENAME"; then warn "Release '$VERSION_CODENAME' is in ESM only (needs Ubuntu Pro for security updates)"
  else fail "Release '$VERSION_CODENAME' is end-of-life. Upgrade the OS."; fi
fi
command -v ubuntu-security-status >/dev/null 2>&1 && ubuntu-security-status 2>/dev/null | grep -E 'no longer|third party|not downloadable' | indent

title "Package vulnerabilities (APT)"
TOTAL=$(printf '%s' "$UP" | grep -c .)
SEC=$(printf '%s' "$UP" | grep -ci security)
if [ "$SEC" -eq 0 ]; then pass "No pending security updates"; else
  fail "$SEC pending SECURITY updates (run: sudo apt update && sudo apt upgrade)"
  printf '%s\n' "$UP" | grep -i security | awk '{print $2, $3, $4}' | head -15 | indent
fi
[ "$TOTAL" -gt "$SEC" ] && warn "$((TOTAL-SEC)) other package updates pending"
info "If 'apt update' was not run lately, results can be old."

title "Kernel"
RUN=$(uname -r)
LATEST=$(ls /boot/vmlinuz-* 2>/dev/null | sed 's|/boot/vmlinuz-||' | sort -V | tail -1)
if [ -z "$LATEST" ] || [ "$RUN" = "$LATEST" ]; then pass "Running kernel is the newest installed ($RUN)"; else fail "Running kernel $RUN, but $LATEST is installed. Reboot."; fi
[ -f /var/run/reboot-required ] && fail "Reboot required: $(tr '\n' ' ' < /var/run/reboot-required.pkgs 2>/dev/null)" || pass "No reboot required"
VULN=0
for f in /sys/devices/system/cpu/vulnerabilities/*; do
  [ -r "$f" ] || continue
  if grep -q '^Vulnerable' "$f"; then warn "CPU vulnerability not mitigated: $(basename "$f"): $(cat "$f") (a VM cannot fix this; the host controls microcode)"; VULN=1; fi
done
[ "$VULN" -eq 0 ] && pass "No unmitigated CPU vulnerabilities reported by the kernel"

title "Services using outdated libraries"
if command -v needrestart >/dev/null 2>&1; then
  SV=$(needrestart -b -r l 2>/dev/null | grep '^NEEDRESTART-SVC:' | cut -d' ' -f2)
  if [ -z "$SV" ]; then pass "No service needs a restart"; else warn "Services to restart (run: sudo needrestart -r a, or reboot):"; echo "$SV" | indent; fi
else
  DEL=$(for p in /proc/[0-9]*; do grep -qE '\.so[^ ]* \(deleted\)' "$p/maps" 2>/dev/null && echo "${p#/proc/} $(cat "$p/comm" 2>/dev/null)"; done | sort -u -k2)
  if [ -z "$DEL" ]; then pass "No process uses a deleted library"; else warn "Processes use deleted (old) libraries. Restart them:"; echo "$DEL" | indent; fi
fi

title "Risky packages"
BAD="telnetd rsh-server nis tftpd tftpd-hpa xinetd vsftpd proftpd-basic talkd ntalkd"
FP=""; for p in $BAD; do dpkg -s "$p" >/dev/null 2>&1 && FP="$FP $p"; done
[ -z "$FP" ] && pass "No legacy insecure server packages installed" || warn "Legacy insecure server packages installed:$FP"

title "SSH cryptography"
if [ "$SSHD_OK" -eq 1 ]; then
  WEAK=$(echo "$SSHD_T" | grep -E '^(ciphers|macs|kexalgorithms) ' | tr ',' '\n' | grep -E '3des|arcfour|-cbc|md5|group1-sha1|group14-sha1$|diffie-hellman-group-exchange-sha1' | sort -u)
  [ -z "$WEAK" ] && pass "No weak SSH ciphers, MACs or key exchanges enabled" || { warn "Weak SSH algorithms enabled:"; echo "$WEAK" | indent; }
fi

title "Kernel hardening (sysctl)"
chk kernel.randomize_va_space 2 "ASLR"
chk kernel.kptr_restrict 1 "hide kernel pointers"
chk kernel.dmesg_restrict 1 "restrict dmesg"
chk kernel.yama.ptrace_scope 1 "limit ptrace"
chk fs.protected_hardlinks 1 "hardlink protection"
chk fs.protected_symlinks 1 "symlink protection"
chk net.ipv4.tcp_syncookies 1 "SYN flood protection"
for k in net.ipv4.conf.all.accept_redirects net.ipv4.conf.all.send_redirects net.ipv4.conf.all.accept_source_route; do
  v=$(sysctl -n "$k" 2>/dev/null); [ "$v" = "0" ] && pass "$k = 0" || warn "$k = $v (want 0)"
done
info "net.ipv4.ip_forward = $(sysctl -n net.ipv4.ip_forward 2>/dev/null) (1 is normal only for exit nodes, subnet routers or Docker)"

title "File permissions"
SUID=$(find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | grep -vE '^/(usr/(bin|sbin|lib|libexec)|bin|sbin|lib|snap|var/lib/snapd)/')
[ -z "$SUID" ] && pass "No SUID/SGID files outside standard paths" || { warn "SUID/SGID files in unusual places:"; echo "$SUID" | head -20 | indent; }
WWF=$(find / -xdev -type f -perm -0002 -not -path '/proc/*' -not -path '/sys/*' -not -path '/snap/*' -not -path '/var/lib/docker/*' 2>/dev/null | head -20)
[ -z "$WWF" ] && pass "No world-writable files" || { warn "World-writable files:"; echo "$WWF" | indent; }
WWD=$(find / -xdev -type d -perm -0002 ! -perm -1000 -not -path '/proc/*' -not -path '/sys/*' -not -path '/snap/*' -not -path '/var/lib/docker/*' 2>/dev/null | head -20)
[ -z "$WWD" ] && pass "No world-writable directories without sticky bit" || { warn "World-writable directories without sticky bit:"; echo "$WWD" | indent; }

title "Failed logins (last $DAYS days)"
# Unit is "ssh" on Ubuntu, "sshd" on some other setups; read both. Fall back to auth.log.
SSHLOG=""
command -v journalctl >/dev/null 2>&1 && SSHLOG=$(journalctl -u ssh -u sshd --since "$DAYS days ago" --no-pager 2>/dev/null)
SRC="the journal"
if [ -z "$SSHLOG" ] && [ -r /var/log/auth.log ]; then
  SSHLOG=$(find /var/log/auth.log -mtime -"$DAYS" -exec cat {} + 2>/dev/null); SRC="auth.log (may be shorter than $DAYS days)"
fi
if [ -z "$SSHLOG" ]; then
  info "No SSH log entries found (no journal data for ssh/sshd and no readable auth.log)"
else
  FAILED=$(printf '%s\n' "$SSHLOG" | grep -cE 'Failed (password|publickey)|Invalid user|authenticating user')
  if [ "$FAILED" -gt 50 ]; then warn "$FAILED failed SSH login attempts from $SRC (SSH may be reachable from the internet)"; else pass "$FAILED failed SSH login attempts from $SRC"; fi
fi

if [ -n "$APP_DIR" ]; then
  title "Node.js dependencies (npm audit)"
  if ! command -v npm >/dev/null 2>&1; then warn "npm not installed. Skipped."; else
    LOCKS=$(find "$APP_DIR" -maxdepth 3 -name package-lock.json -not -path '*/node_modules/*' 2>/dev/null)
    [ -z "$LOCKS" ] && info "No package-lock.json found in $APP_DIR"
    for L in $LOCKS; do
      D=$(dirname "$L"); OUT=$(cd "$D" && npm audit --omit=dev --audit-level=high 2>&1); R=$?
      if [ $R -eq 0 ]; then pass "$D: no high or critical issues"; else fail "$D: vulnerable dependencies"; echo "$OUT" | tail -15 | indent; fi
    done
    info "npm audit sends your dependency list to the npm registry."
  fi
fi

if [ "$USE_TRIVY" -eq 1 ]; then
  title "Trivy CVE scan"
  if ! command -v trivy >/dev/null 2>&1; then warn "trivy not installed. See https://trivy.dev"; else
    OUT=$(trivy rootfs --quiet --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --skip-dirs /proc --skip-dirs /sys --skip-dirs /dev --exit-code 3 / 2>&1); R=$?
    if   [ $R -eq 3 ]; then fail "OS packages have fixable HIGH/CRITICAL CVEs:"; echo "$OUT" | head -40 | indent
    elif [ $R -eq 0 ]; then pass "No fixable HIGH/CRITICAL CVEs in OS packages"
    else warn "trivy failed (exit $R): $(echo "$OUT" | tail -1)"; fi
    if command -v docker >/dev/null 2>&1 && docker ps >/dev/null 2>&1; then
      for IMG in $(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -v '<none>'); do
        trivy image --quiet --severity HIGH,CRITICAL --ignore-unfixed --exit-code 3 "$IMG" >/dev/null 2>&1
        [ $? -eq 3 ] && fail "Docker image $IMG has fixable HIGH/CRITICAL CVEs" || pass "Docker image $IMG is clean"
      done
    fi
  fi
fi

if [ "$USE_LYNIS" -eq 1 ]; then
  title "Lynis"
  if ! command -v lynis >/dev/null 2>&1; then warn "lynis not installed (sudo apt install lynis)"; else
    lynis audit system --quick --no-colors >/dev/null 2>&1
    RPT=/var/log/lynis-report.dat
    if [ -r "$RPT" ]; then
      info "Hardening index: $(grep '^hardening_index=' "$RPT" | cut -d= -f2)/100"
      while read -r w; do warn "Lynis: $w"; done < <(grep '^warning\[\]=' "$RPT" | cut -d= -f2- | cut -d'|' -f1-2)
      info "Suggestions: $(grep -c '^suggestion\[\]=' "$RPT"). Read /var/log/lynis-report.dat"
    fi
  fi
fi
}

########################################################################
# PART 3: MALWARE AND INTRUSION CHECK
########################################################################
malware_part() {
PFX="malware: "

title "Rootkit hooks"
if [ -s /etc/ld.so.preload ]; then fail "/etc/ld.so.preload is not empty (a common rootkit method):"; indent < /etc/ld.so.preload
else pass "/etc/ld.so.preload is empty or missing"; fi
LDP=$(for p in /proc/[0-9]*; do tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -q '^LD_PRELOAD=' && echo "${p#/proc/} $(cat "$p/comm" 2>/dev/null)"; done)
[ -z "$LDP" ] && pass "No process uses LD_PRELOAD" || { warn "Processes with LD_PRELOAD:"; echo "$LDP" | indent; }
TR=$(for p in /proc/[0-9]*; do t=$(awk '/^TracerPid:/{print $2}' "$p/status" 2>/dev/null); [ "${t:-0}" != "0" ] && echo "${p#/proc/} $(cat "$p/comm" 2>/dev/null) is traced by PID $t"; done)
[ -z "$TR" ] && pass "No process is being traced (ptrace/strace)" || { warn "Traced processes (can be a credential stealer):"; echo "$TR" | indent; }
info "Kernel taint value: $(cat /proc/sys/kernel/tainted 2>/dev/null) (0 is clean)"

title "Processes"
SUS=$(for p in /proc/[0-9]*; do exe=$(readlink "$p/exe" 2>/dev/null) || continue; case "$exe" in /tmp/*|/var/tmp/*|/dev/shm/*|*memfd:*) echo "${p#/proc/} $exe" ;; esac; done)
[ -z "$SUS" ] && pass "No process runs from /tmp, /var/tmp, /dev/shm or memory" || { fail "Processes run from temporary or memory locations:"; echo "$SUS" | indent; }
MINER=$(ps -eo pid,user,pcpu,args --no-headers | grep -iE 'xmrig|minerd|cpuminer|ccminer|kdevtmpfsi|kinsing|stratum\+tcp|cryptonight|/dev/tcp|nc +-e|ncat +-e|bash +-i' | grep -v grep)
[ -z "$MINER" ] && pass "No known miner or reverse-shell command line" || { fail "Suspicious command lines:"; echo "$MINER" | indent; }
# The "ps" we run here would otherwise show up in its own list; leave it out.
info "Top CPU processes:"; ps -eo pid,user,pcpu,comm --sort=-pcpu --no-headers | awk '$4!="ps"' | head -5 | indent
TOPC=$(ps -eo pcpu,comm --sort=-pcpu --no-headers | awk '$2!="ps"{print int($1); exit}')
[ "${TOPC:-0}" -ge 70 ] && warn "A process uses ${TOPC}% CPU. Check it (miners use high CPU)."

title "Network connections"
EST=$(ss -H -tnp state established 2>/dev/null)
REV=$(echo "$EST" | grep -E 'users:\(\("(bash|sh|dash|zsh|nc|ncat|socat|perl|python3?|ruby|php)"')
[ -z "$REV" ] && pass "No shell or script interpreter holds a network connection" || { fail "Possible reverse shell:"; echo "$REV" | indent; }
MP=$(echo "$EST" | awk '{print $4, $5}' | grep -E ':(3333|4444|5555|7777|14433|14444|45560|45700)( |$)')
[ -z "$MP" ] && pass "No connection to common miner pool ports" || { warn "Connections to common miner pool ports:"; echo "$MP" | indent; }
EXT=$(echo "$EST" | grep -vE ' (127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|\[::1\]|\[fd7a:)' | awk '{print $4 " -> " $5 " " $6}')
if [ -z "$EXT" ]; then info "No connection to a public address"; else info "Connections to public addresses (check that you know them):"; echo "$EXT" | head -15 | indent; fi

title "SSH keys and logins"
LOGIN=$(while IFS=: read -r u _ _ _ _ _ sh; do grep -qx "$sh" /etc/shells 2>/dev/null && [[ "$sh" != *nologin && "$sh" != */false ]] && echo "$u"; done < /etc/passwd | tr '\n' ' ')
info "Accounts with a login shell: $LOGIN"
for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
  [ -s "$f" ] || continue
  info "Keys in $f:"; ssh-keygen -lf "$f" 2>/dev/null | awk '{print $2, $NF}' | indent
  [ "$f" = "/root/.ssh/authorized_keys" ] && warn "Root has SSH keys ($f). Remove them if root login is not needed."
  [ -n "$(find "$f" -mtime -"$DAYS" 2>/dev/null)" ] && warn "$f changed in the last $DAYS days"
done
AKC=$(echo "$SSHD_T" | grep -iE '^(authorizedkeyscommand|forcecommand) ' | grep -vi ' none$')
[ -z "$AKC" ] && pass "No AuthorizedKeysCommand or ForceCommand in sshd" || { warn "sshd runs a command for keys or sessions:"; echo "$AKC" | indent; }
RL=$(last -i -w root 2>/dev/null | grep -vE '^(reboot|wtmp|$)' | head -5)
[ -z "$RL" ] && pass "No recorded root logins" || { warn "Recorded root logins (check the IPs are yours):"; echo "$RL" | indent; }
info "Login sources (all time in wtmp), count and IP:"
last -i -w 2>/dev/null | awk '$1!="reboot" && $1!="wtmp" && $3 ~ /[0-9]/ {print $3}' | sort | uniq -c | sort -rn | head -8 | indent

title "Persistence (cron, systemd, shell files)"
CRONF=$(ls /etc/crontab /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/crontabs/* /var/spool/cron/* 2>/dev/null)
BADC=$(echo "$CRONF" | xargs -r grep -HnE 'curl|wget|base64|/dev/tcp|nc +-e|ncat|socat|python.* -c|perl +-e|/tmp/|/dev/shm' 2>/dev/null | grep -v ':#')
[ -z "$BADC" ] && pass "No suspicious commands in cron files" || { warn "Cron lines to check:"; echo "$BADC" | head -15 | indent; }
RCF=$(echo "$CRONF" | xargs -r -I{} find {} -maxdepth 0 -mtime -"$DAYS" 2>/dev/null)
[ -z "$RCF" ] && pass "No cron file changed in the last $DAYS days" || { warn "Cron files changed in the last $DAYS days:"; echo "$RCF" | indent; }
UNITS=$(find /etc/systemd/system /run/systemd/system /home/*/.config/systemd/user -type f \( -name '*.service' -o -name '*.timer' \) 2>/dev/null)
BADU=$(echo "$UNITS" | xargs -r grep -HE '^ExecStart.*(/tmp/|/dev/shm|curl|wget|bash -c|/dev/tcp|base64)' 2>/dev/null)
[ -z "$BADU" ] && pass "No suspicious ExecStart in custom systemd units" || { fail "Suspicious systemd units:"; echo "$BADU" | indent; }
RU=$(echo "$UNITS" | xargs -r -I{} find {} -maxdepth 0 -mtime -"$DAYS" 2>/dev/null)
[ -z "$RU" ] && pass "No custom systemd unit changed in the last $DAYS days" || { warn "Systemd units changed in the last $DAYS days:"; echo "$RU" | indent; }
SHF=$(ls /etc/profile /etc/bash.bashrc /etc/environment /etc/rc.local /etc/profile.d/* /root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile /home/*/.bash_profile /home/*/.bash_login /home/*/.zshrc 2>/dev/null)
BADS=$(echo "$SHF" | xargs -r grep -HnE '/dev/tcp|base64 +-d|(curl|wget) .*\|.*(sh|bash)|nc +-e|LD_PRELOAD|alias +(sudo|ssh|su)=' 2>/dev/null | grep -v ':#')
[ -z "$BADS" ] && pass "No suspicious lines in shell startup files" || { fail "Suspicious lines in shell startup files:"; echo "$BADS" | indent; }

title "Temporary directories"
ELFS=$(find /tmp /var/tmp /dev/shm -xdev -type f 2>/dev/null | while read -r f; do [ "$(head -c4 "$f" 2>/dev/null | tail -c3)" = "ELF" ] && echo "$f"; done)
[ -z "$ELFS" ] && pass "No executable (ELF) files in /tmp, /var/tmp, /dev/shm" || { fail "ELF files in temporary directories:"; echo "$ELFS" | indent; }
HID=$(find /tmp /var/tmp /dev/shm -maxdepth 2 -name '.*' -not -name '.' -not -name '.X*' -not -name '.ICE-unix' -not -name '.font-unix' -not -name '.Test-unix' -not -name '.XIM-unix' 2>/dev/null)
[ -z "$HID" ] && pass "No hidden files in temporary directories" || { warn "Hidden files in temporary directories:"; echo "$HID" | indent; }

title "Integrity of system files"
if [ "$QUICK" -eq 1 ]; then
  info "Skipped (--quick)"
else
  DV=$(dpkg -V 2>/dev/null | grep -E '^..5' | grep -vE '^.{9} c ')
  BIN=$(echo "$DV" | grep -E ' /(usr/)?s?bin/')
  [ -z "$BIN" ] && pass "No changed files in /bin, /sbin, /usr/bin, /usr/sbin" || { fail "Program files differ from the package (possible trojan):"; echo "$BIN" | indent; }
  OTH=$(echo "$DV" | grep -vE ' /(usr/)?s?bin/' | grep -c .)
  [ "$OTH" -gt 0 ] && { warn "$OTH other packaged files differ from the package checksum:"; echo "$DV" | grep -vE ' /(usr/)?s?bin/' | head -10 | indent; }
  cat /var/lib/dpkg/info/*.list 2>/dev/null | sed -E 's#^/(s?bin)/#/usr/\1/#' | sort -u > "$TMPD/owned"
  find /usr/bin /usr/sbin -type f 2>/dev/null | sort > "$TMPD/present"
  UNO=$(comm -13 "$TMPD/owned" "$TMPD/present")
  [ -z "$UNO" ] && pass "Every file in /usr/bin and /usr/sbin belongs to a package" || { warn "Files in /usr/bin or /usr/sbin that no package owns:"; echo "$UNO" | head -15 | indent; }
  MODS=$(for m in $(lsmod | awk 'NR>1{print $1}'); do
    f=$(modinfo -n "$m" 2>/dev/null)
    case "$f" in /lib/modules/*|/usr/lib/modules/*|*builtin*) ;; "") echo "$m (no file on disk)" ;; *) echo "$m $f" ;; esac
  done)
  [ -z "$MODS" ] && pass "All kernel modules come from /lib/modules" || { warn "Unusual kernel modules:"; echo "$MODS" | indent; }
fi
UL=$(find /usr/local/bin /usr/local/sbin -type f 2>/dev/null)
[ -n "$UL" ] && { info "Files in /usr/local/bin and /usr/local/sbin (are they yours?):"; echo "$UL" | head -15 | indent; }
RECENT=$(find /etc -xdev -type f -mtime -"$DAYS" 2>/dev/null | head -25)
[ -n "$RECENT" ] && { info "Files in /etc changed in the last $DAYS days:"; echo "$RECENT" | indent; }

if [ "$CLAM" -eq 1 ]; then
  title "ClamAV"
  if ! command -v clamscan >/dev/null 2>&1; then warn "clamav not installed (sudo apt install clamav). It needs about 1.2 GB RAM. Add swap on small droplets."
  elif ! ls /var/lib/clamav/*.c[lv]d >/dev/null 2>&1; then warn "ClamAV database missing. Run: sudo freshclam"
  else
    if [ "$FULL" -eq 1 ]; then DIRS="/"; else DIRS=""; for d in /tmp /var/tmp /dev/shm /root /home /opt /srv /var/www /usr/local; do [ -d "$d" ] && DIRS="$DIRS $d"; done; fi
    info "Scanning:$DIRS"
    OUT=$(clamscan -r -i --exclude-dir='^/proc' --exclude-dir='^/sys' --exclude-dir='^/dev' --exclude-dir='^/run' --exclude-dir='^/snap' $DIRS 2>&1); R=$?
    if   [ $R -eq 0 ]; then pass "ClamAV found no infected files"
    elif [ $R -eq 1 ]; then fail "ClamAV found infected files:"; echo "$OUT" | grep FOUND | indent
    else warn "ClamAV error (exit $R): $(echo "$OUT" | tail -1)"; fi
  fi
fi

if [ "$RKH" -eq 1 ]; then
  title "rkhunter"
  if ! command -v rkhunter >/dev/null 2>&1; then warn "rkhunter not installed (sudo apt install rkhunter)"; else
    OUT=$(rkhunter --check --skip-keypress --report-warnings-only --nocolors 2>&1)
    if echo "$OUT" | grep -qi 'warning'; then warn "rkhunter warnings (some are false alarms on Ubuntu; read each one):"; echo "$OUT" | head -30 | indent
    else pass "rkhunter reports no warnings"; fi
  fi
fi

if [ "$CHK" -eq 1 ]; then
  title "chkrootkit"
  if ! command -v chkrootkit >/dev/null 2>&1; then warn "chkrootkit not installed (sudo apt install chkrootkit)"; else
    OUT=$(chkrootkit -q 2>&1 | grep -iE 'infected|suspect|warning')
    [ -z "$OUT" ] && pass "chkrootkit reports nothing" || { warn "chkrootkit output (check each line):"; echo "$OUT" | head -20 | indent; }
  fi
fi
}

########################################################################
# PART 4: RESOURCE USAGE (last 24 hours, from sysstat/sar data)
########################################################################
gt() { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a+0>b+0)}'; }   # true if a > b

# Raw sadf lines (";" separated) for the sar options given, from yesterday's and today's files
sa_data() {
  local f
  for f in $SAFILES; do sadf -d "$f" -- "$@" 2>/dev/null; done | grep -v '^#'
}

# Turn sadf lines into "time<TAB>value<TAB>interval". Modes:
#   col N: column N | busy: 100-idle | mem: used % (excludes cache) | blk N: blocks/s -> kB/s
#   net IFACE:OFFSET: a column of one network interface
sa_series() {  # $1 = sar options, $2 = mode, $3 = argument
  sa_data $1 | awk -F';' -v cut="$CUT" -v M="$2" -v A="$3" -v TOT="$MEMTOT" '
    { t=$3; sub(/ UTC$/,"",t); if (t<cut || $2+0<=0) next
      if (M=="col") v=$A
      else if (M=="busy") v=100-$10
      else if (M=="mem") v=100*(1-$5/TOT)
      else if (M=="blk") v=$A/2
      else if (M=="net") { split(A,p,":"); v=""; for (j=4;j<=NF;j+=9) if ($j==p[1]) v=$(j+p[2]); if (v=="") next }
      printf "%s\t%s\t%s\n", t, v, $2 }'
}

# Reads "time<TAB>value<TAB>interval", appends one summary row to $USAGE:
# name unit avg peak peak-time latest hourly-averages total scale samples
usage_metric() {  # $1 = name, $2 = unit, $3 = minimum bar scale, $4 = decimals
  awk -F'\t' -v N="$1" -v U="$2" -v FL="$3" -v DEC="$4" -v KEYS="$UKEYS" '
  BEGIN { nk=split(KEYS,K,","); for (i=1;i<=nk;i++) idx[K[i]]=i; fmt="%." DEC "f" }
  { v=$2+0; n++; s+=v; tot+=v*$3; if (n==1 || v>pk) { pk=v; pt=substr($1,12,5) } last=v
    k=idx[substr($1,1,13)]; if (k) { hs[k]+=v; hc[k]++ } }
  END { if (!n) exit
    mx=0; list=""
    for (i=1;i<=nk;i++) { h=(hc[i] ? hs[i]/hc[i] : 0); if (h>mx) mx=h; list=list (i>1 ? "," : "") sprintf(fmt,h) }
    printf "%s\t%s\t" fmt "\t" fmt "\t%s\t" fmt "\t%s\t%.0f\t%.2f\t%d\n", N,U,s/n,pk,pt,last,list,tot,(mx>FL?mx:FL),n }' >> "$USAGE"
}

usage_part() {
PFX="usage: "

title "Resource usage (last 24 hours)"
CUT=$(date -u -d '23 hours ago' '+%F %H:00:00')
UKEYS=$(for i in $(seq 23 -1 0); do date -u -d "$i hours ago" '+%F %H'; done | paste -sd,)
MEMTOT=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
CORES=$(nproc 2>/dev/null || echo 1)
IFACE=$(ip route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'); IFACE=${IFACE:-eth0}
SAFILES=""
for d in "23 hours ago" "now"; do
  for f in "/var/log/sysstat/sa$(date -d "$d" +%d)" "/var/log/sysstat/sa$(date -d "$d" +%Y%m%d)"; do
    [ -r "$f" ] && [[ " $SAFILES " != *" $f "* ]] && SAFILES="$SAFILES $f"
  done
done
if ! command -v sadf >/dev/null 2>&1 || [ -z "$SAFILES" ]; then
  warn "No sysstat history found. Install and enable it: sudo apt install sysstat (then set ENABLED=\"true\" in /etc/default/sysstat)"
else
  sa_series "-u" busy      | usage_metric "CPU busy"           "%" 20 1
  sa_series "-u" col 8     | usage_metric "CPU I/O wait"       "%" 10 1
  sa_series "-u" col 9     | usage_metric "CPU steal (host)"   "%" 10 1
  sa_series "-r" mem       | usage_metric "Memory used"        "%" 20 1
  sa_series "-q" col 7     | usage_metric "Load average (5 min), $CORES CPU" "-" 1 2
  sa_series "-n DEV" net "$IFACE:3" | usage_metric "Network in ($IFACE)"  "KB/s" 10 1
  sa_series "-n DEV" net "$IFACE:4" | usage_metric "Network out ($IFACE)" "KB/s" 10 1
  sa_series "-b" blk 8     | usage_metric "Disk read"          "KB/s" 10 1
  sa_series "-b" blk 9     | usage_metric "Disk write"         "KB/s" 10 1
  [ "$(awk '/^SwapTotal:/{print $2}' /proc/meminfo)" -gt 0 ] 2>/dev/null && sa_series "-S" col 6 | usage_metric "Swap used" "%" 20 1
  if [ ! -s "$USAGE" ]; then
    warn "sysstat files exist but have no samples in the last 24 hours (is the collector running?)"
  else
    while IFS=$'\t' read -r name unit avg pk pt last hrs tot sc n; do
      [ "$unit" = "-" ] && unit=""   # "-" marks "no unit" so read does not drop the empty field
      u=$unit; [ -n "$u" ] && [ "$u" != "%" ] && u=" $u"
      extra=""; [ "$unit" = "KB/s" ] && extra=" | total $(awk -v k="$tot" 'BEGIN{ if (k>=1048576) printf "%.1f GB", k/1048576; else printf "%.0f MB", k/1024 }')"
      info "$name: avg $avg$u | peak $pk$u at $pt UTC | latest $last$u$extra"
      case "$name" in
        "CPU busy")        gt "$avg" 70 && warn "CPU busy averaged $avg% over 24 h"
                           gt "$pk" 90  && warn "CPU busy peaked at $pk% (10-minute average) at $pt UTC" ;;
        "CPU I/O wait")    gt "$avg" 10 && warn "I/O wait averaged $avg% (slow disk or heavy swapping)" ;;
        "CPU steal"*)      gt "$avg" 10 && warn "CPU steal averaged $avg% (the host is overloaded; a VM cannot fix this)" ;;
        "Memory used")     gt "$pk" 90  && warn "Memory used peaked at $pk% at $pt UTC (OOM killer risk)" ;;
        "Load average"*)   gt "$pk" "$((CORES*2))" && warn "5-minute load peaked at $pk on $CORES CPU at $pt UTC" ;;
        "Swap used")       gt "$pk" 50  && warn "Swap used peaked at $pk%" ;;
      esac
    done < "$USAGE"
    NSAMP=$(awk -F'\t' 'NR==1{print $10}' "$USAGE")
    [ "${NSAMP:-0}" -lt 120 ] && warn "Only $NSAMP samples in 24 h (about 144 expected). Some usage figures cover a shorter period."
  fi
fi

title "Disk space and inodes"
while read -r fs size used avail pct mnt; do
  p=${pct%\%}
  if   [ "$p" -ge 95 ]; then fail "$mnt is $pct full ($used of $size)"
  elif [ "$p" -ge 85 ]; then warn "$mnt is $pct full ($used of $size)"
  else pass "$mnt is $pct full ($used of $size)"; fi
done < <(df -Ph -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | tail -n +2)
IFULL=$(df -Pi -x tmpfs -x devtmpfs -x squashfs -x overlay -x efivarfs 2>/dev/null | awk 'NR>1 && $5+0>=85 {print $6 " " $5}')
[ -z "$IFULL" ] && pass "Inode usage is below 85% on all filesystems" || { warn "Inodes nearly exhausted:"; echo "$IFULL" | indent; }

title "Memory and processes now"
info "Uptime: $(uptime -p 2>/dev/null) | load now: $(cut -d' ' -f1-3 /proc/loadavg)"
info "Memory now: $(free -m | awk '/^Mem:/{printf "%d MB used of %d MB, %d MB available", $3, $2, $7}')"
info "Top memory processes now:"; ps -eo pid,user,pmem,rss,comm --sort=-pmem --no-headers | awk '$5!="ps"{printf "%s %s %s%% %d MB %s\n", $1,$2,$3,$4/1024,$5}' | head -5 | indent
if command -v docker >/dev/null 2>&1 && docker ps >/dev/null 2>&1 && [ -n "$(docker ps -q)" ]; then
  info "Docker containers now (CPU, memory):"
  docker stats --no-stream --format '{{.Name}}  cpu {{.CPUPerc}}  mem {{.MemUsage}}' 2>/dev/null | indent
fi
}

# ---------- Run ----------
part audit   && audit_part
part vuln    && vuln_part
part malware && malware_part
part usage   && usage_part

sect_check
[ -t 2 ] && printf '\r\033[K' >&2
read -r NFAIL NWARN NOK NINFO < <(awk -F'\t' '$1=="FAIL"{f++} $1=="WARN"{w++} $1=="OK"{o++} $1=="INFO"{i++} END{print f+0, w+0, o+0, i+0}' "$ROWS")
if [ "$HTML" -eq 1 ]; then
  render_html
else
  render
  printf '\nSummary: %d FAIL | %d WARN | %d OK | %d INFO\n' "$NFAIL" "$NWARN" "$NOK" "$NINFO"
  [ "$QUIET" -eq 1 ] || echo "A clean result does not prove the server is clean. A root-level attacker can hide from these checks."
fi
[ "$NFAIL" -eq 0 ] && exit 0 || exit 2



