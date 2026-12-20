# Server security report

A daily security and resource report for an Ubuntu server. A cron job runs the audit, builds an HTML report, and sends it by email through the Resend API.

## Getting started

1. Set three mandatory variables: `RESEND_API_KEY`, `MAIL_FROM`, `MAIL_TO`.
   Option C can also take `ADMIN_SSH_KEY`. Without it, the keys of the logged-in user are copied.
   If one is missing, the installer stops with an error before it changes anything.
2. Run the installer as root. Choose one way:

**A. By hand, on a running server**

```bash
export RESEND_API_KEY='re_xxxxxxxx'
export MAIL_FROM='Security Report <security@example.com>'
export MAIL_TO='you@example.com'
curl -fsSL https://raw.githubusercontent.com/mikedatsko/hardenreport/main/install.sh | sudo -E bash
```

**B. At instance creation (user-data)**

Paste this script in the "user data" field of EC2, DigitalOcean, or any cloud with
cloud-init. It runs once, as root, on first boot. Put the real values in your
platform secrets or template variables, not in a file in git.

```bash
#!/bin/bash
set -euo pipefail

export RESEND_API_KEY='re_xxxxxxxx'
export MAIL_FROM='Security Report <security@example.com>'
export MAIL_TO='you@example.com'
# export HR_TIME='06:00'      # daily run time, server time
# export HR_TEST=1            # send a test email at the end
# export HR_REF='v1.0.0'      # pin a tag or commit for repeatable installs

curl -fsSL https://raw.githubusercontent.com/mikedatsko/hardenreport/main/install.sh | bash
```

The script needs no `sudo` (user-data runs as root). The install log is in
`/var/log/security-install.log`, and cloud-init keeps its own output in
`/var/log/cloud-init-output.log`. User-data can be read from the cloud metadata
service, so use a Resend key made for this server.

**C. By hand, with the full server setup (A + init)**

Use this when you log in to a new server with SSH and want the whole setup in one
command. If you do not set `ADMIN_SSH_KEY`, the script copies the keys from `authorized_keys`
of the user who runs it (root, or the `sudo` user) to the admin user, so you log in with the same key: upgrade, admin user, SSH hardening, firewall, fail2ban, and the report.
Run it as root (or with `sudo -E`). It uses `init-server.sh`, which calls `install.sh`
at the end, so you do not run A as well.

```bash
export RESEND_API_KEY='re_xxxxxxxx'
export MAIL_FROM='Security Report <security@example.com>'
export MAIL_TO='you@example.com'
# export ADMIN_SSH_KEY='ssh-ed25519 AAAA... you@laptop'     # default: copy the keys of the logged-in user
# export ADMIN_USER='ubuntu'                                # admin user to create
# export SSH_ALLOW_FROM='203.0.113.10/32'                   # default: any address, rate-limited
# export TAILSCALE_AUTH_KEY='tskey-auth-xxxx'
curl -fsSL https://raw.githubusercontent.com/mikedatsko/hardenreport/main/init-server.sh | sudo -E bash
```

Before you close the SSH session, open a second terminal and test the new login:
`ssh ADMIN_USER@server`. After this script, root login and password login are off.
The server may reboot 1 minute after the script ends, if the upgrade needs it
(`REBOOT_IF_REQUIRED=0` stops that). All options are in "Full server setup at first
boot" below.

3. Check that it works. This sends a real email:
```bash
sudo /usr/local/sbin/security-report.sh
```

Expected output: `<timestamp> mail sent (HTTP 200)`. Check the inbox and the spam folder.
If it prints `mail FAILED (HTTP 4xx)`, see "Resend notes" below (401 = wrong key,
403/422 = sender domain not verified).

More checks:
```bash
sudo /usr/local/sbin/security-check.sh --quiet     # audit only, no email
cat /etc/cron.d/security-check                     # the schedule
systemctl is-active cron                           # must print "active"
sudo tail -n 20 /var/log/security-report.log       # log of the report runs
sudo tail -n 50 /var/log/security-install.log      # log of the install
```

For all options (private repo, pinned version, test email at install), see the next sections.

## Files

| File (this folder) | Installed as | Purpose |
|---|---|---|
| `audit.sh` | `/usr/local/sbin/security-check.sh` | The audit. Read-only, prints a text table or HTML. |
| `security-report.sh` | `/usr/local/sbin/security-report.sh` | Cron wrapper: runs the audit with `--quiet --html` and emails the result. |
| `update-security.sh` | (stays here) | Installs the two files above into `/usr/local/sbin`. |
| `setup-security.sh` | (stays here) | First-time setup: env file, install, cron, logrotate, test. |
| `init-server.sh` | (stays here) | First-boot server setup: upgrade, admin user, SSH, firewall, fail2ban, then the report. |
| `install.sh` | (stays here) | Unattended installer for server creation (user-data, Docker, VM). Runs `setup-security.sh`. |
| (not in this folder) | `/etc/security-report.env` | Secrets and addresses for the email. Root-only. |
| (not in this folder) | `/etc/cron.d/security-check` | The schedule. |

Flow: cron (06:00) -> `security-report.sh` -> `security-check.sh --quiet --html` -> Resend API -> email. Output and errors go to `/var/log/security-report.log`.

## Install at server creation (cloud-init, user-data, Docker, VM image)

`install.sh` runs with no terminal and no questions. It installs the packages (it waits for apt locks), gets the scripts (from its own folder, or from a GitHub tarball), and runs `setup-security.sh --no-test`. Log: `/var/log/security-install.log`.

```bash
#!/bin/bash
# EC2 / droplet / VM user-data
export RESEND_API_KEY=re_xxx MAIL_FROM="Security <sec@example.com>" MAIL_TO=you@example.com
export HR_REPO=OWNER/REPO HR_REF=v1.0.0 HR_SHA256=<sha256 of the tarball>     # pin it for production
curl -fsSL https://raw.githubusercontent.com/OWNER/REPO/v1.0.0/install.sh | bash
```

Options: `HR_TIME` (run time), `HR_TEST=1` (test email), `HR_REPO` (`owner/repo`, default `mikedatsko/hardenreport`), `HR_REF`, `HR_TOKEN` (private repo), `HR_SOURCE_URL` (own tarball), `HR_SHA256`. The three variables `RESEND_API_KEY`, `MAIL_FROM`, `MAIL_TO` are mandatory: set them as secrets or env vars of your platform. If one is missing, the script stops with an error. `HR_SHA256` is the hash of the tarball you download. GitHub makes its tarballs on demand, and the hash can change, so for strict checks host your own tarball (`HR_SOURCE_URL`). The script stops if `apt` or the download fails. If `HR_REPO` is private, set `HR_TOKEN` (the raw `install.sh` URL then needs the token too). User-data can be read from the cloud metadata service, so use a Resend key made for this server. In a Docker image, cron only runs if the container runs it.

## Full server setup at first boot (`init-server.sh`)

`install.sh` installs only the report. `init-server.sh` prepares the whole server and
then calls `install.sh`. It is for VMs and instances (EC2, droplet), not containers. It:

1. checks the settings and stops before any change if one is wrong;
2. runs `apt update` and `full-upgrade`, and installs the base packages;
3. creates the admin user (default `ubuntu`) with your SSH key (or the keys of the logged-in user) and `sudo`;
4. removes legacy packages and sets kernel hardening (`/etc/sysctl.d/99-hardening.conf`);
5. sets up fail2ban for SSH and unattended-upgrades;
6. joins Tailscale (only if `TAILSCALE_AUTH_KEY` is set);
7. hardens SSH: no root login, no passwords, `AllowUsers` (checked with `sshd -t`, undone on error);
8. enables ufw: deny incoming, SSH allowed;
9. installs the security report;
10. reboots after 1 minute if the upgrade needs it.

Steps 7 and 8 come last, so a failed step cannot lock you out. Use this as user-data:

```bash
#!/bin/bash
set -euo pipefail

export RESEND_API_KEY='re_xxxxxxxx'
export MAIL_FROM='Security Report <security@example.com>'
export MAIL_TO='you@example.com'
# export ADMIN_SSH_KEY='ssh-ed25519 AAAA... you@laptop'   # default: copy existing authorized_keys
# export ADMIN_USER='ubuntu'
# export SSH_ALLOW_FROM='203.0.113.10/32,198.51.100.0/24'   # default: any address, rate-limited
# export TAILSCALE_AUTH_KEY='tskey-auth-xxxx'
# export HR_REF='v1.0.0'                                    # pin a tag or commit

curl -fsSL https://raw.githubusercontent.com/mikedatsko/hardenreport/main/init-server.sh | bash
```

| Variable | Required | Default | Description |
|---|---|---|---|
| `ADMIN_SSH_KEY` | no | copied from the logged-in user | Public key(s) for the admin user, one per line. Checked with `ssh-keygen`. If not set, see "Keys" below. |
| `RESEND_API_KEY`, `MAIL_FROM`, `MAIL_TO` | yes, if `INSTALL_REPORT=1` | none | See "Environment variables". |
| `ADMIN_USER` | no | `ubuntu` | Admin user name. It is the only user allowed to use SSH. |
| `ADMIN_SUDO_NOPASSWD` | no | `1` | `1` = sudo without password (the audit shows a WARN). `0` = sudo asks for a password. |
| `ADMIN_PASSWORD_HASH` | yes, if `ADMIN_SUDO_NOPASSWD=0` | none | Crypt hash, from `mkpasswd -m sha-512`. |
| `SSH_ALLOW_FROM` | no | empty | Comma list of CIDRs that can reach SSH. Empty = any address, rate-limited with `ufw limit`. |
| `TAILSCALE_AUTH_KEY` | no | none | Installs Tailscale, joins it, and allows all traffic on `tailscale0`. |
| `INSTALL_REPORT` | no | `1` | `0` = do not install the security report. |
| `REBOOT_IF_REQUIRED` | no | `1` | `0` = never reboot automatically. |
| `HR_REPO`, `HR_REF`, `HR_TOKEN`, ... | no | see above | Passed to `install.sh`. |

Keys: if `ADMIN_SSH_KEY` is not set, the script reads `authorized_keys` of the `sudo` user, then of
root, then of the admin user, and uses the first file that has a usable key. It copies only
the public keys, never other files from `.ssh` (private keys, `known_hosts`). Keys with options
(for example `command="..."`, which some images put in root's file) are skipped, because they
would block the login. If no key is found, the script stops before it changes anything.

Notes:
- Root login and password login are off after this script. Test the key before you close
  the console: `ssh ADMIN_USER@server`.
- With the default `SSH_ALLOW_FROM`, SSH is open to the internet (rate-limited). The audit
  then shows a WARN ("port 22 is bound publicly but ufw has no public allow rule"). With
  `SSH_ALLOW_FROM` or Tailscale, SSH is not open to everyone.
- Log: `/var/log/server-init.log`. The report install log is `/var/log/security-install.log`.
- The Tailscale install runs the official script from `tailscale.com`.

## Environment variables

Read by `install.sh` (set them in the shell, the user-data, or the platform secrets):

| Variable | Required | Default | Description |
|---|---|---|---|
| `RESEND_API_KEY` | yes | none | Resend API key (`re_...`). Needs "Sending access". Use one key per server. |
| `MAIL_FROM` | yes | none | Sender, for example `Security <sec@example.com>`. The domain must be verified in Resend. |
| `MAIL_TO` | yes | none | Recipient. Exactly one address. |
| `HR_TIME` | no | `06:00` | Daily run time, `HH:MM`, server time. |
| `HR_TEST` | no | `0` | `1` sends a test email at the end of the install. |
| `HR_REPO` | no | `mikedatsko/hardenreport` | GitHub `owner/repo` to download the scripts from. Not used when the scripts are next to `install.sh`. |
| `HR_REF` | no | `main` | Branch, tag or commit to download. Pin a tag or commit for repeatable installs. |
| `HR_TOKEN` | no | none | GitHub token (read-only) for a private repo. |
| `HR_SOURCE_URL` | no | none | Direct URL of a `.tar.gz` of this folder. Replaces `HR_REPO` and `HR_REF`. |
| `HR_SHA256` | no | none | Expected SHA-256 of the download. The install stops if it differs. |

Read at run time from `/etc/security-report.env` (written by the installer, mode 600):

| Variable | Required | Default | Description |
|---|---|---|---|
| `RESEND_API_KEY` | yes | none | Same as above. |
| `MAIL_FROM` | yes | none | Same as above. |
| `MAIL_TO` | yes | none | Same as above. |
| `RESEND_API_URL` | no | `https://api.resend.com/emails` | Resend endpoint. Add the line by hand to change it. |

Internal (do not set): `HR_LOGGING` (stops `install.sh` from starting its log twice).
`setup-security.sh` also reads `RESEND_API_KEY`, `MAIL_FROM` and `MAIL_TO` from the
environment; without them and with a terminal, it asks. `audit.sh` reads no
environment variables (it uses options, see below).

## Set up by hand on a server

For automation, use `install.sh` above. By hand: copy this folder to the server and run

```bash
sudo bash setup-security.sh --install-packages            # asks for key, from, to; --time 07:30 to change the hour
sudo RESEND_API_KEY=re_... MAIL_FROM="Name <a@b.com>" MAIL_TO=you@example.com bash setup-security.sh --install-packages --test   # no prompts
```

It validates the input, writes `/etc/security-report.env` (mode 600, values quoted with `%q`), runs `update-security.sh`, writes `/etc/cron.d/security-check` and a weekly logrotate rule, and can send a test email. Existing env and cron files are backed up to `/usr/local/sbin/backup` first; `--keep-env` leaves the env file alone. The manual steps below do the same thing.

```bash
# 1. Packages (jq and curl for the email, sysstat for the 24-hour usage section)
sudo apt install -y jq curl sysstat
sudo sed -i 's/^ENABLED="false"/ENABLED="true"/' /etc/default/sysstat
sudo systemctl enable --now sysstat

# 2. Secrets: /etc/security-report.env (sourced by bash, keep the quotes)
sudo tee /etc/security-report.env >/dev/null <<'EOF'
RESEND_API_KEY="re_xxxxxxxxxxxxxxxxxxxxxxxx"
MAIL_FROM="Security Report <security@yourdomain.com>"
MAIL_TO="you@example.com"
EOF
sudo chown root:root /etc/security-report.env && sudo chmod 600 /etc/security-report.env

# 3. Install the scripts (run from this folder)
sudo bash update-security.sh --dry-run     # preview
sudo bash update-security.sh               # install

# 4. Schedule
echo '0 6 * * * root /usr/local/sbin/security-report.sh >> /var/log/security-report.log 2>&1' | sudo tee /etc/cron.d/security-check
sudo chmod 644 /etc/cron.d/security-check

# 5. Test (sends a real email)
sudo /usr/local/sbin/security-report.sh
cat /var/log/security-report.log           # expect: mail sent (HTTP 200)
```

Resend notes:
- `RESEND_API_KEY`: an API key with "Sending access".
- `MAIL_FROM`: its domain must be verified in Resend. Without one, only `onboarding@resend.dev` works, and only to your own account email.
- `MAIL_TO`: one address (the payload sends `to:[$to]`).
- Use a separate API key per server so one can be revoked on its own.
- Failures show in the log as `mail FAILED (HTTP 4xx)` with the Resend message (401 wrong key, 403/422 unverified sender domain).

## Updating later

Edit `audit.sh` or `security-report.sh` here, then:

```bash
sudo bash update-security.sh               # both
sudo bash update-security.sh --only check  # only the audit (or: report)
sudo bash update-security.sh --dry-run
```

For each file it checks the syntax, skips unchanged files, backs up the installed copy to `/usr/local/sbin/backup/<name>.<timestamp>` (root-only), and installs it as `root:root`, mode 700, through a temp file. The files here are run by root from cron, so keep this folder writable only by trusted users.

## audit.sh

```
sudo bash audit.sh                     # text table, all four parts
sudo bash audit.sh --html              # HTML email body
sudo bash audit.sh --quiet             # only WARN and FAIL (INFO and OK hidden)
sudo bash audit.sh --only audit,vuln   # choose parts: audit, vuln, malware, usage
sudo bash audit.sh --quick             # skip slow checks (package verify, modules)
sudo bash audit.sh --days 14           # "recent change" window (default 7)
sudo bash audit.sh --app /srv/myapp    # also run npm audit
sudo bash audit.sh --trivy | --lynis | --clamav [--full] | --rkhunter | --chkrootkit
```

Exit code: 0 = no FAIL, 2 = at least one FAIL. Run as root.

Parts:
- **audit**: SSH settings, listening ports, ufw, Docker, Tailscale, automatic updates, accounts, sensitive files, fail2ban, clock.
- **vuln**: OS support, pending security updates, kernel and reboot, CPU vulnerabilities, services using old libraries, risky packages, SSH crypto, sysctl hardening, file permissions, failed SSH logins (`--days`).
- **malware**: rootkit hooks, suspicious processes and connections, SSH keys and logins, cron/systemd/shell persistence, temp directories, system file integrity.
- **usage**: resource history for the last 24 hours (below), disk space and inodes, memory and top processes now, Docker container stats.

### Resource usage section

Source: `sysstat` (`sadf`), which samples every 10 minutes from `/etc/cron.d/sysstat`. Values are 10-minute averages, so shorter spikes do not show as peaks. Times are UTC. The window starts at the top of the hour 23 hours ago.

Metrics:
- CPU busy, I/O wait, steal
- memory used (without cache)
- 5-minute load (compared with CPU count)
- network in/out on the default-route interface
- disk read/write
- swap if present

The HTML table shows average, peak with time, latest, a 24-hour total for the KB/s metrics, and 24 hourly bars.

Warnings:

| Condition | Warns when |
|---|---|
| CPU busy | average above 70%, or peak above 90% |
| I/O wait | average above 10% |
| CPU steal | average above 10% (host overloaded) |
| Memory used | peak above 90% |
| Load (5 min) | peak above 2 x CPU count |
| Swap used | peak above 50% |
| Disk or inodes | 85% or more WARN, 95% or more FAIL (inodes: WARN only) |
| Samples | fewer than 120 in 24 hours |
| No data | no sysstat files found |

With `--quiet` the text output shows only the usage warnings. The HTML email always includes the usage table.

## How the output is built

Every check writes a row (`STATUS<TAB>SECTION<TAB>MESSAGE`) to a temp file. Statuses: OK, INFO, WARN, FAIL, and D for indented detail lines. A renderer prints the rows at the end:
- `render()`: boxed text table. Non-ASCII bytes become `?` (mawk counts bytes).
- `render_html()`: inline-styled HTML (mail clients drop `<style>`), status always written as text, plus the usage table. It ends with a hidden comment `<!-- Summary: ... -->`, which the wrapper reads for the email subject.

A section that writes no row gets an INFO row saying so.

## Things to know

- The checks assume an Ubuntu droplet with ufw, Tailscale, Docker and the DigitalOcean firewall. On other servers expect FAIL or WARN for missing Tailscale or ufw; remove or adapt those checks.
- `NOPASSWD` in `/etc/sudoers.d/90-cloud-init-users` is INFO (normal on cloud images). Any other `NOPASSWD` rule is WARN.
- CPU "vulnerable" lines are reported as WARN; a VM cannot fix them.
- A clean result does not prove the server is clean. A root-level attacker can hide from these checks.
- Tested here as a normal user and against a sandbox install path. The full run as root and the live email were run on the first server only by the owner.

## License

MIT. See [LICENSE](LICENSE).
