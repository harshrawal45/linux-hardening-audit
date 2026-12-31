# Linux Server Hardening & Security Audit Tool

[![Linux Security Audit CI](https://github.com/harshrawal45/linux-hardening-audit/actions/workflows/test.yml/badge.svg)](https://github.com/harshrawal45/linux-hardening-audit/actions/workflows/test.yml)

A modular, read-only Bash security auditing tool for **Debian/Ubuntu** and **CentOS/RHEL** servers. It inspects core OS, user, SSH, firewall, network, and filesystem hardening settings, assigns `PASS` / `WARN` / `FAIL` / `N/A` statuses with actionable remediation commands, calculates an overall security posture score, and saves a clean timestamped report.

---

## Overview

Hardening a Linux server manually across distributions involves remembering distro-specific file paths (`sudo` vs. `wheel`, `ufw` vs. `firewalld`, `/var/log/auth.log` vs. `/var/log/secure`, `root:shadow` vs. `root:root`). This tool consolidates essential baseline security checks into one lightweight script that runs without internet access or external packages and never alters system configuration.

---

## Features

- **System & Patch Posture (`checks/system.sh`)**
  - Collects hostname, OS version/family, kernel, architecture, and uptime
  - Checks pending security updates offline using local cache (`apt-check` / `apt-get -s` on Debian/Ubuntu; `dnf -C` / `yum -C` on CentOS/RHEL)
  - Audits `/etc/crontab`, `/etc/cron.*`, and user cron spools (`/var/spool/cron*`) and flags world-writable cron paths
  - Summarizes recent failed login attempts from `/var/log/auth.log`, `/var/log/secure`, `/var/log/btmp`, or `journalctl`
- **Users, Sudo & Password Policy (`checks/users.sh`)**
  - Detects unauthorized UID `0` accounts in `/etc/passwd`
  - Checks `/etc/shadow` for empty-password accounts and summarizes locked vs. password-enabled accounts *(never prints password hashes)*
  - Audits `sudo` / `wheel` group membership and checks `/etc/sudoers` + `/etc/sudoers.d` for `NOPASSWD` rules
  - Evaluates `PASS_MAX_DAYS` and `PASS_MIN_LEN` (`/etc/login.defs` and `/etc/security/pwquality.conf`)
- **SSH Daemon Hardening (`checks/ssh.sh`)**
  - Parses `/etc/ssh/sshd_config` and `Include` drop-ins (`/etc/ssh/sshd_config.d/*.conf`) respecting first-match-wins precedence
  - Checks `PermitRootLogin`, `PasswordAuthentication`, `Port`, `PermitEmptyPasswords`, and `sshd_config` permissions
- **Firewall Inspection (`checks/firewall.sh`)**
  - Supports **UFW** (Debian/Ubuntu) and **firewalld** (CentOS/RHEL), plus **nftables** / **iptables** fallback
  - Verifies active state and default incoming policy (`deny`/`reject` vs. `allow`)
- **Open Ports & Running Services (`checks/ports.sh`)**
  - Lists listening TCP/UDP sockets with process names (`ss -tulnp` or `netstat -tulnp`)
  - Flags insecure cleartext ports (`21`, `23`, `69`, `512–514`) and publicly exposed databases (`3306`, `5432`, `6379`, `27017`, `11211`)
  - Audits active systemd services for legacy daemons (`avahi-daemon`, `cups`, `vsftpd`, `rpcbind`, etc.)
- **File Permissions & SUID/SGID (`checks/permissions.sh`)**
  - Validates `/etc/passwd` and `/etc/shadow` permissions across both Debian (`640 root:shadow`) and RHEL (`000`/`600 root:root`) conventions
  - Verifies `/tmp` sticky bit (`1777`)
  - Scans critical system directories for world-writable files
  - Audits SUID/SGID binaries and flags high-risk GTFOBins-style escalation binaries (`bash`, `python*`, `vim`, `find`, `awk`, `nmap`, etc.)
- **Clean Reporting & UX**
  - Color-coded terminal output (`PASS` green, `WARN` yellow, `FAIL` red) that auto-disables when piped or run in CI
  - Timestamped plain-text report saved to `reports/audit-report-YYYYMMDD-HHMMSS.txt`
  - Graceful fallback (`WARN` or `N/A`) when run without `sudo` or when a tool/config is absent

---

## Tools & Commands Used

- **Shell & Text Processing**: `bash`, `awk`, `grep`, `sed`, `cut`, `tr`, `sort`, `wc`
- **System & Security Utilities**: `stat`, `find`, `ss` / `netstat`, `uptime`, `uname`, `systemctl`, `lastb`
- **Firewall & Package Managers**: `ufw`, `firewall-cmd`, `nft`, `iptables`, `apt-get` / `apt-check`, `dnf` / `yum`
- **CI & Static Analysis**: GitHub Actions (`ubuntu-latest`), `bash -n`, `shellcheck`

---

## Prerequisites

- A Linux host (Debian, Ubuntu, CentOS, RHEL, Rocky Linux, or AlmaLinux)
- **Bash 4.0+** and standard GNU coreutils (pre-installed on supported distributions)
- **Optional (Recommended)**: `sudo` / `root` privileges for complete visibility into `/etc/shadow`, live firewall rules, `/etc/sudoers`, user crontabs, socket PIDs, and auth logs

---

## How to Run (Step by Step)

1. **Clone the repository onto your Linux server:**
   ```bash
   git clone https://github.com/harshrawal45/linux-hardening-audit.git
   cd linux-hardening-audit
   ```

2. **Make the entry script and check modules executable:**
   ```bash
   chmod +x audit.sh checks/*.sh
   ```

3. **Run a full security audit with `sudo` (recommended):**
   ```bash
   sudo ./audit.sh
   ```

   Or run as a regular user (non-root mode still runs safely and notes which checks need `sudo`):
   ```bash
   ./audit.sh
   ```

4. **Optional flags:**
   ```bash
   ./audit.sh -o /tmp/audit-reports   # Save report to a custom directory
   ./audit.sh --no-color              # Disable colored terminal output
   ./audit.sh --help                  # Show CLI usage options
   ```

5. **Read the generated report:**
   ```bash
   ls -lt reports/
   less reports/audit-report-*.txt
   ```

---

## Sample Output

Below is an excerpt from [reports/sample-report.txt](reports/sample-report.txt):

```text
[2/6] Users, Groups, Sudoers & Password Policy
----------------------------------------------------------------------
[PASS] Only 'root' has UID 0 in /etc/passwd
[PASS] No accounts with empty passwords found in /etc/shadow
[PASS] Privileged group 'sudo' members audited: deploy,opsadmin
[PASS] PASS_MAX_DAYS is 90 days (<= 90 days recommended)
[PASS] Minimum password length is 12 (>= 12 recommended)

[3/6] SSH Server Security
----------------------------------------------------------------------
[PASS] /etc/ssh/sshd_config permissions are secure (mode 600)
[PASS] SSH PermitRootLogin is disabled ('no')
[PASS] SSH PasswordAuthentication is disabled ('no')
[WARN] SSH Port is set to standard port 22
      Remediation: Consider changing SSH Port to reduce automated scan noise (defense-in-depth)

======================================================================
 Audit Summary
======================================================================
 PASS : 19
 WARN : 3
 FAIL : 0
 N/A  : 0
 Total Checks     : 22 (22 scored, 0 N/A)
 Security Score   : 93% (Good)
 Report Saved To  : ./reports/audit-report-20261231-120000.txt
======================================================================
```

---

## Testing

Since primary development takes place on Windows, automated Linux testing runs continuously via **GitHub Actions** ([.github/workflows/test.yml](.github/workflows/test.yml)) on `ubuntu-latest` for every push and pull request to `main`:

1. **Syntax Validation**: Runs `bash -n` on `audit.sh` and every module in `checks/*.sh`.
2. **Static Analysis**: Runs `shellcheck audit.sh checks/*.sh` when ShellCheck is available on the runner.
3. **Live Execution**: Runs `./audit.sh --help` and `./audit.sh` on the Ubuntu runner, verifying graceful handling of missing or unprivileged server components and an exit status of `0`.
4. **Report Verification & Artifact Upload**: Prints the full generated report into the CI log and uploads it as the `linux-security-audit-report` workflow artifact.

---

## Screenshots

Because testing runs on Ubuntu via GitHub Actions, screenshots can be added from the Actions tab after each workflow run:

- *GitHub Actions Workflow Summary & Logs* — showing `bash -n`, `shellcheck`, and live `./audit.sh` output on `ubuntu-latest`.
- *Downloaded Audit Report Artifact* — showing the generated plain-text `audit-report-*.txt` file from `linux-security-audit-report`.

---

## Project Structure

```text
linux-hardening-audit/
├── README.md
├── LICENSE
├── .gitignore
├── audit.sh
├── checks/
│   ├── system.sh
│   ├── users.sh
│   ├── ssh.sh
│   ├── firewall.sh
│   ├── ports.sh
│   └── permissions.sh
├── reports/
│   └── sample-report.txt
├── docs/
│   ├── how-it-works.md
│   └── interview-notes.md
└── .github/
    └── workflows/
        └── test.yml
```

---

## Documentation

- [How It Works](docs/how-it-works.md) — Simple explanation of every module, check, and the scoring formula
- [Interview Notes](docs/interview-notes.md) — 10 Linux & security interview Q&As based on this codebase

---

## What I Learned

- **Distro-agnostic Bash scripting**: Handling real differences between Debian/Ubuntu and CentOS/RHEL (`/etc/shadow` ownership, `sudo` vs. `wheel`, `ufw` vs. `firewalld`, `apt-get` vs. `dnf`, auth log locations) cleanly in one script.
- **Safe read-only auditing**: Avoiding global `set -e` pitfalls, checking file readability before reading `/etc/shadow` or `/var/log/auth.log`, and performing offline package update checks (`apt-get -s` / `dnf -C`).
- **Precedence & parsing edge cases**: Respecting OpenSSH's `Include` and first-match-wins configuration order, plus avoiding symlink double-counting when scanning `/bin` vs. `/usr/bin`.
- **CI/CD & ShellCheck discipline**: Writing clean, properly quoted Bash verified automatically with `bash -n`, `shellcheck`, and Ubuntu GitHub Actions runners.

---

## Security & Legal Note

- This tool performs **read-only checks only** and never alters system files, accounts, services, or firewall rules.
- It **never** reads or displays password hashes from `/etc/shadow`.
- **Authorization**: Run this script **only on systems you own or have explicit authorization to audit**.

---

## Future Improvements

- Map individual checks to **CIS Linux Benchmark** control IDs
- Add `--json` and `--html` report export options for dashboard integration
- Add optional checks for `auditd`, Fail2ban status, kernel `sysctl` hardening parameters (`ASLR`, `rp_filter`, `ip_forward`), and unattended upgrades
- Support multi-server remote execution over SSH with centralized summary aggregation
