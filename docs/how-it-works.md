# How the Linux Hardening & Security Audit Tool Works

This guide explains the architecture, design decisions, and every security check in plain language so you can understand and walk through any file confidently.

---

## 1. Architecture Overview

The tool follows a modular design:

- **`audit.sh`** (Main Orchestrator):
  - Parses command-line flags (`-o/--output`, `--no-color`, `-h/--help`, `-v/--version`).
  - Checks whether terminal colors should be enabled (`[ -t 1 ]` detects whether stdout is an interactive terminal vs. a CI log or redirected pipe).
  - Detects the Linux distribution family (`/etc/os-release`) to handle differences between **Debian/Ubuntu** and **CentOS/RHEL/Rocky/Alma**.
  - Checks whether it is running as `root` (`EUID == 0`) and prints a clear warning listing which checks need `sudo`.
  - Creates a timestamped plain-text report in `reports/audit-report-YYYYMMDD-HHMMSS.txt`.
  - Sources all six modules in `checks/` and runs their check functions.
  - Calculates a weighted **Security Score** and always exits `0` once the audit completes (non-zero exit codes are reserved for fatal errors like missing modules or unwritable output paths).

- **`checks/*.sh`** (Independent Check Modules):
  - `checks/system.sh` — Host info, pending security updates, cron jobs, failed logins
  - `checks/users.sh` — UID 0, `/etc/shadow` checks, sudo/wheel, password policy
  - `checks/ssh.sh` — OpenSSH daemon hardening (`sshd_config` + `sshd_config.d`)
  - `checks/firewall.sh` — UFW, firewalld, nftables, or iptables status and policy
  - `checks/ports.sh` — Listening TCP/UDP sockets (`ss`/`netstat`) and running systemd services
  - `checks/permissions.sh` — `/etc/passwd`, `/etc/shadow`, `/tmp` sticky bit, world-writable files, SUID/SGID binaries

---

## 2. How Statuses & Security Score Work

Each check records one of four statuses:

| Status | Meaning | Weight in Score |
| :--- | :--- | :---: |
| `PASS` | Meets baseline security expectation | `1.0` |
| `WARN` | Suboptimal setting or cannot inspect completely without `sudo` | `0.5` |
| `FAIL` | Weak or risky configuration with an actionable remediation command | `0.0` |
| `N/A` | Tool, config file, or service is absent (for example, no `sshd_config` in a minimal container) | Excluded |

$$\text{Security Score (\%)} = \left\lfloor \frac{\text{PASS} \times 100 + \text{WARN} \times 50}{\text{PASS} + \text{WARN} + \text{FAIL}} \right\rfloor$$

Ratings:
- **80–100%**: Good
- **50–79%**: Moderate
- **0–49%**: Needs Attention

---

## 3. Detailed Explanation of Every Check

### `[1/6]` System, Updates, Cron & Auth Logs (`checks/system.sh`)
1. **System Information**: Collects `hostname`, OS `PRETTY_NAME`, kernel (`uname -r`), CPU architecture (`uname -m`), and `uptime` so every report clearly identifies which server was audited.
2. **Pending Security Updates**:
   - **Debian/Ubuntu**: Reads local package cache using `/usr/lib/update-notifier/apt-check` or `apt-get -s upgrade` (`-s` means *simulate only* — read-only and works offline).
   - **CentOS/RHEL**: Uses `dnf -C -q` or `yum -C -q` (`-C` means *cache-only* — never hits the network or modifies metadata).
   - **Why**: Unpatched services are one of the most common entry points on Linux servers.
3. **Cron Jobs**:
   - Inspects `/etc/crontab`, `/etc/cron.d`, `/etc/cron.hourly|daily|weekly|monthly`, and user crontabs (`/var/spool/cron/crontabs` on Debian, `/var/spool/cron` on RHEL).
   - Verifies cron paths are **not world-writable** (`-perm -0002`), because a world-writable cron script run by root grants instant root privilege escalation.
4. **Recent Failed Login Attempts**:
   - Searches `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (CentOS/RHEL), falling back to `/var/log/btmp` (`lastb`) or `journalctl`.
   - High counts (>= 20) trigger `FAIL` as a potential SSH brute-force indicator.

### `[2/6]` Users, Groups, Sudoers & Password Policy (`checks/users.sh`)
1. **UID 0 Accounts**: Scans `/etc/passwd` for UID `0`. Only `root` should ever have UID `0`. Any second UID `0` user acts as a hidden root backdoor.
2. **Empty Passwords & Locked Accounts**:
   - Reads `/etc/shadow` (when run as root) and checks if field 2 is empty (`""`).
   - Counts locked accounts (`!` or `*` prefix) vs. password-enabled accounts and prints **usernames only — never password hashes**.
3. **Sudo / Wheel Membership & `NOPASSWD`**:
   - Audits `sudo` (Debian/Ubuntu) and `wheel` (CentOS/RHEL) group members in `/etc/group`.
   - Checks `/etc/sudoers` and `/etc/sudoers.d/*` for `NOPASSWD` rules that allow privilege escalation without re-authentication.
4. **Password Policy (`PASS_MAX_DAYS` & `PASS_MIN_LEN`)**:
   - Checks `PASS_MAX_DAYS` in `/etc/login.defs` (recommends `<= 90` days; default `99999` disables aging).
   - Checks minimum password length from `/etc/security/pwquality.conf` (`minlen`, used by modern PAM on Debian/RHEL) and `PASS_MIN_LEN` in `/etc/login.defs` (recommends `>= 12`).

### `[3/6]` SSH Server Security (`checks/ssh.sh`)
- Reads `/etc/ssh/sshd_config` and follows `Include` directives (such as `/etc/ssh/sshd_config.d/*.conf`) top-to-bottom because OpenSSH uses **first-match-wins** outside `Match` blocks.
- Checks:
  - `sshd_config` permissions (`600` or `644` owned by root)
  - `PermitRootLogin` (recommends `no` instead of `yes` or `prohibit-password`)
  - `PasswordAuthentication` (recommends `no` to enforce SSH key authentication)
  - `Port` (flags default port `22` as `WARN` for defense-in-depth against automated scanners)
  - `PermitEmptyPasswords` (must never be `yes`)

### `[4/6]` Firewall Configuration (`checks/firewall.sh`)
- Detects the host's firewall manager automatically:
  - **UFW** (`ufw status verbose`) on Debian/Ubuntu — verifies `Status: active` and default `deny (incoming)` / `reject (incoming)`.
  - **firewalld** (`firewall-cmd`) on CentOS/RHEL — verifies service is `running` and checks default zone target isn't `ACCEPT`.
  - **nftables / iptables** fallback if neither UFW nor firewalld is installed.
- If run without `sudo`, falls back to checking readable static config files (`/etc/ufw/ufw.conf`) or systemd status and emits `WARN` rather than failing with a permission error.

### `[5/6]` Open Ports & Running Services (`checks/ports.sh`)
- Uses `ss -tulnp` (or `netstat -tulnp`) to list listening TCP/UDP ports and associated process names.
- Flags legacy cleartext ports (`21` FTP, `23` Telnet, `69` TFTP, `512–514` r-services) as `FAIL`.
- Warns if internal database/cache services (`3306`, `5432`, `6379`, `27017`, `11211`) are bound to all interfaces (`0.0.0.0` / `[::]`) rather than `127.0.0.1`.
- Checks running systemd units (when systemd is PID 1) to flag legacy/unneeded daemons like `avahi-daemon`, `cups`, `vsftpd`, or `rpcbind`.

### `[6/6]` File Permissions & SUID/SGID Audit (`checks/permissions.sh`)
- **`/etc/passwd`**: Verifies `root:root` ownership and `644` (or stricter) permissions so unprivileged users cannot tamper with UIDs or shells.
- **`/etc/shadow`**: Supports both distribution standards: `640 root:shadow` (Debian/Ubuntu) and `000`/`600 root:root` (CentOS/RHEL). Flags world-readable/writable modes.
- **`/tmp` Sticky Bit**: Ensures `/tmp` has mode `1777` so users cannot delete or rename each other's temporary files.
- **World-Writable Files**: Scans `/etc`, `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local`, `/opt`, and `/var/www` (skipping symlinks and virtual filesystems) for `-perm -0002` files.
- **SUID/SGID Binaries**: Scans system binary paths (`-perm -4000` or `-perm -2000`), separates expected OS baseline binaries (like `sudo`, `passwd`, `mount`) from non-baseline ones, and flags dangerous GTFOBins-style escalation binaries (such as `bash`, `python*`, `vim`, `find`, `awk`, `nmap`) as `FAIL`.
