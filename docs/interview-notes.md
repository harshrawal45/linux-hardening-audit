# Interview Preparation Notes — Linux Hardening & Security Audit Tool

Ten practical technical and security interview questions based directly on this project, with concise, accurate answers you can explain in your own words.

---

### 1. Why did you build this tool in Bash instead of Python or Go?
Servers—especially minimal Debian, Ubuntu, and RHEL/CentOS installations—do not always have Python packages or third-party runtimes installed, and installing dependencies during an incident or audit violates minimal-footprint principles. Bash plus core GNU utilities (`awk`, `grep`, `sed`, `stat`, `find`, `ss`) runs natively on virtually every Linux distribution out of the box with zero external dependencies and no internet access.

---

### 2. How do you ensure the audit tool is strictly read-only and safe to run on production servers?
The script never modifies `/etc` files, service states, firewall rules, or package databases. For example, when checking pending updates on Debian/Ubuntu it uses `apt-get -s upgrade` (`-s` = simulate) or `apt-check`, and on RHEL/CentOS it passes `-C` (`--cacheonly`) to `dnf`/`yum` so no network calls or metadata writes occur. It writes output only to a timestamped report file in the chosen output directory.

---

### 3. Why does `audit.sh` use `set -uo pipefail` instead of `set -euo pipefail`?
In an auditing script, many normal commands legitimately exit non-zero—for example, `grep` returns `1` when zero `NOPASSWD` rules are found, `ufw status` returns non-zero when inactive or unprivileged, and `dnf check-update` returns `100` when updates exist. Using global `set -e` would abruptly crash the audit mid-run instead of recording a `PASS`/`WARN`/`FAIL` finding and finishing the remaining checks. Instead, each command's exit status is handled explicitly.

---

### 4. What are the key differences between Debian/Ubuntu and CentOS/RHEL that your script handles?
The tool inspects `/etc/os-release` and probes available tools to adapt across both families:
- **Firewall**: `ufw` on Debian/Ubuntu vs. `firewalld` (`firewall-cmd`) on CentOS/RHEL.
- **Admin group**: `sudo` on Debian/Ubuntu vs. `wheel` on CentOS/RHEL.
- **Package manager**: `apt-get` / `apt-check` vs. `dnf` / `yum`.
- **`/etc/shadow` permissions**: `640` owned by `root:shadow` on Debian/Ubuntu vs. `000` or `600` owned by `root:root` on CentOS/RHEL.
- **Auth logs & user cron spools**: `/var/log/auth.log` and `/var/spool/cron/crontabs` on Debian/Ubuntu vs. `/var/log/secure` and `/var/spool/cron` on CentOS/RHEL.

---

### 5. Why is `/etc/shadow` normally `root:shadow` (mode `640`) on Ubuntu but `root:root` (mode `000`) on RHEL/CentOS?
On Debian/Ubuntu, helper binaries like `/usr/sbin/unix_chkpwd` carry the SGID `shadow` bit so PAM modules can verify a user's password without requiring full root privileges for screen lockers. On RHEL/CentOS, `/etc/shadow` defaults to `000` (or `600`) owned by `root:root` because the kernel allows `root` (`CAP_DAC_OVERRIDE`) to read/write it while completely blocking all non-root users. Checking both patterns prevents false positives on hardened RHEL systems.

---

### 6. How does your SSH parser handle `/etc/ssh/sshd_config.d/*.conf` and why does order matter?
OpenSSH applies **first-match-wins** semantics for global options (outside `Match` blocks). Modern Ubuntu and RHEL versions place `Include /etc/ssh/sshd_config.d/*.conf` at the top of `/etc/ssh/sshd_config`, meaning a setting in a drop-in file like `50-cloud-init.conf` overrides a later line in `/etc/ssh/sshd_config`. `checks/ssh.sh` reads `/etc/ssh/sshd_config` line by line, expands `Include` files immediately in place in sorted order, skips comments, and stops before `Match` blocks.

---

### 7. Why do you check for SUID/SGID binaries and world-writable files?
A **world-writable** file (`-perm -0002`) in a system or cron path allows any local user to overwrite scripts or configs executed by higher-privileged accounts. A **SUID** binary (`-perm -4000`) executes with the file owner's privileges (usually `root`). While standard OS binaries like `sudo` or `passwd` require SUID, accidentally leaving SUID on utilities like `bash`, `python`, `vim`, `find`, or `nmap` creates trivial local privilege escalation paths (as cataloged in GTFOBins).

---

### 8. How do you handle terminal colors so CI logs and saved report files stay readable?
In `init_colors()`, the script tests `[ -t 1 ]` (whether file descriptor 1, stdout, is attached to an interactive TTY) and checks `--no-color` / `NO_COLOR`. When running interactively in a terminal, ANSI codes highlight `PASS` (green), `WARN` (yellow), and `FAIL` (red). When stdout is piped or running in GitHub Actions, colors are automatically disabled—and the report file writer always strips/omits color sequences so saved `.txt` reports stay clean everywhere.

---

### 9. What happens if someone runs `./audit.sh` without `sudo`?
The script prints a clear notice at the top explaining which checks need elevated privileges (`/etc/shadow`, live `ufw`/`firewalld` queries, other users' socket process names in `ss -tulnp`, `/etc/sudoers`, user cron spools, and `/var/log/auth.log` or `/var/log/secure`). Those specific checks report `WARN` with a hint to re-run with `sudo`, while all world-readable checks (OS info, UID 0, `login.defs`, `sshd_config`, `/etc/passwd` & `/etc/shadow` permissions, SUID scan) still complete cleanly without crashing.

---

### 10. Why does `audit.sh` exit with code `0` even when security checks report `FAIL`, and how is it tested in CI?
A security audit tool's exit status indicates whether the **tool itself** ran successfully, not whether the target host passed every policy check—otherwise CI pipelines or monitoring wrappers would treat a vulnerable test runner as a broken script. `audit.sh` only returns non-zero on fatal runtime errors (missing module, bad CLI option, or unwritable report path). In `.github/workflows/test.yml`, every push runs `bash -n`, `shellcheck`, and `./audit.sh` on `ubuntu-latest`, prints the report, and uploads it as an artifact.
