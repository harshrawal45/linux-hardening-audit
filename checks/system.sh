#!/usr/bin/env bash
# ==============================================================================
# Module: checks/system.sh
# Purpose:
#   Checks host information, pending security updates (offline cache-based),
#   system/user cron jobs, and recent failed login attempts across Debian/Ubuntu
#   and CentOS/RHEL systems.
# ==============================================================================

# ------------------------------------------------------------------------------
# Collect basic host telemetry: hostname, OS, kernel, architecture, uptime.
# ------------------------------------------------------------------------------
check_system_info() {
    local host_name
    local kernel_ver
    local arch_name
    local uptime_str
    local os_pretty

    host_name="$(hostname 2>/dev/null || uname -n 2>/dev/null || printf 'unknown')"
    kernel_ver="$(uname -r 2>/dev/null || printf 'unknown')"
    arch_name="$(uname -m 2>/dev/null || printf 'unknown')"
    os_pretty="$(get_os_pretty)"

    if uptime -p >/dev/null 2>&1; then
        uptime_str="$(uptime -p 2>/dev/null)"
    else
        uptime_str="$(uptime 2>/dev/null | sed 's/^ *//' || printf 'unknown')"
    fi

    record_pass "System information collected (${host_name} / ${os_pretty})"
    print_detail "Hostname     : ${host_name}"
    print_detail "OS           : ${os_pretty}"
    print_detail "Kernel       : ${kernel_ver} (${arch_name})"
    print_detail "Uptime       : ${uptime_str}"
}

# ------------------------------------------------------------------------------
# Check pending updates and security updates without network access or writes.
# Uses local package metadata only (apt-check / apt-get -s or dnf/yum -C).
# ------------------------------------------------------------------------------
check_pending_updates() {
    local total_updates=0
    local sec_updates=0

    if command_exists apt-get; then
        local apt_checked=0
        # Ubuntu's update-notifier helper parses local apt cache without root.
        if [[ -x /usr/lib/update-notifier/apt-check ]]; then
            local apt_check_out
            apt_check_out="$(/usr/lib/update-notifier/apt-check 2>&1 || true)"
            if [[ "$apt_check_out" =~ ^([0-9]+)\;([0-9]+)$ ]]; then
                total_updates="${BASH_REMATCH[1]}"
                sec_updates="${BASH_REMATCH[2]}"
                apt_checked=1
            fi
        fi

        # Fallback to apt-get -s (simulate only, never modifies system state).
        if [[ "$apt_checked" -eq 0 ]]; then
            local sim_out
            sim_out="$(LC_ALL=C apt-get -s upgrade 2>/dev/null || true)"
            if [[ -n "$sim_out" ]]; then
                total_updates="$(printf '%s\n' "$sim_out" | awk '/^Inst /{c++} END{print c+0}')"
                sec_updates="$(printf '%s\n' "$sim_out" | awk 'BEGIN{IGNORECASE=1} /^Inst / && /security/{c++} END{print c+0}')"
            fi
        fi

        if [[ "$sec_updates" -gt 0 ]]; then
            record_fail "${sec_updates} pending security update(s) in local apt cache (${total_updates} total pending)" \
                "Refresh metadata and patch: sudo apt-get update && sudo apt-get upgrade"
        elif [[ "$total_updates" -gt 0 ]]; then
            record_warn "${total_updates} non-security update(s) pending in local apt cache (0 security updates)" \
                "Review and install updates: sudo apt-get update && sudo apt-get upgrade"
        else
            record_pass "0 pending security updates found in local apt cache"
        fi
        print_detail "Note: Offline read-only check using existing apt cache (apt-get update was not run)."

    elif command_exists dnf || command_exists yum; then
        local pkg_mgr="yum"
        local sec_out=""
        local check_out=""
        local check_rc=0

        if command_exists dnf; then
            pkg_mgr="dnf"
        fi

        # -C (--cacheonly) forces offline read-only inspection of cached repo data.
        sec_out="$(LC_ALL=C "$pkg_mgr" -C -q updateinfo list --security 2>/dev/null || true)"
        if [[ -n "$sec_out" ]]; then
            sec_updates="$(printf '%s\n' "$sec_out" | awk 'NF>0 && $1 !~ /^Last/ {c++} END{print c+0}')"
        fi

        check_out="$(LC_ALL=C "$pkg_mgr" -C -q check-update 2>/dev/null)"
        check_rc=$?

        # dnf/yum check-update exits 100 when updates exist, 0 when up-to-date, 1 on error.
        if [[ "$check_rc" -eq 100 ]]; then
            total_updates="$(printf '%s\n' "$check_out" | awk 'NF>=3 && $1 !~ /^(Obsoleting|Security)/ {c++} END{print c+0}')"
        elif [[ "$check_rc" -ne 0 && "$sec_updates" -eq 0 ]]; then
            record_warn "Offline ${pkg_mgr} cache unavailable or incomplete; cannot determine pending updates" \
                "Run 'sudo ${pkg_mgr} makecache && sudo ${pkg_mgr} check-update --security'"
            return
        fi

        if [[ "$sec_updates" -gt 0 ]]; then
            record_fail "${sec_updates} pending security update(s) found via ${pkg_mgr} cache (${total_updates} total)" \
                "Patch security advisories: sudo ${pkg_mgr} upgrade --security"
        elif [[ "$total_updates" -gt 0 ]]; then
            record_warn "${total_updates} pending package update(s) found via ${pkg_mgr} cache" \
                "Review updates with: sudo ${pkg_mgr} check-update"
        else
            record_pass "0 pending updates found in local ${pkg_mgr} cache"
        fi
        print_detail "Note: Offline read-only check using existing ${pkg_mgr} metadata cache (-C)."
    else
        record_na "No supported package manager (apt-get, dnf, yum) found for update check"
    fi
}

# ------------------------------------------------------------------------------
# Inspect system cron files/directories and user crontabs safely.
# Also verifies cron paths are not world-writable (privilege escalation vector).
# ------------------------------------------------------------------------------
check_cron_jobs() {
    local cron_paths=(
        "/etc/crontab"
        "/etc/cron.d"
        "/etc/cron.hourly"
        "/etc/cron.daily"
        "/etc/cron.weekly"
        "/etc/cron.monthly"
    )
    local existing_paths=()
    local world_writable=0
    local sys_crontab_jobs=0
    local cron_dir_entries=0
    local user_crons=0
    local unreadable_spool=0
    local path

    for path in "${cron_paths[@]}"; do
        if [[ -e "$path" ]]; then
            existing_paths+=("$path")
        fi
    done

    if [[ "${#existing_paths[@]}" -eq 0 && ! -d /var/spool/cron ]]; then
        record_na "No cron directories or /etc/crontab found on this system"
        return
    fi

    # Flag any world-writable cron files or directories.
    for path in "${existing_paths[@]}"; do
        local ww_found
        ww_found="$(find "$path" -perm -0002 2>/dev/null | head -n 5 || true)"
        if [[ -n "$ww_found" ]]; then
            world_writable=1
            print_detail "World-writable cron path: ${ww_found}"
        fi
    done

    if [[ -r /etc/crontab ]]; then
        sys_crontab_jobs="$(awk '!/^[[:space:]]*(#|$)/ && /^[[:space:]]*([0-9*,\/-]+|@)/ {c++} END{print c+0}' /etc/crontab)"
    fi

    local dir_item
    for dir_item in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
        if [[ -d "$dir_item" && -r "$dir_item" ]]; then
            local count_here
            count_here="$(find "$dir_item" -maxdepth 1 -type f ! -name '.placeholder' 2>/dev/null | wc -l | tr -d ' ')"
            cron_dir_entries=$((cron_dir_entries + count_here))
        fi
    done

    # Check user cron spool path (Debian: /var/spool/cron/crontabs, RHEL: /var/spool/cron).
    local spool_dir=""
    if [[ -d /var/spool/cron/crontabs ]]; then
        spool_dir="/var/spool/cron/crontabs"
    elif [[ -d /var/spool/cron ]]; then
        spool_dir="/var/spool/cron"
    fi

    if [[ -n "$spool_dir" ]]; then
        if [[ -r "$spool_dir" ]]; then
            local spool_files
            spool_files="$(find "$spool_dir" -maxdepth 1 -type f 2>/dev/null || true)"
            if [[ -n "$spool_files" ]]; then
                user_crons="$(printf '%s\n' "$spool_files" | wc -l | tr -d ' ')"
                local cron_users
                cron_users="$(printf '%s\n' "$spool_files" | xargs -r -n 1 basename 2>/dev/null | paste -sd ', ' - || true)"
                print_detail "Users with crontabs in ${spool_dir}: ${cron_users}"
            fi
        else
            unreadable_spool=1
        fi
    fi

    if [[ "$world_writable" -eq 1 ]]; then
        record_fail "World-writable cron file or directory detected (privilege escalation risk)" \
            "Restrict permissions immediately: sudo chmod o-w on affected cron files/directories"
    elif [[ "$unreadable_spool" -eq 1 ]]; then
        record_warn "System cron permissions are safe (${sys_crontab_jobs} /etc/crontab jobs, ${cron_dir_entries} cron.* files), but ${spool_dir} requires root to audit user crontabs" \
            "Re-run with sudo to inspect user crontabs in ${spool_dir}"
    else
        record_pass "Cron configuration reviewed (${sys_crontab_jobs} /etc/crontab jobs, ${cron_dir_entries} cron.* files, ${user_crons} user crontab(s))"
    fi
}

# ------------------------------------------------------------------------------
# Summarize recent failed authentication attempts without exposing secrets.
# Handles /var/log/auth.log (Debian), /var/log/secure (RHEL), and /var/log/btmp.
# ------------------------------------------------------------------------------
check_failed_logins() {
    local auth_log=""
    local failed_count=0

    if [[ -e /var/log/auth.log ]]; then
        auth_log="/var/log/auth.log"
    elif [[ -e /var/log/secure ]]; then
        auth_log="/var/log/secure"
    fi

    if [[ -n "$auth_log" ]]; then
        if [[ -r "$auth_log" ]]; then
            failed_count="$(awk 'BEGIN{IGNORECASE=1} /Failed password|authentication failure|Invalid user|Failed publickey/ {c++} END{print c+0}' "$auth_log")"
            if [[ "$failed_count" -ge 20 ]]; then
                record_fail "${failed_count} failed login attempt(s) found in ${auth_log}" \
                    "Review ${auth_log}, enable Fail2ban, and restrict SSH access by key/IP"
            elif [[ "$failed_count" -gt 0 ]]; then
                record_warn "${failed_count} failed login attempt(s) found in ${auth_log}" \
                    "Verify source IPs in ${auth_log} and consider Fail2ban if external brute-forcing occurs"
            else
                record_pass "0 failed login attempts found in ${auth_log}"
            fi

            if [[ "$failed_count" -gt 0 ]]; then
                local sample_lines
                sample_lines="$(awk 'BEGIN{IGNORECASE=1} /Failed password|authentication failure|Invalid user|Failed publickey/' "$auth_log" | tail -n 3 || true)"
                while IFS= read -r line; do
                    if [[ -n "$line" ]]; then
                        print_detail "Sample: ${line}"
                    fi
                done <<< "$sample_lines"
            fi
            return
        else
            record_warn "Auth log ${auth_log} exists but requires root/adm privileges to read" \
                "Re-run with sudo to audit failed login attempts"
            return
        fi
    fi

    # Fallback: check /var/log/btmp via lastb or systemd journal if auth log is absent.
    if [[ -e /var/log/btmp ]]; then
        if [[ -r /var/log/btmp ]] && command_exists lastb; then
            local btmp_out
            btmp_out="$(lastb -n 50 2>/dev/null || true)"
            failed_count="$(printf '%s\n' "$btmp_out" | awk 'NF>0 && $0 !~ /^btmp begins/ {c++} END{print c+0}')"
            if [[ "$failed_count" -ge 20 ]]; then
                record_fail "${failed_count} recent failed login(s) recorded in /var/log/btmp" \
                    "Investigate with 'sudo lastb' and configure Fail2ban/firewall rules"
            elif [[ "$failed_count" -gt 0 ]]; then
                record_warn "${failed_count} recent failed login(s) recorded in /var/log/btmp" \
                    "Review entries with 'sudo lastb'"
            else
                record_pass "0 failed login attempts recorded in /var/log/btmp"
            fi
        else
            record_warn "/var/log/btmp exists but requires root privileges to read failed logins" \
                "Re-run with sudo to inspect failed login history"
        fi
        return
    fi

    if command_exists journalctl && [[ -d /run/systemd/system ]]; then
        local j_out
        j_out="$(LC_ALL=C journalctl -q -n 200 --no-pager -u ssh -u sshd 2>/dev/null || true)"
        if [[ -n "$j_out" ]]; then
            failed_count="$(printf '%s\n' "$j_out" | awk 'BEGIN{IGNORECASE=1} /Failed password|authentication failure|Invalid user/ {c++} END{print c+0}')"
            if [[ "$failed_count" -gt 0 ]]; then
                record_warn "${failed_count} failed SSH login event(s) in recent systemd journal entries" \
                    "Inspect full logs with: sudo journalctl -u ssh -u sshd"
            else
                record_pass "0 failed SSH login events found in recent systemd journal entries"
            fi
            return
        fi
    fi

    record_na "No readable auth log (/var/log/auth.log, /var/log/secure, /var/log/btmp) found"
}

run_system_checks() {
    print_section "[1/6] System Information, Updates, Cron & Auth Logs"
    check_system_info
    check_pending_updates
    check_cron_jobs
    check_failed_logins
}
