#!/usr/bin/env bash
# ==============================================================================
# Module: checks/permissions.sh
# Purpose:
#   Checks critical authentication file permissions (/etc/passwd, /etc/shadow),
#   sticky bit on /tmp, world-writable files in system/app directories, and
#   SUID/SGID binaries (flagging known high-risk privilege escalation binaries).
# ==============================================================================

check_critical_files() {
    # 1. /etc/passwd permissions & ownership
    if [[ -e /etc/passwd ]]; then
        local pw_mode
        local pw_owner
        pw_mode="$(stat -c '%a' /etc/passwd 2>/dev/null || printf 'unknown')"
        pw_owner="$(stat -c '%U:%G' /etc/passwd 2>/dev/null || printf 'unknown')"

        if [[ "$pw_owner" == "root:root" && ( "$pw_mode" == "644" || "$pw_mode" == "444" || "$pw_mode" == "640" || "$pw_mode" == "600" ) ]]; then
            record_pass "/etc/passwd permissions (${pw_mode}) and ownership (${pw_owner}) are secure"
        else
            record_fail "/etc/passwd has unsafe permissions (${pw_mode}) or ownership (${pw_owner})" \
                "Restore secure attributes: sudo chown root:root /etc/passwd && sudo chmod 644 /etc/passwd"
        fi
    else
        record_warn "/etc/passwd not found" "Verify system account database integrity"
    fi

    # 2. /etc/shadow permissions & ownership
    # Note: Debian/Ubuntu normally uses 640 root:shadow; CentOS/RHEL uses 000 or 600 root:root.
    if [[ -e /etc/shadow ]]; then
        local sh_mode
        local sh_owner
        sh_mode="$(stat -c '%a' /etc/shadow 2>/dev/null || printf 'unknown')"
        sh_owner="$(stat -c '%U:%G' /etc/shadow 2>/dev/null || printf 'unknown')"

        local valid_owner=0
        if [[ "$sh_owner" == "root:root" || "$sh_owner" == "root:shadow" ]]; then
            valid_owner=1
        fi

        local valid_mode=0
        case "$sh_mode" in
            0|000|400|600|640|440)
                valid_mode=1
                ;;
        esac

        if [[ "$valid_owner" -eq 1 && "$valid_mode" -eq 1 ]]; then
            record_pass "/etc/shadow permissions (${sh_mode}) and ownership (${sh_owner}) are properly restricted"
        else
            record_fail "/etc/shadow has unsafe permissions (${sh_mode}) or ownership (${sh_owner})" \
                "Restrict access: sudo chmod 640 /etc/shadow (root:shadow on Debian, or 000/600 root:root on RHEL)"
        fi
    else
        record_warn "/etc/shadow not found" "Verify shadow password suite is enabled (pwconv)"
    fi

    # 3. /tmp sticky bit check
    if [[ -d /tmp ]]; then
        local tmp_mode
        tmp_mode="$(stat -c '%a' /tmp 2>/dev/null || printf 'unknown')"
        if [[ "$tmp_mode" =~ ^1[0-7]{3}$ ]]; then
            record_pass "/tmp sticky bit is enabled (mode ${tmp_mode})"
        else
            record_fail "/tmp is missing the sticky bit (current mode: ${tmp_mode}, expected 1777)" \
                "Restore sticky bit: sudo chmod 1777 /tmp"
        fi
    fi
}

# ------------------------------------------------------------------------------
# Scan critical system/application directories for world-writable files.
# Avoids /proc, /sys, /dev, /tmp and skips symlinked dirs to prevent duplicate scans.
# ------------------------------------------------------------------------------
check_world_writable_files() {
    local candidate_dirs=(
        "/etc"
        "/bin"
        "/sbin"
        "/usr/bin"
        "/usr/sbin"
        "/usr/local"
        "/opt"
        "/var/www"
    )
    local scan_dirs=()
    local d

    for d in "${candidate_dirs[@]}"; do
        if [[ -d "$d" && ! -L "$d" ]]; then
            scan_dirs+=("$d")
        fi
    done

    if [[ "${#scan_dirs[@]}" -eq 0 ]]; then
        record_na "No target system directories available to scan for world-writable files"
        return
    fi

    local ww_files
    ww_files="$(find "${scan_dirs[@]}" -xdev -type f -perm -0002 2>/dev/null || true)"

    if [[ -z "$ww_files" ]]; then
        record_pass "0 world-writable files found in scanned system directories"
        print_detail "Scanned: ${scan_dirs[*]}"
    else
        local ww_count
        ww_count="$(printf '%s\n' "$ww_files" | wc -l | tr -d ' ')"
        record_fail "${ww_count} world-writable file(s) found in critical directories" \
            "Inspect listed paths and remove world write permission: sudo chmod o-w <file>"
        local f
        while IFS= read -r f; do
            print_detail "World-writable: ${f}"
        done <<< "$(printf '%s\n' "$ww_files" | head -n 15)"
        if [[ "$ww_count" -gt 15 ]]; then
            print_detail "... (${ww_count} total; showing first 15)"
        fi
    fi
}

# ------------------------------------------------------------------------------
# Audit SUID/SGID binaries in standard binary paths and flag high-risk utilities.
# ------------------------------------------------------------------------------
check_suid_sgid_binaries() {
    local bin_candidates=(
        "/bin"
        "/sbin"
        "/usr/bin"
        "/usr/sbin"
        "/usr/local/bin"
        "/usr/local/sbin"
    )
    local scan_dirs=()
    local d

    for d in "${bin_candidates[@]}"; do
        if [[ -d "$d" && ! -L "$d" ]]; then
            scan_dirs+=("$d")
        fi
    done

    if [[ "${#scan_dirs[@]}" -eq 0 ]]; then
        record_na "No standard binary directories found to scan for SUID/SGID binaries"
        return
    fi

    local found_bins
    found_bins="$(find "${scan_dirs[@]}" -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | sort || true)"

    if [[ -z "$found_bins" ]]; then
        record_pass "0 SUID/SGID binaries found in ${scan_dirs[*]}"
        return
    fi

    local total_suid
    total_suid="$(printf '%s\n' "$found_bins" | wc -l | tr -d ' ')"

    local high_risk=""
    local non_baseline=""
    local non_baseline_count=0
    local bin_path
    local bin_name

    while IFS= read -r bin_path; do
        bin_name="$(basename "$bin_path")"

        # Flag classic shell/interpreter/editor binaries that enable trivial privesc if SUID/SGID
        case "$bin_name" in
            bash|dash|sh|zsh|python|python2*|python3*|perl|ruby|php|vim|vi|nano|less|more|find|awk|gawk|nawk|sed|tar|cp|mv|dd|nmap|nc|ncat|socat|curl|wget|gcc|gdb|env|strace|ltrace|tcpdump)
                high_risk="${high_risk:+${high_risk}, }${bin_path}"
                continue
                ;;
        esac

        # Common standard Linux OS utilities expected to carry SUID/SGID
        case "$bin_name" in
            sudo|su|passwd|chfn|chsh|gpasswd|newgrp|mount|umount|fusermount|fusermount3|pkexec|ssh-agent|ssh-keysign|unix_chkpwd|chage|expiry|wall|write|bsd-write|crontab|at|ksu|pam_timestamp_check|dbus-daemon-launch-helper|polkit-agent-helper-1|ping|ping6|plocate|mlocate|locate|dotlockfile|lockfile|mail-lock|utempter|screen|tmux|postdrop|postqueue|mount.nfs|mount.cifs|chkpwd|ssh-helper|newuidmap|newgidmap)
                ;;
            *)
                non_baseline_count=$((non_baseline_count + 1))
                non_baseline="${non_baseline:+${non_baseline}, }${bin_path}"
                ;;
        esac
    done <<< "$found_bins"

    if [[ -n "$high_risk" ]]; then
        record_fail "High-risk SUID/SGID binary detected: ${high_risk}" \
            "Remove SUID/SGID bit immediately unless strictly required: sudo chmod u-s,g-s <binary>"
    elif [[ "$non_baseline_count" -gt 0 ]]; then
        record_warn "${total_suid} SUID/SGID binary(s) found (${non_baseline_count} outside standard OS baseline)" \
            "Review non-baseline binaries and strip unnecessary privileges: sudo chmod u-s,g-s <binary>"
        print_detail "Non-baseline: ${non_baseline}"
    else
        record_pass "${total_suid} standard OS baseline SUID/SGID binary(s) found (0 high-risk binaries)"
    fi

    print_detail "Discovered SUID/SGID binaries (showing up to 20 of ${total_suid}):"
    while IFS= read -r bin_path; do
        print_detail "  ${bin_path}"
    done <<< "$(printf '%s\n' "$found_bins" | head -n 20)"
}

run_permissions_checks() {
    print_section "[6/6] File Permissions & SUID/SGID Audit"
    check_critical_files
    check_world_writable_files
    check_suid_sgid_binaries
}
