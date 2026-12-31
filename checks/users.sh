#!/usr/bin/env bash
# ==============================================================================
# Module: checks/users.sh
# Purpose:
#   Audits user accounts, UID 0 accounts, empty-password accounts, locked
#   accounts, interactive login shells, sudo/wheel membership, and password
#   policy (PASS_MAX_DAYS, PASS_MIN_LEN, and pam_pwquality minlen).
#   Security rule: Never read or print actual password hashes from /etc/shadow.
# ==============================================================================

# ------------------------------------------------------------------------------
# Verify that 'root' is the sole account with UID 0 in /etc/passwd.
# ------------------------------------------------------------------------------
check_uid_zero_accounts() {
    if [[ ! -r /etc/passwd ]]; then
        record_warn "Cannot read /etc/passwd to check UID 0 accounts" "Verify /etc/passwd exists and is readable (mode 644)"
        return
    fi

    local uid0_users
    uid0_users="$(awk -F: '$3 == 0 {print $1}' /etc/passwd | paste -sd ', ' -)"

    if [[ "$uid0_users" == "root" ]]; then
        record_pass "Only 'root' has UID 0 in /etc/passwd"
    elif [[ -z "$uid0_users" ]]; then
        record_warn "No UID 0 account found in /etc/passwd" "Verify /etc/passwd integrity"
    else
        record_fail "Non-root UID 0 account(s) detected: ${uid0_users}" \
            "Remove or assign a non-zero UID to unauthorized accounts immediately"
    fi
}

# ------------------------------------------------------------------------------
# Check /etc/shadow for empty password fields and inspect locked account state.
# Never prints field $2 (password hashes) under any circumstances.
# ------------------------------------------------------------------------------
check_shadow_accounts() {
    local shell_users=""
    local shell_count=0

    if [[ -r /etc/passwd ]]; then
        shell_users="$(awk -F: '($7 !~ /(nologin|false|sync|halt|shutdown)$/) && $7 != "" {print $1}' /etc/passwd | paste -sd ', ' -)"
        shell_count="$(awk -F: '($7 !~ /(nologin|false|sync|halt|shutdown)$/) && $7 != "" {c++} END{print c+0}' /etc/passwd)"
    fi

    if [[ ! -r /etc/shadow ]]; then
        record_warn "Cannot read /etc/shadow without root privileges (skipping empty-password & lock audit)" \
            "Re-run with sudo to verify no accounts have empty passwords"
        if [[ -n "$shell_users" ]]; then
            print_detail "Interactive shell accounts (${shell_count}): ${shell_users}"
        fi
        return
    fi

    local empty_pw_users
    empty_pw_users="$(awk -F: '($2 == "") {print $1}' /etc/shadow | paste -sd ', ' -)"

    if [[ -z "$empty_pw_users" ]]; then
        record_pass "No accounts with empty passwords found in /etc/shadow"
    else
        record_fail "Accounts with empty passwords found: ${empty_pw_users}" \
            "Set a strong password or lock each account: sudo passwd -l <username>"
    fi

    local locked_count
    local unlocked_count
    local unlocked_users
    local root_state="unknown"

    locked_count="$(awk -F: '($2 ~ /^(!|\*)/) {c++} END{print c+0}' /etc/shadow)"
    unlocked_count="$(awk -F: '($2 !~ /^(!|\*)/ && $2 != "") {c++} END{print c+0}' /etc/shadow)"
    unlocked_users="$(awk -F: '($2 !~ /^(!|\*)/ && $2 != "") {print $1}' /etc/shadow | paste -sd ', ' -)"
    root_state="$(awk -F: '$1 == "root" { if ($2 ~ /^(!|\*)/) print "locked"; else if ($2 == "") print "EMPTY"; else print "password-enabled"; }' /etc/shadow)"

    record_pass "Locked vs active account check complete (${locked_count} locked, ${unlocked_count} password-enabled)"
    print_detail "Root password state : ${root_state}"
    if [[ -n "$unlocked_users" ]]; then
        print_detail "Password-enabled accounts : ${unlocked_users}"
    fi
    if [[ -n "$shell_users" ]]; then
        print_detail "Interactive shell accounts (${shell_count}) : ${shell_users}"
    fi
}

# ------------------------------------------------------------------------------
# Audit sudo / wheel privileged group members and NOPASSWD sudoers rules.
# ------------------------------------------------------------------------------
check_sudo_privileges() {
    local found_group=0
    local grp

    for grp in sudo wheel; do
        if [[ -r /etc/group ]]; then
            local members
            members="$(awk -F: -v g="$grp" '$1 == g {print $4}' /etc/group)"
            if grep -q "^${grp}:" /etc/group 2>/dev/null; then
                found_group=1
                if [[ -n "$members" ]]; then
                    record_pass "Privileged group '${grp}' members audited: ${members}"
                else
                    record_pass "Privileged group '${grp}' exists with no secondary members"
                fi
            fi
        fi
    done

    if [[ "$found_group" -eq 0 ]]; then
        record_na "Neither 'sudo' nor 'wheel' group found in /etc/group"
    fi

    # Check /etc/sudoers and readable drop-in files in /etc/sudoers.d for NOPASSWD.
    if [[ -r /etc/sudoers ]]; then
        local sudoers_files=("/etc/sudoers")
        local dropin
        if [[ -d /etc/sudoers.d && -r /etc/sudoers.d ]]; then
            while IFS= read -r dropin; do
                if [[ -r "$dropin" ]]; then
                    sudoers_files+=("$dropin")
                fi
            done < <(find /etc/sudoers.d -maxdepth 1 -type f 2>/dev/null | sort || true)
        fi
        local nopasswd_hits=""
        nopasswd_hits="$(grep -HnE '^[[:space:]]*[^#].*NOPASSWD' "${sudoers_files[@]}" 2>/dev/null || true)"
        if [[ -n "$nopasswd_hits" ]]; then
            local hit_count
            hit_count="$(printf '%s\n' "$nopasswd_hits" | wc -l | tr -d ' ')"
            record_warn "${hit_count} NOPASSWD sudoers rule(s) detected" \
                "Require password authentication for sudo where possible (remove NOPASSWD in sudoers)"
            local line
            while IFS= read -r line; do
                print_detail "Rule: ${line}"
            done <<< "$(printf '%s\n' "$nopasswd_hits" | head -n 5)"
        else
            record_pass "No NOPASSWD rules found in /etc/sudoers or /etc/sudoers.d"
        fi
    else
        record_warn "Cannot read /etc/sudoers without root privileges (skipping NOPASSWD audit)" \
            "Re-run with sudo to inspect /etc/sudoers and /etc/sudoers.d"
    fi
}

# ------------------------------------------------------------------------------
# Check password aging and minimum length policy in /etc/login.defs and PAM.
# ------------------------------------------------------------------------------
check_password_policy() {
    if [[ ! -r /etc/login.defs ]]; then
        record_warn "Cannot read /etc/login.defs to check PASS_MAX_DAYS and PASS_MIN_LEN" \
            "Verify /etc/login.defs permissions and re-run"
        return
    fi

    local max_days
    local min_len
    local pam_minlen=""

    max_days="$(awk '/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+/ {val=$2} END{print val}' /etc/login.defs)"
    min_len="$(awk '/^[[:space:]]*PASS_MIN_LEN[[:space:]]+/ {val=$2} END{print val}' /etc/login.defs)"

    # Check modern pam_pwquality configuration used by both Debian and RHEL.
    if [[ -r /etc/security/pwquality.conf ]]; then
        pam_minlen="$(awk -F= '/^[[:space:]]*minlen[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); val=$2} END{print val}' /etc/security/pwquality.conf)"
    fi

    # Evaluate PASS_MAX_DAYS
    if [[ -z "$max_days" || ! "$max_days" =~ ^[0-9]+$ ]]; then
        record_warn "PASS_MAX_DAYS is not configured in /etc/login.defs" \
            "Set 'PASS_MAX_DAYS 90' in /etc/login.defs"
    elif [[ "$max_days" -gt 0 && "$max_days" -le 90 ]]; then
        record_pass "PASS_MAX_DAYS is ${max_days} days (<= 90 days recommended)"
    elif [[ "$max_days" -le 365 && "$max_days" -gt 90 ]]; then
        record_warn "PASS_MAX_DAYS is ${max_days} days (recommended <= 90 days)" \
            "Set 'PASS_MAX_DAYS 90' in /etc/login.defs"
    else
        record_fail "PASS_MAX_DAYS is ${max_days} (password expiration effectively disabled)" \
            "Set 'PASS_MAX_DAYS 90' in /etc/login.defs for regular password rotation"
    fi

    # Evaluate minimum password length (prefer pam_pwquality minlen if set, else PASS_MIN_LEN)
    local effective_len=""
    local source_note=""
    if [[ -n "$pam_minlen" && "$pam_minlen" =~ ^[0-9]+$ ]]; then
        effective_len="$pam_minlen"
        source_note="pwquality.conf minlen=${pam_minlen}, login.defs PASS_MIN_LEN=${min_len:-unset}"
    elif [[ -n "$min_len" && "$min_len" =~ ^[0-9]+$ ]]; then
        effective_len="$min_len"
        source_note="login.defs PASS_MIN_LEN=${min_len} (pwquality.conf minlen not set)"
    fi

    if [[ -z "$effective_len" ]]; then
        record_warn "Minimum password length (PASS_MIN_LEN / pwquality minlen) is not set" \
            "Configure minlen = 12 in /etc/security/pwquality.conf and PASS_MIN_LEN 12 in /etc/login.defs"
    elif [[ "$effective_len" -ge 12 ]]; then
        record_pass "Minimum password length is ${effective_len} (>= 12 recommended)"
        print_detail "Source: ${source_note}"
    elif [[ "$effective_len" -ge 8 ]]; then
        record_warn "Minimum password length is ${effective_len} (recommended >= 12)" \
            "Increase minlen = 12 in /etc/security/pwquality.conf and PASS_MIN_LEN 12 in /etc/login.defs"
        print_detail "Source: ${source_note}"
    else
        record_fail "Minimum password length is ${effective_len} (below 8 characters)" \
            "Set minlen = 12 in /etc/security/pwquality.conf and PASS_MIN_LEN 12 in /etc/login.defs"
        print_detail "Source: ${source_note}"
    fi
}

run_users_checks() {
    print_section "[2/6] Users, Groups, Sudoers & Password Policy"
    check_uid_zero_accounts
    check_shadow_accounts
    check_sudo_privileges
    check_password_policy
}
