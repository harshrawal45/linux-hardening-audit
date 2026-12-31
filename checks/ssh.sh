#!/usr/bin/env bash
# ==============================================================================
# Module: checks/ssh.sh
# Purpose:
#   Audits OpenSSH daemon configuration (/etc/ssh/sshd_config and readable
#   drop-in files in /etc/ssh/sshd_config.d/*.conf) for key directives:
#   PermitRootLogin, PasswordAuthentication, Port, PermitEmptyPasswords, and
#   file permissions. Handles missing sshd_config gracefully.
# ==============================================================================

# ------------------------------------------------------------------------------
# Lookup the effective value of an OpenSSH directive using first-match-wins
# semantics outside of conditional Match blocks, including sshd_config.d/*.conf.
# ------------------------------------------------------------------------------
get_sshd_directive() {
    local key="$1"
    local target_lc
    target_lc="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')"
    local main_cfg="/etc/ssh/sshd_config"
    local line
    local inc_pattern
    local inc_file

    # Scan main config top-to-bottom; expand Include directives immediately in
    # place so OpenSSH's first-match-wins precedence is respected accurately.
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%%#*}"
        line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        [[ -z "$line" ]] && continue

        # Stop before conditional Match blocks so global defaults are returned.
        if [[ "$line" =~ ^[Mm][Aa][Tt][Cc][Hh][[:space:]] ]]; then
            break
        fi

        if [[ "$line" =~ ^[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]+(.+)$ ]]; then
            inc_pattern="${BASH_REMATCH[1]}"
            if [[ "$inc_pattern" != /* ]]; then
                inc_pattern="/etc/ssh/${inc_pattern}"
            fi
            while IFS= read -r inc_file; do
                if [[ -f "$inc_file" && -r "$inc_file" ]]; then
                    local inc_val
                    inc_val="$(awk -v target="$target_lc" '
                        /^[[:space:]]*(#|$)/ { next }
                        tolower($1) == "match" { exit }
                        tolower($1) == target { print $2; exit }
                    ' "$inc_file" 2>/dev/null || true)"
                    if [[ -n "$inc_val" ]]; then
                        printf '%s' "$inc_val"
                        return 0
                    fi
                fi
            done < <(compgen -G "$inc_pattern" 2>/dev/null | sort || true)
            continue
        fi

        local first_word
        first_word="$(printf '%s' "$line" | awk '{print tolower($1)}')"
        if [[ "$first_word" == "$target_lc" ]]; then
            printf '%s' "$line" | awk '{print $2}'
            return 0
        fi
    done < "$main_cfg"

    return 1
}

run_ssh_checks() {
    print_section "[3/6] SSH Server Security"

    local sshd_cfg="/etc/ssh/sshd_config"

    if [[ ! -f "$sshd_cfg" ]]; then
        record_na "SSH configuration (${sshd_cfg}) not found — OpenSSH server is not installed"
        return
    fi

    if [[ ! -r "$sshd_cfg" ]]; then
        record_warn "Cannot read ${sshd_cfg} without root privileges" \
            "Re-run with sudo to audit OpenSSH server settings"
        return
    fi

    # Check if sshd service is currently running (informational)
    local ssh_running="unknown"
    if command_exists systemctl && [[ -d /run/systemd/system ]]; then
        if systemctl is-active --quiet ssh 2>/dev/null || systemctl is-active --quiet sshd 2>/dev/null; then
            ssh_running="active"
        else
            ssh_running="inactive"
        fi
    elif command_exists pgrep; then
        if pgrep -x sshd >/dev/null 2>&1; then
            ssh_running="active"
        else
            ssh_running="inactive"
        fi
    fi
    print_detail "sshd service status : ${ssh_running}"

    # Check /etc/ssh/sshd_config permissions
    local ssh_perms
    ssh_perms="$(stat -c '%a' "$sshd_cfg" 2>/dev/null || printf 'unknown')"
    if [[ "$ssh_perms" == "600" || "$ssh_perms" == "644" || "$ssh_perms" == "400" ]]; then
        record_pass "${sshd_cfg} permissions are secure (mode ${ssh_perms})"
    else
        record_warn "${sshd_cfg} permissions are ${ssh_perms} (recommended: 600)" \
            "Tighten permissions: sudo chmod 600 ${sshd_cfg}"
    fi

    # 1. PermitRootLogin
    local permit_root=""
    permit_root="$(get_sshd_directive "PermitRootLogin" || true)"
    local permit_root_lc
    permit_root_lc="$(printf '%s' "$permit_root" | tr '[:upper:]' '[:lower:]')"

    case "$permit_root_lc" in
        no)
            record_pass "SSH PermitRootLogin is disabled ('no')"
            ;;
        prohibit-password|without-password)
            record_warn "SSH PermitRootLogin is '${permit_root}' (key-based root login permitted)" \
                "Set 'PermitRootLogin no' in ${sshd_cfg} and administer via a non-root sudo user"
            ;;
        yes)
            record_fail "SSH PermitRootLogin is enabled ('yes')" \
                "Set 'PermitRootLogin no' in ${sshd_cfg} and reload sshd"
            ;;
        "")
            record_warn "SSH PermitRootLogin is not explicitly set (defaults to prohibit-password on modern OpenSSH)" \
                "Explicitly set 'PermitRootLogin no' in ${sshd_cfg}"
            ;;
        *)
            record_warn "SSH PermitRootLogin has custom value '${permit_root}'" \
                "Review PermitRootLogin setting in ${sshd_cfg}; 'no' is recommended"
            ;;
    esac

    # 2. PasswordAuthentication
    local pass_auth=""
    pass_auth="$(get_sshd_directive "PasswordAuthentication" || true)"
    local pass_auth_lc
    pass_auth_lc="$(printf '%s' "$pass_auth" | tr '[:upper:]' '[:lower:]')"

    case "$pass_auth_lc" in
        no)
            record_pass "SSH PasswordAuthentication is disabled ('no')"
            ;;
        yes)
            record_fail "SSH PasswordAuthentication is enabled ('yes')" \
                "Configure SSH key pairs first, then set 'PasswordAuthentication no' in ${sshd_cfg}"
            ;;
        "")
            record_warn "SSH PasswordAuthentication is not explicitly set (OpenSSH default is 'yes')" \
                "Explicitly set 'PasswordAuthentication no' after configuring SSH key authentication"
            ;;
        *)
            record_warn "SSH PasswordAuthentication has unexpected value '${pass_auth}'" \
                "Set 'PasswordAuthentication no' in ${sshd_cfg}"
            ;;
    esac

    # 3. Port
    local ssh_port=""
    ssh_port="$(get_sshd_directive "Port" || true)"
    if [[ -z "$ssh_port" ]]; then
        record_warn "SSH Port is not explicitly set (defaults to standard port 22)" \
            "Optionally move SSH to a non-standard port alongside firewall rules and Fail2ban"
    elif [[ "$ssh_port" == "22" ]]; then
        record_warn "SSH Port is set to standard port 22" \
            "Consider changing SSH Port to reduce automated scan noise (defense-in-depth)"
    elif [[ "$ssh_port" =~ ^[0-9]+$ ]]; then
        record_pass "SSH is configured on non-default port ${ssh_port}"
    else
        record_warn "SSH Port has non-numeric value '${ssh_port}'" \
            "Verify the Port directive in ${sshd_cfg}"
    fi

    # 4. PermitEmptyPasswords
    local empty_pw=""
    empty_pw="$(get_sshd_directive "PermitEmptyPasswords" || true)"
    local empty_pw_lc
    empty_pw_lc="$(printf '%s' "$empty_pw" | tr '[:upper:]' '[:lower:]')"

    if [[ "$empty_pw_lc" == "yes" ]]; then
        record_fail "SSH PermitEmptyPasswords is enabled ('yes')" \
            "Set 'PermitEmptyPasswords no' in ${sshd_cfg} immediately"
    elif [[ "$empty_pw_lc" == "no" ]]; then
        record_pass "SSH PermitEmptyPasswords is disabled ('no')"
    else
        record_pass "SSH PermitEmptyPasswords not set (OpenSSH default is 'no'; explicit 'no' recommended)"
    fi
}
