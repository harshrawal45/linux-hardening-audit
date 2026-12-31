#!/usr/bin/env bash
# ==============================================================================
# Module: checks/firewall.sh
# Purpose:
#   Checks host firewall status and default incoming policy using UFW
#   (Debian/Ubuntu), firewalld (CentOS/RHEL), or nftables/iptables fallback.
#   Degrades cleanly when run without root privileges.
# ==============================================================================

check_ufw() {
    if ! is_root; then
        # Attempt read-only inspection of UFW config files if readable as non-root.
        local cfg_enabled="unknown"
        local cfg_policy="unknown"
        if [[ -r /etc/ufw/ufw.conf ]]; then
            cfg_enabled="$(awk -F= '/^ENABLED=/{print tolower($2); exit}' /etc/ufw/ufw.conf)"
        fi
        if [[ -r /etc/default/ufw ]]; then
            cfg_policy="$(awk -F= '/^DEFAULT_INPUT_POLICY=/{gsub(/"/,"",$2); print $2; exit}' /etc/default/ufw)"
        fi
        record_warn "UFW is installed, but 'ufw status verbose' requires root privileges" \
            "Re-run with sudo to verify live UFW firewall status and active rules"
        print_detail "Static config (/etc/ufw/ufw.conf): ENABLED=${cfg_enabled}, DEFAULT_INPUT_POLICY=${cfg_policy}"
        return
    fi

    local ufw_out
    ufw_out="$(LC_ALL=C ufw status verbose 2>/dev/null || true)"

    if printf '%s\n' "$ufw_out" | grep -qi '^Status: active'; then
        record_pass "UFW firewall is active"
        local default_line
        default_line="$(printf '%s\n' "$ufw_out" | grep -i '^Default:' | head -n 1 || true)"
        if printf '%s' "$default_line" | grep -qiE 'deny \(incoming\)|reject \(incoming\)'; then
            record_pass "UFW default incoming policy is restrictive (${default_line})"
        elif [[ -n "$default_line" ]]; then
            record_fail "UFW default incoming policy is permissive (${default_line})" \
                "Set default deny incoming: sudo ufw default deny incoming"
        else
            record_warn "Could not parse UFW default policy line" "Verify with: sudo ufw status verbose"
        fi
    else
        record_fail "UFW is installed but inactive" \
            "Allow SSH first (sudo ufw allow OpenSSH), then enable: sudo ufw enable"
    fi
}

check_firewalld() {
    if ! is_root; then
        local svc_state="unknown"
        if command_exists systemctl && [[ -d /run/systemd/system ]]; then
            svc_state="$(systemctl is-active firewalld 2>/dev/null || printf 'inactive')"
        fi
        record_warn "firewalld is installed (systemd state: ${svc_state}), but 'firewall-cmd' requires root privileges" \
            "Re-run with sudo to inspect firewalld zones and default target policy"
        return
    fi

    local fw_state
    fw_state="$(LC_ALL=C firewall-cmd --state 2>/dev/null || printf 'not running')"
    if [[ "$fw_state" == "running" ]]; then
        record_pass "firewalld service is active (running)"
        local def_zone
        def_zone="$(LC_ALL=C firewall-cmd --get-default-zone 2>/dev/null || printf 'unknown')"
        local zone_details
        zone_details="$(LC_ALL=C firewall-cmd --zone="$def_zone" --list-all 2>/dev/null || true)"
        local target_val
        target_val="$(printf '%s\n' "$zone_details" | awk '/target:/{print $2; exit}')"

        if [[ "$target_val" == "ACCEPT" ]]; then
            record_fail "firewalld default zone '${def_zone}' has target ACCEPT (allows all traffic)" \
                "Change zone target or switch to a restrictive zone like 'public' or 'drop'"
        else
            record_pass "firewalld default zone '${def_zone}' target is '${target_val:-default}' (unallowed traffic blocked)"
        fi
        local services_line
        services_line="$(printf '%s\n' "$zone_details" | grep 'services:' | head -n 1 | sed 's/^[[:space:]]*//' || true)"
        if [[ -n "$services_line" ]]; then
            print_detail "Zone '${def_zone}' ${services_line}"
        fi
    else
        record_fail "firewalld is installed but not running (state: ${fw_state})" \
            "Start and enable firewalld: sudo systemctl enable --now firewalld"
    fi
}

check_packet_filter_fallback() {
    if command_exists nft; then
        if ! is_root; then
            record_warn "nftables (nft) is installed, but inspecting ruleset requires root privileges" \
                "Re-run with sudo to audit nftables rules"
            return
        fi
        local nft_out
        nft_out="$(LC_ALL=C nft list ruleset 2>/dev/null || true)"
        if [[ -n "$nft_out" ]]; then
            if printf '%s\n' "$nft_out" | grep -qiE 'policy (drop|reject)'; then
                record_pass "nftables ruleset active with drop/reject default policy"
            else
                record_warn "nftables ruleset present, but no default drop/reject policy detected" \
                    "Review nftables ruleset or manage firewall via UFW/firewalld"
            fi
        else
            record_fail "nftables is installed with an empty ruleset" \
                "Configure UFW, firewalld, or nftables input filtering rules"
        fi
        return
    fi

    if command_exists iptables; then
        if ! is_root; then
            record_warn "iptables is installed, but inspecting chains requires root privileges" \
                "Re-run with sudo to audit iptables INPUT policy"
            return
        fi
        local ipt_policy
        ipt_policy="$(LC_ALL=C iptables -L INPUT -n 2>/dev/null | awk 'NR==1 {gsub(/[()]/,"",$4); print $4}' || true)"
        if [[ "$ipt_policy" == "DROP" || "$ipt_policy" == "REJECT" ]]; then
            record_pass "iptables INPUT chain default policy is ${ipt_policy}"
        else
            record_warn "iptables INPUT chain default policy is ${ipt_policy:-unknown}" \
                "Configure UFW/firewalld or set default INPUT policy to DROP after allowing SSH"
        fi
        return
    fi

    record_na "No host firewall tool (ufw, firewalld, nft, iptables) found"
}

run_firewall_checks() {
    print_section "[4/6] Firewall Configuration"

    if command_exists ufw; then
        check_ufw
    elif command_exists firewall-cmd; then
        check_firewalld
    else
        check_packet_filter_fallback
    fi
}
