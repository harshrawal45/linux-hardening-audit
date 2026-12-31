#!/usr/bin/env bash
# ==============================================================================
# Module: checks/ports.sh
# Purpose:
#   Lists listening TCP/UDP sockets with process names (via ss or netstat),
#   flags legacy cleartext services or publicly bound databases, and checks
#   running systemd services where systemd is active.
# ==============================================================================

check_listening_ports() {
    local raw_sockets=""
    local tool_used=""

    if command_exists ss; then
        tool_used="ss"
        raw_sockets="$(LC_ALL=C ss -tulnp 2>/dev/null || LC_ALL=C ss -tuln 2>/dev/null || true)"
    elif command_exists netstat; then
        tool_used="netstat"
        raw_sockets="$(LC_ALL=C netstat -tulnp 2>/dev/null || LC_ALL=C netstat -tuln 2>/dev/null || true)"
    else
        record_na "Neither 'ss' nor 'netstat' is installed; cannot audit listening ports"
        return
    fi

    local parsed_lines=""
    if [[ "$tool_used" == "ss" ]]; then
        parsed_lines="$(printf '%s\n' "$raw_sockets" | awk '
            NR > 1 && NF >= 5 {
                proto = $1
                local_addr = $5
                proc = "-"
                for (i = 6; i <= NF; i++) {
                    if ($i ~ /users:\(\(/) {
                        proc = $i
                        gsub(/users:\(\("|",.*$/, "", proc)
                        break
                    }
                }
                printf "%-6s %-28s %s\n", proto, local_addr, proc
            }' | sort -u)"
    else
        parsed_lines="$(printf '%s\n' "$raw_sockets" | awk '
            NR > 2 && ($1 ~ /^(tcp|udp)/) {
                proto = $1
                local_addr = $4
                proc = $NF
                if (proc == "LISTEN" || proc == "") proc = "-"
                printf "%-6s %-28s %s\n", proto, local_addr, proc
            }' | sort -u)"
    fi

    if [[ -z "$parsed_lines" ]]; then
        record_pass "No listening TCP/UDP sockets detected via ${tool_used}"
        return
    fi

    local total_listeners
    total_listeners="$(printf '%s\n' "$parsed_lines" | wc -l | tr -d ' ')"

    local cleartext_ports=""
    local exposed_dbs=""
    local line

    while IFS= read -r line; do
        local addr_col
        local port_num
        addr_col="$(printf '%s' "$line" | awk '{print $2}')"
        port_num="${addr_col##*:}"

        # Detect insecure legacy cleartext ports
        case "$port_num" in
            21|23|69|512|513|514)
                cleartext_ports="${cleartext_ports:+${cleartext_ports}, }${port_num}"
                ;;
        esac

        # Detect database/cache services bound to all interfaces (0.0.0.0, *, [::], ::)
        case "$port_num" in
            3306|5432|6379|27017|11211)
                if [[ "$addr_col" =~ ^(0\.0\.0\.0|\*|\[::\]|::): ]]; then
                    exposed_dbs="${exposed_dbs:+${exposed_dbs}, }${addr_col}"
                fi
                ;;
        esac
    done <<< "$parsed_lines"

    if [[ -n "$cleartext_ports" ]]; then
        record_fail "Insecure cleartext service port(s) listening: ${cleartext_ports}" \
            "Disable legacy cleartext daemons (telnet/ftp/rsh) and migrate to SSH/SFTP"
    elif [[ -n "$exposed_dbs" ]]; then
        record_warn "Database/cache port(s) listening on all interfaces: ${exposed_dbs}" \
            "Bind internal services to 127.0.0.1 or restrict external access via firewall"
    else
        record_pass "Audited ${total_listeners} listening socket(s) via ${tool_used} (no insecure cleartext or public DB ports)"
    fi

    if ! is_root; then
        print_detail "Note: Process names shown only for sockets owned by current user (run with sudo for all PIDs)."
    fi
    print_detail "PROTO  LOCAL_ADDRESS                PROCESS"
    while IFS= read -r line; do
        print_detail "$line"
    done <<< "$(printf '%s\n' "$parsed_lines" | head -n 20)"

    if [[ "$total_listeners" -gt 20 ]]; then
        print_detail "... (${total_listeners} total listening sockets; showing first 20)"
    fi
}

check_running_services() {
    if ! command_exists systemctl || [[ ! -d /run/systemd/system ]]; then
        record_na "systemd is not active (PID 1); skipping running systemd services audit"
        return
    fi

    local svc_list
    svc_list="$(LC_ALL=C systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null || true)"
    if [[ -z "$svc_list" ]]; then
        record_warn "Unable to list running systemd services" "Verify with: systemctl list-units --type=service --state=running"
        return
    fi

    local svc_count
    svc_count="$(printf '%s\n' "$svc_list" | wc -l | tr -d ' ')"

    local risky_svcs=("avahi-daemon" "cups" "telnet" "rsh" "vsftpd" "rpcbind")
    local found_risky=""
    local s

    for s in "${risky_svcs[@]}"; do
        if printf '%s\n' "$svc_list" | grep -qiE "^[[:space:]]*${s}\."; then
            found_risky="${found_risky:+${found_risky}, }${s}"
        fi
    done

    if [[ -n "$found_risky" ]]; then
        record_warn "Potentially unnecessary service(s) running (${svc_count} total active): ${found_risky}" \
            "Disable unneeded services: sudo systemctl disable --now <service>"
    else
        record_pass "Audited ${svc_count} running systemd services (no common legacy services active)"
    fi
}

run_ports_checks() {
    print_section "[5/6] Open Ports & Running Services"
    check_listening_ports
    check_running_services
}
