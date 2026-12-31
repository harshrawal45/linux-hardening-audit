#!/usr/bin/env bash
# ==============================================================================
# Linux Server Hardening & Security Audit Tool
# Author: Harsh Rawal
# Description:
#   Read-only security audit script for Debian/Ubuntu and CentOS/RHEL servers.
#   Evaluates system posture, user accounts, SSH configuration, firewall rules,
#   open ports/services, file permissions, password policy, cron jobs, pending
#   updates, and failed login attempts. Generates a timestamped plain-text
#   report and calculates an overall security score.
#
# Usage:
#   ./audit.sh [-o OUTPUT_DIR] [--no-color] [-h|--help] [-v|--version]
#   sudo ./audit.sh
# ==============================================================================

# Use -u (fail on unset variables) and -o pipefail (catch pipe errors),
# but intentionally omit -e because read-only audit commands like grep or
# firewall checks commonly return non-zero exit codes when no match is found.
set -uo pipefail

readonly SCRIPT_VERSION="1.0.0"

# Resolve the absolute directory containing audit.sh so check modules and the
# default reports directory work regardless of the caller's current directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR

# Default configuration (can be overridden by CLI flags)
OUTPUT_DIR="${SCRIPT_DIR}/reports"
FORCE_NO_COLOR=0
USE_COLOR=0

# Audit counters updated only through record_* helper functions
PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0
NA_COUNT=0

# Host context detected once at startup
IS_ROOT=0
OS_FAMILY="unknown"
OS_PRETTY="Unknown Linux"
REPORT_FILE=""

# ANSI color sequences (initialized only when stdout is an interactive TTY)
COLOR_RESET=""
COLOR_GREEN=""
COLOR_YELLOW=""
COLOR_RED=""
COLOR_CYAN=""
COLOR_BOLD=""
COLOR_DIM=""

# ------------------------------------------------------------------------------
# Print CLI usage instructions and exit.
# ------------------------------------------------------------------------------
usage() {
    cat <<EOF
Linux Server Hardening & Security Audit Tool v${SCRIPT_VERSION}

Usage:
  $(basename "$0") [OPTIONS]

Options:
  -o, --output DIR   Directory to save timestamped report (default: ./reports)
      --no-color     Disable colored terminal output
  -v, --version      Show version information and exit
  -h, --help         Show this help message and exit

Notes:
  * Read-only audit: this tool never modifies system files or settings.
  * Run with 'sudo' for full visibility (/etc/shadow, UFW/firewalld, auth logs,
    user crontabs, and socket process names).
  * Exit code is 0 whenever the audit completes, even if checks WARN or FAIL.
EOF
}

# ------------------------------------------------------------------------------
# Parse command-line arguments.
# ------------------------------------------------------------------------------
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -o|--output)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    printf 'Error: %s requires a directory argument.\n' "$1" >&2
                    exit 2
                fi
                OUTPUT_DIR="$2"
                shift 2
                ;;
            --no-color)
                FORCE_NO_COLOR=1
                shift
                ;;
            -v|--version)
                printf 'linux-hardening-audit v%s\n' "$SCRIPT_VERSION"
                exit 0
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                printf 'Error: Unknown option "%s". Use --help for usage.\n' "$1" >&2
                exit 2
                ;;
        esac
    done
}

# ------------------------------------------------------------------------------
# Enable ANSI colors only if stdout is a terminal and color was not disabled.
# Report files always remain plain text without ANSI escape sequences.
# ------------------------------------------------------------------------------
init_colors() {
    if [[ "$FORCE_NO_COLOR" -eq 0 && -z "${NO_COLOR:-}" && -t 1 ]]; then
        USE_COLOR=1
        COLOR_RESET=$'\033[0m'
        COLOR_GREEN=$'\033[0;32m'
        COLOR_YELLOW=$'\033[0;33m'
        COLOR_RED=$'\033[0;31m'
        COLOR_CYAN=$'\033[0;36m'
        COLOR_BOLD=$'\033[1m'
        COLOR_DIM=$'\033[2m'
    else
        USE_COLOR=0
    fi
}

# ------------------------------------------------------------------------------
# Detect privilege level (root vs standard user) and Linux distribution family.
# ------------------------------------------------------------------------------
detect_environment() {
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
        IS_ROOT=1
    else
        IS_ROOT=0
    fi

    if [[ -r /etc/os-release ]]; then
        local id_val=""
        local id_like=""
        local pretty_val=""

        # Parse /etc/os-release safely with awk rather than sourcing it directly.
        id_val=$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2); exit}' /etc/os-release)
        id_like=$(awk -F= '/^ID_LIKE=/{gsub(/"/,"",$2); print tolower($2); exit}' /etc/os-release)
        pretty_val=$(awk -F= '/^PRETTY_NAME=/{gsub(/"/,"",$2); print $2; exit}' /etc/os-release)

        if [[ -n "$pretty_val" ]]; then
            OS_PRETTY="$pretty_val"
        fi

        if [[ "$id_val" == "debian" || "$id_val" == "ubuntu" || "$id_like" == *"debian"* || "$id_like" == *"ubuntu"* ]]; then
            OS_FAMILY="debian"
        elif [[ "$id_val" == "rhel" || "$id_val" == "centos" || "$id_val" == "rocky" || "$id_val" == "almalinux" || "$id_val" == "fedora" || "$id_like" == *"rhel"* || "$id_like" == *"fedora"* || "$id_like" == *"centos"* ]]; then
            OS_FAMILY="rhel"
        fi
    elif [[ -f /etc/debian_version ]]; then
        OS_FAMILY="debian"
        OS_PRETTY="Debian-based Linux"
    elif [[ -f /etc/redhat-release ]]; then
        OS_FAMILY="rhel"
        OS_PRETTY=$(head -n 1 /etc/redhat-release 2>/dev/null || printf 'RHEL-based Linux')
    fi
}

# ------------------------------------------------------------------------------
# Prepare timestamped output report file and verify write permissions.
# Exits non-zero on fatal filesystem error.
# ------------------------------------------------------------------------------
init_report_file() {
    local timestamp
    timestamp="$(date +%Y%m%d-%H%M%S)"

    if ! mkdir -p "$OUTPUT_DIR" 2>/dev/null; then
        printf 'Fatal: Cannot create report directory: %s\n' "$OUTPUT_DIR" >&2
        exit 1
    fi

    REPORT_FILE="${OUTPUT_DIR%/}/audit-report-${timestamp}.txt"
    if ! : > "$REPORT_FILE" 2>/dev/null; then
        printf 'Fatal: Cannot write report file: %s\n' "$REPORT_FILE" >&2
        exit 1
    fi
}

# ------------------------------------------------------------------------------
# Shared helper functions available to all check modules under checks/*.sh
# ------------------------------------------------------------------------------
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

is_root() {
    [[ "$IS_ROOT" -eq 1 ]]
}

get_os_family() {
    printf '%s' "$OS_FAMILY"
}

get_os_pretty() {
    printf '%s' "$OS_PRETTY"
}

write_report() {
    printf '%s\n' "$1" >> "$REPORT_FILE"
}

print_plain() {
    printf '%s\n' "$1"
    write_report "$1"
}

print_section() {
    local title="$1"
    local divider="----------------------------------------------------------------------"
    printf '\n'
    write_report ""
    if [[ "$USE_COLOR" -eq 1 ]]; then
        printf '%s%s%s\n' "${COLOR_BOLD}${COLOR_CYAN}" "$title" "${COLOR_RESET}"
        printf '%s%s%s\n' "${COLOR_DIM}" "$divider" "${COLOR_RESET}"
    else
        printf '%s\n' "$title"
        printf '%s\n' "$divider"
    fi
    write_report "$title"
    write_report "$divider"
}

print_detail() {
    local text="$1"
    if [[ "$USE_COLOR" -eq 1 ]]; then
        printf '%s      %s%s\n' "${COLOR_DIM}" "$text" "${COLOR_RESET}"
    else
        printf '      %s\n' "$text"
    fi
    write_report "      $text"
}

print_remediation() {
    local hint="$1"
    if [[ -n "$hint" ]]; then
        if [[ "$USE_COLOR" -eq 1 ]]; then
            printf '      %sRemediation:%s %s\n' "${COLOR_YELLOW}" "${COLOR_RESET}" "$hint"
        else
            printf '      Remediation: %s\n' "$hint"
        fi
        write_report "      Remediation: $hint"
    fi
}

record_pass() {
    local msg="$1"
    local detail="${2:-}"
    PASS_COUNT=$((PASS_COUNT + 1))
    if [[ "$USE_COLOR" -eq 1 ]]; then
        printf '%s[PASS]%s %s\n' "${COLOR_GREEN}" "${COLOR_RESET}" "$msg"
    else
        printf '[PASS] %s\n' "$msg"
    fi
    write_report "[PASS] $msg"
    if [[ -n "$detail" ]]; then
        print_detail "$detail"
    fi
}

record_warn() {
    local msg="$1"
    local remediation="${2:-}"
    WARN_COUNT=$((WARN_COUNT + 1))
    if [[ "$USE_COLOR" -eq 1 ]]; then
        printf '%s[WARN]%s %s\n' "${COLOR_YELLOW}" "${COLOR_RESET}" "$msg"
    else
        printf '[WARN] %s\n' "$msg"
    fi
    write_report "[WARN] $msg"
    print_remediation "$remediation"
}

record_fail() {
    local msg="$1"
    local remediation="${2:-}"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    if [[ "$USE_COLOR" -eq 1 ]]; then
        printf '%s[FAIL]%s %s\n' "${COLOR_RED}" "${COLOR_RESET}" "$msg"
    else
        printf '[FAIL] %s\n' "$msg"
    fi
    write_report "[FAIL] $msg"
    print_remediation "$remediation"
}

record_na() {
    local msg="$1"
    NA_COUNT=$((NA_COUNT + 1))
    if [[ "$USE_COLOR" -eq 1 ]]; then
        printf '%s[N/A]%s  %s\n' "${COLOR_CYAN}" "${COLOR_RESET}" "$msg"
    else
        printf '[N/A]  %s\n' "$msg"
    fi
    write_report "[N/A]  $msg"
}

# ------------------------------------------------------------------------------
# Print report header and privilege warning if not running as root.
# ------------------------------------------------------------------------------
print_header() {
    local host_name
    local run_user
    local run_time

    host_name="$(hostname 2>/dev/null || uname -n 2>/dev/null || printf 'unknown')"
    run_user="$(id -un 2>/dev/null || printf 'unknown')"
    run_time="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"

    print_plain "======================================================================"
    print_plain " Linux Server Hardening & Security Audit Report (v${SCRIPT_VERSION})"
    print_plain "======================================================================"
    print_plain " Hostname   : ${host_name}"
    print_plain " OS         : ${OS_PRETTY} (family: $(get_os_family))"
    print_plain " Run By     : ${run_user} (UID: ${EUID:-$(id -u)})"
    print_plain " Timestamp  : ${run_time}"
    print_plain " Mode       : Read-only security audit (no system changes performed)"
    print_plain "======================================================================"

    if ! is_root; then
        printf '\n'
        write_report ""
        if [[ "$USE_COLOR" -eq 1 ]]; then
            printf '%s[!] Notice: Running without root/sudo privileges.%s\n' "${COLOR_YELLOW}" "${COLOR_RESET}"
        else
            printf '[!] Notice: Running without root/sudo privileges.\n'
        fi
        write_report "[!] Notice: Running without root/sudo privileges."
        print_plain "    Some checks require sudo for complete inspection:"
        print_plain "      - /etc/shadow (empty passwords and locked account checks)"
        print_plain "      - Firewall status and rules (ufw / firewall-cmd / nft / iptables)"
        print_plain "      - Process names for privileged listening ports (ss -tulnp)"
        print_plain "      - User cron spools (/var/spool/cron*) and /etc/sudoers"
        print_plain "      - Auth logs (/var/log/auth.log, /var/log/secure, /var/log/btmp)"
        print_plain "    Tip: Re-run with 'sudo ./audit.sh' for a full root-level audit."
    fi
}

# ------------------------------------------------------------------------------
# Print final counts, security posture score, and report file location.
# ------------------------------------------------------------------------------
print_summary() {
    local evaluated_count=$((PASS_COUNT + WARN_COUNT + FAIL_COUNT))
    local total_count=$((evaluated_count + NA_COUNT))
    local score=0
    local rating="Needs Attention"

    # Weighted posture score: PASS = 100%, WARN = 50%, FAIL = 0% (N/A excluded)
    if [[ "$evaluated_count" -gt 0 ]]; then
        score=$(( (PASS_COUNT * 100 + WARN_COUNT * 50) / evaluated_count ))
    fi

    if [[ "$score" -ge 80 ]]; then
        rating="Good"
    elif [[ "$score" -ge 50 ]]; then
        rating="Moderate"
    fi

    printf '\n'
    write_report ""
    print_plain "======================================================================"
    print_plain " Audit Summary"
    print_plain "======================================================================"

    if [[ "$USE_COLOR" -eq 1 ]]; then
        printf ' %sPASS%s : %d\n' "${COLOR_GREEN}" "${COLOR_RESET}" "$PASS_COUNT"
        printf ' %sWARN%s : %d\n' "${COLOR_YELLOW}" "${COLOR_RESET}" "$WARN_COUNT"
        printf ' %sFAIL%s : %d\n' "${COLOR_RED}" "${COLOR_RESET}" "$FAIL_COUNT"
        printf ' %sN/A%s  : %d\n' "${COLOR_CYAN}" "${COLOR_RESET}" "$NA_COUNT"
    else
        printf ' PASS : %d\n' "$PASS_COUNT"
        printf ' WARN : %d\n' "$WARN_COUNT"
        printf ' FAIL : %d\n' "$FAIL_COUNT"
        printf ' N/A  : %d\n' "$NA_COUNT"
    fi
    write_report " PASS : ${PASS_COUNT}"
    write_report " WARN : ${WARN_COUNT}"
    write_report " FAIL : ${FAIL_COUNT}"
    write_report " N/A  : ${NA_COUNT}"

    print_plain " Total Checks     : ${total_count} (${evaluated_count} scored, ${NA_COUNT} N/A)"
    print_plain " Security Score   : ${score}% (${rating})"
    print_plain " Scoring Formula  : (PASS * 1.0 + WARN * 0.5) / Evaluated Checks"
    print_plain " Report Saved To  : ${REPORT_FILE}"
    print_plain "======================================================================"
}

# ------------------------------------------------------------------------------
# Load and execute all check modules.
# ------------------------------------------------------------------------------
load_modules() {
    local modules=(
        "system.sh"
        "users.sh"
        "ssh.sh"
        "firewall.sh"
        "ports.sh"
        "permissions.sh"
    )
    local mod_file

    for mod_file in "${modules[@]}"; do
        if [[ ! -f "${SCRIPT_DIR}/checks/${mod_file}" ]]; then
            printf 'Fatal: Missing check module: %s/checks/%s\n' "$SCRIPT_DIR" "$mod_file" >&2
            exit 1
        fi
    done

    # Explicit source statements allow ShellCheck to trace each module cleanly.
    # shellcheck source=checks/system.sh
    source "${SCRIPT_DIR}/checks/system.sh"
    # shellcheck source=checks/users.sh
    source "${SCRIPT_DIR}/checks/users.sh"
    # shellcheck source=checks/ssh.sh
    source "${SCRIPT_DIR}/checks/ssh.sh"
    # shellcheck source=checks/firewall.sh
    source "${SCRIPT_DIR}/checks/firewall.sh"
    # shellcheck source=checks/ports.sh
    source "${SCRIPT_DIR}/checks/ports.sh"
    # shellcheck source=checks/permissions.sh
    source "${SCRIPT_DIR}/checks/permissions.sh"
}

main() {
    parse_args "$@"
    init_colors
    detect_environment
    init_report_file
    load_modules

    print_header

    run_system_checks
    run_users_checks
    run_ssh_checks
    run_firewall_checks
    run_ports_checks
    run_permissions_checks

    print_summary

    # Always exit 0 when the audit finishes cleanly, regardless of WARN/FAIL count.
    exit 0
}

main "$@"
