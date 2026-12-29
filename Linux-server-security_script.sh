#!/bin/bash

# ============================================================================
# Linux Server Security Script
# Version: 3.1.0
# Author: Paul Schumacher
# Debian / Ubuntu. MIT license. See CHANGELOG.md for release notes.
# Keep the deployed script self-contained so a rescue shell can run it.
# ============================================================================

set -uo pipefail

# ============================================================================
# CONFIGURATION
# ============================================================================
readonly SCRIPT_VERSION="3.1.0"
readonly JOURNALD_MAX_USE="${JOURNALD_MAX_USE:-1G}"
readonly SCRIPT_LOG_FILE="/var/log/security-script/changes.log"
readonly TRANSACTION_LOG="/var/log/security-script/transactions.log"
readonly SYSCTL_CONFIG_FILE="/etc/sysctl.d/99-security-script.conf"
readonly SUDOERS_TTY_FILE="/etc/sudoers.d/tty_tickets"
readonly SCRIPT_DEBUG="${SCRIPT_DEBUG:-false}"
readonly MODPROBE_BLACKLIST="/etc/modprobe.d/security-script-blacklist.conf"
readonly LIMITS_CONF="/etc/security/limits.d/99-security-script.conf"
readonly FAILLOCK_CONF="/etc/security/faillock.conf"
readonly PWQUALITY_CONF="/etc/security/pwquality.conf"
readonly LOGIN_DEFS_FILE="/etc/login.defs"
readonly PROFILE_UMASK_FILE="/etc/profile.d/99-security-script-umask.sh"
readonly UMASK_SERVICE_SUFFIX="90-security-script-umask.conf"
readonly SUID_SGID_AUDIT_SCRIPT="/usr/local/sbin/security-script-suid-sgid-inventory.sh"
readonly SUID_SGID_AUDIT_BASELINE="/var/lib/security-script/suid_sgid_baseline.txt"
readonly SUID_SGID_AUDIT_REPORT="/var/log/security-script/suid-sgid-report.log"
readonly SUID_SGID_AUDIT_CRON="/etc/cron.daily/security-script-suid-sgid-inventory"
readonly BANNER_FILE="/etc/issue.net"
readonly AIDE_CRON="/etc/cron.daily/aide-check"
readonly AUDITD_RULES="/etc/audit/rules.d/99-security-script.rules"
readonly SSHD_HARDENING_DROPIN="/etc/ssh/sshd_config.d/00-security-script.conf"
readonly SSHD_HARDENING_DROPIN_LEGACY="/etc/ssh/sshd_config.d/99-security-script.conf"
readonly AIDE_INIT_LOG="/var/log/security-script/aide-init.log"
readonly AIDE_LOCAL_EXCLUDES="/etc/aide/aide.conf.d/99-security-script-local"
readonly AIDE_INIT_TIMEOUT_DEFAULT="${AIDE_INIT_TIMEOUT:-1800}"
AIDE_INIT_TIMEOUT="$AIDE_INIT_TIMEOUT_DEFAULT"
readonly IDEMPOTENCE_LOG="/var/log/security-script/idempotence.log"
readonly BASELINE_SNAPSHOT="/var/log/security-script/baseline_before_hardening.tsv"
readonly DEFAULT_AUTO_CONFIG="./security_config.env"
readonly GOVERNANCE_REPORT_DIR="/var/log/security-script"
readonly COMPLIANCE_REPORT="${GOVERNANCE_REPORT_DIR}/compliance_report.tsv"
readonly COMPLIANCE_REPORT_PDF="${GOVERNANCE_REPORT_DIR}/compliance_report.pdf"
readonly COMPLIANCE_REPORT_PDF_PROTECTED="${GOVERNANCE_REPORT_DIR}/compliance_report_protected.pdf"
readonly ROLLBACK_ACTION_REPORT="${GOVERNANCE_REPORT_DIR}/rollback_report.log"

# ============================================================================
# GLOBAL STATE
# ============================================================================
ORIGINAL_ARGC=$#
DRY_RUN=false
AUTO_MODE=false
ASSESS_ONLY=false
VERIFY_AFTER_HARDENING=false
ROLLBACK_MODE=false
SELECTIVE_REMOVE_MODE=false
REMOVE_TARGETS_RAW=""
SCRIPT_APT_UPDATED=false
SCRIPT_APT_FAILED=false
SSH_SERVICE=""
UI_LANG="de"
CLI_LANG_SET=false
ACTIVE_PROFILE="server"
PROFILE_SELECTED=false
INTERACTIVE_RECOMMENDED_MODE=false
INTERACTIVE_STEP_MODE=false
EXPERT_PROFILE_MODE=false
PROVE_IDEMPOTENCE=true
DRY_RUN_ACTIONS=0
DRY_RUN_NOTES=()
HOST_HAS_DOCKER=false
HOST_HAS_PODMAN=false
HOST_CONTEXT_ROLE_FILE=false
HOST_CONTEXT_ROLE_MAIL=false
HOST_CONTEXT_ROLE_NEXTCLOUD=false
HOST_CONTEXT_CONTAINER_HINTS=""
HOST_CONTEXT_EXTRA_RECOMMENDATIONS=""
CURRENT_CHILD_PID=""
ROLLBACK_ID=""
DETAILS=false
PLAN_ACCEPTED=false
AUDIT_LOAD_FAILED=false
declare -A EMBEDDED_EXCEPTION_UNTIL=()  # Optional ["SSH-008"]="YYYY-MM-DD" (UTC, inclusive)
declare -a AUTO_UMASK_UNITS_LIST=()
declare -a SELECTED_SECTIONS=()

# Temp files — cleaned up on exit
# Child shells inherit the directory name, even inside $(mktemp_tracked).
PRIVATE_TMP="$(mktemp -d /tmp/linux-server-security.XXXXXXXX)" || exit 1
readonly PRIVATE_TMP
cleanup_tmpfiles() { rm -rf -- "$PRIVATE_TMP"; }
handle_interrupt() {
    echo
    warn "$(tr_msg aborted_ctrlc)"
    if [[ -n "${CURRENT_CHILD_PID:-}" ]]; then
        kill "$CURRENT_CHILD_PID" 2>/dev/null || true
        sleep 1
        kill -9 "$CURRENT_CHILD_PID" 2>/dev/null || true
    fi
    cleanup_tmpfiles
    exit 130
}
trap 'if declare -F tx_on_exit >/dev/null; then tx_on_exit; fi; cleanup_tmpfiles' EXIT
trap handle_interrupt INT TERM HUP

mktemp_tracked() { mktemp "$PRIVATE_TMP/file.XXXXXXXX"; }

# Assessment matrix
declare -A ASSESS_RESULTS=()
declare -a ASSESS_ORDER=()

declare -A CHECK_STABLE_ID=()
declare -A CHECK_SEVERITY=()
declare -A CHECK_TITLE=()
declare -A CHECK_SECTION=()
declare -A CHECK_CIS=()
declare -A CHECK_BSI=()
declare -A CHECK_STIG=()
declare -A CHECK_NOTES=()
declare -A CHECK_LEGACY_BY_STABLE_ID=()

declare -A ASSESS_META_STABLE_ID=()
declare -A ASSESS_META_SEVERITY=()
declare -A ASSESS_META_TITLE=()
declare -A ASSESS_META_MODE=()
declare -A ASSESS_META_REASON=()

declare -A EXCEPTION_MODE_BY_ID=()
declare -A EXCEPTION_REASON_BY_ID=()

declare -a ROLLBACK_ITEMS_REVERTED=()
declare -a ROLLBACK_ITEMS_FAILED=()
declare -a ROLLBACK_ITEMS_MANUAL=()
declare -a ROLLBACK_ITEMS_EXPECT_RED=()

# ============================================================================
# EMBEDDED USER EXCEPTION BLOCK
# Edit this block directly inside the script when a check must be excepted.
# Supported modes: disable | warn | assessment-only
#
# Examples:
#   ["NET-001"]="assessment-only"
#   ["SSH-008"]="warn"
#
# Typical use case:
#   ["NET-001"]="assessment-only"
#   ["NET-001"]="disable"
#   ["UMASK-001"]="warn"
# and set the matching reason below.
# ============================================================================
declare -A EMBEDDED_EXCEPTION_MODE=(
    # ["NET-001"]="assessment-only"
    # ["SSH-008"]="warn"
)

declare -A EMBEDDED_EXCEPTION_REASON=(
    # ["NET-001"]="handled externally by upstream firewall"
    # ["SSH-008"]="legacy monitoring appliance requires older SSH client compatibility"
)

# ============================================================================
# COLORS
# ============================================================================
if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
    readonly C_RESET=$'\e[0m'
    readonly C_RED=$'\e[0;31m'
    readonly C_GREEN=$'\e[0;32m'
    readonly C_YELLOW=$'\e[0;33m'
    readonly C_BLUE=$'\e[0;34m'
    readonly C_MAGENTA=$'\e[0;35m'
    readonly C_CYAN=$'\e[0;36m'
    readonly C_BOLD=$'\e[1m'
    readonly C_RED_BOLD=$'\e[1;31m'
else
    readonly C_RESET="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_MAGENTA="" C_CYAN="" C_BOLD="" C_RED_BOLD=""
fi

# ============================================================================
# OUTPUT HELPERS
# ============================================================================
ui() {
    if [[ $UI_LANG == de ]]; then printf '%s' "$1"; else printf '%s' "$2"; fi
}
debug()   { if [[ $SCRIPT_DEBUG == true ]]; then printf '%bDEBUG [%s]%b %s\n' "$C_YELLOW" "${FUNCNAME[1]}" "$C_RESET" "$1"; fi; }
info()    { printf '%bINFO%b  %s\n' "$C_BLUE" "$C_RESET" "$1"; }
success() { printf '%bOK%b    %s\n' "$C_GREEN" "$C_RESET" "$1"; }
warn()    { printf '%b%s%b  %s\n' "$C_YELLOW" "$(ui Warnung Warning)" "$C_RESET" "$1"; }
error()   {
    printf '%b%s%b  %s\n' "$C_RED" "$(ui Fehler Error)" "$C_RESET" "$1" >&2
    if [[ -d $PRIVATE_TMP ]]; then : > "$PRIVATE_TMP/error"; fi
}
read_tty() {
    # Never turn Ctrl+D, a disconnected terminal or a read error into consent.
    if ! IFS= read "$@" </dev/tty; then
        error "$(ui 'Eingabe abgebrochen.' 'Input cancelled.')"
        exit 1
    fi
}
record_dry_run_action() {
    local note="$1"
    DRY_RUN_ACTIONS=$((DRY_RUN_ACTIONS+1))
    (( ${#DRY_RUN_NOTES[@]} < 50 )) && DRY_RUN_NOTES+=("$note")
}
dry_run_echo() { record_dry_run_action "$1"; printf '%b%s%b  %s\n' "$C_MAGENTA" "$(ui Vorschau Preview)" "$C_RESET" "$1"; }
section_done() { debug "$(ui Abschnitt Section) $1"; }


# ============================================================================
# CHECK GOVERNANCE / COMPLIANCE / EXCEPTIONS
# ============================================================================
LAST_SECTION_SKIP_REASON=""
LAST_SECTION_SKIP_MODE=""

register_check_meta() {
    local legacy_id="$1" stable_id="$2" severity="$3" title="$4" section="$5" cis="$6" bsi="$7" stig="$8" notes="${9:-}"
    CHECK_STABLE_ID["$legacy_id"]="$stable_id"
    CHECK_SEVERITY["$legacy_id"]="$severity"
    CHECK_TITLE["$legacy_id"]="$title"
    CHECK_SECTION["$legacy_id"]="$section"
    CHECK_CIS["$legacy_id"]="$cis"
    CHECK_BSI["$legacy_id"]="$bsi"
    CHECK_STIG["$legacy_id"]="$stig"
    CHECK_NOTES["$legacy_id"]="$notes"
    CHECK_LEGACY_BY_STABLE_ID["$stable_id"]="$legacy_id"
}

init_check_catalog_metadata() {
    (( ${#CHECK_STABLE_ID[@]} > 0 )) && return 0

    register_check_meta "SSH_KEY_GEN"           "SSH-010"     "high"     "SSH admin key posture"                    "ssh"         "CIS: Secure administrative access / SSH authentication"          "BSI: SYS.1.3 SSH administration"                         "STIG: OpenSSH administrative authentication"                 "Operational safeguard for hardened SSH environments"
    register_check_meta "SSH_HARDENING"         "SSH-900"     "info"     "Managed SSH baseline drop-in state"                           "ssh"         "CIS: SSH server baseline management"                           "BSI: SYS.1.3 SSH configuration management"                "STIG: OpenSSH configuration management"                      "Synthetic orchestration check for managed baseline state"
    register_check_meta "SSH_ROOT_LOGIN"        "SSH-001"     "high"     "Restrict direct root SSH login"                                "ssh"         "CIS: SSH server root login restrictions"                      "BSI: SYS.1.3 Secure remote administration"                "STIG: OpenSSH prohibit direct root login"                   ""
    register_check_meta "SSH_PASSWORD_AUTH"     "SSH-002"     "critical" "Disable SSH password authentication"                          "ssh"         "CIS: SSH password authentication disabled"                    "BSI: SYS.1.3 Strong authentication for admin access"      "STIG: OpenSSH disallow password authentication"             ""
    register_check_meta "SSH_X11"               "SSH-003"     "medium"   "Disable SSH X11 forwarding"                                   "ssh"         "CIS: Limit SSH forwarding features"                           "BSI: SYS.1.3 Minimize exposed SSH features"                "STIG: OpenSSH disable X11 forwarding"                       ""
    register_check_meta "SSH_AGENT_FWD"         "SSH-004"     "medium"   "Disable SSH agent forwarding"                                 "ssh"         "CIS: Limit SSH forwarding features"                           "BSI: SYS.1.3 Protect administrative credentials"           "STIG: OpenSSH disable agent forwarding"                     ""
    register_check_meta "SSH_TCP_FWD"           "SSH-005"     "medium"   "Disable SSH TCP forwarding when not required"                 "ssh"         "CIS: Limit SSH forwarding features"                           "BSI: SYS.1.3 Reduce SSH attack surface"                    "STIG: OpenSSH disable TCP forwarding"                       ""
    register_check_meta "SSH_GRACE_TIME"        "SSH-006"     "medium"   "Restrict SSH login grace time"                                "ssh"         "CIS: SSH session hardening"                                    "BSI: SYS.1.3 Protect remote access sessions"               "STIG: OpenSSH login grace time configuration"               ""
    register_check_meta "SSH_MAX_AUTH"          "SSH-007"     "medium"   "Restrict SSH authentication retries"                          "ssh"         "CIS: SSH authentication retry limits"                         "BSI: SYS.1.3 Resist brute-force on remote admin"           "STIG: OpenSSH MaxAuthTries configuration"                   ""
    register_check_meta "SSH_CRYPTO_POLICY"     "SSH-008"     "high"     "Exclude legacy SSH algorithms"                               "ssh"         "CIS: SSH cryptographic policy / approved algorithms"          "BSI: SYS.1.3 Approved cryptography for SSH"                "STIG: OpenSSH approved ciphers MACs and KEX"                ""
    register_check_meta "SSH_GOOGLE_2FA"        "SSH-009"     "high"     "SSH admin MFA posture"                  "ssh"         "CIS: MFA for privileged remote administration"                "BSI: ORP Identity and access management / MFA"             "STIG: Multifactor administrative remote access"             ""
    register_check_meta "UNATTENDED_UPGRADES"   "PATCH-001"   "high"     "Apply security updates automatically"                         "patching"    "CIS: Automated patching / security updates"                   "BSI: OPS Patch and change management"                      "STIG: Timely installation of security patches"              ""
    register_check_meta "UFW_ACTIVE"            "NET-001"     "high"     "Host firewall active"                                         "network"     "CIS: Host-based firewall enabled"                             "BSI: NET Network filtering on hosts"                       "STIG: Host firewall enabled and managed"                     ""
    register_check_meta "FAIL2BAN"              "NET-002"     "medium"   "Brute-force protection active"                                "network"     "CIS: Protect exposed services from brute-force"               "BSI: Detection and response for repeated login failures"   "STIG: Automated response to repeated failed logons"         ""
    register_check_meta "CLAMAV"                "MAL-001"     "medium"   "Malware scanning capability present"                          "malware"     "CIS: Anti-malware on relevant workloads"                      "BSI: Malware protection for file and mail flows"           "STIG: Anti-malware capability on applicable systems"        ""
    register_check_meta "AUDITD"                "AUDITD-001"  "high"     "Auditd installed and active"                                  "auditd"      "CIS: Audit logging enabled"                                   "BSI: Logging and evidence generation"                      "STIG: auditd service enabled and running"                   ""
    register_check_meta "AUDITD_EXTENDED"       "AUDITD-002"  "medium"   "Extended audit coverage present"                              "auditd"      "CIS: Extended audit rules for key security events"            "BSI: Logging of security-relevant administrative actions"  "STIG: Additional audit rules for privileged changes"        ""
    register_check_meta "AIDE"                  "FIM-001"     "medium"   "File integrity monitoring baseline available"                 "aide"        "CIS: File integrity monitoring"                               "BSI: Integrity protection and verification"                "STIG: File integrity monitoring mechanism configured"       ""
    register_check_meta "APPARMOR"              "MAC-001"     "medium"   "Mandatory access control active"                              "apparmor"    "CIS: Mandatory Access Control framework enabled"              "BSI: Application isolation and least privilege"            "STIG: Mandatory access control active"                      ""
    register_check_meta "SYSCTL"                "KERNEL-001"  "high"     "Kernel and network sysctl baseline applied"                   "sysctl"      "CIS: Kernel and network parameter hardening"                  "BSI: System hardening of kernel and network stack"         "STIG: Kernel runtime parameter hardening"                   ""
    register_check_meta "CORE_DUMPS"            "KERNEL-002"  "medium"   "Core dumps disabled for production baseline"                  "sysctl"      "CIS: Restrict information disclosure via core dumps"          "BSI: Minimize sensitive forensic residue"                  "STIG: Disable unrestricted core dumps"                      ""
    register_check_meta "FSTAB_HARDENING"       "FS-001"      "medium"   "Secure mount options on temporary filesystems"                "filesystem"  "CIS: noexec nosuid nodev on temporary mounts"                 "BSI: Harden temporary and shared storage areas"            "STIG: Secure mount options on temporary storage"            ""
    register_check_meta "MODULE_BLACKLIST"      "KERNEL-003"  "medium"   "Unused kernel modules blacklisted"                            "modules"     "CIS: Reduce kernel attack surface"                            "BSI: Disable unnecessary system functionality"             "STIG: Blacklist unnecessary kernel modules"                 ""
    register_check_meta "PAM_PWQUALITY"         "PAM-001"     "high"     "Password quality policy configured"                           "pam"         "CIS: Password complexity and minimum length"                  "BSI: Password policy enforcement"                          "STIG: Password quality requirements enforced"               ""
    register_check_meta "PAM_FAILLOCK"          "PAM-002"     "high"     "Account lockout on repeated failures configured"              "pam"         "CIS: Account lockout / failed authentication throttling"      "BSI: Protection against guessing attacks"                  "STIG: Consecutive failed logon lockout"                     ""
    register_check_meta "ROOT_LOCKED"           "ACC-001"     "medium"   "Local root account locked for direct login"                   "pam"         "CIS: Secure privileged account handling"                      "BSI: Controlled use of privileged accounts"                "STIG: Restrict direct privileged account logon"             ""
    register_check_meta "LOGIN_BANNER"          "BANNER-001"  "low"       "Authorized-use banner configured"                             "banner"      "CIS: Warning banners"                                         "BSI: Legal and compliance login notice"                    "STIG: Display approved login banner"                        ""
    register_check_meta "SUDOERS_TTY"           "SUDO-001"    "medium"   "tty_tickets configured for sudo sessions"                     "sudoers"     "CIS: Secure sudo behavior"                                    "BSI: Separation of privileged sessions"                    "STIG: Privileged session reauthentication behavior"         ""
    register_check_meta "SERVICE_UMASK" "UMASK-002" "medium" "Selected service permissions" "umask" "Service permissions" "Access control" "Least privilege" ""
    register_check_meta "LOGIN_UMASK"           "UMASK-001"   "high"     "Restrictive login umask configured"                  "umask"       "CIS: Default permissions / umask baseline"                    "BSI: Secure default file permissions"                      "STIG: Default creation permissions hardened"                ""
    register_check_meta "SUID_SGID_BASELINE"    "FS-002"      "medium"   "SUID/SGID baseline inventory present"                         "filesystem"  "CIS: Monitor privileged executables"                          "BSI: Detect unauthorized privilege surfaces"               "STIG: Inventory and review privileged executables"          ""
    register_check_meta "NTP"                   "TIME-001"    "medium"   "Reliable time synchronization active"                         "time"        "CIS: Time synchronization"                                    "BSI: Reliable system time"                                 "STIG: Authoritative time source configured"                 ""
}

resolve_current_script_path() {
    local src_path="${BASH_SOURCE[0]}"
    if [[ "$src_path" != /* ]]; then
        src_path="$(cd "$(dirname "$src_path")" && pwd -P)/$(basename "$src_path")"
    fi
    printf '%s\n' "$src_path"
}

ensure_governance_directories() {
    $DRY_RUN && return 0
    [[ ! -L $GOVERNANCE_REPORT_DIR ]] || return 1
    if [[ -d $GOVERNANCE_REPORT_DIR ]]; then
        [[ $(stat -c %u "$GOVERNANCE_REPORT_DIR") == "$EUID" ]] || return 1
        chmod 700 "$GOVERNANCE_REPORT_DIR" || return 1
    else
        mkdir -m 700 -- "$GOVERNANCE_REPORT_DIR" || return 1
    fi
    local report
    for report in "$COMPLIANCE_REPORT" "$COMPLIANCE_REPORT_PDF" "$COMPLIANCE_REPORT_PDF_PROTECTED" "$ROLLBACK_ACTION_REPORT" \
                  "$SCRIPT_LOG_FILE" "$TRANSACTION_LOG" "$BASELINE_SNAPSHOT" "$IDEMPOTENCE_LOG" "$AIDE_INIT_LOG" "$SUID_SGID_AUDIT_REPORT"; do
        [[ ! -L $report && ( ! -e $report || -f $report ) ]] || return 1
        if [[ -f $report ]]; then [[ $(stat -c %h "$report") == 1 ]] && chmod 600 "$report" || return 1; fi
    done
}

load_embedded_exception_definitions() {
    EXCEPTION_MODE_BY_ID=()
    EXCEPTION_REASON_BY_ID=()

    local stable mode reason legacy
    for stable in "${!EMBEDDED_EXCEPTION_MODE[@]}"; do
        mode="${EMBEDDED_EXCEPTION_MODE[$stable],,}"
        legacy="${CHECK_LEGACY_BY_STABLE_ID[$stable]:-}"
        if [[ -z "$legacy" ]]; then
            warn "Ignoring embedded exception mode for unknown check ID: $stable"
            continue
        fi
        local until="${EMBEDDED_EXCEPTION_UNTIL[$stable]:-}"
        if [[ -n $until ]]; then
            if [[ ! $until =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ || $(date -u -d "$until" +%F 2>/dev/null) != "$until" || $until < $(date -u +%F) ]]; then
                warn "$stable · $(ui 'Ausnahme abgelaufen oder ungültig' 'Expired or invalid exception') ($until)"
                continue
            fi
        fi
        case "$mode" in
            disable|warn|assessment-only) EXCEPTION_MODE_BY_ID["$stable"]="$mode" ;;
            *) warn "Ignoring unsupported embedded exception mode for $stable: ${EMBEDDED_EXCEPTION_MODE[$stable]}" ;;
        esac
    done

    for stable in "${!EMBEDDED_EXCEPTION_REASON[@]}"; do
        reason="${EMBEDDED_EXCEPTION_REASON[$stable]}"
        legacy="${CHECK_LEGACY_BY_STABLE_ID[$stable]:-}"
        if [[ -z "$legacy" ]]; then
            warn "Ignoring embedded exception reason for unknown check ID: $stable"
            continue
        fi
        if [[ -n ${EXCEPTION_MODE_BY_ID[$stable]:-} ]]; then EXCEPTION_REASON_BY_ID["$stable"]="$reason"; fi
    done
}

ensure_governance_files() {
    ensure_governance_directories || return 1
}

reload_governance_state() {
    init_check_catalog_metadata
    load_embedded_exception_definitions
}

emit_embedded_check_catalog() {
    local legacy stable severity title section cis bsi stig notes
    printf '# embedded check catalog from this script (v%s)
' "$SCRIPT_VERSION"
    printf '# stable_id	legacy_key	severity	title	section	cis_controls	bsi_controls	stig_controls	notes
'
    for legacy in $(printf '%s\n' "${!CHECK_STABLE_ID[@]}" | sort); do
        stable="${CHECK_STABLE_ID[$legacy]}"
        severity="${CHECK_SEVERITY[$legacy]}"
        title="${CHECK_TITLE[$legacy]}"
        section="${CHECK_SECTION[$legacy]}"
        cis="${CHECK_CIS[$legacy]}"
        bsi="${CHECK_BSI[$legacy]}"
        stig="${CHECK_STIG[$legacy]}"
        notes="${CHECK_NOTES[$legacy]}"
        printf '%s	%s	%s	%s	%s	%s	%s	%s	%s
'             "$stable" "$legacy" "$severity" "$title" "$section" "$cis" "$bsi" "$stig" "$notes"
    done
}

emit_embedded_exceptions_view() {
    local stable mode reason legacy
    printf '# embedded exceptions from this script
'
    printf '# edit the EMBEDDED_EXCEPTION_MODE / EMBEDDED_EXCEPTION_REASON blocks inside the script
'
    printf '# stable_id	mode	reason	legacy_key	title
'
    for stable in $(printf '%s\n' "${!CHECK_LEGACY_BY_STABLE_ID[@]}" | sort); do
        mode="${EXCEPTION_MODE_BY_ID[$stable]:-}"
        reason="${EXCEPTION_REASON_BY_ID[$stable]:-} ${EMBEDDED_EXCEPTION_UNTIL[$stable]:-}"
        [[ -n "$mode" ]] || continue
        legacy="${CHECK_LEGACY_BY_STABLE_ID[$stable]}"
        printf '%s	%s	%s	%s	%s
'             "$stable" "${mode:-<unset>}" "${reason:-<unset>}" "$legacy" "$(lookup_check_title "$legacy")"
    done
}

show_generated_text() {
    local title="$1" generator_func="$2" tmp
    tmp=$(mktemp_tracked)
    "$generator_func" > "$tmp"
    show_text_file "$title" "$tmp"
}

open_embedded_script_editor() {
    local title="$1" focus_hint="$2" editor script_path
    echo
    echo -e "${C_BOLD}${title}${C_RESET}"
    script_path="$(resolve_current_script_path)"
    echo "Path: $script_path"
    [[ -n "$focus_hint" ]] && echo "Hint: search for $focus_hint"
    editor="$(preferred_editor 2>/dev/null || true)"
    if [[ -z "$editor" ]]; then
        warn "No editor found (EDITOR/nano/vim/vi)."
        read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _
        return 1
    fi
    if [[ ! -w "$script_path" ]]; then
        warn "Script file is not writable: $script_path"
        read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _
        return 1
    fi
    "$editor" "$script_path"
    reload_governance_state
    return 0
}

lookup_check_stable_id() {
    local legacy_id="$1"
    printf '%s\n' "${CHECK_STABLE_ID[$legacy_id]:-$legacy_id}"
}

lookup_check_severity() {
    local legacy_id="$1"
    printf '%s\n' "${CHECK_SEVERITY[$legacy_id]:-medium}"
}

lookup_check_title() {
    local legacy_id="$1"
    if [[ -n "${CHECK_TITLE[$legacy_id]:-}" ]]; then
        printf '%s\n' "${CHECK_TITLE[$legacy_id]}"
    else
        printf '%s\n' "$legacy_id"
    fi
}

lookup_check_controls_compact() {
    local legacy_id="$1"
    printf 'CIS=%s | BSI=%s | STIG=%s\n' \
        "${CHECK_CIS[$legacy_id]:-n/a}" \
        "${CHECK_BSI[$legacy_id]:-n/a}" \
        "${CHECK_STIG[$legacy_id]:-n/a}"
}

get_section_related_checks() {
    case "$1" in
        ssh_key|configure_ssh_key_and_users) echo "SSH_KEY_GEN" ;;
        upgrades|unattended_upgrades|configure_unattended_upgrades) echo "UNATTENDED_UPGRADES" ;;
        ssh|ssh_hardening|ssh_baseline|configure_ssh_hardening) echo "SSH_HARDENING SSH_ROOT_LOGIN SSH_PASSWORD_AUTH SSH_X11 SSH_AGENT_FWD SSH_TCP_FWD SSH_GRACE_TIME SSH_MAX_AUTH SSH_CRYPTO_POLICY" ;;
        ssh_crypto) echo "SSH_CRYPTO_POLICY" ;;
        2fa|ssh_google_2fa|google_2fa|ssh_2fa|configure_google_2fa) echo "SSH_GOOGLE_2FA" ;;
        ufw|configure_ufw) echo "UFW_ACTIVE" ;;
        fail2ban|configure_fail2ban) echo "FAIL2BAN" ;;
        clamav|configure_clamav) echo "CLAMAV" ;;
        auditd|audit|configure_auditd) echo "AUDITD AUDITD_EXTENDED" ;;
        aide|configure_aide) echo "AIDE" ;;
        apparmor|configure_apparmor_enforce) echo "APPARMOR" ;;
        sysctl|configure_sysctl) echo "SYSCTL" ;;
        coredumps|core_dumps|configure_core_dumps) echo "CORE_DUMPS" ;;
        journald|configure_journald) echo "" ;;
        fstab|filesystem|configure_filesystem_hardening) echo "FSTAB_HARDENING" ;;
        modules|module_blacklist|configure_module_blacklist) echo "MODULE_BLACKLIST" ;;
        pam|pam_hardening|configure_pam_hardening) echo "PAM_PWQUALITY PAM_FAILLOCK ROOT_LOCKED" ;;
        banner|banners|configure_login_banners) echo "LOGIN_BANNER" ;;
        sudoers|sudoers_tty|configure_sudoers_tty) echo "SUDOERS_TTY" ;;
        login_umask|umask|system_umask|configure_login_umask) echo "LOGIN_UMASK SERVICE_UMASK" ;;
        suid_sgid|suidsgid|configure_suid_sgid_inventory) echo "SUID_SGID_BASELINE" ;;
        ntp) echo "NTP" ;;
        *) echo "" ;;
    esac
}

get_exception_mode_for_legacy_check() {
    local legacy_id="$1" stable_id
    stable_id="$(lookup_check_stable_id "$legacy_id")"
    printf '%s\n' "${EXCEPTION_MODE_BY_ID[$stable_id]:-}"
}

get_exception_reason_for_legacy_check() {
    local legacy_id="$1" stable_id
    stable_id="$(lookup_check_stable_id "$legacy_id")"
    printf '%s\n' "${EXCEPTION_REASON_BY_ID[$stable_id]:-}"
}

section_skip_record_desc() {
    if [[ -n "${LAST_SECTION_SKIP_REASON:-}" ]]; then
        printf 'Skipped via exception (%s: %s)\n' "${LAST_SECTION_SKIP_MODE:-unknown}" "${LAST_SECTION_SKIP_REASON}"
    else
        printf 'Skipped via config\n'
    fi
}

rollback_report_reset() {
    ROLLBACK_ITEMS_REVERTED=()
    ROLLBACK_ITEMS_FAILED=()
    ROLLBACK_ITEMS_MANUAL=()
    ROLLBACK_ITEMS_EXPECT_RED=()
}

rollback_report_add_unique() {
    local -n report_items="$1"
    local message="$2" item
    for item in "${report_items[@]}"; do
        [[ "$item" == "$message" ]] && return 0
    done
    report_items+=("$message")
}

rollback_report_reverted()   { rollback_report_add_unique "ROLLBACK_ITEMS_REVERTED" "$1"; }
rollback_report_failed()     { rollback_report_add_unique "ROLLBACK_ITEMS_FAILED" "$1"; }
rollback_report_manual()     { rollback_report_add_unique "ROLLBACK_ITEMS_MANUAL" "$1"; }
rollback_report_expect_red() { rollback_report_add_unique "ROLLBACK_ITEMS_EXPECT_RED" "$1"; }

register_expected_red_for_component() {
    local component="$1" legacy stable title severity
    for legacy in $(get_section_related_checks "$component"); do
        [[ -n "$legacy" ]] || continue
        stable="$(lookup_check_stable_id "$legacy")"
        title="$(lookup_check_title "$legacy")"
        severity="$(lookup_check_severity "$legacy")"
        rollback_report_expect_red "${stable} (${severity}) ${title}"
    done
}

write_rollback_action_report() {
    ensure_governance_directories || return 1
    mkdir -p "$(dirname "$ROLLBACK_ACTION_REPORT")" 2>/dev/null || true
    {
        echo "Rollback action report ($(date '+%Y-%m-%d %H:%M:%S'))"
        echo
        echo "[REVERTED]"
        if (( ${#ROLLBACK_ITEMS_REVERTED[@]} == 0 )); then
            echo "none"
        else
            printf '%s\n' "${ROLLBACK_ITEMS_REVERTED[@]}"
        fi
        echo
        echo "[FAILED]"
        if (( ${#ROLLBACK_ITEMS_FAILED[@]} == 0 )); then
            echo "none"
        else
            printf '%s\n' "${ROLLBACK_ITEMS_FAILED[@]}"
        fi
        echo
        echo "[MANUAL_REVIEW]"
        if (( ${#ROLLBACK_ITEMS_MANUAL[@]} == 0 )); then
            echo "none"
        else
            printf '%s\n' "${ROLLBACK_ITEMS_MANUAL[@]}"
        fi
        echo
        echo "[CHECKS_TO_REPEAT]"
        if (( ${#ROLLBACK_ITEMS_EXPECT_RED[@]} == 0 )); then
            echo "none"
        else
            printf '%s\n' "${ROLLBACK_ITEMS_EXPECT_RED[@]}"
        fi
        echo
        echo "# Reassess the affected controls with --assess --details."
    } > "$ROLLBACK_ACTION_REPORT"
}

write_compliance_report() {
    $DRY_RUN && return 0
    $ASSESS_ONLY && return 0
    ensure_governance_directories || return 1
    local tmp
    tmp=$(mktemp "$GOVERNANCE_REPORT_DIR/.report.XXXXXXXX") || return 1
    local id entry raw desc normalized stable severity title mode reason cis bsi stig section
    {
        printf '# compliance report generated by security_script.sh v%s at %s\n' "$SCRIPT_VERSION" "$(date '+%Y-%m-%d %H:%M:%S')"
        printf 'stable_id\tlegacy_key\tseverity\tstatus_raw\tstatus_matrix\texception_mode\ttitle\tsection\tcis_controls\tbsi_controls\tstig_controls\texception_reason\tdetails\n'
        for id in "${ASSESS_ORDER[@]}"; do
            entry="${ASSESS_RESULTS[$id]:-}"
            [[ -n "$entry" ]] || continue
            raw="${entry%%:*}"
            desc="${entry#*:}"
            normalized="$(normalize_matrix_status "$raw")"
            stable="${ASSESS_META_STABLE_ID[$id]:-$(lookup_check_stable_id "$id")}"
            severity="${ASSESS_META_SEVERITY[$id]:-$(lookup_check_severity "$id")}"
            title="${ASSESS_META_TITLE[$id]:-$(lookup_check_title "$id")}"
            mode="${ASSESS_META_MODE[$id]:-}"
            reason="${ASSESS_META_REASON[$id]:-}"
            section="${CHECK_SECTION[$id]:-unknown}"
            cis="${CHECK_CIS[$id]:-n/a}"
            bsi="${CHECK_BSI[$id]:-n/a}"
            stig="${CHECK_STIG[$id]:-n/a}"
            printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
                "$stable" "$id" "$severity" "$raw" "$normalized" "$mode" "$title" "$section" \
                "$cis" "$bsi" "$stig" "$reason" "$(printf '%s' "$desc" | tr '\t' ' ' | tr '\n' ' ')"
        done
    } > "$tmp" && mv -fT -- "$tmp" "$COMPLIANCE_REPORT" || { rm -f -- "$tmp"; return 1; }
}

preferred_editor() {
    local candidate
    for candidate in "${EDITOR:-}" nano vim vi; do
        [[ -n "$candidate" ]] || continue
        command -v "$candidate" >/dev/null 2>&1 && { printf '%s\n' "$candidate"; return 0; }
    done
    return 1
}

describe_action() {
    local key="$1"
    case "$UI_LANG:$key" in
        de:ssh_key) info "SSH-Schlüssel ersetzen Passwort-Logins durch starke, kryptografische Anmeldung und senken das Risiko von Brute-Force-Angriffen. Das ist die empfohlene Basis für einen sicheren Remote-Zugang." ;;
        en:ssh_key) info "SSH keys replace password logins with strong cryptographic authentication and reduce brute-force risk. This is the recommended baseline for secure remote access." ;;
        de:msmtp) info "MSMTP ermöglicht Mail-Benachrichtigungen des Systems, etwa für Reports oder Warnungen. Das ist hilfreich für Monitoring, aber keine Kernmaßnahme für jedes System." ;;
        en:msmtp) info "MSMTP enables system email notifications for reports and alerts. This is useful for monitoring, but not a core measure for every system." ;;
        de:ssh_hardening) info "SSH-Hardening reduziert unnötige Angriffsflächen wie Passwort-Login, Agent-Forwarding oder großzügige Timeouts. So wird der wichtigste Fernzugang des Servers deutlich robuster." ;;
        en:ssh_hardening) info "SSH hardening reduces attack surface by disabling risky options like password login, agent forwarding or loose timeouts. This makes the server's primary remote access much more robust." ;;
        de:twofa) info "Zwei-Faktor-Authentifizierung schützt den SSH-Zugang zusätzlich, falls ein Passwort oder Schlüssel kompromittiert wird. Sie ist wirksam, aber eher für gezielte Sicherheitsanforderungen oder exponierte Systeme gedacht." ;;
        en:twofa) info "Two-factor authentication adds an extra protection layer for SSH if a password or key is compromised. It is effective, but more suited to stricter requirements or exposed systems." ;;
        de:sshguard) info "SSHGuard ist ein zusätzlicher leichter Schutz gegen Brute-Force-Angriffe auf SSH. Er ist nützlich, aber bei bereits gut konfiguriertem Fail2ban oft optional." ;;
        en:sshguard) info "SSHGuard is an additional lightweight protection against SSH brute-force attacks. It is useful, but often optional when Fail2ban is already configured well." ;;
        de:journald) info "Eine Begrenzung der Journald-Größe verhindert, dass Logs unkontrolliert den Datenträger füllen. Das stabilisiert den Betrieb und schützt vor Speicherplatzproblemen durch Logfluten." ;;
        en:journald) info "Limiting journald size prevents logs from consuming disk space without bounds. This improves operational stability and protects against log-driven storage exhaustion." ;;
        de:clamav) info "ClamAV kann Dateien und Uploads auf bekannte Schadsoftware prüfen und ist besonders auf File- oder Mail-Servern nützlich. Auf reinen Minimalservern ist es eher optional als Pflicht." ;;
        en:clamav) info "ClamAV can scan files and uploads for known malware and is especially useful on file or mail servers. On minimal servers it is more optional than mandatory." ;;
        de:auditd) info "auditd zeichnet sicherheitsrelevante Systemereignisse detailliert auf und unterstützt spätere Analyse sowie Compliance. Es ist besonders wertvoll, wenn Änderungen oder Angriffe nachvollzogen werden müssen." ;;
        en:auditd) info "auditd records security-relevant system events in detail and supports later analysis and compliance. It is especially valuable when changes or attacks must be traceable." ;;
        de:aide) info "AIDE erstellt eine Integritäts-Baseline wichtiger Dateien und erkennt spätere Manipulationen oder unerwartete Änderungen. Das hilft besonders bei forensischer Nachvollziehbarkeit und langfristiger Systemkontrolle." ;;
        en:aide) info "AIDE builds an integrity baseline for important files and detects later tampering or unexpected changes. This is especially helpful for forensic traceability and long-term system control." ;;
        de:apparmor) info "AppArmor begrenzt, was Prozesse auf dem System tun dürfen, und reduziert so die Folgen kompromittierter Dienste. Das ist ein starker zusätzlicher Schutz, wenn die Profile sauber laufen." ;;
        en:apparmor) info "AppArmor limits what processes on the system are allowed to do and reduces the impact of compromised services. This is a strong additional control when profiles run cleanly." ;;
        de:filesystem) info "Sichere Mount-Optionen wie noexec, nosuid und nodev erschweren Missbrauch temporärer Dateisysteme. Das senkt das Risiko, dass Schadcode aus typischen Ablageorten direkt ausgeführt wird." ;;
        en:filesystem) info "Secure mount options such as noexec, nosuid and nodev make abuse of temporary filesystems harder. This reduces the chance that malicious code is executed directly from common staging locations." ;;
        de:modules) info "Das Blacklisting ungenutzter Kernel-Module verringert die Angriffsfläche des Systems. Was nicht geladen werden kann, kann auch nicht so leicht missbraucht werden." ;;
        en:modules) info "Blacklisting unused kernel modules reduces the system's attack surface. What cannot be loaded is harder to abuse." ;;
    esac
}

describe_detail() {
    local key="$1"
    case "$UI_LANG:$key" in
        de:clamav_freshclam) info "freshclam lädt aktuelle Signaturen herunter, damit ClamAV neue Malware erkennen kann. Ohne frische Signaturen sinkt der Nutzen des Scanners deutlich." ;;
        en:clamav_freshclam) info "freshclam downloads current signatures so ClamAV can detect newer malware. Without fresh signatures, the scanner is much less useful." ;;
        de:modules_blacklist) info "Ungenutzte Kernel-Module zu sperren reduziert die Angriffsfläche des laufenden Kernels. Das ist besonders sinnvoll, wenn bestimmte Altprotokolle oder Dateisysteme nie gebraucht werden." ;;
        en:modules_blacklist) info "Blocking unused kernel modules reduces the attack surface of the running kernel. This is especially useful when legacy protocols or filesystems are never needed." ;;
        de:aide_reinit) info "Eine neue AIDE-Baseline ersetzt den bisherigen Referenzzustand. Das sollte nur nach bewusst geprüften Änderungen gemacht werden, sonst werden Manipulationen versehentlich als normal übernommen." ;;
        en:aide_reinit) info "A new AIDE baseline replaces the previous reference state. Do this only after consciously verified changes, otherwise tampering may accidentally be accepted as normal." ;;
    esac
}

tr_msg() {
    local key="$1"
    case "$UI_LANG:$key" in
        de:profile_prompt) echo "Härtungsprofil wählen:" ;;
        en:profile_prompt) echo "Select hardening profile:" ;;
        de:profile_default) echo "Profil [2]: " ;;
        en:profile_default) echo "Profile [2]: " ;;
        de:profile_safe) echo "safe           (vorsichtig, weniger invasiv)" ;;
        en:profile_safe) echo "safe           (conservative, less invasive)" ;;
        de:profile_server) echo "server         (empfohlene Standard-Baseline)" ;;
        en:profile_server) echo "server         (recommended default baseline)" ;;
        de:profile_strict) echo "strict         (strenger, inkl. AIDE ohne Timeout)" ;;
        en:profile_strict) echo "strict         (stricter, incl. AIDE without timeout)" ;;
        de:profile_container) echo "container-host (für Docker/Podman-Hosts optimiert)" ;;
        en:profile_container) echo "container-host (optimized for Docker/Podman hosts)" ;;
        de:profile_nextcloud) echo "nextcloud-host (AIDE ohne Timeout, Nextcloud-freundlich)" ;;
        en:profile_nextcloud) echo "nextcloud-host (AIDE without timeout, Nextcloud-friendly)" ;;
        de:profile_invalid) echo "Ungültiges Profil. Erlaubt: safe|server|strict|container-host|nextcloud-host" ;;
        en:profile_invalid) echo "Invalid profile. Allowed: safe|server|strict|container-host|nextcloud-host" ;;
        de:profile_selected) echo "Aktives Profil" ;;
        en:profile_selected) echo "Active profile" ;;
        de:interactive_plan_recommended) echo "Empfohlene Maßnahmen für diesen Server" ;;
        en:interactive_plan_recommended) echo "Recommended settings for this server" ;;
        de:interactive_plan_step) echo "Wähle die gewünschten Abschnitte aus." ;;
        en:interactive_plan_step) echo "Choose the sections to configure." ;;
        de:interactive_plan_expert) echo "Interaktive Strategie: Expertenmodus mit Profilen" ;;
        en:interactive_plan_expert) echo "Interactive strategy: expert mode with profiles" ;;
        de:context_detected_prefix) echo "Kontext anhand laufender Container erkannt" ;;
        en:context_detected_prefix) echo "Context detected from running containers" ;;
        de:context_recommend_prefix) echo "Auf diesem Host zusätzlich empfohlen" ;;
        en:context_recommend_prefix) echo "Additionally recommended on this host" ;;
        de:context_no_match) echo "Kein spezieller Datei-/Mail-/Nextcloud-Kontext per docker ps -a erkannt" ;;
        en:context_no_match) echo "No special file/mail/Nextcloud context detected via docker ps -a" ;;
        de:skip_list_prefix) echo "In diesem Modus übersprungen" ;;
        en:skip_list_prefix) echo "Skipped in this mode" ;;
        de:aide_timeout_disabled) echo "AIDE-Init-Timeout: deaktiviert" ;;
        en:aide_timeout_disabled) echo "AIDE init timeout: disabled" ;;
        de:aide_timeout_prefix) echo "AIDE-Init-Timeout" ;;
        en:aide_timeout_prefix) echo "AIDE init timeout" ;;
        de:relevant_logs) echo "Relevante Security-/Rollback-Logs:" ;;
        en:relevant_logs) echo "Relevant security / rollback logs:" ;;
        de:log_changes_label) echo "Skript-Änderungen" ;;
        en:log_changes_label) echo "Script changes" ;;
        de:txlog_label) echo "Transaktionslog" ;;
        en:txlog_label) echo "Transaction log" ;;
        de:aborted_ctrlc) echo "Vorgang durch Benutzer mit Strg+C abgebrochen." ;;
        en:aborted_ctrlc) echo "Operation aborted by user with Ctrl+C." ;;
        *) echo "$key" ;;
    esac
}

select_ui_language() {
    if ! $CLI_LANG_SET && (( ORIGINAL_ARGC == 0 )); then
        local lang_choice
        read_tty -rp "Deutsch [1] / English [2]  " lang_choice
        if [[ $lang_choice == 2 ]]; then UI_LANG=en; else UI_LANG=de; fi
    fi
}

normalize_csv_list() {
    local raw="$1" item out=""
    IFS=',' read -r -a _items <<< "$raw"
    for item in "${_items[@]}"; do
        item="${item// /}"
        [[ -z "$item" ]] && continue
        [[ ",$out," == *",$item,"* ]] && continue
        [[ -n "$out" ]] && out+=","
        out+="$item"
    done
    echo "$out"
}

append_skip_sections() {
    local current="${AUTO_SKIP_SECTIONS:-}" add="$1" item
    IFS=',' read -r -a _items <<< "$add"
    for item in "${_items[@]}"; do
        item="${item// /}"
        [[ -z "$item" ]] && continue
        [[ ",$current," == *",$item,"* ]] || current="${current:+$current,}$item"
    done
    AUTO_SKIP_SECTIONS="$(normalize_csv_list "$current")"
}

validate_profile_name() {
    case "$1" in
        safe|server|strict|container-host|nextcloud-host) return 0 ;;
        *) return 1 ;;
    esac
}

select_hardening_profile() {
    $PROFILE_SELECTED && return 0
    $ROLLBACK_MODE && return 0
    $SELECTIVE_REMOVE_MODE && return 0
    $ASSESS_ONLY && return 0
    if (( ORIGINAL_ARGC == 0 )) && ! $EXPERT_PROFILE_MODE; then
        return 0
    fi
    if (( ORIGINAL_ARGC == 0 )); then
        echo
        echo -e "${C_BOLD}${C_CYAN}$(tr_msg profile_prompt)${C_RESET}"
        echo "  1) $(tr_msg profile_safe)"
        echo "  2) $(tr_msg profile_server)"
        echo "  3) $(tr_msg profile_strict)"
        echo "  4) $(tr_msg profile_container)"
        echo "  5) $(tr_msg profile_nextcloud)"
        local profile_choice=""
        while true; do
            read_tty -rp "$(tr_msg profile_default)" profile_choice
            profile_choice=${profile_choice:-2}
            case "$profile_choice" in
                1) ACTIVE_PROFILE="safe"; break ;;
                2) ACTIVE_PROFILE="server"; break ;;
                3) ACTIVE_PROFILE="strict"; break ;;
                4) ACTIVE_PROFILE="container-host"; break ;;
                5) ACTIVE_PROFILE="nextcloud-host"; break ;;
                *) warn "$(tr_msg profile_invalid)" ;;
            esac
        done
        PROFILE_SELECTED=true
    fi
}

normalize_space_csv() {
    printf '%s' "$1" | sed 's/^[[:space:],]*//; s/[[:space:],]*$//; s/[[:space:]]*,[[:space:]]*/,/g; s/,,*/,/g'
}

detect_host_runtime_context() {
    HOST_HAS_DOCKER=false
    HOST_HAS_PODMAN=false
    HOST_CONTEXT_ROLE_FILE=false
    HOST_CONTEXT_ROLE_MAIL=false
    HOST_CONTEXT_ROLE_NEXTCLOUD=false
    HOST_CONTEXT_CONTAINER_HINTS=""
    HOST_CONTEXT_EXTRA_RECOMMENDATIONS=""

    local lines="" line="" combined="" list="" extra=""
    local docker_output="" podman_output="" docker_ok=false podman_ok=false
    local probe=""

    if command -v docker >/dev/null 2>&1; then
        probe=$(timeout 8 docker ps -a --format '{{.Image}} {{.Names}}' 2>/dev/null || true)
        if [[ -n "$probe" ]]; then
            docker_ok=true
            HOST_HAS_DOCKER=true
            docker_output="$probe"
        else
            probe=$(timeout 8 docker container ls -a --format '{{.Image}} {{.Names}}' 2>/dev/null || true)
            if [[ -n "$probe" ]]; then
                docker_ok=true
                HOST_HAS_DOCKER=true
                docker_output="$probe"
            fi
        fi
    fi

    if command -v podman >/dev/null 2>&1; then
        probe=$(timeout 8 podman ps -a --format '{{.Image}} {{.Names}}' 2>/dev/null || true)
        if [[ -n "$probe" ]]; then
            podman_ok=true
            HOST_HAS_PODMAN=true
            podman_output="$probe"
        else
            probe=$(timeout 8 podman container ls -a --format '{{.Image}} {{.Names}}' 2>/dev/null || true)
            if [[ -n "$probe" ]]; then
                podman_ok=true
                HOST_HAS_PODMAN=true
                podman_output="$probe"
            fi
        fi
    fi

    if $docker_ok; then
        lines+="$docker_output"$'\n'
    fi
    if $podman_ok; then
        lines+="$podman_output"$'\n'
    fi

    # Fallback heuristics if container listing was unavailable or empty.
    if [[ -z "$lines" ]]; then
        if command -v docker >/dev/null 2>&1; then
            probe=$(timeout 8 docker volume ls --format '{{.Name}}' 2>/dev/null || true)
            if [[ -n "$probe" ]]; then
                while IFS= read -r line; do
                    [[ -n "$line" ]] || continue
                    lines+="volume:${line} ${line}"$'\n'
                done <<< "$probe"
            fi
        fi
        if command -v podman >/dev/null 2>&1; then
            probe=$(timeout 8 podman volume ls --format '{{.Name}}' 2>/dev/null || true)
            if [[ -n "$probe" ]]; then
                while IFS= read -r line; do
                    [[ -n "$line" ]] || continue
                    lines+="volume:${line} ${line}"$'\n'
                done <<< "$probe"
            fi
        fi
    fi

    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        combined=$(printf '%s' "$line" | tr '[:upper:]' '[:lower:]')
        if [[ "$combined" == *nextcloud* ]]; then
            HOST_CONTEXT_ROLE_NEXTCLOUD=true
            HOST_CONTEXT_ROLE_FILE=true
        fi
        if [[ "$combined" == *nextcloud* || "$combined" == *owncloud* || "$combined" == *seafile* || "$combined" == *immich* || "$combined" == *paperless* || "$combined" == *syncthing* || "$combined" == *filebrowser* || "$combined" == *filestash* || "$combined" == *cloudreve* || "$combined" == *drive* || "$combined" == *files* ]]; then
            HOST_CONTEXT_ROLE_FILE=true
        fi
        if [[ "$combined" == *mailcow* || "$combined" == *mailu* || "$combined" == *postfix* || "$combined" == *dovecot* || "$combined" == *roundcube* || "$combined" == *stalwart* || "$combined" == *rspamd* || "$combined" == *smtp* || "$combined" == *imap* ]]; then
            HOST_CONTEXT_ROLE_MAIL=true
        fi
        if [[ "$combined" == *nextcloud* || "$combined" == *mailcow* || "$combined" == *mailu* || "$combined" == *paperless* || "$combined" == *immich* || "$combined" == *seafile* || "$combined" == *owncloud* ]]; then
            list+=",${line##* }"
        fi
    done <<< "$lines"

    list=$(normalize_space_csv "$list")
    HOST_CONTEXT_CONTAINER_HINTS="$list"

    if $HOST_CONTEXT_ROLE_FILE || $HOST_CONTEXT_ROLE_MAIL; then
        extra+=",clamav"
    fi
    if $HOST_CONTEXT_ROLE_NEXTCLOUD || $HOST_CONTEXT_ROLE_MAIL; then
        extra+=",auditd,aide"
    fi
    extra=$(normalize_csv_list "$extra")
    HOST_CONTEXT_EXTRA_RECOMMENDATIONS="$extra"
}

apply_profile_defaults() {
    $ROLLBACK_MODE && return 0
    $SELECTIVE_REMOVE_MODE && return 0
    local profile="${AUTO_PROFILE:-$ACTIVE_PROFILE}"
    validate_profile_name "$profile" || { warn "$(tr_msg profile_invalid)"; return 1; }
    ACTIVE_PROFILE="$profile"

    if $INTERACTIVE_RECOMMENDED_MODE; then
        append_skip_sections "ssh_key,msmtp,2fa,sshguard,fstab,modules,apparmor"
        # Recommended mode should actively offer minimum baseline fixes for real RED findings.
        # Keep only clearly optional extras skipped here; do not skip auditd/AIDE baseline fixes.
        local recommended_extra="${HOST_CONTEXT_EXTRA_RECOMMENDATIONS:-}"
        local base_optional="clamav"
        local item
        for item in ${base_optional//,/ }; do
            [[ ",$recommended_extra," == *",$item,"* ]] || append_skip_sections "$item"
        done
    fi

    case "$ACTIVE_PROFILE" in
        safe)
            append_skip_sections "msmtp,2fa,auditd,aide,sshguard"
            [[ "$AIDE_INIT_TIMEOUT" == "$AIDE_INIT_TIMEOUT_DEFAULT" ]] && AIDE_INIT_TIMEOUT=900
            ;;
        server)
            :
            ;;
        strict)
            [[ "$AIDE_INIT_TIMEOUT" == "$AIDE_INIT_TIMEOUT_DEFAULT" ]] && AIDE_INIT_TIMEOUT=0
            ;;
        container-host)
            append_skip_sections "msmtp,2fa,clamav,aide"
            [[ "$AIDE_INIT_TIMEOUT" == "$AIDE_INIT_TIMEOUT_DEFAULT" ]] && AIDE_INIT_TIMEOUT=900
            ;;
        nextcloud-host)
            append_skip_sections "msmtp,2fa"
            [[ "$AIDE_INIT_TIMEOUT" == "$AIDE_INIT_TIMEOUT_DEFAULT" ]] && AIDE_INIT_TIMEOUT=0
            ;;
    esac

    if $INTERACTIVE_RECOMMENDED_MODE; then
        info "$(tr_msg interactive_plan_recommended)"
        if [[ -n "${HOST_CONTEXT_CONTAINER_HINTS:-}" ]]; then
            info "$(tr_msg context_detected_prefix): ${HOST_CONTEXT_CONTAINER_HINTS}"
        fi
        if [[ -n "${HOST_CONTEXT_EXTRA_RECOMMENDATIONS:-}" ]]; then
            info "$(tr_msg context_recommend_prefix): ${HOST_CONTEXT_EXTRA_RECOMMENDATIONS}"
        else
            info "$(tr_msg context_no_match)"
        fi
        [[ -n "${AUTO_SKIP_SECTIONS:-}" ]] && info "$(tr_msg skip_list_prefix): $AUTO_SKIP_SECTIONS"
        return 0
    fi

    if $INTERACTIVE_STEP_MODE && ! $EXPERT_PROFILE_MODE; then
        info "$(tr_msg interactive_plan_step)"
        return 0
    fi

    if $EXPERT_PROFILE_MODE; then
        info "$(tr_msg interactive_plan_expert)"
    fi

    if $PROFILE_SELECTED || $AUTO_MODE || $EXPERT_PROFILE_MODE; then
        info "$(tr_msg profile_selected): $ACTIVE_PROFILE"
        [[ -n "${AUTO_SKIP_SECTIONS:-}" ]] && info "$(ui 'Ausgelassen' 'Skipped') $AUTO_SKIP_SECTIONS"
        if [[ "$AIDE_INIT_TIMEOUT" == "0" ]]; then
            info "$(tr_msg aide_timeout_disabled)"
        else
            info "$(tr_msg aide_timeout_prefix): ${AIDE_INIT_TIMEOUT}s"
        fi
    fi
}

show_diff_preview() {
    local target="$1" candidate="$2" label="${3:-$1}"
    echo -e "${C_MAGENTA}DRY-RUN DIFF:${C_RESET} $label"
    if [[ -f "$target" ]]; then
        diff -u --label "$target (current)" --label "$target (proposed)" "$target" "$candidate" || true
    else
        echo "--- $target (current: absent)"
        echo "+++ $target (proposed)"
        sed 's/^/+ /' "$candidate"
    fi
}

install_managed_file() {
    local target="$1" temp_file="$2" mode="${3:-644}" owner="${4:-}" group="${5:-}"
    local existed=false needs_update=true current_mode=""
    if [[ -L $target || ( -e $target && ! -f $target ) ]]; then
        error "$(ui 'Unsicheres Dateiziel' 'Unsafe file target') $target"
        return 2
    fi
    [[ -f "$target" ]] && existed=true

    if $existed && cmp -s "$target" "$temp_file" 2>/dev/null; then
        current_mode=$(stat -c '%a' "$target" 2>/dev/null || true)
        if [[ -z "$mode" || "$current_mode" == "${mode#0}" ]]; then
            needs_update=false
        fi
    fi

    if $DRY_RUN; then
        if $needs_update; then
            if [[ "$target" == */.msmtprc || "$target" == /etc/msmtprc ]]; then
                dry_run_echo "Update $target (credentials hidden)"
            else
                show_diff_preview "$target" "$temp_file" "$target"
            fi
            record_dry_run_action "Update $target"
        fi
        rm -f "$temp_file" 2>/dev/null || true
        return 0
    fi

    if ! $needs_update; then
        rm -f "$temp_file" 2>/dev/null || true
        success "$target already correct."
        return 1
    fi

    mkdir -p "$(dirname "$target")" || return 2
    backup_file "$target" || return 2
    local staged
    staged=$(mktemp -- "${target}.new.XXXXXXXX") || return 2
    if ! install -m "$mode" "$temp_file" "$staged" ||
       { [[ -n $owner ]] && ! chown "${owner}${group:+:$group}" "$staged"; } ||
       ! mv -fT -- "$staged" "$target"; then
        rm -f -- "$staged"
        rm -f "$temp_file" 2>/dev/null || true
        error "Could not install managed file: $target"
        return 2
    fi

    if $existed; then
        log_change "MODIFIED:$target"
    else
        log_change "ADDED_FILE:$target"
        txlog "FILE_ADDED" "$target"
    fi
    rm -f "$temp_file" 2>/dev/null || true
    return 0
}


# Re-assess the complete list of attempted sections instead of executing a
# second, differently configured (--auto) pass through mutable functions.
verify_section_coverage() {
    $PROVE_IDEMPOTENCE && ! $DRY_RUN || return 0
    local func check pending
    local -a unresolved=()
    {
        for func in "$@"; do
            pending=0
            for check in $(get_section_related_checks "$func"); do
                if ! check_read_only "$check" && section_check_is_red "$check"; then
                    pending=1
                    unresolved+=("$(lookup_check_stable_id "$check")")
                fi
            done
            printf '%s pending=%s\n' "$func" "$pending"
        done
    } > "$IDEMPOTENCE_LOG" || return 1
    info "$(ui 'Erneut geprüfte Abschnitte' 'Reassessed sections') $# · $(ui 'Offene Befunde' 'Pending checks') ${#unresolved[@]} ${unresolved[*]}"
}

# ============================================================================
# TRANSACTION LOG (machine-readable for rollback)
# Format: TIMESTAMP|ACTION|DETAILS
# Actions: BACKUP_CREATED, FILE_ADDED, FILE_REMOVED, PKG_INSTALLED,
#          SERVICE_ENABLED, SERVICE_STARTED, ROOT_LOCKED, PAM_FAILLOCK_ENABLED
# ============================================================================
# Each run has a private, root-owned journal. The historical text log is
# informational only and is never parsed to decide what may be overwritten.
TX_ACTIVE=false
TX_DIR=""
TX_OWNER=""
TX_LOCK=""
tx_root() { printf '%s\n' /var/lib/security-script-transactions; }

tx_secure_dir() {
    [[ -d "$1" && ! -L "$1" && "$(stat -c '%u:%a' -- "$1")" == "$EUID:700" ]]
}

tx_lock() {
    local root
    root=$(tx_root) || return 1
    if [[ ! -e "$root" && "$1" == begin ]]; then
        mkdir -m 700 -- "$root" || return 1
    fi
    tx_secure_dir "$root" || { error "$(ui 'Kein vertrauenswürdiges Transaktionsverzeichnis.' 'No trusted transaction directory.')"; return 1; }
    exec {TX_LOCK}<"$root" || return 1
    if ! flock -n "$TX_LOCK"; then
        error "$(ui 'Eine andere Transaktion läuft.' 'Another transaction is running.')"
        exec {TX_LOCK}<&-
        return 1
    fi
}

tx_unlock() {
    if [[ -n "${TX_LOCK:-}" ]]; then
        flock -u "$TX_LOCK" || true
        exec {TX_LOCK}<&-
        TX_LOCK=""
    fi
}

begin_transaction() {
    $DRY_RUN && return 0
    ! $TX_ACTIVE && tx_lock begin || return 1
    TX_OWNER=$BASHPID
    TX_DIR=$(mktemp -d "$(tx_root)/run-$(date -u +%Y%m%dT%H%M%S%N)-XXXXXXXX") || { tx_unlock; return 1; }
    : > "$TX_DIR/events" && : > "$TX_DIR/before" || { tx_unlock; return 1; }
    TX_ACTIVE=true
    info "$(ui 'Transaktion' 'Transaction') ${TX_DIR##*/}"
    txlog SCRIPT_START "v=$SCRIPT_VERSION"
}

# Paths with symlinks or writable parent directories must not be used by a
# privileged restore. A caller managing user files must do so as that user.
tx_safe_path() {
    local path="$1" dir owner mode
    [[ "$path" == /* && "$path" != *[$'\n\t\r']* && ! -L "$path" ]] || return 1
    [[ "$path" == "$(realpath -m -- "$path")" ]] || return 1
    [[ ! -e "$path" || ( -f "$path" && "$(stat -c %h -- "$path")" == 1 ) ]] || return 1
    dir="${path%/*}"
    while [[ -n "$dir" ]]; do
        if [[ -d "$dir" ]]; then
            read -r owner mode < <(stat -c '%u %a' -- "$dir") || return 1
            [[ "$owner" == "$EUID" || "$owner" == 0 ]] || return 1
            if (( 8#$mode & 8#022 )); then
                [[ "$dir" == /tmp && "$path" == "$PRIVATE_TMP/"* && -k "$dir" ]] || return 1
            fi
        fi
        dir="${dir%/*}"
    done
}

tx_fingerprint() {
    local digest meta
    [[ ! -L "$1" ]] || return 1
    [[ -e "$1" ]] || { echo absent; return 0; }
    [[ -f "$1" ]] || return 1
    digest=$(sha256sum < "$1") && meta=$(stat -c '%u:%g:%a' -- "$1") || return 1
    printf '%s:%s\n' "${digest%% *}" "$meta"
}

tx_service_state() {
    local unit="$1" out load active enabled
    out=$(systemctl show "$unit" -p LoadState -p ActiveState -p UnitFileState 2>/dev/null) || [[ "$out" == *LoadState=not-found* ]] || return 1
    load=$(sed -n 's/^LoadState=//p' <<< "$out")
    active=$(sed -n 's/^ActiveState=//p' <<< "$out")
    enabled=$(sed -n 's/^UnitFileState=//p' <<< "$out")
    if [[ "$load" == not-found ]]; then echo "inactive:disabled"; return 0; fi
    [[ "$load" == loaded || "$load" == masked ]] || return 1
    [[ "$active" == active || "$active" == inactive || "$active" == failed ]] || return 1
    [[ "$enabled" =~ ^[a-z-]+$ ]] || return 1
    printf '%s:%s\n' "$active" "$enabled"
}

tx_state() {
    local kind="$1" key="$2" status
    case "$kind" in
        file) tx_safe_path "$key" && tx_fingerprint "$key" ;;
        service) tx_service_state "$key" ;;
        sysctl) sysctl -n "$key" 2>/dev/null | tr '\t' ' ' ;;
        ufw)
            status=$(LC_ALL=C ufw status 2>/dev/null) || return 1
            case "${status%%$'\n'*}" in
                'Status: active') echo active ;;
                'Status: inactive') echo inactive ;;
                *) return 1 ;;
            esac ;;
        package) if is_package_installed "$key"; then echo installed; else echo absent; fi ;;
        manual) echo review ;;
        *) return 1 ;;
    esac
}

tx_component() {
    case "${func:-}" in
        configure_ssh_hardening) echo ssh ;;
        configure_google_2fa) echo ssh_google_2fa ;;
        configure_pam_hardening) echo pam ;;
        configure_login_banners) echo banners ;;
        configure_module_blacklist) echo modules ;;
        configure_sudoers_tty) echo sudoers ;;
        configure_suid_sgid_inventory) echo suid_sgid ;;
        configure_filesystem_hardening) echo fstab ;;
        configure_*) echo "${func#configure_}" ;;
        *) echo other ;;
    esac
}

tx_record() {
    local kind="$1" key="$2" before="${3:-}" component id
    $DRY_RUN && return 0
    $TX_ACTIVE || return 1
    [[ -n "$key" && "$key" != *[$'\n\t\r']* ]] || return 1
    component=$(tx_component)
    id=$(printf '%s\t%s' "$kind" "$key" | sha256sum) || return 1
    id="${id%% *}"
    if [[ -f "$TX_DIR/$id.pre" ]]; then
        # A file shared across sections may only be restored as a unit.
        [[ "$(<"$TX_DIR/$id.pre")" == "$component" ]] || : > "$TX_DIR/$id.shared" || return 1
        return 0
    fi
    if [[ -z "$before" ]]; then before=$(tx_state "$kind" "$key") || return 1; fi
    [[ -n "$before" && "$before" != *[$'\n\t\r']* ]] || return 1
    if [[ "$kind" == file && "$before" != absent ]]; then
        cp -a -- "$key" "$TX_DIR/$id.copy" || return 1
        [[ "$(tx_fingerprint "$TX_DIR/$id.copy")" == "$before" ]] || return 1
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$id" "$component" "$kind" "$key" "$before" >> "$TX_DIR/before" &&
        printf '%s\n' "$component" > "$TX_DIR/$id.pre"
}

txlog() {
    local action="$1" details="$2"
    $DRY_RUN && return 0
    if $TX_ACTIVE; then
        case "$action" in
            SYSCTL) tx_record sysctl "${details%%=*}" "${details#*=}" || return 1 ;;
            UFW_ACTIVATED) tx_record ufw ufw inactive || return 1 ;;
            PKG_INSTALLED) tx_record package "$details" absent || return 1 ;;
            MANUAL) tx_record manual "$details" pending || return 1 ;;
        esac
        printf '%s\t%s\n' "$action" "$details" >> "$TX_DIR/events" || return 1
    fi
    printf '%s|%s|%s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$action" "$details" >> "$TRANSACTION_LOG"
}

finish_transaction() {
    $TX_ACTIVE || return 0
    [[ "$TX_OWNER" == "$BASHPID" ]] || return 1
    local id component kind key before after failed=0
    : > "$TX_DIR/pending" || return 1
    while IFS=$'\t' read -r id component kind key before; do
        if ! after=$(tx_state "$kind" "$key") || [[ -z "$after" || "$after" == *[$'\n\t\r']* ]]; then
            error "$(ui 'Zustand unbekannt, manuell prüfen' 'State unknown, review manually') $key"
            after=unknown
            failed=1
        fi
        [[ "$before" != "$after" ]] || continue
        [[ ! -e "$TX_DIR/$id.shared" ]] || component=shared
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$id" "$component" "$kind" "$key" "$before" "$after" >> "$TX_DIR/pending" || return 1
    done < "$TX_DIR/before"
    if [[ -s "$BASELINE_SNAPSHOT" ]]; then
        cp -- "$BASELINE_SNAPSHOT" "$TX_DIR/assessment.tsv" || failed=1
    fi
    mv -- "$TX_DIR/pending" "$TX_DIR/changes" || return 1
    sha256sum < "$TX_DIR/changes" > "$TX_DIR/digest" || return 1
    TX_ACTIVE=false
    tx_unlock
    return "$failed"
}

tx_on_exit() {
    if [[ "${TX_ACTIVE:-false}" == true && "${TX_OWNER:-}" == "$BASHPID" ]]; then
        finish_transaction || error "$(ui 'Unvollständiges Journal' 'Incomplete journal') $TX_DIR"
    fi
}

backup_service() {
    if $DRY_RUN || ! $TX_ACTIVE; then return 0; fi
    tx_record service "$1" || { error "$(ui 'Dienststatus nicht gesichert' 'Cannot save service state') $1"; return 1; }
}

log_change() {
    $DRY_RUN && return 0
    echo "$(date '+%Y-%m-%d %H:%M:%S') | $1" >> "$SCRIPT_LOG_FILE"
}

# ============================================================================
# SAFE CONFIG FILE PARSER (no source/eval)
# ============================================================================
parse_config_file() {
    local cfg="$1"
    if [[ ! -f $cfg || ! -r $cfg || -L $cfg ]]; then error "$(ui 'Konfiguration fehlt oder ist nicht lesbar' 'Missing or unreadable configuration') $cfg"; return 1; fi
    if (( EUID == 0 )) && { [[ $(stat -c %u "$cfg") != 0 ]] || (( (8#$(stat -c %a "$cfg") & 0022) != 0 )); }; then
        error "$(ui 'Konfiguration muss Root gehören und vor fremden Änderungen geschützt sein.' 'Configuration must be owned by root and protected against non-root writes.')"
        return 1
    fi

    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        [[ "$line" =~ ^[[:space:]]*$ ]] && continue
        [[ "$line" == *=* ]] || { error "$(ui 'Ungültige Konfigurationszeile' 'Invalid configuration line')"; return 1; }

        local key="${line%%=*}"
        local value="${line#*=}"
        key="$(echo "$key" | tr -d '[:space:]')"
        value="${value#"${value%%[![:space:]]*}"}"
        value="${value%"${value##*[![:space:]]}"}"
        value="${value%\"}" ; value="${value#\"}"
        value="${value%\'}" ; value="${value#\'}"

        case "$key" in
            AUTO_UFW_ENABLE|AUTO_UFW_ALLOW|AUTO_UMASK_UNITS|AUTO_SSH_PORT|AUTO_ADMIN_EMAIL|AUTO_SKIP_SECTIONS|AUTO_PROFILE|AUTO_PROVE_IDEMPOTENCE|\
            AUTO_APPARMOR_ENFORCE|AUTO_LOGIN_UMASK)
                printf -v "$key" '%s' "$value" ;;
            *) error "$(ui 'Unbekannter Schlüssel' 'Unknown configuration key') $key"; return 1 ;;
        esac
    done < "$cfg"
    case "${AUTO_PROVE_IDEMPOTENCE:-}" in
        false|0|no|n) PROVE_IDEMPOTENCE=false ;;
        true|1|yes|y) PROVE_IDEMPOTENCE=true ;;
    esac
    info "$(ui Konfiguration Configuration) $cfg"
}

# ============================================================================
# ARGUMENT PARSING
# ============================================================================
config_valid() {
    local value
    validate_profile_name "$ACTIVE_PROFILE" && validate_profile_name "${AUTO_PROFILE:-$ACTIVE_PROFILE}" || return 1
    [[ -z ${AUTO_SSH_PORT:-} ]] || validate_port "$AUTO_SSH_PORT" || return 1
    [[ -z ${AUTO_ADMIN_EMAIL:-} ]] || validate_email "$AUTO_ADMIN_EMAIL" || return 1
    [[ ${AUTO_APPARMOR_ENFORCE:-false} =~ ^(true|false)$ && ${AUTO_UFW_ENABLE:-false} =~ ^(true|false)$ ]] || return 1
    [[ ${AUTO_PROVE_IDEMPOTENCE:-true} =~ ^(true|false|1|0|yes|no|y|n)$ ]] || return 1
    [[ $AIDE_INIT_TIMEOUT =~ ^[0-9]{1,6}$ ]] || return 1
    [[ -z ${AUTO_LOGIN_UMASK:-} ]] || octal_umask_is_restrictive_enough "$AUTO_LOGIN_UMASK" || return 1
    local -a entries
    IFS=, read -ra entries <<< "${AUTO_UFW_ALLOW:-}"
    for value in "${entries[@]}"; do
        [[ $value =~ ^[1-9][0-9]{0,4}/(tcp|udp)$ ]] && validate_port "${value%/*}" || return 1
    done
    IFS=, read -ra AUTO_UMASK_UNITS_LIST <<< "${AUTO_UMASK_UNITS:-}"
    for value in "${AUTO_UMASK_UNITS_LIST[@]}"; do
        [[ $value =~ ^[a-zA-Z0-9][a-zA-Z0-9_.@-]*\.service$ ]] || return 1
    done
    AUTO_SKIP_SECTIONS=$(normalize_csv_list "${AUTO_SKIP_SECTIONS:-}")
    IFS=, read -ra entries <<< "$AUTO_SKIP_SECTIONS"
    for value in "${entries[@]}"; do
        case $value in
            ssh_key|upgrades|msmtp|ssh_hardening|2fa|fail2ban|sshguard|ufw|journald|clamav|sysctl|sudoers|login_umask|suid_sgid|auditd|aide|apparmor|fstab|modules|coredumps|pam|banners) ;;
            *) error "$(ui 'Unbekannter Abschnitt' 'Unknown section') $value"; return 1 ;;
        esac
    done
}
usage() {
    cat <<'HELP'
Linux Server Security 3.1.0  |  Debian / Ubuntu

  sudo bash Linux-server-security_script.sh [OPTIONEN / OPTIONS]

  --assess                       Nur prüfen / Assessment only
  --mode recommended             Empfehlungen mit Vorschau / Guided changes
  --mode selective               Abschnitte auswählen / Select sections
  --auto                         Automatik / Unattended mode
  --config FILE                  Root-owned configuration for --auto or --assess
  --verify                       Exit 2 for remaining red checks
  --dry-run                      Vorschau / Preview without persistent changes
  --rollback                     Letzten Lauf zurücknehmen / Undo last run
  --remove LIST                  Teilrücknahme / Undo selected components
  --transaction ID               Choose an earlier run for rollback/removal
  --profile NAME                 safe|server|strict|container-host|nextcloud-host
  --details                      Details und Standards / Show mappings
  --no-idempotence-check         Skip coverage report
  --lang de|en                   Sprache / Language
  --help                         Hilfe / Help

  --mode assessment|recommended|selective|automatic|rollback
  --remove menu|ssh|ssh_google_2fa|ufw|fail2ban|unattended_upgrades|banners|
           auditd|aide|pam|sysctl|journald|sudoers|modules|login_umask|suid_sgid
  --auto --rollback / --auto --remove LIST  = no confirmation
  Exit 0 OK, 1 error, 2 assessment or verification found open issues.
HELP
}
parse_args() {
    local config_file="" cli_profile="" mode="" no_proof=false
    while (( $# )); do
        case $1 in
            --dry-run) DRY_RUN=true ;;
            --details) DETAILS=true ;;
            --auto) AUTO_MODE=true ;;
            --assess) ASSESS_ONLY=true ;;
            --verify) VERIFY_AFTER_HARDENING=true ;;
            --rollback) ROLLBACK_MODE=true ;;
            --remove)
                SELECTIVE_REMOVE_MODE=true
                REMOVE_TARGETS_RAW=menu
                if [[ -n ${2:-} && $2 != --* ]]; then REMOVE_TARGETS_RAW=$2; shift; fi ;;
            --lang|--mode|--transaction|--config|--profile)
                [[ -n ${2:-} && $2 != --* ]] || { error "$1 · $(ui 'Wert fehlt' 'Missing value')"; exit 1; }
                case $1 in
                    --lang)
                        case $2 in de|en) UI_LANG=$2; CLI_LANG_SET=true ;; *) usage; exit 1 ;; esac ;;
                    --mode)
                        [[ -z $mode ]] || { usage; exit 1; }
                        mode=$2
                        case $mode in
                            assessment) ASSESS_ONLY=true ;;
                            automatic) AUTO_MODE=true ;;
                            recommended) INTERACTIVE_RECOMMENDED_MODE=true ;;
                            selective) INTERACTIVE_STEP_MODE=true ;;
                            rollback) ROLLBACK_MODE=true ;;
                            *) usage; exit 1 ;;
                        esac ;;
                    --transaction) ROLLBACK_ID=$2 ;;
                    --config) config_file=$2 ;;
                    --profile) cli_profile=$2; PROFILE_SELECTED=true ;;
                esac
                shift ;;
            --no-idempotence-check) no_proof=true ;;
            --help|-h) usage; exit 0 ;;
            *) usage; exit 1 ;;
        esac
        shift
    done
    if { $ASSESS_ONLY && { $ROLLBACK_MODE || $SELECTIVE_REMOVE_MODE || $AUTO_MODE || $INTERACTIVE_RECOMMENDED_MODE || $INTERACTIVE_STEP_MODE; }; } ||
       { $SELECTIVE_REMOVE_MODE && $ROLLBACK_MODE; } ||
       { { $INTERACTIVE_RECOMMENDED_MODE || $INTERACTIVE_STEP_MODE; } && { $AUTO_MODE || $ROLLBACK_MODE || $SELECTIVE_REMOVE_MODE; }; } ||
       { [[ -n $ROLLBACK_ID ]] && ! $ROLLBACK_MODE && ! $SELECTIVE_REMOVE_MODE; } ||
       { [[ -n $config_file ]] && { { ! $AUTO_MODE && ! $ASSESS_ONLY; } || $ROLLBACK_MODE || $SELECTIVE_REMOVE_MODE; }; }; then
        error "$(ui 'Unvereinbare Optionen' 'Conflicting options')"; exit 1
    fi
    if $AUTO_MODE || $ASSESS_ONLY; then
        if [[ -n $config_file ]]; then parse_config_file "$config_file" || exit 1
        elif $AUTO_MODE && ! $ROLLBACK_MODE && ! $SELECTIVE_REMOVE_MODE && [[ -e $DEFAULT_AUTO_CONFIG ]]; then parse_config_file "$DEFAULT_AUTO_CONFIG" || exit 1; fi
    fi
    if [[ -n $cli_profile ]]; then ACTIVE_PROFILE=$cli_profile; AUTO_PROFILE=$cli_profile; fi
    if $no_proof; then PROVE_IDEMPOTENCE=false; fi
    if (( ORIGINAL_ARGC > 0 )) && ! $AUTO_MODE && ! $ASSESS_ONLY && ! $ROLLBACK_MODE && ! $SELECTIVE_REMOVE_MODE && ! $INTERACTIVE_STEP_MODE; then
        if $DRY_RUN || $INTERACTIVE_RECOMMENDED_MODE; then INTERACTIVE_RECOMMENDED_MODE=true
        else ASSESS_ONLY=true; fi
    fi
}

# ============================================================================
# INTERACTIVE STARTUP MENU
# ============================================================================
interactive_mode_menu() {
    (( ORIGINAL_ARGC == 0 )) || return 0
    local selection
    while :; do
        printf '\n  1  %s\n  2  %s\n  3  %s\n  4  %s\n  5  %s\n  0  %s\n\n' \
            "$(ui 'Server überprüfen' 'Assess server')" \
            "$(ui 'Empfehlungen ansehen und anwenden' 'Review and apply recommendations')" \
            "$(ui 'Letzte Änderungen zurücknehmen' 'Undo last changes')" \
            "$(ui 'Berichte und Protokolle' 'Reports and logs')" \
            "$(ui 'Experteneinstellungen' 'Expert settings')" "$(ui Beenden Exit)"
        read_tty -rp "$(ui Auswahl Selection) [1] " selection
        case ${selection:-1} in
            0) exit 0 ;;
            1) ASSESS_ONLY=true; return 0 ;;
            2) INTERACTIVE_RECOMMENDED_MODE=true; VERIFY_AFTER_HARDENING=true; return 0 ;;
            3) ROLLBACK_MODE=true; return 0 ;;
            4) view_logs_menu ;;
            5)
                printf '\n  1  %s\n  2  %s\n  3  %s\n  4  %s\n  0  %s\n' \
                    "$(ui 'Abschnitte auswählen' 'Select sections')" "$(ui 'Profil auswählen' 'Choose profile')" \
                    "$(ui 'Einzelne Änderungen zurücknehmen' 'Undo selected components')" \
                    "$(ui 'Automatik mit Konfiguration' 'Run unattended with configuration')" "$(ui Zurück Back)"
                read_tty -rp "$(ui Auswahl Selection) [0] " selection
                case $selection in
                    1) INTERACTIVE_STEP_MODE=true ;;
                    2) EXPERT_PROFILE_MODE=true ;;
                    3) SELECTIVE_REMOVE_MODE=true; REMOVE_TARGETS_RAW=menu ;;
                    4) read_tty -rp "$(ui 'Konfiguration' 'Configuration') [$DEFAULT_AUTO_CONFIG] " selection
                       parse_config_file "${selection:-$DEFAULT_AUTO_CONFIG}" || exit 1
                       ask_yes_no "$(ui 'Automatisch anwenden?' 'Apply automatically?')" n || continue
                       AUTO_MODE=true ;;
                    *) continue ;;
                esac
                VERIFY_AFTER_HARDENING=true; return 0 ;;
        esac
    done
}


# ============================================================================
# CORE HELPERS

# ============================================================================
ask_yes_no() {
    local question=$1 default=${2:-n} answer hint
    if $AUTO_MODE || $DRY_RUN; then [[ $default == y ]]; return; fi
    if $PLAN_ACCEPTED && [[ $default == y ]]; then
        case ${func:-} in
            configure_login_umask|configure_suid_sgid_inventory|configure_sudoers_tty|configure_journald) return 0 ;;
        esac
    fi
    if [[ $default == y ]]; then hint=$(ui '[J/n]' '[Y/n]'); else hint=$(ui '[j/N]' '[y/N]'); fi
    while :; do
        read_tty -rp "$question $hint " answer
        answer=${answer:-$default}
        case ${answer,,} in
            j|ja|y|yes) return 0 ;;
            n|nein|no) return 1 ;;
            *) warn "$(ui 'Bitte ja oder nein eingeben.' 'Please answer yes or no.')" >&2 ;;
        esac
    done
}

check_read_only() {
    case $(get_exception_mode_for_legacy_check "$1") in disable|assessment-only|warn) return 0 ;; esac
    return 1
}
is_section_skipped() {
    local section=$1 check any=false
    LAST_SECTION_SKIP_REASON=""
    LAST_SECTION_SKIP_MODE=""
    if [[ ,${AUTO_SKIP_SECTIONS:-}, == *",$section,"* ]]; then
        LAST_SECTION_SKIP_MODE=config
        return 0
    fi
    for check in $(get_section_related_checks "$section"); do
        any=true
        check_read_only "$check" || return 1
    done
    $any || return 1
    LAST_SECTION_SKIP_REASON=$(ui 'Alle Prüfungen ausgenommen' 'All checks excepted')
    LAST_SECTION_SKIP_MODE=exception
    return 0
}

is_package_installed() {
    local pkg="$1"
    dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx 'install ok installed'
}
validate_email()        { [[ "$1" =~ ^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]]; }
validate_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( 10#$1 <= 65535 )); }

run_cmd() {
    local log_description="$1"; shift
    if $DRY_RUN; then dry_run_echo "$*"; return 0; fi
    debug "Executing: $*"
    if "$@"; then log_change "$log_description"; return 0
    else local exit_code=$?; error "Command failed (exit $exit_code): $*"; return $exit_code; fi
}

show_apt_update_failure_hint() {
    local logfile="$1"
    [[ -f "$logfile" ]] || return 0

    if grep -qiE "not valid yet|noch nicht gültig" "$logfile"; then
        if [[ "$UI_LANG" == "de" ]]; then
            error "'apt update' ist wegen einer ungültigen Systemzeit bzw. eines NTP-/Snapshot-Problems fehlgeschlagen. Die Paketquellen wirken aus Sicht der VM 'noch nicht gültig'."
            info "Prüfe Datum/Uhrzeit mit 'timedatectl status' und synchronisiere die Zeit, z. B. per NTP oder nach einem Snapshot-Restore. Danach das Skript erneut starten."
        else
            error "'apt update' failed because the system time is invalid or out of sync, often after a snapshot restore. From the VM's point of view the repository metadata is 'not valid yet'."
            info "Check date/time with 'timedatectl status' and resync the clock, for example via NTP or after restoring a snapshot. Then run the script again."
        fi
        command -v timedatectl >/dev/null 2>&1 && timedatectl status --no-pager 2>/dev/null | sed 's/^/  /' || true
        return 0
    fi

    if grep -qiE "Temporary failure resolving|Could not resolve|Name or service not known|Failed to fetch" "$logfile"; then
        if [[ "$UI_LANG" == "de" ]]; then
            error "'apt update' ist an einem Netzwerk-, DNS- oder Repository-Problem gescheitert."
            info "Prüfe Internetzugang, DNS-Auflösung und die konfigurierten APT-Repositories."
        else
            error "'apt update' failed because of a network, DNS or repository problem."
            info "Check internet connectivity, DNS resolution and the configured APT repositories."
        fi
        return 0
    fi
}

ensure_apt_updated() {
    $SCRIPT_APT_UPDATED && return 0
    $SCRIPT_APT_FAILED && return 1
    if $DRY_RUN; then dry_run_echo 'apt-get update'; return 0; fi
    local apt_log
    apt_log=$(mktemp_tracked) || return 1
    if apt-get -o APT::Update::Error-Mode=any update -qq >"$apt_log" 2>&1; then
        log_change APT_UPDATE
        SCRIPT_APT_UPDATED=true
        return 0
    fi
    SCRIPT_APT_FAILED=true
    cat "$apt_log" >&2
    show_apt_update_failure_hint "$apt_log"
    error "$(ui 'APT-Aktualisierung fehlgeschlagen.' 'APT update failed.')"
    return 1
}
ensure_packages_installed() {
    local missing=() units=() pkg service rc=0
    for pkg in "$@"; do is_package_installed "$pkg" || missing+=("$pkg"); done
    [[ ${#missing[@]} -gt 0 ]] || return 0
    ask_yes_no "$(ui 'Fehlende Pakete installieren?' 'Install missing packages?') ${missing[*]}" "y" || return 1
    ensure_apt_updated && ! $SCRIPT_APT_FAILED || return 1
    for pkg in "${missing[@]}"; do
        case "$pkg" in
            ufw|fail2ban|auditd|sshguard) units+=("$pkg") ;;
            clamav|clamav-daemon) units+=(clamav-freshclam clamav-daemon) ;;
            unattended-upgrades) units+=(unattended-upgrades apt-daily.timer apt-daily-upgrade.timer) ;;
        esac
        if $TX_ACTIVE; then tx_record package "$pkg" absent || return 1; fi
    done
    for service in "${units[@]}"; do backup_service "$service" || return 1; done
    run_cmd "INSTALLED:${missing[*]}" apt-get install -y --no-remove "${missing[@]}" || rc=1
    if ! $DRY_RUN; then
        for pkg in "${missing[@]}"; do
            if is_package_installed "$pkg"; then txlog PKG_INSTALLED "$pkg" || rc=1; else rc=1; fi
        done
    fi
    return "$rc"
}

# ============================================================================
# BACKUP / RESTORE
# ============================================================================
backup_file() {
    local file="$1"
    if $DRY_RUN; then return 0; fi
    if $ROLLBACK_MODE || $SELECTIVE_REMOVE_MODE; then tx_safe_path "$file"; return $?; fi
    tx_record file "$file" || {
        error "$(ui 'Keine sichere Sicherung möglich' 'Cannot make a trusted backup') $file"
        return 1
    }
}

tx_restore_file() {
    local file="$1" id="$2" before="$3" tmp
    tx_safe_path "$file" || return 1
    if [[ "$before" == absent ]]; then
        [[ ! -e "$file" ]] || unlink -- "$file" || return 1
    else
        [[ "$(tx_fingerprint "$TX_DIR/$id.copy")" == "$before" ]] || return 1
        tmp=$(mktemp -- "${file}.restore.XXXXXXXX") || return 1
        if ! cp -a -- "$TX_DIR/$id.copy" "$tmp" || ! mv -fT -- "$tmp" "$file"; then
            [[ ! -f "$tmp" ]] || unlink -- "$tmp"
            return 1
        fi
    fi
    [[ "$(tx_fingerprint "$file")" == "$before" ]]
}

restore_file() {
    # Immediate compensation on a failed edit always uses this run's backup.
    local file="$1" id component kind key before
    $DRY_RUN && return 0
    $TX_ACTIVE || return 1
    while IFS=$'\t' read -r id component kind key before; do
        if [[ "$kind" == file && "$key" == "$file" ]]; then
            tx_restore_file "$file" "$id" "$before"
            return $?
        fi
    done < "$TX_DIR/before"
    return 1
}

list_backups() {
    local dir root
    root=$(tx_root)
    tx_secure_dir "$root" || return 1
    for dir in "$root"/run-*; do
        tx_secure_dir "$dir" && [[ -s "$dir/changes" && ! -e "$dir/complete" ]] || continue
        printf '%s\n' "${dir##*/}"
        awk -F '\t' '{print "  " $2 "  " $3 "  " $4}' "$dir/changes"
    done
}

# ============================================================================
# A private, independent snapshot outlives this process and its EXIT trap.
# The transient timer can restore access after a dropped terminal or SIGKILL.
access_guard_write_helper() {
    cat <<'GUARD_EOF'
#!/bin/bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
cd -- "${0%/*}"
exec 9>lock
flock -x 9
cleanup_guard_state() {
    cd ..
    rm -rf -- "${0%/*}"
    rmdir -- "$PWD" || true
}
if [[ -e confirmed || -e restored ]]; then
    [[ "${1:-}" != rollback ]] || cleanup_guard_state
    exit 0
fi
case "${1:-}" in
    confirm)
        [[ $EUID == 0 && ${SUDO_UID:-0} != 0 && ${SUDO_USER:-} == "$(<admin)" && -e ready ]] || exit 1
        # A new shell on an existing multiplexed connection is insufficient.
        pid=$PPID
        while (( pid > 1 )); do
            statline=$(<"/proc/$pid/stat")
            read -ra fields <<< "${statline##*) }"
            process=$(readlink -f "/proc/$pid/exe" || true)
            case "$process" in
                /usr/sbin/sshd|/usr/lib/openssh/sshd-session|/usr/libexec/openssh/sshd-session|/usr/libexec/sshd-session)
                    if (( fields[19] > $(<ready) )); then
                        touch confirmed
                        echo OK
                        exit 0
                    fi
                    break ;;
            esac
            pid=${fields[1]}
        done
        echo 'Fresh SSH login required (ssh -o ControlPath=none).' >&2
        exit 1 ;;
    rollback)
        kind=$(<kind)
        if [[ "$kind" == ufw ]]; then ufw --force disable; fi
        while IFS= read -r path; do
            if [[ -e "snapshot$path" ]]; then
                tmp=$(mktemp -- "${path}.restore.XXXXXXXX")
                cp -a -- "snapshot$path" "$tmp"
                mv -fT -- "$tmp" "$path"
            else
                rm -f -- "$path"
            fi
        done < files
        if [[ "$kind" == ssh ]]; then
            sshd -t
            systemctl reload-or-restart "$(<service)"
        fi
        touch restored
        logger -t linux-server-security "Restored $kind configuration after unconfirmed access change" || true
        cleanup_guard_state ;;
    *) exit 2 ;;
esac
GUARD_EOF
}

access_admin_ready() {
    local admin="${SUDO_USER:-}"
    ! $AUTO_MODE && [[ "$admin" =~ ^[a-zA-Z_][a-zA-Z0-9._-]*$ && "$admin" != root ]] &&
        [[ "$(id -u "$admin" 2>/dev/null)" =~ ^[1-9][0-9]*$ ]] && { $DRY_RUN || [[ -t 0 ]]; } && return 0
    warn "$(ui 'Zugangsänderung übersprungen. Interaktiv als normaler Administrator mit sudo starten.' 'Access change skipped. Run interactively as a non-root administrator using sudo.')"
    return 1
}

access_guard_snapshot() {
    local kind="$1" path
    shift
    printf '%s\n' "$kind" > "$ACCESS_GUARD_DIR/kind" || return 1
    printf '%s\n' "$SUDO_USER" > "$ACCESS_GUARD_DIR/admin" || return 1
    printf '%s\n' "$SSH_SERVICE" > "$ACCESS_GUARD_DIR/service" || return 1
    : > "$ACCESS_GUARD_DIR/files" || return 1
    for path in "$@"; do
        [[ "$path" == /etc/* && ! -L "$path" && ( ! -e "$path" || -f "$path" ) ]] || return 1
        backup_file "$path" || return 1
        if [[ -e "$path" ]]; then
            mkdir -p "$ACCESS_GUARD_DIR/snapshot${path%/*}" || return 1
            cp -a -- "$path" "$ACCESS_GUARD_DIR/snapshot$path" || return 1
        fi
        printf '%s\n' "$path" >> "$ACCESS_GUARD_DIR/files" || return 1
    done
    access_guard_write_helper > "$ACCESS_GUARD_DIR/guard" && chmod 700 "$ACCESS_GUARD_DIR/guard"
}

access_guard_clear() {
    systemctl stop "$ACCESS_GUARD_UNIT.timer" >/dev/null 2>&1 || true
    if [[ -d "$ACCESS_GUARD_DIR" ]]; then
        rm -rf -- "$ACCESS_GUARD_DIR"
        rmdir /run/linux-server-security-access 2>/dev/null || true
    fi
}

access_guard_start() {
    local kind="$1"
    [[ "$kind" == ssh || "$kind" == pam || "$kind" == ufw ]] || return 1
    ! $DRY_RUN && access_admin_ready || return 1
    [[ -n "$SSH_SERVICE" ]] || detect_ssh_service
    if ! command -v systemd-run >/dev/null || ! command -v flock >/dev/null || ! command -v sshd >/dev/null || ! systemctl is-active --quiet "$SSH_SERVICE" || ! sshd -t; then
        error "$(ui 'Kein sicherer Rückweg verfügbar. SSH, systemd-run und flock prüfen.' 'Automatic recovery unavailable. Check SSH, systemd-run and flock.')"
        return 1
    fi
    mkdir -m 700 /run/linux-server-security-access || return 1
    ACCESS_GUARD_DIR=$(mktemp -d /run/linux-server-security-access/check.XXXXXXXX) || {
        rmdir /run/linux-server-security-access
        return 1
    }
    ACCESS_GUARD_UNIT="security-access-${ACCESS_GUARD_DIR##*.}"
    ACCESS_GUARD_STARTED=$SECONDS
    if ! access_guard_snapshot "$@" ||
       ! systemd-run --quiet --collect --unit="$ACCESS_GUARD_UNIT" --on-active=180s --timer-property=AccuracySec=1s \
            /bin/bash "$ACCESS_GUARD_DIR/guard" rollback ||
       ! systemctl is-active --quiet "$ACCESS_GUARD_UNIT.timer"; then
        access_guard_clear
        error "$(ui 'Rückfalltimer konnte nicht gestartet werden. Keine Zugangsänderung.' 'Could not start recovery timer. No access change made.')"
        return 1
    fi
    info "$(ui 'Rückfalltimer aktiv. Diese Sitzung offen lassen und innerhalb von drei Minuten eine neue SSH-Anmeldung bestätigen.' 'Recovery timer active. Keep this session open and confirm a new SSH login within three minutes.')"
}

access_guard_rollback() {
    if [[ ! -d "$ACCESS_GUARD_DIR" ]] || /bin/bash "$ACCESS_GUARD_DIR/guard" rollback; then
        access_guard_clear
        warn "$(ui 'Zugangsänderung zurückgenommen.' 'Access change reverted.')"
        return 0
    fi
    error "$(ui 'Wiederherstellung fehlgeschlagen. Sitzung offen lassen und Sicherung prüfen' 'Recovery failed. Keep the session open and check the backup') $ACCESS_GUARD_DIR"
    return 1
}

access_guard_confirm() {
    local ticks port
    port=$(get_ssh_port 2>/dev/null || true)
    if [[ ! -e "$ACCESS_GUARD_DIR/kind" ]]; then return 1; fi
    if [[ "$(<"$ACCESS_GUARD_DIR/kind")" == ssh ]] &&
       ! { sshd -t && systemctl reload "$SSH_SERVICE" && systemctl is-active --quiet "$SSH_SERVICE"; }; then
        access_guard_rollback
        return 1
    fi
    ticks=$(getconf CLK_TCK) && awk -v hz="$ticks" '{printf "%.0f\n", $1 * hz}' /proc/uptime > "$ACCESS_GUARD_DIR/ready" || {
        access_guard_rollback
        return 1
    }
    warn "$(ui 'Jetzt in einem zweiten Terminal frisch anmelden und dort den sudo-Befehl ausführen.' 'Log in from a second terminal now and run the sudo command there.')"
    printf '  ssh -o ControlPath=none%s %s@SERVER\n  sudo -k /bin/bash %s/guard confirm\n' "${port:+ -p $port}" "$SUDO_USER" "$ACCESS_GUARD_DIR"
    while (( SECONDS - ACCESS_GUARD_STARTED < 178 )) && [[ -d "$ACCESS_GUARD_DIR" ]]; do
        if [[ -e "$ACCESS_GUARD_DIR/confirmed" ]]; then
            access_guard_clear
            success "$(ui 'Neue SSH-Anmeldung mit sudo bestätigt.' 'New SSH login and sudo confirmed.')"
            return 0
        fi
        sleep 1
    done
    access_guard_rollback
    return 1
}

# ============================================================================
# PAM VALIDATION HELPER
# Tests that a PAM config file is syntactically valid before deploying it.
# ============================================================================
validate_pam_file() {
    local pam_file="$1"
    # Accept Ubuntu/Debian PAM layouts that use includes instead of direct pam_unix.so lines.
    if ! grep -qE "^(auth\s+\S+\s+\S+|@include\s+common-auth|auth\s+substack\s+common-auth)" "$pam_file"; then
        error "PAM validation failed: no usable auth stack found in $pam_file"
        return 1
    fi
    # For 2FA-aware sshd PAM, allow either direct pam_unix.so or the standard Debian/Ubuntu include chain.
    if grep -q "pam_google_authenticator.so" "$pam_file"; then
        if ! grep -qE "(^@include\s+common-auth$|^auth\s+substack\s+common-auth$|pam_unix\.so)" "$pam_file"; then
            error "PAM validation failed: google-authenticator present, but no local auth/include chain found in $pam_file"
            return 1
        fi
    fi
    # Check for obviously broken lines (syntax errors would have empty module names)
    if grep -qE "^(auth|account|password|session)\s+\S+\s*$" "$pam_file"; then
        error "PAM validation failed: line(s) with missing module in $pam_file"
        return 1
    fi
    success "PAM file validation passed: $pam_file"
    return 0
}

# ============================================================================
# ASSESSMENT MATRIX
# ============================================================================
record_check() {
    local id="$1" status="$2" desc="$3"
    local stable_id severity title mode reason normalized
    stable_id="$(lookup_check_stable_id "$id")"
    severity="$(lookup_check_severity "$id")"
    title="$(lookup_check_title "$id")"
    mode="$(get_exception_mode_for_legacy_check "$id")"
    reason="$(get_exception_reason_for_legacy_check "$id")"
    normalized="$(normalize_matrix_status "$status")"

    case "$mode" in
        disable)
            status="EXCEPTION"
            desc="${desc} [exception: disabled${reason:+ — $reason}]"
            ;;
        warn)
            if [[ "$normalized" == "RED" ]]; then
                status="WARN"
                desc="${desc} [exception: downgraded to WARN${reason:+ — $reason}]"
            elif [[ -n "$reason" ]]; then
                desc="${desc} [exception note: ${reason}]"
            fi
            ;;
        assessment-only)
            desc="${desc} [exception: assessment-only${reason:+ — $reason}]"
            ;;
    esac

    ASSESS_RESULTS["$id"]="${status}:${desc}"
    ASSESS_META_STABLE_ID["$id"]="$stable_id"
    ASSESS_META_SEVERITY["$id"]="$severity"
    ASSESS_META_TITLE["$id"]="$title"
    ASSESS_META_MODE["$id"]="$mode"
    ASSESS_META_REASON["$id"]="$reason"

    local found=false existing
    for existing in "${ASSESS_ORDER[@]+"${ASSESS_ORDER[@]}"}"; do
        [[ "$existing" == "$id" ]] && found=true && break
    done
    $found || ASSESS_ORDER+=("$id")
    return 0
}

normalize_matrix_status() {
    case "$1" in
        PASS|FIXED) echo "GREEN" ;;
        INFO|WARN|SKIP|NA|N/A|EXCEPTION) echo "YELLOW" ;;
        *) echo "RED" ;;
    esac
}


count_red_checks() {
    local red=0 id entry raw
    for id in "${ASSESS_ORDER[@]}"; do
        entry="${ASSESS_RESULTS[$id]}"
        raw="${entry%%:*}"
        [[ "$(normalize_matrix_status "$raw")" == "RED" ]] && red=$((red+1))
    done
    echo "$red"
}

sudoers_has_tty_tickets() {
    local file
    local -a files=(/etc/sudoers)
    for file in /etc/sudoers.d/*; do
        [[ -f $file && ${file##*/} != *.* && $file != *~ ]] && files+=("$file")
    done
    visudo -c >/dev/null 2>&1 || return 1
    awk '
        /^[[:space:]]*Defaults([[:space:]]|$)/ {
            sub(/#.*/, "")
            gsub(/[[:space:]]*=[[:space:]]*/, "=")
            n=split($0,a,/[,[:space:]]+/)
            for(i=1;i<=n;i++) {
                if(a[i]=="tty_tickets" || a[i]=="timestamp_type=tty") found=1
                else if(a[i]=="!tty_tickets" || a[i]~/^timestamp_type=/) conflict=1
            }
        }
        END { exit !(found && !conflict) }
    ' "${files[@]}" 2>/dev/null
}

format_sysctl_findings() {
    local -a findings=("$@")
    local IFS=', '
    printf '%s' "${findings[*]}"
}

write_umask_hook() {
    local value=$1
    printf '%s\n' "# managed-mask=$value" "umask \"\$(printf '%03o' \$((0\$(umask) | 0$value)))\""
}
interactive_umask_shell_hook_present() {
    local value
    value=$(awk '/^# managed-mask=/{v=substr($0,16)} $1=="umask" && $2~/^[0-7]+$/{v=$2} END {print v}' "$PROFILE_UMASK_FILE" 2>/dev/null)
    octal_umask_is_restrictive_enough "$value" || return 1
    cmp -s "$PROFILE_UMASK_FILE" <(write_umask_hook "$value")
}

assess_umask() {
    local login unit current
    local -a missing=()
    login=$(awk '$1=="UMASK" {v=$2} END {print v}' "$LOGIN_DEFS_FILE" 2>/dev/null)
    octal_umask_is_restrictive_enough "$login" || missing+=(login.defs)
    interactive_umask_shell_hook_present || missing+=(profile.d)
    if (( ${#missing[@]} )); then
        record_check LOGIN_UMASK FAIL "$(ui 'Login-Vorgabe fehlt' 'Missing login policy') ${missing[*]}"
    else
        record_check LOGIN_UMASK PASS "login.defs $login · profile.d"
    fi
    missing=()
    for unit in "${AUTO_UMASK_UNITS_LIST[@]}"; do
        current=$(systemctl show -p UMask --value "$unit" 2>/dev/null) || current=""
        octal_umask_is_restrictive_enough "$current" || missing+=("$unit=${current:-?}")
    done
    if (( ! ${#AUTO_UMASK_UNITS_LIST[@]} )); then
        record_check SERVICE_UMASK NA "$(ui 'Keine Dienste ausgewählt' 'No units selected')"
    elif (( ${#missing[@]} )); then
        record_check SERVICE_UMASK FAIL "${missing[*]}"
    else
        record_check SERVICE_UMASK PASS "$(ui 'Konfiguration geprüft, wirksam ab Dienststart' 'Configured, effective on service start') · ${AUTO_UMASK_UNITS_LIST[*]}"
    fi
}

apparmor_numeric_count() {
    local pattern="$1"
    aa-status 2>/dev/null | awk -v pat="$pattern" '$0 ~ pat { print $1; found=1; exit } END { if (!found) print 0 }'
}

# ============================================================================
# SSH HELPERS
# ============================================================================
detect_ssh_service() {
    if systemctl is-active --quiet ssh 2>/dev/null; then SSH_SERVICE="ssh"
    elif systemctl is-active --quiet sshd 2>/dev/null; then SSH_SERVICE="sshd"
    elif systemctl list-unit-files 2>/dev/null | grep -q "^ssh\.service"; then SSH_SERVICE="ssh"
    elif systemctl list-unit-files 2>/dev/null | grep -q "^sshd\.service"; then SSH_SERVICE="sshd"
    else SSH_SERVICE="ssh"; warn "Cannot detect SSH service, assuming 'ssh'."; fi
}

sshd_effective_dump() {
    local user="${1:-${SUDO_USER:-root}}" addr host laddr lport client_port
    local -a spec=()
    [[ "$user" =~ ^[a-zA-Z_][a-zA-Z0-9._-]*$ ]] || return 1
    read -r addr client_port laddr lport <<< "${SSH_CONNECTION:-}"
    if [[ -n "$addr" && -n "$laddr" ]] && validate_port "$client_port" && validate_port "$lport"; then
        spec=(-C "laddr=$laddr" -C "lport=$lport")
    else
        addr=127.0.0.1
    fi
    host="$addr"
    sshd -T -C "user=$user" -C "addr=$addr" -C "host=$host" "${spec[@]}" 2>/dev/null
}

get_effective_sshd_config() {
    local parameter="${1,,}" user="${2:-${SUDO_USER:-root}}" output
    [[ "$parameter" != challengeresponseauthentication ]] || parameter=kbdinteractiveauthentication
    if [[ -n "${ssh_assessment_dump:-}" && "$user" == "${SUDO_USER:-root}" ]]; then
        output="$ssh_assessment_dump"
    else
        output=$(sshd_effective_dump "$user") || return 1
    fi
    awk -v key="$parameter" '
        tolower($1)==key { sub(/^[^[:space:]]+[[:space:]]+/, ""); print; found=1; exit }
        END { if (!found) exit 1 }
    ' <<< "$output"
}

ssh_admin_key_present() {
    local admin="${SUDO_USER:-root}" home path uid owner mode locations
    home=$(resolve_user_home_dir "$admin") || return 1
    [[ "$home" == /* && "$(get_effective_sshd_config PubkeyAuthentication)" == yes ]] || return 1
    locations=$(get_effective_sshd_config AuthorizedKeysFile) || return 1
    [[ " $locations " == *' .ssh/authorized_keys '* ||
       " $locations " == *" $home/.ssh/authorized_keys "* ||
       " $locations " == *' %h/.ssh/authorized_keys '* ]] || return 1
    uid=$(id -u "$admin") || return 1
    [[ -f "$home/.ssh/authorized_keys" ]] || return 1
    for path in "$home" "$home/.ssh" "$home/.ssh/authorized_keys"; do
        [[ ! -L "$path" ]] || return 1
        read -r owner mode < <(stat -c '%u %a' -- "$path") || return 1
        [[ "$owner" == "$uid" || "$owner" == 0 ]] && (( (8#$mode & 022) == 0 )) || return 1
    done
    # Public key files in ~/.ssh alone prove nothing about inbound access.
    # Parse as the owner, never as root on behalf of an unprivileged user.
    if [[ "$uid" == "$EUID" ]]; then
        ssh-keygen -l -f "$home/.ssh/authorized_keys" >/dev/null 2>&1
    else
        runuser -u "$admin" -- ssh-keygen -l -f "$home/.ssh/authorized_keys" >/dev/null 2>&1
    fi
}

assess_ssh_admin_key() {
    local admin="${SUDO_USER:-root}"
    if ssh_admin_key_present; then
        record_check SSH_KEY_GEN PASS "$(ui 'Autorisierter Schlüssel gefunden. Anmeldung separat testen' 'Authorized key found. Test login separately') ($admin)"
    elif [[ "$(get_effective_sshd_config PubkeyAuthentication)" == no ]]; then
        record_check SSH_KEY_GEN FAIL "PubkeyAuthentication=no ($admin)"
    elif [[ -n "$(get_effective_sshd_config AuthorizedKeysCommand)" && "$(get_effective_sshd_config AuthorizedKeysCommand)" != none ]] ||
         [[ -n "$(get_effective_sshd_config TrustedUserCAKeys)" && "$(get_effective_sshd_config TrustedUserCAKeys)" != none ]]; then
        record_check SSH_KEY_GEN WARN "$(ui 'Extern verwaltete Schlüssel oder Zertifikate manuell prüfen' 'Verify externally managed keys or certificates manually') ($admin)"
    else
        record_check SSH_KEY_GEN FAIL "$(ui 'Kein überprüfbarer autorisierter Schlüssel. Pfad, Eigentümer und Rechte prüfen' 'No verifiable authorized key. Check path, ownership and permissions') ($admin)"
    fi
}

ssh_requires_key() {
    local methods="$1" chain
    [[ -n "$methods" ]] || return 1
    for chain in $methods; do
        [[ ",$chain," == *,publickey,* ]] || return 1
    done
}

ssh_requires_key_and_pam() {
    local methods="$1" chain
    ssh_requires_key "$methods" || return 1
    for chain in $methods; do
        [[ ",$chain," == *,keyboard-interactive,* || ",$chain," == *,keyboard-interactive:pam,* ]] || return 1
    done
}

ssh_google_2fa_assessment() {
    local admin="${SUDO_USER:-root}" home methods line
    home=$(resolve_user_home_dir "$admin")
    methods=$(get_effective_sshd_config AuthenticationMethods)
    line=$(awk '/^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_google_authenticator[.]so([[:space:]]|$)/ { print; exit }' /etc/pam.d/sshd 2>/dev/null)
    if [[ -n "$line" && "$line" != *nullok* && -n "$home" &&
          -f "$home/.google_authenticator" && ! -L "$home/.google_authenticator" &&
          -s "$home/.google_authenticator" &&
          "$(stat -c '%u:%a' "$home/.google_authenticator")" == "$(id -u "$admin"):600" &&
          "$(get_effective_sshd_config UsePAM)" == yes &&
          "$(get_effective_sshd_config KbdInteractiveAuthentication)" == yes ]] &&
       is_package_installed libpam-google-authenticator && ssh_requires_key_and_pam "$methods" &&
       grep -Fxq "auth [success=ignore auth_err=1 default=die] pam_succeed_if.so quiet user = $admin" /etc/pam.d/sshd; then
        record_check SSH_GOOGLE_2FA PASS "$(ui 'Schlüssel und Google Authenticator konfiguriert für' 'Key and Google Authenticator configured for') $admin"
    elif [[ -n "$line" || "$methods" == *keyboard-interactive* ]] || ssh_detect_pam_2fa_modules >/dev/null; then
        record_check SSH_GOOGLE_2FA WARN "$(ui 'MFA oder PAM vorhanden. OTP-Pflicht für dieses Konto manuell prüfen' 'MFA or PAM present. Verify OTP enforcement for this account manually') ($admin)"
    else
        record_check SSH_GOOGLE_2FA WARN "$(ui 'Optionale Google-2FA nicht nachgewiesen' 'Optional Google 2FA not verified') ($admin)"
    fi
}

ssh_password_paths_safe() {
    local password="$1" keyboard="$2" methods="$3"
    [[ "$password" == no ]] && { [[ "$keyboard" == no ]] || ssh_requires_key "$methods"; }
}

assess_ssh_access() {
    local ssh_assessment_dump root password keyboard methods key parameter value threshold
    ssh_assessment_dump=$(sshd_effective_dump) || {
        for key in SSH_ROOT_LOGIN SSH_PASSWORD_AUTH SSH_X11 SSH_AGENT_FWD SSH_TCP_FWD SSH_GRACE_TIME SSH_MAX_AUTH SSH_CRYPTO_POLICY SSH_GOOGLE_2FA SSH_KEY_GEN; do
            record_check "$key" WARN "$(ui 'SSH-Konfiguration nicht ermittelbar. sshd -T prüfen.' 'Effective SSH settings unknown. Check sshd -T.')"
        done
        return 0
    }
    root=$(get_effective_sshd_config PermitRootLogin root)
    password=$(get_effective_sshd_config PasswordAuthentication)
    keyboard=$(get_effective_sshd_config KbdInteractiveAuthentication)
    methods=$(get_effective_sshd_config AuthenticationMethods)
    if [[ "$root" =~ ^(no|prohibit-password|without-password|forced-commands-only)$ ]]; then
        record_check SSH_ROOT_LOGIN PASS "PermitRootLogin=$root"
    else
        record_check SSH_ROOT_LOGIN FAIL "PermitRootLogin=${root:-?}"
    fi
    local status=FAIL
    ssh_password_paths_safe "$password" "$keyboard" "$methods" && status=PASS
    record_check SSH_PASSWORD_AUTH "$status" "${SUDO_USER:-root}${SSH_CONNECTION:+ ($SSH_CONNECTION)} PasswordAuthentication=${password:-?}, KbdInteractiveAuthentication=${keyboard:-?}, AuthenticationMethods=${methods:-?}"
    while read -r key parameter threshold; do
        value=$(get_effective_sshd_config "$parameter")
        status=FAIL
        if [[ "$threshold" == no && "$value" == no ]] ||
           [[ "$threshold" != no && "$value" =~ ^[1-9][0-9]*$ && "$value" -le "$threshold" ]]; then
            status=PASS
        fi
        record_check "$key" "$status" "$parameter=${value:-?}"
    done <<'CHECKS'
SSH_X11 X11Forwarding no
SSH_AGENT_FWD AllowAgentForwarding no
SSH_TCP_FWD AllowTcpForwarding no
SSH_GRACE_TIME LoginGraceTime 30
SSH_MAX_AUTH MaxAuthTries 3
CHECKS
    local ciphers macs kex weak
    ciphers=$(get_effective_sshd_config Ciphers)
    macs=$(get_effective_sshd_config MACs)
    kex=$(get_effective_sshd_config KexAlgorithms)
    weak=$(ssh_values_matching_regex "$ciphers,$macs,$kex" '(^arcfour|[-]cbc$|^hmac-(md5|sha1|ripemd160)|^umac-64|^diffie-hellman-group1-|^diffie-hellman-.*-sha1$)')
    if [[ -z "$ciphers" || -z "$macs" || -z "$kex" ]]; then
        record_check SSH_CRYPTO_POLICY WARN "$(ui 'SSH-Algorithmen nicht prüfbar' 'SSH algorithms unknown')"
    elif [[ -n "$weak" ]]; then
        record_check SSH_CRYPTO_POLICY FAIL "$(ui 'Veraltete SSH-Algorithmen' 'Legacy SSH algorithms') $weak"
    else
        record_check SSH_CRYPTO_POLICY PASS "$(ui 'Keine der geprüften Altverfahren aktiv' 'None of the tested legacy algorithms enabled')"
    fi
    ssh_google_2fa_assessment
    assess_ssh_admin_key
}

get_ssh_port() {
    local port
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        port="${SSH_CONNECTION##* }"
    else
        port=$(get_effective_sshd_config port) || return 1
    fi
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && validate_port "$port" || return 1
    # A configured hint must agree with the live session / daemon.
    [[ -z "${AUTO_SSH_PORT:-}" || "$AUTO_SSH_PORT" == "$port" ]] || return 1
    printf '%s\n' "$port"
}

get_effective_sysctl_config() {
    sysctl -n "$1" 2>/dev/null || echo "not_set"
}

ssh_values_matching_regex() {
    local csv="$1" regex="$2"
    awk -v RS=',' -v ORS=',' -v re="$regex" 'NF { gsub(/^[[:space:]]+|[[:space:]]+$/, ""); if ($0 ~ re) print $0 }' <<< "$csv" | sed 's/,$//'
}

host_has_container_networks() {
    ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | grep -Eq '^(docker0|cni0|podman0|br-|virbr|lxcbr)'
}

sysctl_value_matches_policy() {
    local param="$1" desired="$2" current="$3"
    case "$param" in
        # Loose mode can be required for asymmetric routing, even without Docker.
        net.ipv4.conf.*.rp_filter) [[ "$current" == 1 || "$current" == 2 ]] ;;
        net.ipv6.conf.*.accept_source_route) [[ "$current" =~ ^-[1-9][0-9]*$ ]] ;;
        kernel.yama.ptrace_scope) [[ "$current" =~ ^[123]$ ]] ;;
        *) [[ "$current" == "$desired" ]] ;;
    esac
}

load_sysctl_policy() {
    declare -gA SYSCTL_POLICY=()
    SYSCTL_POLICY=(
        ["net.ipv4.conf.all.rp_filter"]="1"             ["net.ipv4.conf.default.rp_filter"]="1"
        ["net.ipv4.conf.all.accept_redirects"]="0"      ["net.ipv4.conf.default.accept_redirects"]="0"
        ["net.ipv6.conf.all.accept_redirects"]="0"      ["net.ipv6.conf.default.accept_redirects"]="0"
        ["net.ipv4.conf.all.secure_redirects"]="0"      ["net.ipv4.conf.default.secure_redirects"]="0"
        ["net.ipv4.conf.all.send_redirects"]="0"        ["net.ipv4.conf.default.send_redirects"]="0"
        ["net.ipv4.conf.all.accept_source_route"]="0"   ["net.ipv4.conf.default.accept_source_route"]="0"
        ["net.ipv6.conf.all.accept_source_route"]="-1"  ["net.ipv6.conf.default.accept_source_route"]="-1"
        ["net.ipv4.conf.all.log_martians"]="1"          ["net.ipv4.conf.default.log_martians"]="1"
        ["net.ipv4.icmp_echo_ignore_broadcasts"]="1"    ["net.ipv4.icmp_ignore_bogus_error_responses"]="1"
        ["net.ipv4.tcp_syncookies"]="1"                 ["net.ipv4.tcp_rfc1337"]="1"
        ["kernel.randomize_va_space"]="2"               ["kernel.sysrq"]="0"
        ["kernel.kptr_restrict"]="2"                    ["kernel.dmesg_restrict"]="1"
        ["kernel.yama.ptrace_scope"]="1"                ["kernel.core_uses_pid"]="1"
        ["fs.protected_hardlinks"]="1"                  ["fs.protected_symlinks"]="1"
        ["fs.protected_fifos"]="2"                      ["fs.protected_regular"]="2"
    )
}

normalize_octal_umask() {
    [[ ${1:-} =~ ^0?[0-7]{3}$ ]] || return 1
    printf '%03o\n' "$((8#$1))"
}
octal_umask_is_restrictive_enough() {
    local mask required
    mask=$(normalize_octal_umask "$1") || return 1
    required=${AUTO_LOGIN_UMASK:-027}
    [[ $required =~ ^0?[0-7]{3}$ ]] || return 1
    (( (8#$mask & 8#027) == 8#027 && (8#$mask & 8#$required) == 8#$required ))
}
merge_umask() {
    local mask
    mask=$(normalize_octal_umask "$1") || mask=000
    printf '%03o\n' "$((8#$mask | 8#${AUTO_LOGIN_UMASK:-027}))"
}


append_audit_watch_if_exists() {
    local outfile="$1" path="$2" perms="$3" key="$4"
    [[ -e "$path" ]] || return 0
    printf -- '-w %s -p %s -k %s\n' "$path" "$perms" "$key" >> "$outfile"
}

set_or_append_login_defs_key() {
    local file="$1" key="$2" value="$3"
    if grep -qE "^[[:space:]]*${key}[[:space:]]+" "$file" 2>/dev/null; then
        sed -i -E "s|^[[:space:]]*${key}[[:space:]]+.*|${key}\t\t${value}|" "$file"
    else
        printf '\n%s\t\t%s\n' "$key" "$value" >> "$file"
    fi
}


ensure_service_running() {
    local service="$1"
    backup_service "$service" || return 1
    if ! systemctl is-active --quiet "$service" 2>/dev/null && ask_yes_no "$(ui 'Dienst starten?' 'Start service?') $service" "y"; then
        run_cmd "SERVICE_STARTED:$service" systemctl start "$service" || return 1
        txlog SERVICE_STARTED "$service" || return 1
    fi
    if ! systemctl is-enabled --quiet "$service" 2>/dev/null && ask_yes_no "$(ui 'Beim Booten aktivieren?' 'Enable at boot?') $service" "y"; then
        run_cmd "SERVICE_ENABLED:$service" systemctl enable "$service" || return 1
        txlog SERVICE_ENABLED "$service" || return 1
    fi
}

is_fail2ban_jail_enabled() {
    systemctl is-active --quiet fail2ban 2>/dev/null &&
        fail2ban-client status "$1" >/dev/null 2>&1
}

get_apt_conf_value() {
    # Parse apt-config dump output or an individual file without evaluating shell code.
    awk -v key="$2" 'tolower($1) == tolower(key) {v=$2; gsub(/^"|";$|;$/, "", v)} END {if (v != "") print v; else exit 1}' "$1"
}

unattended_upgrades_policy_diff() {
    local config key value timer
    is_package_installed unattended-upgrades || { ui "Paket fehlt" "Package missing"; return; }
    config=$(mktemp_tracked) || { echo "mktemp"; return; }
    LC_ALL=C apt-config dump > "$config" 2>/dev/null || { echo "apt-config"; return; }
    value=$(get_apt_conf_value "$config" APT::Periodic::Enable || true)
    case "${value,,}" in ''|1|true|on|yes) ;; *) echo "APT::Periodic::Enable=$value" ;; esac
    for key in APT::Periodic::Update-Package-Lists APT::Periodic::Unattended-Upgrade; do
        value=$(get_apt_conf_value "$config" "$key" || true)
        [[ "$value" =~ ^[1-9][0-9]*$ || "$value" == always ]] || echo "$key=${value:-?}"
    done
    for timer in apt-daily.timer apt-daily-upgrade.timer; do
        systemctl is-enabled --quiet "$timer" 2>/dev/null &&
            systemctl is-active --quiet "$timer" 2>/dev/null || echo "$timer"
    done
    return 0
}

# install_managed_file returns 1 for an already identical file.
install_policy_file() {
    local result=0
    install_managed_file "$1" "$2" 644 || result=$?
    (( result == 0 || result == 1 ))
}

declare -A ufw_rules=()

is_ufw_allowed() {
    local key="$1"
    [[ -v ufw_rules["$key"] || -v ufw_rules["${key%/*}"] ]] && return 0
    return 1
}


get_listening_ports() {
    local proto flag state line socket port proc rows
    for proto in tcp udp; do
        if [[ "$proto" == tcp ]]; then flag=-ltnp; state=LISTEN
        else flag=-lunp; state=UNCONN; fi
        rows="$(LC_ALL=C ss "$flag")" || return 1
        while IFS= read -r line; do
            case "$line" in ''|State*|Netid*) continue ;; "$state"*) ;; *) return 1 ;; esac
            read -r _ _ _ socket _ <<< "$line"
            case "$socket" in 127.*:*|'[::1]:'*|'[::ffff:127.'*:*) continue ;; esac
            port="${socket##*:}"
            [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && validate_port "$port" || return 1
            proc=unknown
            if [[ "$line" =~ users:\(\(\"([^\"]+)\" ]]; then proc="${BASH_REMATCH[1]}"; fi
            printf '%s,%s,%s\n' "$port" "$proto" "$proc"
        done <<< "$rows"
    done
}

ufw_is_active() {
    [[ "${1%%$'\n'*}" == 'Status: active' ]]
}

ufw_host_baseline_active() {
    local status
    status=$(LC_ALL=C ufw status verbose 2>/dev/null) || return 1
    ufw_is_active "$status" && grep -Eq '^Default: (deny|reject) \(incoming\)' <<< "$status"
}

fail2ban_port_matches() {
    # 0 = covered, 1 = definitely absent, 2 = cannot interpret the action.
    local value="$1" port="$2" item first last alias result=1
    local -a items=()
    [[ -n "$value" ]] || return 2
    IFS=, read -ra items <<< "$value"
    for item in "${items[@]}"; do
        item="${item//[[:space:]]/}"
        if [[ "$item" =~ ^([0-9]+)[:-]([0-9]+)$ ]]; then
            first="${BASH_REMATCH[1]}"
            last="${BASH_REMATCH[2]}"
            if ! validate_port "$first" || ! validate_port "$last" || (( first > last )); then
                result=2
            elif (( port >= first && port <= last )); then
                return 0
            fi
        else
            if [[ "$item" =~ ^[[:alpha:]][[:alnum:]_-]*$ ]]; then
                alias=$(getent services "$item/tcp" 2>/dev/null | awk '{print $2}') || alias=''
                item="${alias%/tcp}"
            fi
            if ! validate_port "$item"; then result=2
            elif [[ "$item" == "$port" ]]; then return 0; fi
        fi
    done
    return "$result"
}

assess_fail2ban_ssh() {
    local port actions action ports protocol kind result unknown=false known=false
    local -a names=()
    if ! is_package_installed fail2ban || ! is_fail2ban_jail_enabled sshd; then
        record_check FAIL2BAN FAIL "$(ui 'Fail2ban oder SSH-Jail nicht aktiv' 'Fail2ban or sshd jail inactive')"
        return
    fi
    if ! port=$(get_ssh_port) || ! actions=$(LC_ALL=C fail2ban-client get sshd actions 2>/dev/null); then
        record_check FAIL2BAN WARN "$(ui 'SSH-Port oder Sperraktionen unbekannt' 'SSH port or ban actions unavailable')"
        return
    fi
    # fail2ban-client lists comma-separated actions below an optional heading.
    actions="${actions#The jail sshd has the following actions:}"
    IFS=, read -ra names <<< "${actions//$'\n'/,}"
    for action in "${names[@]}"; do
        action="${action//[[:space:]]/}"
        case "$action" in ''|mail*|sendmail*|notify*|abuseipdb*) continue ;; esac
        if [[ ! "$action" =~ ^(iptables|nftables|firewallcmd)(-[[:alnum:]_.-]+)?$ ]]; then
            unknown=true
            continue
        fi
        protocol=$(fail2ban-client get sshd action "$action" protocol 2>/dev/null) || protocol=''
        protocol="${protocol//[[:space:]]/}"
        case ",$protocol," in
            *,tcp,*|*,all,*) ;;
            ,udp,) known=true; continue ;;
            *) unknown=true; continue ;;
        esac
        # Older releases expose allports only in the action name. Such actions
        # may still report a default 'ssh' port which does not limit the ban.
        kind=$(fail2ban-client get sshd action "$action" type 2>/dev/null) || kind=''
        if [[ "$kind" == allports || ( -z "$kind" && "$action" == *-allports ) ]]; then
            record_check FAIL2BAN PASS "sshd · $action · $(ui 'alle TCP-Ports' 'all TCP ports')"
            return
        fi
        case "$kind" in ''|multiport|oneport) ;; *) unknown=true; continue ;; esac
        ports=$(fail2ban-client get sshd action "$action" port 2>/dev/null) || ports=''
        result=0
        fail2ban_port_matches "$ports" "$port" || result=$?
        case "$result" in
            0) record_check FAIL2BAN PASS "sshd · $action · $port/tcp"; return ;;
            1) known=true ;;
            *) unknown=true ;;
        esac
    done
    if $known && ! $unknown; then
        record_check FAIL2BAN FAIL "$(ui 'SSH-Jail aktiv, Sperraktionen erfassen diesen Port nicht' 'SSH jail active, ban actions miss this port') — $port/tcp"
    else
        record_check FAIL2BAN WARN "$(ui 'SSH-Jail aktiv, Portabdeckung manuell prüfen' 'SSH jail active, verify port coverage manually') — $port/tcp"
    fi
}

assess_apt_upgrades() {
    local diff trigger result timer_result stamp now
    diff=$(unattended_upgrades_policy_diff)
    if [[ -n "$diff" ]]; then
        record_check UNATTENDED_UPGRADES FAIL "$(ui 'Automatische Updates prüfen' 'Check automatic upgrades') — ${diff//$'\n'/, }"
        return
    fi
    # Result=success can be the initial state of a service that never ran.
    # A timer trigger does not by itself prove updates were installed.
    result=$(systemctl show -p Result --value apt-daily-upgrade.service 2>/dev/null) || result=''
    timer_result=$(systemctl show -p Result --value apt-daily-upgrade.timer 2>/dev/null) || timer_result=''
    trigger=$(LC_ALL=C TZ=UTC systemctl show -p LastTriggerUSec --value apt-daily-upgrade.timer 2>/dev/null) || trigger=''
    if [[ ( -n "$result" && "$result" != success ) || ( -n "$timer_result" && "$timer_result" != success ) ]]; then
        record_check UNATTENDED_UPGRADES FAIL "apt-daily-upgrade · Service=${result:-?} · Timer=${timer_result:-?}"
        return
    fi
    if [[ "$trigger" =~ ^[0-9]{15,17}$ ]]; then
        stamp=$((10#$trigger / 1000000))
    elif [[ "$trigger" == *-*-* ]]; then
        stamp=$(LC_ALL=C TZ=UTC date -d "$trigger" +%s 2>/dev/null) || stamp=0
    else
        stamp=0
    fi
    now=$(date +%s)
    if [[ "$result" != success || "$stamp" == 0 ]] || (( stamp > now )); then
        record_check UNATTENDED_UPGRADES WARN "$(ui 'APT-Timer aktiv, letzter Lauf nicht bestätigt' 'APT timers active, last run unconfirmed')"
    elif (( now - stamp > 172800 )); then
        record_check UNATTENDED_UPGRADES WARN "$(ui 'Letzte Auslösung des täglichen APT-Timers vor mehr als 48 Stunden' 'Daily APT timer last triggered over 48 hours ago') — $trigger"
    else
        record_check UNATTENDED_UPGRADES PASS "apt-daily-upgrade · Result=$result · $trigger"
    fi
}

assess_network_services() {
    if is_package_installed ufw && ufw_host_baseline_active; then
        if $HOST_HAS_DOCKER || $HOST_HAS_PODMAN || host_has_container_networks; then
            record_check UFW_ACTIVE WARN "$(ui 'UFW aktiv. Veröffentlichte Container-Ports separat prüfen.' 'UFW active. Check published container ports separately.')"
        else
            record_check UFW_ACTIVE PASS "$(ui 'UFW aktiv, eingehend standardmäßig gesperrt' 'UFW active, incoming traffic denied by default')"
        fi
    else
        record_check UFW_ACTIVE FAIL "$(ui 'UFW fehlt, ist inaktiv oder eingehende Verbindungen sind nicht standardmäßig gesperrt' 'UFW missing, inactive or incoming traffic not denied by default')"
    fi
    assess_fail2ban_ssh
    assess_apt_upgrades
}


print_aide_observability_info() {
    local helper cfg_auto="/var/lib/aide/aide.conf.autogenerated" cfg_static="/etc/aide/aide.conf"
    helper="$(aide_find_helper 2>/dev/null || true)"
    echo
    info "${C_BOLD}AIDE · $(ui 'Protokolle und Konfiguration' 'Logs and configuration')${C_RESET}"
    echo "  - Status               /var/log/security-script/aide-status"
    echo "  - $(ui Tagesberichte 'Daily reports')       /var/log/security-script/aide-report-YYYYMMDD.log"
    echo "  - Init-Log:            $AIDE_INIT_LOG"
    echo "  - $(ui Ausnahmen Exclusions)            $AIDE_LOCAL_EXCLUDES"
    echo "  - $(ui Konfiguration Configuration)        $cfg_auto"
    if [[ -n "$helper" ]]; then
        echo "  - AIDE-Helper:         $helper"
        echo "  - Manueller Check:     $helper && aide --config=$cfg_auto --check"
        echo "  - Baseline aktualisieren:"
        echo "                         $helper"
        echo "                         aide --config=$cfg_auto --update"
    else
        echo "  - AIDE-Basisconfig:    $cfg_static"
        echo "  - Manueller Check:     aide --config=$cfg_auto --check"
        echo "  - Baseline aktualisieren:"
        echo "                         aide --config=$cfg_auto --update"
    fi
    echo "                         cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
    echo "                         ODER cp /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz"
    echo "  - Baseline-Dateien:    /var/lib/aide/aide.db oder /var/lib/aide/aide.db.gz"
    echo "  - Cronjob:             $AIDE_CRON"
    echo
}


normalize_sshd_include_path() {
    # Do not edit the main file, especially on systems with custom Match/Include rules.
    grep -Eiq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config[.]d/[*][.]conf([[:space:]]|$)' "$1"
}

ssh_detect_pam_2fa_modules() {
    local pam_file="/etc/pam.d/sshd"
    local -a mods=()
    [[ -f "$pam_file" ]] || return 1
    grep -Eq '^[[:space:]]*auth[[:space:]].*pam_google_authenticator\.so\b' "$pam_file" && mods+=("pam_google_authenticator.so")
    grep -Eq '^[[:space:]]*auth[[:space:]].*pam_oath\.so\b' "$pam_file" && mods+=("pam_oath.so")
    grep -Eq '^[[:space:]]*auth[[:space:]].*pam_u2f\.so\b' "$pam_file" && mods+=("pam_u2f.so")
    grep -Eq '^[[:space:]]*auth[[:space:]].*pam_yubico\.so\b' "$pam_file" && mods+=("pam_yubico.so")
    (( ${#mods[@]} > 0 )) || return 1
    printf '%s\n' "${mods[*]}"
}


auditd_unit_exists() {
    systemctl list-unit-files --type=service 2>/dev/null | awk '{print $1}' | grep -qx 'auditd.service'
}

auditd_is_active() {
    systemctl is-active --quiet auditd 2>/dev/null || pgrep -x auditd >/dev/null 2>&1
}

aide_collect_config_files() {
    local -a files=()
    [[ -f /etc/aide/aide.conf ]] && files+=(/etc/aide/aide.conf)
    if compgen -G '/etc/aide/aide.conf.d/*' >/dev/null 2>&1; then
        while IFS= read -r f; do
            [[ -f "$f" ]] && files+=("$f")
        done < <(find /etc/aide/aide.conf.d -maxdepth 1 -type f | sort)
    fi
    printf '%s\n' "${files[@]}"
}

aide_expand_value() {
    local value="$1" file
    declare -A defs=()
    while IFS= read -r file; do
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            if [[ "$line" =~ ^[[:space:]]*@@define[[:space:]]+([A-Za-z0-9_]+)[[:space:]]+(.+)$ ]]; then
                defs["${BASH_REMATCH[1]}"]="${BASH_REMATCH[2]}"
            fi
        done < "$file"
    done < <(aide_collect_config_files)

    local k repl
    for k in "${!defs[@]}"; do
        repl="${defs[$k]}"
        value="${value//@@\{$k\}/$repl}"
        value="${value//@$k/$repl}"
    done
    value="${value#file:}"
    value="${value%\"}"; value="${value#\"}"
    echo "$value"
}

aide_get_config_path() {
    local wanted="$1" file line raw
    while IFS= read -r file; do
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" =~ ^[[:space:]]*# ]] && continue
            if [[ "$line" =~ ^[[:space:]]*${wanted}[[:space:]]*=[[:space:]]*(.+)$ ]]; then
                raw="${BASH_REMATCH[1]}"
                aide_expand_value "$raw"
                return 0
            fi
        done < "$file"
    done < <(aide_collect_config_files)
    return 1
}

aide_input_path() {
    local p
    p=$(aide_get_config_path database_in 2>/dev/null || aide_get_config_path database 2>/dev/null || true)
    if [[ -z $p ]]; then
        p=/var/lib/aide/aide.db
        if [[ ! -e $p && -s $p.gz ]]; then p+=.gz; fi
    fi
    [[ $p == /* && $p != *.new && $p != *.new.gz && $p != *'@'* ]] || return 1
    printf '%s\n' "$p"
}
aide_baseline_exists() {
    local p="${1:-}"
    [[ -n $p ]] || p=$(aide_input_path) || return 1
    [[ -s $p && -f $p && -r $p && ! -L $p ]] || return 1
    # Check the database envelope, including gzip integrity when applicable.
    if [[ $p == *.gz ]] || [[ $(od -An -tx1 -N2 "$p" | tr -d ' ') == 1f8b ]]; then
        gzip -cd -- "$p"
    else
        cat -- "$p"
    fi | awk '/^@@begin_db/{b=1} /^@@db_spec/{s=1} /^\//{n++} /^@@end_db/{e=1} END{exit !(b&&s&&n&&e)}'
}
assess_aide() {
    local cfg last=unknown
    if ! is_package_installed aide || ! aide_baseline_exists; then
        record_check AIDE FAIL "$(ui 'AIDE oder lesbare Referenzdatenbank fehlt' 'AIDE or readable baseline missing')"
        return
    fi
    cfg=$(aide_runtime_config_path) || cfg=""
    if [[ -z $cfg ]] || ! timeout 30 aide --config="$cfg" --config-check >/dev/null 2>&1; then
        record_check AIDE WARN "$(ui 'Konfiguration nicht verifiziert' 'Configuration unverified')"
        return
    fi
    if [[ -r /var/log/security-script/aide-status ]]; then
        read -r last < /var/log/security-script/aide-status || last=unknown
    fi
    if [[ $last == *' exit=0' ]] && find /var/log/security-script/aide-status -mmin -2880 -print 2>/dev/null | grep -q .; then
        record_check AIDE PASS "$last"
    elif [[ $last == *' exit='* && $last != *' exit=0' ]]; then
        record_check AIDE FAIL "$(ui 'AIDE-Befund prüfen' 'Review AIDE findings') $last"
    else
        record_check AIDE WARN "$(ui 'Datenbank vorhanden, letzter Lauf' 'Baseline present, last check') $last"
    fi
}

aide_promote_new_database() {
    local output=$1 target candidate
    target=$(aide_input_path) || return 1
    [[ $target == /var/lib/aide/* && $target != */../* && $output != "$target" ]] || return 1
    aide_baseline_exists "$output" && backup_file "$target" || return 1
    candidate=$(mktemp "${target}.XXXXXXXX") || return 1
    if ! cp -- "$output" "$candidate" || ! mv -fT -- "$candidate" "$target"; then
        rm -f -- "$candidate"
        return 1
    fi
}

aide_init_running() {
    pgrep -af '(^|/)(aide|aideinit)( |$)|aide .*--init' >/dev/null 2>&1
}

aide_find_helper() {
    local p
    for p in \
        "$(command -v update-aide.conf 2>/dev/null || true)" \
        /usr/sbin/update-aide.conf \
        /usr/bin/update-aide.conf \
        /usr/libexec/aide/update-aide.conf \
        /usr/lib/aide/update-aide.conf \
        /usr/share/aide/bin/update-aide.conf; do
        [[ -n "$p" && -x "$p" ]] || continue
        echo "$p"
        return 0
    done
    return 1
}

aide_runtime_config_path() {
    local cfg_auto="/var/lib/aide/aide.conf.autogenerated"
    if [[ -f "$cfg_auto" ]]; then
        echo "$cfg_auto"
        return 0
    fi
    if [[ -f /etc/aide/aide.conf ]]; then
        echo "/etc/aide/aide.conf"
        return 0
    fi
    return 1
}

aide_write_local_excludes() {
    local texc path rc=0
    texc=$(mktemp_tracked)
    mkdir -p /etc/aide/aide.conf.d >/dev/null 2>&1 || true
    {
        echo "# Added by security_script.sh"
        echo "# Reduces AIDE runtime on container/data-heavy hosts"
        for path in /run /proc /sys /dev /tmp /var/tmp /var/lib/clamav; do
            [[ -e "$path" ]] || continue
            printf '!%s($|/)
' "$path"
        done
        if [[ -d /var/lib/docker ]] || command -v docker >/dev/null 2>&1; then
            printf '!/var/lib/docker($|/)
'
        fi
        if [[ -d /var/lib/containers ]] || command -v podman >/dev/null 2>&1; then
            printf '!/var/lib/containers($|/)
'
        fi
        [[ -d /var/lib/containerd ]] && printf '!/var/lib/containerd($|/)
'
        [[ -d /var/log/sysstat ]] && printf '!/var/log/sysstat($|/)
'
        [[ -f /var/log/audit/audit.log ]] && printf '!/var/log/audit/audit\.log$
'
        [[ -f /opt/portainer/portainer.db ]] && printf '!/opt/portainer/portainer\.db$
'
        [[ -d /mnt/icybox ]] && printf '!/mnt/icybox($|/)
'
    } > "$texc"

    install_managed_file "$AIDE_LOCAL_EXCLUDES" "$texc" 644
    rc=$?
    if [[ "$rc" -eq 0 || "$rc" -eq 1 ]]; then
        return 0
    fi
    return "$rc"
}

aide_generate_fallback_config() {
    local out="/var/lib/aide/aide.conf.autogenerated" refresh_log="/var/log/security-script/aide-config-refresh.log"
    local tmp file

    [[ -f /etc/aide/aide.conf ]] || {
        error "Neither update-aide.conf nor /etc/aide/aide.conf is available for AIDE."
        return 1
    }

    mkdir -p /var/lib/aide /etc/aide/aide.conf.d >/dev/null 2>&1 || true
    tmp=$(mktemp_tracked)
    cat /etc/aide/aide.conf > "$tmp" || return 1

    if [[ -d /etc/aide/aide.conf.d ]]; then
        while IFS= read -r file; do
            [[ -f "$file" ]] || continue
            printf '
# --- merged from %s ---
' "$file" >> "$tmp"
            if [[ -x "$file" ]]; then
                "$file" >> "$tmp" 2>>"$refresh_log" || {
                    error "Executable AIDE snippet failed: $file. See $refresh_log"
                    return 1
                }
            else
                cat "$file" >> "$tmp" || return 1
            fi
            printf '
' >> "$tmp"
        done < <(find /etc/aide/aide.conf.d -maxdepth 1 -type f | sort)
    fi

    install -m 600 "$tmp" "$out" || {
        error "Could not write autogenerated AIDE config: $out"
        return 1
    }
    success "AIDE autogenerated config built via fallback merge."
    return 0
}

aide_refresh_generated_config() {
    local refresh_log="/var/log/security-script/aide-config-refresh.log" helper=""
    helper="$(aide_find_helper 2>/dev/null || true)"
    if [[ -n "$helper" ]]; then
        if "$helper" >"$refresh_log" 2>&1; then
            success "AIDE autogenerated config refreshed."
            return 0
        fi
        error "AIDE helper failed. See $refresh_log"
        return 1
    fi

    warn "update-aide.conf not found. Building fallback config: /var/lib/aide/aide.conf.autogenerated"
    aide_generate_fallback_config
}

run_aide_init_command() {
    local timeout_value="${AIDE_INIT_TIMEOUT:-0}" cfg rc=0 output
    local -a cmd=(nice -n 19)
    if aide_init_running; then error "AIDE · $(ui 'Initialisierung läuft' 'Already running')"; return 1; fi
    backup_file /var/lib/aide/aide.conf.autogenerated || return 1
    aide_write_local_excludes && aide_refresh_generated_config || return 1
    cfg=$(aide_runtime_config_path) || return 1
    output=$(aide_get_config_path database_out 2>/dev/null || true)
    output=${output:-/var/lib/aide/aide.db.new}
    [[ $output == /var/lib/aide/* && $output != */../* && ( $output == *.new || $output == *.new.gz ) ]] || return 1
    backup_file "$output" || return 1
    command -v ionice >/dev/null && cmd+=(ionice -c3)
    if (( timeout_value > 0 )); then cmd+=(timeout --foreground "$timeout_value"); fi
    "${cmd[@]}" aide --config="$cfg" --init </dev/null >"$AIDE_INIT_LOG" 2>&1 &
    CURRENT_CHILD_PID=$!
    wait "$CURRENT_CHILD_PID" || rc=$?
    CURRENT_CHILD_PID=""
    (( rc == 0 )) || return "$rc"
    [[ -s $output ]] && aide_promote_new_database "$output" && aide_baseline_exists
}

print_security_log_summary() {
    echo
    info "${C_BOLD}$(tr_msg relevant_logs)${C_RESET}"
    echo "  - $(tr_msg log_changes_label):   $SCRIPT_LOG_FILE"
    echo "  - $(tr_msg txlog_label):     $TRANSACTION_LOG"
    if [[ -f "$COMPLIANCE_REPORT" ]]; then
        echo "  - Compliance-Report:   $COMPLIANCE_REPORT"
    else
        echo "  - Compliance-Report:   $COMPLIANCE_REPORT (wird über Punkt 11 frisch erzeugt)"
    fi
    [[ -f "$ROLLBACK_ACTION_REPORT" ]] && echo "  - Rollback-Report:     $ROLLBACK_ACTION_REPORT"
    echo "  - Embedded Check-Katalog: im Skript selbst"
    echo "  - Embedded Ausnahmen:     im Skript selbst"
    [[ -f "$AUDITD_RULES" || -f /var/log/audit/audit.log ]] && echo "  - Auditd-Rohlog:       /var/log/audit/audit.log"
    [[ -f "$AUDITD_RULES" ]] && echo "  - Auditd-Regeln:       $AUDITD_RULES"
    [[ -f "$AIDE_CRON" || -f /var/log/security-script/aide-status ]] && echo "  - AIDE-Sammellog:      /var/log/security-script/aide-status"
    [[ -f /var/log/security-script/aide-report-$(date +%Y%m%d).log ]] && echo "  - AIDE-Tagesreport:    /var/log/security-script/aide-report-$(date +%Y%m%d).log"
    [[ -f "$AIDE_INIT_LOG" ]] && echo "  - AIDE-Init-Log:       $AIDE_INIT_LOG"
    echo
}

show_log_file_tail() {
    local title="$1" file="$2" lines="${3:-80}"
    echo
    echo -e "${C_BOLD}${title}${C_RESET}"
    echo "Path: $file"
    echo "------------------------------------------------------------"
    if [[ -f "$file" ]]; then
        tail -n "$lines" "$file"
    else
        warn "Log file not found: $file"
    fi
    echo
    read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _
}

show_command_output_pagerless() {
    local title="$1"; shift
    echo
    echo -e "${C_BOLD}${title}${C_RESET}"
    echo "------------------------------------------------------------"
    "$@" 2>&1 || true
    echo
    read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _
}

show_text_file() {
    local title="$1" file="$2"
    echo
    echo -e "${C_BOLD}${title}${C_RESET}"
    echo "Path: $file"
    echo "------------------------------------------------------------"
    if [[ -f "$file" ]]; then
        cat "$file"
    else
        warn "File not found: $file"
    fi
    echo
    read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _
}

resolve_user_home_dir() {
    local user_name="$1"
    [[ -n "$user_name" ]] || return 1
    getent passwd "$user_name" 2>/dev/null | awk -F: '{print $6}' | head -n 1
}

find_msmtp_config_file() {
    # Never execute commands in a user's msmtp configuration as root.
    if [[ -f /etc/msmtprc && ! -L /etc/msmtprc && $(stat -c '%u:%a' /etc/msmtprc) == 0:600 ]]; then
        printf '%s\n' /etc/msmtprc
        return 0
    fi
    warn "$(ui 'Erforderlich' 'Required') /etc/msmtprc (root, 0600)" >&2
    return 1
}
extract_msmtp_from_address() {
    local config_file="$1"
    awk '/^[[:space:]]*from[[:space:]]+/ {print $2; exit}' "$config_file" 2>/dev/null
}

prepare_msmtp_runtime_config() {
    local source_config="$1" runtime_config
    [[ -f "$source_config" ]] || return 1
    ensure_governance_directories || return 1
    runtime_config=$(mktemp_tracked)
    awk '
        BEGIN { logfile_set=0 }
        /^[[:space:]]*logfile[[:space:]]+/ { next }
        { print }
        END {
            print "logfile " ENVIRON["MSMTP_LOGFILE"]
        }
    ' "$source_config" > "$runtime_config" || return 1
    chmod 600 "$runtime_config" 2>/dev/null || true
    printf '%s\n' "$runtime_config"
}

have_python_reportlab() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 - <<'PY' >/dev/null 2>&1
import importlib.util
import sys
sys.exit(0 if importlib.util.find_spec("reportlab") else 1)
PY
}

ensure_pdf_render_dependencies() {
    local pkgs=()
    command -v python3 >/dev/null 2>&1 || pkgs+=("python3")
    have_python_reportlab || pkgs+=("python3-reportlab")
    [[ ${#pkgs[@]} -eq 0 ]] && return 0
    if [[ "$UI_LANG" == "de" ]]; then
        warn "Für den formatierten PDF-Report fehlen Pakete: ${pkgs[*]}"
    else
        warn "Missing packages for the formatted PDF report: ${pkgs[*]}"
    fi
    ensure_packages_installed "${pkgs[@]}"
}

ensure_pdf_encryption_dependencies() {
    command -v qpdf >/dev/null 2>&1 && return 0
    if [[ "$UI_LANG" == "de" ]]; then
        warn "Für die PDF-Verschlüsselung fehlt qpdf."
    else
        warn "qpdf is missing for PDF encryption."
    fi
    ensure_packages_installed qpdf
}

prompt_min_password() {
    local prompt="$1" confirm_prompt="$2"
    local pw1 pw2
    while true; do
        read_tty -r -s -p "$prompt" pw1
        printf '\n' > /dev/tty
        [[ -n "$pw1" ]] || { warn "Password must not be empty." >&2; continue; }
        [[ ${#pw1} -ge 8 ]] || { warn "Password must be at least 8 characters long." >&2; continue; }
        read_tty -r -s -p "$confirm_prompt" pw2
        printf '\n' > /dev/tty
        [[ "$pw1" == "$pw2" ]] || { warn "Passwords do not match." >&2; continue; }
        printf '%s\n' "$pw1"
        return 0
    done
}

generate_random_owner_password() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex 24 2>/dev/null && return 0
    fi
    tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c 48
    echo
}

verify_protected_pdf_password() {
    local pdf_file="$1" password="$2" verify_log="${3:-}"
    local pwfile tmpout rc=0
    [[ -f "$pdf_file" ]] || return 1
    pwfile=$(mktemp_tracked)
    tmpout=$(mktemp_tracked)
    printf '%s\n' "$password" > "$pwfile"
    rm -f "$tmpout" 2>/dev/null || true
    if [[ -n "$verify_log" ]]; then
        qpdf "$pdf_file" --password-file="$pwfile" --warning-exit-0 --decrypt "$tmpout" >> "$verify_log" 2>&1 || rc=$?
    else
        qpdf "$pdf_file" --password-file="$pwfile" --warning-exit-0 --decrypt "$tmpout" >/dev/null 2>&1 || rc=$?
    fi
    [[ -s "$tmpout" ]] || rc=1
    rm -f -- "$tmpout" "$pwfile"
    return "$rc"
}

generate_formatted_compliance_pdf() {
    local input_tsv="$1" output_pdf="$2"
    [[ -f "$input_tsv" ]] || { warn "Compliance TSV not found: $input_tsv"; return 1; }
    ensure_governance_directories || return 1
    mkdir -p "$(dirname "$output_pdf")" 2>/dev/null || true
    python3 - "$input_tsv" "$output_pdf" "$SCRIPT_VERSION" "$(hostname -f 2>/dev/null || hostname)" "$(date '+%Y-%m-%d %H:%M:%S')" <<'PY'
import csv
import sys
from collections import Counter
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

ts_path, pdf_path, version, host_name, generated = sys.argv[1:6]
rows = []
with open(ts_path, 'r', encoding='utf-8') as fh:
    lines = [line for line in fh if line.strip() and not line.startswith('#')]
reader = csv.DictReader(lines, delimiter='	')
for row in reader:
    rows.append(row)
status_rank = {'RED': 0, 'YELLOW': 1, 'GREEN': 2}
severity_rank = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
rows.sort(key=lambda r: (status_rank.get(r.get('status_matrix', 'YELLOW'), 9), severity_rank.get(r.get('severity', 'info'), 9), r.get('stable_id', '')))
counts = Counter(r.get('status_matrix', 'UNKNOWN') for r in rows)
styles = getSampleStyleSheet()
styles.add(ParagraphStyle(name='Meta', fontSize=9, leading=11, textColor=colors.HexColor('#444444')))
styles.add(ParagraphStyle(name='SectionTitle', fontSize=14, leading=17, spaceAfter=6, textColor=colors.HexColor('#16324f')))
styles.add(ParagraphStyle(name='CheckTitle', fontSize=11, leading=14, spaceAfter=4, textColor=colors.HexColor('#10263d')))
styles.add(ParagraphStyle(name='BodySmall', fontSize=9, leading=12, spaceAfter=4))
styles.add(ParagraphStyle(name='StatusBadge', fontSize=8, leading=10, textColor=colors.white, alignment=1))

def explanation(row):
    title = row.get('title', 'this control').strip().rstrip('.')
    status = row.get('status_matrix', 'YELLOW')
    severity = row.get('severity', 'info')
    reason = (row.get('exception_reason') or '').strip()
    mode = (row.get('exception_mode') or '').strip()
    lead = f"This control verifies whether {title[:1].lower() + title[1:]}." if title else "This control verifies the documented hardening requirement."
    if mode:
        middle = f"The result is currently handled via the exception mode '{mode}'."
        if reason:
            middle += f" Recorded reason: {reason}."
    elif status == 'GREEN':
        middle = 'The host currently meets this requirement according to the latest assessment.'
    elif status == 'RED':
        middle = 'The host currently does not meet this requirement and remediation should be planned.'
    else:
        middle = 'The result is informational or partially evaluated and should be reviewed explicitly.'
    tail = f"It is classified as {severity} severity and mapped to the listed CIS, BSI and STIG control areas."
    return ' '.join([lead, middle, tail])

def status_color(status):
    return {
        'GREEN': colors.HexColor('#1f7a1f'),
        'RED': colors.HexColor('#b11e1e'),
        'YELLOW': colors.HexColor('#b26a00')
    }.get(status, colors.HexColor('#4a5568'))

doc = SimpleDocTemplate(pdf_path, pagesize=A4, leftMargin=16*mm, rightMargin=16*mm, topMargin=14*mm, bottomMargin=14*mm)
story = []
story.append(Paragraph('Linux Server Security Compliance Report', styles['Title']))
story.append(Paragraph(f'Host: <b>{escape(host_name)}</b> &nbsp;&nbsp;|&nbsp;&nbsp; Script version: <b>{escape(version)}</b> &nbsp;&nbsp;|&nbsp;&nbsp; Generated: <b>{escape(generated)}</b>', styles['Meta']))
story.append(Spacer(1, 6))
summary_data = [
    ['Metric', 'Value'],
    ['Total checks', str(len(rows))],
    ['GREEN', str(counts.get('GREEN', 0))],
    ['YELLOW / INFO / WARN', str(counts.get('YELLOW', 0))],
    ['RED', str(counts.get('RED', 0))],
]
summary = Table(summary_data, colWidths=[55*mm, 35*mm])
summary.setStyle(TableStyle([
    ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#16324f')),
    ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
    ('GRID', (0, 0), (-1, -1), 0.35, colors.HexColor('#c5ced8')),
    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.whitesmoke, colors.HexColor('#eef3f8')]),
    ('ALIGN', (1, 1), (1, -1), 'CENTER'),
]))
story.append(summary)
story.append(Spacer(1, 10))
story.append(Paragraph('Executive Summary', styles['SectionTitle']))
red = counts.get('RED', 0)
yellow = counts.get('YELLOW', 0)
green = counts.get('GREEN', 0)
exec_text = (
    f'The current assessment found <b>{red}</b> open red finding(s), <b>{yellow}</b> yellow or informational result(s), '
    f'and <b>{green}</b> green control(s). '
    'The detailed section is ordered by operational relevance so that open gaps appear first, followed by partial or informational results, and then the controls that already meet the baseline.'
)
story.append(Paragraph(exec_text, styles['BodySmall']))
story.append(Paragraph('Each control contains a short interpretation, the current technical detail, and the mapped CIS, BSI and STIG references to support both operations and audit review.', styles['BodySmall']))
story.append(Spacer(1, 8))
story.append(Paragraph('Detailed Control Results', styles['SectionTitle']))
for row in rows:
    stable_id = escape(row.get('stable_id', 'UNKNOWN'))
    title = escape(row.get('title', 'Untitled control'))
    status = row.get('status_matrix', 'YELLOW')
    severity = escape(row.get('severity', 'info'))
    section = escape(row.get('section', 'unknown'))
    details = escape(row.get('details', '') or 'No additional technical detail recorded.')
    cis = escape(row.get('cis_controls', 'n/a'))
    bsi = escape(row.get('bsi_controls', 'n/a'))
    stig = escape(row.get('stig_controls', 'n/a'))
    reason = escape((row.get('exception_reason') or '').strip())
    mode = escape((row.get('exception_mode') or '').strip())
    story.append(Spacer(1, 4))
    story.append(Paragraph(f'<b>{stable_id}</b> — {title}', styles['CheckTitle']))
    badge = Table([[Paragraph(status, styles['StatusBadge'])]], colWidths=[24*mm], rowHeights=[6*mm])
    badge.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), status_color(status)),
        ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
        ('BOX', (0, 0), (-1, -1), 0.25, status_color(status)),
    ]))
    meta = Table([[badge, Paragraph(f'<b>Severity:</b> {severity}<br/><b>Section:</b> {section}', styles['BodySmall'])]], colWidths=[28*mm, 142*mm])
    meta.setStyle(TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(meta)
    story.append(Paragraph(escape(explanation(row)), styles['BodySmall']))
    story.append(Paragraph(f'<b>Technical detail:</b> {details}', styles['BodySmall']))
    story.append(Paragraph(f'<b>Compliance mapping:</b> CIS: {cis}<br/>BSI: {bsi}<br/>STIG: {stig}', styles['BodySmall']))
    if mode or reason:
        extra = f'<b>Exception handling:</b> mode={mode or "n/a"}'
        if reason:
            extra += f'<br/><b>Exception reason:</b> {reason}'
        story.append(Paragraph(extra, styles['BodySmall']))
    story.append(Table([['']], colWidths=[178*mm], rowHeights=[0.6*mm], style=TableStyle([('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#d7dee7'))])))

def add_page_number(canvas, doc):
    canvas.setFont('Helvetica', 8)
    canvas.setFillColor(colors.HexColor('#555555'))
    canvas.drawRightString(A4[0] - 16*mm, 8*mm, f'Page {doc.page}')

doc.build(story, onFirstPage=add_page_number, onLaterPages=add_page_number)
PY
}

encrypt_pdf_with_password() {
    local input_pdf="$1" output_pdf="$2" password="$3"
    local owner_password qpdf_log qpdf_version
    [[ -f "$input_pdf" ]] || { warn "Input PDF not found: $input_pdf"; return 1; }
    [[ $password != *[$'\r\n']* ]] || return 1
    [[ ${#password} -ge 8 ]] || { warn "Password must be at least 8 characters long."; return 1; }
    ensure_pdf_encryption_dependencies || return 1
    owner_password=$(generate_random_owner_password)
    [[ -n "$owner_password" ]] || { warn "Could not generate random PDF owner password."; return 1; }
    ensure_governance_directories || return 1
    qpdf_log="${GOVERNANCE_REPORT_DIR}/qpdf_encrypt.log"
    rm -f "$output_pdf" 2>/dev/null || true
    qpdf_version=$(qpdf --version 2>/dev/null | head -n 1 || true)
    {
        printf 'timestamp=%s
' "$(date '+%Y-%m-%d %H:%M:%S')"
        printf 'input_pdf=%s
' "$input_pdf"
        printf 'output_pdf=%s
' "$output_pdf"
        printf 'qpdf_version=%s
' "${qpdf_version:-unknown}"
    } > "$qpdf_log"
    if ! printf '%s\n' --encrypt "$password" "$owner_password" 256 -- "$input_pdf" "$output_pdf" |
        qpdf @- >> "$qpdf_log" 2>&1; then
        rm -f "$output_pdf" 2>/dev/null || true
        warn "qpdf encryption command failed."
        warn "See: $qpdf_log"
        return 1
    fi
    if ! verify_protected_pdf_password "$output_pdf" "$password" "$qpdf_log"; then
        rm -f "$output_pdf" 2>/dev/null || true
        warn "Protected PDF verification failed with the entered password."
        warn "See: $qpdf_log"
        return 1
    fi
    success "Protected PDF verification succeeded with the entered password."
    return 0
}

send_attachment_via_msmtp() {
    local attachment="$1" recipient="$2" subject="$3" body_text="$4"
    local msmtp_config runtime_config from_addr host_name boundary filename
    local msmtp_logfile="/var/log/security-script/msmtp.log"

    [[ -f "$attachment" ]] || { warn "Attachment not found: $attachment"; return 1; }
    command -v msmtp >/dev/null 2>&1 || {
        if [[ "$UI_LANG" == "de" ]]; then
            warn "msmtp ist nicht installiert."
        else
            warn "msmtp is not installed."
        fi
        ensure_packages_installed msmtp msmtp-mta || return 1
    }
    msmtp_config=$(find_msmtp_config_file) || { warn "No usable msmtp config found (/etc/msmtprc or ~/.msmtprc)."; return 1; }
    runtime_config=$(MSMTP_LOGFILE="$msmtp_logfile" prepare_msmtp_runtime_config "$msmtp_config") || { warn "Could not prepare a runtime msmtp config."; return 1; }
    info "Using msmtp config: $msmtp_config"
    info "msmtp logfile: $msmtp_logfile"
    from_addr=$(extract_msmtp_from_address "$msmtp_config")
    host_name=$(hostname -f 2>/dev/null || hostname)
    [[ -n "$from_addr" ]] || from_addr="root@${host_name}"
    boundary="====SECURITY_SCRIPT_$(date +%s)_$$===="
    filename=$(basename "$attachment")

    {
        printf 'To: %s
' "$recipient"
        printf 'From: %s
' "$from_addr"
        printf 'Subject: %s
' "$subject"
        printf 'Date: %s
' "$(LC_ALL=C date -R)"
        printf 'MIME-Version: 1.0
'
        printf 'Content-Type: multipart/mixed; boundary="%s"
' "$boundary"
        printf '
'
        printf -- '--%s
' "$boundary"
        printf 'Content-Type: text/plain; charset=UTF-8
'
        printf 'Content-Transfer-Encoding: 8bit

'
        printf '%b

' "$body_text"
        printf -- '--%s
' "$boundary"
        printf 'Content-Type: application/pdf; name="%s"
' "$filename"
        printf 'Content-Transfer-Encoding: base64
'
        printf 'Content-Disposition: attachment; filename="%s"

' "$filename"
        base64 -w 76 "$attachment"
        printf '
--%s--
' "$boundary"
    } | msmtp --file="$runtime_config" -t
}

generate_compliance_report_from_live_state() {
    local old_assess="$ASSESS_ONLY" old_verify="$VERIFY_AFTER_HARDENING" old_dry="$DRY_RUN"
    local tmp_output
    tmp_output=$(mktemp_tracked)

    ensure_governance_directories || return 1
    ASSESS_ONLY=false
    VERIFY_AFTER_HARDENING=false
    DRY_RUN=false
    declare -gA ASSESS_RESULTS=()
    declare -ga ASSESS_ORDER=()

    if ! run_assessment >"$tmp_output" 2>&1; then
        cat "$tmp_output" >&2
        ASSESS_ONLY="$old_assess"
        VERIFY_AFTER_HARDENING="$old_verify"
        DRY_RUN="$old_dry"
        return 1
    fi
    local rc=0
    write_compliance_report || rc=1
    ASSESS_ONLY="$old_assess"
    VERIFY_AFTER_HARDENING="$old_verify"
    DRY_RUN="$old_dry"
    return "$rc"
}

handle_compliance_report_menu() {
    local recipient="" subject pdf_password body_text
    local pdf_generated=false protected_pdf_generated=false

    info "$( [[ "$UI_LANG" == "de" ]] && echo 'Erzeuge frischen Compliance-Report aus dem aktuellen Systemzustand ...' || echo 'Generating a fresh compliance report from the current system state ...' )"
    if ! generate_compliance_report_from_live_state; then
        warn "$( [[ "$UI_LANG" == "de" ]] && echo 'Compliance-Report konnte nicht erzeugt werden.' || echo 'Could not generate compliance report.' )"
        read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _
        return 1
    fi

    success "$( [[ "$UI_LANG" == "de" ]] && echo 'Compliance-Report wurde aktualisiert.' || echo 'Compliance report refreshed.' )"
    echo "TSV: $COMPLIANCE_REPORT"

    if ensure_pdf_render_dependencies; then
        if generate_formatted_compliance_pdf "$COMPLIANCE_REPORT" "$COMPLIANCE_REPORT_PDF"; then
            pdf_generated=true
            success "$( [[ "$UI_LANG" == "de" ]] && echo 'Formatierter PDF-Report wurde erzeugt.' || echo 'Formatted PDF report generated.' )"
            echo "PDF: $COMPLIANCE_REPORT_PDF"
        else
            warn "$( [[ "$UI_LANG" == "de" ]] && echo 'PDF-Report konnte nicht erzeugt werden.' || echo 'Could not generate PDF report.' )"
        fi
    else
        warn "$( [[ "$UI_LANG" == "de" ]] && echo 'PDF-Report wurde wegen fehlender Pakete nicht erzeugt.' || echo 'PDF report was not generated because required packages are missing.' )"
    fi

    echo
    if ! $pdf_generated; then
        warn "$( [[ "$UI_LANG" == "de" ]] && echo 'Kein PDF-Report verfügbar. Versanddialog wird übersprungen.' || echo 'No PDF report is available. The mail delivery dialog is skipped.' )"
    else
        if [[ "$UI_LANG" == "de" ]]; then
            read_tty -rp "E-Mail-Adresse für Versand eingeben (Enter = kein Versand): " recipient
        else
            read_tty -rp "Enter recipient email address to send the report (Enter = no mail delivery): " recipient
        fi
    fi

    if [[ -n "$recipient" ]]; then
        if validate_email "$recipient"; then
            if ! $pdf_generated; then
                ensure_pdf_render_dependencies && generate_formatted_compliance_pdf "$COMPLIANCE_REPORT" "$COMPLIANCE_REPORT_PDF" && pdf_generated=true
            fi
            if ! $pdf_generated; then
                warn "$( [[ "$UI_LANG" == "de" ]] && echo 'Kein PDF verfügbar. Versand wird aus Sicherheitsgründen abgebrochen.' || echo 'No PDF available. Sending is aborted for security reasons.' )"
            else
                if [[ "$UI_LANG" == "de" ]]; then
                    pdf_password=$(prompt_min_password "PDF-Passwort (mindestens 8 Zeichen): " "PDF-Passwort bestätigen: ") || return 1
                else
                    pdf_password=$(prompt_min_password "PDF password (minimum 8 characters): " "Confirm PDF password: ") || return 1
                fi
                if [[ -n "$pdf_password" ]]; then
                    if encrypt_pdf_with_password "$COMPLIANCE_REPORT_PDF" "$COMPLIANCE_REPORT_PDF_PROTECTED" "$pdf_password"; then
                        protected_pdf_generated=true
                        subject="Compliance Report - $(hostname -f 2>/dev/null || hostname) - $(date '+%Y-%m-%d %H:%M:%S')"
                        body_text="Compliance report generated by security_script.sh v${SCRIPT_VERSION}
Host: $(hostname -f 2>/dev/null || hostname)
Generated: $(date '+%Y-%m-%d %H:%M:%S')
Local TSV path: ${COMPLIANCE_REPORT}
Local PDF path: ${COMPLIANCE_REPORT_PDF_PROTECTED}

The attached PDF is password-protected. Share the password via a separate communication channel."
                        if send_attachment_via_msmtp "$COMPLIANCE_REPORT_PDF_PROTECTED" "$recipient" "$subject" "$body_text"; then
                            success "$( [[ "$UI_LANG" == "de" ]] && echo "Geschützter PDF-Report an $recipient gesendet." || echo "Protected PDF report sent to $recipient." )"
                        else
                            warn "$( [[ "$UI_LANG" == "de" ]] && echo 'Versand fehlgeschlagen. Die Dateien bleiben lokal gespeichert.' || echo 'Sending failed. The files remain available locally.' )"
                        fi
                    else
                        warn "$( [[ "$UI_LANG" == "de" ]] && echo 'PDF-Verschlüsselung fehlgeschlagen. Versand wurde nicht durchgeführt.' || echo 'PDF encryption failed. The report was not sent.' )"
                    fi
                fi
            fi
        else
            warn "$( [[ "$UI_LANG" == "de" ]] && echo 'Ungültige E-Mail-Adresse. Es erfolgt kein Versand.' || echo 'Invalid email address. No mail will be sent.' )"
        fi
    fi

    echo
    info "$( [[ "$UI_LANG" == "de" ]] && echo 'Erzeugte Report-Artefakte:' || echo 'Generated report artifacts:' )"
    echo "  - TSV: $COMPLIANCE_REPORT"
    $pdf_generated && echo "  - PDF: $COMPLIANCE_REPORT_PDF"
    $protected_pdf_generated && echo "  - PDF (protected): $COMPLIANCE_REPORT_PDF_PROTECTED"

    if ask_yes_no "$(ui 'Rohdaten als TSV anzeigen?' 'Show raw TSV?')" n; then
        show_text_file "Compliance Report (TSV)" "$COMPLIANCE_REPORT"
    fi
}

view_logs_menu() {
    local selection latest_aide_report prompt
    while true; do
        ensure_governance_files || return 1
        echo
        echo -e "${C_BOLD}${C_CYAN}$( [[ "$UI_LANG" == "de" ]] && echo 'Logs / Reports' || echo 'Logs / reports' )${C_RESET}"
        echo "  1) $( [[ "$UI_LANG" == "de" ]] && echo 'Security-Log-Übersicht' || echo 'Security log summary' )"
        echo "  2) AIDE Init-Log"
        echo "  3) AIDE Check-Log"
        echo "  4) $( [[ "$UI_LANG" == "de" ]] && echo 'Neuester AIDE-Report' || echo 'Latest AIDE report' )"
        echo "  5) Fail2ban Journal"
        echo "  6) Fail2ban Status"
        echo "  7) auditd Journal"
        echo "  8) auditd Raw Log"
        echo "  9) $( [[ "$UI_LANG" == "de" ]] && echo 'Skript-Änderungslog' || echo 'Script change log' )"
        echo " 10) $( [[ "$UI_LANG" == "de" ]] && echo 'Transaktionslog' || echo 'Transaction log' )"
        echo " 11) $( [[ "$UI_LANG" == "de" ]] && echo 'Compliance-Report' || echo 'Compliance report' )"
        echo " 12) $( [[ "$UI_LANG" == "de" ]] && echo 'Rollback-Report' || echo 'Rollback report' )"
        echo " 13) $( [[ "$UI_LANG" == "de" ]] && echo 'Eingebetteten Check-Katalog anzeigen' || echo 'Show embedded check catalog' )"
        echo " 14) $( [[ "$UI_LANG" == "de" ]] && echo 'Eingebettete Ausnahmen anzeigen' || echo 'Show embedded exceptions' )"
        echo " 15) $( [[ "$UI_LANG" == "de" ]] && echo 'Dieses Skript bearbeiten (Governance)' || echo 'Edit this script (governance)' )"
        echo " 16) $( [[ "$UI_LANG" == "de" ]] && echo 'Dieses Skript bearbeiten (Ausnahmen-Block)' || echo 'Edit this script (exceptions block)' )"
        echo "  0) $( [[ "$UI_LANG" == "de" ]] && echo 'Zurück' || echo 'Back' )"
        echo
        prompt=$( [[ "$UI_LANG" == "de" ]] && echo 'Auswahl [0-16]: ' || echo 'Selection [0-16]: ' )
        read_tty -rp "$prompt" selection
        case "$selection" in
            1) print_security_log_summary; read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _ ;;
            2) show_log_file_tail "AIDE Init Log" "$AIDE_INIT_LOG" 120 ;;
            3) show_log_file_tail "AIDE Check Log" "/var/log/security-script/aide-status" 120 ;;
            4) latest_aide_report=$(ls -1t /var/log/security-script/aide-report-*.log 2>/dev/null | head -n 1 || true); [[ -n "$latest_aide_report" ]] && show_log_file_tail "Latest AIDE Report" "$latest_aide_report" 120 || { warn "No AIDE report found."; read_tty -rp "$( [[ "$UI_LANG" == "de" ]] && echo 'Enter zum Fortfahren' || echo 'Press Enter to continue' )" _; } ;;
            5) show_command_output_pagerless "Fail2ban Journal" journalctl -u fail2ban -n 120 --no-pager ;;
            6) show_command_output_pagerless "Fail2ban Status" bash -lc 'fail2ban-client status 2>/dev/null; echo; fail2ban-client status sshd 2>/dev/null || true' ;;
            7) show_command_output_pagerless "auditd Journal" journalctl -u auditd -n 120 --no-pager ;;
            8) show_log_file_tail "auditd Raw Log" "/var/log/audit/audit.log" 120 ;;
            9) show_log_file_tail "Script Change Log" "$SCRIPT_LOG_FILE" 120 ;;
            10) show_log_file_tail "Transaction Log" "$TRANSACTION_LOG" 120 ;;
            11) handle_compliance_report_menu ;;
            12) show_text_file "Rollback Report" "$ROLLBACK_ACTION_REPORT" ;;
            13) show_generated_text "Embedded Check Catalog" emit_embedded_check_catalog ;;
            14) show_generated_text "Embedded Exceptions" emit_embedded_exceptions_view ;;
            15) open_embedded_script_editor "Edit This Script (Governance)" "EMBEDDED USER EXCEPTION BLOCK" ;;
            16) open_embedded_script_editor "Edit This Script (Exceptions Block)" "EMBEDDED_EXCEPTION_MODE" ;;
            0) return 0 ;;
            *) warn "$( [[ "$UI_LANG" == "de" ]] && echo 'Ungültige Auswahl.' || echo 'Invalid selection.' )" ;;
        esac
    done
}


ssh_dropin_path_in_use() {
    if [[ -f "$SSHD_HARDENING_DROPIN" ]]; then
        echo "$SSHD_HARDENING_DROPIN"
    elif [[ -f "$SSHD_HARDENING_DROPIN_LEGACY" ]]; then
        echo "$SSHD_HARDENING_DROPIN_LEGACY"
    else
        echo "$SSHD_HARDENING_DROPIN"
    fi
}

section_check_is_red() {
    local check_id="$1"
    local entry raw
    entry="${ASSESS_RESULTS[$check_id]:-}"
    [[ -n "$entry" ]] || return 1
    raw="${entry%%:*}"
    [[ "$(normalize_matrix_status "$raw")" == "RED" ]]
}

section_name() {
    case $1 in
        configure_ssh_key_and_users) echo ssh_key ;;
        configure_unattended_upgrades) echo upgrades ;;
        configure_google_2fa) echo 2fa ;;
        configure_sudoers_tty) echo sudoers ;;
        configure_suid_sgid_inventory) echo suid_sgid ;;
        configure_apparmor_enforce) echo apparmor ;;
        configure_filesystem_hardening) echo fstab ;;
        configure_module_blacklist) echo modules ;;
        configure_core_dumps) echo coredumps ;;
        configure_pam_hardening) echo pam ;;
        configure_login_banners) echo banners ;;
        *) echo "${1#configure_}" ;;
    esac
}
section_label() {
    local name text
    name=$(section_name "$1")
    case $name in
        ssh_key) text=$(ui 'Öffentlichen SSH-Schlüssel hinzufügen' 'Add SSH public key') ;;
        upgrades) text=$(ui 'Automatische Sicherheitsupdates' 'Automatic security updates') ;;
        msmtp) text=$(ui 'E-Mail-Versand mit msmtp' 'Mail delivery with msmtp') ;;
        ssh_hardening) text=$(ui 'SSH-Zugang und Weiterleitungen' 'SSH login and forwarding') ;;
        2fa) text=$(ui 'SSH mit Einmalcode absichern' 'SSH with one-time codes') ;;
        fail2ban) text=$(ui 'Fehlanmeldungen bei SSH mit Fail2ban sperren' 'Block failed SSH logins with Fail2ban') ;;
        sshguard) text=SSHGuard ;;
        ufw) text=$(ui 'UFW und erreichbare Dienste' 'UFW and reachable services') ;;
        journald) text=$(ui 'Größe des Systemjournals begrenzen' 'Limit system journal size') ;;
        clamav) text=$(ui 'Virenscanner ClamAV' 'ClamAV antivirus') ;;
        sysctl) text=$(ui 'Kernel- und Netzwerkparameter' 'Kernel and network settings') ;;
        sudoers) text=$(ui 'sudo-Bestätigung pro Terminal' 'Separate sudo tickets per terminal') ;;
        login_umask) text=$(ui 'Rechte neuer Dateien bei Anmeldung und für ausgewählte Dienste' 'File permissions for logins and selected services') ;;
        suid_sgid) text=$(ui 'Täglicher SUID/SGID-Vergleich' 'Daily SUID/SGID inventory') ;;
        auditd) text=$(ui 'Sicherheitsereignisse mit auditd protokollieren' 'Log security events with auditd') ;;
        aide) text=$(ui 'Dateiänderungen mit AIDE überwachen' 'Monitor file changes with AIDE') ;;
        apparmor) text=$(ui 'AppArmor-Profile erzwingen' 'Enforce AppArmor profiles') ;;
        fstab) text=$(ui 'Mount-Optionen für temporäre Dateisysteme' 'Mount options for temporary filesystems') ;;
        modules) text=$(ui 'Ungenutzte Kernelmodule sperren' 'Block unused kernel modules') ;;
        coredumps) text=$(ui 'Speicherabbilder einschränken' 'Restrict core dumps') ;;
        pam) text=$(ui 'PAM und Passwortrichtlinien' 'PAM and password policy') ;;
        banners) text=$(ui 'SSH-Anmeldehinweis' 'SSH login banner') ;;
        *) text=$name ;;
    esac
    printf '%s  [%s]' "$text" "$name"
}
section_has_pending_findings() {
    local check
    for check in $(get_section_related_checks "$1"); do
        if ! check_read_only "$check" && section_check_is_red "$check"; then return 0; fi
    done
    return 1
}
should_execute_section_in_current_mode() {
    local name
    name=$(section_name "$1")
    if is_section_skipped "$name"; then return 1; fi
    if $INTERACTIVE_STEP_MODE; then return 0; fi
    if $AUTO_MODE; then
        case $name in
            ssh_hardening|pam|banners|fstab|modules) return 1 ;;
            apparmor) [[ ${AUTO_APPARMOR_ENFORCE:-false} == true ]] || return 1 ;;
            ufw) [[ ${AUTO_UFW_ENABLE:-false} == true ]] || return 1 ;;
        esac
    fi
    case $name in ssh_key|2fa|msmtp|sshguard) return 1 ;; esac
    section_has_pending_findings "$1"
}
select_sections() {
    local i=0 selection n
    local -a choices=("$@") indexes
    SELECTED_SECTIONS=()
    for n in "$@"; do (( ++i )); printf '%3d  %s\n' "$i" "$(section_label "$n")"; done
    read_tty -rp "$(ui 'Nummern mit Komma trennen, Enter bricht ab' 'Comma-separated numbers, Enter cancels') " selection
    [[ -n $selection ]] || return 0
    IFS=, read -ra indexes <<< "$selection"
    for n in "${indexes[@]}"; do
        n=${n//[[:space:]]/}
        if [[ ! $n =~ ^[1-9][0-9]?$ ]] || (( n > i )); then
            error "$(ui 'Ungültige Abschnittsnummer' 'Invalid section number') $n"
            return 1
        fi
        [[ " ${SELECTED_SECTIONS[*]} " == *" ${choices[n-1]} "* ]] || SELECTED_SECTIONS+=("${choices[n-1]}")
    done
}

# Restore an exact journal entry or refuse. No suffix search, blanket purge,
# PAM profile reset or guessed package ownership is safe on an existing host.
tx_select_run() {
    local root id="${ROLLBACK_ID:-}" dir latest=""
    root=$(tx_root)
    [[ -z "$id" || "$id" =~ ^run-[0-9]{8}T[0-9]{15}-[a-zA-Z0-9]{8}$ ]] || return 1
    for dir in "$root"/run-*; do
        [[ -d "$dir" ]] || continue
        tx_secure_dir "$dir" || return 1
        [[ -z "$id" || "$dir" == "$root/$id" ]] || continue
        [[ ! -e "$dir/complete" ]] || continue
        if [[ ! -f "$dir/changes" ]]; then
            error "$(ui 'Unvollständige Transaktion, manuell prüfen' 'Incomplete transaction, review manually') $dir"
            return 1
        fi
        [[ -s "$dir/changes" ]] && latest="$dir"
    done
    [[ -n "$latest" ]] || { error "$(ui 'Kein passender offener Lauf.' 'No matching pending transaction.')"; return 1; }
    TX_DIR="$latest"
    [[ -f "$TX_DIR/digest" && "$(<"$TX_DIR/digest")" == "$(sha256sum < "$TX_DIR/changes")" ]] || return 1
    info "$(ui 'Ausgewählter Lauf' 'Selected run') ${TX_DIR##*/}"
}

tx_service_restore() {
    local unit="$1" expected="$2" current active enabled
    current=$(tx_service_state "$unit") || return 1
    active="${expected%%:*}"
    enabled="${expected#*:}"
    if [[ "${current#*:}" != "$enabled" ]]; then
        case "$enabled" in
            enabled) systemctl enable "$unit" || return 1 ;;
            disabled) systemctl disable "$unit" || return 1 ;;
            *) return 1 ;;
        esac
    fi
    if [[ "${current%%:*}" != "$active" ]]; then
        case "$active" in
            active) systemctl start "$unit" ;;
            inactive) systemctl stop "$unit" ;;
            *) return 1 ;;
        esac || {
            # Avoid leaving a partially changed boot policy if start/stop fails.
            if [[ "${current#*:}" != "$enabled" ]]; then
                case "${current#*:}" in
                    enabled) systemctl enable "$unit" ;;
                    disabled) systemctl disable "$unit" ;;
                esac
            fi
            return 1
        }
    fi
    [[ "$(tx_service_state "$unit")" == "$expected" ]]
}

tx_choose_components() {
    local raw="$1" part id component kind key before after index=0
    local -a available=() requested=()
    while IFS=$'\t' read -r id component kind key before after; do
        [[ -e "$TX_DIR/$id.done" || "$component" == shared ]] && continue
        [[ " ${available[*]} " == *" $component "* ]] || available+=("$component")
    done < "$TX_DIR/changes"
    if [[ -z "$raw" || "$raw" == menu || "$raw" == __MENU__ ]]; then
        [[ -t 0 ]] || return 1
        for part in "${available[@]}"; do
            index=$((index+1))
            printf '  %2d) %s\n' "$index" "$part"
        done
        read_tty -rp "$(ui 'Nummern mit Komma trennen, Enter bricht ab' 'Comma-separated numbers, Enter cancels') > " raw || return 1
        [[ -n "$raw" ]] || return 2
        [[ "$raw" =~ ^[0-9,[:space:]]+$ ]] || return 1
        IFS=',' read -r -a requested <<< "${raw// /}"
        raw=""
        for index in "${requested[@]}"; do
            [[ "$index" =~ ^[1-9][0-9]?$ ]] && (( index <= ${#available[@]} )) || return 1
            raw+="${raw:+,}${available[index-1]}"
        done
    fi
    IFS=',' read -r -a requested <<< "${raw// /}"
    [[ ${#requested[@]} -gt 0 ]] || return 1
    for part in "${requested[@]}"; do
        case "$part" in
            ssh_hardening) part=ssh ;;
            google_2fa|ssh_2fa) part=ssh_google_2fa ;;
            banner) part=banners ;;
            audit) part=auditd ;;
            pam_hardening) part=pam ;;
            umask|system_umask) part=login_umask ;;
            suidsgid) part=suid_sgid ;;
            sudoers_tty) part=sudoers ;;
            module_blacklist) part=modules ;;
        esac
        if [[ ! "$part" =~ ^[a-z0-9_]+$ || " ${available[*]} " != *" $part "* ]]; then
            error "$(ui 'Keine getrennt rücksetzbare Änderung' 'No independently reversible change') $part"
            return 1
        fi
        selected+=("$part")
    done
}

tx_validate_entry() {
    local id="$1" kind="$2" key="$3" before="$4" after="$5" current
    [[ "$id" =~ ^[a-f0-9]{64}$ && -n "$before" && -n "$after" && "$after" != unknown ]] || return 1
    case "$kind" in
        file)
            if [[ "$before" != absent ]]; then
                [[ "$(tx_fingerprint "$TX_DIR/$id.copy")" == "$before" ]] || return 1
            fi ;;
        service)
            [[ "$key" =~ ^[a-zA-Z0-9][a-zA-Z0-9@._-]*$ ]] || return 1
            [[ "${before%%:*}" == "${after%%:*}" || "${before%%:*}" =~ ^(active|inactive)$ ]] || return 1
            [[ "${before#*:}" == "${after#*:}" || "${before#*:}" =~ ^(enabled|disabled)$ ]] || return 1 ;;
        sysctl) [[ "$key" =~ ^[a-zA-Z0-9_][a-zA-Z0-9._-]*$ ]] || return 1 ;;
        ufw) [[ "$before" == inactive && "$after" == active ]] || return 1 ;;
        package|manual) return 0 ;;
        *) return 1 ;;
    esac
    current=$(tx_state "$kind" "$key") || return 1
    [[ "$current" == "$after" || "$current" == "$before" ]]
}

tx_apply_entry() {
    local id="$1" kind="$2" key="$3" before="$4"
    case "$kind" in
        file) tx_restore_file "$key" "$id" "$before" ;;
        service) tx_service_restore "$key" "$before" ;;
        sysctl) sysctl -w "$key=$before" >/dev/null && [[ "$(tx_state sysctl "$key")" == "$before" ]] ;;
        ufw) [[ "$(tx_state ufw ufw)" == inactive ]] || { ufw --force disable && [[ "$(tx_state ufw ufw)" == inactive ]]; } ;;
        *) return 1 ;;
    esac
}

tx_after_restore() {
    local component="$1"
    case "$component" in
        journald) systemctl restart systemd-journald ;;
        fail2ban)
            if systemctl is-active --quiet fail2ban; then
                fail2ban-client -t && systemctl restart fail2ban
            fi ;;
        auditd)
            if systemctl is-active --quiet auditd; then augenrules --load; fi ;;
        modules) if command -v update-initramfs >/dev/null; then update-initramfs -u; fi ;;
        login_umask|coredumps|core_dumps) systemctl daemon-reload ;;
        fstab)
            warn "$(ui 'Mount-Optionen nach Neustart prüfen.' 'Check mount options after reboot.')"
            rollback_report_manual "fstab: reboot" ;;
    esac
}

tx_rollback_plan() {
    local mode="$1" targets="${2:-}" id component kind key before after line group
    local access="" pending=false errors=0 sudoers=false desc
    local -a selected=() plan=() guarded=() refresh=()
    local -A done_refresh=()
    if [[ "$mode" == selective ]]; then
        tx_choose_components "$targets" || { [[ $? == 2 ]] && return 0; return 1; }
    fi
    while IFS= read -r line; do
        IFS=$'\t' read -r id component kind key before after <<< "$line"
        [[ "$id" =~ ^[a-f0-9]{64}$ && "$component" =~ ^[a-z0-9_]+$ ]] || return 1
        [[ ! -e "$TX_DIR/$id.done" ]] || continue
        if [[ "$mode" == selective && " ${selected[*]} " != *" $component "* ]]; then
            pending=true
            continue
        fi
        if ! tx_validate_entry "$id" "$kind" "$key" "$before" "$after"; then
            error "$(ui 'Konflikt oder beschädigte Sicherung' 'Conflict or damaged backup') $key"
            errors=1
            continue
        fi
        case "$kind" in
            file)
                if [[ "$before" == absent ]]; then desc=$(ui 'Entfernen' 'Remove'); else desc=$(ui 'Wiederherstellen' 'Restore'); fi
                case "$key" in
                    /etc/ssh/*) access=ssh; guarded+=("$key") ;;
                    /etc/pam.d/*|/etc/security/faillock.conf|/etc/security/pwquality.conf|/etc/sudoers|/etc/sudoers.d/*)
                        access="${access:-pam}"; guarded+=("$key")
                        [[ "$key" != /etc/sudoers* ]] || sudoers=true ;;
                esac
                refresh+=("$component") ;;
            package) desc=$(ui 'Paket bleibt installiert, manuell prüfen' 'Package retained, review manually') ;;
            manual) desc=$(ui 'Manuell prüfen' 'Review manually') ;;
            *) desc="$kind $after → $before" ;;
        esac
        printf '  [%s] %s  %s\n' "$component" "$desc" "$key"
        plan+=("$line")
    done < "$TX_DIR/changes"
    (( errors == 0 && ${#plan[@]} > 0 )) || return 1
    if [[ -n "$access" ]]; then
        info "$(ui 'Für den Zugangstest ist eine zweite SSH-Sitzung mit sudo nötig.' 'A second SSH session with sudo is required for verification.')"
    fi
    $DRY_RUN && return 0
    if ! $AUTO_MODE; then
        ask_yes_no "$(ui 'Nur die angezeigten Änderungen rückgängig machen?' 'Revert only the changes shown?')" n || return 0
    fi
    # Recheck after the prompt before touching any file. Process access changes
    # first so an unavailable guard cannot leave a half-executed rollback.
    for line in "${plan[@]}"; do
        IFS=$'\t' read -r id component kind key before after <<< "$line"
        tx_validate_entry "$id" "$kind" "$key" "$before" "$after" || return 1
    done
    if [[ -n "$access" ]]; then
        detect_ssh_service
        access_guard_start "$access" "${guarded[@]}" || return 1
        for line in "${plan[@]}"; do
            IFS=$'\t' read -r id component kind key before after <<< "$line"
            [[ "$kind" == file && " ${guarded[*]} " == *" $key "* ]] || continue
            if ! tx_restore_file "$key" "$id" "$before"; then access_guard_rollback; return 1; fi
        done
        if $sudoers && ! visudo -c; then access_guard_rollback; return 1; fi
        access_guard_confirm || return 1
        # The second-login prompt can take several minutes.
        for line in "${plan[@]}"; do
            IFS=$'\t' read -r id component kind key before after <<< "$line"
            tx_validate_entry "$id" "$kind" "$key" "$before" "$after" || return 1
        done
    fi
    for group in ufw file sysctl service package manual; do
        for line in "${plan[@]}"; do
            IFS=$'\t' read -r id component kind key before after <<< "$line"
            [[ "$kind" == "$group" ]] || continue
            case "$kind" in
                package|manual) rollback_report_manual "$kind $key"; continue ;;
                file) [[ " ${guarded[*]} " != *" $key "* ]] || continue ;;
            esac
            if ! tx_apply_entry "$id" "$kind" "$key" "$before"; then
                error "$(ui 'Wiederherstellung fehlgeschlagen' 'Restoration failed') $key"
                rollback_report_failed "$kind $key"
                return 1
            fi
        done
    done
    for component in "${refresh[@]}"; do
        [[ -z "${done_refresh[$component]:-}" ]] || continue
        done_refresh["$component"]=1
        tx_after_restore "$component" || { rollback_report_failed "$component"; return 1; }
    done
    for line in "${plan[@]}"; do
        IFS=$'\t' read -r id component kind key before after <<< "$line"
        if [[ "$kind" != manual && "$kind" != package ]]; then
            [[ "$(tx_state "$kind" "$key")" == "$before" ]] || { rollback_report_failed "$key"; return 1; }
            rollback_report_reverted "$kind $key"
            register_expected_red_for_component "$component"
        fi
    done
    for line in "${plan[@]}"; do
        id="${line%%$'\t'*}"
        : > "$TX_DIR/$id.done" || return 1
    done
    $pending || : > "$TX_DIR/complete" || return 1
    success "$(ui 'Bearbeitung abgeschlossen. Hinweise zur manuellen Prüfung beachten.' 'Processing complete. Review any manual steps above.')"
}

tx_rollback() {
    local rc=0
    rollback_report_reset
    tx_lock rollback || return 1
    if tx_select_run; then
        tx_rollback_plan "$@" || rc=1
        if ! $DRY_RUN; then
            if (( rc )); then
                error "$(ui 'Rollback nicht abgeschlossen.' 'Rollback incomplete.')"
                rollback_report_failed "${TX_DIR##*/}"
            fi
            write_rollback_action_report || rc=1
        fi
    else
        rc=1
    fi
    tx_unlock
    return "$rc"
}

run_selective_removal() { tx_rollback selective "$1"; }
run_full_rollback() { tx_rollback full; }
save_assessment_snapshot() {
    local outfile="$1"
    local id entry raw desc
    mkdir -p "$(dirname "$outfile")" 2>/dev/null || true
    : > "$outfile" && chmod 600 "$outfile" || return 1
    for id in "${ASSESS_ORDER[@]}"; do
        entry="${ASSESS_RESULTS[$id]:-}"
        [[ -n "$entry" ]] || continue
        raw="${entry%%:*}"
        desc="${entry#*:}"
        printf '%s\t%s\t%s\n' "$id" "$raw" "$desc" >> "$outfile"
    done
}


# ============================================================================
# ASSESSMENT
# ============================================================================
run_assessment() {
    echo
    info "$(ui 'Server wird überprüft …' 'Checking server …')"
    echo

    # SSH
    assess_ssh_access

    # Firewall, brute-force protection and automatic upgrades
    assess_network_services

    # Antivirus
    if ! is_package_installed clamav; then
        record_check CLAMAV FAIL "$(ui 'ClamAV fehlt' 'ClamAV missing')"
    elif ! systemctl is-active --quiet clamav-daemon || ! systemctl is-active --quiet clamav-freshclam; then
        record_check CLAMAV WARN "$(ui 'ClamAV installiert. Dienst und Signaturupdates prüfen.' 'ClamAV installed. Check daemon and signature updates.')"
    else
        record_check CLAMAV PASS "clamav-daemon, clamav-freshclam"
    fi

    assess_audit
    assess_aide

    # AppArmor
    if command -v aa-status >/dev/null 2>&1; then
        local enforced complain loaded proc_enforce proc_complain aa_enabled_state loaded_profiles docker_only=false
        enforced=$(apparmor_numeric_count 'profiles are in enforce mode')
        complain=$(apparmor_numeric_count 'profiles are in complain mode')
        loaded=$(apparmor_numeric_count 'profiles are loaded')
        proc_enforce=$(apparmor_numeric_count 'processes are in enforce mode')
        proc_complain=$(apparmor_numeric_count 'processes are in complain mode')
        aa_enabled_state=$(aa-enabled >/dev/null 2>&1; echo $?)
        loaded_profiles=$(cat /sys/kernel/security/apparmor/profiles 2>/dev/null || true)
        if [[ -n "$loaded_profiles" ]]; then
            local profile_count
            profile_count=$(printf '%s\n' "$loaded_profiles" | sed '/^\s*$/d' | wc -l)
            if (( profile_count == 1 )) && [[ "$loaded_profiles" == *"docker-default (enforce)"* ]]; then
                docker_only=true
            fi
        fi
        if [[ "$aa_enabled_state" != "0" ]]; then
            record_check "APPARMOR" "FAIL" "AppArmor kernel support unavailable or disabled"
        elif (( ${enforced:-0} == 0 )) || (( ${loaded:-0} == 0 )); then
            record_check "APPARMOR" "FAIL" "AppArmor enabled but no enforce profiles loaded"
        elif ($HOST_HAS_DOCKER || $HOST_HAS_PODMAN || command -v docker >/dev/null 2>&1 || command -v podman >/dev/null 2>&1) && $docker_only; then
            record_check "APPARMOR" "FAIL" "AppArmor only active for docker-default; host profile coverage absent"
        elif (( ${proc_complain:-0} > 0 )); then
            record_check "APPARMOR" "FAIL" "AppArmor: ${proc_complain:-0} running process(es) in complain mode"
        elif (( ${complain:-0} > 0 )); then
            record_check "APPARMOR" "INFO" "AppArmor: ${complain:-0} profile(s) in complain mode, but no running process currently affected"
        else
            record_check "APPARMOR" "PASS" "AppArmor: ${enforced:-0} enforce, ${complain:-0} complain; ${proc_enforce:-0} process(es) enforced"
        fi
    else
        record_check "APPARMOR"            "FAIL" "AppArmor not available"
    fi

    # Sysctl and core dump policy
    assess_kernel_policy

    local mountpoint opts problems=0
    for mountpoint in /tmp /dev/shm /var/tmp; do
        opts=$(findmnt -rn -T "$mountpoint" -o OPTIONS 2>/dev/null || true)
        [[ ,$opts, == *,noexec,* && ,$opts, == *,nosuid,* && ,$opts, == *,nodev,* ]] || (( ++problems ))
    done
    if (( problems )); then
        record_check FSTAB_HARDENING FAIL "$problems · $(ui 'Mounts prüfen' 'Review mounts') /tmp /dev/shm /var/tmp"
    else
        record_check FSTAB_HARDENING PASS "/tmp /dev/shm /var/tmp · noexec,nosuid,nodev"
    fi
    # Kernel modules
    if [[ ! -s $MODPROBE_BLACKLIST ]]; then
        record_check MODULE_BLACKLIST FAIL "$(ui 'Keine Sperrliste des Skripts vorhanden' 'Script module policy not configured')"
    elif ! grep -Eq '^install [[:alnum:]_-]+ /bin/(true|false)$' "$MODPROBE_BLACKLIST"; then
        record_check MODULE_BLACKLIST WARN "$(ui 'Modulregeln manuell prüfen' 'Review module rules manually')"
    else
        record_check MODULE_BLACKLIST PASS "$(ui 'Sperrregeln konfiguriert' 'Module restrictions configured')"
    fi

    # PAM pwquality, faillock and root password
    assess_pam_access

    # Banner
    local banner
    if ! banner=$(get_effective_sshd_config Banner); then
        record_check LOGIN_BANNER WARN "$(ui 'SSH-Hinweis nicht prüfbar' 'Cannot check SSH banner')"
    elif [[ $banner == /* && -s $banner && -f $banner ]]; then
        record_check LOGIN_BANNER PASS "$banner"
    else
        record_check LOGIN_BANNER FAIL "$(ui 'Kein aktiver SSH-Hinweis' 'No active SSH banner')"
    fi

    # sudoers tty tickets
    if sudoers_has_tty_tickets; then
        record_check SUDOERS_TTY PASS "$(ui 'sudo-Bestätigung pro Terminal konfiguriert' 'Per-terminal sudo tickets configured')"
    else
        record_check SUDOERS_TTY FAIL "$(ui 'Keine explizite sudo-Vorgabe pro Terminal erkannt' 'No explicit per-terminal sudo policy found')"
    fi

    assess_umask
    # SUID/SGID inventory baseline
    if [[ -x "$SUID_SGID_AUDIT_SCRIPT" && -s "$SUID_SGID_AUDIT_BASELINE" && -x "$SUID_SGID_AUDIT_CRON" ]] && grep -Fq "$SUID_SGID_AUDIT_SCRIPT" "$SUID_SGID_AUDIT_CRON"; then
        if systemctl is-active --quiet cron; then
            record_check SUID_SGID_BASELINE PASS "$(ui 'SUID/SGID-Referenz und tägliche Prüfung eingerichtet' 'SUID/SGID baseline and daily audit configured')"
        else
            record_check SUID_SGID_BASELINE WARN "$(ui 'Referenz vorhanden. Zeitsteuerung von cron.daily prüfen.' 'Baseline present. Check cron.daily scheduling.')"
        fi
    else
        record_check "SUID_SGID_BASELINE" "FAIL" "$(ui 'SUID/SGID-Referenz oder täglicher Vergleich fehlt' 'SUID/SGID baseline or daily audit missing')"
    fi

    # NTP
    if systemctl is-active --quiet systemd-timesyncd 2>/dev/null || \
       systemctl is-active --quiet chrony 2>/dev/null || \
       systemctl is-active --quiet ntp 2>/dev/null; then
        record_check "NTP"                 "PASS" "$(ui 'Zeitdienst aktiv' 'NTP service active')"
    else
        record_check "NTP"                 "FAIL" "$(ui 'Kein aktiver Zeitdienst erkannt' 'No active NTP service detected')"
    fi
}

# ============================================================================
# PRINT ASSESSMENT REPORT
# ============================================================================
print_assessment_report() {
    local group id raw status entry stable level title mode color label
    local green=0 red=0 other=0
    if ! $DRY_RUN && ! $ASSESS_ONLY && [[ ${1:-} != preview ]]; then
        write_compliance_report || { error "$(ui 'Bericht nicht gespeichert' 'Could not save report')"; return 1; }
    fi
    printf '\n%-14s %-10s %-9s %s\n' ID "$(ui Risiko Severity)" Status "$(ui Ergebnis Finding)"
    for group in RED YELLOW GREEN; do
        for id in "${ASSESS_ORDER[@]}"; do
            entry=${ASSESS_RESULTS[$id]}
            raw=${entry%%:*}
            status=$(normalize_matrix_status "$raw")
            [[ $status == "$group" ]] || continue
            stable=${ASSESS_META_STABLE_ID[$id]}
            level=${ASSESS_META_SEVERITY[$id]}
            title=${ASSESS_META_TITLE[$id]}
            mode=${ASSESS_META_MODE[$id]}
            case $status in
                RED) color=$C_RED_BOLD; label=$(ui OFFEN RED); (( ++red )) ;;
                GREEN) color=$C_GREEN; label=OK; (( ++green )); $DETAILS || continue ;;
                *) color=$C_YELLOW; label=$raw; (( ++other )) ;;
            esac
            printf '%b%-14s %-10s %-9s%b %s\n' "$color" "$stable" "$level" "$label" "$C_RESET" "${entry#*:}"
            if $DETAILS; then printf '  %s  %s %s\n' "$title" "$mode" "$(lookup_check_controls_compact "$id")"; fi
        done
    done
    printf '\n%s %d  ·  %s %d  ·  OK %d\n' "$(ui Offen Red)" "$red" "$(ui Hinweise Advisory)" "$other" "$green"
    if ! $DRY_RUN && ! $ASSESS_ONLY && [[ ${1:-} != preview ]]; then info "$(ui Bericht Report) $COMPLIANCE_REPORT"; fi
    $DETAILS || info "$(ui 'Alle Prüfungen anzeigen mit --details' 'Show all checks with --details')"
    return 0
}

# ============================================================================
# SECTION 1: SSH Key Generation
# ============================================================================
configure_ssh_key_and_users() {
    is_section_skipped ssh_key && return 0
    check_read_only SSH_KEY_GEN && return 0
    access_admin_ready || return 0
    describe_action ssh_key
    info "$(ui 'Schlüssel auf dem Client erzeugen. Der private Schlüssel bleibt dort.' 'Generate the key on your client. Keep the private key there.')"
    printf '  ssh-keygen -t ed25519\n  ssh-copy-id -i ~/.ssh/id_ed25519.pub %s@SERVER\n' "$SUDO_USER"
    $DRY_RUN && { dry_run_echo "Import public key for $SUDO_USER"; return 0; }
    ask_yes_no "$(ui 'Statt ssh-copy-id hier einen öffentlichen Ed25519-Schlüssel einfügen?' 'Paste an Ed25519 public key here instead of using ssh-copy-id?')" n || return 0
    local pub fingerprint home
    read_tty -rp "ssh-ed25519 … > " pub
    [[ "$pub" =~ ^ssh-ed25519[[:space:]]+[a-zA-Z0-9+/=]+([[:space:]].*)?$ ]] || return 1
    # Strip comments and display only the fingerprint.
    pub=$(awk '{print $1, $2}' <<< "$pub")
    fingerprint=$(ssh-keygen -lf /dev/stdin <<< "$pub") || return 1
    info "$fingerprint"
    ask_yes_no "$(ui 'Stimmt der Fingerabdruck mit dem Client überein? Schlüssel hinzufügen?' 'Does the fingerprint match your client? Add this key?')" n || return 0
    home=$(resolve_user_home_dir "$SUDO_USER") || return 1
    [[ "$home" == /* ]] || return 1
    # Never open an administrator-controlled home for writes as root.
    runuser -u "$SUDO_USER" -- /bin/bash -c '
        set -eu
        umask 077
        cd -- "$1"
        [[ ! -L .ssh && ! -L .ssh/authorized_keys ]]
        mkdir -p .ssh
        file=.ssh/authorized_keys
        [[ ! -e "$file" || -f "$file" ]]
        if [[ -f "$file" ]] && grep -Fq -- "$2" "$file"; then
            echo "Key already present" >&2
            exit 0
        fi
        printf "\n%s\n" "$2" >> "$file"
    ' _ "$home" "$pub" || return 1
    txlog MANUAL "authorized_keys ($SUDO_USER)" || return 1
    log_change "SSH_PUBLIC_KEY_IMPORT:$SUDO_USER"
    assess_ssh_admin_key
    warn "$(ui 'Neue Schlüsselanmeldung in einem zweiten Terminal testen. Schlüssel werden beim Rückbau bewusst beibehalten.' 'Test a new key login in a separate terminal. Rollback deliberately retains authorized keys.')"
}


# ============================================================================
# SECTION 2: Unattended Upgrades
# ============================================================================
configure_unattended_upgrades() {
    is_section_skipped "upgrades" && return 0
    check_read_only UNATTENDED_UPGRADES && return 0
    local diff timer candidate target="/etc/apt/apt.conf.d/99security-script"
    diff=$(unattended_upgrades_policy_diff)
    [[ -n "$diff" ]] || return 0
    info "$(ui 'Automatische APT-Updates' 'Automatic APT upgrades') — ${diff//$'\n'/, }"
    ask_yes_no "$(ui 'Tägliche Updates aktivieren und vorhandene Neustartregeln beibehalten?' 'Enable daily updates and keep existing reboot settings?')" y || return 0
    ensure_packages_installed unattended-upgrades || return 1
    candidate=$(mktemp_tracked) || return 1
    {
        echo 'APT::Periodic::Enable "1";'
        echo 'APT::Periodic::Update-Package-Lists "1";'
        echo 'APT::Periodic::Unattended-Upgrade "1";'
        if [[ -n "${AUTO_ADMIN_EMAIL:-}" ]] && validate_email "$AUTO_ADMIN_EMAIL"; then
            printf 'Unattended-Upgrade::Mail "%s";\n' "$AUTO_ADMIN_EMAIL"
        fi
    } > "$candidate" || return 1
    install_policy_file "$target" "$candidate" || return 1
    for timer in apt-daily.timer apt-daily-upgrade.timer; do
        if ! systemctl is-enabled --quiet "$timer" || ! systemctl is-active --quiet "$timer"; then
            $DRY_RUN || backup_service "$timer" || return 1
            run_cmd "SERVICE_ENABLED:$timer" systemctl enable --now "$timer" || return 1
        fi
    done
    $DRY_RUN && return 0
    diff=$(unattended_upgrades_policy_diff)
    if [[ -n "$diff" ]]; then
        error "$(ui 'APT-Überprüfung fehlgeschlagen' 'APT verification failed') — ${diff//$'\n'/, }"
        return 1
    fi
    section_done 2
}

# ============================================================================
# SECTION 3: MSMTP
# ============================================================================
configure_msmtp() {
    describe_action msmtp
    if $DRY_RUN; then dry_run_echo 'msmtp · /etc/msmtprc (0600)'; return 0; fi
    if ! ask_yes_no "$(ui 'Systemweites msmtp mit TLS einrichten?' 'Configure system msmtp with TLS?')" n; then return 0; fi
    local host port from user password cfg
    read_tty -rp 'SMTP Host ' host
    read_tty -rp 'Port [587] ' port
    read_tty -rp "$(ui Absender From) " from
    read_tty -rp "$(ui Benutzer User) [$from] " user
    read_tty -rsp "$(ui Passwort Password) " password
    echo
    port=${port:-587}
    user=${user:-$from}
    [[ $host =~ ^[a-zA-Z0-9.-]+$ && -n $password && $user != *[[:space:]]* ]] && validate_port "$port" && validate_email "$from" || return 1
    if [[ -e /etc/msmtprc ]] && ! ask_yes_no "$(ui 'Bestehende Konfiguration ersetzen?' 'Replace current configuration?')" n; then return 0; fi
    ensure_packages_installed msmtp || return 1
    cfg=$(mktemp_tracked) || return 1
    printf 'account default\nhost %s\nport %s\nfrom %s\nauth on\ntls on\nuser %s\npassword %s\n' "$host" "$port" "$from" "$user" "$password" >"$cfg"
    if [[ $port == 465 ]]; then echo 'tls_starttls off' >>"$cfg"; fi
    install_managed_file /etc/msmtprc "$cfg" 600 || [[ $? == 1 ]]
}

# ============================================================================
# SECTION 4a: SSH Hardening
# ============================================================================
access_apply_files() {
    local kind="$1" target temp mode res
    shift
    local -a access_pairs=() targets=()
    while (( $# >= 2 )); do
        target="$1"; temp="$2"; shift 2
        [[ -s "$temp" && ! -L "$target" ]] || return 1
        cmp -s "$temp" "$target" && continue
        if $DRY_RUN; then
            show_diff_preview "$target" "$temp"
            record_dry_run_action "Update $target"
        fi
        access_pairs+=("$target" "$temp")
        targets+=("$target")
    done
    (( ${#targets[@]} )) || return 0
    $DRY_RUN && return 0
    access_guard_start "$kind" "${targets[@]}" || return 1
    set -- "${access_pairs[@]}"
    while (( $# )); do
        target="$1"; temp="$2"; shift 2
        mode=644
        [[ -f "$target" ]] && mode=$(stat -c '%a' "$target")
        [[ "$target" == /etc/ssh/* ]] && mode=600
        install_managed_file "$target" "$temp" "$mode" && continue
        res=$?
        if (( res != 1 )); then access_guard_rollback; return 1; fi
    done
    if [[ "$kind" == ssh ]] && ! ssh_check_plan; then
        error "$(ui 'Erwartete SSH-Einstellungen nicht wirksam. Include-Reihenfolge und Match-Regeln prüfen.' 'SSH settings did not take effect. Check Include order and Match blocks.')"
        access_guard_rollback
        return 1
    fi
    access_guard_confirm
}

ssh_check_plan() {
    local key actual user
    sshd -t || return 1
    for key in "${!ssh_plan[@]}"; do
        user="$SUDO_USER"
        [[ "$key" == PermitRootLogin ]] && user=root
        actual=$(get_effective_sshd_config "$key" "$user") || return 1
        [[ "$key" == PermitRootLogin && "$actual" == without-password ]] && actual=prohibit-password
        [[ "$actual" == "${ssh_plan[$key]}" ]] || return 1
    done
}

ssh_edit_managed_dropin() {
    local path="$1" temp="$2" key
    if [[ -e "$path" ]]; then
        if ! grep -Eq '^# SSH hardening drop-in .*generated by security_script' "$path" ||
           grep -Eiq '^[[:space:]]*(Match|Include)[[:space:]]' "$path"; then
            warn "$(ui 'Individuelle SSH-Konfiguration unverändert' 'Custom SSH configuration left unchanged') $path"
            return 1
        fi
        cp -- "$path" "$temp" || return 1
    else
        printf '# SSH hardening drop-in — generated by security_script.sh\n' > "$temp" || return 1
    fi
    while IFS= read -r key; do
        [[ -n "$key" ]] || continue
        if [[ "$key" == KbdInteractiveAuthentication ]]; then
            sed -i -E '/^[[:space:]]*ChallengeResponseAuthentication[[:space:]]/Id' "$temp" || return 1
        fi
        sed -i -E "/^[[:space:]]*${key}[[:space:]]/Id" "$temp" || return 1
        printf '%s %s\n' "$key" "${ssh_plan[$key]}" >> "$temp" || return 1
    done < <(printf '%s\n' "${!ssh_plan[@]}" | sort)
}

ssh_restrict_algorithms() {
    local parameter current item filtered
    local -a algorithms=()
    for parameter in KexAlgorithms Ciphers MACs; do
        current=$(get_effective_sshd_config "$parameter") || return 1
        IFS=, read -ra algorithms <<< "$current"
        filtered=""
        for item in "${algorithms[@]}"; do
            case "$item" in
                arcfour*|*-cbc|hmac-md5*|hmac-sha1*|hmac-ripemd160*|umac-64*|diffie-hellman-group1-*|diffie-hellman-*-sha1) continue ;;
            esac
            filtered+="${filtered:+,}$item"
        done
        [[ -n "$filtered" ]] || return 1
        [[ "$filtered" == "$current" ]] || ssh_plan[$parameter]="$filtered"
    done
}

configure_ssh_hardening() {
    is_section_skipped ssh_hardening && return 0
    access_admin_ready || return 0
    describe_action ssh_hardening
    local -A ssh_plan=()
    local key parameter target current methods keyboard password temp
    sshd_effective_dump >/dev/null || { warn "sshd -T failed"; return 1; }
    while read -r key parameter target; do
        check_read_only "$key" && continue
        current=$(get_effective_sshd_config "$parameter") || continue
        if [[ "$target" == no && "$current" != no ]] ||
           [[ "$target" != no && "$current" =~ ^[0-9]+$ && ( "$current" == 0 || "$current" -gt "$target" ) ]]; then
            ssh_plan[$parameter]="$target"
        fi
    done <<'SETTINGS'
SSH_X11 X11Forwarding no
SSH_AGENT_FWD AllowAgentForwarding no
SSH_TCP_FWD AllowTcpForwarding no
SSH_GRACE_TIME LoginGraceTime 30
SSH_MAX_AUTH MaxAuthTries 3
SETTINGS
    if ! check_read_only SSH_CRYPTO_POLICY; then
        ssh_restrict_algorithms || { warn "$(ui 'SSH-Algorithmen manuell prüfen.' 'Review SSH algorithms manually.')"; return 1; }
    fi
    methods=$(get_effective_sshd_config AuthenticationMethods)
    password=$(get_effective_sshd_config PasswordAuthentication)
    keyboard=$(get_effective_sshd_config KbdInteractiveAuthentication)
    if ssh_admin_key_present; then
        if ! check_read_only SSH_ROOT_LOGIN && [[ "$(get_effective_sshd_config PermitRootLogin root)" == yes ]]; then
            ssh_plan[PermitRootLogin]=prohibit-password
        fi
        if ! check_read_only SSH_PASSWORD_AUTH && ! ssh_password_paths_safe "$password" "$keyboard" "$methods"; then
            if [[ "$methods" == any ]] && ! ssh_detect_pam_2fa_modules >/dev/null &&
               ! grep -Eisq '^[[:space:]]*(Match|AuthenticationMethods)[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; then
                if ask_yes_no "$(ui 'Schlüsselanmeldung in einem zweiten Terminal getestet? SSH-Passwortwege für alle Benutzer deaktivieren?' 'Tested key login in another terminal? Disable SSH password paths for all users?')" n; then
                    [[ "$password" != yes ]] || ssh_plan[PasswordAuthentication]=no
                    [[ "$keyboard" != yes ]] || ssh_plan[KbdInteractiveAuthentication]=no
                fi
            else
                warn "$(ui 'Bestehende MFA- oder Match-Regeln beibehalten. Anmeldeverfahren manuell prüfen.' 'Existing MFA or Match rules retained. Verify login methods manually.')"
            fi
        fi
    else
        warn "$(ui 'Kein überprüfbarer Admin-Schlüssel. Root- und Passwortzugang bleiben unverändert.' 'No verified administrator key. Root and password access remain unchanged.')"
    fi
    (( ${#ssh_plan[@]} )) || return 0
    info "$(ui 'Geplante globale SSH-Änderungen. Tunnel und ältere Clients können betroffen sein.' 'Planned global SSH changes. Tunnels and older clients may be affected.')"
    for parameter in "${!ssh_plan[@]}"; do printf '  %s %s\n' "$parameter" "${ssh_plan[$parameter]}"; done
    $DRY_RUN || ask_yes_no "$(ui 'Mit drei Minuten Rückfallzeit und zweiter SSH-Anmeldung übernehmen?' 'Apply with a three-minute recovery timer and second SSH login?')" n || return 0
    temp=$(mktemp_tracked) || return 1
    ssh_edit_managed_dropin "$SSHD_HARDENING_DROPIN" "$temp" || return 1
    access_apply_files ssh "$SSHD_HARDENING_DROPIN" "$temp"
}

configure_google_2fa() {
    $INTERACTIVE_STEP_MODE && ! $EXPERT_PROFILE_MODE || return 0
    is_section_skipped 2fa && return 0
    check_read_only SSH_GOOGLE_2FA && return 0
    check_read_only SSH_PASSWORD_AUTH && return 0
    access_admin_ready || return 0
    local admin="$SUDO_USER" home pam temp path="/etc/ssh/sshd_config.d/00-security-script-mfa.conf"
    local -A ssh_plan=([KbdInteractiveAuthentication]=yes [AuthenticationMethods]="publickey,keyboard-interactive:pam" [PasswordAuthentication]=no)
    describe_action twofa
    ask_yes_no "$(ui 'Nur für dein Konto SSH-Schlüssel, Einmalcode und PAM-Passwort verlangen?' 'Require SSH key, OTP and PAM password for your account only?') ($admin)" n || return 0
    if [[ -e "$path" || "$(get_effective_sshd_config UsePAM)" != yes || "$(get_effective_sshd_config AuthenticationMethods)" != any ]] ||
       ! ssh_admin_key_present || ssh_detect_pam_2fa_modules >/dev/null ||
       ! grep -Eq '^@include[[:space:]]+common-auth$' /etc/pam.d/sshd ||
       grep -Eq '^[[:space:]]*auth[[:space:]]' /etc/pam.d/sshd ||
       grep -Eisq '^[[:space:]]*Match[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf ||
       ! passwd -S "$admin" | awk '$2 == "P" {ok=1} END{exit !ok}'; then
        warn "$(ui 'Individuelle Anmeldung, fehlender Schlüssel oder fehlendes Passwort. MFA manuell prüfen.' 'Custom login, missing key or no password. Review MFA manually.')"
        return 0
    fi
    $DRY_RUN && { dry_run_echo "Configure key + OTP + PAM for $admin"; return 0; }
    ensure_packages_installed libpam-google-authenticator || return 1
    home=$(resolve_user_home_dir "$admin")
    [[ "$home" == /* ]] || return 1
    if [[ ! -e "$home/.google_authenticator" ]]; then
        info "$(ui 'QR-Code scannen und Notfallcodes sicher aufbewahren. Beim Rückbau bleiben die persönlichen Codes erhalten.' 'Scan the QR code and save recovery codes. Rollback leaves personal codes in place.')"
        sudo -H -u "$admin" -- google-authenticator -t -d -r 3 -R 30 -w 3 || return 1
        txlog MANUAL ".google_authenticator ($admin)" || return 1
    fi
    [[ ! -L "$home/.google_authenticator" && -s "$home/.google_authenticator" &&
       "$(stat -c '%u:%a' "$home/.google_authenticator")" == "$(id -u "$admin"):600" ]] || return 1
    ask_yes_no "$(ui 'Einmalcode und Schlüssel getestet? Jetzt MFA mit Rückfalltimer aktivieren?' 'Tested OTP and key? Enable MFA with recovery timer?')" n || return 0
    pam=$(mktemp_tracked) || return 1
    temp=$(mktemp_tracked) || return 1
    {
        printf '# security-script MFA\n'
        printf 'auth [success=ignore auth_err=1 default=die] pam_succeed_if.so quiet user = %s\n' "$admin"
        printf 'auth required pam_google_authenticator.so\n'
        cat /etc/pam.d/sshd
    } > "$pam" || return 1
    printf '# security-script MFA\nMatch User %s\n    PasswordAuthentication no\n    KbdInteractiveAuthentication yes\n    AuthenticationMethods publickey,keyboard-interactive:pam\n' "$admin" > "$temp" || return 1
    validate_pam_file "$pam" || return 1
    access_apply_files ssh "$path" "$temp" /etc/pam.d/sshd "$pam"
}

# ============================================================================
# SECTION 5a: Fail2ban
# ============================================================================
configure_fail2ban() {
    is_section_skipped "fail2ban" && return 0
    check_read_only FAIL2BAN && return 0
    if is_fail2ban_jail_enabled sshd; then
        info "$(ui 'Aktives SSH-Jail bleibt erhalten. Bei einem Portfehler bitte die Sperraktionen prüfen.' 'Keeping the active SSH jail. Check the ban actions if the port is incorrect.')"
        return 0
    fi
    local ssh_port candidate target="/etc/fail2ban/jail.d/99-security-script.local"
    ssh_port=$(get_ssh_port) || { warn "$(ui 'SSH-Port unklar. Fail2ban bleibt unverändert.' 'Unknown SSH port. Leaving Fail2ban unchanged.')"; return 1; }
    ask_yes_no "$(ui "SSH-Jail für Port $ssh_port aktivieren? Bestehende Ausnahmen bleiben erhalten." "Enable the SSH jail for port $ssh_port? Existing exceptions are preserved.")" y || return 0
    local -a packages=(fail2ban)
    [[ -f /var/log/auth.log ]] || packages+=(python3-systemd)
    ensure_packages_installed "${packages[@]}" || return 1
    $DRY_RUN || backup_service fail2ban || return 1
    candidate=$(mktemp_tracked) || return 1
    # No [DEFAULT] overrides, no automatically trusted addresses or subnets.
    {
        echo '[sshd]'
        echo 'enabled = true'
        printf 'port = %s\n' "$ssh_port"
        [[ -f /var/log/auth.log ]] || echo 'backend = systemd'
    } > "$candidate" || return 1
    install_policy_file "$target" "$candidate" || return 1
    $DRY_RUN && return 0
    local attempt
    if fail2ban-client -t && systemctl enable --now fail2ban; then
        # A freshly started service may not yet have created its control socket.
        for attempt in 1 2 3 4 5; do
            if fail2ban-client reload && is_fail2ban_jail_enabled sshd; then
                success "$(ui 'SSH-Jail aktiv.' 'SSH jail active.')"
                return 0
            fi
            (( attempt == 5 )) || sleep 1
        done
    fi
    error "$(ui 'SSH-Jail konnte nicht aktiviert werden. Stelle die vorherige Datei wieder her.' 'SSH jail activation failed. Restoring previous file.')"
    restore_file "$target" || return 1
    if systemctl is-active --quiet fail2ban; then fail2ban-client reload || return 1; fi
    return 1
}

# ============================================================================
# SECTION 5b: SSHGuard
# ============================================================================
configure_sshguard() {
    info "SSHGuard"
    describe_action "sshguard"
    is_section_skipped "sshguard" && { info "Skipped."; echo; return 0; }
    ask_yes_no "$(ui 'SSHGuard installieren?' 'Install SSHGuard?')" "n" || { echo; return 0; }
    ensure_packages_installed "sshguard" && ensure_service_running "sshguard" || return 1
    section_done "5b"
}

# ============================================================================
# SECTION 6: UFW Firewall
# ============================================================================
ufw_session_is_remote() {
    # sudo can strip SSH_*; inspect the process ancestry as well. Unknown is unsafe.
    [[ -n "${SSH_CONNECTION:-}${SSH_CLIENT:-}${SSH_TTY:-}" ]] && return 0
    local pid="$PPID" name
    while (( pid > 1 )); do
        read -r name < "/proc/$pid/comm" || return 0
        case "$name" in sshd*|dropbear*) return 0 ;; esac
        pid=$(awk '$1 == "PPid:" {print $2}' "/proc/$pid/status") || return 0
        [[ "$pid" =~ ^[0-9]+$ ]] || return 0
    done
    return 1
}

ufw_is_pristine() {
    local status rules
    status=$(LC_ALL=C ufw status 2>/dev/null) || return 1
    [[ "$status" == 'Status: inactive' ]] || return 1
    rules=$(LC_ALL=C ufw show added 2>/dev/null) || return 1
    [[ "$rules" == "Added user rules (see 'ufw status' for running firewall):"$'\n(None)' ]]
}

apply_ufw_plan() {
    local spec
    for spec in "$@"; do
        run_cmd "UFW_ALLOW:$spec" ufw allow "$spec" comment 'security-script' || return 1
    done
    run_cmd UFW_DEFAULT_DENY ufw default deny incoming || return 1
    run_cmd SERVICE_ENABLED:ufw ufw --force enable || return 1
    $DRY_RUN && return 0
    txlog UFW_ACTIVATED ufw || return 1
    ufw_host_baseline_active
}

configure_ufw() {
    is_section_skipped ufw && return 0
    check_read_only UFW_ACTIVE && return 0
    local ssh_port sockets port proto proc spec file
    local -a allowed=() extras=() blocked=()
    local -a files=(/etc/ufw/user.rules /etc/ufw/user6.rules /etc/ufw/ufw.conf /etc/default/ufw)
    local -A listeners=()
    local installed=false
    is_package_installed ufw && installed=true
    if $installed && ! ufw_is_pristine; then
        info "$(ui 'Vorhandene oder nicht eindeutig erkennbare UFW-Regeln bleiben unverändert.' 'Preserving existing or unrecognized UFW configuration.')"
        return 0
    fi
    if $AUTO_MODE; then
        if [[ "${AUTO_UFW_ENABLE:-false}" != true ]] || ufw_session_is_remote; then
            warn "$(ui 'UFW bleibt aus. Automatische Aktivierung nur lokal mit AUTO_UFW_ENABLE=true.' 'UFW left off. Automatic activation requires a local run and AUTO_UFW_ENABLE=true.')"
            return 0
        fi
    fi
    if systemctl is-active --quiet firewalld nftables netfilter-persistent 2>/dev/null; then
        warn "$(ui 'Andere Firewall aktiv. UFW bleibt aus.' 'Another firewall is active. Leaving UFW off.')"
        return 0
    fi
    if $HOST_HAS_DOCKER || $HOST_HAS_PODMAN || host_has_container_networks; then
        warn "$(ui 'Container-Netz erkannt. Veröffentlichte Ports und Firewall manuell prüfen.' 'Container network detected. Review published ports and firewall manually.')"
        return 0
    fi
    ssh_port=$(get_ssh_port) || { warn "$(ui 'SSH-Port unklar oder abweichend. UFW bleibt aus.' 'Unknown or conflicting SSH port. Leaving UFW off.')"; return 1; }
    sockets=$(get_listening_ports) || { warn "$(ui 'Portprüfung fehlgeschlagen. UFW bleibt aus.' 'Port review failed. Leaving UFW off.')"; return 1; }
    while IFS=, read -r port proto proc; do
        [[ -n "$port" ]] || continue
        listeners["$port/$proto"]="$proc"
    done <<< "$sockets"
    spec="$ssh_port/tcp"
    case "${listeners[$spec]:-}" in
        sshd|dropbear) ;;
        systemd)
            if ! systemctl show -p Listen --value ssh.socket 2>/dev/null | grep -Eq "(:|^)${ssh_port}[[:space:]]"; then
                warn "$(ui 'SSH-Socket nicht bestätigt. UFW bleibt aus.' 'SSH socket not confirmed. Leaving UFW off.')"
                return 1
            fi
            ;;
        *) warn "$(ui "Kein SSH-Listener auf $spec bestätigt." "No confirmed SSH listener on $spec.")"; return 1 ;;
    esac
    allowed=("$spec")
    unset 'listeners[$spec]'
    if $AUTO_MODE && [[ -n "${AUTO_UFW_ALLOW:-}" ]]; then
        IFS=, read -ra extras <<< "$AUTO_UFW_ALLOW"
        for spec in "${extras[@]}"; do
            if ! [[ "$spec" =~ ^[1-9][0-9]{0,4}/(tcp|udp)$ ]] || ! validate_port "${spec%/*}" || [[ -z "${listeners[$spec]:-}" ]]; then
                error "$(ui 'Unbekannter oder nicht aktiver Port in AUTO_UFW_ALLOW' 'Unknown or inactive port in AUTO_UFW_ALLOW') — $spec"
                return 1
            fi
            allowed+=("$spec")
            unset 'listeners[$spec]'
        done
    fi
    for spec in "${!listeners[@]}"; do
        proc="${listeners[$spec]}"
        if ! $AUTO_MODE && ask_yes_no "$(ui "Port $spec ($proc) für alle Quellen öffnen?" "Allow $spec ($proc) from all sources?")" n; then
            allowed+=("$spec")
        else
            blocked+=("$spec")
        fi
    done
    info "$(ui 'UFW erlaubt eingehend für alle Quellen' 'UFW will allow inbound from all sources') — ${allowed[*]}"
    if (( ${#blocked[@]} )); then
        warn "$(ui 'Keine zusätzliche allgemeine Freigabe für' 'No additional public rule for') — ${blocked[*]}"
        if $AUTO_MODE; then
            warn "$(ui 'Ungeklärte Ports. UFW bleibt aus. AUTO_UFW_ALLOW prüfen.' 'Unreviewed listeners. Leaving UFW off. Review AUTO_UFW_ALLOW.')"
            return 1
        fi
    fi
    if ! $AUTO_MODE; then
        ask_yes_no "$(ui 'UFW aktivieren und übrige eingehende Verbindungen sperren?' 'Enable UFW and deny other incoming connections?')" n || return 0
    fi
    ensure_packages_installed ufw || return 1
    if ! $DRY_RUN; then
        ufw_is_pristine || { warn "$(ui 'UFW-Zustand unklar. Keine Regel geändert.' 'Uncertain UFW state. No rules changed.')"; return 1; }
        backup_service ufw || return 1
        for file in "${files[@]}"; do backup_file "$file" || return 1; done
        if ! $AUTO_MODE; then access_guard_start ufw "${files[@]}" || return 1; fi
    fi
    if ! apply_ufw_plan "${allowed[@]}"; then
        error "$(ui 'UFW-Aktivierung fehlgeschlagen.' 'UFW activation failed.')"
        if ! $DRY_RUN; then
            if $AUTO_MODE; then
                ufw --force disable || return 1
                for file in "${files[@]}"; do restore_file "$file" || return 1; done
            else
                access_guard_rollback
            fi
        fi
        return 1
    fi
    $DRY_RUN && return 0
    if ! $AUTO_MODE; then access_guard_confirm || return 1; fi
    success "$(ui 'UFW aktiv.' 'UFW active.')"
}

# ============================================================================
# SECTION 7: Journald
# ============================================================================
configure_journald() {
    describe_action journald
    ask_yes_no "$(ui 'Journalgröße begrenzen?' 'Limit journal size?')" y || return 0
    local candidate
    [[ $JOURNALD_MAX_USE =~ ^[1-9][0-9]*[KMGT]?$ ]] || return 1
    candidate=$(mktemp_tracked) || return 1
    printf '[Journal]\nSystemMaxUse=%s\n' "$JOURNALD_MAX_USE" >"$candidate"
    if install_managed_file /etc/systemd/journald.conf.d/90-security-script.conf "$candidate" 644; then
        run_cmd JOURNALD systemctl restart systemd-journald
    else [[ $? == 1 ]]; fi
}

# ============================================================================
# SECTION 8: ClamAV
# ============================================================================
configure_clamav() {
    info "ClamAV"
    describe_action "clamav"
    is_section_skipped "clamav" && { info "Skipped."; record_check "CLAMAV" "SKIP" "$(section_skip_record_desc)"; echo; return 0; }
    ask_yes_no "$(ui 'ClamAV einrichten?' 'Install/configure ClamAV?')" "y" || { echo; return 0; }

    ensure_packages_installed clamav clamav-daemon || return 1
    # Leave an active updater alone. It holds a lock on the database.
    if ! systemctl is-active --quiet clamav-freshclam; then
        describe_detail clamav_freshclam
        if ask_yes_no "$(ui 'Virensignaturen mit freshclam herunterladen?' 'Download definitions with freshclam?')" y; then
            run_cmd freshclam freshclam --quiet || return 1
        fi
    fi
    ensure_service_running clamav-freshclam || return 1
    if $DRY_RUN || [[ -s /var/lib/clamav/main.cvd || -s /var/lib/clamav/main.cld ]]; then
        ensure_service_running clamav-daemon || return 1
    else
        warn "$(ui 'ClamAV-Signaturen fehlen. Dienst nach dem Update prüfen.' 'Missing ClamAV signatures. Check the daemon after the update.')"
    fi
}

# ============================================================================
# SECTION 9: Sysctl Hardening
# ============================================================================
assess_kernel_policy() {
    local param desired current
    local -a missing=() issues=()
    load_sysctl_policy
    for param in "${!SYSCTL_POLICY[@]}"; do
        current=$(get_effective_sysctl_config "$param")
        desired="${SYSCTL_POLICY[$param]}"
        if [[ "$current" == not_set ]]; then
            missing+=("$param")
        elif ! sysctl_value_matches_policy "$param" "$desired" "$current"; then
            issues+=("$param=$current → $desired")
        fi
    done
    if (( ${#issues[@]} )); then
        record_check SYSCTL FAIL "$(format_sysctl_findings "${issues[@]}")"
    elif (( ${#missing[@]} )); then
        record_check SYSCTL WARN "$(ui 'Nicht überprüfbar' 'Unavailable') — ${missing[*]}"
    else
        record_check SYSCTL PASS "$(ui 'Geprüfte Kernelparameter sind aktiv' 'Checked kernel parameters are active')"
    fi
    if core_dump_policy_active; then
        record_check CORE_DUMPS PASS "$(ui 'Core-Limit für neue Anmeldungen und Dump-Schutz geprüft' 'Core limit for new logins and dump protection verified')"
    else
        record_check CORE_DUMPS FAIL "$(ui 'Core-Limit, fs.suid_dumpable oder Dump-Handler prüfen' 'Check core limits, fs.suid_dumpable or dump handler')"
    fi
}

apply_sysctl_changes() {
    # Merge just the changed keys. Keep unrelated lines, including any previous
    # core-dump settings, and do not reload other administrators' sysctl files.
    local changes candidate source=/dev/null assignment param desired current
    (( $# )) || return 0
    changes=$(mktemp_tracked) || return 1
    candidate=$(mktemp_tracked) || return 1
    printf '%s\n' "$@" | LC_ALL=C sort -u > "$changes" || return 1
    [[ ! -f "$SYSCTL_CONFIG_FILE" ]] || source="$SYSCTL_CONFIG_FILE"
    awk -F= '
        NR == FNR {new[$1]=1; next}
        {key=$1; gsub(/[[:space:]]/, "", key); if (!(key in new)) print}
    ' "$changes" "$source" > "$candidate" || return 1
    cat "$changes" >> "$candidate" || return 1
    install_policy_file "$SYSCTL_CONFIG_FILE" "$candidate" || return 1
    for assignment in "$@"; do
        param="${assignment%%=*}"
        desired="${assignment#*=}"
        current=$(get_effective_sysctl_config "$param")
        [[ "$current" =~ ^-?[0-9]+$ ]] || return 1
        sysctl_value_matches_policy "$param" "$desired" "$current" && continue
        $DRY_RUN || txlog SYSCTL "$param=$current" || return 1
        run_cmd "SYSCTL:$param" sysctl -w "$assignment" || return 1
        if ! $DRY_RUN && [[ "$(get_effective_sysctl_config "$param")" != "$desired" ]]; then
            error "$(ui 'Kernelwert nicht übernommen' 'Kernel value not applied') — $assignment"
            return 1
        fi
    done
    return 0
}

configure_sysctl() {
    is_section_skipped sysctl && return 0
    check_read_only SYSCTL && return 0
    local -a changes=()
    local param current desired
    load_sysctl_policy
    for param in "${!SYSCTL_POLICY[@]}"; do
        current=$(get_effective_sysctl_config "$param")
        [[ "$current" =~ ^-?[0-9]+$ ]] || continue
        desired="${SYSCTL_POLICY[$param]}"
        sysctl_value_matches_policy "$param" "$desired" "$current" && continue
        if [[ "$param" == *.rp_filter ]] && host_has_container_networks; then desired=2; fi
        changes+=("$param=$desired")
        info "$param=$current → $desired"
    done
    (( ${#changes[@]} )) || return 0
    ask_yes_no "$(ui 'Diese Kernelparameter anpassen?' 'Apply these kernel settings?')" y || return 0
    apply_sysctl_changes "${changes[@]}"
}

# ============================================================================
# SECTION 10: Sudoers TTY Tickets
# ============================================================================
configure_sudoers_tty() {
    sudoers_has_tty_tickets && return 0
    if grep -Eq '^[[:space:]]*Defaults[^#]*(!tty_tickets|timestamp_type[[:space:]]*=)' /etc/sudoers /etc/sudoers.d/* 2>/dev/null; then
        warn "$(ui 'Individuelle sudo-Regeln bleiben erhalten. Bitte manuell prüfen.' 'Existing sudo policy retained. Review manually.')"
        return 0
    fi
    ask_yes_no "$(ui 'sudo-Sitzungen pro Terminal trennen?' 'Use separate sudo tickets for each terminal?')" y || return 0
    local candidate
    candidate=$(mktemp_tracked) || return 1
    echo 'Defaults tty_tickets' >"$candidate"
    visudo -cf "$candidate" >/dev/null || return 1
    install_managed_file "$SUDOERS_TTY_FILE" "$candidate" 0440 || [[ $? == 1 ]] || return 1
    if ! $DRY_RUN && ! sudoers_has_tty_tickets; then
        restore_file "$SUDOERS_TTY_FILE"
        return 1
    fi
}

# ============================================================================
# SECTION 10a: Interactive login umask
# ============================================================================
configure_login_umask() {
    local file old value candidate changed=false unit permissions
    if ! check_read_only LOGIN_UMASK && ask_yes_no "$(ui 'Dateirechte bei der Anmeldung einschränken?' 'Restrict login file creation permissions?')" y; then
        for file in "$LOGIN_DEFS_FILE" "$PROFILE_UMASK_FILE"; do
            candidate=$(mktemp_tracked) || return 1
            old=""
            if [[ -f $file ]]; then
                old=$(awk '/^# managed-mask=/{v=substr($0,16)} tolower($1)=="umask" && $2~/^[0-7]+$/ {v=$2} END {print v}' "$file")
                if [[ -n $old ]] && ! normalize_octal_umask "$old" >/dev/null; then return 1; fi
            fi
            value=$(merge_umask "$old")
            if [[ $file == "$LOGIN_DEFS_FILE" ]]; then
                cp "$file" "$candidate" || return 1
                set_or_append_login_defs_key "$candidate" UMASK "$value" || return 1
            else
                # Preserve a more restrictive mask inherited by this shell.
                write_umask_hook "$value" >"$candidate" || return 1
            fi
            permissions=644
            if [[ -f $file ]]; then
                permissions=$(stat -c %a "$file") || return 1
                printf -v permissions '%03o' "$((8#$permissions & 0644))"
            fi
            install_managed_file "$file" "$candidate" "$permissions" || [[ $? == 1 ]] || return 1
        done
    fi
    check_read_only SERVICE_UMASK && return 0
    for unit in "${AUTO_UMASK_UNITS_LIST[@]}"; do
        [[ $(systemctl show -p LoadState --value "$unit") == loaded ]] || return 1
        old=$(systemctl show -p UMask --value "$unit") || return 1
        normalize_octal_umask "$old" >/dev/null || return 1
        octal_umask_is_restrictive_enough "$old" && continue
        candidate=$(mktemp_tracked) || return 1
        printf '[Service]\nUMask=%s\n' "$(merge_umask "$old")" >"$candidate"
        if install_managed_file "/etc/systemd/system/$unit.d/$UMASK_SERVICE_SUFFIX" "$candidate" 644; then
            changed=true
        elif [[ $? != 1 ]]; then return 1; fi
    done
    if $changed; then run_cmd SERVICE_UMASK systemctl daemon-reload || return 1; fi
    return 0
}

# ============================================================================
# SECTION 10b: SUID/SGID inventory baseline
# ============================================================================
configure_suid_sgid_inventory() {
    info "$(ui 'SUID/SGID-Dateien' 'SUID/SGID inventory')"
    info "$(ui 'Vergleicht Dateilisten täglich. Alle Programme bleiben erhalten.' 'Compares daily inventories. Binaries are preserved.')"
    is_section_skipped "suid_sgid" && { info "Skipped."; record_check "SUID_SGID_BASELINE" "SKIP" "$(section_skip_record_desc)"; echo; return 0; }
    ask_yes_no "$(ui 'Täglichen SUID/SGID-Vergleich einrichten?' 'Install daily SUID/SGID inventory baseline?')" "y" || { record_check "SUID_SGID_BASELINE" "SKIP" "User skipped"; echo; return 0; }

    local changed=0 dir
    dir=$(dirname "$SUID_SGID_AUDIT_BASELINE")
    $DRY_RUN || mkdir -p "$dir" || return 1

    local tscript tcron tbaseline
    tscript=$(mktemp_tracked)
    cat > "$tscript" <<'SUID_EOF'
#!/bin/bash
set -euo pipefail
umask 077
BASELINE_FILE="__SUID_BASELINE__"
REPORT_FILE="__SUID_REPORT__"
TMP_FILE="$(mktemp)"
trap 'rm -f "$TMP_FILE"' EXIT
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%#m %u %g %p\n' 2>/dev/null | sort > "$TMP_FILE"
mkdir -p "$(dirname "$BASELINE_FILE")" 2>/dev/null || true
if [[ ! -s "$BASELINE_FILE" ]]; then
    cp "$TMP_FILE" "$BASELINE_FILE"
    printf '[%s] Baseline created (%s entries)\n' "$(date '+%F %T')" "$(wc -l < "$BASELINE_FILE")" > "$REPORT_FILE"
    exit 0
fi
{
    printf '[%s] SUID/SGID inventory diff\n' "$(date '+%F %T')"
    diff -u "$BASELINE_FILE" "$TMP_FILE" || true
    printf '\nCurrent inventory entries: %s\n' "$(wc -l < "$TMP_FILE")"
} > "$REPORT_FILE"
SUID_EOF
    sed -i "s|__SUID_BASELINE__|$SUID_SGID_AUDIT_BASELINE|g; s|__SUID_REPORT__|$SUID_SGID_AUDIT_REPORT|g" "$tscript"
    if install_managed_file "$SUID_SGID_AUDIT_SCRIPT" "$tscript" 700; then
        changed=$((changed+1))
    elif [[ $? != 1 ]]; then return 1; fi

    tcron=$(mktemp_tracked)
    cat > "$tcron" <<CRON_EOF
#!/bin/bash
exec "${SUID_SGID_AUDIT_SCRIPT}"
CRON_EOF
    if install_managed_file "$SUID_SGID_AUDIT_CRON" "$tcron" 700; then
        changed=$((changed+1))
    elif [[ $? != 1 ]]; then return 1; fi

    if [[ ! -s "$SUID_SGID_AUDIT_BASELINE" ]]; then
        tbaseline=$(mktemp_tracked)
        find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -printf '%#m %u %g %p\n' 2>/dev/null | sort > "$tbaseline" || return 1
        if install_managed_file "$SUID_SGID_AUDIT_BASELINE" "$tbaseline" 600; then
            changed=$((changed+1))
        else return 1; fi
        $DRY_RUN || printf '[%s] Baseline created (%s entries)\n' "$(date '+%F %T')" "$(wc -l < "$SUID_SGID_AUDIT_BASELINE")" > "$SUID_SGID_AUDIT_REPORT" || return 1
    elif ! $DRY_RUN; then
        "$SUID_SGID_AUDIT_SCRIPT" >/dev/null 2>&1 || return 1
    fi

    if (( changed > 0 )); then
        record_check "SUID_SGID_BASELINE" "FIXED" "SUID/SGID inventory baseline + daily cron deployed"
    else
        record_check "SUID_SGID_BASELINE" "PASS" "SUID/SGID inventory baseline already present"
    fi
    section_done "10b"
}

# ============================================================================
# SECTION 11: auditd
# ============================================================================
audit_rules_verified() {
    local live key path
    live=$(auditctl -l 2>/dev/null) || return 1
    for key in identity perm_mod time_change identity_host module_load; do
        grep -Eq -- "(^|[[:space:]])(-k[[:space:]]+|(-F[[:space:]]+)?key=)$key([[:space:]]|$)" <<< "$live" || return 1
    done
    for path in /etc/login.defs /etc/profile.d /etc/rsyslog.d /etc/default/grub; do
        [[ ! -e $path ]] || grep -Fq -- "$path" <<< "$live" || return 1
    done
}
assess_audit() {
    if ! is_package_installed auditd || ! auditd_is_active; then
        record_check AUDITD FAIL "$(ui 'auditd fehlt oder ist inaktiv' 'auditd missing or inactive')"
        record_check AUDITD_EXTENDED INFO "$(ui 'Dienst erforderlich' 'Requires active service')"
        return
    fi
    record_check AUDITD PASS "auditd"
    if ! $AUDIT_LOAD_FAILED && audit_rules_verified; then
        record_check AUDITD_EXTENDED PASS "$(ui 'Audit-Regeln im Kernel geprüft' 'Kernel audit rules verified')"
    else
        record_check AUDITD_EXTENDED FAIL "$(ui 'Aktive Regeln unvollständig oder unbekannt' 'Active audit rules incomplete or unknown')"
    fi
}
configure_auditd() {
    describe_action auditd
    ask_yes_no "$(ui 'Audit-Protokollierung einrichten?' 'Configure audit logging?')" y || return 0
    if ! check_read_only AUDITD; then
        backup_service auditd || return 1
        ensure_packages_installed auditd audispd-plugins || return 1
        ensure_service_running auditd || return 1
    elif ! auditd_is_active; then return 0; fi
    check_read_only AUDITD_EXTENDED && return 0
    local taudit filtered
    taudit=$(mktemp_tracked) || return 1
    filtered=$(mktemp_tracked) || return 1
    cat > "$taudit" <<'AUDITD_EOF'
# auditd extended ruleset — generated by security_script.sh

# Identity / auth
-w /etc/passwd -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/sudoers -p wa -k identity
-w /etc/sudoers.d/ -p wa -k identity
-w /etc/login.defs -p wa -k login_defs
-w /etc/security/faillock.conf -p wa -k auth_policy
-w /etc/security/pwquality.conf -p wa -k auth_policy

# PAM / SSH / shell environment
-w /etc/pam.d/ -p wa -k pam_config
-w /etc/ssh/sshd_config -p wa -k sshd_config
-w /etc/ssh/sshd_config.d/ -p wa -k sshd_config
-w /etc/profile -p wa -k shell_profile
-w /etc/profile.d/ -p wa -k shell_profile
-w /etc/environment -p wa -k shell_profile

# System and service config
-w /etc/systemd/system/ -p wa -k systemd
-w /etc/init.d/ -p wa -k init
-w /etc/modprobe.d/ -p wa -k modprobe
-w /etc/sysctl.conf -p wa -k sysctl
-w /etc/sysctl.d/ -p wa -k sysctl
-w /etc/rsyslog.conf -p wa -k rsyslog
-w /etc/rsyslog.d/ -p wa -k rsyslog

# Cron and audit config
-w /etc/cron.d/ -p wa -k cron
-w /etc/cron.daily/ -p wa -k cron
-w /etc/crontab -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /var/log/audit/ -p wa -k audit_logs
-w /etc/audit/ -p wa -k audit_config

# Session tracking
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-w /var/log/lastlog -p wa -k session
-w /var/log/faillog -p wa -k session

# Privileged command execution
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k setuid
-a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k setuid
-w /usr/bin/sudo -p x -k sudo_usage
-w /usr/bin/su -p x -k privileged_cmd
-w /usr/bin/passwd -p x -k privileged_cmd
-w /usr/bin/chsh -p x -k privileged_cmd
-w /usr/bin/chfn -p x -k privileged_cmd
-w /usr/bin/gpasswd -p x -k privileged_cmd
-w /usr/bin/newgrp -p x -k privileged_cmd

# Kernel modules / mount / hostname / time change
-w /sbin/insmod -p x -k module_load
-w /sbin/rmmod  -p x -k module_load
-w /sbin/modprobe -p x -k module_load
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k module_load
-a always,exit -F arch=b64 -S mount -k mounts
-a always,exit -F arch=b32 -S mount -k mounts
-a always,exit -F arch=b64 -S sethostname,setdomainname -k identity_host
-a always,exit -F arch=b32 -S sethostname,setdomainname -k identity_host
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time_change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,stime,clock_settime -k time_change
-w /etc/localtime -p wa -k time_change

# Permission and ownership changes by real users
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b32 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=-1 -k perm_mod
-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=-1 -k perm_mod

# File deletions and access denied
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=-1 -k file_deletion
-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=-1 -k file_deletion
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -k access_denied
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM  -F auid>=1000 -k access_denied
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -k access_denied
-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM  -F auid>=1000 -k access_denied
AUDITD_EOF

    append_audit_watch_if_exists "$taudit" "/etc/apparmor/" "wa" "apparmor"
    append_audit_watch_if_exists "$taudit" "/etc/default/grub" "wa" "grub"
    append_audit_watch_if_exists "$taudit" "/boot/grub/" "wa" "grub"
    append_audit_watch_if_exists "$taudit" "/boot/grub2/" "wa" "grub"

    local rule path arch
    arch=$(uname -m)
    while IFS= read -r rule; do
        if [[ $rule == '-w '* ]]; then
            path=${rule#-w }; path=${path%% *}
            [[ -e $path ]] || continue
        fi
        if [[ $arch != x86_64 && $rule == *arch=b32* ]]; then continue; fi
        printf '%s\n' "$rule"
    done < "$taudit" > "$filtered" || return 1
    install_managed_file "$AUDITD_RULES" "$filtered" 640 || [[ $? == 1 ]] || return 1
    $DRY_RUN && return 0
    if ! augenrules --load || ! audit_rules_verified; then
        AUDIT_LOAD_FAILED=true
        restore_file "$AUDITD_RULES" && augenrules --load || warn "$(ui 'Audit-Regeln manuell prüfen' 'Review audit rules manually')"
        error "$(ui 'Audit-Regeln nicht aktiv' 'Audit rule loading failed')"
        return 1
    fi
}

# ============================================================================
# SECTION 12: AIDE
# ============================================================================
configure_aide() {
    info "$(ui 'Dateiüberwachung mit AIDE' 'AIDE file integrity monitoring')"
    describe_action "aide"
    is_section_skipped "aide" && { info "Skipped."; record_check "AIDE" "SKIP" "$(section_skip_record_desc)"; echo; return 0; }
    ask_yes_no "$(ui 'Dateiüberwachung mit AIDE einrichten?' 'Install/configure AIDE?')" "y" || { record_check "AIDE" "SKIP" "User skipped"; echo; return 0; }

    ensure_packages_installed aide aide-common || return 1
    $DRY_RUN && { dry_run_echo "AIDE init with resolved config + setup cron"; section_done 12; return 0; }

    local promoted_db="" init_rc=0
    if ! aide_baseline_exists; then
        promoted_db=$(aide_input_path) || return 1
        if [[ -e $promoted_db || -L $promoted_db ]]; then
            error "$(ui 'Vorhandene AIDE-Datenbank unlesbar. Bitte manuell prüfen.' 'Cannot verify existing AIDE database. Review manually.') $promoted_db"
            return 1
        fi
        if aide_init_running; then
            warn "AIDE init is already running in the background. Not starting a second one."
            print_aide_observability_info
            record_check "AIDE" "FAIL" "Initialization already running — baseline pending"
            section_done 12
            return 0
        fi

        info "Initializing AIDE database (may take several minutes; Ctrl+C cancels safely)..."
        [[ "$AIDE_INIT_TIMEOUT" == "0" ]] && info "AIDE timeout disabled for this profile/run."

        if run_aide_init_command; then :; else
            init_rc=$?
            if (( init_rc == 124 )); then
                error "AIDE init timed out after ${AIDE_INIT_TIMEOUT}s. See $AIDE_INIT_LOG"
            else
                error "AIDE init failed. See $AIDE_INIT_LOG"
            fi
            tail -n 30 "$AIDE_INIT_LOG" 2>/dev/null || true
            record_check "AIDE" "FAIL" "Init failed"
            print_aide_observability_info
            section_done 12
            return 1
        fi

        promoted_db=$(aide_input_path)
        if [[ -z "$promoted_db" ]]; then
            error "AIDE init failed or no usable baseline was created. See $AIDE_INIT_LOG"
            tail -n 30 "$AIDE_INIT_LOG" 2>/dev/null || true
            record_check "AIDE" "FAIL" "Init failed"
            print_aide_observability_info
            section_done 12
            return 1
        fi

        success "AIDE database initialized: $promoted_db"
        log_change "AIDE_DB_INITIALIZED:$promoted_db"
        txlog "AIDE_INITIALIZED" "$promoted_db"
    else
        success "AIDE database exists."
        describe_detail "aide_reinit"
        ask_yes_no "$(ui 'Referenzdatenbank neu aufbauen und ersetzen?' 'Re-initialize database (replaces baseline)?')" "n" && {
            if run_aide_init_command; then success "AIDE"; else
                init_rc=$?
                if (( init_rc == 124 )); then
                    warn "AIDE re-initialization timed out after ${AIDE_INIT_TIMEOUT}s."
                else
                    warn "AIDE re-initialization failed. See $AIDE_INIT_LOG"
                fi
                return 1
            fi
        }
    fi

    if [[ ! -f $AIDE_CRON ]] || grep -qF "generated by security_script.sh" "$AIDE_CRON"; then
        local taidecron; taidecron=$(mktemp_tracked)
        cat > "$taidecron" << 'AIDE_EOF'
#!/bin/bash
# AIDE daily check — generated by security_script.sh
umask 077
set -uo pipefail
report="/var/log/security-script/aide-report-$(date +%Y%m%d).log"
cfg=/etc/aide/aide.conf
if command -v update-aide.conf >/dev/null; then update-aide.conf || exit 1; fi
if [[ -f /var/lib/aide/aide.conf.autogenerated ]]; then cfg=/var/lib/aide/aide.conf.autogenerated; fi
rc=0
nice -n 19 aide --config="$cfg" --check >"$report" 2>&1 || rc=$?
install -d -m 700 /var/log/security-script
printf '%s exit=%d\n' "$(date -u +%FT%TZ)" "$rc" > /var/log/security-script/aide-status
if (( rc )); then logger -t aide "Review $report (exit $rc)"; fi
find /var/log/security-script -maxdepth 1 -name 'aide-report-*.log' -type f -mtime +30 -delete
exit "$rc"
AIDE_EOF
        install_managed_file "$AIDE_CRON" "$taidecron" 755 || [[ $? == 1 ]] || return 1
    fi

    if aide_baseline_exists; then
        record_check "AIDE" "FIXED" "AIDE + daily cron active"
    else
        record_check "AIDE" "FAIL" "AIDE installed but baseline missing"
    fi
    info "AIDE monitors critical files for changes and helps detect later tampering."
    print_aide_observability_info
    section_done 12
}


# ============================================================================
# SECTION 13: AppArmor
# ============================================================================
configure_apparmor_enforce() {
    info "AppArmor"
    describe_action "apparmor"
    is_section_skipped "apparmor" && { info "Skipped."; echo; return 0; }

    if $HOST_HAS_DOCKER || $HOST_HAS_PODMAN; then
        warn "Container runtime detected (Docker/Podman). Broad AppArmor enforce can break OCI runtimes on this host."
        local force_enforce=false
        if $AUTO_MODE; then
            [[ "${AUTO_APPARMOR_ENFORCE:-false}" == "true" ]] && force_enforce=true
        else
            ask_yes_no "$(ui 'AppArmor-Profile auf dem Containerhost trotzdem erzwingen?' 'Force AppArmor enforce anyway on this container host?')" "n" && force_enforce=true || true
        fi
        $force_enforce || { info "AppArmor enforce skipped on container host."; echo; return 0; }
    else
        local enforce="${AUTO_APPARMOR_ENFORCE:-false}"
        [[ "$enforce" == "false" ]] && ! $AUTO_MODE &&             ask_yes_no "$(ui 'Alle AppArmor-Profile erzwingen?' 'Set all AppArmor profiles to enforce mode?')" "n" ||             { [[ "$enforce" != "true" ]] && { info "AppArmor enforce skipped."; echo; return 0; }; }
    fi

    command -v aa-enforce >/dev/null 2>&1 || ensure_packages_installed "apparmor-utils" || return 1
    $DRY_RUN && { dry_run_echo "aa-enforce /etc/apparmor.d/*"; section_done 13; return 0; }

    local complain_profiles; complain_profiles=$(aa-status 2>/dev/null | grep "profiles are in complain mode" | grep -oP '^\d+' || echo "0")
    (( ${complain_profiles:-0} == 0 )) && { success "No profiles in complain mode."; record_check "APPARMOR" "PASS" "All currently loaded profiles enforced"; section_done 13; return 0; }

    info "Setting ${complain_profiles} complain profile(s) to enforce..."
    txlog MANUAL "AppArmor · aa-status" || return 1
    aa-enforce /etc/apparmor.d/* 2>/dev/null && {
        success "AppArmor: all profiles set to enforce."; record_check "APPARMOR" "FIXED" "All currently loaded profiles enforced"
    } || { warn "Some profiles could not be enforced (check aa-status)."; record_check "APPARMOR" "FAIL" "Enforce partially failed"; return 1; }
    section_done 13
}

# ============================================================================
# SECTION 14: Filesystem Hardening
# ============================================================================
configure_filesystem_hardening() {
    describe_action filesystem
    local candidate point
    candidate=$(mktemp_tracked) || return 1
    cp /etc/fstab "$candidate" || return 1
    for point in /tmp /dev/shm /var/tmp; do
        if ! awk -v p="$point" '$2==p && $3=="tmpfs"{ok=1} END{exit !ok}' "$candidate"; then
            warn "$point · $(ui 'Kein eigener tmpfs-Eintrag, manuell prüfen' 'No explicit tmpfs entry, review manually')"
            continue
        fi
        ask_yes_no "$point · noexec,nosuid,nodev?" n || continue
        awk -v p="$point" '
            $2==p && $3=="tmpfs" {
                n=split("noexec,nosuid,nodev",a,",")
                for(i=1;i<=n;i++) if(index("," $4 ",","," a[i] ",")==0) $4=$4 "," a[i]
            } {print}
        ' "$candidate" >"$candidate.next" && mv "$candidate.next" "$candidate" || return 1
    done
    cmp -s /etc/fstab "$candidate" && return 0
    findmnt --verify --tab-file "$candidate" || return 1
    install_managed_file /etc/fstab "$candidate" 644 || return 1
    info "$(ui 'Wirksam beim nächsten Einhängen' 'Effective on next mount')"
}

# ============================================================================
# SECTION 15: Kernel Module Blacklist
# ============================================================================
configure_module_blacklist() {
    info "$(ui 'Kernelmodule sperren' 'Kernel module blacklist')"
    describe_action "modules"
    is_section_skipped "modules" && { info "Skipped."; echo; return 0; }
    describe_detail "modules_blacklist"
    ask_yes_no "$(ui 'Ungenutzte Module sperren?' 'Blacklist unused modules?')" n || { record_check "MODULE_BLACKLIST" "SKIP" "User skipped"; echo; return 0; }

    local mods=("cramfs" "freevxfs" "jffs2" "hfs" "hfsplus" "udf" "dccp" "sctp" "rds" "tipc")

    $DRY_RUN || mkdir -p "$(dirname "$MODPROBE_BLACKLIST")"
    local tmod; tmod=$(mktemp_tracked)
    {
        echo "# Kernel module blacklist — generated by security_script.sh v${SCRIPT_VERSION}"
        echo
        for m in "${mods[@]}"; do
            [[ ! -e /sys/module/$m ]] || continue
            echo "blacklist $m"; echo "install $m /bin/true"; echo
        done
    } > "$tmod"
    install_managed_file "$MODPROBE_BLACKLIST" "$tmod" 644 || [[ $? == 1 ]] || return 1
    if ! $DRY_RUN && command -v update-initramfs >/dev/null; then update-initramfs -u || return 1; fi
    info "$(ui 'Auswirkung nach Neustart prüfen.' 'Verify after reboot.')"
    section_done 15
}

# ============================================================================
# SECTION 16: Core Dump Disabling
# ============================================================================
core_dump_policy_active() {
    local pattern
    [[ "$(get_effective_sysctl_config fs.suid_dumpable)" == 0 ]] || return 1
    grep -Eq '^[[:space:]]*\*[[:space:]]+(hard|-)[[:space:]]+core[[:space:]]+0([[:space:]]|$)' \
        /etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null || return 1
    pattern=$(get_effective_sysctl_config kernel.core_pattern)
    case "$pattern" in
        '|/bin/false'|'|/usr/bin/false') return 0 ;;
        '|'*/systemd-coredump*)
            systemd-analyze cat-config systemd/coredump.conf 2>/dev/null | awk -F= '
                {gsub(/[[:space:]]/, "")}
                /^\[/ {section=($0=="[Coredump]")}
                section && $1=="Storage" {storage=$2}
                section && $1=="ProcessSizeMax" {size=$2}
                END {exit !(storage=="none" && size=="0")}'
            ;;
        '|'*|not_set|'') return 1 ;;
        *) return 0 ;;
    esac
}

configure_core_dumps() {
    is_section_skipped coredumps && return 0
    check_read_only CORE_DUMPS && return 0
    core_dump_policy_active && return 0
    local candidate current pattern target="/etc/systemd/coredump.conf.d/99-security-script.conf"
    current=$(get_effective_sysctl_config fs.suid_dumpable)
    pattern=$(get_effective_sysctl_config kernel.core_pattern)
    case "$pattern" in
        '|'*/systemd-coredump*|'|/bin/false'|'|/usr/bin/false') ;;
        '|'*|not_set|'') warn "$(ui 'Externen Dump-Handler separat prüfen.' 'Review the external dump handler separately.')" ;;
    esac
    ask_yes_no "$(ui 'Core-Limits für neue Anmeldungen und Dump-Schutz einrichten?' 'Configure core limits for new logins and dump protection?')" y || return 0
    candidate=$(mktemp_tracked) || return 1
    printf '%s\n' '* soft core 0' '* hard core 0' > "$candidate" || return 1
    install_policy_file "$LIMITS_CONF" "$candidate" || return 1
    if [[ "$pattern" == '|'*/systemd-coredump* ]]; then
        candidate=$(mktemp_tracked) || return 1
        printf '%s\n' '[Coredump]' 'Storage=none' 'ProcessSizeMax=0' > "$candidate" || return 1
        install_policy_file "$target" "$candidate" || return 1
    fi
    if [[ "$current" =~ ^[12]$ ]]; then apply_sysctl_changes fs.suid_dumpable=0 || return 1; fi
    $DRY_RUN && return 0
    core_dump_policy_active || { warn "$(ui 'Core-Dump-Schutz unvollständig.' 'Core dump policy incomplete.')"; return 1; }
    section_done 16
}

# ============================================================================
# SECTION 17: PAM policy for modules already in use
# Keep the account database intact and protect policy changes with the login timer.
# ============================================================================
pam_active_line() {
    local service="$1" kind="$2" module="$3"
    awk -v kind="$kind" -v module="$module" '
        $1==kind { sub(/#.*/, ""); for(i=3;i<=NF;i++) if ($i==module) print }
    ' "/etc/pam.d/$service" 2>/dev/null
}

pam_quality_active() {
    local line
    line=$(pam_active_line common-password password pam_pwquality.so)
    [[ "$line" =~ ^[[:space:]]*password[[:space:]]+(requisite|required)[[:space:]] &&
       "$line" != *"minlen="* && "$line" != *"conf="* &&
       "$line" != *"enforcing=0"* && "$line" != *"local_users_only"* ]] &&
       ! grep -Eq '^[[:space:]]*minlen[[:space:]]*=' /etc/security/pwquality.conf.d/*.conf 2>/dev/null &&
       ! grep -Eq '^[[:space:]]*enforcing[[:space:]]*=[[:space:]]*0' "$PWQUALITY_CONF" /etc/security/pwquality.conf.d/*.conf 2>/dev/null
}

pam_faillock_active() {
    local auth account
    auth=$(pam_active_line common-auth auth pam_faillock.so)
    account=$(pam_active_line common-account account pam_faillock.so)
    [[ "$auth" == *authfail* && ( "$auth" == *authsucc* || "$auth" == *preauth* || -n "$account" ) &&
       ! "$auth $account" =~ (deny|unlock_time|fail_interval|conf)= ]]
}

pam_setting() {
    awk -v name="$2" -F= '
        /^[[:space:]]*#/ { next }
        { gsub(/[[:space:]]/, "", $1); sub(/#.*/, "", $2); gsub(/[[:space:]]/, "", $2) }
        $1==name { v=$2 }
        END {if (v ~ /^[0-9]+$/) print v+0}
    ' "$1" 2>/dev/null
}

assess_pam_access() {
    local minlen deny interval unlock state
    minlen=$(pam_setting "$PWQUALITY_CONF" minlen)
    deny=$(pam_setting "$FAILLOCK_CONF" deny)
    interval=$(pam_setting "$FAILLOCK_CONF" fail_interval)
    unlock=$(pam_setting "$FAILLOCK_CONF" unlock_time)
    if ! is_package_installed libpam-pwquality; then
        record_check PAM_PWQUALITY FAIL "$(ui 'libpam-pwquality fehlt' 'libpam-pwquality missing')"
    elif ! pam_quality_active; then
        record_check PAM_PWQUALITY WARN "$(ui 'Passwortprüfung im aktiven PAM-Stack nicht bestätigt' 'Password quality enforcement not confirmed in active PAM stack')"
    elif (( ${minlen:-0} >= 14 )); then
        record_check PAM_PWQUALITY PASS "pam_pwquality.so minlen=$minlen"
    else
        record_check PAM_PWQUALITY FAIL "pam_pwquality.so minlen=${minlen:-?} (<14)"
    fi
    if ! pam_faillock_active; then
        record_check PAM_FAILLOCK FAIL "$(ui 'Keine vollständige pam_faillock-Einbindung nachgewiesen' 'Complete pam_faillock integration not verified')"
    elif [[ -n "$deny" && -n "$interval" && -n "$unlock" ]] &&
         (( deny > 0 && deny <= 5 && interval >= 900 && (unlock >= 900 || unlock == 0) )); then
        record_check PAM_FAILLOCK PASS "pam_faillock.so deny=$deny fail_interval=$interval unlock_time=$unlock"
    else
        record_check PAM_FAILLOCK FAIL "pam_faillock.so deny=${deny:-?} fail_interval=${interval:-?} unlock_time=${unlock:-?}"
    fi
    state=$(passwd -S root 2>/dev/null | awk '{print $2}')
    case "$state" in
        L) record_check ROOT_LOCKED PASS "$(ui 'Root-Passwort gesperrt' 'Root password locked')" ;;
        P|NP) record_check ROOT_LOCKED FAIL "$(ui 'Root-Passwort nicht gesperrt. Ersatzkonto mit sudo vor manueller Sperre testen.' 'Root password unlocked. Test another administrator with sudo before manually locking.')";;
        *) record_check ROOT_LOCKED WARN "$(ui 'Root-Passwortstatus nicht ermittelbar' 'Root password status unavailable')" ;;
    esac
}

pam_tighten_setting() {
    local file="$1" key="$2" threshold="$3" current
    current=$(pam_setting "$file" "$key")
    if [[ -n "$current" ]]; then
        case "$key" in
            deny) (( current > 0 && current <= threshold )) && return 0 ;;
            unlock_time) (( current == 0 || current >= threshold )) && return 0 ;;
            *) (( current >= threshold )) && return 0 ;;
        esac
    elif grep -Eq "^[[:space:]]*${key}[[:space:]]*=" "$file"; then
        return 1
    fi
    if [[ "$key" == deny && -z "$current" ]]; then
        # pam_faillock defaults to three, do not raise that threshold.
        threshold=3
    fi
    if [[ -n "$current" ]]; then
        sed -i -E "s|^[[:space:]]*${key}[[:space:]]*=.*|$key = $threshold|" "$file"
    else
        printf '\n%s = %s\n' "$key" "$threshold" >> "$file"
    fi
}

configure_pam_hardening() {
    is_section_skipped pam && return 0
    access_admin_ready || return 0
    local tmp
    local -a pam_targets=()
    info "$(ui 'Root-Passwort bleibt unverändert. Vor einer manuellen Sperre ein anderes Administratorkonto mit sudo testen.' 'Root password unchanged. Test a separate administrator with sudo before manually locking it.')"
    if ! check_read_only PAM_PWQUALITY; then
        if pam_quality_active && [[ -f "$PWQUALITY_CONF" ]]; then
            tmp=$(mktemp_tracked) && cp -- "$PWQUALITY_CONF" "$tmp" && pam_tighten_setting "$tmp" minlen 14 || return 1
            cmp -s "$tmp" "$PWQUALITY_CONF" || pam_targets+=("$PWQUALITY_CONF" "$tmp")
        else
            warn "$(ui 'Zuerst libpam-pwquality und die Einbindung in common-password manuell prüfen.' 'First verify libpam-pwquality and its integration in common-password manually.')"
        fi
    fi
    if ! check_read_only PAM_FAILLOCK; then
        if pam_faillock_active && [[ -f "$FAILLOCK_CONF" ]]; then
            tmp=$(mktemp_tracked) && cp -- "$FAILLOCK_CONF" "$tmp" || return 1
            pam_tighten_setting "$tmp" deny 5 && pam_tighten_setting "$tmp" fail_interval 900 &&
                pam_tighten_setting "$tmp" unlock_time 900 || return 1
            cmp -s "$tmp" "$FAILLOCK_CONF" || pam_targets+=("$FAILLOCK_CONF" "$tmp")
        else
            warn "$(ui 'pam_faillock in common-auth und common-account manuell prüfen. Keine automatische Änderung am PAM-Stack.' 'Verify pam_faillock in common-auth and common-account manually. PAM stack unchanged.')"
        fi
    fi
    (( ${#pam_targets[@]} )) || return 0
    info "$(ui 'Für aktive Module gelten mindestens 14 Zeichen und höchstens fünf Fehlversuche in 15 Minuten mit mindestens 15 Minuten Sperre. Strengere Werte bleiben erhalten.' 'For active modules, require at least 14 characters and at most five failures per 15 minutes with a minimum 15-minute lock. Keep stricter values.')"
    ask_yes_no "$(ui 'PAM-Einstellungen mit Rückfalltimer übernehmen und zweite SSH-Anmeldung testen?' 'Apply PAM settings with recovery timer and test a second SSH login?')" n || return 0
    access_apply_files pam "${pam_targets[@]}"
}

configure_login_banners() {
    is_section_skipped banners && return 0
    check_read_only LOGIN_BANNER && return 0
    access_admin_ready || return 0
    local path=/etc/ssh/sshd_config.d/00-security-script-banner.conf banner temp previous
    local -A ssh_plan=([Banner]="$BANNER_FILE")
    previous=$(get_effective_sshd_config Banner) || return 1
    if [[ "$previous" != "$BANNER_FILE" && ( "$previous" != none || -e "$path" ) ]]; then
        warn "$(ui 'Bestehendes SSH-Banner bleibt unverändert.' 'Existing SSH banner retained.')"
        return 0
    fi
    [[ "$previous" == "$BANNER_FILE" && -s "$BANNER_FILE" ]] && return 0
    ask_yes_no "$(ui 'Optionalen SSH-Hinweis auf berechtigte Nutzung einrichten? /etc/issue.net wird ersetzt, MOTD bleibt unverändert.' 'Set up an optional authorized-use SSH banner? Replaces /etc/issue.net and preserves MOTD.')" n || return 0
    banner=$(mktemp_tracked) && temp=$(mktemp_tracked) || return 1
    printf 'AUTHORIZED ACCESS ONLY\nDisconnect if you are not authorized to use this system.\n' > "$banner" || return 1
    if [[ "$previous" == "$BANNER_FILE" ]]; then
        access_apply_files ssh "$BANNER_FILE" "$banner"
    else
        printf '# security-script banner\nBanner %s\n' "$BANNER_FILE" > "$temp" || return 1
        access_apply_files ssh "$BANNER_FILE" "$banner" "$path" "$temp"
    fi
}

# ============================================================================
# MAIN
# ============================================================================
reset_assessment() {
    ASSESS_ORDER=()
    ASSESS_RESULTS=()
    ASSESS_META_MODE=()
    ASSESS_META_REASON=()
}
run_sections() {
    local func failures=0
    local -a attempted=()
    if ! $DRY_RUN; then
        ensure_governance_files || return 1
        begin_transaction || return 1
        save_assessment_snapshot "$BASELINE_SNAPSHOT" || return 1
        log_change "SCRIPT_STARTED v=$SCRIPT_VERSION" || return 1
    fi
    detect_ssh_service
    for func in "$@"; do
        attempted+=("$func")
        if ! "$func"; then
            error "$(ui 'Abschnitt fehlgeschlagen' 'Section failed') $(section_name "$func")"
            failures=1
        fi
        if [[ -e /run/linux-server-security-access || -e $PRIVATE_TMP/error ]]; then
            failures=1
            break
        fi
    done
    if ! $DRY_RUN; then
        finish_transaction || return 1
        reset_assessment
        run_assessment || return 1
        printf '\n%s\n' "$(ui 'Prüfung nach der Härtung' 'Post-hardening checks')"
        print_assessment_report || return 1
        verify_section_coverage "${attempted[@]}" || return 1
        log_change "SCRIPT_FINISHED failures=$failures" || return 1
    else
        info "$(ui 'Vorschau beendet. Keine Änderungen angewendet.' 'Preview complete. No changes applied.')"
    fi
    return "$failures"
}

recover_ssh_context() {
    # sudo commonly removes SSH_CONNECTION. Recover only this field from
    # the invoking sudo process for address/port-specific Match evaluation.
    local value="${SSH_CONNECTION:-}" parent src sport dest dport extra
    if [[ -z "$value" && -n "${SUDO_USER:-}" && -r "/proc/$PPID/environ" ]]; then
        parent=$(readlink -f "/proc/$PPID/exe" 2>/dev/null || true)
        case "$parent" in
            /usr/bin/sudo|/usr/bin/sudo-rs|/usr/lib/cargo/bin/sudo)
                value=$(awk -v RS='\0' '/^SSH_CONNECTION=/{ sub(/^SSH_CONNECTION=/,""); print; exit }' "/proc/$PPID/environ" 2>/dev/null) || return 0 ;;
        esac
    fi
    [[ -n "$value" && "$value" != *$'\n'* ]] || return 0
    read -r src sport dest dport extra <<< "$value"
    [[ -z "$extra" && "$src" =~ ^[0-9A-Fa-f:.]+$ && "$dest" =~ ^[0-9A-Fa-f:.]+$ &&
       "$sport" =~ ^[1-9][0-9]{0,4}$ && "$dport" =~ ^[1-9][0-9]{0,4}$ ]] &&
        validate_port "$sport" && validate_port "$dport" || return 0
    SSH_CONNECTION="$src $sport $dest $dport"
}

main() {
    recover_ssh_context
    local func pre_red final_red
    local -a plan=()
    select_ui_language
    printf '\nLinux Server Security  v%s\n' "$SCRIPT_VERSION"
    reload_governance_state
    interactive_mode_menu
    config_valid || { error "$(ui 'Ungültige Konfiguration' 'Invalid configuration')"; return 1; }
    if $AUTO_MODE; then export DEBIAN_FRONTEND=noninteractive; fi
    if ! $ASSESS_ONLY && ! $DRY_RUN; then
        if [[ -e /run/linux-server-security-access ]]; then
            error "$(ui 'Zugangsprüfung noch offen.' 'Access confirmation pending.')"
            return 1
        fi
        if $ROLLBACK_MODE || $SELECTIVE_REMOVE_MODE; then ensure_governance_files || return 1; fi
    fi
    if $ROLLBACK_MODE; then run_full_rollback; return $?; fi
    if $SELECTIVE_REMOVE_MODE; then run_selective_removal "$REMOVE_TARGETS_RAW"; return $?; fi
    select_hardening_profile
    detect_host_runtime_context
    apply_profile_defaults
    run_assessment || return 1
    if $AUTO_MODE; then print_assessment_report || return 1
    else print_assessment_report preview || return 1; fi
    pre_red=$(count_red_checks)
    if $ASSESS_ONLY; then
        (( pre_red == 0 )) || return 2
        return 0
    fi
    local -a sections=(
        configure_ssh_key_and_users configure_unattended_upgrades configure_msmtp
        configure_ssh_hardening configure_google_2fa configure_fail2ban configure_sshguard
        configure_ufw configure_journald configure_clamav configure_sysctl
        configure_sudoers_tty configure_login_umask configure_suid_sgid_inventory
        configure_auditd configure_aide configure_apparmor_enforce configure_filesystem_hardening
        configure_module_blacklist configure_core_dumps configure_pam_hardening configure_login_banners
    )
    for func in "${sections[@]}"; do
        if should_execute_section_in_current_mode "$func"; then plan+=("$func"); fi
    done
    if $INTERACTIVE_STEP_MODE; then
        select_sections "${plan[@]}" || return 1
        plan=("${SELECTED_SECTIONS[@]}")
    fi
    if (( ${#plan[@]} )); then
        printf '\n%s\n' "$(ui 'Vorgesehene Abschnitte' 'Planned sections')"
        for func in "${plan[@]}"; do printf '  • %s\n' "$(section_label "$func")"; done
        if ! $AUTO_MODE && ! $DRY_RUN; then
            info "$(ui 'Zugangsänderungen erfordern eine neue SSH-Anmeldung und sudo.' 'Access changes require a fresh SSH login and sudo.')"
            if $INTERACTIVE_RECOMMENDED_MODE; then
                info "$(ui 'Die Zustimmung gilt für die aufgeführten Maßnahmen zu sudo, Dateirechten und SUID/SGID. Weitere Schritte werden einzeln abgefragt.' 'Approval covers listed sudo, file permission and SUID/SGID changes. Other steps have separate prompts.')"
                ask_yes_no "$(ui 'Plan starten und diese Maßnahmen bestätigen?' 'Start and approve these settings?')" n || return 0
                PLAN_ACCEPTED=true
            else
                ask_yes_no "$(ui 'Auswahl starten?' 'Start selected sections?')" n || return 0
            fi
        fi
        run_sections "${plan[@]}" || return 1
    else
        info "$(ui 'Keine passenden Änderungen für diesen Modus.' 'No applicable changes for this mode.')"
    fi
    if $DRY_RUN; then
        final_red=$pre_red
    else
        final_red=$(count_red_checks)
        info "$(ui 'Offene Befunde' 'Open findings') $pre_red → $final_red"
    fi
    if $VERIFY_AFTER_HARDENING && (( final_red > 0 )); then return 2; fi
    return 0
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    umask 077
    parse_args "$@"
    [[ $EUID == 0 ]] || { error "sudo $0"; exit 1; }
    main
    exit $?
fi
