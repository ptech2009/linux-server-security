#!/usr/bin/env bash
# shellcheck disable=SC1090,SC2034,SC2317,SC2329
# Source definitions only. All persistent destinations and terminal input used
# below point at fixtures, even if the caller happens to run the test as root.
set -euo pipefail
umask 077
script="$(cd "$(dirname "$0")"/.. && pwd)/Linux-server-security_script.sh"
source <(sed '
    /^readonly SUID_SGID_AUDIT_/d
    s|</dev/tty|</dev/stdin|g
' "$script")
cd "$PRIVATE_TMP"
export TMPDIR="$PRIVATE_TMP"
SUID_SGID_AUDIT_SCRIPT="$PRIVATE_TMP/inventory"
SUID_SGID_AUDIT_CRON="$PRIVATE_TMP/daily"
SUID_SGID_AUDIT_BASELINE="$PRIVATE_TMP/baseline"
SUID_SGID_AUDIT_REPORT="$PRIVATE_TMP/report"
unset AUTO_PROFILE AUTO_SKIP_SECTIONS AUTO_SSH_PORT AUTO_ADMIN_EMAIL AUTO_UFW_ENABLE AUTO_UFW_ALLOW
unset AUTO_UMASK_UNITS AUTO_LOGIN_UMASK AUTO_APPARMOR_ENFORCE AUTO_PROVE_IDEMPOTENCE

# Keep globals, exit calls and CLI defaults isolated between cases.
expect_status() {
    local expected="$1" actual=0
    shift
    ( "$@" ) > "$PRIVATE_TMP/result" 2>&1 || actual=$?
    if [[ "$actual" != "$expected" ]]; then
        printf 'Expected exit %s, got %s for %s\n' "$expected" "$actual" "$*" >&2
        cat "$PRIVATE_TMP/result" >&2
        exit 1
    fi
}
parse_cli() {
    ORIGINAL_ARGC=$#
    parse_args "$@" && config_valid
}
( parse_cli --mode assessment; $ASSESS_ONLY )
( parse_cli --mode selective; $INTERACTIVE_STEP_MODE )
( parse_cli --dry-run --remove ufw; $DRY_RUN && $SELECTIVE_REMOVE_MODE && [[ $REMOVE_TARGETS_RAW == ufw ]] )
( parse_cli --lang en; $ASSESS_ONLY && [[ $UI_LANG == en ]] )
expect_status 1 parse_cli --mode unsupported
expect_status 1 parse_cli --lang
expect_status 1 parse_cli --assess --rollback
expect_status 1 parse_cli --mode recommended --auto
expect_status 1 parse_cli --rollback --remove ufw
expect_status 1 parse_cli --transaction unknown
expect_status 1 parse_cli --auto --config missing
expect_status 1 parse_cli --profile typo
expect_status 1 parse_cli --config file
expect_status 1 parse_cli --auto --config --verify
for line in 'bad data' 'AUTO_UNKNOWN=yes' 'AUTO_SSH_PORT=65536' 'AUTO_UFW_ENABLE=maybe' \
            'AUTO_UFW_ALLOW=22/ssh' 'AUTO_UMASK_UNITS=../abc.service' 'AUTO_SKIP_SECTIONS=no_such_section' \
            'AUTO_LOGIN_UMASK=070' 'AUTO_LOGIN_UMASK=02X7'; do
    printf '%s\n' "$line" > options
    expect_status 1 parse_cli --auto --config options
done
printf 'AUTO_PROFILE=strict\nAUTO_SSH_PORT=2222\nAUTO_LOGIN_UMASK=077\nAUTO_UFW_ALLOW=2222/tcp,53/udp' > options
ln -s options symlink
expect_status 1 parse_cli --auto --config symlink
(
    parse_cli --auto --config options --profile safe --no-idempotence-check
    [[ "$AUTO_SSH_PORT" == 2222 && "$AUTO_PROFILE" == safe && "$PROVE_IDEMPOTENCE" == false ]]
)
# EOF must never fall back to the affirmative default.
expect_status 1 ask_yes_no test y </dev/null
expect_status 1 ask_yes_no test n </dev/null
expect_status 1 ask_yes_no test y <<< nein
expect_status 0 ask_yes_no test n <<< ja
expect_status 0 ask_yes_no test y <<< ''

# Exercise the real plan and final exit status for a red check with no fix.
# No host probes, reports or hardening sections may actually run.
recover_ssh_context(){ :; }
detect_host_runtime_context(){ :; }
ensure_governance_files(){ :; }
run_sections(){ echo "$*" > "$PRIVATE_TMP/unexpected"; return 125; }
run_assessment(){ record_check NTP "$mock_ntp" "mock time service"; }
print_assessment_report(){ :; }
mock_cli() {
    ORIGINAL_ARGC=$#
    parse_args "$@" && main
}
mock_ntp=FAIL
expect_status 2 mock_cli --auto --verify
expect_status 2 mock_cli --assess
mock_ntp=PASS
expect_status 0 mock_cli --auto --verify
[[ ! -e "$PRIVATE_TMP/unexpected" ]]

# Both rollback front ends must fail closed on a missing journal.
tx_root(){ echo "$PRIVATE_TMP/no-journal"; }
ufw(){ echo "$*" >> "$PRIVATE_TMP/unexpected"; return 1; }
apt-get(){ echo "$*" >> "$PRIVATE_TMP/unexpected"; return 1; }
expect_status 1 mock_cli --dry-run --remove ufw
expect_status 1 mock_cli --dry-run --rollback
[[ ! -e "$PRIVATE_TMP/unexpected" && ! -e "$PRIVATE_TMP/no-journal" ]]

# A preview must not truncate an existing report when the baseline is absent.
# An isolated real write then gives us the exact scripts installed by the tool.
find(){ cat "$PRIVATE_TMP/mock-inventory"; }
printf '%s\n' '04755 root root /example' > mock-inventory
printf '%s\n' 'old report' > "$SUID_SGID_AUDIT_REPORT"
DRY_RUN=true
configure_suid_sgid_inventory > preview
[[ "$(<"$SUID_SGID_AUDIT_REPORT")" == 'old report' ]]
[[ ! -e "$SUID_SGID_AUDIT_SCRIPT" && ! -e "$SUID_SGID_AUDIT_CRON" && ! -e "$SUID_SGID_AUDIT_BASELINE" ]]
[[ $DRY_RUN_ACTIONS -gt 0 ]]
DRY_RUN=false
AUTO_MODE=true
backup_file(){ [[ "$1" == "$PRIVATE_TMP/"* ]]; }
log_change(){ :; }
txlog(){ :; }
configure_suid_sgid_inventory > applied
bash -n "$SUID_SGID_AUDIT_CRON"
bash -n "$SUID_SGID_AUDIT_SCRIPT"
grep -Fxq "exec \"$SUID_SGID_AUDIT_SCRIPT\"" "$SUID_SGID_AUDIT_CRON"
grep -Fq "$SUID_SGID_AUDIT_BASELINE" "$SUID_SGID_AUDIT_SCRIPT"
grep -Fq "$SUID_SGID_AUDIT_REPORT" "$SUID_SGID_AUDIT_SCRIPT"
cmp mock-inventory "$SUID_SGID_AUDIT_BASELINE"
unlink "$SUID_SGID_AUDIT_BASELINE"
# Use a subshell so the fixture find() remains in scope and no real scan runs.
( unset DRY_RUN; source "$SUID_SGID_AUDIT_SCRIPT" )
cmp mock-inventory "$SUID_SGID_AUDIT_BASELINE"
grep -q 'Baseline created (1 entries)' "$SUID_SGID_AUDIT_REPORT"
echo '02755 root root /added' >> mock-inventory
( unset DRY_RUN; source "$SUID_SGID_AUDIT_SCRIPT" )
grep -q '^+02755 root root /added' "$SUID_SGID_AUDIT_REPORT"
[[ $(wc -l < "$SUID_SGID_AUDIT_BASELINE") == 1 ]]

# Retain the SSH, UFW and port parsing regressions.
echo '# demo' > sshd
expect_status 1 normalize_sshd_include_path "$PRIVATE_TMP/sshd"
[[ $(<sshd) == '# demo' ]]
SSH_CONNECTION='10.1.1.1 55555 10.1.1.2 2222'
[[ $(get_ssh_port) == 2222 ]]
SSH_CONNECTION='invalid'
expect_status 1 get_ssh_port
ufw_rules[80]=1
is_ufw_allowed 80/tcp
ufw_is_active $'Status: active\nMore'
expect_status 1 ufw_is_active 'Status: inactive'
ss(){
    if [[ "$1" == -ltnp ]]; then
        echo 'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=100,fd=1))'
    else
        echo 'UNCONN 0 0 0.0.0.0:53 0.0.0.0:*'
    fi
}
[[ $(get_listening_ports) == $'22,tcp,sshd\n53,udp,unknown' ]]
ss(){ return 2; }
expect_status 1 get_listening_ports

# No PDF means no attempt to send mail or read an uninitialized recipient.
(
    unset recipient
    generate_compliance_report_from_live_state(){ :; }
    ensure_pdf_render_dependencies(){ return 1; }
    send_attachment_via_msmtp(){ echo "unexpected mail" > "$PRIVATE_TMP/unexpected"; return 1; }
    AUTO_MODE=false
    handle_compliance_report_menu <<< nein > "$PRIVATE_TMP/without-pdf"
    [[ ! -e "$PRIVATE_TMP/unexpected" ]]
)

# Check private plaintext cleanup immediately on success and failure.
file=$(mktemp_tracked)
[[ "$file" == "$PRIVATE_TMP/"* ]]
qpdf(){
    printf '%s\n' "${2#--password-file=}" "${!#}" > "$PRIVATE_TMP/qpdf-paths"
    echo dummy > "${!#}"
    return "$mock_pdf_rc"
}
for mock_pdf_rc in 0 2; do
    expect_status "$mock_pdf_rc" verify_protected_pdf_password "$file" test-password
    while IFS= read -r path; do
        [[ "$path" == "$PRIVATE_TMP/"* && ! -e "$path" ]]
    done < "$PRIVATE_TMP/qpdf-paths"
done
cleanup_tmpfiles
[[ ! -e "$file" && ! -e "$PRIVATE_TMP" ]]
echo 'PASS CLI, EOF, verification status, dry runs, SUID/SGID cron, SSH, UFW and PDF cleanup'
