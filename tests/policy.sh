#!/usr/bin/env bash
# shellcheck disable=SC1090,SC2034,SC2317,SC2329
# Resolve the few hard-coded paths used by these checks within PRIVATE_TMP.
set -euo pipefail
umask 077
script="$(cd "$(dirname "$0")"/.. && pwd)/Linux-server-security_script.sh"
source <(sed -E '
    /^readonly (LOGIN_DEFS_FILE|PROFILE_UMASK_FILE)=/d
    /^audit_rules_verified\(\)/,/^}/s|/etc/|fixture/etc/|g
' "$script")
cd "$PRIVATE_TMP"
reject(){ if "$@" >/dev/null 2>&1; then echo "Unexpected success: $*" >&2; exit 1; fi; }
LOGIN_DEFS_FILE="$PRIVATE_TMP/login.defs"
PROFILE_UMASK_FILE="$PRIVATE_TMP/hook"
unset AUTO_PROFILE AUTO_SKIP_SECTIONS AUTO_SSH_PORT AUTO_ADMIN_EMAIL AUTO_UFW_ENABLE AUTO_UFW_ALLOW
printf 'AUTO_LOGIN_UMASK=027\nAUTO_UMASK_UNITS=demo.service\n' > settings
parse_args --assess --config settings
config_valid
[[ $ASSESS_ONLY == true && "$AUTO_LOGIN_UMASK" == 027 && "${AUTO_UMASK_UNITS_LIST[0]}" == demo.service ]]
reload_governance_state
reject octal_umask_is_restrictive_enough 070
echo 'UMASK 027' > login.defs
echo '# managed-mask=027' > hook
reject interactive_umask_shell_hook_present
write_umask_hook 027 > hook
interactive_umask_shell_hook_present
[[ $(dash -c 'umask 077; . ./hook; umask') == 0077 ]]
[[ $(dash -c 'umask 022; . ./hook; umask') == 0027 ]]
systemctl(){ [[ "$*" == 'show -p UMask --value demo.service' ]] && echo 0070; }
assess_umask
[[ ${ASSESS_RESULTS[LOGIN_UMASK]} == PASS:* && ${ASSESS_RESULTS[SERVICE_UMASK]} == FAIL:* ]]

# An exception for logins must not suppress a service finding.
EMBEDDED_EXCEPTION_MODE[UMASK-001]=warn
EMBEDDED_EXCEPTION_UNTIL[UMASK-001]=$(date -u +%F)
load_embedded_exception_definitions
check_read_only LOGIN_UMASK
reject check_read_only SERVICE_UMASK
reject is_section_skipped login_umask
record_check LOGIN_UMASK FAIL test
[[ ${ASSESS_RESULTS[LOGIN_UMASK]} == WARN:* ]]
EMBEDDED_EXCEPTION_UNTIL[UMASK-001]=2000-01-01
load_embedded_exception_definitions >/dev/null
reject check_read_only LOGIN_UMASK
record_check LOGIN_UMASK FAIL test
[[ ${ASSESS_RESULTS[LOGIN_UMASK]} == FAIL:* ]]

mkdir -p fixture/etc
touch fixture/etc/login.defs
auditctl(){ cat rules; }
printf '%s\n' '-w fixture/etc/login.defs -k identity' '-k perm_mod' '-F key=time_change' '-k identity_host' > rules
reject audit_rules_verified
echo '-k module_load' >> rules
audit_rules_verified

: > db
reject aide_baseline_exists db
printf '%s\n' @@begin_db '@@db_spec name' /example @@end_db > db
aide_baseline_exists db
gzip -c db > db.gz
aide_baseline_exists db.gz
truncate -s -4 db.gz
reject aide_baseline_exists db.gz
echo 'PASS assessment policy, dash umask, expiring exceptions, audit coverage and AIDE fixtures'
