#!/usr/bin/env bash
# shellcheck disable=SC1090,SC2034,SC2317,SC2329
# Never load main or access real services, packages, files or host journals.
set -uo pipefail
script="$(cd "$(dirname "$0")"/.. && pwd)/Linux-server-security_script.sh"
if grep -qx 'main' "$script" || ! grep -q '^begin_transaction()' "$script"; then
    echo "Expected a sourceable script with transaction support." >&2
    exit 1
fi
source <(sed '/^readonly \(TRANSACTION_LOG\|SCRIPT_LOG_FILE\|BASELINE_SNAPSHOT\)=/d' "$script")
set -e
if [[ -z "${PRIVATE_TMP:-}" ]]; then
    PRIVATE_TMP=$(mktemp -d)
    trap cleanup_tmpfiles EXIT
fi
tx_root(){ echo "$PRIVATE_TMP/runs"; }
TRANSACTION_LOG="$PRIVATE_TMP/events"
SCRIPT_LOG_FILE="$PRIVATE_TMP/log"
BASELINE_SNAPSHOT="$PRIVATE_TMP/baseline"
write_rollback_action_report(){ :; }
is_package_installed(){ [[ "$1" == sample ]]; }
apt-get(){ echo "$*" >> "$PRIVATE_TMP/unexpected"; return 1; }
ufw(){
    case "$*" in
        status) echo "Status: $mock_ufw" ;;
        '--force disable') mock_ufw=inactive ;;
        *) echo "$*" >> "$PRIVATE_TMP/unexpected"; return 1 ;;
    esac
}
systemctl(){
    case "$1" in
        show) printf 'LoadState=loaded\nActiveState=%s\nUnitFileState=%s\n' "$mock_active" "$mock_enabled" ;;
        stop) ! $mock_stop_fails || return 1; mock_active=inactive ;;
        disable) mock_enabled=disabled ;;
        enable) mock_enabled=enabled ;;
        *) echo "$*" >> "$PRIVATE_TMP/unexpected"; return 1 ;;
    esac
}
sysctl(){
    case "$1" in
        -n) echo "$runtime" ;;
        -w) runtime="${2#*=}" ;;
        *) echo "$*" >> "$PRIVATE_TMP/unexpected"; return 1 ;;
    esac
}
expect_error(){
    if "$@" > "$PRIVATE_TMP/out" 2>&1; then echo "Unexpected success: $*" >&2; exit 1; fi
}
UI_LANG=en
AUTO_MODE=true
old="$PRIVATE_TMP/old file"
added="$PRIVATE_TMP/new"
unrelated="$PRIVATE_TMP/other"
echo original > "$old"
chmod 640 "$old"
echo keep > "$unrelated"
echo stale > "$unrelated.security_script_backup"

ROLLBACK_MODE=true
expect_error run_full_rollback
ROLLBACK_MODE=false
begin_transaction
first_id="${TX_DIR##*/}"
func=configure_login_banners
backup_file "$old"
echo intermediate > "$old"
backup_file "$old"
echo new > "$old"
chmod 600 "$old"
func=configure_sysctl
backup_file "$added"
echo managed > "$added"
runtime=0
txlog SYSCTL example.value=0
runtime=1
mock_active=inactive
mock_stop_fails=false
mock_enabled=disabled
backup_service example
mock_active=active
mock_enabled=enabled
txlog PKG_INSTALLED sample
func=configure_ufw
mock_ufw=active
txlog UFW_ACTIVATED ufw
finish_transaction
# A second pass with nothing to do must not obscure the first rollback.
begin_transaction
backup_file "$added"
finish_transaction
ROLLBACK_MODE=true
DRY_RUN=true
run_full_rollback > "$PRIVATE_TMP/plan"
grep -qF "$first_id" "$PRIVATE_TMP/plan"
grep -qF "$added" "$PRIVATE_TMP/plan"
[[ "$(cat "$old")" == new && -e "$added" && "$mock_active" == active && "$runtime" == 1 ]]
DRY_RUN=false
echo admin-change > "$old"
expect_error run_full_rollback
[[ "$(<"$old")" == admin-change && -e "$added" && "$mock_active" == active ]]
echo new > "$old"
ROLLBACK_MODE=false
SELECTIVE_REMOVE_MODE=true
expect_error run_selective_removal banners,typo
[[ "$(<"$old")" == new ]]
run_selective_removal banners
[[ "$(<"$old")" == original && "$(stat -c '%a' "$old")" == 640 && -e "$added" ]]
SELECTIVE_REMOVE_MODE=false
ROLLBACK_MODE=true
ROLLBACK_ID=../invalid
expect_error run_full_rollback
[[ "$mock_ufw" == active ]]
ROLLBACK_ID="$first_id"
mock_stop_fails=true
expect_error run_full_rollback
[[ "$mock_active" == active && "$mock_ufw" == inactive && ! -f "$TX_DIR/complete" ]]
mock_stop_fails=false
run_full_rollback
[[ "$mock_active" == inactive && "$mock_enabled" == disabled && "$runtime" == 0 ]]
[[ ! -e "$added" && "$(<"$unrelated")" == keep && ! -e "$PRIVATE_TMP/unexpected" ]]
expect_error run_full_rollback
ROLLBACK_ID=""
ROLLBACK_MODE=false
begin_transaction
func=configure_fail2ban
backup_file "$old"
echo edited > "$old"
tx_on_exit
# A replaced symlink, then a damaged backup, must both block restoration.
ROLLBACK_MODE=true
mv "$old" "$added"
ln -s "$unrelated" "$old"
expect_error run_full_rollback
[[ "$(<"$unrelated")" == keep ]]
unlink "$old"
mv "$added" "$old"
for copy in "$TX_DIR"/*.copy; do echo corrupted > "$copy"; done
expect_error run_full_rollback
[[ "$(<"$old")" == edited && ! -e "$PRIVATE_TMP/unexpected" ]]
echo "PASS transaction isolation, empty runs, dry run, conflicts, components, services and rollback"
