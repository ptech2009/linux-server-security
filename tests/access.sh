#!/usr/bin/env bash
# shellcheck disable=SC1090,SC2034,SC2317,SC2329
# Only load definitions. All changes below are in PRIVATE_TMP.
set -uo pipefail
script="${1:-$(cd "$(dirname "$0")"/.. && pwd)/Linux-server-security_script.sh}"
grep -q '^if .*BASH_SOURCE' "$script" || { echo 'Expected a sourceable script.' >&2; exit 1; }
source "$script" || exit 1
set -e
ui(){ printf '%s\n' "$1"; }
check_read_only(){ return 1; }
sshd(){
    cat <<'CONFIG'
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
pubkeyauthentication yes
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authenticationmethods publickey,keyboard-interactive:pam publickey
kexalgorithms mlkem768x25519-sha256,curve25519-sha256
ciphers aes256-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com,hmac-sha1
CONFIG
}
[[ $(get_effective_sshd_config ChallengeResponseAuthentication) == no ]]
[[ $(get_effective_sshd_config AuthenticationMethods) == 'publickey,keyboard-interactive:pam publickey' ]]
if ssh_requires_key_and_pam 'publickey,keyboard-interactive:pam publickey'; then exit 1; fi
if ssh_password_paths_safe no yes any; then exit 1; fi
if ssh_password_paths_safe yes no any; then exit 1; fi
ssh_password_paths_safe no no any
ssh_password_paths_safe no yes 'publickey,keyboard-interactive:pam'
declare -A ssh_plan=()
ssh_restrict_algorithms
[[ "${#ssh_plan[@]}" == 1 && "${ssh_plan[MACs]}" == hmac-sha2-256-etm@openssh.com ]]
ssh_edit_managed_dropin "$PRIVATE_TMP/absent" "$PRIVATE_TMP/plan"
if grep -E 'Authentication|PermitRootLogin|KexAlgorithms|sha1' "$PRIVATE_TMP/plan"; then exit 1; fi
# Public key file alone, incorrect directory modes and malformed keys must fail.
SUDO_USER=$(id -un)
resolve_user_home_dir(){ echo "$PRIVATE_TMP"; }
mkdir -m 700 "$PRIVATE_TMP/.ssh"
ssh-keygen -q -t ed25519 -N '' -f "$PRIVATE_TMP/.ssh/demo"
if ssh_admin_key_present; then exit 1; fi
echo 'ssh-ed25519 invalid' > "$PRIVATE_TMP/.ssh/authorized_keys"
if ssh_admin_key_present; then exit 1; fi
cp "$PRIVATE_TMP/.ssh/demo.pub" "$PRIVATE_TMP/.ssh/authorized_keys"
chmod 600 "$PRIVATE_TMP/.ssh/authorized_keys"
ssh_admin_key_present
chmod 666 "$PRIVATE_TMP/.ssh/authorized_keys"
if ssh_admin_key_present; then exit 1; fi
AUTO_MODE=true
if access_admin_ready >/dev/null; then exit 1; fi
AUTO_MODE=false
# Never weaken stronger or permanent lockouts.
printf 'deny = 2\nunlock_time = 0\n' > "$PRIVATE_TMP/limits"
pam_tighten_setting "$PRIVATE_TMP/limits" deny 5
pam_tighten_setting "$PRIVATE_TMP/limits" unlock_time 900
[[ $(pam_setting "$PRIVATE_TMP/limits" deny) == 2 ]]
[[ $(pam_setting "$PRIVATE_TMP/limits" unlock_time) == 0 ]]
# Exercise the independent recovery program on a mock PAM snapshot.
state="$PRIVATE_TMP/recovery/check.test"
mkdir -p "$state/snapshot$PRIVATE_TMP"
access_guard_write_helper | sed 's/^[[:space:]]*logger -t.*/        :/' > "$state/guard"
bash -n "$state/guard"
echo pam > "$state/kind"
echo admin > "$state/admin"
printf '%s\n' "$PRIVATE_TMP/old" "$PRIVATE_TMP/new" > "$state/files"
echo old > "$state/snapshot$PRIVATE_TMP/old"
echo changed > "$PRIVATE_TMP/old"
touch "$PRIVATE_TMP/new"
if /bin/bash "$state/guard" confirm; then exit 1; fi
/bin/bash "$state/guard" rollback
[[ "$(<"$PRIVATE_TMP/old")" == old && ! -e "$PRIVATE_TMP/new" && ! -e "$state" ]]
echo "PASS SSH policy, keys, stronger PAM settings and independent rollback"
