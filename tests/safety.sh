#!/usr/bin/env bash
# shellcheck disable=SC1090,SC2034,SC2317,SC2329
set -uo pipefail
script="$(cd "$(dirname "$0")"/.. && pwd)/Linux-server-security_script.sh"
# Load definitions, no privilege check or main program.
source <(sed 's/^readonly TRANSACTION_LOG=.*/TRANSACTION_LOG=""/; /^parse_args "\$@"/d; /^\[\[ \$EUID/d; /^main$/d' "$script")
set -e
parse_args --mode assessment
$ASSESS_ONLY
ASSESS_ONLY=false
parse_args --dry-run --remove ufw
$DRY_RUN
AUTO_MODE=true
ufw(){ echo "$*" >> "$PRIVATE_TMP/commands"; }
apt-get(){ echo "$*" >> "$PRIVATE_TMP/commands"; }
is_package_installed(){ return 0; }
run_selective_removal ufw >/dev/null
(
    find(){ :; }
    TRANSACTION_LOG="$PRIVATE_TMP/transactions"
    echo 'now|PKG_INSTALLED|ufw' > "$TRANSACTION_LOG"
    run_full_rollback > "$PRIVATE_TMP/preview"
    grep -q 'Would purge: ufw' "$PRIVATE_TMP/preview"
)
[[ ! -e "$PRIVATE_TMP/commands" ]]
echo '# demo' > "$PRIVATE_TMP/sshd"
normalize_sshd_include_path "$PRIVATE_TMP/sshd" || :
[[ $(<"$PRIVATE_TMP/sshd") == '# demo' ]]
SSH_CONNECTION='10.1.1.1 55555 10.1.1.2 2222'
[[ $(get_ssh_port) == 2222 ]]
SSH_CONNECTION='invalid'
if get_ssh_port; then exit 1; fi
ufw_rules[80]=1
is_ufw_allowed 80/tcp
ufw_is_active $'Status: active\nMore'
if ufw_is_active 'Status: inactive'; then exit 1; fi
ss(){
    if [[ "$1" == -ltnp ]]; then
        echo 'LISTEN 0 128 [::]:22 [::]:* users:(("sshd",pid=100,fd=1))'
    else
        echo 'UNCONN 0 0 0.0.0.0:53 0.0.0.0:*'
    fi
}
[[ $(get_listening_ports) == $'22,tcp,sshd\n53,udp,unknown' ]]
ss(){ return 2; }
if get_listening_ports; then exit 1; fi
file="$(mktemp_tracked)"
[[ "$file" == "$PRIVATE_TMP"/* ]]
qpdf(){ echo 'dummy' > "${!#}"; }
verify_protected_pdf_password "$file" test-password
cleanup_tmpfiles
[[ ! -e "$file" && ! -e "$PRIVATE_TMP" ]]
echo 'PASS dry-run rollback, SSH, UFW status, TCP/UDP scan and private file cleanup'
