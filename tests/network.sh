#!/usr/bin/env bash
# shellcheck disable=SC1090,SC2034,SC2317,SC2329
# Unit tests load function definitions only. No package, network or system changes.
set -euo pipefail
script="${1:-$(cd "$(dirname "$0")"/.. && pwd)/Linux-server-security_script.sh}"
source <(awk '
    /^(mktemp_tracked|validate_(email|port)|get_ssh_port|get_listening_ports|ufw_[a-z_]+|apply_ufw_plan|configure_(ufw|fail2ban|unattended_upgrades|sysctl)|assess_network_services|assess_apt_upgrades|assess_fail2ban_ssh|fail2ban_port_matches|is_fail2ban_jail_enabled|get_apt_conf_value|unattended_upgrades_policy_diff|install_policy_file|get_effective_sysctl_config|sysctl_value_matches_policy|load_sysctl_policy|apply_sysctl_changes)\(\)[[:space:]]*\{/ {emit=1}
    emit {print}
    /^}/ || /^[a-zA-Z0-9_]+\(\)[[:space:]]*\{.*}$/ {emit=0}
' "$script")
PRIVATE_TMP=$(mktemp -d)
trap 'rm -rf -- "$PRIVATE_TMP"' EXIT
SYSCTL_CONFIG_FILE="$PRIVATE_TMP/kernel.conf"
LOG="$PRIVATE_TMP/commands"
: > "$LOG"
AUTO_MODE=true DRY_RUN=false HOST_HAS_DOCKER=false HOST_HAS_PODMAN=false
AUTO_UFW_ENABLE=false AUTO_UFW_ALLOW='' AUTO_SSH_PORT='' AUTO_ADMIN_EMAIL=''
SSH_CONNECTION=''
ui(){ echo "$2"; }
error(){ :; }
info(){ :; }
warn(){ :; }
success(){ :; }
mark_section_executed(){ :; }
section_done(){ :; }
check_read_only(){ return 1; }
is_section_skipped(){ return 1; }
host_has_container_networks(){ return 1; }
is_package_installed(){ return 0; }
ensure_packages_installed(){ if $DRY_RUN; then return 0; fi; echo "install $*" >> "$LOG"; }
ask_yes_no(){ [[ "$2" == y ]]; }
backup_service(){ echo "service $*" >> "$LOG"; }
backup_file(){ echo "backup $*" >> "$LOG"; }
access_guard_start(){ echo "guard $1" >> "$LOG"; }
access_guard_confirm(){ echo confirm >> "$LOG"; }
access_guard_rollback(){ echo restore >> "$LOG"; }
txlog(){ echo "log $*" >> "$LOG"; }
run_cmd(){ if $DRY_RUN; then return 0; fi; echo "$*" >> "$LOG"; shift; "$@"; }
install_managed_file(){ cp -- "$2" "$PRIVATE_TMP/${1##*/}"; }
get_effective_sshd_config(){ echo 2222; }
record_check(){ printf '%s %s\n' "$1" "$2" >> "$PRIVATE_TMP/checks"; }
ss(){
    if [[ "$1" == -ltnp ]]; then
        echo 'LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:(("sshd",pid=100,fd=1))'
        echo 'LISTEN 0 128 [::]:443 [::]:* users:(("caddy",pid=200,fd=2))'
        echo 'LISTEN 0 128 [::1]:5432 [::]:*'
    else
        echo 'UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*'
    fi
}
[[ "$(get_listening_ports)" == $'2222,tcp,sshd\n443,tcp,caddy' ]]
systemctl(){ return 1; }
STATUS=inactive POLICY=deny
RULES="Added user rules (see 'ufw status' for running firewall):"$'\n(None)'
ufw(){
    case "$*" in
        status) echo "Status: $STATUS" ;;
        'status verbose') printf 'Status: %s\nDefault: %s (incoming), allow (outgoing)\n' "$STATUS" "$POLICY" ;;
        'show added') echo "$RULES" ;;
        '--force enable') STATUS=active ;;
        *) echo "ufw $*" >> "$LOG" ;;
    esac
}
configure_ufw
AUTO_UFW_ENABLE=true
SSH_CONNECTION='192.0.2.1 23456 192.0.2.2 2222'
configure_ufw
SSH_CONNECTION=''
ufw_session_is_remote(){ return 1; }
# A second service was not reviewed. Never silently cut it off.
if configure_ufw; then exit 1; fi
AUTO_UFW_ALLOW=443/tcp AUTO_SSH_PORT=22
if configure_ufw; then exit 1; fi
AUTO_SSH_PORT=2222
( RULES='ufw allow in on wg0 to any port 2222 proto tcp'; configure_ufw )
( STATUS=active; configure_ufw )
( AUTO_MODE=false; configure_ufw )
( HOST_HAS_DOCKER=true; configure_ufw )
( systemctl(){ return 0; }; configure_ufw )
( ss(){ return 1; }; if configure_ufw; then exit 1; fi )
( DRY_RUN=true; configure_ufw )
[[ ! -s "$LOG" ]]
( AUTO_MODE=false; ask_yes_no(){ return 0; }; apply_ufw_plan(){ return 1; }; if configure_ufw; then exit 1; fi )
grep -qx restore "$LOG"
: > "$LOG"
configure_ufw
grep -q 'ufw allow 2222/tcp' "$LOG"
grep -q 'ufw allow 443/tcp' "$LOG"
grep -qx 'log UFW_ACTIVATED ufw' "$LOG"
if grep -q '5432' "$LOG"; then exit 1; fi
( STATUS=inactive; AUTO_MODE=false; ask_yes_no(){ return 0; }; configure_ufw )
grep -qx 'guard ufw' "$LOG"
grep -qx 'confirm' "$LOG"

APT_RESULT=success TIMER_RESULT=success LAST_TRIGGER=$(date -u '+%a %F %T UTC')
systemctl(){
    case "$*" in
        'show -p Result --value apt-daily-upgrade.service') echo "$APT_RESULT" ;;
        'show -p Result --value apt-daily-upgrade.timer') echo "$TIMER_RESULT" ;;
        'show -p LastTriggerUSec --value apt-daily-upgrade.timer') echo "$LAST_TRIGGER" ;;
        *) return 0 ;;
    esac
}
JAIL=false ACTIONS=nftables-multiport PORTS=2222 PROTO=tcp KIND=''
getent(){ [[ "$*" == "services ssh/tcp" ]] && echo 'ssh 22/tcp'; }
fail2ban-client(){
    case "$1" in
        status) "$JAIL" ;;
        get)
            case "$*" in
                'get sshd actions') printf 'The jail sshd has the following actions:\n%s\n' "$ACTIONS" ;;
                'get sshd action '*" port") [[ -n "$PORTS" ]] && echo "$PORTS" ;;
                'get sshd action '*" protocol") [[ -n "$PROTO" ]] && echo "$PROTO" ;;
                'get sshd action '*" type") [[ -n "$KIND" ]] && echo "$KIND" ;;
                *) return 1 ;;
            esac ;;
        reload) JAIL=true ;;
        -t) return 0 ;;
        *) return 1 ;;
    esac
}
UPGRADES=0
apt-config(){
    echo 'APT::Periodic::Update-Package-Lists "1";'
    printf 'APT::Periodic::Unattended-Upgrade "%s";\n' "$UPGRADES"
}
POLICY=allow
assess_network_services
grep -qx 'UFW_ACTIVE FAIL' "$PRIVATE_TMP/checks"
grep -qx 'FAIL2BAN FAIL' "$PRIVATE_TMP/checks"
grep -qx 'UNATTENDED_UPGRADES FAIL' "$PRIVATE_TMP/checks"
configure_fail2ban
grep -qx 'port = 2222' "$PRIVATE_TMP/99-security-script.local"
if grep -q 'ignoreip' "$PRIVATE_TMP/99-security-script.local"; then exit 1; fi
if configure_unattended_upgrades; then exit 1; fi
if grep -q 'Automatic-Reboot' "$PRIVATE_TMP/99security-script"; then exit 1; fi
[[ "$(get_apt_conf_value "$PRIVATE_TMP/99security-script" 'APT::Periodic::Enable')" == 1 ]]
UPGRADES=1 POLICY=deny
assess_network_services
grep -qx 'UFW_ACTIVE PASS' "$PRIVATE_TMP/checks"
grep -qx 'FAIL2BAN PASS' "$PRIVATE_TMP/checks"
grep -qx 'UNATTENDED_UPGRADES PASS' "$PRIVATE_TMP/checks"
( systemctl(){ [[ "$*" != *apt-daily-upgrade.timer* ]]; }
  [[ "$(unattended_upgrades_policy_diff)" == apt-daily-upgrade.timer ]] )
( HOST_HAS_PODMAN=true; assess_network_services )
grep -qx 'UFW_ACTIVE WARN' "$PRIVATE_TMP/checks"

expect_assessment(){
    : > "$PRIVATE_TMP/checks"
    "$1"
    [[ "$(cat "$PRIVATE_TMP/checks")" == "$2 $3" ]]
}
( PORTS='ssh, 12222'; expect_assessment assess_fail2ban_ssh FAIL2BAN FAIL )
( PORTS=ssh; AUTO_SSH_PORT=22; get_effective_sshd_config(){ echo 22; }
  expect_assessment assess_fail2ban_ssh FAIL2BAN PASS )
( ACTIONS='sendmail-whois, nftables'; PORTS='ssh,2200:2250'; expect_assessment assess_fail2ban_ssh FAIL2BAN PASS )
( ACTIONS=iptables-allports PORTS=ssh; expect_assessment assess_fail2ban_ssh FAIL2BAN PASS )
( ACTIONS=nftables KIND=allports PORTS=''; expect_assessment assess_fail2ban_ssh FAIL2BAN PASS )
( ACTIONS=iptables-multiport PROTO=udp; expect_assessment assess_fail2ban_ssh FAIL2BAN FAIL )
( PROTO=''; expect_assessment assess_fail2ban_ssh FAIL2BAN WARN )
( PORTS=''; expect_assessment assess_fail2ban_ssh FAIL2BAN WARN )
( PORTS=unresolved; expect_assessment assess_fail2ban_ssh FAIL2BAN WARN )
( ACTIONS='sendmail-whois, custom'; expect_assessment assess_fail2ban_ssh FAIL2BAN WARN )
( APT_RESULT=exit-code; expect_assessment assess_apt_upgrades UNATTENDED_UPGRADES FAIL )
( TIMER_RESULT=resources; expect_assessment assess_apt_upgrades UNATTENDED_UPGRADES FAIL )
( LAST_TRIGGER=n/a; expect_assessment assess_apt_upgrades UNATTENDED_UPGRADES WARN )
( LAST_TRIGGER=$(date -u -d '3 days ago' +%s000000); expect_assessment assess_apt_upgrades UNATTENDED_UPGRADES WARN )
( LAST_TRIGGER=$(date -u +%s000000); expect_assessment assess_apt_upgrades UNATTENDED_UPGRADES PASS )
( APT_RESULT=''; expect_assessment assess_apt_upgrades UNATTENDED_UPGRADES WARN )

echo 'fs.suid_dumpable=0' > "$SYSCTL_CONFIG_FILE"
DMESG=0
sysctl(){
    if [[ "$1" == -w ]]; then
        [[ "$2" == kernel.dmesg_restrict=1 ]] || return 1
        DMESG=1
        return 0
    fi
    [[ "$1" == -n ]] || return 1
    case "$2" in
        kernel.yama.ptrace_scope|*.rp_filter) echo 2 ;;
        kernel.dmesg_restrict) echo "$DMESG" ;;
        *) echo "${SYSCTL_POLICY[$2]}" ;;
    esac
}
sysctl_value_matches_policy kernel.yama.ptrace_scope 1 3
sysctl_value_matches_policy net.ipv6.conf.default.accept_source_route -1 -2
if sysctl_value_matches_policy net.ipv6.conf.default.accept_source_route -1 0; then exit 1; fi
configure_sysctl
[[ "$(<"$SYSCTL_CONFIG_FILE")" == $'fs.suid_dumpable=0\nkernel.dmesg_restrict=1' ]]
grep -qx 'log SYSCTL kernel.dmesg_restrict=0' "$LOG"
configure_sysctl
[[ "$(grep -c '^log SYSCTL ' "$LOG")" == 1 ]]
echo 'PASS network planning, timer and jail assessment, targeted sysctl changes'
