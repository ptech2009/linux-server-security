# Linux Server Security Script

[Deutsch](README.de.md) · [Version 3.1.0](https://github.com/ptech2009/linux-server-security/releases/tag/v3.1.0) · [Changelog](CHANGELOG.md) · [MIT license](LICENSE)

Check a Debian or Ubuntu server and review proposed changes before applying them. The Bash script covers SSH, PAM, firewall policy, automatic security updates, kernel settings, file permissions, auditd and AIDE. You can work through the recommendations or select a single section.

[SSH access](#test-ssh-access-first) · [Rollback](#undo-a-run) · [Automation](#automation) · [Commands](#command-reference) · [Migration](#upgrading-from-30x)

## Get started

Download the source archive from the release above, extract it and review `Linux-server-security_script.sh` before running it with root privileges. Open the directory containing the script. You need Bash, systemd and an administrator account with `sudo`.

1. **Check the server.** Open findings and advisories appear on screen.

   ```bash
   sudo bash Linux-server-security_script.sh --lang en --assess
   ```

2. **Preview changes.** The preview uses default answers. The interactive run may offer additional changes that require explicit consent.

   ```bash
   sudo bash Linux-server-security_script.sh --lang en --mode recommended --dry-run
   ```

3. **Review the plan and verify the result.** For remote changes, keep the current session open and make sure you have independent console access.

   ```bash
   sudo bash Linux-server-security_script.sh --lang en --mode recommended --verify
   ```

Run `sudo bash Linux-server-security_script.sh` without arguments for the menu. Choose **English** and press **Enter** to assess the server. **Expert settings → Select sections** lets you configure individual features such as UFW, public key import, Google Authenticator or msmtp.

## Test SSH access first

Generate your key **on the client** and choose a passphrase. Use a new filename or reuse an existing key. Replace `admin@server` with your account and host. Add `-p PORT` to `ssh-copy-id` and `ssh` if needed.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/server_admin
ssh-copy-id -i ~/.ssh/server_admin.pub admin@server
ssh -o ControlPath=none -o IdentitiesOnly=yes -i ~/.ssh/server_admin admin@server
```

Verify that the key works and that `sudo -v` succeeds in the new session. Copy only the `.pub` file to the server. [Ubuntu OpenSSH guide](https://ubuntu.com/server/docs/how-to/security/openssh-server/)

**For protected changes**, including SSH, PAM and interactive UFW activation, a systemd recovery timer starts a three-minute countdown.

1. Wait for the confirmation prompt. Open a **fresh** SSH connection from a second terminal as the same administrator. [`ControlPath=none`](https://man.openbsd.org/ssh_config#ControlPath) prevents reuse of an existing connection.
2. Run the exact `sudo` command ending in `guard confirm` shown by the script. The path is specific to this change.
3. Wait for confirmation in the original session. If the check times out, the timer attempts to revert the protected change. Keep the server running throughout.

The script leaves the root password unchanged. Disabling password login can affect **all SSH users** and requires separate consent. Custom MFA, `Match` rules and PAM stacks may need manual review. Optional Google 2FA requires a key, a one-time code and a PAM password for the selected administrator. Store the recovery codes securely.

## Findings and reports

Use `--details` to include passing checks and references to CIS, BSI and STIG. These mappings provide context. A full compliance assessment requires further evidence.

| Status | Meaning |
| --- | --- |
| RED | The check found a deviation. Review whether the suggested change suits this host. |
| WARN, INFO or NA | Advisory, unresolved status or an inapplicable check. |
| OK | The specific criterion was met at the time of the check. |

`SSH-001` covers root login, `SSH-002` password authentication, `SSH-009` multifactor authentication and `SSH-010` authorized keys. `NET-001` checks UFW and the inbound default, `NET-002` checks the running Fail2ban SSH jail and whether its ban actions cover the detected SSH port. `PATCH-001` checks periodic APT settings, timers and the reported service result. A timer trigger older than 48 hours raises a warning.

Use **Reports and logs → Compliance report** to refresh the live report at `/var/log/security-script/compliance_report.tsv`. Assessment-only runs and previews leave that file unchanged. PDF output requires ReportLab. Mailing a protected PDF also requires qpdf and msmtp with a root-owned `/etc/msmtprc` set to `0600`. Treat reports and backups as sensitive.

## Undo a run

Save the transaction ID shown during hardening. Backups are under `/var/lib/security-script-transactions/`. Without an ID, the script selects the latest pending run with changes.

```bash
sudo bash Linux-server-security_script.sh --lang en --rollback --dry-run
```

Replace `ID` with the full name starting with `run-` and choose what you want to undo.

| Scope | Command |
| --- | --- |
| Entire run | `sudo bash Linux-server-security_script.sh --lang en --rollback --transaction ID` |
| Selected components | `sudo bash Linux-server-security_script.sh --lang en --remove menu --transaction ID` |

Use `--remove ufw,fail2ban --dry-run` to preview those components if the journal lists them separately.

- The script compares the current state with its journal and stops on conflicting edits or damaged backups. Files shared between sections can require reverting the whole run.
- Installed packages, personal SSH keys, MFA secrets and logs are retained. Review AppArmor profile changes separately. Review manual steps in `/var/log/security-script/rollback_report.log` and run `--assess --details` again.
- `--auto --rollback` and `--auto --remove LIST` skip the ordinary confirmation prompt. Changes requiring a second SSH login still need an interactive run.

## Automation

Test on a comparable host first. `--auto` can install packages, start services and change settings. It skips interactive SSH and PAM hardening. A successful run can still leave findings for review.

Use `sudoedit /etc/linux-server-security.env` to create a file with one `KEY=value` per line. This example leaves the firewall and several host-specific settings alone.

```ini
AUTO_PROFILE=safe
AUTO_UFW_ENABLE=false
AUTO_SKIP_SECTIONS=ufw,modules,fstab,apparmor,clamav,sysctl,coredumps
```

```bash
sudo chown root:root /etc/linux-server-security.env
sudo chmod 600 /etc/linux-server-security.env
sudo bash Linux-server-security_script.sh --lang en --auto --config /etc/linux-server-security.env --dry-run
```

After reviewing the preview, apply the changes.

```bash
sudo bash Linux-server-security_script.sh --lang en --auto --config /etc/linux-server-security.env --verify
```

Use an absolute path. Without `--config`, unattended mode looks for `./security_config.env` in the working directory. Configuration files must be regular files owned by root, with no group or world write access. Symlinks and unknown keys are rejected.

| Setting | Behavior |
| --- | --- |
| `AUTO_PROFILE` | Profile selection. `--profile` takes precedence. |
| `AUTO_SKIP_SECTIONS` | Skips changes to the named sections. Their findings remain visible. |
| `AUTO_SSH_PORT` | Must match the detected SSH port. Leaves the daemon port unchanged. |
| `AUTO_UFW_ENABLE` | Only `true` permits unattended initial activation on a detected local run. |
| `AUTO_UFW_ALLOW` | Additional listening ports such as `80/tcp,443/tcp`. These and the SSH port are allowed from all sources. |
| `AUTO_LOGIN_UMASK` | Defaults to `027`. Preserves stricter permissions. |
| `AUTO_UMASK_UNITS` | Optional list such as `my-app.service`. Sets [`UMask=`](https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html#UMask=) only on named units. Applies on their next start. |
| `AUTO_ADMIN_EMAIL` | Notification address when configuring unattended-upgrades. |
| `AUTO_APPARMOR_ENFORCE` | `true` permits switching profiles to enforce mode. Check application compatibility first. |
| `AUTO_PROVE_IDEMPOTENCE` | `false` skips the additional report on reassessed sections. |

UFW stays unchanged when the script detects existing rules or container networks. Unattended activation stops if the allowlist omits an additional listening port. [Review published Docker ports separately](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw). Fail2ban gains no automatic subnet exemptions. Existing automatic update reboot settings are preserved.

Use these names in a single comma-separated `AUTO_SKIP_SECTIONS` line.

```text
ssh_key,upgrades,msmtp,ssh_hardening,2fa,fail2ban,sshguard,ufw,journald,
clamav,sysctl,sudoers,login_umask,suid_sgid,auditd,aide,apparmor,fstab,
modules,coredumps,pam,banners
```

## Command reference

| Option | Action |
| --- | --- |
| `--assess` or `--mode assessment` | Assess only, optionally with `--config FILE` to check the same policy used in unattended runs |
| `--mode recommended` | Review suggested changes for open findings |
| `--mode selective` | Choose sections interactively |
| `--auto` or `--mode automatic` | Run unattended, optionally with `--config FILE` |
| `--rollback` or `--mode rollback` | Undo one run |
| `--remove [LIST]` | Undo selected components. Omit the list to open the selection menu. |
| `--transaction ID` | Select a run for `--rollback` or `--remove` |
| `--profile NAME` | Choose a hardening profile |
| `--dry-run` | Preview changes or rollback |
| `--verify` | Return exit code 2 for remaining red findings |
| `--details` | Include all checks and references |
| `--no-idempotence-check` | Skip the additional reassessment report |
| `--lang de` or `--lang en` | Set the menu language |
| `--help` or `-h` | Show help |

`server` is the default profile. `safe` skips auditd and AIDE among other features. `container-host` skips ClamAV and AIDE. `strict` and `nextcloud-host` allow longer AIDE initialization. Profiles apply in addition to the selected mode's restrictions.

**Exit codes** are `0` for a completed run, `1` for errors and `2` for red findings during assessment or verification. Review advisories even on exit code 0.

## Per-check exceptions

Use the IDs from `--assess --details`. In your managed copy of the script, add entries after the three `EMBEDDED_EXCEPTION_*` array declarations. For example, a centrally managed firewall can be marked for assessment only.

```bash
EMBEDDED_EXCEPTION_MODE[NET-001]="assessment-only"
EMBEDDED_EXCEPTION_REASON[NET-001]="Centrally managed firewall"
EMBEDDED_EXCEPTION_UNTIL[NET-001]="2027-03-31"
```

`assessment-only` keeps the finding, `warn` downgrades a red result to a warning, and `disable` marks the check as exempt. All three prevent the associated automatic correction. The optional expiry date includes the specified UTC day. Invalid or expired dates invalidate the exception. Omitting the date leaves it in effect indefinitely.

## Upgrading from 3.0.x

- New logs and reports go to `/var/log/security-script/`. Older reports stay in place. Adjust external log readers accordingly.
- Legacy `.security_script_backup` files have no 3.1.0 transaction journal. Keep them separately and review existing changes before upgrading.
- Remove `AUTO_ALLOW_USERS`, `AUTO_SSH_CRYPTO_POLICY` and `AUTO_SMTP_*` from old configurations. Review existing SSH rules and old Fail2ban exemptions manually.
- Check for previous global `DefaultUMask` entries. Version 3.1.0 uses per-service `UMask=` drop-ins for selected units. Test applications that share files through groups.
- Update instructions or scripts that rely on old menu numbers. Transfer any needed embedded exceptions when replacing the script.

Paul Schumacher · [GitHub](https://github.com/ptech2009/linux-server-security) · [Codeberg](https://codeberg.org/Ptech09/linux-server-security)
