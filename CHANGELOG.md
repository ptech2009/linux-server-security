# 🛠️ Changelog – Linux Server Security Script

Dieses Dokument enthält alle wesentlichen Neuerungen, Features und Bugfixes des Projekts.

---

## v3.1.0 - 2026-12-29

### Deutsch

- **SSH-Zugang schützen.** Für SSH-, PAM- und interaktive Firewall-Änderungen bestätigst du eine neue SSH-Anmeldung mit `sudo`. Ohne Bestätigung versucht ein unabhängiger Timer nach drei Minuten, den vorherigen Zustand wiederherzustellen. Die Automatik lässt SSH, PAM und das Root-Passwort unverändert.
- **Erst prüfen, dann entscheiden.** Das neue Startmenü führt zu Prüfung, Empfehlungen und Rücknahme. `--mode selective` öffnet die Abschnittsauswahl. `--details` zeigt alle Prüfergebnisse. Die Vorschau lässt bestehende Berichte unberührt.
- **Änderungen gezielt zurücknehmen.** Jeder Änderungslauf erhält eine eigene ID. Die Rücknahme prüft den Vorzustand und spätere Änderungen. Pakete, persönliche Schlüssel und MFA-Geheimnisse bleiben erhalten.
- **Firewall und Dienste.** UFW zeigt die betroffenen Ports vor der Aktivierung. Eine automatische Erstaktivierung erfordert eine ausdrückliche lokale Konfiguration. Fail2ban erhält eine separate Jail-Datei. Bestehende Regeln und Ausnahmen bleiben erhalten.
- **Genauer prüfen.** Die Prüfungen berücksichtigen wirksame SSH-Anmeldeverfahren, Fail2ban-Sperraktionen, APT-Timer, PAM-Einbindung, geladene Audit-Regeln und die AIDE-Datenbank. Strengere Kernelparameter und Dateirechte bleiben erhalten.
- **Automatisierung und Berichte.** Ungültige Eingaben brechen ab. Prüfungen und `--verify` liefern bei offenen roten Befunden Exitcode 2, Ausführungsfehler liefern 1. Ausnahmen können ablaufen. Berichte liegen in einem privaten Verzeichnis. PDF-Passwörter erscheinen nicht in der qpdf-Befehlszeile.

**Umstieg von 3.0.x** · Prüfe ältere Konfigurationsschlüssel und Sicherungen vor dem ersten Lauf. Nur neue Transaktionen lassen sich mit 3.1.0 zurücknehmen. [Anleitung auf Deutsch](https://github.com/ptech2009/linux-server-security/blob/v3.1.0/README.de.md)

### English

- **Protect remote access.** Confirm SSH, PAM and interactive firewall changes from a fresh SSH login using `sudo`. Without confirmation, an independent timer attempts recovery after three minutes. Unattended runs leave SSH, PAM and the root password unchanged.
- **Review before applying.** The new menu offers assessment, guided changes and rollback. Use `--mode selective` to choose sections and `--details` to see all checks. Previews preserve existing reports.
- **Undo individual changes.** Each change run has its own ID. Rollback validates saved state and checks for later edits. Packages, personal keys and MFA secrets are retained.
- **Firewall and services.** Preview ports before enabling UFW. Unattended first activation requires explicit local configuration. Fail2ban uses a separate jail file and preserves existing rules and exceptions.
- **More accurate checks.** Inspect effective SSH methods, Fail2ban ban actions, APT timers, PAM integration, live audit rules and the AIDE database. Preserve stricter kernel settings and file creation masks.
- **Automation and reports.** Reject invalid input. Assessments and `--verify` return 2 for remaining red findings and 1 for execution errors. Exceptions can expire. Reports are private and PDF passwords stay out of qpdf command arguments.

**Upgrading from 3.0.x** · Review legacy settings and backups before applying changes. Only new transactions support rollback in 3.1.0. [English guide](https://github.com/ptech2009/linux-server-security/blob/v3.1.0/README.md)

## v3.0.10 - 2026-12-26

### English

- Preview selective removal and rollback in dry runs. Guard SSH, PAM and service changes and retain an existing `PermitRootLogin no`.
- Distinguish active and inactive UFW states. Verify the SSH port before enabling the firewall and report failed listening port scans.
- Clean up temporary PDF and password files in a private directory. Accept `--mode assessment` and `--mode recommended`.

### Deutsch

- Der Probelauf zeigt Entfernung und Rollback vorab an. SSH-, PAM- und Dienständerungen sind abgesichert. Ein bestehendes `PermitRootLogin no` bleibt erhalten.
- UFW erkennt den inaktiven Zustand korrekt. Das Skript prüft den SSH-Port vor dem Aktivieren und meldet fehlgeschlagene Portabfragen.
- Temporäre PDF- und Passwortdateien werden zentral entfernt. Die dokumentierten Aufrufe für Prüfung und empfohlene Härtung funktionieren.

## Version 3.0.9 - 2026-05-24

### English
- Synchronized README, CHANGELOG and script version metadata.

### Deutsch
- README, CHANGELOG und Script-Versionsmetadaten synchronisiert.

---

## 📦 Version 1.7.2 – April 2025

### ✨ English
#### Bugfixes
- Fixed a critical logic error in the **unattended-upgrades** configuration function:
  - Corrected handling of parameter and origin matching.
  - Fixed incorrect mail address assignment for reporting.
  - Ensured reliable activation of security and update repositories.

#### New Features
- Modular refactoring for better structure and maintainability.
- `SCRIPT_DEBUG=true` enables detailed debug logging.
- Color-coded output: `info`, `warn`, `error`, `success`, `debug`.
- Automatic detection of SSH service (`ssh` or `sshd`).
- Improved SSH key detection (Ed25519 support).
- Input validation for email addresses, port numbers and boolean inputs.
- Only one `apt update` per run to avoid redundancy.
- Interactive `msmtp` setup (user-wide or system-wide).
- `mailutils` now optional; test email is timeout-protected.
- New functions for inspecting unattended-upgrades:
  - `is_pattern_active`, `is_uu_param_true`.
- **ClamAV Antivirus Integration**:
  - Installs `clamav` and `clamav-daemon`.
  - Supports manual or quiet-mode `freshclam` update.
  - Configures `clamav-freshclam` service for auto updates.
  - Verifies signature files and optionally starts/enables `clamav-daemon`.

#### Security & Reliability
- Improved config file backup and restore logic.
- Secure passphrase input with confirmation.
- Enhanced `sshd_config` hardening:
  - `AllowUsers`, `PermitRootLogin`, `PasswordAuthentication`.
- All changes are logged to `/var/log/security_script_changes.log`.

#### Logic & Structure
- Uses associative arrays for port handling (e.g., UFW).
- SSH audit via `sshd -T -C`.
- Logs file creation/modification steps.

---

### 🇩🇪 Deutsch
#### Bugfixes
- Kritischer Logikfehler in der **unattended-upgrades**-Funktion behoben:
  - Korrekte Behandlung von Parametern und Ursprungsmustern.
  - Fehlerhafte Zuordnung der E-Mail-Adresse für Reports korrigiert.
  - Zuverlässige Aktivierung von Security- und Update-Repositories sichergestellt.

#### Neue Features
- Refaktorisierung in modulare Struktur (bessere Wartbarkeit).
- `SCRIPT_DEBUG=true` für erweitertes Logging.
- Farbcodierte Ausgabe: `info`, `warn`, `error`, `success`, `debug`.
- Automatische Erkennung des SSH-Dienstes (`ssh` oder `sshd`).
- Verbesserte SSH-Schlüsselerkennung (Ed25519).
- Validierung für E-Mail-Adressen, Ports und Boolesche Werte.
- Nur ein `apt update` pro Lauf (keine Duplikate mehr).
- Interaktives `msmtp`-Setup (benutzer- oder systemweit).
- `mailutils` ist optional, Testmail mit Timeout-Schutz.
- Neue Funktionen zur Analyse von unattended-upgrades:
  - `is_pattern_active`, `is_uu_param_true`.
- **ClamAV-Antivirus-Integration**:
  - Installation von `clamav` und `clamav-daemon`.
  - Initiales Update via `freshclam` (leise oder manuell).
  - Konfiguration des `clamav-freshclam`-Dienstes.
  - Prüfung der Signaturdateien, optionales Starten/Aktivieren von `clamav-daemon`.

#### Sicherheit & Zuverlässigkeit
- Verbesserte Backup-/Restore-Logik für Konfigdateien.
- Sichere Passphrase-Eingabe mit Bestätigung.
- Verbesserte `sshd_config`-Härtung:
  - `AllowUsers`, `PermitRootLogin`, `PasswordAuthentication`.
- Alle Änderungen werden in `/var/log/security_script_changes.log` protokolliert.

#### Struktur & Logik
- Nutzung von assoziativen Arrays (z. B. für UFW-Ports).
- SSH-Analyse via `sshd -T -C`.
- Logging beim Erstellen/Ändern von Konfigurationsdateien.
