# Linux Server Security Script

[English](README.md) · [Version 3.1.0](https://github.com/ptech2009/linux-server-security/releases/tag/v3.1.0) · [Änderungen](CHANGELOG.md) · [MIT-Lizenz](LICENSE)

Das Bash-Skript prüft unter anderem SSH, PAM, Firewall, Sicherheitsupdates, Kernelparameter, Dateirechte, auditd und AIDE auf Debian- und Ubuntu-Servern. Wähle einen einzelnen Bereich aus oder lass dich durch die Empfehlungen führen.

[SSH-Zugang](#ssh-zugang-zuerst-testen) · [Rücknahme](#einen-lauf-zurücknehmen) · [Automatisierung](#automatisierung) · [Befehle](#befehlsreferenz) · [Umstieg](#umstieg-von-30x)

## In drei Schritten starten

Lade den Quellcode aus dem verlinkten Release herunter, entpacke ihn und prüfe `Linux-server-security_script.sh` vor der Ausführung mit Root-Rechten. Öffne das Verzeichnis mit dem Skript. Du brauchst Bash, systemd und ein Administratorkonto mit `sudo`.

1. **Server prüfen.** Die Prüfung zeigt offene Punkte und Hinweise am Bildschirm.

   ```bash
   sudo bash Linux-server-security_script.sh --assess
   ```

2. **Änderungen vorab ansehen.** Die Vorschau folgt den Standardantworten. Zusätzliche Maßnahmen, die eine ausdrückliche Zustimmung verlangen, können beim interaktiven Lauf hinzukommen.

   ```bash
   sudo bash Linux-server-security_script.sh --mode recommended --dry-run
   ```

3. **Plan durchgehen und anschließend erneut prüfen.** Halte bei Fernwartung die aktuelle Sitzung offen und stelle vorab einen unabhängigen Konsolenzugang sicher.

   ```bash
   sudo bash Linux-server-security_script.sh --mode recommended --verify
   ```

Ohne Optionen öffnet `sudo bash Linux-server-security_script.sh` das Menü. **Enter** wählt nach der Sprache die reine Prüfung. Über **Experteneinstellungen → Abschnitte auswählen** erreichst du gezielt einzelne Funktionen, etwa UFW, Schlüsselimport, Google Authenticator oder msmtp.

## SSH-Zugang zuerst testen

Wenn du noch keinen Schlüssel hast, erzeuge ihn **auf dem Client** unter einem freien Dateinamen und schütze ihn mit einer Passphrase. Ersetze `admin@server` durch dein Konto und Ziel. Ergänze bei Bedarf `-p PORT` bei `ssh-copy-id` und `ssh`.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/server_admin
ssh-copy-id -i ~/.ssh/server_admin.pub admin@server
ssh -o ControlPath=none -o IdentitiesOnly=yes -i ~/.ssh/server_admin admin@server
```

Prüfe, dass die Anmeldung mit dem Schlüssel funktioniert und `sudo -v` in der neuen Sitzung erfolgreich ist. Nur die Datei mit der Endung `.pub` gehört auf den Server. [Anleitung von Ubuntu](https://ubuntu.com/server/docs/how-to/security/openssh-server/)

**Während einer geschützten Änderung** startet ein systemd-Timer mit drei Minuten Rückfallzeit. Das gilt etwa für SSH, PAM und die interaktive UFW-Aktivierung.

1. Warte, bis das Skript die Bestätigung anfordert. Öffne dann in einem zweiten Terminal eine **neue** SSH-Verbindung mit demselben Konto. [`ControlPath=none`](https://man.openbsd.org/ssh_config#ControlPath) verhindert, dass SSH eine ältere Verbindung wiederverwendet.
2. Führe dort genau den angezeigten `sudo`-Befehl mit `guard confirm` aus. Der Pfad ist nur für diese Änderung gültig.
3. Warte in der ersten Sitzung auf die Erfolgsmeldung. Bleibt die Bestätigung aus, versucht der Timer, die geschützte Änderung zurückzunehmen. Halte den Server bis zum Abschluss in Betrieb.

Das Skript sperrt das Root-Passwort nicht. Eine Abschaltung der SSH-Passwortanmeldung kann **alle Benutzer** betreffen und verlangt eine gesonderte Zustimmung. Individuelle MFA-, `Match`- und PAM-Konfigurationen können eine manuelle Prüfung erfordern. Die optionale Google-2FA verlangt für das ausgewählte Administratorkonto Schlüssel, Einmalcode und PAM-Passwort. Bewahre die Notfallcodes sicher auf.

## Befunde und Berichte

`--details` zeigt zusätzlich die erfolgreichen Prüfungen und Zuordnungen zu CIS, BSI und STIG. Diese Verweise helfen bei der Einordnung. Eine vollständige Prüfung nach diesen Standards erfordert weitere Nachweise.

| Anzeige | Bedeutung |
| --- | --- |
| OFFEN | Der geprüfte Zustand weicht von der Vorgabe ab. Prüfe, ob die Maßnahme zu diesem Server passt. |
| WARN, INFO oder NA | Ein Hinweis, ein ungeklärter Zustand oder eine hier nicht anwendbare Prüfung. |
| OK | Das geprüfte Kriterium ist zum Zeitpunkt des Laufs erfüllt. |

`SSH-001` betrifft den Root-Zugang, `SSH-002` die Passwortanmeldung, `SSH-009` die Mehrfaktoranmeldung und `SSH-010` autorisierte Schlüssel. `NET-001` prüft UFW einschließlich der Eingangsrichtlinie, `NET-002` das aktive SSH-Jail in Fail2ban und soweit ermittelbar die Abdeckung des SSH-Ports. `PATCH-001` prüft die periodischen APT-Einstellungen, Timer und den letzten gemeldeten Dienststatus. Nach über 48 Stunden ohne Timer-Auslösung erscheint ein Hinweis.

Unter **Berichte und Protokolle → Compliance-Report** kannst du den aktuellen Zustand neu erfassen. Der TSV-Bericht liegt unter `/var/log/security-script/compliance_report.tsv`. Die reine Prüfung und die Vorschau aktualisieren ihn nicht. Für die PDF-Ausgabe brauchst du ReportLab, für den geschützten Mailversand zusätzlich qpdf und msmtp. Die Datei `/etc/msmtprc` muss `root` gehören und den Modus `0600` haben. Behandle Berichte und Sicherungen als vertraulich.

## Einen Lauf zurücknehmen

Notiere dir nach Änderungen die angezeigte Transaktions-ID. Die Sicherungen liegen in `/var/lib/security-script-transactions/`. Ohne ID wählt das Skript den jüngsten noch offenen Lauf mit Änderungen.

```bash
sudo bash Linux-server-security_script.sh --rollback --dry-run
```

Ersetze `ID` durch den vollständigen Namen mit `run-` und wähle, welche Änderungen du zurücknehmen möchtest.

| Umfang | Befehl |
| --- | --- |
| Gesamter Lauf | `sudo bash Linux-server-security_script.sh --rollback --transaction ID` |
| Einzelne Komponenten | `sudo bash Linux-server-security_script.sh --remove menu --transaction ID` |

Mit `--remove ufw,fail2ban --dry-run` siehst du die geplante Teilrücknahme für diese Komponenten, sofern der Lauf sie separat erfasst hat.

- Das Skript vergleicht den aktuellen Zustand mit dem Journal. Bei widersprüchlichen Änderungen oder beschädigten Sicherungen bricht es ab. Gemeinsam genutzte Dateien können eine vollständige Rücknahme des Laufs erfordern.
- Installierte Pakete, persönliche SSH-Schlüssel, MFA-Geheimnisse und Protokolle bleiben erhalten. Prüfe Änderungen an AppArmor-Profilen separat. Prüfe manuelle Schritte im Bericht `/var/log/security-script/rollback_report.log` und führe anschließend `--assess --details` aus.
- `--auto --rollback` und `--auto --remove LISTE` überspringen die normale Rückfrage. Änderungen mit vorgeschriebenem zweiten SSH-Login erfordern weiterhin einen interaktiven Lauf.

## Automatisierung

Teste die Konfiguration auf einem vergleichbaren System. `--auto` kann Pakete installieren, Dienste starten und Einstellungen ändern. Die interaktive SSH- und PAM-Härtung bleibt ausgespart. Offene Befunde können deshalb auch nach einem erfolgreichen Durchlauf bestehen bleiben.

Lege mit `sudoedit /etc/linux-server-security.env` eine Datei mit je einem `SCHLÜSSEL=WERT` pro Zeile an. Dieses Beispiel lässt die Firewall und mehrere systemabhängige Bereiche unangetastet.

```ini
AUTO_PROFILE=safe
AUTO_UFW_ENABLE=false
AUTO_SKIP_SECTIONS=ufw,modules,fstab,apparmor,clamav,sysctl,coredumps
```

```bash
sudo chown root:root /etc/linux-server-security.env
sudo chmod 600 /etc/linux-server-security.env
sudo bash Linux-server-security_script.sh --auto --config /etc/linux-server-security.env --dry-run
```

Wenn die Vorschau passt, wende die Änderungen an.

```bash
sudo bash Linux-server-security_script.sh --auto --config /etc/linux-server-security.env --verify
```

Verwende einen absoluten Pfad. Ohne `--config` sucht die Automatik im Arbeitsverzeichnis nach `./security_config.env`. Die Datei muss `root` gehören und vor Schreibzugriffen anderer Benutzer geschützt sein. Symlinks und unbekannte Optionen führen zum Abbruch.

| Einstellung | Wirkung |
| --- | --- |
| `AUTO_PROFILE` | Wählt das Profil. `--profile` hat Vorrang. |
| `AUTO_SKIP_SECTIONS` | Lässt die genannten Abschnitte bei der Härtung aus. Die Prüfungen bleiben sichtbar. |
| `AUTO_SSH_PORT` | Muss mit dem ermittelten SSH-Port übereinstimmen. Ändert keinen Port. |
| `AUTO_UFW_ENABLE` | Nur `true` erlaubt eine automatische Erstaktivierung bei lokal erkanntem Start. |
| `AUTO_UFW_ALLOW` | Zusätzliche Ports mit aktiven Diensten, etwa `80/tcp,443/tcp`. Diese und der SSH-Port werden für alle Quellen freigegeben. |
| `AUTO_LOGIN_UMASK` | Standard `027`. Strengere Rechte bleiben erhalten. |
| `AUTO_UMASK_UNITS` | Optional z. B. `mein-dienst.service`. Setzt [`UMask=`](https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html#UMask=) nur für benannte Dienste. Wirksam beim nächsten Dienststart. |
| `AUTO_ADMIN_EMAIL` | Mailadresse für unattended-upgrades bei dessen Einrichtung. |
| `AUTO_APPARMOR_ENFORCE` | `true` erlaubt die Umstellung von Profilen in den Enforce-Modus. Vorher Auswirkungen auf Anwendungen prüfen. |
| `AUTO_PROVE_IDEMPOTENCE` | `false` überspringt den zusätzlichen Bericht über erneut geprüfte Abschnitte. |

UFW bleibt bei vorhandenen Regeln oder erkannten Container-Netzen unverändert. Fehlt im Automatikmodus ein zusätzlicher offener Port in der Freigabeliste, bricht die Aktivierung ab. Prüfe [veröffentlichte Docker-Ports separat](https://docs.docker.com/engine/network/packet-filtering-firewalls/#docker-and-ufw). Fail2ban erhält keine automatisch freigestellten Subnetze. Das Skript behält bestehende Neustartregeln für automatische Updates bei.

Wähle die gewünschten Namen für `AUTO_SKIP_SECTIONS` und trenne sie in einer Zeile durch Kommas.

```text
ssh_key,upgrades,msmtp,ssh_hardening,2fa,fail2ban,sshguard,ufw,journald,
clamav,sysctl,sudoers,login_umask,suid_sgid,auditd,aide,apparmor,fstab,
modules,coredumps,pam,banners
```

## Befehlsreferenz

| Option | Auswahl |
| --- | --- |
| `--assess` oder `--mode assessment` | Nur prüfen, optional mit `--config DATEI` für dieselben Vorgaben wie in der Automatik |
| `--mode recommended` | Geführte Härtung für offene Befunde |
| `--mode selective` | Abschnitte interaktiv auswählen |
| `--auto` oder `--mode automatic` | Ohne Rückfragen ausführen, optional mit `--config DATEI` |
| `--rollback` oder `--mode rollback` | Einen Lauf zurücknehmen |
| `--remove [LISTE]` | Komponenten eines Laufs zurücknehmen. Ohne Liste öffnet sich die Auswahl. |
| `--transaction ID` | Lauf für `--rollback` oder `--remove` festlegen |
| `--profile NAME` | Profil für die Härtung wählen |
| `--dry-run` | Änderungen oder Rücknahme vorab anzeigen |
| `--verify` | Bei verbleibenden roten Befunden mit Code 2 beenden |
| `--details` | Alle Prüfungen und Referenzen anzeigen |
| `--no-idempotence-check` | Zusätzlichen Bericht zur Nachprüfung auslassen |
| `--lang de` oder `--lang en` | Menüsprache wählen |
| `--help` oder `-h` | Hilfe anzeigen |

`server` ist das Standardprofil. `safe` lässt unter anderem auditd und AIDE aus. `container-host` überspringt unter anderem ClamAV und AIDE. `strict` und `nextcloud-host` erlauben längere AIDE-Initialisierungen. Die Profilauswahl ergänzt die Einschränkungen des gewählten Modus.

**Exitcodes** sind `0` für einen abgeschlossenen Lauf, `1` für Fehler und `2` für offene rote Befunde bei Prüfung oder Verifikation. Werte Hinweise auch bei Exitcode 0 aus.

## Ausnahmen je Prüfung

Nutze die IDs aus `--assess --details`. Ergänze in deiner verwalteten Skriptkopie direkt nach den Deklarationen der drei `EMBEDDED_EXCEPTION_*`-Arrays zum Beispiel diese Zeilen.

```bash
EMBEDDED_EXCEPTION_MODE[NET-001]="assessment-only"
EMBEDDED_EXCEPTION_REASON[NET-001]="Firewall wird zentral verwaltet"
EMBEDDED_EXCEPTION_UNTIL[NET-001]="2027-03-31"
```

`assessment-only` meldet den Befund unverändert, `warn` stuft einen roten Befund zum Hinweis herab und `disable` markiert die Prüfung als ausgenommen. Alle drei verhindern die zugehörige automatische Korrektur. Ein Ablaufdatum gilt einschließlich des genannten UTC-Tages. Ohne Datum gilt die Ausnahme unbefristet. Ungültige oder abgelaufene Datumsangaben setzen die Ausnahme außer Kraft.

## Umstieg von 3.0.x

- Neue Protokolle und Berichte liegen unter `/var/log/security-script/`. Alte Berichte bleiben an ihrem bisherigen Ort. Passe externe Logauswertungen an.
- Alte Sicherungen mit `.security_script_backup` gehören zu keinem Journal von 3.1.0. Bewahre sie getrennt auf und prüfe frühere Änderungen vor dem Umstieg.
- Entferne `AUTO_ALLOW_USERS`, `AUTO_SSH_CRYPTO_POLICY` und `AUTO_SMTP_*` aus alten Konfigurationen. Prüfe vorhandene SSH-Regeln und ältere Fail2ban-Ausnahmen manuell.
- Prüfe frühere globale `DefaultUMask`-Einträge. Für neue Dienstvorgaben nutzt 3.1.0 einzelne `UMask=`-Dateien. Teste besonders Anwendungen, die Dateien über Gruppen teilen.
- Prüfe Skripte und Anleitungen, die alte Menünummern verwenden, und übertrage benötigte eingebettete Ausnahmen nach einem Versionswechsel.

Paul Schumacher · [Quellcode auf GitHub](https://github.com/ptech2009/linux-server-security) · [Codeberg](https://codeberg.org/Ptech09/linux-server-security)
