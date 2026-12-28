# Antivirus and attachment protection

Fresh installations enable ClamAV alongside Rspamd. ClamAV scans locally over
a Unix socket. FreshClam downloads signed databases. SolidMailer does not
upload mail or files to a cloud antivirus service.

## Install or upgrade

Allow 4 GiB RAM or more for a small mail host with both scanners and at least
5 GiB free under `/var` before installation. Plan additional space for mail,
backups and growth. The installer checks available disk and physical memory.
Small systems can use `--without-clamav`. To skip both scanners, combine it
with `--without-rspamd`. The flags also work with `solidmailer init`.

New installations use distribution packages and wait for the first verified
databases and a successful scan by the service account. Each check allows up to
ten minutes and returns as soon as it succeeds. Allow outbound DNS and
HTTPS. Keep TCP 3310 closed. The installer leaves existing ClamAV installations
under operator control and requires a working `/run/clamav/clamd.ctl`.

The CLI updater keeps existing scanner settings. It does not install OS
packages. For an existing Ubuntu or Debian installation, one way to add
ClamAV is to run the following commands as root.

```sh
apt-get update
apt-get install clamav-daemon clamav-freshclam
usermod -aG clamav solidmailer
systemctl enable --now clamav-freshclam
```

Wait for the databases under `/var/lib/clamav`. Check the socket and group,
then set the following options once each in `/etc/clamav/clamd.conf`.
Use a Unix socket without a TCP listener. On a vendor-managed socket, set
the corresponding socket group and mode in the systemd socket unit too.

```text
LocalSocket /run/clamav/clamd.ctl
LocalSocketGroup clamav
LocalSocketMode 660
ScanMail yes
ScanArchive yes
ScanPDF yes
ScanOLE2 yes
AlertEncrypted yes
AlertOLE2Macros yes
AlertExceedsMax yes
HeuristicScanPrecedence no
StreamMaxLength 100M
MaxFileSize 100M
MaxScanSize 200M
ConcurrentDatabaseReload no
```

```sh
systemctl enable --now clamav-daemon
systemctl restart clamav-daemon solidmailer
```

For other installations, configure `clamav_socket` in the solidMailer TOML
file if the socket path differs. Grant the service account access. Test it
in the panel before enabling directions. Restrict changes to scanner
configuration and signatures to trusted system accounts.

## When ClamAV hides its version

Some packages set `EnableVersionCommand false`. In v0.3.3 this could make
Webmail report a busy server and defer protected operations even when the
daemon could scan. Update with `sudo solidmailer update`. Existing scanner
configuration stays in place. New installer-managed APT installations enable
version reporting on the private Unix socket when the package supplies the
setting. Leave external TCP access disabled.

Starting with v0.3.4, when [ClamAV reports that VERSION is disabled](https://docs.clamav.net/manual/Usage/ClamdProtocol.html#version),
solidMailer checks the connection using a clean test scan and submits every
protected item for scanning. It skips the clean-result cache and shows the
signature age as unknown. Check FreshClam separately for update failures.
A timeout, incomplete scan or invalid version response still prevents delivery.

Use `sudo solidmailer antivirus test` to verify detection without sending mail.
Check **Sent**, **Scheduled messages** and **Admin → Delivery → Tracking**
before retrying an earlier submission. A saved draft alone does not confirm
delivery.

## Daily checks

[System → Updates](UPDATES.md) shows engine packages and local refresh times.
Open **Admin → Protection → ClamAV**. Check the loaded signature version and
approximate age. The test scans the harmless EICAR test string directly in
memory and expects a detection. It never mails the sample. FreshClam checks
automatically. On installer-managed hosts **Check for updates** requests an
additional check, at most once every 15 minutes. The systemd timer checks
requests each minute. OpenRC uses the periodic scheduler. A request does not
guarantee a new database. Check the loaded version after the daemon reloads.

Service alerts cover an unavailable scanner, signature age of at least
72 hours by default and recent policy detections. Review alert destinations in monitoring.
The panel shows the last 50 events and counts over the retained events in
the last 24 hours. Cleanup keeps up to 10,000 events for up to 30 days.
Events store time, source, outcome, reason and a reference. When matching
mail tracking data is available, the panel also shows affected addresses.
See [Protection](PROTECTION.md) for per-domain and mailbox restrictions,
sample tests, resource limits and managed FreshClam settings.

| Control | Default behavior on a fresh install |
| --- | --- |
| Incoming SMTP | Reject detections with 550, defer scanner errors with 451 |
| Outgoing | Block at submission and recheck the external queue, including automated mail and forwards |
| Internal | Check local submissions and IMAP APPEND |
| WebDAV | Check file writes before storage |
| Incoming quarantine | Off. Enable to hold detections for server administrator review |
| Maximum size | 50 MiB per full message or file, adjustable from 1 to 100 MiB. Lower transport and storage limits still apply |
| Attachments | Block known dangerous extensions, recognized type mismatches, macro indicators and detected encrypted archives or documents |

A held detection cannot be released without a successful rescan, even if
incoming scanning is later disabled. Review or delete it under **Quarantine**.
The shared quarantine limit is 25,000 items or 2 GiB with 14 days of retention
by default. Outgoing malware stays blocked independently of sender allow lists
and outbound spam review. Scanner errors defer protected operations.

**Rescan mail** checks existing unique message bodies in the background,
reports blob references and leaves mailboxes unchanged. You can stop the job.
For an investigation, match the reference against `messages.blob_id` under
normal privileged database access. A small in-memory cache reuses only clean
ClamAV verdicts for identical bytes for up to five minutes. It checks the
loaded database generation on every lookup. Local attachment rules run again.

Attachment rules are heuristics. The daemon inspects supported formats within
its configured limits. Encrypted contents cannot be inspected. Clear individual
rules only if you accept the risk. No scanner detects every threat.

## CLI and API

```sh
sudo solidmailer antivirus
sudo solidmailer antivirus test
sudo solidmailer antivirus update
sudo solidmailer antivirus rescan
sudo solidmailer antivirus stop
```

Use `sudo solidmailer antivirus --apply` with a complete policy JSON object on
standard input. The [admin API](API.md) exposes the same controls. Running the
CLI starts a new process, so live process scan and cache counters are most
useful in the panel.

Before rolling back below v0.2.9, stop rescans, resolve antivirus holds and
disable all scanning directions. Re-enable the appropriate protections after
the change. Keep a current backup.

See [ClamAV requirements](https://docs.clamav.net/Introduction.html) and
[signature updates](https://docs.clamav.net/manual/Usage/SignatureManagement.html).
