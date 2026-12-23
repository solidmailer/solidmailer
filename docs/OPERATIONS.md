# Operating solidMailer 0.3.2

See [mail operations](MAIL-OPERATIONS.md) for shared access, message recovery,
client setup, delivery pacing and automated DNS and certificate maintenance.

Start with **Overview** for the setup checklist, resource use and the previous
24 hourly buckets. The main service runs the mail protocols, both browser
clients and background jobs. PostgreSQL 19 is the durable store. The default
installation needs no separate task queue or browser server.

## Incoming mail

External SMTP checks SPF, DKIM and DMARC. The default honors the sender's
DMARC policy. **Spam** lets you monitor DMARC or apply it and individually
enable rejection for SPF and DKIM failures. Assess forwarded mail before
turning on independent rejection. Authenticated submission and local test
traffic follow separate paths.

The [installer](INSTALL.md) installs and enables local Rspamd scanning by
default. Pass `--without-rspamd` to skip it. The CLI command `solidmailer init`
accepts the same flag when generating configuration. Manual installs must
provision Rspamd separately.

Updating an existing server preserves its settings. To enable scanning later,
install Rspamd and confirm its normal worker serves HTTP on `127.0.0.1:11333`.
Then use **Spam → Local Rspamd** or run the commands below.

```sh
sudo solidmailer spam rspamd true --port 11333
sudo solidmailer spam status
sudo solidmailer system monitor
```

The server calls `/checkv2` with message and SMTP metadata. Configure DNS
reputation lists and any provider-specific access in Rspamd. These checks
depend on the scanner's DNS resolver and enabled modules.

[ClamAV](ANTIVIRUS.md) is enabled separately by default on fresh installations.
Use `--without-clamav` to skip it. Open **Security → Antivirus** to check
signatures, test detection and control incoming, internal, outgoing and WebDAV
scans. No scanner needs a public port. Scanner outages defer protected mail.

The default score thresholds are 6 for Junk, 12 for quarantine and 20 for
rejection. Explicit scanner actions can also affect delivery. Review held
messages by sender, recipient, subject, reason or message ID in **Quarantine**.
Release delivers to eligible local recipients. Deletion is permanent.
Retention defaults to 14 days. The queue holds at most 25,000 messages or
2 GiB and defers further items when full. Allow lists require authentication
alignment. Mailbox feedback is retained for 90 days.

See [Sending protection and diagnostics](PROTECTION-AND-MIGRATION.md)
for outgoing Rspamd checks, mailbox pauses, Junk learning, monitoring and
incoming authentication analysis.

## Delivery and DNS

During SMTP, the server checks local recipient storage at `RCPT TO`, including
aliases and forwarding targets. A full destination gets `452 4.2.2`. The
sender can continue with the other recipients. A declared `SIZE` allows an
early check against that size. The final transaction checks actual storage
again. When multiple destinations are involved, a late mailbox quota or
forwarding allowance failure creates a separate local retry. The server
commits successful copies and remaining jobs before acknowledging DATA.
An unavailable database, exhausted spool or full server volume can still
defer the complete transaction. A single full inbox also defers to the sender.

Outbound delivery uses up to three concurrent workers by default, with one
active delivery per recipient domain. The oldest turn gets priority after
domains that have yet to send. Configure `outbound_workers` (1–16) and
`outbound_per_domain` (1 up to the worker count) in the server configuration.
The memory budget can reduce the active count. Restart to apply changes.
The [SMTP phase timeouts](https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.2)
allow up to five minutes for MAIL and RCPT, two for starting DATA, three per
write block and ten for the final reply. Workers renew leases during long
deliveries. Delivery alerts flag mail waiting over an hour and overdue
queues with no new attempts for ten minutes. Held recovery items are excluded.

### Failed deliveries

Open **Admin → Queue** and choose **Failed deliveries** or **Expired**.
The lifetime defaults to 120 hours. Expiry is checked before starting a new
attempt, including after downtime. The lifetime does not interrupt an SMTP
transfer already in progress.

- **Restore to inbox** copies the original message and attachments to the
  responsible mailbox once. Free mailbox space first if the inbox is full.
- **Retry now** starts a fresh lifetime for an eligible failed message.
  Check the destination first. A remote server may have accepted a message
  if its final reply was lost. Each failure permits one new job.
- A held failure notice from backup recovery must be released separately.
  Releasing the notice does not resend the failed message.

Under **Server settings → Delivery & storage**, set the recovery window for
new failures to 1–90 days (default 14). The recovery copy is held in the
server spool even when the owner cannot receive a notice. Allow disk space
for it. After the deadline the server removes the reference. Earlier releases
that discarded the payload cannot reconstruct it. Completed queue and
submission records age out according to tracking retention. An outstanding
notice or recovery copy keeps its associated queue record until resolved.

```sh
sudo solidmailer queue list --view failed
sudo solidmailer queue list --view expired
sudo solidmailer queue restore JOB_UUID
sudo solidmailer queue retry JOB_UUID
sudo solidmailer traffic configure --recovery-days 14
```

### Storage

**Monitoring → Storage** reports the number and logical size of unreferenced
mail objects awaiting cleanup. Every minute the server checks changed
references in batches of 256, increasing the budget under storage pressure.
PostgreSQL can reuse space after vacuum. The amount of disk space returned
to the operating system can differ from the displayed size.

**Monitoring → Storage** lists paths with free and total capacity. Paths
on the same volume share free space. In **Server settings → Delivery &
storage**, choose a warning threshold (default 90% used) and disk reserve.
Mail writes and readiness check the mail data volume and configured local
database mounts. Snapshot and update checks also estimate working space on
their destination. Keep additional headroom for database growth, WAL and
concurrent activity. These estimates cannot reserve disk blocks.

The installer records local PostgreSQL data, WAL and tablespace mounts in
`storage_volumes`. On existing installations, conventional local mounts are
detected when the list is empty. For other local layouts, configure absolute
mount paths accessible to the service, for example `storage_volumes = ["/pgdata",
"/pgwal"]`. Monitor remote PostgreSQL storage on its own host.

After a successful update, `update_backup_retention` keeps the latest two
automatic pre-update archives by default (1–30). This setting is independent
of the [scheduled backup policy](BACKUPS.md). Existing backup schedules stay
unchanged when you upgrade.

### Daily operations

- Use **Tracking** to follow a trace across recipients and retries. Search by
  address, message ID or dates. **Queue** shows pending mail and retry controls.
  **Monitoring** summarizes seven days of delivery outcomes per destination.
  The figures describe your own server's observations.
- Under **Server settings**, set recipient limits per mailbox or domain.
  Hourly and daily counters use UTC boundaries. Zero removes the corresponding
  limit. Tune the queue lifetime, initial and maximum retry intervals, retained
  history and disk reserve here. A full volume can also affect PostgreSQL.
- **Deliverability** checks public records and reverse DNS. Set PTR at the
  hosting provider. The delivery test queues an actual message to the external
  address you enter. Review **Tracking** and check the destination inbox.
- Stage a DKIM key under **Deliverability**. Publish the new TXT record, then
  verify DNS and activate it. Leave the prior record published for seven days.
  Accept DMARC aggregates at `dmarc@YOUR_DOMAIN` or import XML, gzip or ZIP
  reports for the selected domain. Publish a matching reporting address.
- External forwarding supports [conditional ARC sealing and local bounce mapping](MAILBOXES.md). Keep the
  public MX route for return traffic. **Mailing lists** uses standalone
  forwarding with 2–10 targets and external confirmation. It is suitable
  for small distribution addresses with operator-managed membership.
- **Server settings → Outbound transport** controls direct delivery and the
  optional SMTP relay. Use the relay's hostname and port, credentials if
  required, and the correct TLS mode. Review any existing file-based settings
  before choosing a relay in the panel.
- Direct delivery honors MTA-STS by default. To publish a policy, configure the
  domain under **Deliverability**, point `mta-sts.YOUR_DOMAIN` to this VPS and
  provision a trusted certificate for it in **Certificates**. Check
  `https://mta-sts.YOUR_DOMAIN/.well-known/mta-sts.txt` and publish the TXT
  record shown by the DNS tools. Use testing mode before enforcement. Keep
  the policy available while disabling it so cached policies can expire.
- TLS-RPT requests and sending daily reports are separate settings.
  Publish the reporting record and arrange delivery to `tlsrpt@YOUR_DOMAIN`.
  Review received reports and outbound TLS outcomes under **Deliverability**.
  Enabling DANE adds DNSSEC verification for MX and TLSA data on direct
  delivery. **Certificates** shows a TLSA candidate for the current SMTP
  key. DNSSEC and overlapping key records during rotation are necessary for
  reliable publication. Avoid publishing a pinned key without a rollover plan.

## Administration and monitoring

Use [Server settings → Web interfaces](ADMINISTRATION.md#web-interfaces)
to configure a dedicated admin name or restrict the panel to the management
port, local access or CLI-only administration. First verify
access through `https://YOUR_VPS_IP:8443/admin/`. Configure the hostname's
DNS and certificate. Keep the dedicated management listener reachable from
trusted addresses. To return to the default host, run
`sudo solidmailer system console-host`. See the [firewall guide](FIREWALL.md).

**Notifications** has a history, email preferences, a single external delivery
channel and a separate heartbeat URL. Supported HTTPS targets include Slack,
Discord, ntfy and a JSON webhook. Use an endpoint you control. The heartbeat
sends periodic GET requests. Configure your external monitor to alert if
pings stop. Enable the updates category to check signed releases daily.
Use **System → Updates** for compatibility, change notes, package versions,
scanner freshness and maintenance. Review the [component update guide](UPDATES.md)
before enabling automatic security updates or restarting a database.

The local HTTP listener defaults to `127.0.0.1:8080`. Use `/healthz` for
process health, `/readyz` for setup, database and disk readiness, and
`/metrics` for Prometheus. Metrics are limited to the loopback HTTP
listener. Keep it private. **Monitoring → Analyze database** refreshes
PostgreSQL planner statistics. Keep PostgreSQL autovacuum enabled.

```sh
sudo solidmailer system monitor
sudo solidmailer traffic stats
sudo solidmailer traffic track alex@example.org
sudo solidmailer traffic audit example.org
sudo solidmailer transport status
sudo solidmailer system certificates
sudo solidmailer restart
```

## Move data

Use [the browser migration wizard](PROTECTION-AND-MIGRATION.md#copy-from-another-provider)
to copy multiple IMAP mailboxes and DAV collections before a DNS change.
The following commands cover the separate file and single-folder jobs.

Versions 0.2.0 through 0.3.2 share database generation 6. For a migration from
v0.1.0, create a fresh generation 6 database. Keep the source
installation intact. Configure domains on the destination, create users,
import data, verify counts and delivery, then plan the DNS switch. A
generation 5 dump needs a compatible generation 5 server to read it.

The CLI runs data operations as the service account. Stage files in a private
directory accessible to that account, for example `/var/lib/solidmailer/transfer`.
Use a fresh destination path for exports. The accounts CSV has the header
`email,name,password,quota_bytes`. Use unique initial passwords and protect
and remove the CSV after import. For IMAP use a TLS-enabled source and enter
its password when prompted. Copy each required source folder separately.

```sh
sudo install -d -m 700 -o solidmailer -g solidmailer /var/lib/solidmailer/transfer
cd /var/lib/solidmailer/transfer
# Place the input files here with private service-account ownership.
sudo solidmailer migrate import accounts accounts.csv
sudo solidmailer migrate imap --host old.example.org --username alex@example.org \
  --mailbox alex@example.org --source-folder INBOX --folder INBOX
sudo solidmailer migrate import mbox archive.mbox --mailbox alex@example.org
sudo solidmailer migrate import eml message.eml --mailbox alex@example.org
sudo solidmailer migrate import contacts contacts.vcf --mailbox alex@example.org
sudo solidmailer migrate import calendar events.ics --mailbox alex@example.org
sudo solidmailer migrate export mbox inbox.mbox --mailbox alex@example.org
sudo solidmailer migrate export eml messages --mailbox alex@example.org
sudo solidmailer migrate status
```

MBOX uses mboxrd escaping. EML export creates one file per message.
**Migrations** shows progress and job IDs. To retry an interrupted import,
repeat the original command with `--resume JOB_UUID`. Keep already imported
rows and source identifiers unchanged. An IMAP UIDVALIDITY change requires a
fresh review. A new job can duplicate messages. Mail migration does not copy
server administrators, routes, passwords, signing keys or application settings.
See [backups](BACKUPS.md) for recovery within generation 6.
