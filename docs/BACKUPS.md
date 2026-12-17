# Backups

New setups default to encrypted daily backups at 02:00 UTC, with seven local
copies. The first run can occur shortly after setup if today's slot has passed.
Existing installations keep their schedules. Use **Admin → Backups** to check
the first successful run. Save the recovery key separately and take a copy of
your backups off the server. A local archive alone cannot recover a lost VPS.

## Restore to a fresh VPS

Use a trusted backup and a fresh destination. Keep the recovered instance
isolated from clients and outbound traffic during verification. The installer
can provision an empty database without starting solidMailer. Avoid rebooting
before recovery because the installer enables the service at boot.

```sh
sudo sh install_solidmailer.sh --version 0.2.6 --no-start
dir=/var/lib/solidmailer/transfer
sudo install -d -o solidmailer -g solidmailer -m 700 "$dir"
sudo install -o solidmailer -g solidmailer -m 600 /mnt/backup/server.smbak "$dir/server.smbak"
sudo install -o solidmailer -g solidmailer -m 600 /mnt/key/backup-recovery.key "$dir/key"
sudo solidmailer restore "$dir/server.smbak" --key "$dir/key"
```

The CLI runs with the data directory owner's privileges. The first command to
`restore` checks the empty target, verifies the archive manifest, checks the
PostgreSQL dump table of contents and stages the private files temporarily.
Allow space for extraction and database growth. Use a disposable restore to
verify the complete recovery path. For a trusted private `.tar.gz` created by
the CLI or updater, stage that file instead and omit `--key`.

Apply only after verification succeeds.

```sh
sudo solidmailer restore "$dir/server.smbak" --key "$dir/key" --apply
sudo solidmailer check
```

The command imports PostgreSQL in a transaction, installs the private files
and TLS pair, and completes offline recovery automatically. It preserves the
destination database connection and data path. Review
`/var/lib/solidmailer/restored-config.toml` privately and merge any needed
listener or relay settings into `/etc/solidmailer/config.toml`. Keep the
installed file root-owned, group `solidmailer` and mode `0640`. Remove the
temporary transfer copies when done. Keep the offline originals. If applying
fails after import, leave the service stopped and repeat on a new empty
destination. The `.restore-in-progress` marker blocks an incomplete startup.

Start with `sudo systemctl start solidmailer` or
`sudo rc-service solidmailer start` on OpenRC. Review `sudo solidmailer doctor`,
the certificate, held deliveries and backup policy before opening traffic.
Re-enable scheduled remote backups after checking the bucket and retention.
API access and mail webhooks are disabled by recovery. A plain backup does
not supply the original recovery key for other encrypted archives.

## Private manual archives

Create a private backup with the installed CLI.

```sh
sudo install -d -m 700 /var/backups/solidmailer
sudo solidmailer --config /etc/solidmailer/config.toml backup --output /var/backups/solidmailer/manual.tar.gz
```

The destination must not exist. The archive has mode `0600` and contains the
resolved server configuration, a PostgreSQL custom-format dump, private keys,
available TLS material, and a manifest with file lengths and SHA-256 hashes.
It contains secrets; keep its storage private and use encrypted storage when
moving it off the server. It is not an encrypted archive.

A live backup exports one repeatable-read database snapshot. It captures private
files under a short settings lock, then releases that lock while pg_dump uses
the exported snapshot. Identity administration can continue during the dump.
The configuration is serialized from the command's resolved settings, including
environment overrides, so a later edit to the source file cannot change the
archive. Credential-key bytes are checked against the captured database before
an archive is published. Missing or mismatched required keys refuse the backup.
The dump has a one-hour deadline; failed backups do not publish their destination.

## Manual recovery

If you use the guided restore above, skip these manual steps.
Manual recovery requires a matching PostgreSQL `pg_restore` client and an
explicit file restore. Stop the service and restore into a fresh database and private data
directory. Preserve the credential key with its database; regenerating it makes
stored application credentials, Cloudflare tokens, site certificate keys, provider
settings and authenticator keys unusable. Set the restored configuration's database
URL and data directory for the destination, and restore private file ownership
to the dedicated `solidmailer` service account with restrictive permissions.

Before starting the restored server, complete recovery with its destination
configuration:

```sh
sudo solidmailer --config /etc/solidmailer/config.toml recover
```

This command refuses to run while solidMailer or another database CLI operation
is using that database. It verifies the restored application credential key,
rotates synchronization namespaces, advances IMAP UIDVALIDITY and invalidates
JMAP and DAV synchronization state. It clears browser sessions and retains
accounts, application passwords, mailbox data and message IDs. Clients need a
fresh sync. Ordinary restarts, updates and binary rollbacks preserve these
identities. Use `recover` for a database restored from an older point in time.
Runtime database connections also verify the instance identity captured at
process startup. If forced connection loss left an old process alive through
recovery, it refuses reconnection until the service is restarted. Ordinary
reconnections remain valid when the instance identity has not changed.

Use a correct UTC clock on the destination. The command chooses a nonzero
32-bit UIDVALIDITY above the restored values and at least the current Unix time.
Every restored mailbox gets a distinct value; the report's `uid_validity` field
records the resulting high-water mark, and new mailboxes allocate above it.
If the source clock moved backward, or a previous recovery issued higher values,
pass `--uid-validity-floor HIGHEST_PRIOR_VALUE` with that source high-water mark.
The new value must be greater than every previously issued value for a restored
mailbox; the command refuses an exhausted 32-bit range. Save its JSON report with
your private recovery records. IMAP's requirements are described in
[RFC 9051, section 2.3.1.1](https://www.rfc-editor.org/rfc/rfc9051.html#section-2.3.1.1).

Recovery holds queued deliveries and pending delivery-failure notices because
recipients may already have received them after the backup was taken. Review
these in the admin panel or `solidmailer queue list`. Explicitly release each
desired item using the panel or `solidmailer queue retry QUEUE_ID`. Releasing a
failed delivery's hold retries its failure notice. New mail sent after recovery
uses the normal queue. Scheduled sends are held separately. Review them in
webmail, cancel each held entry and reschedule only messages still needed.
External alerts pending at the backup point are held as well.

For configured servers, restore the archived certificate pair through
`solidmailer --config /etc/solidmailer/config.toml tls import CERTIFICATE_FILE PRIVATE_KEY_FILE`.
This command installs the pair in the versioned TLS directory. Re-enable automatic
TLS in the admin panel afterward if required. Validate with `solidmailer check`
and `solidmailer doctor` using the destination configuration before accepting mail.
The updater stops its service before making its own backup and keeps that backup
when it falls back to a compatible previous binary.

Versions 0.2.0 through 0.2.6 use generation 6 for independent server administrators.
Configured generation 5 databases cannot be
upgraded or restored into this build. Restore older backups with a compatible
version. Generation 6 recovery clears panel sessions, pending enrollments and
email codes, while preserving enrolled authenticators and administrator accounts.
Completing recovery also disables `/api/v1` and revokes API keys. Review
**Admin → API** and issue new keys before reconnecting integrations.

## Scheduled encrypted backups

The dashboard flags missing off-site storage and reports the last successful
verified upload for the current endpoint and bucket. A copy becomes stale
after 30 hours, or eight days for weekly schedules. The check uses recorded
upload history. Verify independently that objects remain accessible.

Use **Admin → Backups** or the `snapshots` CLI. Choose manual, daily or
weekly (Sunday), the hour in UTC and how many verified copies to retain.
Only one operation runs at a time. The first backup creates the recovery key.
Keep a protected copy of `/var/lib/solidmailer/backup-recovery.key` offline
and separate from the archives. The key must be 32 bytes with mode `0600`.
Losing it makes encrypted backups unreadable.

```sh
sudo solidmailer snapshots create
sudo solidmailer snapshots status
sudo solidmailer snapshots verify SNAPSHOT_UUID
sudo solidmailer snapshots restore SNAPSHOT_UUID alex@example.com
```

The local snapshots directory defaults to `/var/lib/solidmailer/backups`.
Allow working space for the dump, encrypted file and verification. Each
`.smbak` file uses framed AES-256-GCM encryption with a per-file derived key
and an authenticated end marker. The server verifies decryption, manifest
hashes and the PostgreSQL dump directory before accepting a new archive.
Review job history and enable backup notifications. Test a full recovery
on an isolated machine periodically.

For off-site copies, choose an S3-compatible HTTPS endpoint, region, bucket
and access key pair. Use the account endpoint and `auto` region for R2, or
the location endpoint and matching region for Hetzner Object Storage. The
client uses path-style requests and signs them with SigV4. It uploads
`solidmailer/SNAPSHOT_UUID.smbak` and checks the full object by reading it
back. Plan for read traffic and egress charges. Grant read, write, multipart
and delete access for this prefix. Retention counts verified copies
separately on disk and in the current bucket. A failed upload still leaves a
verified local backup. Only a successful remote verification triggers cleanup
in the bucket. Review old buckets after changing storage destinations.

A mailbox restore requires the original active mailbox identity, its saved
address and a verified local archive. It adds messages under separate
restored folders within quota. Repeating the same restore skips messages
already recovered from that snapshot. For a full recovery, retrieve the
encrypted file and run the offline command below. Protect the decrypted
output, then follow the full database and file recovery procedure above.

```sh
sudo solidmailer unlock-backup /private/FILE.smbak \
  --key /private/backup-recovery.key --output /private/recovered.tar.gz
```

After `recover`, review held queue entries. Scheduled messages require the
owner to cancel the restored schedule and reschedule the draft explicitly.
Interrupted import and snapshot jobs require operator review.


## Optional point-in-time recovery

This is an operator option for a **dedicated local PostgreSQL 19 cluster**
without external tablespaces. It recovers the whole cluster. It also requires
the matching solidMailer configuration and private files from a separate
backup. Base backups and archived write-ahead logs (WAL) contain private data.
Use protected encrypted storage on a separate volume. Copy complete bases,
the repository metadata and all required WAL to independent storage.

Run as the PostgreSQL system account with the PostgreSQL 19 server and client
tools on its PATH. Select the local cluster via `PGHOST` and `PGPORT`.
Use real absolute paths without spaces or symlinks. The repository must be
new and its parent writable by the cluster owner.

```sh
export PGHOST=/var/run/postgresql PGPORT=5432
data=$(psql -XAtw -d postgres -c 'SHOW data_directory')
solidmailer pitr init /srv/postgres/sm-archive --data-dir "$data"
```

Review the printed settings and apply them to the intended cluster's
PostgreSQL configuration. Restart the cluster in a maintenance window.
The archive command checks the cluster ID and refuses conflicting files.
Check `pg_stat_archiver` and free space on both the archive and WAL volumes.
An archive failure can cause WAL to accumulate until PostgreSQL runs out of
space. Allow for the write rate, segment switches and periodic full bases.

```sh
solidmailer pitr base /srv/postgres/sm-archive
psql -X -d postgres -c 'SELECT archived_count, failed_count, last_archived_time FROM pg_stat_archiver'
```

The base command streams a physical backup and verifies its SHA-256 manifest
and required WAL with `pg_verifybackup`. Record the resulting directory and
schedule regular base backups with your existing scheduler. Plan retention
explicitly. Keep an uninterrupted WAL chain from the oldest retained base.
The CLI never automatically deletes WAL or base backups.

For a recovery drill, choose a verified base completed **before** the target.
Supply a timestamp with timezone and an unused short path outside the
repository. The following example assumes the source used port 5432.

```sh
base=/srv/postgres/sm-archive/base-REPLACE_WITH_UUID
target=/srv/postgres/inspect
solidmailer pitr prepare "$base" "$target" --at 2026-12-16T08:30:00Z
```

Inspect the staged settings before starting. Match the source cluster's
required extensions and recovery parameters, including any settings stored
outside PGDATA. The prepared copy has archiving disabled, an owner-only
socket directory, local peer authentication, no TCP listener and a pause at
the chosen recovery target. No cluster is started automatically.

```sh
pg_ctl -D "$target" -l "$target/replay.log" -w start
psql -h "$target" -d postgres -c 'SELECT pg_is_in_recovery(), pg_is_wal_replay_paused(), pg_last_xact_replay_timestamp()'
```

Confirm replay reached the intended pause and inspect the data. A missing WAL
segment or a target beyond the available history can prevent recovery.
For a drill, stop the copy with `pg_ctl -D "$target" -m fast -w stop`.
For an actual recovery, have the database operator complete promotion and
configure isolated access to the recovered database. Restore matching
application keys and run `solidmailer recover` once before serving mail.
Review every held send and resume archiving against a separate repository.

PostgreSQL documents [continuous archiving and recovery](https://www.postgresql.org/docs/19/continuous-archiving.html),
[base backups](https://www.postgresql.org/docs/19/app-pgbasebackup.html) and
[backup verification](https://www.postgresql.org/docs/19/app-pgverifybackup.html).
