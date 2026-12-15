# Backups

Create a private backup with the CLI installed on the server:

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

Restore requires a matching PostgreSQL `pg_restore` client and an explicit file
restore. Stop the service and restore into a fresh database and private data
directory. Preserve the credential key with its database; regenerating it makes
stored application credentials, Cloudflare tokens and authenticator keys unusable. Set the restored configuration's database
URL and data directory for the destination, and restore private file ownership
to the dedicated `solidmailer` service account with restrictive permissions.

Before starting the restored server, complete recovery with its destination
configuration:

```sh
sudo solidmailer --config /etc/solidmailer/config.toml recover
```

This command refuses to run while solidMailer or another database CLI operation
is using that database. It verifies the restored application credential key,
rotates native Exchange replica and address-book namespaces, advances IMAP
UIDVALIDITY, and invalidates JMAP, DAV, EWS and ActiveSync synchronization state.
Browser sessions and ActiveSync device state are cleared; accounts, application
passwords, mailbox data and message IDs are retained. Clients need a fresh sync.
Ordinary restarts, updates and binary rollbacks preserve these identities;
`recover` is specifically for a database restored from an older point in time.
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
uses the normal queue.

For configured servers, restore the archived certificate pair through
`solidmailer --config /etc/solidmailer/config.toml tls import CERTIFICATE_FILE PRIVATE_KEY_FILE`.
This command installs the pair in the versioned TLS directory. Re-enable automatic
TLS in the admin panel afterward if required. Validate with `solidmailer check`
and `solidmailer doctor` using the destination configuration before accepting mail.
The updater stops its service before making its own backup and keeps that backup
when it falls back to a compatible previous binary.

The development branch uses generation 6 for independent server administrators.
It requires a fresh installation. Configured generation 5 databases cannot be
upgraded or restored into this build. Restore older backups with a compatible
version. Generation 6 recovery clears panel sessions, pending enrollments and
email codes, while preserving enrolled authenticators and administrator accounts.

The first release uses database compatibility generation 5. Older private binaries
cannot safely interpret imported history and folder-scoped unused-ID declarations and are refused as update or
rollback targets. The generation boundary requires other database readers to
stop, and changes the internal connection-admission identity so a surviving old
process cannot reconnect after losing its backends. Mailbox synchronization
namespaces, IMAP UIDVALIDITY and the address-book namespace remain unchanged by
this binary compatibility migration.
