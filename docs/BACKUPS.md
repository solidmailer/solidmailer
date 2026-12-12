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
stored application credentials unusable. Set the restored configuration's database
URL and data directory for the destination, and restore private file ownership
to the dedicated `solidmailer` service account with restrictive permissions.

For configured servers, restore the archived certificate pair through
`solidmailer --config /etc/solidmailer/config.toml tls import CERTIFICATE_FILE PRIVATE_KEY_FILE`.
This command installs the pair in the versioned TLS directory. Re-enable automatic
TLS in the admin panel afterward if required. Validate with `solidmailer check`
and `solidmailer doctor` using the destination configuration before accepting mail.
The updater stops its service before making its own backup and keeps that backup
when it falls back to a compatible previous binary.
