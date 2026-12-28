# Install solidMailer on a fresh Linux VPS

Use a Linux VPS with an x86-64 or ARM64 CPU, 4 GiB RAM or more, at least 5 GiB free under `/var`, and
systemd or OpenRC. Start with an updated OS image and a hostname such as
`mail.example.com` for the VPS. The installer provisions PostgreSQL 19 and the
solidMailer service account, then installs the signed static binary and embedded
browser app. Runtime dependencies are installed through the OS package manager.
The initial message-size limit fits the server's memory budget, up to 25 MiB.

| Distribution | PostgreSQL package source |
| --- | --- |
| Ubuntu 22.04, 24.04, 26.04 and Debian 12, 13 | PostgreSQL APT repository |
| Rocky Linux, AlmaLinux and RHEL 9 or 10 | PostgreSQL RPM repository for supported OS minor versions |
| Fedora on x86-64 | PostgreSQL RPM repository where PostgreSQL 19 is available |
| Alpine, Arch and openSUSE | The configured distribution repositories must provide PostgreSQL 19 |

For v0.2.0 through v0.3.1, use [the CLI updater](#updates-and-backups). Version 0.1.0 uses
database generation 5 and requires a separate [data migration](OPERATIONS.md#move-data).

For a fresh installation, download `install_solidmailer.sh`. Update any
automated installation scripts to use this filename starting with v0.2.3.

```sh
curl -fLO https://github.com/solidmailer/solidmailer/releases/download/v0.3.5/install_solidmailer.sh
sudo sh install_solidmailer.sh --version 0.3.5
```

Fresh installations include **ClamAV and Rspamd** by default. FreshClam
downloads verified signatures and checks for updates automatically. Allow
several minutes on first start. Open **Protection → ClamAV** after setup
and run **Test scanner**. See [antivirus settings](ANTIVIRUS.md) for existing
installations, quarantine and scan limits.

**Rspamd** checks for spam. The installer uses your distribution's
package and configures one local scanning worker. If Rspamd is already installed,
it keeps the existing configuration. The scanner must answer on `127.0.0.1:11333`.
The installer waits up to ten minutes for the first startup before creating the
mail database. The web setup wizard enables scanning when you finish setup.

Optional flags for the second command work independently.

| Flag | Effect |
| --- | --- |
| `--without-clamav` | Skip ClamAV and FreshClam. Keep Rspamd and allow a 2 GiB minimum free disk check. |
| `--without-rspamd` | Skip Rspamd and keep ClamAV. |
| `--without-rspamd --without-clamav` | Skip both scanners. Built-in mail authentication remains enabled. |

See [mail filtering](OPERATIONS.md#incoming-mail).

Use `--no-start` for a [guided restore](BACKUPS.md#restore-to-a-fresh-vps)
or to configure the service before starting it. To use
an existing PostgreSQL 19 instance, create an empty database and a dedicated
login role that owns it. Supply the connection URL in a root-owned file with
mode `0600` using `--database-url-file`. Remote databases require
`sslmode=verify-full` and a trusted certificate. Use `--release-dir` with a local
directory containing the signed manifest and release archive to install without
downloading release assets.

## First-run setup

Open `https://YOUR_VPS_IP:8443/setup` directly in your browser. The installer
prints the setup and management URLs using the server's outbound IPv4 address.
For a VPS behind NAT, use its public IPv4 address. Allow inbound TCP 8443 in both
the VPS firewall and the provider firewall.

The initial certificate is self-signed, so the browser displays a certificate
warning. Compare its SHA-256 fingerprint with the one printed by the installer
before proceeding and entering the setup token.

The installer prints a one-time claim token. Run `sudo solidmailer setup-token`
on the VPS to retrieve it again before setup.

### Wizard

1. **Identity** — Enter the token, a fully qualified server hostname such as
   `mx.infrastructure.net` and a time zone. Multiple unrelated domains can use
   this same hostname. Optionally select **Use a separate webmail hostname**,
   enter a name such as `webmail.example.com` and choose whether to require
   an extra webmail password. Point both names at the VPS before enabling
   automatic TLS.
2. **Administrator** — Choose a username such as `operator` and a password of
   at least 12 characters. Display name and external recovery email are optional.
   This account manages the server and has no inbox.
3. **Security** — Choose automatic Let’s Encrypt, manual certificate import or
   **Configure later**. Automatic issuance needs a public address for the
   configured hostnames, inbound TCP 80 and acceptance of the terms. No certificate contact
   address is required. Manual and deferred setup keep the temporary certificate
   until you install another one. Optionally enter an independent alert address.
   Leave the [management API](API.md) off unless you need automation. You can
   enable it and its optional Basic Auth here or later in **Admin → API**.
   Create keys and configure allowed IPs and rate limits after setup.
   Expand **Encrypted backups** to change the daily 02:00 UTC schedule,
   seven-copy retention or optional S3 destination. Save the recovery key
   separately after the first backup. See [recovery instructions](BACKUPS.md).
4. **Mail domain** — Finish with no mail domain, add a domain alone, or also
   create a mailbox with its own address and password. Each domain receives a
   DKIM key. By default the first mailbox receives `postmaster` and `abuse`.

After setup the panel opens **Overview** with a checklist. Use **Authentication**
to import your certificate and key, change the hostname or set up automatic
renewal. Use **My profile** to verify a recovery address and optionally enroll
an authenticator. See [administration and recovery](ADMINISTRATION.md).

Open `https://YOUR_VPS_IP:8443/admin/` for administration. A certificate for
the server hostname causes a name warning when accessed by IP. Use
`https://mx.infrastructure.net:8443/admin/` with the matching hostname for a
trusted connection. Webmail uses a separate mailbox sign-in. If you choose a
dedicated name, the server root redirects there. Use **Admin → Webmail settings** to
change the hostname or the optional shared browser password. See the
[standalone webmail guide](WEBMAIL.md) for DNS, certificates and CLI commands.

Use the DNS records shown under **Administration → Domains** for MX, SPF, DKIM
and DMARC. Set reverse DNS for the VPS IP with its hosting provider. Check that
the provider permits inbound and outbound TCP 25 before using direct delivery.
Use DNS-only records for mail hostnames at providers that offer an HTTP proxy.
Publish one TXT record per [DKIM selector](ADMINISTRATION.md#dkim-public-keys)
and copy the entire suggested value, including the public key.
Review **Admin → Recovery** after installation or upgrade. Trash and Junk
expire after 30 days by default. Existing messages have a full grace period.
For device discovery, shared mailboxes and optional Cloudflare DNS validation,
see [mail operations](MAIL-OPERATIONS.md).

Run `sudo solidmailer doctor` to check the hostname, TLS status and the first
mail domain’s records. The hostname check also works before you add a domain.

| Function | Default TCP ports |
| --- | --- |
| Public SMTP reception and server-to-server TLS | 25 |
| Authenticated submission | 587 with STARTTLS, 465 with implicit TLS |
| IMAP | 143 with STARTTLS, 993 with implicit TLS |
| POP3 | 110 with STLS, 995 with implicit TLS |
| Webmail, administration, JMAP and DAV | 443 |
| Direct IP setup, management and webmail | 8443 |
| ACME HTTP challenge and redirect | 80 |

Choose allowed source IPs and outbound rules using the [firewall guide](FIREWALL.md).

The CLI and installer use a local health listener on `127.0.0.1:8080`. Mail
clients can use generated application credentials from the browser panel.
The JMAP session URL is `https://mail.example.com/.well-known/jmap`. CalDAV and
CardDAV clients can discover their collections using `/.well-known/caldav` and
`/.well-known/carddav` on the same host. The principal returned by DAV discovery
identifies that user's calendar, address book and file collections.

The `management_https_bind` setting defaults to `"0.0.0.0:8443"`. It uses
the administration application with the same authentication as port 443.
To restrict administration to the dedicated listener while retaining other
HTTPS services on 443, choose **Settings → Web interfaces → Management port only**.
[Panel recovery](ADMINISTRATION.md#check-or-recover-panel-access) uses this separate listener.
Set `management_https_bind` to another socket address or `false` in
`/etc/solidmailer/config.toml` to configure the listener, then restart the
service. Keep a working management route when changing this setting.

## Updates and backups

See [mailboxes and routing](MAILBOXES.md) for addresses, aliases, forwarding,
filtering and delegation. The [administration guide](ADMINISTRATION.md)
covers DNS, Cloudflare, logs and protocols. An optional [management
password](MANAGEMENT-ACCESS.md) protects the administration portal.

```sh
sudo solidmailer update --check
sudo solidmailer update
```

The CLI reads the latest stable GitHub release and verifies its signed manifest.
It backs up the database and configuration before switching the installed binary.
Use `sudo solidmailer rollback` to return to the previous compatible binary.
The CLI checks CPU architecture, signatures and database compatibility before
switching versions. Rollback also requires a matching database generation.
Existing app passwords keep their access. Review [client policies and rollback
requirements](CLIENT-ACCESS.md#upgrade-and-rollback) before enabling restrictions.

Updates from v0.2.0 through v0.3.1 preserve scanner settings and leave OS packages unchanged.
If originally installed before v0.3.0, [register the component worker](UPDATES.md#existing-servers) once.
[AI features](AI.md) start off, including after an upgrade. No extra software or accounts are required.
Fresh installations register it automatically. Check versions and protection data in
**Admin → System → Updates**. Automatic software upgrades start off.
Before updating, review the new [outbound limits and Junk learning](PROTECTION-AND-MIGRATION.md).
After updating, open **Spam** to adjust the defaults and **Diagnostics** to
check the domain. No additional public ports are required.
Generation 5 installations cannot switch to generation 6 through this command.
Keep a private backup off the VPS. See [backup and recovery](BACKUPS.md).
