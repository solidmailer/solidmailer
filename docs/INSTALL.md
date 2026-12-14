# Install solidMailer on a fresh Linux VPS

Use a Linux VPS with an x86-64 or ARM64 CPU, at least 2 GiB free under `/var`, and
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

Download the installer from the release page and run it with root privileges.

```sh
curl -fLO https://github.com/solidmailer/solidmailer/releases/download/v0.1.0/install.sh
sudo sh install.sh --version 0.1.0
```

Use `--no-start` to configure the installed service before starting it. To use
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
on the VPS to retrieve it again before setup. In the panel, enter the mail
hostname, mail domain and first administrator. Setup creates the administrator's
mailbox, `postmaster` and `abuse` addresses, and a DKIM key for the mail domain.
Choose automatic certificates when the hostname resolves publicly to this VPS
and TCP 80 is reachable for Let's Encrypt. The panel reports issuance progress.
For a manual certificate, import the certificate chain and matching key from the
admin panel or with `solidmailer tls`. The IP management URL
`https://YOUR_VPS_IP:8443/` stays available after setup. A certificate issued for
the mail hostname causes a name warning when accessed by IP. Use
`https://mail.example.com:8443/` with the matching hostname for a trusted
management connection.

Use the DNS records shown under **Administration → Domains** for MX, SPF, DKIM
and DMARC. Set reverse DNS for the VPS IP with its hosting provider. Check that
the provider permits inbound and outbound TCP 25 before using direct delivery.
Use DNS-only records for mail hostnames at providers that offer an HTTP proxy.
Run `sudo solidmailer doctor` to check the published records and TLS.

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
the same HTTPS application, certificate and authentication as port 443.
Set it to another socket address or `false` in
`/etc/solidmailer/config.toml` to configure the listener, then restart the
service. Configurations created by v0.0.1 enable port 8443 on upgrade when this
setting is absent.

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
Review rollback before you enable new options. Older versions ignore 0.1.0
features including alias permission flags, forwarding, filters, delegated access
and the additional management password. Restrict access during a rollback.
If the next release changes database compatibility, follow its migration
instructions. Keep backup archives private and store a copy outside the VPS.
See [backup and recovery](BACKUPS.md) for restoring a server.
