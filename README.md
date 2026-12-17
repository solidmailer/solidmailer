# solidMailer

An open-source Rust mail and collaboration server, with PostgreSQL storage, an
operator CLI, an administration panel and integrated webmail.

Version 0.2.6 provides native SMTP, IMAP, POP3, JMAP, CalDAV, CardDAV and WebDAV.
It includes browser mail, contacts, calendars, files and a separate administration panel.
See [mail operations](docs/MAIL-OPERATIONS.md) for shared mailboxes,
device setup, delivery routing, recovery and domain automation.
Exchange is excluded from this release.

## Install on a fresh VPS

```sh
curl -fLO https://github.com/solidmailer/solidmailer/releases/download/v0.2.6/install_solidmailer.sh
sudo sh install_solidmailer.sh --version 0.2.6
```

Fresh installs include PostgreSQL 19 and local Rspamd spam filtering. To skip
Rspamd, add `--without-rspamd` to the second command.

Open `https://YOUR_VPS_IP:8443/setup`. Check the certificate fingerprint and use
the one-time token printed at installation. See [supported distributions and setup](docs/INSTALL.md).

On **v0.2.0 through v0.2.5**, run `sudo solidmailer update`. This preserves
your scanner settings. Version 0.1.0 uses an older database generation and
requires a [separate migration](docs/OPERATIONS.md#move-data).

The `solidmailer` binary provides both the server and its management CLI. The web
panel calls the same Rust management core used by the CLI. The installer uses a
dedicated service account and a versioned installation under
`/opt/solidmailer`, with configuration in `/etc/solidmailer`, private runtime data
in `/var/lib/solidmailer`, and PostgreSQL for durable messages and account state.

See [server administration](docs/ADMINISTRATION.md)
for sign-in, optional two-factor authentication and recovery. You can also use
[standalone webmail](docs/WEBMAIL.md) at a separate hostname such as
`webmail.example.com` with its own optional browser password.

The [REST API](docs/API.md) at `/api/v1` starts off. Enable it during setup or
in **Admin → API**. Choose an administration key or give an integration access
to one mailbox for sending, receiving or full webmail. You can also require
Basic Auth, restrict IPs and adjust requests per minute.

Manage addresses from **Admin → Domains → Add email**. See [mailboxes and
routing](docs/MAILBOXES.md) for aliases, forwarding, Sieve, vacation replies
and delegation. The [administration guide](docs/ADMINISTRATION.md) covers
DNS checks, Cloudflare, log retention and protocol settings. The
[operations guide](docs/OPERATIONS.md) covers mail filtering, delivery
diagnostics and monitoring. [Encrypted backups](docs/BACKUPS.md) support
local schedules, remote copies and mailbox recovery.

The [installation guide](docs/INSTALL.md) covers a fresh VPS, DNS and updates.
Open `https://YOUR_VPS_IP:8443/setup` after installation. Use
`https://YOUR_VPS_IP:8443/admin/` for management and `https://YOUR_VPS_IP:8443/`
for webmail after setup.
The installer detects the Linux distribution and CPU architecture, provisions
dependencies, verifies signed release assets and installs a systemd or OpenRC
service. Identity, domains, the first administrator, DKIM records and automatic TLS
are configured through the browser after the initial installation. The CLI updater
verifies an Ed25519-signed manifest, creates a backup and activates a versioned
binary with a health check and a compatible fallback.

Direct outbound SMTP uses IPv4 by default. To enable IPv6, configure the sending
IPv6 address, the mail hostname's AAAA and reverse DNS records, and SPF authorization,
then set `outbound_ipv6 = true` in the server configuration. An IPv6-only destination
stays queued while IPv6 delivery is disabled. A configured relay manages its own
delivery identity; this setting applies to direct delivery.

For development, install Rust 1.100.1, Node.js 26, pnpm 12.29.0, the native build
prerequisites and PostgreSQL 19 with ICU support. Standard PostgreSQL distribution
packages include ICU. Build the browser application before compiling
Rust; its assets are embedded in the resulting binary. Node.js is a build tool
and is not required on an installed server.

```sh
pnpm --dir web install --frozen-lockfile --ignore-scripts
pnpm --dir web test:api
pnpm --dir web build
cargo build --locked
```

Unit tests run with `cargo test --lib`. Integration tests require a disposable
PostgreSQL server, a matching `pg_dump` client and a database role allowed to create
test databases. The full suite also uses Node.js, Playwright Chromium and the
pinned Python dependencies in `tests/requirements.txt`:

```sh
export SOLIDMAILER_TEST_DATABASE_URL='postgresql://test_user:password@127.0.0.1/maintenance'
pnpm --dir web exec playwright install --with-deps chromium
cargo test --test core -- --ignored --test-threads=2
```

These tests create and drop uniquely named databases. Use a dedicated test server.
Independent Python standard-library clients exercise native mail, DAV and JMAP;
the backup test restores PostgreSQL data, checks message bytes, and verifies
stale client-state rejection and held deliveries after offline recovery.
See [backups](docs/BACKUPS.md) for snapshot behavior and restore requirements.
Chromium exercises first-run setup, account administration, webmail, attachments,
cross-account authorization, hostile HTML isolation and mobile navigation.
See [browser development](docs/BROWSER.md) for its testing and rendering policy.
The [Exchange development notes](docs/EXCHANGE.md) describe the experimental
protocols and their separate test suite.

Release packaging uses `scripts/package-release.py`. The Linux release includes
static x86-64 and ARM64 archives, `manifest.json`, its detached signature,
checksums and the installation script. Signing keys remain outside the repository.

Dependency and runtime attributions are included in `THIRD-PARTY-NOTICES.txt` and
every release archive. Regenerate Rust notices using cargo-about 0.9.3 with
`about.toml` and `--all-features`, then run `scripts/generate-notices.py` with its
JSON report and the pinned toolchain. The browser build generates its own
dependency notices, which are included in the combined release notices.
CI also audits Rust and browser dependencies. See the dated
[dependency review](docs/DEPENDENCIES.md) for fixes and tracked maintenance findings.

The MIME parser includes a small, attributed [source patch](vendor/mail-parser/SOLIDMAILER-PATCH.md)
to enforce header allocation limits before decoding untrusted input. Message
sizes and concurrent transfer/JSON budgets also respect the machine's memory
limit. See [resource limits](docs/RESOURCE-LIMITS.md) for the current defaults.

Licensed under [AGPL-3.0-or-later](LICENSE).
