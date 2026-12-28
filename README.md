<h1 align="center">
  <a href="https://www.solidmailer.dev/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/images/solidMailer-on-dark.svg">
      <img src=".github/images/solidMailer-on-light.svg" alt="solidMailer" width="292">
    </picture>
  </a>
</h1>

<p align="center"><strong>Self-hosted email for your domain</strong><br>
A Rust mail server with webmail, calendars, contacts and a separate admin panel.</p>

<p align="center">
  <a href="https://github.com/solidmailer/solidmailer/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/solidmailer/solidmailer?label=release&amp;color=126b5c"></a>
  <a href="https://github.com/solidmailer/solidmailer/actions/workflows/checks.yml"><img alt="Build and test status" src="https://github.com/solidmailer/solidmailer/actions/workflows/checks.yml/badge.svg?branch=main"></a>
  <a href="rust-toolchain.toml"><img alt="Rust 1.100.1" src="https://img.shields.io/badge/Rust-1.100.1-b7410e?logo=rust"></a>
  <a href="docs/INSTALL.md"><img alt="PostgreSQL 19" src="https://img.shields.io/badge/PostgreSQL-19-336791?logo=postgresql&amp;logoColor=white"></a>
  <a href="LICENSE"><img alt="AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-126b5c"></a>
</p>

<p align="center">
  <a href="https://www.solidmailer.dev/">Website</a> ·
  <a href="https://www.solidmailer.dev/install/">Install</a> ·
  <a href="https://www.solidmailer.dev/docs/">Documentation</a> ·
  <a href="https://www.solidmailer.dev/ai/">AI features</a> ·
  <a href="https://www.solidmailer.dev/migration/">Migration</a> ·
  <a href="https://www.solidmailer.dev/changelog/">Changelog</a> ·
  <a href="https://www.solidmailer.dev/contributing/">Contribute</a>
</p>

<a href="https://www.solidmailer.dev/#preview">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/images/webmail-dark.webp">
    <img alt="solidMailer webmail showing folders, a message list and a conversation" src=".github/images/webmail.webp" width="100%">
  </picture>
</a>

## Bring your own AI model

Add [phishing warnings and a webmail assistant](https://www.solidmailer.dev/ai/).
Use local **Ollama** for sensitive mail or connect **OpenAI, Anthropic Claude,
Google Gemini or Venice AI**. Pick a model for each task in **Admin → Integrations → AI**.

Check suspicious payment requests, summarize conversations, translate email and
draft replies for review. AI starts off. You control which mailboxes have access
and how much they can use. [Set up providers and privacy controls](docs/AI.md)

## Install on a fresh VPS

Start with a [supported distribution](docs/INSTALL.md), a public IP address and a domain you control.
Check [network requirements](docs/FIREWALL.md), [disk space](https://www.solidmailer.dev/requirements/) and [idle memory measurements](docs/BENCHMARKS.md) first.

```sh
curl -fLO https://github.com/solidmailer/solidmailer/releases/download/v0.3.4/install_solidmailer.sh
sudo sh install_solidmailer.sh --version 0.3.4
```

1. Open `https://YOUR_VPS_IP:8443/setup`. Match the certificate fingerprint to the installer output before entering the one-time token.
2. Choose a server hostname, create the administrator and configure TLS. Add your first domain and mailbox.
3. Publish the DNS records shown under **Admin → Domains**. Run **Check DNS** and `sudo solidmailer doctor`.

Fresh installs include PostgreSQL 19, Rspamd and [ClamAV](docs/ANTIVIRUS.md) with automatic signature updates.
Plan for 4 GiB RAM and 5 GiB free under `/var` before installation.
Add `--without-clamav` or `--without-rspamd` to skip either scanner. You can combine both flags.
Use `https://YOUR_VPS_IP:8443/admin/` for management and `https://YOUR_VPS_IP:8443/` for webmail.

Choose [web interfaces](docs/ADMINISTRATION.md#web-interfaces) under **Admin → Settings → Web interfaces**.
Administration and webmail start on. The REST API starts off.
Run `sudo solidmailer doctor --panel` to check admin access.

**Already running v0.2.0 through v0.3.1?** Verify a backup and run `sudo solidmailer update`.
The updater preserves scanner settings, verifies the signed release manifest and checks the new service.
Open **Admin → System → Updates** for package versions and scanner freshness. For installations created before v0.3.0, [register the component worker](docs/UPDATES.md#existing-servers) once.
Version 0.1.0 requires a [separate migration](docs/OPERATIONS.md#move-data).

## What you can run

| Area | Included in v0.3.4 |
| --- | --- |
| [Email](https://www.solidmailer.dev/email-clients/) | Native SMTP, IMAP, POP3 and JMAP with authenticated submission and shared mailboxes |
| [Webmail](docs/WEBMAIL.md) | All inboxes, per-tab mailbox selection, contacts, calendars and files, with an optional separate hostname |
| [Client access](docs/CLIENT-ACCESS.md) | App passwords per device, expiry and server or mailbox protocol controls |
| [Sync](https://www.solidmailer.dev/docs/#protocols) | CalDAV, CardDAV and WebDAV |
| [Mailboxes](docs/MAILBOXES.md) | Multiple domains, aliases, forwarding, Sieve filters, vacation replies and delegation |
| [Administration](docs/ADMINISTRATION.md) | Separate admin accounts, optional two-factor authentication, TLS, Cloudflare DNS checks and log retention |
| [Delivery](docs/MAIL-OPERATIONS.md) | DKIM signing, SPF and DMARC checks, local Rspamd, relay rules and a persistent queue |
| [Optional AI](docs/AI.md) | Phishing explanations, summaries, translations and reply suggestions with per-task models |
| [Protection](docs/PROTECTION.md) | Rspamd and ClamAV, inherited domain and mailbox rules, scanner tests and quarantine trends |
| [Antivirus](docs/ANTIVIRUS.md) | Local ClamAV scans, attachment rules, optional quarantine and stored mail rescans |
| [Server protection](docs/PROTECTION-AND-MIGRATION.md) | Outgoing holds, mailbox spam learning and domain diagnostics |
| [Migration](docs/PROTECTION-AND-MIGRATION.md#copy-from-another-provider) | Resumable IMAP, CalDAV and CardDAV copies in the admin panel |
| [Recovery](docs/BACKUPS.md) | Scheduled encrypted backups, remote copies and mailbox recovery |
| [REST API](docs/API.md) | Optional `/api/v1` for management and mail, disabled by default |

Exchange is excluded from this release. See [client compatibility](https://www.solidmailer.dev/email-clients/) for the scope of testing.

## Operate your server

The `solidmailer` binary runs both the server and its CLI. The web panel uses the same Rust management core.
The service uses a dedicated account, versioned binaries in `/opt/solidmailer`, settings under
`/etc/solidmailer` and private runtime data in `/var/lib/solidmailer`. PostgreSQL holds mail and accounts.

- Add an address under **Admin → Domains → Add email**. Review [routing and shared mailbox access](docs/MAIL-OPERATIONS.md).
- Open **Admin → API** to enable the API, select an admin or mailbox key, restrict IPs, configure Basic Auth or set rate limits.
- Check [mail filtering, delivery diagnostics and monitoring](docs/OPERATIONS.md). Direct outbound SMTP uses IPv4 by default.
- Before setting `outbound_ipv6 = true`, configure the sending IPv6 address, AAAA, reverse DNS and SPF. IPv6-only destinations wait in the queue while IPv6 delivery is disabled. A relay manages its own delivery identity.

## Join the project

Read the [contribution guide](CONTRIBUTING.md) and [roadmap](https://www.solidmailer.dev/roadmap/).
Please [report vulnerabilities privately](https://github.com/solidmailer/solidmailer/security/advisories/new).

## Supported by

<table>
  <tr>
    <td align="center" valign="top" width="25%">
      <a href="https://www.blacktel.io/"><img src=".github/images/blacktel.png" alt="" width="44" height="44"><br><strong>Blacktel</strong></a><br>
      Virtual numbers, calls, SMS and travel eSIMs
    </td>
    <td align="center" valign="top" width="25%">
      <a href="https://www.cryptotraveler.com/"><img src=".github/images/cryptotraveler.png" alt="" width="44" height="44"><br><strong>CryptoTraveler</strong></a><br>
      Book flights and hotels with crypto
    </td>
    <td align="center" valign="top" width="25%">
      <a href="https://www.rockthecoin.com/"><img src=".github/images/rockthecoin.svg" alt="" width="44" height="44"><br><strong>RockTheCoin</strong></a><br>
      Create tokens and NFTs without code
    </td>
    <td align="center" valign="top" width="25%">
      <a href="https://www.whollycrypto.com/"><img src=".github/images/whollycrypto.svg" alt="" width="44" height="44"><br><strong>Wholly Crypto</strong></a><br>
      Self-hosted crypto checkout
    </td>
  </tr>
</table>

[Meet our supporters](SUPPORTERS.md) · [Become a supporter](https://www.solidmailer.dev/supporters/#join)

## Build and test

For development, install Rust 1.100.1, Node.js 26, pnpm 12.29.0, the native build
prerequisites and PostgreSQL 19 with ICU support. Standard PostgreSQL distribution
packages include ICU. Build the browser application first so Rust can embed
its assets in the binary. Installed servers run without Node.js.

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
Independent Python standard-library clients exercise native mail, DAV and JMAP.
The backup test restores PostgreSQL data, checks message bytes, and verifies
stale client-state rejection and held deliveries after offline recovery.
See [backups](docs/BACKUPS.md) for snapshot behavior and restore requirements.
Chromium exercises first-run setup, account administration, webmail, attachments,
cross-account authorization, hostile HTML isolation and mobile navigation.
See [browser development](docs/BROWSER.md) for its testing and rendering policy.
The [Exchange development notes](docs/EXCHANGE.md) describe the experimental
protocols and their separate test suite.

## Release engineering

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
