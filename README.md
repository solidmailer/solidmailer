# solidMailer

An open-source Rust mail and collaboration server, with PostgreSQL storage, an
operator CLI, an administration panel and integrated webmail.

**Development status:** v0.0.1 is under construction. No official release has been
published. The installation and update tools are being tested with private test
assets. The complete protocol scope and prepublication review remain release gates.

The v0.0.1 scope includes native SMTP, IMAP, POP3, JMAP, CalDAV, CardDAV and WebDAV,
plus Exchange compatibility through EWS, ActiveSync and MAPI over HTTP. Protocol
names here describe the release goal; see [the roadmap](docs/ROADMAP.md) for the
implementation and interoperability gates.

The `solidmailer` binary provides both the server and its management CLI. The web
panel calls the same Rust management core used by the CLI. Production deployment
will use a dedicated service account and a versioned installation under
`/opt/solidmailer`, with configuration in `/etc/solidmailer`, private runtime data
in `/var/lib/solidmailer`, and PostgreSQL for durable messages and account state.

The installer detects the Linux distribution and CPU architecture, provisions
dependencies, verifies signed release assets and installs a systemd or OpenRC
service. Identity, domains, the first administrator, DKIM records and automatic TLS
are configured through the browser after the initial installation. The CLI updater
verifies an Ed25519-signed manifest, creates a backup and activates a versioned
binary with a health check and a compatible fallback.

For development, install Rust 1.100.1, the native build prerequisites and PostgreSQL
19. Build with `cargo build`. Unit tests run with `cargo test --lib`. Integration
tests require a disposable PostgreSQL server and a database role allowed to create
test databases:

```sh
export SOLIDMAILER_TEST_DATABASE_URL='postgresql://test_user:password@127.0.0.1/maintenance'
cargo test --test core -- --ignored --test-threads=2
```

These tests create and drop uniquely named databases. Use a dedicated test server.
Independent Python standard-library clients exercise native mail, DAV and JMAP;
the backup test restores PostgreSQL data and checks the stored message bytes.
DKIM verification uses the pinned Python dependencies in `tests/requirements.txt`.

Release packaging uses `scripts/package-release.py`. Official Linux binaries must
be static for `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`. Publication
will include archives, `manifest.json`, its detached signature, checksums and the
installation script. Signing keys remain outside the repository.

Dependency and runtime attributions are included in `THIRD-PARTY-NOTICES.txt` and
every release archive. Regenerate Rust notices using cargo-about 0.9.3 with
`about.toml`, then run `scripts/generate-notices.py` with its JSON report and the
pinned toolchain. The frontend dependency notices will be included when added.

The MIME parser includes a small, attributed [source patch](vendor/mail-parser/SOLIDMAILER-PATCH.md)
to enforce header allocation limits before decoding untrusted input. Message
sizes and concurrent transfer/JSON budgets also respect the machine's memory
limit. See [resource limits](docs/RESOURCE-LIMITS.md) for the current defaults.

Licensed under [AGPL-3.0-or-later](LICENSE).
