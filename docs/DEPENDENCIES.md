# Dependency review

The 2026-12-12 review used cargo-audit 0.23.0 and the RustSec advisory database
at commit `9af89d8dc6de67777f9d58b78106c8add835ea2b`. The updated lockfile reported
zero known vulnerabilities. The same day's pnpm audit reported zero browser or
build dependency vulnerabilities. These are dated checks, not a security guarantee;
source review, protocol testing and the other release gates remain required.

The Rust review initially identified 19 advisories. The fixes upgrade the direct
Hickory dependency to 0.26.4 and Ed25519 to 3.0.0, using curve25519-dalek 5.1.0.
DKIM signing and RSA key generation use AWS-LC, removing the older RustCrypto RSA
dependency. Existing PKCS#1 DKIM keys and newly generated PKCS#8 keys remain
readable. An independent DKIM implementation verifies signatures from both formats.
Public DKIM records use SPKI. AWS-LC reads both RSA public key encodings and
OpenSSL independently checks the SPKI export in integration tests.
TLS PEM parsing uses rustls-pki-types directly, removing the unmaintained wrapper.

The review retains two informational maintenance findings:

- [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
  concerns chrono's maintenance status.
- [RUSTSEC-2026-0555](https://rustsec.org/advisories/RUSTSEC-2026-0555.html)
  concerns chrono-tz's maintenance status.

The application, recurrence library and database integration use these date/time
types. A migration to a maintained replacement must preserve calendar recurrence,
time-zone and stored-date behavior. Neither finding reports a security vulnerability;
they remain tracked maintenance work. No vulnerability advisory is suppressed.

CI audits the locked Rust dependencies with a SHA-256-pinned official cargo-audit
binary and a freshly fetched advisory database. It also runs pnpm audit. Dependency
changes require updated license notices and relevant behavior tests, including
mail signatures, TLS, updates and calendar behavior when affected.
