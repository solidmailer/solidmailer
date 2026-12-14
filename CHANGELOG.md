# Changelog

## Unreleased

- Add per-domain public DNS diagnostics for MX, SPF, DKIM, DMARC, server addresses
  and reverse DNS, with configurable expected public VPS addresses.
- Add Cloudflare API connections to the overview, encrypted token storage,
  per-domain Cloudflare DNS previews, and automatic addition of missing mail
  records while preserving existing records and reporting conflicts.
- Add an administration log viewer with category, severity and retention controls,
  pagination, automatic expiry, configurable event-count and storage budgets, and
  dropped-event accounting during capture overload or storage outages.
- Configure hourly console-log rotation and cron scheduling on new OpenRC installations.
- Move account settings from the main left navigation to the profile badge above
  the logout button.
- Add a Protocols administration page with configured ports, TLS modes, discovery
  URLs and client connection guidance.

- Add an optional separate management password, disabled by default, configurable in
  Administration → Security → Management access and through the local
  `solidmailer management-access` CLI. The `/admin/` portal and administration API
  share the gate on every HTTPS listener. Administrator account login is still required.
- Add revocable, time-limited management cookies and local CLI recovery when the
  additional management password is lost.
- Offer an unlock action when management access expires in an already-open panel.
- Clear management access cookies during offline database recovery while preserving
  the configured gate credentials.
- Correct browser API authentication challenges so the normal sign-in screen does
  not cause an unexpected browser Basic Auth prompt. Native JMAP and DAV authentication
  continues to use its existing challenge.
- Preserve older administration hash links by sending them to `/admin/`.

These changes have not been released. The current published release is v0.0.2.
