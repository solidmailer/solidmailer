# Changelog

## v0.3.5 · 2026-12-28

- Export [DKIM public keys](docs/ADMINISTRATION.md#dkim-public-keys) in
  SubjectPublicKeyInfo (SPKI) format for new, existing and staged selectors.
  Existing signing keys and selectors stay unchanged.
- Compare the public key in DNS with the server key. Warn about matching
  legacy PKCS#1 records that some mail receivers reject. Clear cached DNS
  successes and require the compatible format before activating a staged key.
- After upgrading, run **Admin → Domains → Check DNS** for each domain.
  If warned, replace the existing TXT value at the same selector with the
  displayed value. The update does not edit public DNS.

## v0.3.4 · 2026-12-28

- Fix sending and receiving with [ClamAV](docs/ANTIVIRUS.md) when the local
  daemon disables version reporting. Protected items undergo a fresh scan
  whenever the signature generation is unknown. Failed scans still stop delivery.
- Check scanning and version reporting during installation. On new managed
  APT sockets, enable version reporting when the package provides the setting.
- Distinguish a hidden version from an unavailable scanner in Admin, and
  identify antivirus outages in Webmail when the server reports one.

## v0.3.3 · 2026-12-28

- [Admin](docs/ADMINISTRATION.md) and [Webmail](docs/WEBMAIL.md) have distinct
  themes, navigation and sign-ins. Open Webmail from the Admin profile menu.
- Search Admin with Ctrl+K or ⌘K and select a domain once across management pages.
- Switch mailboxes independently in each tab, search all inboxes and sign out
  of one account or all accounts. Shared access still requires a mailbox grant.
- Review [protection](docs/PROTECTION.md) trends and scanner health. Test mail
  and files, tune managed Rspamd and ClamAV and adjust FreshClam frequency.
- Inherit server, domain and mailbox rules. Mixed deliveries isolate held
  recipients, and release rechecks ownership and attachment restrictions.
- Back up before updating. Rollback to older versions checks for active
  protection overrides that the older binary cannot enforce.

## v0.3.2 · 2026-12-23

- Control [web interfaces](docs/ADMINISTRATION.md#web-interfaces) under **Admin → Server settings**.
  Administration starts on both HTTPS ports, webmail starts on and the REST API starts off.
- Choose public HTTPS, management port only, local access over SSH or disabled.
  Panel changes require the administrator password and a fresh authenticator
  code when enrolled. They end active administrator sessions.
- Inspect access with `solidmailer doctor --panel`. Recover locally for 30 minutes
  with `solidmailer doctor --recover-panel` or manage access with `webpanel` and `webmail`.
- API v1 keeps the previous public access setting on upgrade. Manage its HTTPS
  exposure separately in **Admin → API**. The admin host endpoint is now read-only.

## v0.3.1 · 2026-12-22

- Bring your own model with [optional AI](docs/AI.md) in **Admin → Integrations**.
  Choose OpenAI, Anthropic Claude, Google Gemini, Ollama or Venice AI per task.
- Check for phishing manually or after delivery. Webmail explains warning signs
  without changing existing spam, quarantine or antivirus decisions.
- Summarize messages or conversations, translate mail and review replies in the editor.
- Manage encrypted provider keys, local-only mode, masking, mailbox access,
  request caps and estimated budgets. Use the panel, `solidmailer ai` or API v1.
  AI stays off on fresh installs and upgrades.

## v0.3.0 · 2026-12-21

- Manage [component updates](docs/UPDATES.md) under **Admin → System → Updates**.
  See installed and available software, scanner data refreshes and support warnings.
- Queue a signed solidMailer upgrade or an eligible package update with health
  checks. Run `solidmailer update --components --check` from the server.
- Opt in to daily security updates for managed scanners on APT and DNF systems.
  Automatic software upgrades start off. PostgreSQL 19 updates require a manual
  request. Major database changes stay outside the updater.
- Fresh installs register the worker. On existing installations, choose local
  services once with `sudo solidmailer update --components --setup --manage`
  followed by their comma-separated names.

## v0.2.9 · 2026-12-21

- Install [ClamAV and FreshClam](docs/ANTIVIRUS.md) alongside Rspamd by
  default. Use `--without-clamav` or `--without-rspamd` independently.
  Existing installations keep their scanner settings and packages on update.
- Scan incoming, internal and outgoing messages, including scheduled mail
  and external forwards. Check WebDAV files before writing them.
- Block detections and risky attachment types. Optionally quarantine incoming
  items for a fresh scan before release. Defer mail during scanner outages.
- Check signatures, test detection, request updates and rescan stored mail
  from **Security → Antivirus**, the CLI or the optional admin API.

## v0.2.8 · 2026-12-20

- Give each device a [scoped app password](docs/CLIENT-ACCESS.md) with
  optional expiry, last-use information and individual revocation.
- Set server and mailbox protocol permissions or require app passwords
  under **Admin → Protocols**, in the CLI or through the opt-in admin API.
- Separate calendar, address book and file access. Apply client permissions
  to device settings and update discovery records for server policies.
- Support SASL LOGIN and PLAIN with cancellation across IMAP, POP3 and
  SMTP submission. Recheck permissions on open connections.
- Add IMAP LIST-EXTENDED, LIST-STATUS, CHILDREN, SPECIAL-USE, STATUS=SIZE
  and ESEARCH. Existing app passwords keep their access on upgrade.

## v0.2.7 · 2026-12-20

- Pause suspicious external submissions by mailbox. Review recipient
  spikes, permanent failures and outgoing Rspamd verdicts under **Spam**.
  Incoming mail stays available. Release or cancel pending mail after review.
- Learn from webmail feedback and IMAP or JMAP Junk moves per mailbox.
  Inspect filing reasons, review counts, disable learning or clear history.
- Run domain diagnostics with history, optional six-hour alerts, SMTP
  greetings, DNSBL queries and analysis of incoming authentication.
- Copy multiple IMAP accounts, CalDAV calendars and CardDAV address books in
  the migration wizard. Resume interrupted copies and verify local results.
- Extend the CLI and opt-in REST API. Correct the ARC forwarding guide.
  Review [defaults and migration limits](docs/PROTECTION-AND-MIGRATION.md)
  before upgrading. No new public ports or mandatory dependencies.

## v0.2.6 · 2026-12-17

- Pace remote delivery by destination, pause after temporary SMTP replies and
  review local reputation warnings. Choose sender-domain relay chains and
  prioritize transactional sends.
- Discover accounts through Thunderbird Autoconfig, SRV and the PACC draft.
  View manual settings and download an Apple Mail profile in webmail.
- Share team mailboxes under individual logins across IMAP, JMAP, SMTP
  submission and webmail. Manage inherited permissions and shared Sent.
- Restore individual messages under **Admin → Recovery**. Trash and Junk
  now expire after 30 days by default. Existing folder entries get 30 days
  from upgrade. Recovery defaults to 14 days and 256 MiB per mailbox.
- Opt in to Cloudflare DNS-01 for service or wildcard certificates, scheduled
  DKIM rotation with public DNS verification, and DNS monitoring.
- See [mail operations](docs/MAIL-OPERATIONS.md) for setup, limits and CLI commands.

## v0.2.5 · 2026-12-16

- Restore failed forwards and deliveries with attachments to the responsible inbox,
  or request a new delivery from [Queue](docs/OPERATIONS.md#failed-deliveries).
  Failure reports include original message headers. Recovery defaults to 14 days.
- Count active work independently of retained delivery and submission history.
  Expire jobs before connecting to a destination and show expired mail separately.
- Isolate late mailbox quota failures in multi-recipient SMTP transactions.
  Commit each successful local copy and outstanding job together.
- Add IMAP CONDSTORE and QRESYNC, indexed substring candidates, incremental flag
  synchronization and bounded batch reads. No additional database extension is required.
- Drain unreferenced mail in adaptive batches. Show eligible storage in Monitoring
  and keep unrelated maintenance running if one task fails.
- Send meeting invitations, updates, replies and cancellations through the mail queue.
  Respond in [webmail](docs/WEBMAIL.md#meetings), update recurring meetings and
  check free/busy times in webmail or CalDAV. Local sharing is opt-in.

## v0.2.4 · 2026-12-16

- Send to independent destinations in parallel. Limit concurrent deliveries
  per domain, rotate destinations fairly and renew leases during long SMTP
  exchanges. Warn when the queue is delayed or stalled.
- Check mailbox and forwarding quotas at each SMTP recipient. Recheck actual
  storage atomically after DATA.
- Add [retry-safe API sends](docs/API.md#safe-retries-and-delivery-status),
  per-recipient delivery status and optional signed mail webhooks.
- Show [storage usage](docs/OPERATIONS.md#storage) and configurable warnings for
  mail, PostgreSQL and backup volumes. Check available space before backups
  and updates. Rotate old pre-update backups after successful upgrades.
- Default new setups to seven daily encrypted backups. Report off-site backup
  health. Add [guided full recovery](docs/BACKUPS.md#restore-to-a-fresh-vps)
  and optional PostgreSQL point-in-time recovery. Upgrades keep the existing
  backup policy.

## v0.2.3 · 2026-12-16

- Rename the Linux installer to `install_solidmailer.sh`. Existing installations
  still use `sudo solidmailer update`.
- Record SMTP acceptance before closing the session. A slow QUIT response can
  no longer trigger a retry. Allow in-flight deliveries to finish within the
  existing shutdown deadline and retry DNS initialization after startup errors.
- Apply each recipient's Junk rules before combining external forwards to the
  same address.
- Keep a message restored by IMAP when an older POP3 session commits deletions.
  Synchronize thread deletions after IMAP expunge and folder changes after
  moving mail into a folder that already contains it.
- Prevent webmail from reopening the old copy of a scheduled draft while a
  slow folder refresh is pending.
- Protect required mail folders and [restore missing roles](docs/MAILBOXES.md#required-folders)
  on upgrade. Existing folders and messages stay in place.
- Preserve the last successful rollback target after a failed upgrade. Check
  the rollback directory before stopping the service.

## v0.2.2 · 2026-12-16

- Add a [management API](docs/API.md) at `/api/v1` for server status, domain
  and mailbox provisioning, alias management and delivery queue retries.
- Keep the API off by default. Enable it in the first-run wizard or **Admin →
  API**, with optional Basic Auth separate from the browser login.
- Add mailbox keys for sending, receiving or both. Poll folders by UID, read
  messages, send text or HTML, and upload or download attachments.
- Share administration and webmail actions with the API. Full webmail keys
  can manage folders, drafts, rules, spam, contacts, calendars, files and
  JMAP requests for one mailbox. Administration keys remain separate.
- Create and revoke named keys in **Admin → API**. Keys start read-only.
  Set allowed IPv4 and IPv6 addresses or CIDR networks and a per-IP rate
  limit. The default is 60 requests per minute.
- Preserve generation 6 updates from v0.2.0 and v0.2.1. Offline database
  recovery disables the API and clears keys.

## v0.2.1 · 2026-12-15

- Fresh installs include local Rspamd scanning by default. Omit the old
  `--with-rspamd` flag from install scripts. Use `--without-rspamd` with
  the installer or `solidmailer init` to skip scanning.
- Updating from v0.2.0 keeps database generation 6, installed packages and
  existing spam settings unchanged.

## v0.2.0 · 2026-12-15

**Fresh installation required.** This release uses generation 6. Keep existing
generation 5 servers on compatible software. Read [installation](docs/INSTALL.md)
and [moving data](docs/OPERATIONS.md#move-data) before changing servers.

### Webmail

- Compose plain or formatted messages with inline images, attachments,
  signatures, templates, automatic drafts, scheduling and optional undo send.
- Add conversations, reply all, forwarding, print, search across folders,
  bulk actions, drag and drop, keyboard shortcuts and browser notifications.
- Manage contacts, invitations, calendar events and files from the same
  collections as DAV clients. Add personal filters, vacation dates, spam
  preferences, account switching, optional two-factor authentication and
  device history.
- Add light, dark and system themes, an installable webmail client, additional
  hostnames and site branding. Include an English build-time catalog for
  webmail, administration and setup.

### Mail delivery and operations

- Evaluate inbound SPF, DKIM and DMARC. Add ARC and SRS for forwarding,
  DKIM rotation, DMARC summaries and outbound reputation statistics.
- Integrate optional Rspamd and ClamAV with scoring, quarantine, reporting
  and sender exceptions. The default installation needs neither scanner.
- Add MTA-STS, TLS-RPT, DNSSEC-based DANE, relay configuration, delivery
  tracing, mailbox and domain caps, configurable retries and disk reserves.
- Group administration tools by task. Add hostname and port controls, separate
  site certificates, graphs, audit search, provider alerts, update history,
  health checks, Prometheus metrics, database analysis and graceful restart.
- Schedule verified encrypted backups with retention, S3-compatible copies
  and mailbox restore. Import IMAP, MBOX, EML, vCard, iCalendar and CSV
  accounts. Export MBOX and EML and resume interrupted imports.

### Setup and management

- Offer a dedicated webmail hostname in the setup wizard and **Admin → Webmail**.
  Redirect the original root to the standalone client while keeping setup and
  administration on the server. Add optional, independent webmail Basic Auth,
  mailbox sign-in and local CLI controls. See [standalone webmail](docs/WEBMAIL.md).
- Include the new hostname in automatic certificate requests, manual certificate
  checks, public DNS diagnostics and Cloudflare record previews.
- Set up an independent server administrator, hostname and time zone. Adding
  mail domains and mailboxes can wait until after setup.
- Choose automatic Let’s Encrypt without a contact address, manual import or
  deferred TLS. Send optional alerts for certificate, storage and delivery issues.
- Separate administration and webmail logins. Manage server administrators,
  verify external recovery addresses and optionally enable authenticator codes
  for server and delegated administrators. Add local CLI recovery commands.
- Show a setup checklist with current domain, mailbox, service address, TLS and
  DNS status. Route postmaster and abuse to a chosen mailbox or the first new
  mailbox. Remove empty domains independently of administrator accounts.
- Require a fresh database for generation 6. Configured generation 5 servers
  stay on compatible releases.

## v0.1.0 · 2026-12-14

- Manage domains and mailboxes from one screen. Add addresses using a domain
  selector and search accounts, aliases and forwarders by domain or address.
- Display actual mailbox and aggregate domain usage alongside quotas. Rename
  accounts with optional alias retention, suspend them and permanently delete
  suspended mailboxes after confirmation and dependency checks.
- Reassign aliases, set expiration and control receiving and sending separately.
  Set a default webmail sender and reply from a matching recipient identity.
- Add mailbox and standalone forwarding to multiple local or confirmed external
  recipients, with optional local copies, loop checks and local bounce handling.
- Enable plus addressing by default, with a per-domain switch and an optional
  catch-all mailbox. Exact and disabled addresses retain precedence.
- Add scheduled vacation replies with sender cooldowns, and server-side Sieve
  filtering for local filing, flags, keeping and discarding mail.
- Delegate selected domains to ordinary accounts while reserving privileged
  accounts and server settings for server administrators.
- Extend the CLI with mailbox lifecycle, routing, delegation, forwarding,
  sender, Sieve and autoresponder commands. See [mailboxes](docs/MAILBOXES.md).

- Add per-domain public DNS diagnostics for MX, SPF, DKIM, DMARC, server addresses
  and reverse DNS, with configurable expected public VPS addresses.
- Add Cloudflare API connections to the overview, encrypted token storage,
  per-domain Cloudflare DNS previews, and automatic addition of missing mail
  records while preserving existing records and reporting conflicts.
- Add an administration log viewer with category, severity and retention controls,
  pagination, automatic expiry, configurable event-count and storage budgets, and
  dropped-event accounting during capture overload or storage outages.
- Configure hourly console-log rotation and cron scheduling on new OpenRC installations.
- Fix Alpine PostgreSQL initialization and OpenRC log creation on fresh installs.
  The updater now finds Alpine's system copy of `setcap`.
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

## v0.0.2

- Enable first-run setup, webmail and management through the VPS IP on HTTPS 8443.

## v0.0.1

- Initial Linux release with native mail and DAV services, webmail,
  PostgreSQL storage, installation script and signed CLI updates.
