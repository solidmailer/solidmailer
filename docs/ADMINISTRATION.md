# Administration tools

For mailbox and domain operations, see [mailboxes and routing](MAILBOXES.md).
Older `/#admin/...` bookmarks open the canonical `/admin/#admin/...` portal in
the shared-host configuration. When webmail has a dedicated hostname, use the
server’s direct `/admin/` URL.

See [operations](OPERATIONS.md) for traffic tracking, site certificates,
the optional admin hostname, alerts, spam quarantine, updates and migration.
Use [Backups](BACKUPS.md) to create and verify an encrypted snapshot.

## Navigate Admin

Open `/admin/` or the dedicated admin hostname. Use **Ctrl+K** or **⌘K**
to find a page. Collapse the sidebar on desktop or open the menu on mobile.
Use **Open Webmail** in your profile menu to open the configured mailbox
site in another tab. **Settings → Webmail settings** controls the site itself.

Choose a domain in the header to narrow address management, DNS, protection,
tracking and logs. Select **All domains** to clear the filter. The browser
remembers the last choice for this administrator. Some records, including
older logs, may have no domain. Use the unfiltered view to find them.
Server-wide controls are marked separately. The header does not grant
access beyond the administrator’s assigned domains.

Use [Protection](PROTECTION.md) for inherited filtering, scanner health,
test messages, quarantine and managed scanner configuration.

## Web interfaces

Open **Admin → Settings → Web interfaces** as a server administrator.
New servers enable administration on 443 and 8443, enable webmail and leave
the REST API off. First-run setup stays available until you finish it.

| Administration panel | Access after setup |
| --- | --- |
| Public HTTPS | Port 443, optionally with a dedicated admin hostname. Port 8443 is also enabled by default. |
| Management port only | Port 8443. Restrict it to trusted addresses in the firewall. |
| Local only | Direct loopback on the management listener, for example via SSH. |
| Disabled | The panel and its browser endpoints return 404 on all hosts. |

Select **Review changes**. Confirm with your current password and, if enrolled,
a fresh six-digit authenticator code. Changing the panel signs out all server
and domain administrators and clears browser unlocks. Keep CLI access.
Turning off webmail ends mailbox browser sessions across all sites. Both
switches preserve hostnames and extra passwords. SMTP, IMAP, POP3, JMAP, DAV
and certificate renewal keep running.

The [REST API](API.md) has its own switch and public listener policy. An
enabled API remains usable with existing keys when the panel is off. Check
**Admin → API** before closing the panel. Disabling a web interface leaves
the shared HTTPS listener running for other services.

### Check or recover panel access

```sh
sudo solidmailer doctor --panel
sudo solidmailer doctor --recover-panel
```

The first command reports the active mode, saved scope, listener addresses,
local TCP reachability, active administrator count and recovery instructions.
The second adds up to 30 minutes of loopback access if needed. It preserves
your normal policy, administrator password, optional management password and
two-factor authentication. Use the SSH command in the report from your workstation.
For the default IPv4 listener, replace `USER@SERVER` with your SSH login.

```sh
ssh -N -L 127.0.0.1:18443:127.0.0.1:8443 USER@SERVER
```

Keep the tunnel open and visit `https://127.0.0.1:18443/admin/`. Check the
server certificate fingerprint before entering credentials. Local access needs
a separate management listener bound to loopback or a wildcard address.
Keep reverse proxies away from the management listener. If the service is down,
check `sudo solidmailer status` and the listener configuration first.

### CLI controls

```sh
sudo solidmailer webpanel status
sudo solidmailer webpanel disable
sudo solidmailer webpanel enable --for 30m
sudo solidmailer webpanel enable --mode local
sudo solidmailer webmail status
sudo solidmailer webmail disable
sudo solidmailer webmail enable
```

Each line is a separate operation. Plain `webpanel enable` restores the saved
scope, which can include public HTTPS. Choose `--mode public`, `restricted`
or `local` to change it. Explicit public mode enables both listeners. A
duration from 1 second to 24 hours (`30s`, `30m`, `2h`) closes the panel
when time runs out, including across restarts. `webpanel disable` cancels
temporary and recovery access immediately. Use [account recovery](#recovery-and-local-access)
if you also lost your administrator credentials.

## AI integration

In **Integrations → Configure AI**, select a model for each task, limit access
to specific domains or mailboxes and review usage. [AI setup and data sharing](AI.md)
covers the local-only option and hosted providers. AI starts off.

## Management API

Use **Admin → API** for `/api/v1` access, named keys, optional Basic Auth,
allowed IPs and per-IP rate limits. Only server administrators can manage
these settings. The API starts disabled. Choose a server administration
permission or bind a key to one mailbox for sending, receiving or full
webmail. See the [API guide](API.md).

## Administrator accounts

After [first-run setup](INSTALL.md), use `/admin/` for the administration panel.
The sign-in page and its session are separate from webmail at `/`. Signing out
of one leaves the other signed in. Browser sessions last up to 12 hours.

| Access | Sign in with | Scope |
| --- | --- | --- |
| Server administrator | Username and password | Every domain and server setting, with no mailbox required |
| Domain administrator | Delegated mailbox address and password | Assigned domains and ordinary mailboxes within those domains |
| Webmail | Full mailbox address and password | That mailbox, its sender identities and personal settings |

Use **Server admins** to create or suspend independent operators. Suspensions
end active panel sessions. You cannot suspend yourself. Use **My profile** to
edit your display name, recovery address or password. A password change ends
all administration sessions for that username. Mailbox application passwords
cannot sign in to the panel. Domain grants are managed in **Domains → Manage
domain → Administrators**. Removing a grant ends delegated panel sessions.

### Webmail address and browser password

**Admin → Webmail settings** is available to server administrators. Assign a hostname,
set or rotate the optional shared browser password, or return to the server
address. This controls the web client for all domains. Mail clients still
connect to the server hostname. See [standalone webmail](WEBMAIL.md) for the
DNS requirements, certificate settings and CLI.

### Optional two-factor authentication

Choose **My profile → Set up authenticator** and confirm your current password.
Scan the QR code or enter its key into a TOTP authenticator. Enter the current
six-digit code within ten minutes to finish. Enrollment is optional and applies
to administration only. Use a fresh code on the next sign-in. Webmail, SMTP,
IMAP, POP3, JMAP and DAV use their existing mailbox credentials. A shared
[management password](MANAGEMENT-ACCESS.md) can also gate the portal separately.

The server generates the QR code locally. Each authenticator key is encrypted
with the installation's credential key. Preserve it in your [backup](BACKUPS.md).
To disable two-factor authentication, confirm your password and a fresh code.

### Recovery and local access

To use email recovery, save an address hosted outside this server and choose
**Send verification code**. Enter the emailed code in **My profile**. Change
any affected recovery address before hosting that domain locally. **Forgot
password?** works for server administrators with a verified address. Each code
expires after 15 minutes and works once. Password recovery leaves an enrolled
authenticator in place. Email delivery requires a working outbound mail path.
Before you add a domain, server mail uses `postmaster@` followed by the server
hostname and has no DKIM signature. External providers may filter it.

Local operators can use the installed CLI even without outbound mail.

```sh
sudo solidmailer admin list
sudo solidmailer admin add sam --name Sam --recovery-email sam@outside.example
sudo solidmailer admin disable sam
sudo solidmailer admin enable sam
sudo solidmailer admin reset-factor sam
sudo solidmailer admin reset-factor delegate@example.org
sudo solidmailer admin recover sam
```

`reset-factor` removes the selected authenticator and revokes console sessions.
`recover` replaces a server administrator’s password, enables the account,
clears the recovery address and authenticator and revokes existing sessions.
Verify an address and enroll again if needed. Password commands prompt locally
or accept `--password-stdin` for automation. `solidmailer recover` without
`admin` is a different command for completing an offline database restore.

### Setup checklist and notifications

The overview links to TLS, domains, mailboxes, the two service addresses and
public DNS checks. A successful DNS check counts for 24 hours. Changing the
server hostname, webmail hostname or expected DNS addresses clears the previous result. Run **Check DNS**
for each domain after publishing changes.

**Authentication → Identity & renewal** controls the server time zone and optional
alert email. Save an address and use **Send test** to check delivery. A local
mailbox or external address can receive alerts for certificate failures, recent
failed deliveries, or a data volume or mailbox at 90% usage. Each category is
limited to one alert per day. Times in notifications use the configured zone.
Alerts and recovery both rely on the server’s own mail delivery path.

## Domains and public DNS

Choose **Administration → Domains → DNS settings** and enter this VPS's public
IPv4 and, when configured for mail, IPv6 address. These are expected addresses
for diagnostics and DNS automation; this form does not configure network
interfaces or enable IPv6 outbound delivery.

Each domain has **Check DNS** and **Check Cloudflare** actions. The public check
compares MX, SPF, the active DKIM selector, DMARC, hostname addresses and reverse
DNS against the server's settings. It accepts a stricter DMARC policy and an SPF
record that also includes other senders while authorizing this server's MX hosts.
Results show expected and observed records, failures, warnings and lookup errors.
The checker verifies the generated mail configuration; it is not a full SPF
policy evaluator or an external SMTP delivery test.

Set reverse DNS with your VPS provider. Cloudflare cannot set the address owner's
PTR record. Recent changes can remain in recursive DNS caches until their TTLs
expire. A passing DNS check does not verify firewalls, provider SMTP restrictions,
IP reputation or actual delivery.

### DKIM public keys

From v0.3.5, solidMailer displays RSA public keys in SubjectPublicKeyInfo
(SPKI) format. This includes domains created before the upgrade and keys
waiting for activation. The private key and selector stay the same.

1. In **Admin → Domains**, run **Check DNS** for each domain.
2. If the DKIM row warns about an older key format, copy the complete
   **Expected** value, beginning with `v=DKIM1`. In Cloudflare or your DNS
   provider, **edit the existing TXT record** at the exact name shown, for
   example `sm1._domainkey.example.com`. Keep a single TXT record at that
   selector. DNS may show the value in several quoted chunks.
3. Wait for the previous DNS TTL to expire and check again. For an end-to-end
   check, send a new message to a mailbox you control and look for `dkim=pass`
   for your domain in the receiver’s `Authentication-Results` header.

An older PKCS#1 value can represent the same public key, yet some receivers
cannot load that encoding. **Check Cloudflare** flags this as a conflict for
manual review. Adding missing records never overwrites it. Publish the SPKI
value for a staged selector before activating it. Keep the prior selector
published during its seven-day overlap.

## Cloudflare

Open **Admin → Integrations → Cloudflare**. Create a scoped API
token with **Zone Read** and **DNS Edit** permissions for the zones containing
your mail domains and mail hostname, then connect it. A domain using a hostname
in another zone requires access to both zones. The connection verifies that at
least one active zone is readable; write permission is exercised when adding
records. See [Cloudflare token creation](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)
and the [DNS records API](https://developers.cloudflare.com/api/dns/records/methods/create/).

The token is encrypted using the installation's private credential key. It is
never returned by the API or stored in browser storage. Replacing the token
changes its connection version. Disconnecting removes the stored credential.
Database backups must retain `keys/app-credentials-v1.key`; startup, backup and
restore checks verify this key against stored provider credentials.

For each domain, **Check Cloudflare** shows a plan with correct, missing and
conflicting records. **Add missing records to Cloudflare** applies that plan.
Mail-host A and AAAA records are included when expected public IPs have been set;
they use DNS-only mode. Existing records, valid broader SPF policies and stricter
DMARC policies are preserved. Conflicts are shown for manual review in Cloudflare.
TXT character strings are normalized and generated signing keys are split into
DNS-sized quoted strings. See [Cloudflare's TXT guidance](https://developers.cloudflare.com/dns/faq/#why-does-my-txt-record-show-a-double-quote-in-the-middle-of-the-value).

The server refreshes the provider state before applying a plan. If it changed,
run the check again. After a partial network/provider failure, run the check again
to see which additions succeeded before retrying. Changing records through the
panel requires an administrator account and any enabled management gate.

## Logs

**Administration → Logs** shows recent operational and administrative events.
Filter by category, refresh the list or page through older retained events.
**Log settings** controls each category's capture switch, minimum severity and
retention from 1 to 365 days. Settings take effect without restarting the server.
Authentication and administrative events default to 30 days; other categories
default to 14 days. The initial limits are 20,000 events and 20 MiB of event data.

The capture queue is bounded. A background worker expires old events and removes
the oldest entries when an overall limit is reached, normally within two seconds.
Administrative audit history is also bounded. If capture or storage is busy,
excess events are counted and a warning is recorded when storage recovers.
Disabling a category stops new events; retained entries expire normally.
Retention is a maximum age; a storage limit can remove entries sooner.

The log store includes listener, TLS, delivery and protocol diagnostics, HTTP
status metadata, authentication outcomes and administrative actions. Raw error
fields, passwords, API tokens, mail bodies and raw protocol traffic are excluded.
Operational metadata can include IP addresses, record names and audit targets.
Only administrators can access the logs and settings.

These controls apply to the PostgreSQL event store. PostgreSQL indexes, WAL,
temporary files and operating-system journals require their own space budget.
Console diagnostics remain available through the service manager. New OpenRC
installations install logrotate and an hourly rotation job for the console log,
rotating at 4 MiB with three compressed archives and a 14-day archive-age policy.
The installer enables an available `crond` or `cron` OpenRC service. Custom OpenRC
systems using another scheduler must run the installed hourly job themselves.
Systemd installations use the operating system's journal controls.

## Profile and protocol information

The profile badge above the logout button opens account settings. The separate
Account entry in the main left navigation has been removed. The `/#settings`
address continues to work.

**Administration → Protocols** reads this installation's listener configuration
and displays enabled protocols, actual ports, TLS modes, discovery URLs and
client setup guidance. Use your full email address as the client username and
create an app password in webmail. Use **Client access** to restrict protocols,
require app passwords or revoke a lost device for a mailbox. See
[client controls](CLIENT-ACCESS.md) for examples. Check the provider firewall
separately for external reachability.
Exchange compatibility remains disabled in the default build.
