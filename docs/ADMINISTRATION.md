# Administration tools

These additions are unreleased. The published v0.0.2 binaries do not include them.
Older `/#admin/...` bookmarks open the canonical `/admin/#admin/...` portal in
versions that include the new management tools.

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

## Cloudflare

Open **Administration → Overview → Connect external APIs**. Create a scoped API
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
generate an application password from your profile. The page reports configured
listeners; it does not claim that a provider firewall permits external access.
Exchange compatibility remains disabled in the default build.
