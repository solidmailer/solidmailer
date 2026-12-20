# Mail operations in solidMailer 0.2.8

All five features use the installed server, CLI and PostgreSQL. No additional services
are required. The optional public API stays off unless an administrator enables it.

## Connect a device

In webmail, open the profile icon and **Connect your device**. Use the complete
mailbox address as the username. Create a [device app password](CLIENT-ACCESS.md) in Account settings.
This is required with two-factor authentication or an app-password-only policy. The Apple Mail profile contains the
username, server and ports. It is unsigned and contains no password. Review it
before installing it. Apple profiles require IMAP and submission over implicit TLS.

In **Admin → Domains → DNS settings**, set the server IP addresses. Review
**View DNS records** for each domain. Publish DNS-only records for
`autoconfig.example.org` and `ua-auto-config.example.org` and make sure both
names have publicly trusted HTTPS certificates. The Cloudflare plan includes
these records and uses CNAMEs to the primary mail host when no IP is configured. **Check Cloudflare** can add
missing records after review. It leaves conflicting records in place.

| Service | Discovery |
| --- | --- |
| Thunderbird | `https://autoconfig.example.org/mail/config-v1.1.xml` or `https://example.org/.well-known/autoconfig/mail/config-v1.1.xml` when the domain itself points here |
| PACC | `https://ua-auto-config.example.org/.well-known/user-agent-configuration.json` and the matching SHA-256 digest in the `_ua-auto-config` TXT record |
| Service discovery | SRV for enabled IMAPS, POP3S, submissions, submission, CalDAV and CardDAV listeners |

PACC follows [draft-ietf-mailmaint-pacc-05](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-pacc-05).
Client support varies. PACC advertises standard TLS ports only. Check the TXT
digest again after changing the hostname or listeners. A stale digest must
be replaced manually. SRV records advertise the actual configured ports.
The server never looks up an individual mailbox to generate discovery responses.

## Shared mailboxes

Create a mailbox such as `support@example.org` under **Mailboxes**. Open
**Shared mailboxes → Share mailbox** and enter its primary address. Add a
member using their own mailbox on the same domain. All folders, including
existing messages, Drafts, Trash and Sent, are shared. Use a dedicated team
account and keep its password private.

Members choose the account above their folders in webmail. A manager can edit
members under Account settings. **Manage access** is a trusted role that can
grant other rights. Stopping sharing revokes all grants and leaves mail intact.

| Grant | IMAP ACL letters | Effect |
| --- | --- | --- |
| Read | `lr` | Required for every member |
| Flags | `sw` | Change read state and other message flags |
| Add and move | `i` | Append, copy or move within the team account |
| Send as | `p` | Submit as the primary team address and use shared Sent |
| Delete | `te` | Mark deleted and expunge messages |
| Folders | `kx` | Create and rename. Folder deletion also requires Delete |
| Manage access | `a` | Edit membership and rights |

IMAP exposes `Shared/support@example.org/INBOX` and its sibling folders.
Use MYRIGHTS, GETACL and LISTRIGHTS to inspect rights. SETACL and DELETEACL
apply at the team INBOX only, with inherited permissions across the account.
Paired rights must be set together. Use a separate account for different
audiences. Cross-account moves are unsupported.

JMAP advertises each accessible team as a separate account with mailbox
`myRights`. Managers can request `shareWith` in Mailbox/get. Change grants
through the panel, CLI, IMAP ACL or management API. The event stream accepts
`accountId` for a team. Full-webmail API keys stay bound to the original
mailbox for JMAP calls. Native SMTP submission accepts the team address for
both envelope and From with the member's credentials and saves a shared Sent
copy. Disable extra client-side Sent copies if the client saves a duplicate.
Scheduling remains available on personal accounts.

## Expiry and recovery

**Admin → Recovery → Retention settings** applies to all mailboxes. The
defaults are 30 days in Trash, 30 days in Junk, then up to 14 days of recovery
after final removal with 256 MiB per mailbox. On upgrade, the clock starts at
migration for existing folder entries. A folder period of zero turns off that
folder's expiry. Moving an old message into Trash starts a fresh period.

Recovery applies when the last folder membership is removed, including
permanent deletes and expunges. It uses the original stored message. The
recovery budget is separate from mailbox quota. Oversized messages skip
recovery and the oldest copies expire first when space runs out. Setting
either recovery value to zero disables recovery. Smaller limits can remove
existing copies permanently. Housekeeping purges expired data in batches.

Search by mailbox, sender or subject and choose **Restore** to put the message
back in the original Inbox with its original receipt time. The account must
be active with enough quota. Only server administrators can restore deleted
mail. Deleting the account removes its recovery copies. Use **Queue** for failed
deliveries and encrypted backups for disaster recovery.

## Outbound delivery

In **Admin → Routing**, add a destination like `gmail.com`, `outlook.com` or
`yahoo.com`. Each exact recipient domain has its own deliveries-per-minute
limit. Zero removes the fixed limit. SMTP 4xx responses pause new attempts to
that domain from 30 seconds up to 30 minutes. Successful delivery after the
pause resets the backoff. Other domains and local delivery continue.

Choose a hosted sender domain or `*` for unmatched senders. An exact route
wins. With zero relays the default transport applies. Otherwise, solidMailer
tries up to four TLS relays in order. It falls back only during connection,
TLS negotiation or login. After MAIL starts it never switches relays in that
attempt. An unavailable route stays queued. Relay credentials are encrypted
and tied to that domain and relay configuration.

Transactional messages have a five-minute head start within each destination.
Older normal mail still gets a turn. Traffic limits, queue expiry and destination
fairness still apply. The seven-day view uses retained outbound events. Warnings
indicate an active pause, at least three failures representing 5% or more of
completed attempts, or at least five deferrals representing 25% or more of all
attempts. These are local indicators. They do not measure a provider's internal
reputation score.

## Domain automation

Under **Admin → Domains → Automation**, enable monitoring to check records
every six hours. Errors retry hourly. Changes and failing checks appear in DNS
logs and use **Notifications → Services** when enabled. Repeated alerts of
the same type for a domain are limited to one per day.

Certificate and DKIM automation are off by default. Connect a Cloudflare token
with zone read and DNS edit for the relevant zones. Enable only the operations
you want. For certificates, accept the Let's Encrypt subscriber agreement.

- **Service hostnames** requests individual certificates for discovery names and
  configured webmail, administration and MTA-STS names under the domain.
- **Wildcard** requests `*.example.org` for HTTPS. Wildcards cover one label.
  Deeper service names receive individual certificates. Manually installed
  certificates take precedence. The primary mail certificate keeps its server
  TLS setting. Automatic orders use DNS-01 for enrolled names and HTTP-01 for
  unenrolled names. Keep port 80 reachable for any HTTP-01 names.
- DNS-01 creates a temporary TXT value, checks propagation, and removes only
  the Cloudflare record it created. Cleanup retries after interrupted orders.
- Choose 30–730 days for scheduled DKIM rotation. The server stages a new
  selector and publishes only a missing TXT value. It changes signing keys
  only after a unique matching public DNS answer. The previous selector stays
  in the record plan for seven days. Remove obsolete public TXT records
  manually after the overlap. Zero restores manual rotation.

## CLI examples

Run these commands on the server. Each `--apply` reads one JSON object from
standard input. Omit it to inspect current settings. Use a private input file
for authenticated relays. See [API fields](API.md#mail-operations).

```sh
sudo solidmailer routing
echo '{"kind":"destination","domain":"gmail.com","per_minute":30}' | sudo solidmailer routing --apply
echo '{"mailbox":"support@example.org","enabled":true}' | sudo solidmailer teams --apply
echo '{"mailbox":"support@example.org","member":"alex@example.org","rights":"lrswip"}' | sudo solidmailer teams --apply
sudo solidmailer retention
sudo solidmailer deleted --search support@example.org
sudo solidmailer deleted --restore MESSAGE_UUID
sudo solidmailer automation example.org
```
