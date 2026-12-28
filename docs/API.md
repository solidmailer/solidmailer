# solidMailer API v1

Use `/api/v1` to administer the server or work with an individual mailbox.
The API starts **off** on fresh installations and upgrades.
Webmail, the administration panel, the CLI and mail clients work independently.

## Enable access

1. In the setup wizard, open **Security** and check **Enable API access**, or sign in as a server administrator and open **Admin → API**.
2. In **Admin → API**, choose the allowed IPs, requests per minute and optional
   Basic Auth. Click **Save API settings**. Changes take effect without a restart.
3. Click **Create key** and choose the narrowest permissions that fit the
   integration. For mailbox permissions enter its primary email address.
   Click **Generate key** and copy the key now. Only its hash is stored.

| Permission | Access |
| --- | --- |
| Administration · Read only | Default. Server inventory, settings, monitoring and logs across domains. |
| Administration · Read and write | Also permits server configuration, provisioning, mailbox administration and routing changes. |
| Mailbox · Receive only | List folders, poll messages and download bodies and attachments. |
| Mailbox · Send only | Send messages as one mailbox or one of its authorized sending aliases. |
| Mailbox · Send and receive | Both message permissions. |
| Mailbox · Full webmail | Also edit messages, folders, drafts, filters, contacts, calendars and files, and use JMAP. |

Use separate keys for administration and message access. A mailbox key is
bound to one account. Changing its primary address, suspending the mailbox
or deleting it revokes that key.

The page shows the base URL for the current host. Use HTTPS with a matching
certificate. When enabled, v1 runs on the management listener (8443) and
optionally on public HTTPS (443). A dedicated admin hostname also selects
the public hostname for v1. Webmail-only hostnames never serve v1.

Starting with v0.3.2, **Admin → API** controls public API access independently
of the panel. Upgrading copies your prior public restriction. Changing the
panel mode leaves v1 available on its configured listeners. Turning off v1
stops API calls and clears the pending webhook backlog. Re-enabling it
reactivates existing keys and access rules.

## Make a request

Send the key in `X-API-Key`. In Bash, this example prompts once and passes the
header to curl through standard input. Change the hostname to your server.

```sh
base=https://mail.example.com:8443/api/v1
read -rs -p 'API key: ' api_key
printf '\n'
printf 'X-API-Key: %s\n' "$api_key" | curl -fsS --header @- "$base/"
```

If **Also require Basic Auth** is on, send the same header and add the API
username. Curl will prompt for the API password.

```sh
printf 'X-API-Key: %s\n' "$api_key" | curl -fsS --user automation --header @- "$base/"
```

Without Basic Auth you may instead send `Authorization: Bearer <key>`.
Use one key header per request. Keys in the URL, browser cookies, panel
passwords and mailbox credentials do not authenticate v1 requests. Run
`unset api_key` when you finish the examples.

## Access controls

| Control | Behavior |
| --- | --- |
| API key | Required. Each key belongs to a server administrator and grants only its selected permissions. Use a separate name per integration, up to 100 keys per server. |
| Basic Auth | Optional second credential, shared across API clients. Use a separate username and a password of 12 to 1024 bytes. Leave the password blank when editing to keep it. Turning off Basic Auth removes the password. |
| Allowed IPs | Empty allows any source to try authentication. Otherwise list up to 128 IPv4 or IPv6 addresses or networks, one per line or separated by commas. Examples include `192.0.2.10` and `2001:db8::/48`. |
| Rate | Defaults to 60 requests per minute per IP. Choose 1 to 6000. Each IP gets a 60-second window starting at its first request, shared by all keys and listeners in one server process. Failed authentication counts. Windows reset on policy changes and service restart. |

IP checks use the direct TCP peer. Behind a reverse proxy the proxy address
counts for both controls. Forwarded headers do not change this. Apply any
per-client limits at the proxy in that configuration.

**Revoke** permanently removes one key. To rotate a key, create a replacement,
switch the integration, then revoke the old key. Disabling the API pauses all
keys and retains settings. Suspending a server administrator revokes their
keys. Completing an offline database restore disables the API and clears keys.
Domain administrators cannot manage API access.

## Server inventory

All paths below are relative to `/api/v1`. Use JSON with
`Content-Type: application/json` except where file bytes are specified.
Start with `GET /api/v1` using any key to see its `scope`, `mailbox` and
`resources`. The following inventory and provisioning operations use
administration keys and accept bodies up to 16 KiB.

| Method and path | Result |
| --- | --- |
| `GET /` | API version, scope, mailbox and available resources. The base path with no trailing slash also works. |
| `GET /status` | Hostname, server version, TLS status and counts of domains, mailboxes and pending queue items. |
| `GET /domains` | Names, active flags, plus addressing, DKIM selectors and public keys. |
| `GET /mailboxes` | Mailbox IDs, email addresses, display names, active flags, quotas and used bytes. |
| `GET /aliases` | Addresses, owner IDs, receive and send permissions, and expiry times. |
| `GET /queue` | Delivery IDs, envelope addresses, status including expired, holds, attempts, timestamps and recovery fields (`recover_until`, `restored`, `retried`), newest first. |

List endpoints accept `limit` (default 100, range 1–500) and `offset`
(default 0). For example, `GET /mailboxes?limit=1` can return

```json
{
  "items": [
    {
      "id": "41e5df9a-12f7-496d-aa70-071f2c5c6e2b",
      "email": "sam@example.com",
      "display_name": "Sam",
      "active": true,
      "quota_bytes": 1073741824,
      "used_bytes": 0
    }
  ],
  "next_offset": 1
}
```

Use `next_offset` as the next request's `offset` until it is `null`. Each page
reads current data, so changes between requests may affect the results.

### Write access

Choose **Administration · Read and write** only for integrations that need
these actions. Changes use the same Rust operations as the administration panel.

| Method and path | Body | Success |
| --- | --- | --- |
| `POST /domains` | `name` and optional `deliver_to` mailbox UUID for service addresses. Otherwise the first mailbox receives them. | 201 |
| `POST /mailboxes` | `email`, `password` (12–1024 bytes), `quota_bytes` (positive integer) and optional `display_name`. | 201 with `id` and `email` |
| `POST /aliases` | `address` and the alias fields below. | 201 |
| `PUT /aliases/{address}` | Replace the alias fields below. URL-encode the address. | 204 |
| `DELETE /aliases/{address}` | No body. Removes a local alias. | 204 |
| `POST /queue/{id}/retry` | Schedule another attempt or release a recovery hold. Eligible failed and expired messages can start one new job per failure. | 204 |
| `POST /queue/{id}/restore` | Restore the retained original once to the responsible inbox. Requires available mailbox quota. | 204 |

Example body for `POST /aliases` using a mailbox ID from `GET /mailboxes`

```json
{
  "address": "sales@example.com",
  "owner_id": "41e5df9a-12f7-496d-aa70-071f2c5c6e2b",
  "receive": true,
  "send_as": false,
  "expires_at": null
}
```

`owner_id` is required. `receive` and `send_as` both default to true.
`expires_at` is an optional RFC 3339 timestamp. Omit it or use `null` for no
expiry. Use the same fields without `address` for PUT.

## Send a message

Use a **Send only**, **Send and receive** or **Full webmail** key. The server
uses the key's mailbox as the sender. To send from an authorized alias, set
`from` to that address. The request uses the normal delivery path with sender
checks, DKIM signing, delivery limits, local delivery and the outbound queue.
A copy is saved in Sent.

With `base` and `api_key` set as above, substitute a real recipient and run

```sh
printf 'X-API-Key: %s\n' "$api_key" | curl -fsS --header @- \
  --header 'Idempotency-Key: invoice-2026-1201' \
  --json '{"to":["sam@example.com"],"subject":"Hello","text":"First API message."}' \
  "$base/messages/send"
```

`POST /messages/send` accepts a JSON object. Add `--user automation` to the
curl commands if Basic Auth is enabled, using your configured API username.

| Field | Format |
| --- | --- |
| `to` | Required array of email addresses. |
| `cc`, `bcc` | Optional arrays. Up to 100 recipients in total. Bcc is used only for delivery. |
| `from`, `reply_to` | Optional email addresses, without display names. |
| `subject` | Required string, up to 998 bytes without line breaks. |
| `text`, `html` | Include at least one nonempty body. Send both for a multipart alternative. |
| `attachments` | Optional array of up to 32 objects with `name`, `content_type` and `content_base64`. |

For example, one attachment can be represented as

```json
{"name":"note.txt","content_type":"text/plain","content_base64":"SGVsbG8K"}
```

The JSON request is limited to 8 MiB or the server's lower JSON budget.
The encoded MIME message must also fit the server message size limit.
HTTP 202 returns `message_id`, `delivery_id`, the count of unique recipients
in `accepted` and the number of queued jobs in `queued`. This acknowledges
acceptance by solidMailer. External delivery can still be deferred or rejected.

### Safe retries and delivery status

Give each logical send a unique `Idempotency-Key` of 1–128 printable ASCII
characters without spaces. Persist the key before sending. If the response is
lost, retry with the same API key, idempotency key and payload. The receipt and
the mail writes commit together. Matching retries return the original 202
receipt, even for simultaneous requests. Reusing the key with a different
payload returns 409. The field is optional. Every request without it is a
new send. Keys are scoped to one mailbox and one API key. A replacement API
key has a new scope. Send records are retained for 90 days and longer while
remote delivery is outstanding. Reconcile older sends before resubmitting.

Look up a receipt using the original sending API key and its `delivery_id`.

```sh
printf 'X-API-Key: %s\n' "$api_key" | curl -fsS --header @- "$base/deliveries/$delivery_id"
```

The result includes the receipt, `created_at` and `recipients`. Each recipient
has `recipient`, `attempts`, `updated_at` and `status`. Status can be `queued`,
`deferred`, `delivered` or `bounced`. Delivered means the local route accepted
the message or the remote SMTP server accepted DATA. Private forwarding targets
are omitted. Reading the message and later downstream failures are outside this
receipt.

### Optional mail webhook

With API access enabled, open **Admin → API → Mail webhook**. Choose a public
HTTPS URL and a random signing secret of 32–256 visible ASCII characters.
Select incoming, delivered, deferred or bounced events. This destination
receives envelope metadata across **all** domains, including private recipients.
Enable it only for an operator you trust. The endpoint and key are encrypted at
rest. Replacing or disabling the hook clears pending work. Disabling API access
stops new capture and clears the pending backlog. An in-flight request may finish.

The receiver gets an HTTP POST with `Content-Type: application/json`.
A local send can generate both an incoming and a delivered event. The following
example shows the fields in an event.

```json
{
  "id": "8b20aaca-230a-46aa-9980-01112c8df69e",
  "event": "delivered",
  "data": {
    "trace_id": "b94def24-b74c-488a-a6a2-52642fff09b3",
    "message_id": "invoice@example.org",
    "sender": "billing@example.org",
    "recipient": "sam@example.com",
    "time": "2026-12-16T09:00:00Z",
    "attempt": 1
  }
}
```

For API sends, `trace_id` matches `delivery_id`. Verify `X-Solidmailer-Signature`
as `sha256=` followed by the lowercase hex HMAC-SHA256 of the **original
request bytes**, using the signing key. Use a constant-time comparison.
Deduplicate by event `id` and return a 2xx response after recording the event.
Events can arrive out of order. Unsuccessful requests retry up to ten total
attempts with exponential delays starting at 30 seconds, capped at one hour.
The panel shows pending and failed counts. Jobs expire after seven days.
The payload excludes subjects, message bodies and attachments.

## Receive messages

Incoming messages arrive over SMTP. Use a **Receive only**, **Send and
receive** or **Full webmail** key to poll the same folders as the mail client.
Reading through these endpoints leaves flags unchanged.

```sh
printf 'X-API-Key: %s\n' "$api_key" | curl -fsS --header @- \
  "$base/messages?folder=INBOX&after_uid=0&limit=50"
```

1. Read `items` in ascending UID order. Each summary has an `id`, `uid`,
   `message_id`, sender, subject, preview, size, flags and receipt time.
2. Use the UUID in `id` with `GET /messages/{id}` for the decoded message.
   The Internet header value in `message_id` is a separate identifier.
3. After successful processing, save `next_uid` and `uid_validity` per folder.
   Send the saved values as `after_uid` and `uid_validity` on the next poll.
   If `more` is true, fetch the next page immediately. Otherwise wait for new
   mail. On HTTP 409, rescan that folder from zero with no validity value.

| Method and path | Result |
| --- | --- |
| `GET /folders` | Folder names, UUIDs, roles, UID information and counts in `items`. |
| `GET /messages` | Defaults to INBOX, `after_uid=0` and `limit=50`. Use a URL-encoded folder name and a limit of 1–100. |
| `GET /messages/{id}` | Address lists, subject, message ID, first text and HTML bodies and attachment metadata. Each body is capped at 1 MiB. Check `truncated`. Treat incoming HTML as untrusted. |
| `GET /messages/{id}/raw` | Original RFC 822 message as an attachment, including all MIME parts. |
| `GET /messages/{id}/attachments/{index}` | Decoded bytes for the zero-based `index` returned in `attachments`. |

## Full webmail

A **Full webmail** key also allows edits to its one mailbox. The following
routes share the panel's stores, so mail, events, contacts and files stay in
sync with connected clients.

| Method and path | Use |
| --- | --- |
| `GET /mail/me`, `PUT /mail/sender` | Read the account ID and profile. Set the default sender with `{"address":"sam@example.com"}`. |
| `POST /folders`, `PUT /folders/{id}`, `DELETE /folders/{id}` | Create or rename with `{"name":"Processed"}`, or delete a folder. |
| `PUT /messages/{id}/flags` | Send `folder_id`, `operation` (`add`, `remove` or `replace`) and `flags`, for example `["\\Seen"]`. |
| `POST /messages/{id}/move` | Send `from_folder` and `to_folder` UUIDs. Use the Trash folder for recoverable deletion. |
| `GET /mail/templates`, `POST /mail/templates`, `DELETE /mail/templates/{id}` | List, save with `name`, `subject`, `body` and `html`, or remove a template. |
| `GET /mail/rules`, `PUT /mail/rules` | Personal filters, Sieve and vacation settings. |
| `GET /mail/spam`, `PUT /mail/spam`, `GET /mail/spam/{id}`, `POST /mail/spam/{id}` | Preferences, original filing decision (or null) and reporting with `{"spam":true}`. |
| `GET /mail/scheduled`, `POST /mail/scheduled`, `DELETE /mail/scheduled/{id}` | List, schedule a saved draft using `email_id`, `identity_id` and `send_at` or `delay_seconds`, or cancel. |
| `DELETE /mail/drafts/{id}` | Retire a draft. |
| `GET /mail/meetings/{message}/{part}` | Read a meeting summary and RSVP eligibility using a message UUID and MIME part ID. |
| `POST /mail/meetings/{message}/{part}` | Send a JSON object with `status` set to `ACCEPTED`, `TENTATIVE` or `DECLINED`. |
| `GET /mail/availability` | Supply RFC 3339 `start` and `end` query values, optionally `email` for another local mailbox sharing busy times. |
| `PUT /mail/availability` | Set the signed-in mailbox’s `shared` boolean. Default is false. |
| `GET /mail/resources?path=files` | List a file directory. Use `addressbooks/default` or `calendars/default` for contacts and events. When `more` is true use the last path as `before`. |
| `GET /mail/resource?path=files/note.txt` | Download a resource. |
| `POST /mail/resources?path=files/reports` | Create a file directory. |
| `PUT /mail/resources?path=files/note.txt`, `DELETE /mail/resources?path=files/note.txt` | Send file bytes, vCard or iCalendar for PUT. Include `etag` in the query when replacing or deleting an existing resource. |
| `POST /mail/import/contacts`, `POST /mail/import/calendar` | Import a vCard or iCalendar file as the request body. |

Deleting a folder removes messages whose only copy is in that folder.
[Required folders](MAILBOXES.md#required-folders) cannot be deleted.

For searches, threads, identities, drafts, bulk changes and submissions,
send JMAP method calls to `POST /mail/jmap`. Substitute the `id` from
`GET /mail/me` for `ACCOUNT_UUID`.

```json
{
  "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
  "methodCalls": [["Mailbox/get", {"accountId": "ACCOUNT_UUID"}, "folders"]]
}
```

Upload bytes to `POST /mail/jmap/upload/{account}` and download with
`GET /mail/jmap/download/{account}/{blob}/{name}`. These versioned routes
use the API key and API limits. Native `/jmap` uses normal client credentials.

## Administration panel routes

The versioned `/admin` routes below use the same request and response fields
as the administration panel. Use an **Administration** key. Read-only keys
can use GET and HEAD. Write access applies across **all** domains. These
routes keep the panel's response shapes, separate from the paginated
inventory endpoints above.

| Area | Paths relative to `/api/v1/admin` |
| --- | --- |
| Overview | `GET /overview`, `GET /me`, `GET /administrators`, `GET /protocols` |
| Domains | `GET /domains`, `POST /domains`, `DELETE /domains/{domain}` with `confirm`, `PUT /domains/{domain}/routing`, `PUT /domains/{domain}/administrators` |
| DNS | `GET/PUT /dns-identity`, `POST /domains/{domain}/dns-check`, `GET/POST /domains/{domain}/cloudflare`, `GET/PUT/DELETE /integrations/cloudflare` |
| Mailboxes | `GET/POST /users`, `PUT/DELETE /users/{id}`, `PUT /users/{id}/rename`, `PUT /users/{id}/password`, `GET/PUT /users/{id}/rules` |
| Aliases and forwarding | `GET/POST /aliases`, `PUT/DELETE /aliases/{address}`, `GET/PUT /forwarders`, `POST /forwarders/verify`, `POST /forwarders/test` |
| Delivery | `GET /queue`, `POST /queue/{id}/retry`, `POST /queue/{id}/restore`, `GET /tracking`, `POST /delivery-test`, `GET/PUT /transport`, `PUT /transport/{domain}` |
| Reputation | `GET /reputation/{domain}`, `POST /reputation/{domain}/dkim/{action}`, `POST /reputation/{domain}/report` |
| Protection | `GET /protection?domain=`, `GET/PUT /protection/rules`, `POST /protection/test`, `POST /protection/scanners` |
| Spam | `GET/PUT /spam`, `GET /spam/reports`, `GET /quarantine`, `POST /quarantine/{id}` with `release` |
| [Antivirus](ANTIVIRUS.md) | `GET/PUT/POST /antivirus` |
| Outbound protection | `GET/PUT /guard`, `POST /guard/{mailbox-id}`, `GET /learning`, `DELETE /learning/{mailbox-id}` |
| [Client access](#client-access) | `GET/PUT /protocols/access`, `DELETE /protocols/credentials/{mailbox}/{credential}` |
| Diagnostics | `GET /diagnostics/{domain}`, `POST /diagnostics`, `POST /diagnostics/analyze` |
| Migration wizard | `GET /migrations/sources`, `POST /migrations/discover`, `POST /migrations/sync` |
| Traffic | `GET/PUT /traffic`, `GET /traffic/stats`, `PUT /traffic/limits` with `target`, `hourly` and `daily` |
| Identity and TLS | `PUT /identity`, `POST /tls`, `GET /certificates`, `POST /certificates/{name}` |
| Hosting | `GET /hosts`, `PUT /hosts/webmail`, `GET/DELETE /hosts/webmail/{name}`, `GET/PUT /webmail` |
| Notifications | `GET/PUT /notifications`, `POST /notifications/seen`, `POST /alerts/test` |
| Operations | `GET /monitor`, `GET /updates`, `GET/POST /updates/components`, `GET /migrations`, `GET/PUT/POST /backups`, `POST /analyze` |
| Logs | `GET /logs`, `GET/PUT /logs/settings`, `GET /audit` |

For example, `PUT /api/v1/admin/domains/example.com/routing` accepts
`{"plus_addressing":true,"catch_all":null}`. This changes live routing.
Use GET on the domains endpoint to inspect the domain first.

Browser login, recovery, account switching, two-factor enrollment, browser
gate management, [web interface controls](ADMINISTRATION.md#web-interfaces),
server administrator changes and API key management stay
in the interactive panels. Installing updates remains a CLI operation.

### Client access

With an administrator key, `GET /api/v1/admin/protocols/access` returns the
server `policy`. Append `?mailbox=UUID` to inspect a mailbox policy and
its credential metadata. The response never includes passwords. For changes,
use a write key and `PUT` to the same URL with the complete policy, for
example `{"protocols":["imap","smtp"],"app_only":true}`. An empty protocol
list blocks native clients. Omitting the mailbox changes the whole server.

`DELETE /api/v1/admin/protocols/credentials/{mailbox}/{credential}` revokes a
single app password. Both IDs are UUIDs. Use `all` as the last component
to revoke every app password for that mailbox. Creation stays in webmail.
See [client access](CLIENT-ACCESS.md) for defaults and scope definitions.

### Recipient protection

Use [Protection](PROTECTION.md) to interpret the effective values.
Under `/api/v1/admin`, GET `/protection/rules` takes an optional `domain`
or `owner` mailbox UUID. PUT replaces one override using a `target` object
with these fields and a `rule` object. Use `rule: null` to restore inheritance.
A server administrator can send the following request body for a domain.

```json
{"target":{"domain":"example.com"},"rule":{"scores":[4,8,15],"macros":true}}
```

POST `/protection/test` accepts `target`, `engine` (`rspamd` or `clamav`),
`content` (standard Base64, at most 2 MiB decoded), `name` (empty for EML)
and `mime`. POST `/protection/scanners` requests a managed scanner restart.
Supply `engine` and all settings for that engine. Rspamd uses `workers`
and `resolver` (0 system, 1 loopback, 2 local stub). ClamAV uses
`recursion`, `expanded` in MiB, `threads` and `checks` per day. Inspect
component status after the worker runs.

### Protection and migration

Use the `/api/v1/admin` prefix and an administrator key. Mutations need
write access. See the [operator guide](PROTECTION-AND-MIGRATION.md) for
limits, privacy and handling a paused mailbox.

- `GET /antivirus` returns the scan policy, version, signature age, counters,
  events and rescan progress. `PUT /antivirus` takes the complete `policy`
  object with booleans `inbound`, `outbound`, `internal`, `webdav`, `quarantine`,
  `dangerous`, `encrypted`, `mismatch` and `macros` plus integer `max_mib` (1–100).
  `POST /antivirus` takes `{"action":"test"}`, `update`, `rescan` or `stop`.
  Only installer-managed scanners accept the update request. These endpoints
  require server administrator access. The API remains disabled by default.
- `PUT /guard` accepts a complete policy. Defaults are
  `{"scan":true,"score":12,"burst":60,"hourly":500,"failures":50,"minimum":20,"learning":true}`.
  Use `GET /admin/queue?view=review` under `/api/v1` for held jobs.
  Resolve a paused mailbox by posting `{"cancel":false}` to its UUID to
  release reviewed items or `{"cancel":true}` to cancel pending submissions.
  Both resume sending. Deleting learning history clears that mailbox’s votes.
- `POST /diagnostics` saves a plan and returns the checks. An example is
  `{"domain":"example.org","target":"","zone":"","monitor":false}`.
  Empty `target` and `zone` skip the SMTP greeting and DNSBL lookup.
  `POST /diagnostics/analyze` accepts `ip`, `helo`, `sender` and `eml` as
  strings. Use standard base64 for the original EML, up to 2 MiB decoded.
- Discovery takes `kind` (`imap`, `calendar` or `contacts`), `server`
  (hostname or HTTPS collection URL), `username`, `password` and `mailbox`
  (destination email). It returns an array of `folder` and `destination`
  pairs. Pass the original fields and one selected pair to sync. Each
  call returns `id`, `status`, `more`, `verified`, `expected` and `problem`.
  Repeat with the same parameters while `more` is true. Stop and review
  any final mismatch. Supply credentials over HTTPS and omit them from logs.


## Troubleshooting

| HTTP status | What to check |
| --- | --- |
| 400, 413, 415, 422 | Check the fields, body size and JSON content type. |
| 401 | Supply an active key and any required API Basic Auth credentials. |
| 403 | Check HTTPS, the source IP and whether the key permits this operation. |
| 404 | Check that the API is enabled, the hostname and listener serve administration, and the resource exists. |
| 409 | Check the idempotency key, folder UID validity, duplicate address or unavailable queue item. |
| 429 | Wait the number of seconds in `Retry-After` before trying again. |

Use the HTTP status first. Application errors include `error` and `message`
in JSON. The shared HTTP layer may return an empty response for requests
rejected before routing. Browser endpoints under `/api/admin/` are internal to
the panel and use separate authentication.

## Mail operations

Paths below are relative to `/api/v1`. Read operations require an admin read
or write key. Changes require admin write. The last three rows use a full
webmail key. See [mail operations](MAIL-OPERATIONS.md) for defaults and limits.

| Path | Operation |
| --- | --- |
| `GET /admin/routing` | Redacted routes, pacing and recent destination activity |
| `PUT /admin/routing` | Apply one rule by domain, as shown below |
| `GET /admin/domains/{domain}/records` | Desired DNS records including discovery |
| `GET`, `PUT /admin/domains/{domain}/automation` | Use `certificate` (`off`, `services` or `wildcard`), `accept_acme_terms`, `monitor` and `rotation_days` |
| `GET`, `PUT /admin/retention` | Read or replace `trash_days`, `junk_days`, `recover_days` and `limit_mib` |
| `GET /admin/recovery/messages?q=alex` | Up to 100 recoverable messages matching mailbox, sender or subject |
| `POST /admin/recovery/messages/{id}/restore` | Restore once to the original Inbox, with normal quota checks |
| `GET`, `PUT /admin/teams` | List teams. Set `mailbox` and `enabled` to enable or stop sharing. Set `mailbox`, `member` and `rights` to grant rights or revoke with an empty string |
| `GET`, `PUT /mail/teams` | List personal memberships or manage grants with permission |
| `GET /mail/device` | Address, hostname, secure ports and retention policy |
| `GET /mail/device/apple.mobileconfig` | Apple Mail profile for the authenticated mailbox |

The delivery rule body accepts one of the following shapes.

```json
{"kind":"destination","domain":"gmail.com","per_minute":30}
```

```json
{"kind":"route","domain":"example.org","transactional":false,"relays":[{"host":"relay.example.net","port":465,"implicit_tls":true},{"host":"fallback.example.net","port":587,"implicit_tls":false}]}
```

```json
{"kind":"remove","domain":"example.org"}
```

A relay may include `username` and `password`. Omit the password to retain
the secret for an unchanged relay. Set `per_minute` to zero to clear a fixed
destination limit. Add `"transactional":true` to `POST /messages/send` to
prioritize an individual delivery. Public API keys still cannot select a
different mailbox through a JMAP account ID.

## Component maintenance

`GET /api/v1/admin/updates/components` requires `admin_read` or `admin_write`.
It returns the installed application, running database, scanner status and
the local [maintenance inventory](UPDATES.md). Package and freshness timestamps
are Unix seconds. A missing `interval` means the root worker needs registration.

`POST /api/v1/admin/updates/components` requires `admin_write`. Send a single
`action` field. Allowed values are `check`, `solidmailer`, `clamav`, `rspamd`,
`postgresql`, `enable` and `disable`. A PostgreSQL request may restart the local
database. The last two values switch automatic scanner security updates on and
off. A successful response is HTTP 202. Poll the GET endpoint for `pending`,
`running`, `finished`, `error` and the per-component `updated` timestamps.
Never send a shell command, package name or repository URL.

## AI

The [optional AI service](AI.md) is independent of the public API switch.
Use an administration key for configuration. Writes and connection tests
require **Administration · Read and write**. Only a **Full webmail** key
can call the mailbox actions for its bound mailbox.

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/admin/integrations/ai` | Read revision, settings, connected provider names and UTC monthly usage |
| `PUT /api/v1/admin/integrations/ai` | Replace settings using the latest revision and optional key changes |
| `POST /api/v1/admin/integrations/ai/test` | Send a fixed test with the saved task and revision |
| `GET /api/v1/mail/ai` | Read availability and allowed models |
| `PUT /api/v1/mail/ai` | Send `{"opted_out":true}` to disable AI for this mailbox and clear warnings |
| `GET /api/v1/mail/ai/{message_id}` | Read options, revision, pending status and any assessment |
| `POST /api/v1/mail/ai/{message_id}` | Run an enabled task with the revision from GET |

For a local policy, start with the settings from GET. Example PUT body using
an installed local model and allowing only one mailbox follows.

```json
{
  "revision": "REPLACE_WITH_REVISION_FROM_GET",
  "settings": {
    "enabled": true,
    "local_only": true,
    "allow": ["me@example.com"],
    "routes": {"summary": {"provider": "ollama", "model": "qwen3:4b"}}
  }
}
```

Omitted settings use defaults. An optional `keys` object accepts `openai`,
`anthropic`, `gemini` and `venice`. Omit unchanged keys. Use null to remove a key.
`budget_cents` is in US cents. Route prices `input_rate` and `output_rate` are
in cents per million tokens. Usage `cost` is in millionths of a cent.

A mailbox POST takes `revision` and `task`. Use `summary` with optional
`thread: true`, `translation` with `language`, `reply` with optional `notes` or
`phishing`. Responses include `messages`, `truncated` and either `text` or
`risk`. A stale revision can return 409. Refresh settings and confirm the
provider before retrying. Calls can incur costs. Avoid automatic retries.
