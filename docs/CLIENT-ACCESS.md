# App passwords and client protocols

Use a separate password for each device. In webmail, open **Account settings →
App passwords → Create app password**. Name the device, choose the protocols
and select an expiry. Copy the password once. Enter the full email address
and this password in the client using TLS.

| Device or task | Choose | What the password can do |
| --- | --- | --- |
| Desktop or mobile mail | IMAP and SMTP | Sync mail and submit outgoing messages |
| A sender such as a contact form | SMTP | Submit mail using authorized identities |
| POP client | POP3 | Retrieve inbox messages and request deletion |
| JMAP client | JMAP | Use JMAP mail, uploads and submission |
| Calendar | CalDAV | Sync calendar events and tasks |
| Address book | CardDAV | Sync contacts |
| File manager | WebDAV | Work with files |

Only select the services the device needs. IMAP and SMTP are preselected.
Protocol permissions cover all operations that the mailbox may perform through
that protocol, including permitted shared mailboxes. For example, disabling
SMTP alone leaves sending through JMAP and webmail available.

A credential with an expiry or a subset of protocols has 38 characters.
Unrestricted credentials without expiry retain the earlier format. Neither
type signs in to the browser or management API. The list shows permissions,
expiry and last successful use. Repeated activity on the same protocol is
recorded at most once per five minutes. DAV requests share a DAV activity label.

**Lost device** — Revoke its entry in Account settings. To replace a password,
create and test the replacement before revoking the old one. A mailbox
password reset revokes all app passwords and browser sessions.

## Admin controls

Open **Admin → Protocols → Client access**. Choose the entire server or a
mailbox, adjust the protocols and save. Under a mailbox you can review and
revoke one or all app passwords. The server and mailbox must both allow the
protocol. An empty selection blocks all native client sign-ins for that scope.
**Require app passwords** disables native sign-in with the mailbox password.
Mailbox two-factor authentication also requires app passwords.

Changes apply to new requests and existing mail connections as commands
arrive. A transmission already in progress may finish. The listener ports,
incoming SMTP, webmail, administration and separate API keys remain available.
Use [firewall settings](FIREWALL.md) to control network exposure.

Public discovery follows server policy. After changing server protocols,
review the SRV records and the PACC TXT digest under **Domains**.
The authenticated device settings page also applies mailbox restrictions.
Apple profile download requires access to both IMAP and SMTP over implicit TLS.

## CLI and API

Inspect the server or one mailbox with

```sh
sudo solidmailer client-access
sudo solidmailer client-access --mailbox alex@example.org
```

To allow IMAP and SMTP with app passwords only for one mailbox, send the
complete policy as JSON. Omit `--mailbox` to set a server policy.

```sh
printf '%s\n' '{"protocols":["imap","smtp"],"app_only":true}' |
  sudo solidmailer client-access --mailbox alex@example.org --apply
```

To remove a lost device, use its ID from the credential list.

```sh
sudo solidmailer client-access --mailbox alex@example.org --revoke DEVICE_UUID
```

Use `--revoke-all` only when all app passwords for that mailbox should stop
working. The optional [admin API](API.md#client-access) supports the same
policy and revocation operations.

## Protocol support in v0.3.0

- IMAP, POP3 and SMTP submission support SASL PLAIN and LOGIN after TLS.
  A client may supply an initial response or wait for the challenge. Sending
  `*` in response to a challenge cancels that attempt.
- IMAP advertises LIST-EXTENDED, LIST-STATUS, SPECIAL-USE and CHILDREN.
  Clients can request multiple folder patterns, subscription state,
  special folders and counts together. STATUS supports SIZE and DELETED.
- ESEARCH supports MIN, MAX, ALL and COUNT with sequence numbers or UIDs.
  The response includes the command tag and applicable modification sequence.

## Upgrade and rollback

Upgrading from v0.2.7 keeps existing app passwords valid on all seven
protocols without expiry. New restrictions are opt-in. Before downgrading,
review the impact on security. Earlier releases ignore client restrictions.
The CLI blocks rollback while restricted or expiring app passwords exist or
a server or mailbox policy differs from the defaults. Remove affected
credentials and restore default policies only if you intend to permit this
access. The default policy is

```json
{"protocols":["imap","smtp","pop3","jmap","caldav","carddav","webdav"],"app_only":false}
```
