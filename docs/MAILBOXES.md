# Mailboxes and routing

See [mail operations](MAIL-OPERATIONS.md) for shared access, message recovery,
client setup, delivery pacing and automated DNS and certificate maintenance.

## Add a domain

Sign in at `/admin/`. Choose **Domains → Add domain** and select an existing
active mailbox for `postmaster` and `abuse`, or let the first mailbox in the
new domain receive them. Adjust the aliases later in **Aliases**. A mailbox
named `postmaster` or `abuse` receives mail for its own address directly.
A standalone forwarder needs a responsible mailbox for quota and notices.
Use **Mailing lists** to create and manage standalone distribution addresses
with two to ten destinations. Confirm external addresses in **Forwarders**.

To remove an empty domain, clear mailboxes, forwarders, aliases and outstanding
deliveries first. Choose **Remove empty domain** and type the domain name.
This also removes its DKIM key and delegated permissions. Independent server
administrators retain access.

```sh
sudo solidmailer domain add example.org
sudo solidmailer domain add second.example --deliver-to alex@example.org
sudo solidmailer domain remove unused.example --confirm unused.example
```

## Add an address

Open **Admin → Domains → Add email**. Enter the part before the @ sign and choose
an address type. When you start from a domain, solidMailer selects it for you.
A domain needs one set of mail DNS records regardless of the number of mailboxes.

| Type | When to use it |
| --- | --- |
| Mailbox | Give someone an independent sign-in, inbox and quota. |
| Alias | Give an existing mailbox another incoming address or sender identity. |
| Forwarder | Deliver to other addresses without creating a separate login or inbox. |

**Manage domain** opens Mailboxes, Aliases, Forwarders and Routing. Server
administrators also see Administrators. To search across domains, use Mailboxes,
Aliases or Forwarders in the administration menu. Each list shows up to 10,000
entries. The usage meter counts messages, DAV content and pending mail that
has no local message copy. A domain's limit is the sum of its mailbox limits.
Temporary uploads have a separate allowance.

## Required folders

Keep Inbox, Sent, Drafts, Junk and Trash available for delivery and webmail.
Clients cannot delete these folders. You may rename any of them except Inbox.
A JMAP client can transfer a role to another folder in a single `Mailbox/set`
request that leaves all required roles assigned.

When upgrading to v0.2.3, solidMailer creates empty folders for missing Sent,
Drafts, Junk and Trash roles. If a custom folder already has that name, it
keeps its mail and the new folder uses a numbered name such as `Sent (2)`.
This repair cannot recover previously deleted messages. At the 1,000-folder
limit, assign any missing roles to existing folders through JMAP.

## Manage a mailbox

Choose **Mailboxes → Manage** to change the display name, quota, password
or active status. Uncheck **Account can sign in and receive mail** to
suspend it. Suspended and explicitly disabled addresses stay reserved even
when a catch-all is enabled.

**Rename** preserves the account, messages, password, files, calendars, rules and internal forwarding references.
Sign in again using the new full address. Create fresh application passwords.
You can keep the old address as an alias. Renames stay within one domain.

**Delete mailbox** requires suspension, removal of domain grants, and
typing the exact address. First move any catch-all or dependent forwarders and
resolve outstanding deliveries or notices. Check your backup. Deletion removes
the mailbox, aliases and account data permanently. Other accounts retain their
own mail, including copies of shared messages. Backup archives retain the data
present when they were created.

### Sender identities and aliases

Set Receive and Send as independently. Clear both to pause an alias or set an
expiration in your local time. Reassigning an alias removes its old owner's
sender preferences. A server administrator can assign an alias across hosted
domains. Accounts can have up to 255 aliases, including default addresses.
Review the postmaster and abuse addresses when adding a domain.

Open the profile badge → **Sender identities** to choose a default sender,
display name, signature and default Bcc. Replies in webmail first look for a
permitted sender matching an original To or Cc address.

## Routing

**Plus addressing** is on by default. An exact mailbox, alias or forwarder takes
priority. Otherwise, mail to `alex+receipts@example.org` goes to
`alex@example.org`. It does not create another login or sender identity.
Turn it off in **Routing** if you only want explicitly created addresses.
**Catch-all** is off by default. Choose an active mailbox in the same domain
to receive unknown recipients. Expect more unwanted mail when enabling it.

Open **Manage → Set up forwarding** on a mailbox, or create a standalone
forwarder under **Forwarders**. Use up to ten unique destinations. Set
**Keep a copy** for a mailbox that should retain incoming mail. Internal
destinations must be active primary mailbox addresses. Local delivery ends
after one hop, even if the destination has its own forwarder. Duplicate local
destinations for a single message receive one delivery. Internal cycles are
rejected.

Use **Test → Send test email** to check a saved route once per minute.
It follows normal local and external delivery rules.

If multiple recipients forward to the same external address, solidMailer
evaluates their Junk rules separately. It queues one copy for the shared
destination if any eligible route remains.

Each external recipient must consent. They receive an email with a code. Open
**Forwarders → Verify** and enter the code. Codes expire after 24 hours.
Save the route again to replace an expired code. Only confirmed, available
targets receive messages. If none are available, a mailbox keeps the original
and a standalone forwarder rejects new mail. A standalone address uses its
creator's quota and failure notifications. Remove it before deleting its owner.

Forwarded messages retain the original body and DKIM headers. The server adds
a loop marker and uses an opaque return address in the source domain for
nonempty sender paths. These addresses expire after ten days. Bounces go to
the responsible local mailbox. This is a local bounce mapping with limited SRS
interoperability. For incoming SMTP from outside loopback, solidMailer can
add an ARC set to an external forward when a verified destination exists,
the chain can be sealed and an active domain has a signing key. The server
prefers its primary domain for signing. The receiving provider decides
whether to trust the seal. Check the forwarded copy at your destination.
If an external destination rejects or times out on the queued forward, the
administrator can [restore the original](OPERATIONS.md#failed-deliveries)
even when **Keep a copy** was off. An asynchronous bounce received after
the destination accepted delivery is separate from this recovery window.
The queue limits each owner to 2,000 automatic forwards and 30 verification
messages per hour. Delivery can also fail at normal queue or storage limits.

## Autoresponder and Sieve

**Manage → Autoresponder** sets a plain-text message, subject, optional local
start and end times, and a 1–30 day repeat interval per sender. Clear the reply
to disable it. Replies are limited to 100 per mailbox per day and restricted to
directly addressed mail kept locally, with matching envelope and From addresses.
Replies use the addressed sender identity and skip receive-only aliases.
The server skips mailing lists, forwarded messages, empty return paths and
automatic responses. Replies use a null return path and the
[Auto-Submitted header](https://www.rfc-editor.org/rfc/rfc3834.html).

**Manage → Sieve filters** accepts a local filing subset of
[Sieve](https://www.rfc-editor.org/rfc/rfc5228.html). No additional network
listener is needed. Create the destination folder before saving the script.

```sieve
require ["fileinto", "envelope", "subaddress", "imap4flags"];

if envelope :detail "to" "invoices" {
    addflag "\\Flagged";
    fileinto "Invoices";
    stop;
}
if header :contains "Subject" "Receipt" {
    fileinto "Receipts";
}
```

Use top-level if, elsif and else blocks. Combine conditions with allof or anyof.
Use header, address, envelope, exists, size, hasflag, true, false, not,
allof and anyof tests. Match using :is, :contains or :matches. Filing supports
keep, fileinto, discard, stop, setflag, addflag and removeflag. Require the
extensions you use. Scripts are limited to 16 KiB, 96 identifiers, 1,024 tokens,
12 levels of nesting and eight different filing destinations per message.
Missing folders and runtime filter errors fall back to INBOX. **Discard
permanently drops the matching local copy.** Forwarding is independent and
runs before local filing. Configure redirects and vacation replies through
their dedicated controls. ManageSieve, arbitrary extensions and external
script actions are outside this release.

## Delegate a domain

A server administrator can grant and revoke individual domains in **Manage
domain → Administrators**. Choose an active ordinary account. A delegate can
create, manage, reset passwords for and delete ordinary mailboxes in assigned
domains, manage aliases and forwarding, and change routing. Grant this role
only to trusted operators. Server settings, Cloudflare, server logs, other
domains, privileged accounts and accounts with aliases outside their scope
stay protected. The optional [management password](MANAGEMENT-ACCESS.md)
also applies to delegates.

## CLI examples

```sh
sudo solidmailer user add alex@example.org --name Alex
sudo solidmailer user edit alex@example.org --quota 5368709120
sudo solidmailer alias add sales@example.org alex@example.org
sudo solidmailer alias set sales@example.org alex@example.org --no-send
sudo solidmailer domain routing example.org --plus true --catch-all off
sudo solidmailer forward set alex@example.org employee@other.example --keep-copy
sudo solidmailer forward list
sudo solidmailer forward verify alex@example.org employee@other.example
sudo solidmailer forward test alex@example.org
sudo solidmailer user rules alex@example.org
sudo solidmailer domain admin example.org alex@example.org
sudo solidmailer domain admin example.org alex@example.org --revoke
```

The verify command reads the code from standard input. To replace a rule set,
pipe the edited JSON from `user rules` to `user rules EMAIL --set`.
Use `user sender`, `user rename`, `user disable`, `user enable` and
`user delete --help` for the other mailbox operations. All commands use
the same Rust management and delivery logic as the panel.
