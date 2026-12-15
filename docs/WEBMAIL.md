# Standalone webmail

The webmail client is embedded in the Rust server. It shares PostgreSQL and
the mailbox, calendar, contacts and file collections used by native clients.

## Choose a webmail address

For example, use the following addresses for a server named `mail.example.com`.

| Purpose | Address |
| --- | --- |
| First setup on the VPS | `https://YOUR_VPS_IP:8443/setup` |
| Administration | `https://mail.example.com/admin/` or `https://YOUR_VPS_IP:8443/admin/` |
| Standalone webmail | `https://webmail.example.com/` |
| Mail clients, JMAP and DAV | `mail.example.com` |

1. Create a DNS-only A record for `webmail.example.com` pointing to the VPS.
   Add AAAA only if the VPS also serves IPv6. Keep the existing MX target.
   Use a single fully qualified hostname, without a scheme, port or wildcard.
2. Open **Identity** in the setup wizard or **Admin → Webmail** on an existing
   installation. Select **Use a separate webmail hostname** and
   enter the full name. It must differ from the server hostname.
3. Optionally require the extra browser password described below. Finish setup
   or choose **Save webmail settings**.
4. Check **Admin → Authentication**. Automatic TLS requests one certificate for the
   server and webmail names. Both names must reach this server on TCP 80 for
   issuance and renewals. A DNS failure for either name can delay the whole
   order. With manual TLS, import a chain and key covering both hostnames.
   Allow users to access webmail on TCP 443.
5. Open the webmail address and sign in with a full mailbox address and its
   password. A server administrator username has no mailbox.

The default keeps webmail at the server root. With a separate name enabled,
the root on the server hostname and VPS IP redirects to the webmail site.
Administration and first-run setup remain on the server. The webmail hostname
serves only the mail client, account settings and the APIs they need. The same
hostname rules apply on both HTTPS ports. Changing a hostname takes effect
immediately. A shared IP and port still use the same network firewall rules.

To return to the original address, clear **Use a separate webmail hostname** and
save. This also removes the shared webmail password. Remove unused DNS records
at your DNS provider when you retire a hostname.

### DNS tools

Under **Admin → Domains → DNS settings**, save the public IP addresses you
expect for the server. **Check DNS** and the Cloudflare preview will include
the webmail A and AAAA records for those addresses. The preview creates
nothing until you explicitly apply missing records. The Cloudflare connection
needs access to the zone containing the webmail hostname. If you have not
added any mail domains yet, create the webmail record at your DNS provider.

## Optional shared browser password

Basic Auth starts disabled. In **Admin → Webmail**, select **Require an extra
webmail password (Basic Auth)** and provide a shared username and a password
of at least 12 characters. Choose credentials distinct from administrator and
mailbox passwords. Everyone who uses the webmail site will need this shared
password, followed by their own mailbox sign-in.

The extra prompt is independent of [management access](MANAGEMENT-ACCESS.md).
It does not change the passwords used by native clients or the administrator's
optional two-factor authentication. Browsers can remember HTTP Basic credentials
after a mailbox signs out. Use a private browser session on shared systems.

Leave both password fields blank to keep an existing password. Saving the
webmail policy invalidates previous browser unlocks. Clearing the extra
password option deletes the stored password and leaves the webmail hostname
in place. If you only need to rotate the password, set a new one and save.

## Local CLI

Use the CLI to configure or recover browser access without signing into a
mailbox. The following commands show independent operations.

```sh
sudo solidmailer webmail status
sudo solidmailer webmail set webmail.example.com
sudo solidmailer webmail set webmail.example.com --username readers
sudo solidmailer webmail disable-gate
sudo solidmailer webmail use-server
```

The username option prompts for a new password. For automation,
`--password-stdin` accepts it on private standard input. Changing the
hostname without specifying a username keeps the current gate policy.
`disable-gate` removes only the extra password. `use-server` also removes the
dedicated hostname. No restart is required.

## Daily use

- Choose **New message** for plain text or turn on **Rich text**. Add links,
  lists and inline images. Drop files into the editor to attach them. Use
  **Settings → Sender preferences** to edit the text and HTML signatures
  of each identity. Templates store a subject and body. Attachments stay
  with the draft.
- While you edit, webmail checks for changes every four seconds. Wait for
  **Draft saved** before leaving. Saving needs a connection, valid addresses
  and enough free mailbox space. Reopen saved messages in **Drafts**.
- Immediate delivery is the default. Choose a 10 or 30 second delay for
  **Undo send**, or schedule a future time up to one year ahead. The server
  holds the draft until submission. The calendar button beside the folder
  name opens scheduled messages. Cancel a send before editing its draft.
  Cancellation leaves the draft in place. A completed delivery cannot be recalled.
- Open **More** on a message for reply all, forwarding, forwarding the
  original as an attachment, spam reporting, marking unread and printing.
  **Conversation** displays related messages. Enable conversation grouping
  in the list to show the newest matching message from each thread.
- Select messages with the checkboxes, then mark, move, archive or trash
  the selection. You can also drag messages onto a folder. Bulk actions
  apply to selected messages. Open **Advanced search** for sender, recipient,
  subject, UTC dates and attachments, including all folders.
- Outside form fields press `C` to compose, `R` to reply, `E` to archive,
  `J` or `K` to move between messages, `/` to search and `?` for help.

**Contacts** reads and writes vCards. The first page supplies address
suggestions in the composer. **Calendar** shows events in start order on each
page. Create an event with guest addresses to review an invitation email.
Open an incoming calendar attachment with **Add to calendar**. Importing
an event saves a calendar copy without sending an RSVP. Use the iCalendar
source editor or a CalDAV client to edit recurring events. **Files** provides
folders, uploads, downloads and deletion on WebDAV. Updates use the saved
entity tag to detect concurrent changes.

## Personal settings

Open the avatar above Sign out. Select light, dark or system appearance and
a preferred undo delay. Browser notifications require permission and an open
mail tab. On browsers supporting installation, use the browser's Install or
Add to Home Screen command. Mail stays on the server. Offline navigation
shows a reconnect link.

Use **Add mailbox** to sign in to another account. Return to Settings to
switch among up to eight accounts in this browser. Sign out clears the
saved mailbox sessions. Sign in to administration separately.

Under **Devices & two-factor authentication**, confirm your password, scan
the QR code with an authenticator and verify a six-digit code. Mailbox
two-factor authentication is optional and separate from administration and
the browser password. Create app passwords for native clients when it is on.
Review recent sign-ins and revoke devices here. An operator can remove a lost
mailbox factor with `sudo solidmailer user reset-totp alex@example.com`.

Use **Filters & vacation** to add header rules, move matching mail, set flags
and configure a dated reply. Check the Sieve script for the evaluation order.
**Spam preferences** sets personal allow and block lists and an optional junk
threshold. Reporting a sender trains this mailbox and contributes to the
administrative feedback summary.

## Additional sites

Under **Admin → Webmail → Add hostname**, enter another DNS name and
optionally associate it with a mail domain. A site may use a title, a logo
up to 128 KiB and a background up to 1 MiB in PNG, JPEG or WebP format.
Publish DNS and set up its certificate in **Certificates**. The domain
association controls branding and availability. Mailbox authentication
continues to use the full address. All standalone sites share the optional
webmail browser gate and keep separate browser cookies.
