# Sending protection, diagnostics and migration

See [optional AI phishing checks](AI.md#phishing-protection) for advisory warnings in webmail after delivery.

These controls are in the server administration panel. The installer enables
local Rspamd unless you select `--without-rspamd`. [ClamAV](ANTIVIRUS.md) also
runs by default unless you select `--without-clamav`. Updates retain your scanner
settings. Neither scanner requires a public port.

## Protect outgoing mail

Open **Protection → Rspamd → Outbound protection → Sending limits and learning**. Review the
defaults before sending newsletters or moving a high-volume account.

| Signal | Default action |
| --- | --- |
| More than 60 external recipients in one minute | Pause the submitting mailbox |
| More than 500 external recipients in one hour | Pause the submitting mailbox |
| At least 50% permanent delivery failures after 20 completed recipients in an hour | Pause on a qualifying failure |
| Local Rspamd score of 12 or higher, a blocking verdict or a malware indication | Hold the job for review and pause the mailbox |

The counters use fixed intervals starting at the first event. A zero
recipient limit or failure percentage turns that individual check off.
The failure rate uses final queue outcomes, excluding expiry, manual
cancellation and temporary errors. Later bounce messages are separate.
These controls apply to authenticated external submissions. Automated
forwarding, local delivery and inbound access remain available.
Existing storage and [traffic limits](OPERATIONS.md) still apply.

The outgoing scan uses the local Rspamd worker when both scanner switches
are on. A temporary scanner failure delays delivery for two minutes before
retry. The incoming score policy is separate. Enable delivery notifications
under **Notifications** and check the configured destination.

1. Open **Protection → Rspamd** and review the paused mailbox, reason and pending count.
2. Inspect **Queue** and **Tracking**. If the account may be compromised,
   reset the password, revoke access and review forwarding rules.
3. Choose **Release** to approve flagged items and resume sending, or
   **Cancel pending** to fail pending external submissions and resume.
   Unscanned messages still go through scanning after release.
   Mail already in transit cannot be recalled. Normal queue expiry continues.
   Resolve holds and let cancellations finish before rolling back to a version
   earlier than v0.2.7. Those versions cannot recognize review decisions.

```sh
sudo solidmailer guard
sudo solidmailer guard --resume alex@example.org
```

Use `--cancel alex@example.org` instead of `--resume` to discard the pending
submissions. To change the server policy, pass the complete `policy` object
from `solidmailer guard` to `sudo solidmailer guard --apply` on standard input.

## Personal junk decisions

Webmail reports and moving a message into or out of Junk in IMAP or JMAP
update feedback for that mailbox. Moving from Junk to Trash does not mark
the sender safe. A repeated vote for a message updates its label.

Feedback expires after 90 days. The local classifier compares hashed words
from the subject and preview against up to 256 recent examples. A familiar
sender or a pattern with multiple supporting votes can affect filing.
Positive trust requires authentication alignment. Personal lists take
precedence. Feedback cannot release quarantined mail or undo SMTP rejection.
The worker supplies its score and action. The PostgreSQL classifier keeps
personal feedback separate from shared Rspamd training.

In the webmail message menu, select **Why was this filed here?** to see
the recorded spam decision and score for a newly screened message.
Later moves and filters can change the folder. Review counts and clear an
account’s history under **Protection → Rspamd** or with
`sudo solidmailer guard --reset-learning alex@example.org`.
Turning off learning stops new votes and their use. It retains existing
samples until reset or expiry.

## Run diagnostics

1. Set the public sending addresses under **Domains**. Select a domain
   under **Diagnostics** and choose **Run diagnostics**.
2. Check MX, SPF, DKIM, DMARC, hostname addresses, reverse DNS, TLS chain,
   IPv6 readiness, local Rspamd response and recent server-wide delivery
   outcomes. The TLS check reads the configured certificate on this server.
3. Optionally enter a recipient domain. The test opens TCP 25 to its
   preferred public MX and reads the SMTP greeting. It does not submit
   a message. For an IPv4 blocklist lookup enter a DNSBL zone you may use.
   The query includes your configured IPv4 address. Confirm listing codes
   and resolver access with the provider.
4. Enable six-hour checks to receive delivery alerts for new or worsening
   problems. Up to 30 results are kept per domain. The panel shows the
   latest 20. Disable monitoring by clearing the checkbox and running again.

```sh
sudo solidmailer diagnostics example.org
printf '%s\n' '{"monitor":true}' | sudo solidmailer diagnostics example.org --run
```

`--run` replaces the domain’s plan. Omitted `target` and `zone` disable
the two optional network checks. Omitted `monitor` disables the schedule.

**Analyze an incoming message** checks a raw EML up to 2 MiB against current
DNS. Supply the original sender IP, EHLO and envelope sender from the SMTP
transaction. Leave the envelope sender empty for a bounce. The analyzer
does not archive the upload. DNS changes and relays can affect the result.
For a real inbox delivery test use **Deliverability** with an address you control.

## Copy from another provider

1. Make a backup, keep the old service running and create the destination
   domains and mailboxes. Leave MX records pointing to the old provider.
2. In **Migrations**, enter the destination mailbox and source credentials.
   Use an app password if available. Choose **Add source** for other
   accounts, calendars or address books. Public DNS and a trusted server
   certificate are required.
3. Use **Discover folders**. IMAP uses implicit TLS on port 993. Check the
   selected folders and mapped hierarchy, especially special folders with
   localized names. Deselect overlapping views such as an All Mail folder
   if they would duplicate messages.
4. For CalDAV or CardDAV, enter the full HTTPS collection URL on port 443,
   one calendar or address book at a time. Use the final URL without a
   redirect. Items go into the default local calendar or address book.
   Importing calendars does not send invitations.
5. Choose **Copy and verify**. Leave the page open. You can stop after a
   batch. Completed items are committed individually. The server stores
   progress without saving the source password. Clear the form after use.
6. Review each verified count and open representative items. Repeat with
   the same source, username, mailbox and folder mapping before switching
   MX, then again after cached DNS records expire. Keep the source until
   late deliveries and all discrepancies have been resolved.

IMAP imports messages, available flags and original receipt times. It tracks
UIDs within each folder. Later runs add new UIDs. They do not mirror flag
changes, moves or deletions. A changed UIDVALIDITY stops that folder.
Verification checks stored content hashes and destination membership.
A moved or deleted local item can cause a mismatch. Review the source and
destination before starting an unrelated job.

DAV uses resource URLs, ETags and UIDs to detect changes. A local edit
blocks a conflicting overwrite. Resolve that item before retrying. Source
deletions never delete local mail, events or contacts. The wizard supports
up to 1,000 IMAP folders per listing, 500,000 messages per folder and an
8 MiB DAV listing. Server message, quota and collection limits also apply.

`sudo solidmailer migrate sources` lists saved progress. For automation,
`sudo solidmailer migrate wizard --discover` and `sudo solidmailer migrate wizard`
read the same JSON requests as the [admin API](API.md#protection-and-migration).
Each sync handles up to 48 items. Repeat while `more` is true. Keep
credentials out of shell history. For local archives, CSV accounts and
one-folder CLI jobs see [Move data](OPERATIONS.md#move-data).
