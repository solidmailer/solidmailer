# Optional management password

Available since v0.1.0. The gate covers server and domain administrators.

Administrators have a separate sign-in with
[optional per-user two-factor authentication](ADMINISTRATION.md). The shared
management password remains an independent option for the whole portal.

A dedicated [webmail hostname](WEBMAIL.md) has a separate, optional password
in **Admin → Webmail settings**. Changing either password leaves the other portal's
settings and browser unlocks in place.

The optional management gate adds a separate browser Basic Auth username and
password before administration. It is disabled by default. After passing the
gate, you still sign in with a solidMailer administrator account.

Open `https://mail.example.com:8443/admin/` or
`https://mail.example.com/admin/`, then choose **Administration → Authentication →
Management access**. Enable the extra management password and choose credentials
different from your mail account. The management username uses letters, digits,
dots, underscores or hyphens. Passwords require 12 to 1024 bytes.

The gate covers `/admin/` and `/api/admin/` on every HTTPS listener, including
both 443 and 8443. Protecting only port 8443 with a firewall does not restrict
administration through port 443. Choose the [panel mode](ADMINISTRATION.md#web-interfaces)
under **Settings → Web interfaces**. The root webmail page, first-run setup, JMAP,
DAV, SMTP, IMAP and POP3 retain their existing account authentication.

The browser receives an additional Secure, HttpOnly cookie valid for up to 12 hours.
Temporary panel access limits this unlock to the access window.
It is independent of the account session and grants no administrator role.
Changing or disabling the gate revokes existing management cookies. The browser
saving the new settings receives a replacement cookie so it can continue working.
Leaving the new-password field empty while the gate is enabled keeps its password.
Disabling the gate removes the stored password, so enabling it again requires
setting a password.
If an open panel loses management access, use **Unlock management access** to
return through the browser password check. The account session remains separate.

Browsers can cache Basic Auth credentials. Signing out of a solidMailer account
does not necessarily make the browser forget the separate gate password. Close
the browser's private session or remove its saved credentials when appropriate.
Rotate the gate password to revoke existing management access in other browsers.
Offline database recovery also clears management cookies. The restored gate
credentials remain configured and can be changed through the local CLI.

## Local CLI and recovery

The local CLI reads the private server configuration. It works independently of
the HTTP gate and does not require the gate password.

```sh
sudo solidmailer management-access status
sudo solidmailer management-access enable --username operator
sudo solidmailer management-access disable
```

The enable command prompts twice for the password without echoing it. For
automation, use `--password-stdin` with private standard input. Passwords are
never supplied as command-line arguments. A custom installation can supply
`--config /path/to/config.toml` as with other CLI commands.

Use the disable command to recover from a lost management password. No service
restart is required. Account authentication and administrator permissions still
apply afterward.

## Administration panel requests

For automation, use the [management API](API.md) at `/api/v1`. Its API keys
and optional Basic Auth are independent of this browser gate.

When the browser gate is enabled, the browser must first request `/admin/` over HTTPS using the
gate's Basic credentials and retain the returned management cookie. Send that
cookie alongside the account's normal Bearer token or account cookie for
`/api/admin/` requests. The two credentials have separate purposes and cannot
share one Authorization header. Gate credentials alone do not authorize any
administration operation.

Administration API calls without a valid management cookie return HTTP 403 with
`management_access_required`. Missing account authentication returns HTTP 401
with a Bearer challenge so browser API calls can display the normal sign-in form.
Native JMAP and DAV routes retain their Basic Auth challenges.
