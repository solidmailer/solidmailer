# Standalone webmail

The development build can serve one webmail site for all hosted mail domains.
The installer for v0.1.0 does not include this feature. The webmail client ships
inside solidMailer and uses the same server and PostgreSQL database.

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
   development installation. Select **Use a separate webmail hostname** and
   enter the full name. It must differ from the server hostname.
3. Optionally require the extra browser password described below. Finish setup
   or choose **Save webmail settings**.
4. Check **Admin → Security**. Automatic TLS requests one certificate for the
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
