# Firewall and network ports

This guide covers the default service ports in solidMailer v0.3.2. Apply the
rules in both the VPS firewall and your provider firewall.

For receiving Internet mail and using the built-in Let's Encrypt integration,
allow inbound TCP 25 and 80 from any IP. Allow client connections from the
addresses your users connect from. Choose public access for client services
when users need to connect from changing networks.

In an IPv4 firewall rule, any IP is `0.0.0.0/0`. For configured IPv6 listeners,
`::/0` allows any IPv6 source.

| TCP port | Purpose | Allowed inbound sources |
| --- | --- | --- |
| **25** | Incoming SMTP mail from other mail servers | **Any IP** |
| **80** | Let's Encrypt HTTP-01 validation and HTTP redirects | **Any IP** |
| **443** | Webmail, JMAP, CalDAV, CardDAV and WebDAV | Users' IPs, or any IP for public access |
| **465, 587** | Authenticated SMTP submission from email clients | Users' IPs, or any IP for roaming users |
| **993** | IMAP over implicit TLS | Users' IPs, or any IP for roaming users |
| **995** | POP3 over implicit TLS | POP3 users' IPs, or any IP for roaming users, if used |
| **110, 143** | POP3 STLS and IMAP STARTTLS | Clients using these ports, if used |
| **8443** | First-run setup, management and webmail | Your trusted IPs, plus users accessing services on this port |

The optional [management API](API.md) shares the administration listeners on
443 and 8443. No new port is needed. Its IP allowlist and rate limit apply
only to `/api/v1`. Choose public API access separately under **Admin → API**.
The panel switch leaves the API policy in effect.

Open the client ports your chosen clients use. For example, an IMAP client
using 993 and SMTP submission on 465 or 587 can operate with 110, 143 and 995
blocked. Restricting a client port to fixed source IPs requires those users
to connect from the allowed addresses.

Both 443 and 8443 serve the administration panel by default. To keep public
webmail, DAV and JMAP on 443 while restricting management, first test access
to `https://YOUR_VPS_IP:8443/admin/` from a trusted IP. Then open **Admin →
Server settings → Web interfaces** and select **Management port only**.
[Local only](ADMINISTRATION.md#check-or-recover-panel-access) supports an SSH tunnel.
Restrict 8443 to your
trusted addresses. Keep PostgreSQL, the local HTTP metrics listener and scanner
workers private. ClamAV uses `/run/clamav/clamd.ctl`. Keep TCP 3310 closed and allow FreshClam outbound DNS and HTTPS. Rspamd uses `127.0.0.1:11333` and needs no inbound firewall
rule. S3 backups, HTTPS alerts, MTA-STS and updates use outbound
HTTPS. DNS lookups, including DNSSEC and reputation checks, need a working
resolver.

Keep port 80 publicly reachable for certificate issuance and automatic renewal.
Let's Encrypt validates from changing IP addresses and publishes no fixed
validation allowlist. [Let's Encrypt firewall guidance](https://letsencrypt.org/docs/integration-guide/#firewall-configuration)

If you restrict outbound traffic, allow the following connections.

- TCP **25** to other mail servers for direct mail delivery.
- TCP **443** for Let's Encrypt and GitHub release checks and downloads.
- UDP and TCP **53** to your configured DNS resolvers for standard DNS queries.
- TCP **80/443** to the OS package repositories used during installation and
  dependency maintenance.

On Hetzner, add the inbound rules to the Cloud Firewall attached to the VPS.
Also allow the traffic in the VPS firewall when one is enabled. Hetzner Cloud
Firewalls allow outbound traffic by default when there are no outbound rules.
[Hetzner Cloud Firewall documentation](https://docs.hetzner.com/cloud/firewalls/overview/)

The installer prints a first-run URL at `https://YOUR_VPS_IP:8443/setup`.
After setup, use `https://YOUR_VPS_IP:8443/` for webmail and
`https://YOUR_VPS_IP:8443/admin/` for administration.
For the setup token and certificate fingerprint checks, follow the
[installation guide](INSTALL.md).

### Dedicated webmail

[Standalone webmail](WEBMAIL.md) uses the existing HTTPS listener. Allow
TCP 443 for webmail users and TCP 80 for automatic certificate validation
of both names. No additional listener is required. The server address and
webmail address share the same VPS IP, so a port rule allowing 443 also
allows connections to the server hostname on that port. Administration is
unavailable on the dedicated webmail hostname.
