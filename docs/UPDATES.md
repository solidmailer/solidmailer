# Manage updates

Open **Admin → System → Updates**. A new installation checks package versions
daily and keeps automatic software upgrades **off**. FreshClam and Rspamd keep
refreshing their data independently. No extra public port is required.

| Component | Available version | How it changes |
| --- | --- | --- |
| solidMailer | Latest signed stable GitHub release | Install release or `sudo solidmailer update`. The existing updater checks compatibility, makes a backup and checks readiness. |
| ClamAV | Linux distribution package, including FreshClam | Manual or optional classified security updates |
| Rspamd | Linux distribution package and related libraries | Manual or optional classified security updates |
| PostgreSQL | Installed local server package and its version 19 candidate | Manual maintenance only. Never a major upgrade. See the running server version under **Maintenance details**. |

## Existing servers

Verify a recent backup, then run `sudo solidmailer update`. Existing scanner
settings, system packages and services remain under your control. A pre-v0.3.0
installer lacks the component timer. Register it once as root.

If this server uses all three local services installed by solidMailer, run

```sh
sudo solidmailer update --components --setup --manage clamav,rspamd,postgresql
sudo solidmailer update --components --check
```

Omit absent scanners, custom services and remote or shared databases from
`--manage`. For a server with external PostgreSQL and local Rspamd only,
use `--manage rspamd`. Omit the option for inventory and signed release
updates only. Repeating setup replaces the list and turns automation off.
On a fresh installation since v0.3.0 the installer registers only the services it
provisions. A server supplied with `--database-url-file` stays externally managed.

The worker expects the standard installation paths, service names, local
readiness address, scanner socket and Rspamd port. It never provisionally
installs a missing scanner. Follow the [antivirus setup](ANTIVIRUS.md) if needed.

### DKIM after upgrading from v0.3.4 or earlier

Run **Admin → Domains → Check DNS** for each domain. If a matching legacy
key triggers a format warning, [replace the TXT value at the same selector](ADMINISTRATION.md#dkim-public-keys).
The upgrade preserves your signing keys and leaves public DNS untouched.

## Manual maintenance

Review the package plan, confirm a current backup and choose a maintenance
window. The panel queues the chosen action. The CLI runs it immediately.

```sh
sudo solidmailer update --components --check
sudo solidmailer update --components --only clamav
sudo solidmailer update --components --only rspamd
sudo solidmailer update --components --only postgresql
```

`sudo solidmailer update --components` applies **all eligible managed packages**,
including PostgreSQL 19. Use `--only` to select one service. The command
`sudo solidmailer update` handles the signed application release separately.
After registering the worker, `sudo solidmailer system updates` includes its
inventory alongside GitHub release notes.

Each package operation refreshes the repository data, checks readiness, applies
the package transaction, restarts the affected service and checks health and
installed versions. The scanner can be briefly unavailable. Mail requiring a
scan may wait. A PostgreSQL restart briefly interrupts database access. A
failed check stops remaining work. Verify service status and the package
manager log before retrying. System package transactions have no automatic
rollback. `solidmailer rollback` switches the application binary only. Turn off
automatic security updates and finish pending maintenance before rolling back
below v0.3.0.

## Security updates

On supported hosts, enable **Automatic security updates** or run

```sh
sudo solidmailer update --components --security on
```

Use `--security off` to pause. The daily task only considers managed ClamAV
and Rspamd packages classified as security fixes. All solidMailer releases,
PostgreSQL packages and unclassified changes require a manual request. Your
OS may have its own independent unattended upgrade policy.

| Package manager | Policy |
| --- | --- |
| APT | Check the exact candidate's security suite and simulate the transaction. Automatic changes must all be classified, related upgrades. |
| DNF | Use security advisory metadata and the native security filter. Repositories without advisories may have no eligible fixes. |
| Alpine APK and openSUSE Leap | Manual component upgrades using the distribution package manager |
| Arch and openSUSE Tumbleweed | Inventory only. Use a full distribution upgrade to avoid partial changes. Arch reads the existing sync database. |

The available version is the distribution candidate, which can differ from an
upstream release. Review support warnings against vendor backports and the
[ClamAV lifecycle](https://docs.clamav.net/faq/faq-eol.html),
[Rspamd support policy](https://docs.rspamd.com/faq/) and
[PostgreSQL lifecycle](https://www.postgresql.org/support/versioning/).
This release flags missing managed packages, upstream ClamAV branches below
1.4, Rspamd branches below 4 and PostgreSQL versions outside 19. Warnings are
a review aid. They do not determine whether an individual CVE applies.

## Status and troubleshooting

- **Protection data** separates the loaded signature date or newest map source
  timestamp from the local daily database file and HTTP map cache refresh times.
  The newest map can refresh even when the source has no changes. The worker
  samples local files approximately every 15 minutes. A dash means no usable
  timestamp was observed. Custom paths and memory-only lists may have no entry.
- Enable the **updates** notification category for package, support and
  maintenance warnings. Existing channel settings and daily duplicate limits apply.
- Web actions write an empty, fixed-name marker. A root timer reads the action
  name and ignores file contents. Requests expire after an hour. Repeating a
  web check or a component upgrade is limited to once every 15 minutes per action.
  The web server has no package manager or sudo access.
- On systemd check `systemctl status solidmailer-components.timer` and
  `journalctl -u solidmailer-components.service`. The timer checks for requests
  roughly once a minute. Alpine uses `/etc/periodic/15min/solidmailer-components`.
  Other OpenRC hosts use the system cron directory. Use the CLI for an
  immediate check. The root-owned snapshot lives at `/opt/solidmailer/components.json`.
