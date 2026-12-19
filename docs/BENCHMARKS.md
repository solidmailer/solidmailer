# Reproduce the idle resource measurements

The [requirements page](https://www.solidmailer.dev/requirements/) reports a small, isolated test of solidMailer v0.2.6. Use a disposable machine with no real accounts. Keep test mail local and separate each server installation. A quiet server with a few messages does not predict production capacity.

## Workload

1. Use Alpine 3.25 x86-64, two shared vCPUs and PostgreSQL 19.0. Test the default installation with Rspamd 4.3.0 and a separate fresh installation with `--without-rspamd`.
2. Create one mailbox. Append ten messages via IMAP to its Inbox. Use a unique Message-ID and synthetic From, To and Subject headers. For each body use 200 lines of 80 random hexadecimal characters separated by CRLF, about 16 KiB per message.
3. Disconnect the client and measure. Grow to ten mailboxes and then 25, adding ten messages per new mailbox. Measure at each count without restarting the server. Keep other clients and outbound delivery idle.
4. Record machine, software versions, enabled features and background activity with the results. For other servers, repeat the same workload with all equivalent local services included. Do not compare vendor sizing guidance with a process measurement.

## Measure

Run the following inside the test environment with access to the named processes. The sampler reads the Linux process filesystem. It waits ten seconds, then takes seven samples five seconds apart. Supply the executable names of the services in the test. Omit `rspamd` only for the run without the scanner.

```sh
sudo python3 scripts/measure-idle.py solidmailer postgres rspamd
```

Memory is the median sum of proportional set size (PSS). CPU measures persistent process ticks between samples as a share of one core. Short-lived processes may be missed. The sampler stops if a requested service is missing. Run on a dedicated host so other processes with the same executable names are excluded.

The reported solidMailer data size adds these two values after converting bytes and KiB to MiB. It excludes OS files, installed software, other databases and PostgreSQL write-ahead logs.

```sh
sudo -u postgres psql -d solidmailer -Atc 'SELECT pg_database_size(current_database())'
sudo du -sk /var/lib/solidmailer
```

## Recorded results

| Mailboxes | Rspamd | Median PSS (MiB) | Mean CPU (% of one core) | Data (MiB) |
| --- | --- | ---: | ---: | ---: |
| 1 | On | 259.4 | 1.60 | 14.7 |
| 10 | On | 307.6 | 1.02 | 25.0 |
| 25 | On | 329.4 | 1.25 | 34.7 |
| 1 | Off | 166.3 | 1.51 | 14.7 |
| 10 | Off | 204.4 | 1.15 | 25.0 |
| 25 | Off | 225.9 | 1.45 | 34.8 |

Sample collected on 19 December 2026. CPU varies with maintenance work. Use separate load tests for concurrent clients, inbound scans, delivery bursts and backups.
