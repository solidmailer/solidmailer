# Mail protection

Open **Admin → Protection**. Start with **Protection overview** to check
scanner availability, loaded signature age, optional AI checks and quarantine.
Choose a domain in the header to narrow inbound trends and targets.

## Set a policy

1. Set server defaults in **Rspamd** and **ClamAV**.
2. Open **Policies**. Choose a domain and, optionally, one of its mailboxes.
   Review the effective values and inherited restrictions.
3. Choose a preset or enter custom scores. Save the rule. Remove the override
   to inherit the parent values again. Test representative mail before enforcing
   a lower rejection threshold.

| Rspamd preset | Junk | Quarantine | Reject |
| --- | ---: | ---: | ---: |
| Relaxed | 8 | 15 | 25 |
| Balanced | 6 | 12 | 20 |
| Strict | 4 | 8 | 15 |

Scores apply from the threshold upwards. A mailbox can override domain scores
and a domain can override server scores unless its parent locks them.
Locked scores limit personal exceptions. Explicit Rspamd actions still apply.
Server checks for malware, blocked senders and message authentication apply
independently. Sender exceptions require alignment. Use trusted IPs only for
systems you control. Enter individual addresses, one per line.

Domain and mailbox rules can add blocked extensions, MIME types and file
restrictions or lower the scan size. They cannot lift a parent’s file
restriction or enable a disabled scanner. A server administrator can disable
automatic AI checks for a domain or mailbox. Mailbox opt-outs and the
[server AI policy](AI.md) still apply.

## Mixed deliveries

SMTP returns one final reply after DATA. If all local recipients reject a
message, the server can reject it. For mixed outcomes solidMailer holds the
affected copies in **Quarantine** and delivers the others according to their
own rules. A held copy does not trigger forwarding or vacation mail.
Several aliases targeting one mailbox share its decision. An alias domain
can tighten restrictions.

Review the recipients and reason before release. Release checks current
routing and attachment restrictions, runs required antivirus checks and
delivers locally. An ownership change or a continuing file block prevents
release. See [antivirus](ANTIVIRUS.md) for scanning directions and rescans.

## Test and monitor

**Test protection** accepts an EML message or a ClamAV file sample up to
2 MiB. It sends nothing to recipients. Use synthetic data. Rspamd uses local
test connection details and its configured services, which can include DNS
lookups. A sample cannot reproduce a remote sender's full SMTP session.

The overview counts incoming recipient outcomes by UTC day for 7 or 30 days,
subject to tracking retention. An antivirus block can include attachment
policy. Marked legitimate counts user corrections. Rspamd scans and flagged
counts are server-wide since process startup, before recipient exceptions.
The latter counts actions, malware indicators or the server junk threshold.
Process uptime, cumulative CPU time and resident memory depend on Linux
process visibility. Scanner and host settings always apply server-wide.

## Managed scanner settings

Use **Rspamd** to adjust module groups and use **ClamAV** to configure
scan timeout, concurrency and the signature age warning. The following
restart options require an installer-managed scanner and the
[component worker](UPDATES.md#existing-servers).

| Engine | Supported settings |
| --- | --- |
| Rspamd | 1–4 workers, system DNS or a running local resolver at 127.0.0.1 or 127.0.0.53 |
| ClamAV | Archive depth 8, 12, 17 or 24, extracted size 100–400 MiB in 100 MiB steps, 1–4 threads |
| FreshClam | 4, 8, 12 or 24 checks per day |

Choose **Apply and restart** and check **System → Updates**. Allow 15 minutes
between changes. Delivery may wait during a restart. The worker validates
supported settings, restarts the service and checks health. If the restart
or checks fail it restores the prior files and retries startup. Investigate
any restoration error locally. Keep a backup of custom configuration.

Before rolling back below v0.3.3, review active overrides, IP and module
settings, score locks and custom file restrictions. The CLI stops rollback
when the previous release cannot enforce them. Restore equivalent protection
before clearing a rule.
