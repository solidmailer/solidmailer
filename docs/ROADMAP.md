# v0.0.1 release gates

The first release includes the complete protocol roadmap. A working endpoint or
an advertised capability alone does not establish client compatibility.

| Area | Work and acceptance checks |
| --- | --- |
| Shared Rust core | PostgreSQL transactions, account isolation, quotas, live authorization, audit records, backup/restore |
| SMTP | Inbound local delivery, authenticated submission, durable outbound queue, retries and failure reports, TLS, DKIM, relay and sender-abuse tests |
| IMAP | Stable identities and UIDs, folders, flags, MIME fetching, search, copying/moving, deletion, concurrent clients and IDLE |
| POP3 | TLS, stable UIDLs, retrieval, maildrop locking, deletion on QUIT and disconnect recovery |
| JMAP | Session discovery, Core/Mail/Submission methods, owned blobs, result references, state and changes, integrated client checks |
| CalDAV | Principal/calendar discovery, event/task storage, conditional writes, recurrence/time-range queries, multiget and sync |
| CardDAV | Address-book discovery, vCard storage, conditional writes, queries, multiget and sync |
| WebDAV | Collections, file reads/writes, properties, copy/move, preconditions, authorization and change tracking |
| Exchange | Autodiscover, EWS, ActiveSync and MAPI/HTTP with real operations, automated protocol tests and a classic Outlook check |
| Administration | First-run browser setup, domains, addresses, users, roles, queues, certificates, DNS records and diagnostics |
| Webmail | Reading and composing mail, attachments, folders, search, safe message rendering and client preferences |
| Deployment | One installer, explicit OS support matrix, dedicated service account, service hardening, fresh-VPS tests |
| Updates | GitHub stable-release discovery, pinned signatures, bounded extraction, private backup, atomic activation, health and recovery tests |
| Publication | Source and dependency review, critical/high issues fixed, CI checks, installable assets, signed manifests, documentation and verified public downloads |

Implementation status is work in progress. SMTP, submission, IMAP and POP3 have
passed initial independent client tests; the core and backup have passed database
integration tests. Independent DAV tests cover properties, files, calendar/card
queries, synchronization, conditional writes and locking. Independent JMAP tests
cover session discovery, MIME and blobs, mailbox/message queries and mutations,
thread reads, state changes, event streams and account isolation. JMAP submission
also passes local/queued delivery, independent SMTP outcome, source-deletion,
sender/recipient authorization and Sent-folder follow-up checks. The embedded web
panel and webmail pass real Chromium desktop/mobile workflows and message-rendering
security checks. Exchange NTLMv2, Autodiscover, initial EWS mailbox/synchronization
operations and ActiveSync mail/folder/attachment/push operations pass independent
HTTPS checks; see [Exchange status](EXCHANGE.md). Exchange calendar/contact paths,
additional ActiveSync semantics, MAPI/HTTP, the classic Outlook check and the
complete prepublication review remain pending.
A support matrix with exact tested clients and known limits will accompany the
reviewed release.
