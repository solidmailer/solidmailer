# Resource limits

These are development defaults, pending the complete v0.0.1 review and client
compatibility checks. The original MIME message is retained in full; the optional
body search index retains the first 8 MiB of normalized text.

| Resource | Current limit |
| --- | --- |
| Message | 25 MiB by default; configured maximum must fit within 1/32 of physical/container RAM |
| MIME | 4096 parts, 32 levels, 3 transfer-encoded nested messages |
| MIME headers | 256 KiB per block, 2 MiB and 8192 fields across all nested parts |
| JMAP request | Memory-dependent, advertised in the session; JSON structure is checked before allocation |
| JMAP batch | 32 method calls, 256 objects per get, 64 mutations per set |
| JMAP responses | 32 MiB encoded per batch, with a separate bounded in-memory object budget |
| JMAP composition | 256 parts and 32 levels; owned attachments only |
| Mailboxes | 1000 per account, 32 path components, 512 bytes per complete path |
| Message rows and folder memberships | 100,000 messages and 500,000 memberships per account, in addition to the byte quota |
| DAV resources and properties | 20,000 nodes and 64 MiB of properties per account |
| Exchange objects and properties | 250,000 mapped objects and 64 MiB of properties per account; 1 MiB per object |
| Change histories | Compact at 110,000 events to retain 100,000 per JMAP/DAV entity and per-account Exchange journal |
| EWS | 64 objects per batch, 100 search results per page, 512 synchronization events per page; bounded XML and response allocation |
| ActiveSync | 32 devices per account, 16 collections per Sync, 512 mutations or changes per collection, 64 folders per Ping |
| ActiveSync retry cache | 7 days, 10,000 records and 16 MiB per account; conflicting payloads for one request ID are refused |
| ActiveSync wire data | 32 levels and 20,000 WBXML nodes; 32 MiB Sync response, device-bound 30-day synchronization keys |
| MAPI development contexts | 16 per account and 1024 globally; 15-minute idle timeout and 12-hour maximum lifetime |
| MAPI handles and tables | 256 handles and 32 tables per context; table rows share the 300,000-row global mail snapshot budget |
| MAPI object notifications | 32 subscriptions per context; the existing bounded account journal retains pending details; expired history requires a fresh context |
| MAPI table notifications | Up to 32 automatic watches per context, separate from object subscriptions; basic events coalesce changes, and live refresh reuses existing row reservations |
| MAPI sync-state codec | 2 MiB serialized ID set, 128 replicas and 131,072 decoded ranges; ranges remain compressed in memory, and predecessor lists admit 128 namespaces |
| MAPI synchronization | 64 MiB of retained state and metadata work per account; global admission is one eighth of detected RAM, clamped to 16–128 MiB; declared upload buffers, decoded capacities and queued workers retain their charges; the active engine accepts the mailbox's current replica namespace |
| MAPI contents downloads | At most 100,000 folder views; preadmitted metadata work of 8 MiB plus 384 bytes per view and four times the retained Given/Seen/Read state size; one immutable message data/index pair at a time; scope expressions have at most 256 nodes and 16 levels |
| MAPI offline IDs and imports | 1–65,536 IDs per reservation; at most 4,194,304 unclaimed IDs in 4,096 intervals per account/replica; an imported header holds a 64 KiB state charge and shares normal message-editor limits; ID claims and state acknowledgements commit with the imported message |
| MAPI unused-ID declarations | 1,365 wire ranges per request, 4,096 stored intervals per folder and 32,768 per account; allocation provenance retains at most 131,072 intervals per account/replica; all ranges remain compressed |
| MAPI normal-mail hard-delete imports | 4,096 source keys per batch, further bounded by ROP packet size; source keys and free-ID interval capacity are validated before the transaction commits; unused-ID hint limits do not block mail deletions; other folder memberships remain intact |
| MAPI normal-mail hierarchy hard deletes | 4,096 source keys per batch within the ROP packet limit; one owned captured hierarchy with path-byte admission; at most 100,000 affected memberships across the complete subtree; defaults and folders outside the collection scope are protected |
| MAPI folder imports | A 128 KiB request-work charge; mail folders share the 1,000-mailbox limit; foreign history and native folder metadata are preadmitted at six times their serialized size before loading, and their charges follow clones and workers |
| MAPI conflict notes | At most eight original versions and 128 KiB of protected metadata; the winner and embedded originals together fit the configured message size and normal attachment limits; rejection keeps live mail and the private pending edit unchanged |
| MAPI notification waits | One per mailbox context, up to 5 minutes; separate shared long-poll admission, without retaining an ordinary request guard or database connection while idle |
| MAPI mailbox wire data | 256 KiB request, 512 ROPs per batch, 256 handle references, 256 properties per get and 128 table columns; bounded 32 KiB property output |
| MAPI address book | 256 KiB request; 128 rows per page, 128 columns, 256 names and 4096 explicit IDs per request; 1 MiB reply |
| MAPI editing | 16 message editors per account and 64 globally; 128 KiB scalar edits; retained editing metadata shares 2 MiB per account and 8 MiB globally |
| MAPI writable attachments | 128 per message; 512 KiB of attachment layout metadata; child saves share message editing and stream budgets |
| MAPI stream files | 32 files and 256 MiB per account; 256 files and 512 MiB globally; binary streams are bounded by the configured message size |
| MAPI FastTransfer downloads | 32 KiB data per ROP; an item uses two admitted stream files for data and lexical boundaries, with no retained in-memory atom index; a message list adds one admitted target-ID file and retains at most one item pair; nesting is limited to 32 levels |
| Webmail file downloads | One active file body and eight queued files; preparation shares read admission, with at most three attempts for temporary capacity errors; eight ready object URLs at most, retired after five seconds or an account change |
| Submission | 100 recipients per message |
| Temporary uploads | 256 grants per account and four configured message sizes; grants expire after 24 hours |
| Queue | 10,000 active jobs per owner and 100,000 globally, including local retries. Completed jobs consume no active slots. |
| Submission records | Completed records use tracking retention. Deleting a record does not cancel delivery. |

Transfer and CPU admission use the smaller of physical RAM and the cgroup memory
ceiling. Expensive workers retain their permits until they finish even when the
requesting client disconnects. Health and small metadata responses do not consume
bulk download reservations. HTTP writes time out after 60 seconds without write
progress; SMTP DATA has a five-minute total deadline. HTTP request bodies are
collected before handler admission with a 30–180 second deadline, under a shared
byte budget; stalled bodies cannot occupy all handler slots. Login/setup bodies
are limited to 16 KiB, Autodiscover to 64 KiB and MAPI to 256 KiB, including
chunked requests.

Runtime PostgreSQL connections default to a 60-second statement deadline,
15-second lock wait and 60-second idle transaction limit. Statement and lock
deadlines are configurable with `database_statement_timeout_secs` and
`database_lock_timeout_secs`. Statement and lock timeouts abort the transaction
and return a retryable busy response. New pool connections receive the same limits. Schema
migrations use a separate connection so runtime deadlines do not interrupt them.
Each running server or database-management CLI also holds one dedicated
PostgreSQL connection for its lifetime to exclude offline recovery, even when
its runtime pool becomes idle. Include that connection in database sizing.
New runtime backends verify the process's captured database instance identity
after acquiring their recovery lease. An old process cannot reconnect across
recovery; unchanged instances allow ordinary backend recycling.
Runtime connections also enable PostgreSQL's one-second
[`client_connection_check_interval`](https://www.postgresql.org/docs/19/runtime-config-connection.html#GUC-CLIENT-CONNECTION-CHECK-INTERVAL).
Native MAPI saves, submissions and address-book reads hard-close canceled SQL
connections so abandoned work releases both the runtime pool slot and a blocked
backend. MIME and signing workers retain the operation's allocation reservation until their
work finishes. Native submissions use the same 100 distinct recipient limit,
queue admission, account quotas and settings/queue/account lock order as shared
delivery. Saving a draft and delivering it are separate transactions; recipient
delivery, Sent archival and post-submit source disposition are atomic together.
Address-book reads use repeatable-read snapshots. Directory IDs are persistent
32-bit values and are never reused after account removal. English directory
sorting requires PostgreSQL ICU support, included by standard distribution
packages. Directory searches admit 128 columns and return at most 128 complete
property rows, or 4,096 IDs when no property rows were requested. A larger table
returns `TableTooBig`, including when it exceeds the client's requested count.
Search evaluation admits 128 restriction nodes and 16 nested levels; more complex
filters return `TooComplex`. Structural decoding has separate hard limits before
allocation. ICU search collations preserve the requested case and accent precision.

Limits return explicit protocol errors; admission failures do not discard stored
mail. Search limits affect the derived body index, while fetching a message or
attachment continues to use its original bytes.

Current state and object change keys survive history compaction. Expired JMAP
states return `cannotCalculateChanges`; DAV returns `valid-sync-token`; Exchange
returns `ErrorInvalidSyncStateData`. Clients must perform a full synchronization.

## Outbound delivery

The default is three workers and one active job per destination domain.
The worker ceiling is the smaller of `outbound_workers` and the number of
maximum-sized messages fitting one twelfth of the memory budget, with that
memory-based ceiling clamped to 2–16. Each SMTP DATA stream uses a reusable
dot-stuffing buffer. Set `outbound_workers = 1` to serialize delivery.
The optional mail webhook uses a single background task with a bounded
request time. See [delivery and disk settings](OPERATIONS.md#delivery-and-dns).
