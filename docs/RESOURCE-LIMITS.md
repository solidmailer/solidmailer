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
| Exchange objects and properties | 250,000 mapped objects and 64 MiB of properties per account; 64 KiB per object |
| Change histories | Compact at 110,000 events to retain 100,000 per JMAP/DAV entity and per-account Exchange journal |
| EWS | 64 objects per batch, 100 search results per page, 512 synchronization events per page; bounded XML and response allocation |
| Submission | 100 recipients per message |
| Temporary uploads | 256 grants per account and four configured message sizes; grants expire after 24 hours |
| Queue | 10,000 pending and 100,000 retained items per sender; 100,000 pending globally |
| Submission records | 100,000 per account; destroying a record does not cancel delivery |

Transfer and CPU admission use the smaller of physical RAM and the cgroup memory
ceiling. Expensive workers retain their permits until they finish even when the
requesting client disconnects. Health and small metadata responses do not consume
bulk download reservations. HTTP writes time out after 60 seconds without write
progress; SMTP DATA has a five-minute total deadline.

Limits return explicit protocol errors; admission failures do not discard stored
mail. Search limits affect the derived body index, while fetching a message or
attachment continues to use its original bytes.

Current state and object change keys survive history compaction. Expired JMAP
states return `cannotCalculateChanges`; DAV returns `valid-sync-token`; Exchange
returns `ErrorInvalidSyncStateData`. Clients must perform a full synchronization.
