# Exchange development status

Exchange interoperability is planned for a later release. Developers can enable
the experimental endpoints with `cargo build --features exchange` and run the
additional cases with `cargo test --features exchange --test core -- --ignored`
against a disposable PostgreSQL database.

Native HTTPS Autodiscover and NTLMv2 authentication pass an independent pyspnego
client test. NTLM requires a generated application credential; human passwords
remain Argon2 hashes and are not stored as NT verifiers. Application verifiers
are encrypted with an account- and credential-bound AES-256-GCM key under the
private data directory. Backups must preserve this key with the database.

NTLM is connection-bound, uses single-use challenges, and requires a MIC, the
expected HTTP service principal and TLS certificate channel binding. Legacy
NTLMv1 is refused. Credential revocation is checked on subsequent requests.
Basic credentials are accepted only over TLS at these endpoints.
Delayed request bodies are covered by a real TLS handshake regression: an early
NTLM challenge must retain its HTTP connection through the next handshake step.
Startup refuses an encrypted credential database without its matching private
key. Restore both the database and `keys/app-credentials-v1.key` from one backup.

The EWS development adapter exercises folders, MIME reads, drafts, attachments,
read flags, move/copy/delete, DKIM-signed delivery, hierarchy synchronization and
mail-folder synchronization. These operations share the Rust mail core with
SMTP, IMAP and JMAP. MIME edits replace the immutable native Email and IMAP UID
while retaining the Exchange object's public identity. A bounded membership
journal records folder removals even when the message remains elsewhere.
EWS message identifiers include their folder view, so `ParentFolderId`, moves,
deletions and synchronization refer to the selected membership. Moving or
deleting one view preserves the same native Email in its other JMAP labels.
Editing a draft's immutable MIME retains its public EWS identity in each folder.

The independent HTTPS test also checks cross-account denials, stale change keys,
binary attachment preservation, native JMAP parity, Bcc removal, synchronization
scope binding and folder moves. Run it with the pinned Python dependencies and
the disposable PostgreSQL fixture:

```sh
cargo test --locked --test core exchange_discovery_and_ntlm_work_with_an_independent_client -- --ignored
```

`SoftDelete` is refused until a recoverable-items store is implemented. Ordinary
deletion can move a view to Trash; `HardDelete` removes the selected folder view.
Deleting the last view removes the native message permanently.

The ActiveSync development adapter uses native, bounded WBXML and advertises
version 14.1. Independent pyactivesync checks cover provisioning, folder discovery
and mail-folder creation/rename/deletion, mail synchronization and device-bound
keys, item estimates, MIME/attachment fetches, read/flag state, message moves,
signed sending and durable retry detection. Sending replaces the From address
with the authenticated user's primary address. Moves and folder deletion retain
other native JMAP labels. Push waits release handler slots, have per-device and
global limits, and check credentials while waiting. This is still an incomplete
adapter: calendar/contact synchronization, rolling filters and additional command
semantics remain release work. Unsupported commands and properties return errors.
Follow-up types, dates and reminders are retained in shared Exchange metadata;
date-only updates receive a new change key and synchronization event even when
the native flagged/completed keyword stays unchanged.

The MAPI/HTTP development adapter has native binary framing, DIRECT2 decoding,
authenticated mailbox and address-book context lifecycles, private mailbox logon,
stable folder IDs, receive-folder lookup, store/folder/message property reads,
hierarchy and mail contents tables, message opening and recipient reads.
Read-only property streams support plain/HTML bodies, transport headers and
large metadata, with byte reads, size queries and signed-offset seeking. Body
format discovery follows the best-body properties; decoded HTML uses UTF-8.
Attachment tables, numbered attachment handles, metadata and byte streams retain
the original binary bytes and text attachment charset. Attached emails open as
native embedded message objects with their own recipients, body streams and
nested attachment tables. Their persistent IDs survive reconnecting; replacing
the containing MIME invalidates handles tied to its earlier version.
FastTransfer CopyTo and CopyProperties download saved messages, attachments,
embedded messages and folder properties through GetBuffer. Full bodies and
attachment bytes use admitted temporary files; a second admitted file preserves
lexical boundaries across response chunks. Property filters apply to the root,
while recipient and attachment children keep their own complete projections.
Editable attachments include private property and byte changes without saving
them; existing transfers retain their captured values. CopyMessages downloads
requested messages in order, capturing one item at a time and releasing its
transfer files before the next item. Its MIME and protected transfer metadata
come from the same database snapshot. Its entry-ID flag controls change metadata
and the original EntryID. A captured item finishes consistently across later
edits or deletion; subsequent items are resolved when reached. RecoverMode emits
an explicit warning for a missing or inaccessible item and continues with the
next item; without recovery the failure terminates that context. Unsaved
message-level edits and recursive folder downloads remain release work and return
explicit errors where unsupported.
Per-message and folder-level read/unread operations share native flags and the
EWS/EAS membership journal. They preserve the content change key, change number
and modification time while still advancing read-state synchronization. Content
versions survive journal compaction; repeated read-state requests are no-ops.
Messages and folders expose native predecessor change lists alongside their
change keys. With server-originated changes, the maximum XID in this replica
includes its previous versions. Folder versions also track child creation,
removal and moves, including the virtual IPM parent. Read state has its own
durable per-view change number; content-only MIME saves retain it while preserving
the native message ID. These numbers survive rollback, restart and history
pruning. Foreign change-key imports and conflict originals share that durable
history, as described below.

Native hierarchy synchronization downloads real descendant folders from the
shared mail and DAV stores. It accepts chunked Given/Seen state uploads, reports
parents before children, reports removals from the selected subtree with
hierarchy deletion records, and retains those client IDs when deletions are
suppressed. Required folder headers survive property exclusion filters;
content-only internal fields are omitted. The captured owner-fenced view is
immutable while it is downloaded.
Changes made afterward remain available in the next synchronization.

Transfer-state handles contain independent snapshots. They return the initial
state until the complete download has been delivered, then the final
state. Change-number gaps are compacted only through the captured view's ceiling;
Given IDs describe delivered folders and reported removals. State input and
metadata work have explicit global and account memory admission, including work
that remains queued after a request is cancelled. Stale replica namespaces and
malformed replacement uploads are refused without replacing the last good input
state. Atomic folder graph updates preserve native parent IDs through name swaps,
subtree renames and moves under newly created folders. An additive migration
repairs stale parent metadata and reports the corrections to native clients.
Native contents synchronization downloads normal mail from the shared store.
It captures bounded folder metadata and resolves each changed message when that
item is reached. The captured MIME, recipients, attachments and version headers
then finish consistently through subsequent edits or deletion. Required change
headers survive property filters. Optional progress records, newest-first order,
read-only changes, restriction removals and folder-view deletions are covered by
an independent binary client over TLS. A database timeout leaves the same
context retryable without treating unqueried messages as deleted.

Clients retain separate state for each folder and restriction. Supported scopes
combine delivery/modification time, size, associated status and content-versioned
Draft/attachment flag tests. Unsupported or read-dependent restrictions return
an explicit error. Read changes do not force a MIME download, and a freshly
captured message's read flag takes precedence over an older queued read change.
Only delivered content versions advance Seen state; compaction stays below the
captured ceiling so a later body cannot hide an earlier post-capture append.
NoDeletions and IgnoreNoLonger retain the corresponding Given IDs. Associated
message storage and typed calendar/contact contents remain release work; a
populated DAV folder is not reported as an empty mail
folder. The existing empty associated-message set retains uploaded FAI state.

Native upload collectors accept chunked Seen/FAI/Read state and retain independent
checkpoint snapshots. Batched read imports validate every identifier before a
single shared-store transaction and preserve content versions. Normal message
imports stage a blank, private replacement: opening or abandoning a handle changes
neither live MIME nor its reserved ID. Save rechecks predecessor history, preserves
folder memberships, clears old client properties and subobjects, and commits the
message, foreign change key and collector acknowledgement together. Duplicate
changes are ignored; FailOnConflict rejects incompatible history without losing
the private edit. With FailOnConflict clear, a conflict note retains each original
as an embedded message and copies the temporary winner's contents and subobjects.
Exact modification time determines the winner, followed by wire GUID bytes and
the incoming version on an exact tie. The note merges all predecessor history;
ICS transfers each original version with its own history instead of the wrapper.
The collector leaves that result unseen so the client can download the alternates.
Repeated conflicts flatten the originals and discard only dominated versions.
A direct message edit resolves the note and preserves the merged lineage.
Normal mail-folder uploads retain reserved FIDs from creation through parent moves
and subtree renames. They preserve foreign predecessors, native comment/visibility
properties and exact modification times. Folder conflicts merge history and choose
the later writer; an equal timestamp keeps the server version. The conflict result
remains unseen for the client to download. Mail delivery/read-count updates leave
the folder's own version intact, while real name, parent and property changes
advance it. Immutable checkpoints, validation and allocation claims commit with
the final hierarchy. Typed folder uploads, retained soft deletions, associated
messages and destination FastTransfer uploads remain release work.

Native mail moves claim a fresh, reserved destination MID and atomically remove
the source view. They preserve immutable MIME and other folder memberships. If
the destination already contains the same logical Email, it receives a separate
copy without collapsing either destination view; that additional copy consumes
storage quota. Ordinary moves require no additional message storage. A client
history containing unsaved content receives the successful NewerClientChange
warning, without applying its supplied change key or predecessors. The client
can then upload that content to the new destination MID. Committed moves update
the collector's Seen state while previously captured checkpoints stay immutable.
Validation, quota failures and database timeouts roll back the move and ID claim.

Offline ID reservations publish contiguous ranges from the shared allocator only
after committing their sequence boundary and account/replica-bound free ledger.
Imported IDs are claimed once at Save; deleting their objects or compacting history
cannot make them available again. Imported FILETIME values retain 100 ns precision
through reads and restriction checks. Read changes preserve that timestamp and the
foreign change key; direct server edits create a native key and retain imported
predecessors. Server namespace rotation also retains foreign predecessor history.
NoForeignIdentifiers affects source identifiers, without replacing change history.

Clients can report unused reserved IDs through RopSetLocalReplicaMidsetDeleted.
These compressed ranges are durable and apply to one folder. The server verifies
allocation provenance and rejects a declaration covering a live object before
changing any range. Private uploads recheck the declaration when they save, so
an already open handle cannot bring an excluded ID back into that folder. A
declaration does not delete mail or consume the ID in other folders. The remaining
unused reservations from older private databases seed the allocation ledger;
already consumed IDs from those databases have no provable reservation history.

Database compatibility generation 5 excludes older readers that do not understand
this history and the unused-ID declarations. Its migration requires other processes to stop and changes the internal
connection-admission identity, preserving mailbox and address-book namespaces.
Native message creation, property edits and SaveChanges now share the same mail
store. Unsaved changes remain private to their handle. Saving preserves each
MAPI folder-view ID and any existing EWS public identity while replacing the
native Email and IMAP UID. Conflicting content edits fail unless the client
requests a force save; an unrelated read-state update does not cause a conflict.
Native contents collectors can import hard deletions of normal mail through
RopSynchronizationImportDeletes. A batch validates all source keys and its
free-ID ledger budget before committing. It removes only the target folder's
membership, preserving other labels and immutable content. Unknown allocated IDs
are permanently consumed, so pending uploads cannot
restore a deleted object or reuse its identity elsewhere. Unallocated future
counters are ignored. The unused-ID hint budget does not limit mail deletions.
Deleting objects does not acknowledge content or read changes; clients maintain
their own download Given state.
Hierarchy collectors can hard delete normal-mail folder subtrees. The complete
subtree, collection scope, protected default folders and total membership count
are checked before the transaction removes any folder. Descendants are removed
first through the same shared mail-store operation as the CLI. Mail with labels
outside the deleted tree keeps its identity and immutable content. Unknown
allocated folder IDs cannot be imported again, and unused-ID hints attached to
permanently removed folders are reclaimed.
Retained soft deletions, typed calendar/contact hierarchy deletion and associated-
message deletion remain release work; a soft request is never converted into a
hard deletion.
The current writable properties include subject, plain/HTML bodies, message
class, body codepage and read/draft flags. Saved HTML is normalized to UTF-8.
A clean save advances LocalCommitTime without changing the content version or
last modification time. Subject and plain/HTML body streams support read/write
and create/truncate modes, ordinary and extended writes, resizing and commit.
Cloned streams share bytes and preserve independent cursors. Writes remain
private until SaveChangesMessage; incomplete text encodings can be repaired
across writes but cannot be saved. Read-only saves revoke existing write
aliases. Replacing a streamed property through SetProperties invalidates its
older writers. Changing body format discards the obsolete body representation.
Stream copying uses a bounded buffer, preserves both cursors and handles
overlapping ranges without overwriting unread bytes. Its failures include the
required byte counts and missing-destination fields so a following ROP can be
decoded correctly. A malformed destination index is rejected before any earlier
operation in the batch can commit.
File attachments support create, delete, property changes and binary write
streams. Saving an attachment stages an immutable snapshot in its containing
message; saving the message commits those snapshots to the shared mail store.
Later writes remain private until the next attachment save. Conflicting child
edits require an explicit force save, which merges unrelated property changes.
Attachment numbers remain stable while their message and table are open,
including after deletion and saving. Protected record keys survive saves and
reopening; a message copy receives different attachment keys. Filenames, binary
bytes, rendering positions, timestamps and supported metadata survive reopening
through native MAPI and EWS edits. A header-only EWS change can be merged with
pending attachment changes by explicitly force saving the message. Attachment
tables track staged additions and deletions and parse each requested window once.
Saving either parent or child as read-only revokes its existing write aliases.
Native `SubmitMessage` and `TransportSend` save pending message and attachment
changes, then use the shared sender authorization, DKIM and delivery engine.
Local delivery, outbound queue entries, an optional Sent copy and source
disposition commit together. Rejected delivery can leave the implicitly saved
draft, but cannot leave a partial recipient copy or queue job. Authorized aliases
remain the represented From address while the submitting account is the actual
Sender. Recipient MIME is signed after removing Bcc; the sender's source and
archive retain it. Sent destinations accept owned folder EntryIDs and server IDs;
delete-after-submit is explicit. Without it, the source stays and its Draft flag
is cleared. Submitted messages retain a durable duplicate-delivery guard through
content edits and reopening; distinct message copies receive independent state.
Pending flags reflect retained outbound jobs. Sending admits 100 distinct
destination addresses. `TransportSend` returns `ecNotSupported` when it cannot
accept a message; it does not report a successful delivery without acceptance.
Sender properties accept permanent directory EntryIDs, entries from this
server's directory session, and Unicode or legacy SMTP one-off EntryIDs. Native
messages retain fingerprint-bound directory links through saves, reopening and
unrelated MIME edits. Changes to the MIME sender address invalidate an old link.
The represented sender and actual submitting account have separate names,
addresses, EntryIDs and search keys. Client-supplied actual-sender properties
cannot override the authenticated account. Conflicting address hints and foreign
server entries fail before a new draft is committed. A syntactically valid
directory identity still needs send-as permission when submitting the message.
The address book supports live NSPI hierarchy discovery, directory paging,
property reads and lists, column discovery, distinguished-name lookup, ambiguous
name resolution, cursor updates, entry seeking, position comparisons and
restricted-table sorting. Native searches support ambiguous names, combined
property/content/existence filters, comparison, bitmask and fixed-size filters.
Case and accent precision use ICU; SQL values remain bound parameters. Search
results return complete tables or an explicit limit error. Directory instance
keys are four-byte little-endian IDs; record and template keys are permanent
EntryIDs. Reference-property lookups return `NotSupported` for relationship
properties the directory does not model. Seeks retain the requested cursor fields, distinguish
an empty explicit table from the default table, and return ephemeral directory
identities. Explicit-table seeks return every remaining row or an error; they
do not silently truncate the result. It lists active users in active hosted
domains; requested proxy addresses include their active aliases. It exposes
directory properties without mailbox contents, roles or credentials. Persistent
directory IDs and a database-owned server GUID survive reconnects and restarts.
Permanent and ephemeral EntryIDs use their distinct wire formats. Unicode values,
legacy string conversion, missing properties, ambiguous names and unknown entries
have explicit results. Sorting currently supports English (LCID 1033), using
PostgreSQL ICU collation rather than byte order. Directory requests use the same
execution deadline, streamed progress, retained reply admission and cancellation
handling as mailbox requests. Their SQL transactions are read-only and use one
consistent snapshot per request.

English details and search dialogs use native NSPI template rows. The address
creation table advertises an SMTP template whose required name/address controls
and formatting script produce a recipient address. Explicit template DNs override
display type and locale; unsupported template locales and code pages return
protocol errors from `GetTemplateInfo`. The creation table is empty for an
unmaintained locale. Hierarchy caching does not suppress that table.
Authenticated `GetAddressBookUrl` and `GetMailboxUrl` referrals work before Bind,
without creating, refreshing or invalidating an NSPI context. They map the
authenticated account's known distinguished names to the same configured HTTPS
URLs published in Autodiscover. Unknown or foreign identities do not produce a
referral, and request data cannot select a different network authority.

Draft attachment and recipient data can be read before
the first save. Native recipient operations add, replace, delete and remove all
recipients, with handle-private changes and stable row IDs through saves and
reconnections. Cached-information reloads expose the negotiated additional
columns. SMTP and server X500 addresses, ANSI/Unicode names, binary recipient
fields and scalar properties share the native MIME address lists. Force saves
merge recipient deltas with unrelated committed changes. EWS edits and copies
preserve the same metadata; a fingerprint prevents stale metadata from replacing
externally changed address lists. Permanent deletion releases metadata quota.
Recipient edits admit at most 1,000 recipients per message and 64 additional
columns. Fixed editing limits apply across contexts: 16 editors per account and
64 server-wide, with 128 KiB of scalar property changes per editor. Retained
editing data shares an 8 MiB server budget and a 2 MiB account budget. Persisted
Exchange metadata is limited to 1 MiB per object and 64 MiB per account. Clean
saved handles release their editing admission when no retained stream needs it.
Writable messages admit up to 128 attachments and a 512 KiB attachment layout.
Child snapshots and stream files share the existing per-account and global
editing, file and byte budgets. Opening an attachment or table retains the
containing editor until the last dependent handle is released. Embedded-message
reads are available; creating and editing embedded messages are still pending.
Independent TLS checks cover account and credential isolation, native JMAP
messages, Unicode recipients, typed property errors, response limits, live read
flags, forward/backward paging and deletion between pages. Contents projections
use indexed reads and bounded metadata batches instead of loading mailbox MIME.
Snapshots share the global mail snapshot budget; each context also has
handle and table limits. MIME replacement and backup/restore preserve the native
membership IDs reserved for MAPI message instances.
Completing an older database restore with `solidmailer recover` rotates the
replica namespace around those counters, so restored or subsequently reused
counters cannot identify messages from the lost future. Mailbox GUIDs and
account addresses stay stable; the new replica GUID, source keys, predecessor
lists and nested EntryIDs consistently identify the recovered replica. See
[recovery requirements](BACKUPS.md).
Mailbox and directory contexts are bound to their authenticated replica as well
as their account, credential and endpoint. Replacing that replica invalidates
old contexts and notification waits; a fresh connection retires obsolete
contexts before applying account admission limits. Already accepted waits check
the namespace in the same transaction that checks the live account and
credential. After recovery, an old process must restart before opening new
database backends, so an in-flight batch cannot reconnect with cached IDs.
An Execute batch has a 30-second deadline in addition to the database deadlines.
Validated batches receive an immediate chunked `PROCESSING` response and
`PENDING` keepalives every 15 seconds. The final `DONE` section reports the
completion code and actual elapsed time. The server bounds ordinary streamed
executions separately from HTTP handler admission, which ends at the headers.
The response lifecycle is specified in
[MS-OXCMAPIHTTP section 3.2.5.2](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmapihttp/90d8899f-c7ba-4d3e-9006-907c13b52c0b).
Canceled or incomplete operations invalidate their context, including when an
HTTP body is abandoned after earlier operations have allocated handles or
committed changes. Admission also follows chunks retained by the socket writer.
A client must establish a fresh context after such a failure.
Native object subscriptions receive folder creation, deletion, modification and
reparenting, message creation, deletion and modification, and transport NewMail
events from the durable account journal. Deleted folder parents and per-view
message IDs remain available after their source rows disappear. MIME replacement
retains the native message ID and reports a modification. Empty Execute batches
drain pending details; bounded replies retain unsent records and include
`RopPending` when it fits. A record producing both NewMail and ObjectCreated may
span two replies without losing the second detail. Expired journal cursors fail
explicitly and require a fresh context.
`NotificationWait` streams the shared progress framing for up to five minutes.
It permits concurrent Execute requests and has a separate long-poll admission
limit. Idle waits retain no database connection, poll for writes from other
processes, and recheck active accounts, domains and application credentials.
Canceling a wait releases its lease and preserves the ordinary mailbox context;
duplicate waits fail without invalidating the first.
Hierarchy and mail contents views subscribe automatically after their first
successful view operation. Basic `TableChanged` notifications use the actual table
handle and coalesce the journal's pending changes. `NoNotifications` disables the
watch while keeping the table live. Contents changes also invalidate the affected
hierarchy rows' counts; subtree watches retain deleted parents and track moved
folders. Opening a table or setting columns does not activate its watch.
View operations refresh their row membership under the account fence, reuse their
existing global row reservation and acquire only the additional rows needed for
growth. Failed growth returns a busy result and remains retryable; shrinking and
closing release admission. Message cursors use decoded global counters, preserving
their successors when earlier rows and the anchor are deleted together. Hierarchy
cursors follow surviving row identities through renames and deletions. Resetting
a table clears its columns and cursor, and suspends the watch until another
successful view operation. Hierarchy suppression of the caller's own notifications
is currently refused explicitly. Informative row notifications, move/copy events
for message transfers and search-folder events remain release work.
Retained stream data uses anonymous files created with mode `0600`, reclaimed
when handles or contexts are released. Limits apply across all contexts: 32 files
and 256 MiB per account, 256 files and 512 MiB server-wide. Admission precedes
writes; a shared reader retains the same quota until its file is closed. Reads
also verify that the source mailbox view still exists. MIME work keeps its CPU
and transfer permits through cancellation. Body-format hints live outside the
large search index; legacy metadata is rebuilt without changing message IDs,
UIDs or synchronization state.

Embedded-message writes, stream region locking,
distribution-list recipient forms, additional property types, client spooler modes,
deferred/expiry/resend processing, transport non-delivery reports, additional
address-book reference relationships and additional template locales/types,
the remaining notification and synchronization operations are still
unfinished. Embedded-message read-status mutation is also unfinished; it is
refused rather than applied to the containing message.
Force-saving pending attachment edits currently requires the previously opened
attachment layout to remain recognizable. Header-only edits meet that condition;
merging reordered or externally replaced attachments remains release work.
EWS calendar/contact operations also remain unfinished. The original v0.0.1 scope
still includes these paths.
Classic Outlook for Microsoft 365 on Windows must complete the real-client test
before publication. The development test domain is isolated from the eventual
fresh-VPS production installation; development does not require changing the
primary domain's MX, SPF or DMARC records.
