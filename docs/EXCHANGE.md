# Exchange development status

Exchange interoperability remains a release gate. No Outlook-compatible release
has been published. An Autodiscover response is insufficient to establish this.

Native HTTPS Autodiscover and NTLMv2 authentication pass an independent pyspnego
client test. NTLM requires a generated application credential; human passwords
remain Argon2 hashes and are not stored as NT verifiers. Application verifiers
are encrypted with an account- and credential-bound AES-256-GCM key under the
private data directory. Backups must preserve this key with the database.

NTLM is connection-bound, uses single-use challenges, and requires a MIC, the
expected HTTP service principal and TLS certificate channel binding. Legacy
NTLMv1 is refused. Credential revocation is checked on subsequent requests.
Basic credentials are accepted only over TLS at these endpoints.

The EWS development adapter exercises folders, MIME reads, drafts, attachments,
read flags, move/copy/delete, DKIM-signed delivery, hierarchy synchronization and
mail-folder synchronization. These operations share the Rust mail core with
SMTP, IMAP and JMAP. MIME edits replace the immutable native Email and IMAP UID
while retaining the Exchange object's public identity. A bounded membership
journal records folder removals even when the message remains elsewhere.

The independent HTTPS test also checks cross-account denials, stale change keys,
binary attachment preservation, native JMAP parity, Bcc removal, synchronization
scope binding and folder moves. Run it with the pinned Python dependencies and
the disposable PostgreSQL fixture:

```sh
cargo test --locked --test core exchange_discovery_and_ntlm_work_with_an_independent_client -- --ignored
```

`SoftDelete` is refused until a recoverable-items store is implemented. Ordinary
deletion can move an item to Trash; explicit `HardDelete` removes it permanently.

EWS calendar/contact operations, ActiveSync and MAPI/HTTP mailbox/address-book
operations are unfinished. The original v0.0.1 scope still includes these paths.
Classic Outlook for Microsoft 365 on Windows must complete the real-client test
before publication. The development test domain is isolated from the eventual
fresh-VPS production installation; development does not require changing the
primary domain's MX, SPF or DMARC records.
