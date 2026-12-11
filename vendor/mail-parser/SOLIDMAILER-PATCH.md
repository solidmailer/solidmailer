# solidMailer parser limits

This is the crates.io source of mail-parser 1.0.4, with its original Apache-2.0
or MIT licensing and attribution retained.

Changes made on 2026-12-11:

- Add configurable limits for each MIME header block (256 KiB by default), all
  header blocks combined (2 MiB), and all header fields combined (8192).
- Check limits before parsing field values or allocating parsed header entries.
- Apply the same counters to MIME parts and transfer-decoded nested messages.
- Return parse failure when a limit is exceeded, without exposing partial data.

The changes are confined to `src/parser/mod.rs`, `src/parser/builder.rs` and
`src/parser/header_block.rs`. The original source, tests and license files are
included. solidMailer regression tests also exercise large plain and encoded
nested headers in a process limited to 256 MiB of address space.

Upstream: https://github.com/stalwartlabs/mail-parser
