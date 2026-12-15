# Browser application

See [administration tools](ADMINISTRATION.md) for the DNS checks,
Cloudflare connection, log controls, protocol information and profile navigation.

The TypeScript and React client in `web/` builds with Vite. Its HTML, JavaScript,
stylesheet and icon are embedded into the Rust server. There is no separate
frontend service, CDN, runtime package manager or external font dependency.

Build with `pnpm --dir web install --frozen-lockfile --ignore-scripts` followed by
`pnpm --dir web build`, then compile Rust. Run `pnpm --dir web format:check` to
check source formatting. Build tools and dependencies are pinned in the lockfile.

The build also emits a standalone mail client under `web/dist/webmail/`.
When a [webmail hostname](WEBMAIL.md) is configured, its root and assets use
that build. Mailbox account operations, JMAP, uploads and events stay on the
same origin. The server hostname continues to serve the administration client
and native protocols. Only the server hostname and VPS IP should be used for setup.

Server administrators can read and write `/api/admin/webmail`. The optional
`webmail` object in the first-run request uses the same fields as a PUT request.
Use `hostname` for the dedicated name, `enabled` for Basic Auth and `username`
and `password` for its shared credentials. An empty hostname and disabled gate
restore the original root. A blank password keeps an enabled gate’s existing
password. The responses omit secrets. The optional gate issues a dedicated
host-only, Secure, HttpOnly cookie. An expired browser unlock returns
`webmail_access_required` on data requests. Reopen the root to unlock it.

The client uses the Rust management API for setup, accounts, aliases, domains,
certificates, queue retries, passwords and credentials. Webmail and sender
preferences use JMAP. SMTP and JMAP submission share the same transactional
delivery and queue operations. Saving a draft and submitting it are separate
operations, and a failed Sent-folder follow-up never triggers an automatic resend.
The client admits two concurrent JMAP batches and bounds queued work. Read-only
batches retry temporary HTTP or JMAP busy responses up to three attempts with
backoff and a bounded `Retry-After` delay. Mutations and submissions use one
attempt. Refreshing a mailbox retains its loaded folders, message list and reader
for the same account and resource; changing account or resource clears that cache.
Replacing a draft reloads its attachment blob identifiers before retiring older
versions, so an explicit send retry can still read the saved files. The composer
keeps its initial sender and reply metadata while the editor remains open.

Webmail and administration use separate Secure, HttpOnly, SameSite=Strict
cookies. The administration cookie is scoped to `/api/admin`. Use
`POST /api/admin/login` with `username` and `password`. A response containing
`second_factor: true` requires repeating the request with a fresh `code`.
Only a complete login creates the administration session. The remaining
profile and sign-out endpoints are `GET /api/admin/me` and `POST /api/admin/logout`.
The server returns the signed-in profile directly after setup or console login.
Credentials are never written to browser storage. Generated app credentials appear once and are
cleared when their dialog closes. Server-side authorization remains authoritative
for every API call; administrator views are also hidden from ordinary users.

Administration has a dedicated `/admin/` entry point and an optional
[additional management password](MANAGEMENT-ACCESS.md). The gate uses a separate
HttpOnly cookie and covers administration APIs on all HTTPS listeners. Browser
API authentication failures advertise Bearer sessions instead of triggering a
native Basic Auth prompt. JMAP and DAV retain their native client challenges.

Existing SMTP, IMAP and POP3 sessions recheck their login credential before each
command. Revocation closes that session; a password reset also invalidates human
password sessions and all application credentials. Pending POP3 deletions are
discarded, and SMTP checks again after DATA before accepting the message. IMAP
IDLE checks on mailbox notifications and its 30-second poll, with the credential
and mailbox view checked together before sending updates. Other valid credentials
continue working when one application credential is revoked.

Message strings are escaped by React. Formatted messages pass through DOMPurify
and an opaque-origin sandboxed iframe, with scripts, forms, embeds, meta redirects
and unsafe links removed. The frame cannot read the parent panel. Its content
security policy blocks network access and external images by default; enabling
external images is an explicit per-message choice. Owned inline-image blobs are
limited in count and total size. Attachments use authenticated downloads with an
attachment disposition and a restrictive response policy.

The ignored `web_panel_works_in_a_real_browser` integration test launches a fresh
HTTPS fixture and drives Chromium. It creates a server through the setup wizard,
adds an account and alias, reads DNS guidance, saves and edits a draft, delivers
an attachment, signs in as the recipient, tests administrator isolation and
imports hostile HTML. Tracking requests are intercepted so they never leave the
test machine. The test verifies sandbox isolation and mobile navigation.
It also pauses a refresh, injects both kinds of busy response, checks retained
folders and reader, and verifies a rejected send is repeated only after an
explicit user action with its attachment bytes preserved.
It also verifies the optional management gate, independent administrator login,
Basic credential scope, password rotation and disabling the gate.

The mobile scenario starts with no mail domain or mailboxes. It creates a
second independent administrator, suspends that account, enrolls an authenticator
and checks the password and code in separate requests. It then adds and removes
an unrelated empty mail domain. Both scenarios run against isolated databases.

Set `SOLIDMAILER_TEST_DATABASE_URL` to an isolated PostgreSQL server and install
Playwright Chromium with `pnpm --dir web exec playwright install --with-deps chromium`.
Then run `cargo test --test core web_panel -- --ignored`.
`SOLIDMAILER_BROWSER_ARTIFACTS` optionally selects a private screenshot/download
directory. The default is ignored `web/test-results/`. Test credentials arrive
over standard input and apply only to the disposable test database.

## UI translations

English is the only supplied language. Run `pnpm --dir web messages` after
changing copy. Commit `web/locales/en.json` with the components. The extractor
uses the Vite parser for JSX, accessible labels, form hints, messages and
numbered template placeholders. Wrap display strings in data structures with
`textLabel('…')`. A UI message in a standalone TypeScript module can use
`/*i18n*/` immediately before the string. Keep protocol values, field names,
routes, user data and server diagnostics outside translated copy.

To build a new language, copy the English catalog to `web/locales/<code>.json`.
Keep the English keys. Translate the values, preserving placeholders such as
`{0}` and `{1}`. Use the rendered characters for entities in translated values.
Run `SOLIDMAILER_LOCALE=<code> pnpm --dir web build` and rebuild the Rust
binary. The build replaces display strings and the document language, with
English fallback for missing keys. No catalog fetch is required at runtime.
`pnpm --dir web test:api` checks freshness, parsing and placeholder handling.
The catalog covers the browser applications and setup wizard. CLI, protocol
responses and server diagnostics remain in English.
