# AI phishing checks and webmail

AI starts **off** on new installs and upgrades. You can run solidMailer with
no model, provider key or additional service. Rspamd and ClamAV keep their
own policies. The AI assistant has no access to mail delivery controls.

## Set up one task

1. Open **Admin → Integrations → Configure AI** as a server administrator.
2. Select a provider for one task and enter the exact model ID. Each of the
   four tasks can use a different model or stay off.
3. For a hosted service, clear **Local Ollama only** and enter its API key.
   The server encrypts saved keys using the existing service credential key.
   The panel returns only the names of configured providers.
4. Under **Privacy and access**, allow a test mailbox and leave automatic
   checks off. Set limits and save. **Test saved model** sends a fixed sample
   to the saved endpoint, even with AI disabled. This counts as a request.
5. Turn on **Enable AI**, save and open a message in that mailbox. Try
   **AI assistant → Summarize**. Check **This month** before widening access.

| Provider | API used by solidMailer | What to enter |
| --- | --- | --- |
| [Ollama](https://docs.ollama.com/api/chat) | Local chat on 127.0.0.1 port 11434 | Installed local model name and tag |
| [OpenAI](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) | Chat Completions | A chat model supporting system messages and a completion limit |
| [Anthropic Claude](https://platform.claude.com/docs/en/api/messages/create) | Messages | Claude model ID |
| [Google Gemini](https://ai.google.dev/api/generate-content) | GenerateContent | Model ID without the `models/` prefix |
| [Venice AI](https://docs.venice.ai/api-reference/endpoint/chat/completions) | Chat Completions | Text model ID |

Use a text model that follows instructions and can return JSON for phishing
checks. A successful connection test confirms the model responded. Check
the results on known examples before using it with other mailboxes.

Ollama runs separately. Install and size it for your model, bind it to
loopback and [disable its cloud features](https://docs.ollama.com/faq)
with `OLLAMA_NO_CLOUD=1`. solidMailer checks local model metadata for remote
aliases before sharing an excerpt. Keep the local service under your control.
Local inference can take up to three minutes per request. Hosted requests
time out after 40 seconds. The installer adds no model and opens no new port.

## Phishing protection

**Check for phishing** works on demand. **Automatically check incoming
mail after delivery** is a separate choice. Only new non-junk messages with
a delivery verdict at or above the configured score qualify. The default
minimum is 1. A minimum of 0 includes zero scores. Messages without a
delivery verdict, such as imported messages, are skipped.

A worker processes one queued check at a time. Jobs expire after 24 hours.
A policy change invalidates pending checks. Unavailable providers, an
exhausted budget or an interrupted worker can leave mail unchecked.
There is no automatic retry or fallback to another provider. Use the
manual action to check again. AI does not affect SMTP acceptance, mailbox
placement, quarantine, forwarding or the local spam learner.

Webmail shows medium and high risk warnings with explanations such as a
request for credentials, impersonation or changed bank details. The server
checks quoted evidence against the supplied excerpt and verifies link and
reply-domain indicators locally. It discards the quotes and unsupported
signals. A warning without usable evidence leaves the mail unchecked.
Matching words cannot establish intent. Models can still be wrong. Check important requests through an
independent channel. Missing warnings do not establish that mail is safe.
The server stores only fixed risk and reason codes, provider name,
truncation flag and time alongside the message. Deleting the message clears
the assessment. Rechecking replaces it. IMAP message bytes stay unchanged.

## Webmail assistant

- **Summarize** works on the selected email. Choose the conversation option
  to include up to four other recent messages in the same thread. Additional
  messages exclude drafts, trash, junk and messages marked for deletion.
- **Translate** accepts a target language. The web interface stays in English.
- **Draft a reply** accepts optional notes. Review the suggestion, then choose
  **Open in reply editor**. Normal reply addressing, autosave and sending rules
  apply. Confirm the recipient and edit the text before sending.

Webmail renders suggestions as plain text. The model cannot open links,
invoke tools or send mail. Treat suggestions as untrusted, especially when
messages contain instructions for the assistant.

## Privacy and limits

- An empty allow list permits every active personal mailbox when AI is enabled.
  List exact hosted domains or mailbox addresses, one per line. Exclusions
  always win. Delegated shared mailboxes are excluded. Mailbox owners can turn
  AI off in **Account settings → AI privacy**. This clears their saved warnings.
  A request already sent to a provider cannot be recalled.
- A request includes the subject (up to 256 characters per email), sender
  domain, whether the reply domain differs, and a plain-text excerpt. Translation
  includes the target language and reply generation includes any notes. Each
  message must fit within 4 MiB including attachments. Attachment contents, raw
  headers and recipient lists are excluded. Quoted text may still identify people.
- The body limit defaults to 6,000 characters, divided across selected messages.
  Common links are masked. Optional masking of addresses and long numbers starts
  on. Masking is best effort. Sensitive text, names and partial identifiers
  can remain. Review provider retention and billing terms before enabling
  hosted tasks. There is no automatic cloud fallback.
- The service keeps aggregate usage. It does not log prompts or answers.
  Generated text is returned to the caller. A suggestion used as a draft
  becomes regular mailbox data. Backups include encrypted credentials and
  settings. Completing an offline recovery turns AI off.
- Request caps default to 500 per UTC month across the server and 25 per
  mailbox per UTC day. Automatic and manual tasks share the limits.
  Disable the optional monthly token or spending budget with zero.
- For a spending budget, enter the current input and output prices in USD
  per million tokens for each hosted task. Review prices when changing models.
  solidMailer reserves input bytes plus framing and the full output allowance
  before inference. It reconciles provider counts when available. Failures
  count and missing usage retains the reservation. Price changes, tokenization
  and provider fees can affect actual charges. Set a billing limit at the
  provider for financial control.

## CLI and API

Run `sudo solidmailer ai` for current settings, revision and usage without
secrets. To apply a policy, pass a JSON object with `revision`, `settings`
and optional `keys` on standard input to `sudo solidmailer ai --configure`.
The settings object replaces the current policy. Omit a key to keep it,
send a new string to replace it or use JSON null to remove an unused key.
Avoid keys in shell history. The same contract applies to [API v1](API.md#ai).
