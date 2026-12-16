use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use mail_parser::{AddressList, MessageParser, PartFlags};
use serde_json::{Value, json};
use unicode_normalization::UnicodeNormalization;

pub struct Metadata {
    pub subject: String,
    pub from: String,
    pub recipients: Value,
    pub headers: Value,
    pub preview: String,
    pub message_id: String,
    pub references: Vec<String>,
    pub sent_at: Option<DateTime<Utc>>,
    pub has_attachment: bool,
    pub has_html: bool,
    pub imap_grams: Option<Vec<i16>>,
    pub search_text: String,
    pub search_fields: Value,
    pub sort_subject: Vec<u8>,
    pub sort_from: Vec<u8>,
    pub sort_to: Vec<u8>,
}

/// Mail protocols use CRLF, including the final line. Reject binary NUL and bare
/// CR rather than silently changing them. Generic DAV files/uploads stay binary.
pub fn canonicalize(raw: Vec<u8>) -> Result<Vec<u8>> {
    ensure!(
        !raw.contains(&0),
        "NUL is not allowed in an 8BITMIME message"
    );
    let mut bare_lf = 0usize;
    for (index, byte) in raw.iter().enumerate() {
        if *byte == b'\r' {
            ensure!(raw.get(index + 1) == Some(&b'\n'), "bare CR in message");
        }
        if *byte == b'\n' && index.checked_sub(1).and_then(|index| raw.get(index)) != Some(&b'\r') {
            bare_lf += 1;
        }
    }
    if bare_lf == 0 && raw.ends_with(b"\r\n") {
        return Ok(raw);
    }
    let mut output = Vec::with_capacity(
        raw.len()
            .checked_add(bare_lf + 2)
            .context("message length overflow")?,
    );
    let mut previous = 0u8;
    for byte in raw {
        if byte == b'\n' && previous != b'\r' {
            output.push(b'\r');
        }
        output.push(byte);
        previous = byte;
    }
    if !output.ends_with(b"\r\n") {
        output.extend_from_slice(b"\r\n");
    }
    Ok(output)
}

pub fn parser() -> MessageParser {
    MessageParser::new()
        .max_depth(32)
        .max_parts(4096)
        .max_encoded_nesting(3)
        .max_header_bytes(256 * 1024)
        .max_total_header_bytes(2 * 1024 * 1024)
        .max_headers(8192)
}

pub(crate) fn addresses(value: Option<AddressList<'_>>) -> Value {
    Value::Array(
        value
            .map(|list| {
                list.mailboxes().map(|mailbox| {
        json!({"name":mailbox.name().map(|name|name.replace('\0', "")), "email":mailbox.address().unwrap_or_default().replace('\0', "")})
    }).collect()
            })
            .unwrap_or_default(),
    )
}

pub fn parsed(raw: &[u8]) -> Result<mail_parser::Message<'_>> {
    ensure!(!raw.contains(&0), "NUL is not allowed in a mail message");
    let crlf_end = raw
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .map(|index| index + 4)
        .unwrap_or(raw.len());
    let lf_end = raw
        .windows(2)
        .position(|bytes| bytes == b"\n\n")
        .map(|index| index + 2)
        .unwrap_or(raw.len());
    let header_end = crlf_end.min(lf_end);
    ensure!(
        header_end <= 256 * 1024,
        "message header block exceeds 256 KiB"
    );
    let parsed = parser().parse(raw).context("Cannot parse mail message")?;
    for part in parsed.parts() {
        ensure!(
            part.raw_headers().len() <= 256 * 1024,
            "message header block exceeds 256 KiB"
        );
        ensure!(
            !part.flags().contains(PartFlags::LIMIT_REACHED),
            "message exceeds MIME nesting or part limit"
        );
    }
    Ok(parsed)
}
pub fn metadata(raw: &[u8]) -> Result<Metadata> {
    let parsed = parsed(raw)?;
    let references: Vec<String> = parsed
        .references()
        .into_iter()
        .flat_map(|list| list.iter())
        .map(|value| value.replace('\0', ""))
        .collect();
    let from = parsed
        .from()
        .and_then(|list| list.first())
        .and_then(|entry| entry.address())
        .unwrap_or_default()
        .replace('\0', "");
    let to = addresses(parsed.to());
    let subject = parsed.subject().unwrap_or_default().replace('\0', "");
    let comparator = crate::dav::collation::Collation::Unicode;
    let address_sort = |addresses: Option<AddressList<'_>>| {
        addresses
            .and_then(|list| list.first())
            .map(|address| {
                comparator
                    .prepare(
                        address
                            .name()
                            .filter(|name| !name.is_empty())
                            .or(address.address())
                            .unwrap_or_default(),
                    )
                    .into_bytes()
            })
            .unwrap_or_default()
    };
    let mut body = String::new();
    for text in parsed.text_bodies() {
        index_append(&mut body, &text);
    }
    for html in parsed.html_bodies() {
        index_append(&mut body, &mail_parser::html_to_text(&html));
    }
    let body = body.replace('\0', "").nfc().collect::<String>();
    let mut search_fields = json!({
        "subject": search_normalize(&subject),
        "from": search_normalize(&addresses(parsed.from()).to_string()),
        "to": search_normalize(&to.to_string()),
        "cc": search_normalize(&addresses(parsed.cc()).to_string()),
        "bcc": search_normalize(&addresses(parsed.bcc()).to_string()),
        "body": search_normalize(&body),
        "snippetBody": body,
        "sortSubject": mail_parser::thread_name(&subject).replace('\0', ""),
        "sortFrom": sort_address(parsed.from()),
        "sortTo": sort_address(parsed.to()),
        "headers": {}
    });
    let mut search_headers = serde_json::Map::<String, Value>::new();
    for header in parsed.headers().iter() {
        let name = header.raw_name().to_ascii_lowercase();
        let value = header.parse_as(mail_parser::HeaderForm::Text);
        let value = search_normalize(value.value().as_text().unwrap_or_default());
        search_headers
            .entry(name)
            .or_insert_with(|| json!([]))
            .as_array_mut()
            .unwrap()
            .push(value.into());
    }
    search_fields["headers"] = search_headers.into();
    let mut search_text = search_fields["body"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    for name in ["subject", "from", "to", "cc", "bcc"] {
        search_text.push('\n');
        search_text.push_str(search_fields[name].as_str().unwrap_or_default());
    }
    Ok(Metadata {
        imap_grams: crate::protocols::imap::grams(raw),
        sort_subject: comparator
            .prepare(mail_parser::thread_name(&subject))
            .into_bytes(),
        sort_from: address_sort(parsed.from()),
        sort_to: address_sort(parsed.to()),
        sent_at: parsed
            .date()
            .and_then(|date| DateTime::from_timestamp(date.to_timestamp(), 0)),
        has_attachment: parsed.attachments().next().is_some(),
        has_html: parsed
            .root()
            .html_body()
            .any(|part| matches!(part.kind(), mail_parser::PartKind::Html)),
        search_text,
        search_fields,
        subject,
        from,
        recipients: to.clone(),
        headers: json!({
            "from":addresses(parsed.from()), "sender":addresses(parsed.sender()), "to":to,
            "cc":addresses(parsed.cc()), "bcc":addresses(parsed.bcc()),
            "replyTo":addresses(parsed.reply_to()),
            "messageId":parsed.message_id().map(|id| vec![id.replace('\0', "")]),
            "inReplyTo":parsed.in_reply_to().map(|list| list.iter().map(|id|id.replace('\0', "")).collect::<Vec<_>>()),
            "references":references,
            "sentAt":parsed.date().map(|date|date.to_rfc3339())
        }),
        preview: parsed
            .body_preview(256)
            .map(|preview| preview.into_owned())
            .unwrap_or_default()
            .replace('\0', ""),
        message_id: parsed.message_id().unwrap_or_default().replace('\0', ""),
        references: if references.is_empty() {
            parsed
                .in_reply_to()
                .map(|list| list.iter().map(|id| id.replace('\0', "")).collect())
                .unwrap_or_default()
        } else {
            references
        },
    })
}

/// Bound the optional body search index; the original message is always retained
/// in full. Header search and MIME downloads are independent of this index.
fn index_append(index: &mut String, text: &str) {
    let remaining = (8 * 1024 * 1024usize).saturating_sub(index.len() + 1);
    if remaining == 0 {
        return;
    }
    let mut end = text.len().min(remaining);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    index.push('\n');
    index.push_str(&text[..end]);
}
pub fn search_normalize(value: &str) -> String {
    value
        .nfc()
        .flat_map(char::to_lowercase)
        .filter(|character| *character != '\0')
        .collect()
}
fn sort_address(addresses: Option<AddressList<'_>>) -> String {
    addresses
        .and_then(|list| list.first())
        .map(|address| {
            address
                .name()
                .filter(|name| !name.is_empty())
                .or(address.address())
                .unwrap_or_default()
                .replace('\0', "")
        })
        .unwrap_or_default()
}

pub fn sender_addresses(raw: &[u8]) -> Result<Vec<String>> {
    let parsed = parser().parse(raw).context("Cannot parse mail message")?;
    ensure!(
        parsed.headers().all("From").count() == 1,
        "exactly one From header is required for message submission"
    );
    let sender_count = parsed.headers().all("Sender").count();
    ensure!(
        sender_count <= 1,
        "multiple Sender headers are not allowed for message submission"
    );
    let single = |list: Option<AddressList<'_>>, field: &str| -> Result<String> {
        let list = list.with_context(|| format!("missing {field} address"))?;
        let mut entries = list.mailboxes();
        let entry = entries
            .next()
            .with_context(|| format!("missing {field} mailbox"))?;
        let address = entry
            .address()
            .with_context(|| format!("invalid {field} mailbox"))?;
        ensure!(
            entries.next().is_none(),
            "exactly one {field} mailbox is required for message submission"
        );
        Ok(address.to_owned())
    };
    let mut senders = vec![single(parsed.from(), "From")?];
    if sender_count == 1 {
        senders.push(single(parsed.sender(), "Sender")?);
    }
    Ok(senders)
}

/// Remove envelope-only Bcc headers before signing and sending a message.
/// Preserve every other header and all message body bytes.
pub fn without_bcc(raw: &[u8]) -> Vec<u8> {
    without_headers(raw, &[b"bcc"])
}

/// ActiveSync submits on behalf of the authenticated user's primary address.
/// Replace all sender headers, including folded duplicates, without rebuilding
/// or re-encoding MIME bodies and attachments.
pub fn with_primary_sender(raw: &[u8], address: &str) -> Result<Vec<u8>> {
    let address = crate::config::email(address)?;
    let stripped = without_headers(raw, &[b"from", b"sender", b"return-path"]);
    let mut output = format!("From: {address}\r\n").into_bytes();
    output.extend_from_slice(&stripped);
    Ok(output)
}

pub(crate) fn without_headers(raw: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut output = Vec::with_capacity(raw.len());
    let mut position = 0;
    let mut skip = false;
    while position < raw.len() {
        let end = raw[position..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|n| position + n + 1)
            .unwrap_or(raw.len());
        let line = &raw[position..end];
        if line == b"\r\n" || line == b"\n" {
            output.extend_from_slice(&raw[position..]);
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            skip = line
                .iter()
                .position(|byte| *byte == b':')
                .is_some_and(|colon| {
                    let name = line[..colon].trim_ascii_end();
                    fields.iter().any(|field| name.eq_ignore_ascii_case(field))
                });
        }
        if !skip {
            output.extend_from_slice(line);
        }
        position = end;
    }
    output
}

pub fn normalize_flags(flags: &[String]) -> Result<Vec<String>> {
    let mut output = Vec::new();
    for flag in flags {
        ensure!(flag.len() <= 64 && !flag.is_empty(), "invalid message flag");
        let normalized =
            match flag.to_ascii_lowercase().as_str() {
                "\\seen" => "\\Seen".to_string(),
                "\\answered" => "\\Answered".to_string(),
                "\\flagged" => "\\Flagged".to_string(),
                "\\deleted" => "\\Deleted".to_string(),
                "\\draft" => "\\Draft".to_string(),
                "\\recent" => continue,
                _ => {
                    ensure!(
                        !flag.starts_with('\\')
                            && flag.bytes().all(|b| b.is_ascii_alphanumeric()
                                || b"!#$&'+,-./:=?@^_`|~".contains(&b)),
                        "invalid message flag"
                    );
                    flag.to_ascii_lowercase()
                }
            };
        if !output.contains(&normalized) {
            output.push(normalized);
        }
    }
    ensure!(output.len() <= 64, "too many message flags");
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nested_header_limits_reject_before_large_allocations() {
        if std::env::var_os("SM_PARSER_LIMIT_CHILD").is_none() {
            let output=std::process::Command::new("python3").arg("-c").arg("import os,resource,sys; resource.setrlimit(resource.RLIMIT_AS,(256*1024**2,256*1024**2)); resource.setrlimit(resource.RLIMIT_CPU,(30,30)); os.execv(sys.argv[1],[sys.argv[1],'--exact','mail::tests::nested_header_limits_reject_before_large_allocations','--test-threads=1','--nocapture'])").arg(std::env::current_exe().unwrap()).env("SM_PARSER_LIMIT_CHILD","1").output().unwrap();
            assert!(
                output.status.success(),
                "Parser exceeded its isolated memory/CPU limit or rejected an assertion: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        use base64::{Engine, engine::general_purpose::STANDARD};
        let fields = b"X-Test: value\r\n".repeat(1_000_000);
        let mut raw=b"From: sender@example.test\r\nContent-Type: multipart/mixed; boundary=limit\r\n\r\n--limit\r\nContent-Type: text/plain\r\n".to_vec();
        raw.extend_from_slice(&fields);
        raw.extend_from_slice(b"\r\nbody\r\n--limit--\r\n");
        assert!(metadata(&raw).is_err());
        drop(raw);
        let mut nested = b"From: sender@example.test\r\n".to_vec();
        nested.extend_from_slice(&fields);
        nested.extend_from_slice(b"\r\nbody\r\n");
        let encoded = STANDARD.encode(&nested);
        drop(nested);
        let mut outer=b"From: sender@example.test\r\nContent-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n".to_vec();
        outer.extend_from_slice(encoded.as_bytes());
        outer.extend_from_slice(b"\r\n");
        assert!(metadata(&outer).is_err());
        drop(outer);
        drop(encoded);
        // Header-shaped plaintext in a body is ordinary content, not a header block.
        let mut plain = b"From: sender@example.test\r\n\r\n".to_vec();
        plain.extend_from_slice(&fields);
        assert!(metadata(&plain).is_ok());
    }
    #[test]
    fn removes_folded_bcc_without_altering_body() {
        let raw = b"From: a@example.com\r\nBcc: hidden@example.com\r\n other@example.com\r\nSubject: Test\r\n\r\nBcc: body stays\r\n";
        assert_eq!(
            without_bcc(raw),
            b"From: a@example.com\r\nSubject: Test\r\n\r\nBcc: body stays\r\n"
        );
    }
    #[test]
    fn rejects_multiple_sender_headers_and_bad_flags() {
        assert!(
            sender_addresses(b"From: a@example.com\r\nFrom: b@example.com\r\n\r\nbody").is_err()
        );
        for value in [
            "Sender: forged@example.com\r\nSender: a@example.com\r\n",
            "Sender: a@example.com, b@example.com\r\n",
            "Sender:\r\n",
            "Sender: Missing address\r\n",
        ] {
            assert!(
                sender_addresses(format!("From: a@example.com\r\n{value}\r\nbody").as_bytes())
                    .is_err(),
                "accepted ambiguous or empty Sender: {value:?}"
            );
        }
        assert_eq!(
            sender_addresses(b"From: a@example.com\r\nSender: b@example.com\r\n\r\nbody").unwrap(),
            ["a@example.com", "b@example.com"]
        );
        assert!(normalize_flags(&["\\Seen\r\nX".into()]).is_err());
        assert!(normalize_flags(&["\\Unknown".into()]).is_err());
        assert_eq!(
            normalize_flags(&["Custom".into(), "CUSTOM".into(), "$Forwarded".into()]).unwrap(),
            vec!["custom", "$forwarded"]
        );
        assert_eq!(
            normalize_flags(&["\\seen".into(), "\\Seen".into(), "\\Recent".into()]).unwrap(),
            vec!["\\Seen"]
        );
    }
    #[test]
    fn canonical_mail_rejects_binary_controls_and_preserves_wire_bytes() {
        let raw = b"From: a@example.test\r\nSubject: Message\r\n\r\nbody\r\n";
        assert_eq!(canonicalize(raw.to_vec()).unwrap(), raw);
        assert_eq!(
            canonicalize(b"From: a@example.test\n\nbody".to_vec()).unwrap(),
            b"From: a@example.test\r\n\r\nbody\r\n"
        );
        assert!(canonicalize(b"From: a@example.test\r\n\r\nbin\0ary".to_vec()).is_err());
        assert!(canonicalize(b"From: a@example.test\r\n\r\nbare\rcarriage".to_vec()).is_err());
        let mut oversized = b"Subject: ".to_vec();
        oversized.extend(vec![b'x'; 256 * 1024]);
        oversized.extend_from_slice(b"\r\n\r\nbody\r\n");
        assert!(metadata(&oversized).is_err());
    }
}
