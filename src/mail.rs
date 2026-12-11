use anyhow::{Context, Result, ensure};
use mail_parser::{AddressList, MessageParser, PartFlags};
use serde_json::{Value, json};

pub struct Metadata {
    pub subject: String,
    pub from: String,
    pub recipients: Value,
    pub headers: Value,
    pub preview: String,
    pub message_id: String,
    pub references: Vec<String>,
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
}

fn addresses(value: Option<AddressList<'_>>) -> Value {
    Value::Array(
        value
            .map(|list| {
                list.mailboxes().map(|mailbox| {
        json!({"name":mailbox.name(), "email":mailbox.address().unwrap_or_default()})
    }).collect()
            })
            .unwrap_or_default(),
    )
}

pub fn metadata(raw: &[u8]) -> Result<Metadata> {
    ensure!(!raw.contains(&0), "NUL is not allowed in a mail message");
    let header_end = raw
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .map(|index| index + 4)
        .unwrap_or(raw.len());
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
    let references: Vec<String> = parsed
        .references()
        .into_iter()
        .flat_map(|list| list.iter())
        .map(str::to_string)
        .collect();
    let from = parsed
        .from()
        .and_then(|list| list.first())
        .and_then(|entry| entry.address())
        .unwrap_or_default()
        .to_string();
    let to = addresses(parsed.to());
    Ok(Metadata {
        subject: parsed.subject().unwrap_or_default().to_string(),
        from,
        recipients: to.clone(),
        headers: json!({
            "from":addresses(parsed.from()), "to":to,
            "cc":addresses(parsed.cc()), "bcc":addresses(parsed.bcc()),
            "replyTo":addresses(parsed.reply_to()),
            "messageId":parsed.message_id().map(|id| vec![id]),
            "inReplyTo":parsed.in_reply_to().map(|list| list.iter().collect::<Vec<_>>()),
            "references":references,
            "sentAt":parsed.date().map(|date|date.to_rfc3339())
        }),
        preview: parsed
            .body_preview(256)
            .map(|preview| preview.into_owned())
            .unwrap_or_default(),
        message_id: parsed.message_id().unwrap_or_default().to_string(),
        references: if references.is_empty() {
            parsed
                .in_reply_to()
                .map(|list| list.iter().map(str::to_string).collect())
                .unwrap_or_default()
        } else {
            references
        },
    })
}

pub fn sender_addresses(raw: &[u8]) -> Result<Vec<String>> {
    let parsed = parser().parse(raw).context("Cannot parse mail message")?;
    ensure!(
        parsed.all_from().count() == 1,
        "exactly one From header is required for message submission"
    );
    let from: Vec<_> = parsed
        .from()
        .into_iter()
        .flat_map(|list| list.mailboxes())
        .filter_map(|m| m.address().map(str::to_string))
        .collect();
    ensure!(
        from.len() == 1,
        "exactly one From address is required for message submission"
    );
    let mut senders = from;
    for sender in parsed
        .sender()
        .into_iter()
        .flat_map(|list| list.mailboxes())
        .filter_map(|m| m.address().map(str::to_string))
    {
        senders.push(sender);
    }
    Ok(senders)
}

/// Remove envelope-only Bcc headers before signing and sending a message.
/// Preserve every other header and all message body bytes.
pub fn without_bcc(raw: &[u8]) -> Vec<u8> {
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
                .get(..4)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"bcc:"));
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
