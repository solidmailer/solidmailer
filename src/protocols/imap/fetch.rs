use super::syntax::{nstring, quoted};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use mail_parser::{Address, AddressList, Message, MessageParser, MessagePart, MessageRef};

fn header_string(value: Option<&str>) -> String {
    nstring(
        value
            .map(|value| {
                if value.is_ascii() {
                    value.to_string()
                } else {
                    format!("=?UTF-8?B?{}?=", STANDARD.encode(value))
                }
            })
            .as_deref(),
    )
}

fn address_list(list: Option<AddressList<'_>>) -> String {
    let Some(list) = list else {
        return "NIL".into();
    };
    let mut output = Vec::new();
    let mailbox = |name: Option<&str>, address: Option<&str>| {
        let (local, host) = address
            .and_then(|address| address.rsplit_once('@'))
            .map(|(local, host)| (Some(local), Some(host)))
            .unwrap_or((address, None));
        format!(
            "({} NIL {} {})",
            header_string(name),
            nstring(local),
            nstring(host)
        )
    };
    for address in list.iter() {
        match address {
            Address::Mailbox(entry) => output.push(mailbox(entry.name(), entry.address())),
            Address::Group(group) => {
                output.push(format!("(NIL NIL {} NIL)", header_string(group.name())));
                for entry in group.mailboxes() {
                    output.push(mailbox(entry.name(), entry.address()));
                }
                output.push("(NIL NIL NIL NIL)".into());
            }
        }
    }
    if output.is_empty() {
        "NIL".into()
    } else {
        format!("({})", output.join(" "))
    }
}

pub fn envelope(message: MessageRef<'_>) -> String {
    let date = message.date().map(|value| value.to_rfc822());
    let from = message.from();
    let in_reply = message
        .in_reply_to()
        .and_then(|list| list.iter().next())
        .map(|value| format!("<{value}>"));
    let message_id = message.message_id().map(|value| format!("<{value}>"));
    format!(
        "({} {} {} {} {} {} {} {} {} {})",
        nstring(date.as_deref()),
        header_string(message.subject()),
        address_list(from),
        address_list(message.sender().or(from)),
        address_list(message.reply_to().or(from)),
        address_list(message.to()),
        address_list(message.cc()),
        address_list(message.bcc()),
        nstring(in_reply.as_deref()),
        nstring(message_id.as_deref())
    )
}

fn parameters(content: Option<mail_parser::ContentType<'_>>) -> String {
    let values: Vec<_> = content
        .map(|value| {
            value
                .attributes()
                .map(|(key, value)| {
                    format!(
                        "{} {}",
                        quoted(&key.to_ascii_uppercase()),
                        header_string(Some(value))
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if values.is_empty() {
        "NIL".into()
    } else {
        format!("({})", values.join(" "))
    }
}

pub fn body_structure(part: MessagePart<'_>, extended: bool, depth: usize) -> String {
    if depth > 64 {
        return "(\"APPLICATION\" \"OCTET-STREAM\" NIL NIL NIL \"BASE64\" 0)".into();
    }
    let content = part.content_type();
    let ctype = content.map(|value| value.ctype()).unwrap_or("text");
    let subtype = content.and_then(|value| value.subtype()).unwrap_or("plain");
    if part.is_multipart() {
        let children = part
            .children()
            .map(|child| body_structure(child, extended, depth + 1))
            .collect::<Vec<_>>()
            .join(" ");
        let extra = if extended {
            format!(" {} NIL NIL NIL", parameters(content))
        } else {
            String::new()
        };
        return format!(
            "({children} {}{extra})",
            quoted(&subtype.to_ascii_uppercase())
        );
    }
    let body = part.raw_body();
    let encoding = part
        .content_transfer_encoding()
        .unwrap_or("7BIT")
        .to_ascii_uppercase();
    let mut output = format!(
        "({} {} {} {} {} {} {}",
        quoted(&ctype.to_ascii_uppercase()),
        quoted(&subtype.to_ascii_uppercase()),
        parameters(content),
        nstring(part.content_id()),
        header_string(part.content_description()),
        quoted(&encoding),
        body.len()
    );
    if part.is_content_type("message", "rfc822") {
        if let Some(nested) = part.nested() {
            output.push_str(&format!(
                " {} {} {}",
                envelope(nested),
                body_structure(nested.root_part(), extended, depth + 1),
                body.iter().filter(|&&b| b == b'\n').count()
            ));
        }
    } else if ctype.eq_ignore_ascii_case("text") {
        output.push_str(&format!(
            " {}",
            body.iter().filter(|&&b| b == b'\n').count()
        ));
    }
    if extended {
        let disposition = part
            .content_disposition()
            .map(|value| {
                format!(
                    "({} {})",
                    quoted(&value.ctype().to_ascii_uppercase()),
                    parameters(Some(value))
                )
            })
            .unwrap_or_else(|| "NIL".into());
        output.push_str(&format!(
            " NIL {disposition} NIL {}",
            nstring(part.content_location())
        ));
    }
    output.push(')');
    output
}

pub struct Section {
    pub label: String,
    pub bytes: Vec<u8>,
    pub marks_seen: bool,
}

#[cfg(test)]
pub fn section(raw: &[u8], attribute: &str) -> Result<Section> {
    section_limited(raw, attribute, usize::MAX)
}

pub fn section_limited(raw: &[u8], attribute: &str, budget: usize) -> Result<Section> {
    use std::borrow::Cow;
    let upper = attribute.to_ascii_uppercase();
    let parsed = MessageParser::default()
        .parse(raw)
        .context("invalid MIME message")?;
    let (label, data, marks_seen) = if upper == "RFC822" {
        ("RFC822".into(), Cow::Borrowed(raw), true)
    } else if upper == "RFC822.HEADER" {
        ("RFC822.HEADER".into(), Cow::Borrowed(headers(raw)), false)
    } else if upper == "RFC822.TEXT" {
        ("RFC822.TEXT".into(), Cow::Borrowed(body(raw)), true)
    } else {
        ensure!(
            upper.starts_with("BODY[") || upper.starts_with("BODY.PEEK["),
            "unsupported FETCH attribute"
        );
        let bracket = upper.find('[').context("missing body section")?;
        let end = upper.rfind(']').context("unterminated body section")?;
        let mut selected = upper[bracket + 1..end].to_string();
        let data = if selected.is_empty() {
            Cow::Borrowed(raw)
        } else {
            let mut part = parsed.root_part();
            let mut path = Vec::new();
            loop {
                let chunk = selected.split('.').next().unwrap_or_default();
                if chunk.is_empty() || !chunk.bytes().all(|b| b.is_ascii_digit()) {
                    break;
                }
                path.push(chunk.parse::<usize>()?);
                let rest = &selected[chunk.len()..];
                if rest.is_empty() {
                    selected.clear();
                } else {
                    let rest = rest.strip_prefix('.').context("invalid body part path")?;
                    ensure!(
                        !rest.is_empty() && !rest.starts_with('.'),
                        "invalid body part path"
                    );
                    selected = rest.to_string();
                }
            }
            if !path.is_empty() {
                for (level, index) in path.into_iter().enumerate() {
                    ensure!(index > 0, "body parts are one-based");
                    if level == 0 && !part.is_multipart() && index == 1 {
                    } else {
                        if let Some(nested) = part.nested() {
                            part = nested.root_part();
                        }
                        part = part
                            .children()
                            .nth(index - 1)
                            .context("body part does not exist")?;
                    }
                }
            }
            if selected.is_empty() {
                Cow::Borrowed(part.raw_body())
            } else if selected == "MIME" {
                Cow::Borrowed(part.raw_headers())
            } else {
                let source = part
                    .nested()
                    .map(|message| message.root_part().raw())
                    .unwrap_or_else(|| part.raw());
                if selected == "HEADER" {
                    Cow::Borrowed(headers(source))
                } else if selected == "TEXT" {
                    Cow::Borrowed(body(source))
                } else if selected.starts_with("HEADER.FIELDS") {
                    let not = selected.starts_with("HEADER.FIELDS.NOT");
                    let start = selected.find('(').context("missing header field list")?;
                    let end = selected
                        .rfind(')')
                        .context("missing header field list terminator")?;
                    ensure!(
                        matches!(
                            selected[..start].trim(),
                            "HEADER.FIELDS" | "HEADER.FIELDS.NOT"
                        ) && end == selected.len() - 1,
                        "invalid header field selector"
                    );
                    let fields: Vec<_> = selected[start + 1..end]
                        .split_whitespace()
                        .map(str::to_string)
                        .collect();
                    ensure!(
                        fields.iter().all(|name| name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')),
                        "invalid header field name"
                    );
                    Cow::Owned(filtered_headers(source, &fields, not))
                } else {
                    bail!("unsupported body section")
                }
            }
        };
        let mut label = format!("BODY[{}]", &attribute[bracket + 1..end]);
        let suffix = &upper[end + 1..];
        let data = if suffix.is_empty() {
            data
        } else {
            let range = suffix
                .strip_prefix('<')
                .and_then(|value| value.strip_suffix('>'))
                .context("invalid body partial range")?;
            let (offset, count) = range
                .split_once('.')
                .context("body partial requires offset and length")?;
            let offset = offset.parse::<usize>()?;
            let count = count.parse::<usize>()?;
            ensure!(count > 0, "body partial length must be positive");
            label.push_str(&format!("<{offset}>"));
            let slice = data
                .get(offset..offset.saturating_add(count).min(data.len()))
                .unwrap_or_default();
            ensure!(slice.len() <= budget, crate::core::CoreError::RateLimited);
            Cow::Owned(slice.to_vec())
        };
        (label, data, !upper.starts_with("BODY.PEEK["))
    };
    ensure!(data.len() <= budget, crate::core::CoreError::RateLimited);
    Ok(Section {
        label,
        bytes: data.into_owned(),
        marks_seen,
    })
}

pub fn headers(raw: &[u8]) -> &[u8] {
    if let Some(index) = raw.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
        &raw[..index + 4]
    } else if let Some(index) = raw.windows(2).position(|bytes| bytes == b"\n\n") {
        &raw[..index + 2]
    } else {
        raw
    }
}

pub fn body(raw: &[u8]) -> &[u8] {
    &raw[headers(raw).len()..]
}

pub fn filtered_headers(raw: &[u8], fields: &[String], not: bool) -> Vec<u8> {
    let mut selected = false;
    let mut output = Vec::new();
    for line in headers(raw).split_inclusive(|&byte| byte == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let field = line.split(|&byte| byte == b':').next().unwrap_or_default();
            let matches = fields
                .iter()
                .any(|name| field.eq_ignore_ascii_case(name.as_bytes()));
            selected = matches != not;
        }
        if selected {
            output.extend_from_slice(line);
        }
    }
    if !output.is_empty() && !output.ends_with(b"\n") {
        output.extend_from_slice(b"\r\n");
    }
    output.extend_from_slice(b"\r\n");
    output
}

pub fn parsed(raw: &[u8]) -> Result<Message<'_>> {
    MessageParser::default()
        .parse(raw)
        .context("invalid MIME message")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn body_sections_preserve_wire_bytes_and_partial_offsets() {
        let raw = b"From: a@example.com\r\nSubject: Hello\r\n\r\nbody text\r\n";
        let result = section(raw, "BODY.PEEK[HEADER.FIELDS (SUBJECT)]").unwrap();
        assert_eq!(result.bytes, b"Subject: Hello\r\n\r\n");
        assert!(!result.marks_seen);
        let result = section(raw, "BODY[TEXT]<2.4>").unwrap();
        assert_eq!(result.bytes, b"dy t");
        assert_eq!(result.label, "BODY[TEXT]<2>");
        assert!(section(raw, "BODY[999]").is_err());
        assert_eq!(section(raw, "BODY[]<999.4>").unwrap().bytes, b"");
        assert!(section_limited(raw, "BODY[]", 4).is_err());
        assert_eq!(
            section_limited(raw, "BODY[]<0.4>", 4).unwrap().bytes,
            b"From"
        );
        for invalid in [
            "BODY[1.]",
            "BODY[1..2]",
            "INVALID[TEXT]",
            "BODY[TEXT]<0.0>",
            "BODY.PEEK[HEADER.FIELDS.BAD (SUBJECT)]",
        ] {
            assert!(section(raw, invalid).is_err(), "{invalid}");
        }
    }
}
