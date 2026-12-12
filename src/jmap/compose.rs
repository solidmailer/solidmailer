//! Draft construction: typed header encoding, bounded MIME trees and owned blobs.
use super::{Context, mime, types::*};
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use mail_builder::{
    headers::{
        Header, HeaderType, address::Address, content_type::ContentType, message_id::MessageId,
        raw::Raw, text::Text,
    },
    mime::{BodyPart, MimePart},
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io::Write,
};

enum Field {
    Raw(String),
    Typed(HeaderType<'static>),
}
fn clean(value: &str, maximum: usize) -> Result<String> {
    ensure!(
        value.len() <= maximum
            && !value
                .chars()
                .any(|character| character.is_control() && character != '\t'),
        fail("invalidProperties")
    );
    Ok(value.to_string())
}
fn address(value: &Value) -> Result<Address<'static>> {
    let items = value.as_array().ok_or_else(|| fail("invalidProperties"))?;
    ensure!(items.len() <= 1000, fail("invalidProperties"));
    let mut result = Vec::new();
    for item in items {
        let name = match item.get("name") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(clean(value, 4096)?),
            _ => return Err(fail("invalidProperties")),
        };
        let email = clean(string(item, "email")?, 320)?;
        ensure!(!email.contains(['<', '>']), fail("invalidProperties"));
        result.push(Address::new_address(name, email));
    }
    Ok(Address::new_list(result))
}
fn raw(value: &str) -> Result<String> {
    ensure!(
        value.len() <= 256 * 1024 && !value.contains('\0'),
        fail("invalidProperties")
    );
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\r' {
            ensure!(
                bytes.get(index + 1) == Some(&b'\n')
                    && bytes
                        .get(index + 2)
                        .is_some_and(|byte| matches!(byte, b' ' | b'\t')),
                fail("invalidProperties")
            );
        }
        if *byte == b'\n' {
            ensure!(
                index > 0 && bytes[index - 1] == b'\r',
                fail("invalidProperties")
            );
        }
        ensure!(
            !byte.is_ascii_control() || matches!(byte, b'\r' | b'\n' | b'\t'),
            fail("invalidProperties")
        );
    }
    Ok(value.to_string())
}
fn field(form: &str, value: &Value) -> Result<Field> {
    Ok(match form {
        "Raw" => Field::Raw(raw(value
            .as_str()
            .ok_or_else(|| fail("invalidProperties"))?)?),
        "Text" => Field::Typed(
            Text::new(clean(
                value.as_str().ok_or_else(|| fail("invalidProperties"))?,
                256 * 1024,
            )?)
            .into(),
        ),
        "Addresses" => Field::Typed(address(value)?.into()),
        "GroupedAddresses" => {
            let groups = value.as_array().ok_or_else(|| fail("invalidProperties"))?;
            ensure!(groups.len() <= 1000, fail("invalidProperties"));
            let mut list = Vec::new();
            for group in groups {
                let addresses = address(
                    group
                        .get("addresses")
                        .ok_or_else(|| fail("invalidProperties"))?,
                )?;
                let Address::List(addresses) = addresses else {
                    unreachable!()
                };
                let name = match group.get("name") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(value)) => Some(clean(value, 4096)?),
                    _ => return Err(fail("invalidProperties")),
                };
                if name.is_some() {
                    list.push(Address::new_group(name, addresses));
                } else {
                    list.extend(addresses);
                }
            }
            Field::Typed(Address::new_list(list).into())
        }
        "MessageIds" => {
            let ids = value.as_array().ok_or_else(|| fail("invalidProperties"))?;
            ensure!(ids.len() <= 1000, fail("invalidProperties"));
            let ids =
                ids.iter()
                    .map(|value| {
                        let value = clean(
                            value.as_str().ok_or_else(|| fail("invalidProperties"))?,
                            1024,
                        )?;
                        ensure!(
                            !value.chars().any(|character| character.is_whitespace()
                                || matches!(character, '<' | '>')),
                            fail("invalidProperties")
                        );
                        Ok(value)
                    })
                    .collect::<Result<Vec<_>>>()?;
            Field::Typed(MessageId::new_list(ids.into_iter()).into())
        }
        "Date" => {
            let value = value.as_str().ok_or_else(|| fail("invalidProperties"))?;
            ensure!(value.len() <= 64, fail("invalidProperties"));
            Field::Typed(
                Raw::new(
                    DateTime::parse_from_rfc3339(value)
                        .map_err(|_| fail("invalidProperties"))?
                        .to_rfc2822(),
                )
                .into(),
            )
        }
        "URLs" => {
            let values = value.as_array().ok_or_else(|| fail("invalidProperties"))?;
            ensure!(values.len() <= 128, fail("invalidProperties"));
            let values =
                values
                    .iter()
                    .map(|value| {
                        let value = clean(
                            value.as_str().ok_or_else(|| fail("invalidProperties"))?,
                            4096,
                        )?;
                        ensure!(
                            !value.chars().any(|character| character.is_whitespace()
                                || matches!(character, '<' | '>'))
                                && url::Url::parse(&value).is_ok(),
                            fail("invalidProperties")
                        );
                        Ok(value)
                    })
                    .collect::<Result<Vec<_>>>()?;
            // Each URL has its own angle brackets in RFC 2369 list headers.
            Field::Typed(
                Raw::new(
                    values
                        .into_iter()
                        .map(|value| format!("<{value}>"))
                        .collect::<Vec<_>>()
                        .join(", "),
                )
                .into(),
            )
        }
        _ => return Err(fail("invalidProperties")),
    })
}
fn headers(value: &Value, part: bool) -> Result<Vec<(String, Field)>> {
    let mut fields = Vec::new();
    let mut names = HashSet::new();
    for (key, value) in object(value)? {
        let convenience = match key.as_str() {
            "messageId" => Some(("Message-ID", "MessageIds")),
            "inReplyTo" => Some(("In-Reply-To", "MessageIds")),
            "references" => Some(("References", "MessageIds")),
            "sender" => Some(("Sender", "Addresses")),
            "from" => Some(("From", "Addresses")),
            "to" => Some(("To", "Addresses")),
            "cc" => Some(("Cc", "Addresses")),
            "bcc" => Some(("Bcc", "Addresses")),
            "replyTo" => Some(("Reply-To", "Addresses")),
            "subject" => Some(("Subject", "Text")),
            "sentAt" => Some(("Date", "Date")),
            _ => None,
        };
        let (name, form, all) = if key.starts_with("header:") {
            let property = mime::HeaderProperty::parse(key).map_err(|_| invalid(&[key]))?;
            (property.name, property.form, property.all)
        } else if let Some((name, form)) = convenience.filter(|_| !part) {
            (name.to_string(), form.to_string(), false)
        } else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        ensure!(
            !lower.eq("content-transfer-encoding")
                && (!lower.starts_with("content-") || part)
                && names.insert(lower),
            invalid(&[key])
        );
        if value.is_null() {
            continue;
        }
        let values = if all {
            let values = value.as_array().ok_or_else(|| invalid(&[key]))?;
            ensure!(values.len() <= 128, invalid(&[key]));
            values.iter().collect::<Vec<_>>()
        } else {
            vec![value]
        };
        for value in values {
            fields.push((
                name.clone(),
                field(&form, value).map_err(|_| invalid(&[key]))?,
            ));
        }
    }
    Ok(fields)
}
fn write_field(output: &mut impl Write, name: &str, value: &Field) -> std::io::Result<()> {
    output.write_all(name.as_bytes())?;
    output.write_all(b":")?;
    match value {
        Field::Raw(value) => {
            output.write_all(value.as_bytes())?;
            output.write_all(b"\r\n")
        }
        Field::Typed(value) => {
            output.write_all(b" ")?;
            value.write_header(output, name.len() + 2).map(|_| ())
        }
    }
}
struct Writer {
    bytes: Vec<u8>,
    maximum: usize,
}
impl Write for Writer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|size| size > self.maximum)
        {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn collect(
    value: &Value,
    ids: &mut BTreeSet<String>,
    count: &mut usize,
    depth: usize,
    context: &Context,
) -> Result<()> {
    *count += 1;
    ensure!(*count <= 256 && depth <= 32, fail("tooLarge"));
    let value = object(value)?;
    if let Some(Value::String(id)) = value.get("blobId") {
        ids.insert(context.resolve(id)?);
    }
    if let Some(children) = value.get("subParts").filter(|value| !value.is_null()) {
        let children = children
            .as_array()
            .ok_or_else(|| invalid(&["bodyStructure"]))?;
        for child in children {
            collect(child, ids, count, depth + 1, context)?;
        }
    }
    Ok(())
}
struct Parts<'a> {
    values: &'a Value,
    blobs: BTreeMap<String, Vec<u8>>,
    context: &'a Context,
    used: usize,
    maximum: usize,
}
impl Parts<'_> {
    fn build(
        &mut self,
        value: &Value,
        depth: usize,
        default: &str,
        attachment: bool,
    ) -> Result<MimePart<'static>> {
        ensure!(depth <= 32, invalid(&["bodyStructure"]));
        let map = object(value)?;
        for name in map.keys() {
            ensure!(
                name.starts_with("header:")
                    || [
                        "partId",
                        "blobId",
                        "type",
                        "name",
                        "charset",
                        "size",
                        "disposition",
                        "cid",
                        "language",
                        "location",
                        "subParts"
                    ]
                    .contains(&name.as_str()),
                invalid(&["bodyStructure"])
            );
        }
        let mut custom = headers(value, true)?;
        let content = custom
            .iter()
            .position(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|position| custom.remove(position));
        ensure!(
            content.is_none() || !["type", "charset"].iter().any(|key| map.contains_key(*key)),
            invalid(&["bodyStructure"])
        );
        let mut content_type;
        let typ;
        if let Some((name, field)) = content {
            let mut bytes = Vec::new();
            write_field(&mut bytes, &name, &field)?;
            bytes.extend_from_slice(b"\r\n");
            let parsed = mail_parser::MessageParser::default()
                .parse_headers(&bytes)
                .ok_or_else(|| invalid(&["bodyStructure"]))?;
            let content = parsed
                .content_type()
                .ok_or_else(|| invalid(&["bodyStructure"]))?;
            typ = format!(
                "{}/{}",
                content.ctype(),
                content.subtype().unwrap_or("plain")
            );
            content_type = ContentType::new(typ.clone());
            for (name, value) in content.attributes() {
                if !name.eq_ignore_ascii_case("boundary") {
                    content_type = content_type.attribute(name.to_string(), clean(value, 4096)?);
                }
            }
        } else {
            typ = match value.get("type") {
                None | Some(Value::Null) => default.to_string(),
                Some(Value::String(value)) => value.to_ascii_lowercase(),
                _ => return Err(invalid(&["bodyStructure"])),
            };
            ensure!(
                typ.len() <= 127
                    && typ.split('/').count() == 2
                    && typ.split('/').all(|part| !part.is_empty()
                        && part.bytes().all(
                            |byte| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&byte)
                        )),
                invalid(&["bodyStructure"])
            );
            content_type = ContentType::new(typ.clone());
            if let Some(charset) = value.get("charset").filter(|value| !value.is_null()) {
                content_type = content_type.attribute(
                    "charset",
                    clean(
                        charset
                            .as_str()
                            .ok_or_else(|| invalid(&["bodyStructure"]))?,
                        128,
                    )?,
                );
            }
        }
        let multipart = typ.starts_with("multipart/");
        let body = if multipart {
            ensure!(
                !map.contains_key("blobId") && !map.contains_key("partId"),
                invalid(&["bodyStructure"])
            );
            let children = value
                .get("subParts")
                .and_then(Value::as_array)
                .ok_or_else(|| invalid(&["bodyStructure"]))?;
            ensure!(!children.is_empty(), invalid(&["bodyStructure"]));
            BodyPart::Multipart(
                children
                    .iter()
                    .map(|child| self.build(child, depth + 1, "text/plain", false))
                    .collect::<Result<Vec<_>>>()?,
            )
        } else {
            ensure!(
                value.get("subParts").is_none_or(Value::is_null),
                invalid(&["bodyStructure"])
            );
            let bytes = match (
                value.get("partId").filter(|value| !value.is_null()),
                value.get("blobId").filter(|value| !value.is_null()),
            ) {
                (Some(Value::String(part)), None) => {
                    ensure!(
                        !map.contains_key("charset")
                            && !map.contains_key("size")
                            && typ.starts_with("text/"),
                        invalid(&["bodyStructure"])
                    );
                    let body = self
                        .values
                        .get(part)
                        .ok_or_else(|| invalid(&["bodyValues"]))?;
                    ensure!(
                        !boolean(body, "isEncodingProblem", false)?
                            && !boolean(body, "isTruncated", false)?,
                        invalid(&["bodyValues"])
                    );
                    let text = string(body, "value").map_err(|_| invalid(&["bodyValues"]))?;
                    self.used = self
                        .used
                        .checked_add(text.len())
                        .ok_or_else(|| fail("tooLarge"))?;
                    ensure!(
                        self.used <= self.maximum && !text.contains('\0'),
                        fail("tooLarge")
                    );
                    BodyPart::Text(text.to_string().into())
                }
                (None, Some(Value::String(blob))) => {
                    let blob = self.context.resolve(blob)?;
                    let bytes = self.blobs.get(&blob).ok_or_else(|| fail("blobNotFound"))?;
                    self.used = self
                        .used
                        .checked_add(bytes.len())
                        .ok_or_else(|| fail("tooLarge"))?;
                    ensure!(self.used <= self.maximum, fail("tooLarge"));
                    BodyPart::Binary(bytes.clone().into())
                }
                _ => return Err(invalid(&["bodyStructure"])),
            };
            bytes
        };
        let mut part = MimePart::new(content_type, body);
        if typ == "message/rfc822" || typ == "message/global" {
            part = part.transfer_encoding("8bit");
        }
        let name = match value.get("name") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(clean(value, 255)?),
            _ => return Err(invalid(&["bodyStructure"])),
        };
        let disposition = match value.get("disposition") {
            None | Some(Value::Null) => {
                if attachment {
                    Some("attachment".to_string())
                } else {
                    None
                }
            }
            Some(Value::String(value)) => {
                let value = clean(value, 128)?;
                ensure!(
                    !value.is_empty()
                        && value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
                    invalid(&["bodyStructure"])
                );
                Some(value)
            }
            _ => return Err(invalid(&["bodyStructure"])),
        };
        let mut generated = HashSet::from(["content-type".to_string()]);
        if disposition.is_some() || name.is_some() {
            let mut header = ContentType::new(disposition.unwrap_or("attachment".into()));
            if let Some(name) = name {
                header = header.attribute("filename", name);
            }
            part = part.header("Content-Disposition", header);
            generated.insert("content-disposition".into());
        }
        for (property, header) in [
            ("cid", "Content-ID"),
            ("language", "Content-Language"),
            ("location", "Content-Location"),
        ] {
            if let Some(value) = value.get(property).filter(|value| !value.is_null()) {
                let value = if property == "language" {
                    let values = value
                        .as_array()
                        .ok_or_else(|| invalid(&["bodyStructure"]))?;
                    ensure!(values.len() <= 64, invalid(&["bodyStructure"]));
                    values
                        .iter()
                        .map(|value| {
                            clean(
                                value.as_str().ok_or_else(|| invalid(&["bodyStructure"]))?,
                                128,
                            )
                        })
                        .collect::<Result<Vec<_>>>()?
                        .join(", ")
                } else {
                    clean(
                        value.as_str().ok_or_else(|| invalid(&["bodyStructure"]))?,
                        4096,
                    )?
                };
                part = if property == "cid" {
                    ensure!(
                        !value.contains(['<', '>']) && !value.chars().any(char::is_whitespace),
                        invalid(&["bodyStructure"])
                    );
                    part.cid(value)
                } else {
                    part.header(header, Raw::new(value))
                };
                generated.insert(header.to_ascii_lowercase());
            }
        }
        for (name, field) in custom {
            ensure!(
                !generated.contains(&name.to_ascii_lowercase()),
                invalid(&["bodyStructure"])
            );
            let name = name
                .split('-')
                .map(|part| {
                    let mut chars = part.chars();
                    chars
                        .next()
                        .map(|character| {
                            character.to_uppercase().collect::<String>()
                                + &chars.as_str().to_ascii_lowercase()
                        })
                        .unwrap_or_default()
                })
                .collect::<Vec<_>>()
                .join("-");
            part = part.header(
                name,
                match field {
                    Field::Raw(value) => HeaderType::Raw(Raw::new(
                        value.strip_prefix(' ').unwrap_or(&value).to_string(),
                    )),
                    Field::Typed(value) => value,
                },
            );
        }
        Ok(part)
    }
}
pub async fn message(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: &User,
    value: &Value,
    context: &Context,
) -> Result<Vec<u8>> {
    message_held(app, tx, user, value, context, None).await
}
pub(super) async fn message_held(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: &User,
    value: &Value,
    context: &Context,
    hold: Option<super::interop::Hold>,
) -> Result<Vec<u8>> {
    message_with_blobs(app, tx, user, value, context, hold, BTreeMap::new()).await
}
pub(super) async fn message_with_blobs(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user: &User,
    value: &Value,
    context: &Context,
    hold: Option<super::interop::Hold>,
    preloaded: BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>> {
    let map = object(value)?;
    const ALLOWED: &[&str] = &[
        "mailboxIds",
        "keywords",
        "receivedAt",
        "messageId",
        "inReplyTo",
        "references",
        "sender",
        "from",
        "to",
        "cc",
        "bcc",
        "replyTo",
        "subject",
        "sentAt",
        "bodyStructure",
        "bodyValues",
        "textBody",
        "htmlBody",
        "attachments",
    ];
    let unknown = map
        .keys()
        .filter(|key| !key.starts_with("header:") && !ALLOWED.contains(&key.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    ensure!(unknown.is_empty(), super::mutation::invalid_names(unknown));
    let mut fields = headers(value, false)?;
    let mut ids = BTreeSet::new();
    let mut count = 0;
    let structured = value.get("bodyStructure").filter(|value| !value.is_null());
    if let Some(root) = structured {
        ensure!(
            !["textBody", "htmlBody", "attachments"]
                .iter()
                .any(|key| map.contains_key(*key)),
            invalid(&["bodyStructure"])
        );
        collect(root, &mut ids, &mut count, 0, context)?;
    } else {
        for property in ["textBody", "htmlBody", "attachments"] {
            if let Some(parts) = value.get(property).filter(|value| !value.is_null()) {
                let parts = parts.as_array().ok_or_else(|| invalid(&[property]))?;
                ensure!(
                    property == "attachments" || parts.len() == 1,
                    invalid(&[property])
                );
                for part in parts {
                    collect(part, &mut ids, &mut count, 0, context)?;
                }
            }
        }
    }
    // Only internal callers can supply private file snapshots. A public JMAP
    // request still resolves every blob through the owner's stored grants.
    ensure!(
        preloaded.keys().all(|id| ids.contains(id)
            && id
                .strip_prefix("mapi_")
                .is_some_and(|id| uuid::Uuid::parse_str(id).is_ok())),
        invalid(&["bodyStructure"])
    );
    let mut used = preloaded
        .values()
        .try_fold(0usize, |size, bytes| size.checked_add(bytes.len()))
        .ok_or_else(|| fail("tooLarge"))?;
    ensure!(used <= app.config.max_message_bytes, fail("tooLarge"));
    let mut blobs = preloaded;
    let mut missing = Vec::new();
    let mut work = 0usize;
    for id in ids {
        if blobs.contains_key(&id) {
            continue;
        }
        let Some(root) = BlobId::parse(&id).ok().map(|id| id.root) else {
            missing.push(id);
            continue;
        };
        let size:Option<i64>=sqlx::query_scalar("SELECT octet_length(b.raw)::bigint FROM blobs b WHERE b.id=$2 AND (EXISTS(SELECT 1 FROM messages m WHERE m.owner_id=$1 AND m.blob_id=b.id) OR EXISTS(SELECT 1 FROM uploads u WHERE u.owner_id=$1 AND u.blob_id=b.id AND u.expires_at>now()))").bind(user.id).bind(root).fetch_optional(&mut **tx).await?;
        let Some(size) = size else {
            missing.push(id);
            continue;
        };
        work = work.saturating_add(size as usize);
        ensure!(
            work <= app.config.max_message_bytes.saturating_mul(8),
            fail("tooLarge")
        );
        match mime::load_blob_tx_held(app, tx, user.id, &id, hold.clone()).await {
            Ok(bytes) => {
                used = used.saturating_add(bytes.len());
                ensure!(used <= app.config.max_message_bytes, fail("tooLarge"));
                blobs.insert(id, bytes);
            }
            Err(error)
                if matches!(error.downcast_ref::<CoreError>(), Some(CoreError::NotFound)) =>
            {
                missing.push(id)
            }
            Err(error) => return Err(error),
        }
    }
    ensure!(
        missing.is_empty(),
        Fault {
            kind: "blobNotFound",
            extra: Map::from_iter([("notFound".into(), json!(missing))])
        }
    );
    let empty = json!({});
    let mut parts = Parts {
        values: value.get("bodyValues").unwrap_or(&empty),
        blobs,
        context,
        used: 0,
        maximum: app.config.max_message_bytes,
    };
    let body = if let Some(root) = structured {
        parts.build(root, 0, "text/plain", false)?
    } else {
        let mut text = None;
        let mut html = None;
        for (property, typ, destination) in [
            ("textBody", "text/plain", &mut text),
            ("htmlBody", "text/html", &mut html),
        ] {
            if let Some(value) = value.get(property).filter(|value| !value.is_null()) {
                let part = parts.build(&value[0], 0, typ, false)?;
                let content = part
                    .headers
                    .iter()
                    .find(|(name, _)| name == "Content-Type")
                    .and_then(|(_, value)| value.as_content_type());
                ensure!(
                    content.is_some_and(|content| content.c_type == typ),
                    invalid(&[property])
                );
                *destination = Some(part);
            }
        }
        let mut attachments = Vec::new();
        let mut inline = Vec::new();
        if let Some(values) = value
            .get("attachments")
            .filter(|value| !value.is_null())
            .and_then(Value::as_array)
        {
            for value in values {
                let part = parts.build(value, 0, "application/octet-stream", true)?;
                if value.get("cid").is_some_and(|value| !value.is_null())
                    || value["disposition"] == "inline"
                {
                    inline.push(part);
                } else {
                    attachments.push(part);
                }
            }
        }
        if !inline.is_empty() {
            if let Some(part) = html.take() {
                let mut related = vec![part];
                related.extend(inline);
                html = Some(MimePart::new("multipart/related", related));
            } else {
                attachments.extend(inline);
            }
        }
        let body = match (text, html) {
            (Some(text), Some(html)) => MimePart::new("multipart/alternative", vec![text, html]),
            (Some(part), None) | (None, Some(part)) => part,
            (None, None) => MimePart::new("text/plain", String::new()),
        };
        if attachments.is_empty() {
            body
        } else {
            let mut mixed = vec![body];
            mixed.extend(attachments);
            MimePart::new("multipart/mixed", mixed)
        }
    };
    let top = fields
        .iter()
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect::<HashSet<_>>();
    ensure!(
        !body
            .headers
            .iter()
            .any(|(name, _)| top.contains(&name.to_ascii_lowercase())),
        invalid(&["bodyStructure"])
    );
    let hostname: String = sqlx::query_scalar("SELECT hostname FROM settings WHERE singleton")
        .fetch_one(&mut **tx)
        .await?;
    if !top.contains("message-id") {
        fields.push((
            "Message-ID".into(),
            Field::Typed(MessageId::new(format!("{}@{hostname}", uuid::Uuid::new_v4())).into()),
        ));
    }
    if !top.contains("date") {
        fields.push((
            "Date".into(),
            Field::Typed(Raw::new(Utc::now().to_rfc2822()).into()),
        ));
    }
    if !top.contains("mime-version") {
        fields.push(("MIME-Version".into(), Field::Typed(Raw::new("1.0").into())));
    }
    let maximum = app.config.max_message_bytes;
    let permit = app.cpu_permit()?;
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let _permit = permit;
        let _hold = hold;
        let mut output = Writer {
            bytes: Vec::new(),
            maximum,
        };
        for (name, field) in fields {
            write_field(&mut output, &name, &field).map_err(|_| fail("tooLarge"))?;
            ensure!(output.bytes.len() <= 256 * 1024, fail("tooLarge"));
        }
        body.write_part(&mut output).map_err(|_| fail("tooLarge"))?;
        Ok(output.bytes)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_binary_parts_preserve_non_text_bytes_and_attachment_headers() {
        let context = Context {
            created: Map::new(),
            responses: Vec::new(),
            budget: 4096,
            memory: 4096,
            projection: 0,
            mail: true,
            submission: true,
            pending_email: None,
        };
        let key = format!("mapi_{}", uuid::Uuid::new_v4());
        let bytes = (0..1024)
            .map(|index| (index * 37) as u8)
            .collect::<Vec<_>>();
        let values = json!({"text":{"value":"Body text."}});
        let root = json!({"type":"multipart/mixed","subParts":[
            {"type":"text/plain","partId":"text"},
            {"type":"application/octet-stream","name":"café 📨.bin","blobId":key,
             "disposition":"attachment","cid":"native-part@solidmailer"}
        ]});
        let mut parts = Parts {
            values: &values,
            blobs: BTreeMap::from([(key, bytes.clone())]),
            context: &context,
            used: 0,
            maximum: 4096,
        };
        let part = parts.build(&root, 0, "text/plain", false).unwrap();
        let mut raw = Vec::new();
        part.write_part(&mut raw).unwrap();
        let message = crate::mail::parsed(&raw).unwrap();
        let attachment = message.attachments().next().unwrap();
        assert_eq!(message.attachments().len(), 1);
        assert_eq!(attachment.decoded().as_ref(), bytes);
        assert_eq!(attachment.attachment_name(), Some("café 📨.bin"));
        assert_eq!(attachment.content_id(), Some("native-part@solidmailer"));
        parts.maximum = 1023;
        parts.used = 0;
        assert!(parts.build(&root, 0, "text/plain", false).is_err());
    }
}
