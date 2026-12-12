use super::types::*;
use crate::core::{App, CoreError};
use anyhow::{Result, ensure};
use mail_parser::{AddressList, HeaderForm, Headers, Message, MessagePart};
use serde_json::{Map, Value, json};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

pub const PART_PROPERTIES: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
];
pub const ALL_PART_PROPERTIES: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "headers",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
    "subParts",
];
pub fn utc(date: chrono::DateTime<chrono::Utc>) -> String {
    date.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
pub fn selection(
    arguments: &Value,
    name: &str,
    defaults: &[&str],
    allowed: &[&str],
) -> Result<Vec<String>> {
    let Some(value) = arguments.get(name).filter(|value| !value.is_null()) else {
        return Ok(defaults.iter().map(|value| value.to_string()).collect());
    };
    let values = value.as_array().ok_or_else(|| fail("invalidArguments"))?;
    ensure!(values.len() <= 128, fail("invalidArguments"));
    let mut result = Vec::new();
    for value in values {
        let value = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
        if value.starts_with("header:") {
            HeaderProperty::parse(value)?;
        } else {
            ensure!(allowed.contains(&value), fail("invalidArguments"));
        }
        if !result.iter().any(|entry| entry == value) {
            result.push(value.to_string());
        }
    }
    Ok(result)
}
pub async fn load_blob(app: &App, owner: Uuid, id: &str) -> Result<Vec<u8>> {
    let permit = app.cpu_permit()?;
    let blob = BlobId::parse(id).map_err(|_| CoreError::NotFound)?;
    let raw = app.download_blob(owner, blob.root).await?;
    decode_blob(blob, raw, permit, None).await
}
pub async fn load_blob_tx(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner: Uuid,
    id: &str,
) -> Result<Vec<u8>> {
    load_blob_tx_held(app, tx, owner, id, None).await
}
pub(super) async fn load_blob_tx_held(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner: Uuid,
    id: &str,
    hold: Option<super::interop::Hold>,
) -> Result<Vec<u8>> {
    let permit = app.cpu_permit()?;
    let blob = BlobId::parse(id).map_err(|_| CoreError::NotFound)?;
    let raw:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM blobs b WHERE b.id=$2 AND (EXISTS(SELECT 1 FROM messages m WHERE m.owner_id=$1 AND m.blob_id=b.id) OR EXISTS(SELECT 1 FROM uploads u WHERE u.owner_id=$1 AND u.blob_id=b.id AND u.expires_at>now())) FOR KEY SHARE OF b").bind(owner).bind(blob.root).fetch_optional(&mut **tx).await?.ok_or(CoreError::NotFound)?;
    decode_blob(blob, raw, permit, hold).await
}
async fn decode_blob(
    blob: BlobId,
    raw: Vec<u8>,
    permit: tokio::sync::OwnedSemaphorePermit,
    hold: Option<super::interop::Hold>,
) -> Result<Vec<u8>> {
    if blob.path.is_empty() {
        return Ok(raw);
    }
    tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let _permit = permit;
        let _hold = hold;
        let mut bytes = raw;
        for index in blob.path {
            let decoded = {
                let message = crate::mail::parsed(&bytes).map_err(|_| CoreError::NotFound)?;
                let part = message
                    .part(index as u32)
                    .filter(|part| !part.is_multipart())
                    .ok_or(CoreError::NotFound)?;
                part.decoded().into_owned()
            };
            bytes = decoded;
        }
        Ok(bytes)
    })
    .await?
}

pub fn addresses(value: Option<AddressList<'_>>) -> Value {
    value.map(|list|Value::Array(list.mailboxes().map(|mailbox|json!({"name":mailbox.name().map(text),"email":mailbox.address().unwrap_or_default()})).collect())).unwrap_or(Value::Null)
}
fn text(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control() || *character == '\t')
        .collect::<String>()
        .nfc()
        .collect()
}
pub fn headers(headers: Headers<'_>) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|header| json!({"name":header.raw_name(),"value":raw(header.raw_value())}))
            .collect(),
    )
}
fn raw(value: &[u8]) -> String {
    let value = value
        .strip_suffix(b"\r\n")
        .or_else(|| value.strip_suffix(b"\n"))
        .unwrap_or(value);
    String::from_utf8_lossy(value).replace('\0', "")
}
pub struct HeaderProperty {
    pub(super) name: String,
    pub(super) form: String,
    pub(super) all: bool,
}
impl HeaderProperty {
    pub fn parse(property: &str) -> Result<Self> {
        let parts: Vec<_> = property.split(':').collect();
        ensure!(
            parts.len() >= 2
                && parts.len() <= 4
                && parts[0] == "header"
                && !parts[1].is_empty()
                && parts[1].len() <= 256
                && parts[1]
                    .bytes()
                    .all(|byte| (33..=126).contains(&byte) && byte != b':'),
            fail("invalidArguments")
        );
        let (form, all) = match &parts[2..] {
            [] => ("Raw", false),
            ["all"] => ("Raw", true),
            [form] if form.starts_with("as") => (&form[2..], false),
            [form, "all"] if form.starts_with("as") => (&form[2..], true),
            _ => return Err(fail("invalidArguments")),
        };
        let name = parts[1].to_ascii_lowercase();
        let addresses = [
            "from",
            "sender",
            "reply-to",
            "to",
            "cc",
            "bcc",
            "resent-from",
            "resent-sender",
            "resent-reply-to",
            "resent-to",
            "resent-cc",
            "resent-bcc",
        ];
        let messages = [
            "message-id",
            "in-reply-to",
            "references",
            "resent-message-id",
        ];
        let dates = ["date", "resent-date"];
        let urls = [
            "list-help",
            "list-unsubscribe",
            "list-subscribe",
            "list-post",
            "list-owner",
            "list-archive",
        ];
        let texts = ["subject", "comments", "keywords"];
        let known = addresses.contains(&name.as_str())
            || messages.contains(&name.as_str())
            || dates.contains(&name.as_str())
            || urls.contains(&name.as_str())
            || texts.contains(&name.as_str())
            || ["received", "return-path"].contains(&name.as_str());
        let valid = match form {
            "Raw" => true,
            "Text" => !known || texts.contains(&name.as_str()),
            "Addresses" | "GroupedAddresses" => !known || addresses.contains(&name.as_str()),
            "MessageIds" => !known || messages.contains(&name.as_str()),
            "Date" => !known || dates.contains(&name.as_str()),
            "URLs" => !known || urls.contains(&name.as_str()),
            _ => false,
        };
        ensure!(valid, fail("invalidArguments"));
        Ok(Self {
            name: parts[1].to_string(),
            form: form.to_string(),
            all,
        })
    }
    pub fn get(&self, headers: Headers<'_>) -> Value {
        let mut values = Vec::new();
        for header in headers.all(self.name.as_str()) {
            let value=match self.form.as_str(){
                "Raw"=>raw(header.raw_value()).into(),
                "Text"=>header.parse_as(HeaderForm::Text).value().as_text().map(|value|Value::String(text(value))).unwrap_or(Value::Null),
                "Addresses"=>addresses(header.parse_as(HeaderForm::Addresses).value().as_address()),
                "GroupedAddresses"=>header.parse_as(HeaderForm::Addresses).value().as_address().map(|list|Value::Array(list.groups().map(|(name,run)|json!({"name":name.map(text),"addresses":run.map(|mailbox|json!({"name":mailbox.name().map(text),"email":mailbox.address().unwrap_or_default()})).collect::<Vec<_>>()})).collect())).unwrap_or(Value::Null),
                "MessageIds"=>header.parse_as(HeaderForm::MessageIds).value().as_text_list().map(|list|json!(list.iter().collect::<Vec<_>>())).unwrap_or(Value::Null),
                "Date"=>header.parse_as(HeaderForm::Date).value().as_datetime().map(|date|date.to_rfc3339().into()).unwrap_or(Value::Null),
                "URLs"=>{
                    let mut rest=raw(header.raw_value());let mut values=Vec::new();
                    while let Some(start)=rest.find('<') {
                        let Some(end)=rest[start+1..].find('>').map(|end|start+1+end)else{break};
                        let value=rest[start+1..end].trim();
                        if !value.chars().any(|character|character.is_control()||character.is_whitespace())&&url::Url::parse(value).is_ok(){values.push(value.to_string());}
                        rest=rest[end+1..].to_string();
                    }
                    if values.is_empty(){Value::Null}else{json!(values)}
                }
                _=>Value::Null,
            };
            values.push(value);
        }
        if self.all {
            Value::Array(values)
        } else {
            values.pop().unwrap_or(Value::Null)
        }
    }
}
pub fn email_headers(message: &Message<'_>) -> Result<Map<String, Value>> {
    let mut result = Map::new();
    for (name, property) in [
        ("messageId", "header:Message-ID:asMessageIds"),
        ("inReplyTo", "header:In-Reply-To:asMessageIds"),
        ("references", "header:References:asMessageIds"),
        ("sender", "header:Sender:asAddresses"),
        ("from", "header:From:asAddresses"),
        ("to", "header:To:asAddresses"),
        ("cc", "header:Cc:asAddresses"),
        ("bcc", "header:Bcc:asAddresses"),
        ("replyTo", "header:Reply-To:asAddresses"),
        ("subject", "header:Subject:asText"),
        ("sentAt", "header:Date:asDate"),
    ] {
        result.insert(
            name.to_string(),
            HeaderProperty::parse(property)?.get(message.headers()),
        );
    }
    Ok(result)
}
pub fn part(
    part: MessagePart<'_>,
    blob: &BlobId,
    properties: &[String],
    depth: usize,
) -> Result<Value> {
    ensure!(depth <= 32, fail("requestTooLarge"));
    let content_type = part.content_type();
    let typ = content_type
        .map(|value| format!("{}/{}", value.ctype(), value.subtype().unwrap_or("plain")))
        .unwrap_or_else(|| {
            if part.is_message() {
                "message/rfc822".into()
            } else {
                "text/plain".into()
            }
        });
    let multipart = part.is_multipart();
    let mut value = json!({"partId":if multipart{None}else{Some(part.id().to_string())},"blobId":if multipart{None}else{Some(blob.child(part.id())?.to_string())},"size":part.decoded_len(),"name":part.attachment_name(),"type":typ,
        "charset":if typ.starts_with("text/"){Some(content_type.and_then(|value|value.attribute("charset")).unwrap_or("us-ascii"))}else{None},
        "disposition":part.content_disposition().map(|value|value.ctype()),"cid":part.content_id(),"language":part.content_language().map(|list|list.iter().collect::<Vec<_>>()),"location":part.content_location(),"subParts":null});
    if properties.iter().any(|property| property == "headers") {
        value["headers"] = headers(part.headers());
    }
    for property in properties
        .iter()
        .filter(|property| property.starts_with("header:"))
    {
        value[property] = HeaderProperty::parse(property)?.get(part.headers());
    }
    let mut selected = select(&value, properties);
    // The full structure always includes its children, independent of the
    // presentation properties requested for individual parts.
    if multipart {
        selected["subParts"] = Value::Array(
            part.children()
                .map(|child| self::part(child, blob, properties, depth + 1))
                .collect::<Result<Vec<_>>>()?,
        );
    }
    Ok(selected)
}
pub fn body_values(
    message: &Message<'_>,
    all: bool,
    text: bool,
    html: bool,
    maximum: usize,
) -> Value {
    let mut result = Map::new();
    for part in message.root().parts() {
        if !(all || text && part.in_text_body() || html && part.in_html_body()) || !part.is_text() {
            continue;
        }
        let Some((value, problems)) = part.text_checked() else {
            continue;
        };
        let mut value = value.replace("\r\n", "\n");
        let truncated = maximum > 0 && value.len() > maximum;
        if truncated {
            let mut end = maximum;
            while !value.is_char_boundary(end) {
                end -= 1;
            }
            if part.is_content_type("text", "html") {
                let prefix = &value[..end];
                if prefix.rfind('<') > prefix.rfind('>') {
                    end = prefix.rfind('<').unwrap_or(end);
                }
            }
            value.truncate(end);
        }
        result.insert(
            part.id().to_string(),
            json!({"value":value,"isEncodingProblem":!problems.is_empty(),"isTruncated":truncated}),
        );
    }
    Value::Object(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn structured_headers_preserve_last_instance_raw_whitespace_and_groups() {
        let message=crate::mail::parsed(b"From: Person <a@example.test>\r\nSubject: First\r\nSubject: Last\r\nTo: Team: a@example.test, b@example.test;\r\n\r\nbody\r\n").unwrap();
        assert_eq!(
            HeaderProperty::parse("header:subject")
                .unwrap()
                .get(message.headers()),
            " Last"
        );
        assert_eq!(
            HeaderProperty::parse("header:Subject:asText:all")
                .unwrap()
                .get(message.headers()),
            json!(["First", "Last"])
        );
        assert_eq!(
            HeaderProperty::parse("header:To:asGroupedAddresses")
                .unwrap()
                .get(message.headers())[0]["addresses"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(HeaderProperty::parse("header:From:asDate").is_err());
    }
    #[test]
    fn body_values_normalize_newlines_and_truncate_only_at_utf8_boundaries() {
        let message = crate::mail::parsed(
            "From: a@example.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nééé\r\n"
                .as_bytes(),
        )
        .unwrap();
        let values = body_values(&message, true, false, false, 3);
        assert_eq!(values["0"]["value"], "é");
        assert_eq!(values["0"]["isTruncated"], true);
        assert_eq!(
            body_values(&message, true, false, false, 0)["0"]["value"],
            "ééé\n"
        );
    }
}
