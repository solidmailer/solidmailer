use super::{Context, mime, types::*};
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Transaction};
use std::collections::HashSet;
use uuid::Uuid;

const PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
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
    "headers",
    "bodyStructure",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
    "hasAttachment",
    "preview",
];
const PARSE_PROPERTIES: &[&str] = &[
    "id",
    "threadId",
    "mailboxIds",
    "keywords",
    "receivedAt",
    "blobId",
    "size",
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
    "headers",
    "bodyStructure",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
    "hasAttachment",
    "preview",
];
const PARSE_DEFAULT: &[&str] = &[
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
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];
#[derive(sqlx::FromRow)]
struct Email {
    id: Uuid,
    blob_id: Uuid,
    thread_id: Uuid,
    size: i64,
    received_at: DateTime<Utc>,
}
#[derive(Clone)]
struct Options {
    properties: Vec<String>,
    body_properties: Vec<String>,
    text: bool,
    html: bool,
    all: bool,
    maximum: usize,
}
impl Options {
    fn new(args: &Value, parse: bool) -> Result<Self> {
        let properties = mime::selection(
            args,
            "properties",
            if parse { PARSE_DEFAULT } else { PROPERTIES },
            if parse { PARSE_PROPERTIES } else { PROPERTIES },
        )?;
        let body_properties = mime::selection(
            args,
            "bodyProperties",
            mime::PART_PROPERTIES,
            mime::ALL_PART_PROPERTIES,
        )?;
        Ok(Self {
            properties,
            body_properties,
            text: boolean(args, "fetchTextBodyValues", false)?,
            html: boolean(args, "fetchHTMLBodyValues", false)?,
            all: boolean(args, "fetchAllBodyValues", false)?,
            maximum: number(args, "maxBodyValueBytes", 0)?
                .try_into()
                .map_err(|_| fail("invalidArguments"))?,
        })
    }
}
pub fn keywords(flags: &[String]) -> Value {
    let mut values = Map::new();
    for flag in flags {
        let keyword = match flag.as_str() {
            "\\Seen" => "$seen",
            "\\Answered" => "$answered",
            "\\Flagged" => "$flagged",
            "\\Draft" => "$draft",
            "\\Deleted" | "\\Recent" => continue,
            value if value.starts_with('\\') => continue,
            value => value,
        };
        values.insert(keyword.to_ascii_lowercase(), true.into());
    }
    Value::Object(values)
}
pub fn flags(keywords: &Value) -> Result<Vec<String>> {
    let map = object(keywords).map_err(|_| invalid(&["keywords"]))?;
    ensure!(map.len() <= 64, fail("tooManyKeywords"));
    let mut values = Vec::new();
    for (name, value) in map {
        ensure!(
            value == true && name == &name.to_ascii_lowercase(),
            invalid(&["keywords"])
        );
        let flag = match name.as_str() {
            "$seen" => "\\Seen",
            "$answered" => "\\Answered",
            "$flagged" => "\\Flagged",
            "$draft" => "\\Draft",
            value => value,
        };
        values.push(flag.to_string());
    }
    crate::mail::normalize_flags(&values).map_err(|_| invalid(&["keywords"]))
}

pub async fn get(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let mut options = Options::new(args, false)?;
    if !options.properties.iter().any(|property| property == "id") {
        options.properties.push("id".into());
    }
    let _permit = app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    let mut tx = snapshot(app, user.id).await?;
    let state = current(&mut tx, user.id, "Email").await?;
    let ids = if let Some(ids) = args.get("ids").filter(|value| !value.is_null()) {
        let ids = ids.as_array().ok_or_else(|| fail("invalidArguments"))?;
        ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
        ids.iter()
            .map(|value| context.resolve(value.as_str().ok_or_else(|| fail("invalidArguments"))?))
            .collect::<Result<Vec<_>>>()?
    } else {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT id FROM messages WHERE owner_id=$1 ORDER BY received_at DESC,id LIMIT $2",
        )
        .bind(user.id)
        .bind(MAX_GET as i64 + 1)
        .fetch_all(&mut *tx)
        .await?;
        ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
        ids.into_iter().map(|id| id.to_string()).collect()
    };
    let mut seen = HashSet::new();
    let mut list = Vec::new();
    let mut missing = Vec::new();
    let mut remaining = context.budget.saturating_sub(1024);
    let mut memory = context.memory.saturating_sub(1024);
    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let result = if let Ok(id) = uuid(&id) {
            stored(app, &mut tx, user.id, id, &options).await?
        } else {
            None
        };
        if let Some(value) = result {
            take_memory(&value, &mut memory)?;
            let size = encoded_size(&value, remaining)?;
            remaining -= size;
            list.push(value);
        } else {
            missing.push(id);
        }
    }
    tx.commit().await?;
    Ok(
        json!({"accountId":user.id.to_string(),"state":super::types::state(user.sync_id,"Email",state),"list":list,"notFound":missing}),
    )
}
async fn stored(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    options: &Options,
) -> Result<Option<Value>> {
    stored_held(app, tx, owner, id, options, None).await
}
async fn stored_held(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    options: &Options,
    hold: Option<super::interop::Hold>,
) -> Result<Option<Value>> {
    let email: Option<Email> = sqlx::query_as(
        "SELECT id,blob_id,thread_id,size,received_at FROM messages WHERE owner_id=$1 AND id=$2",
    )
    .bind(owner)
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(email) = email else { return Ok(None) };
    let memberships:Vec<(Uuid,Vec<String>)>=sqlx::query_as("SELECT mm.mailbox_id,mm.flags FROM mailbox_messages mm JOIN mailboxes mb ON mb.id=mm.mailbox_id WHERE mm.message_id=$1 AND mb.owner_id=$2 ORDER BY mm.mailbox_id").bind(id).bind(owner).fetch_all(&mut **tx).await?;
    if options.properties.iter().all(|property| {
        [
            "id",
            "blobId",
            "threadId",
            "mailboxIds",
            "keywords",
            "size",
            "receivedAt",
        ]
        .contains(&property.as_str())
    }) {
        return Ok(Some(select(
            &json!({"id":email.id.to_string(),"blobId":email.blob_id.to_string(),"threadId":email.thread_id.to_string(),"size":email.size,"receivedAt":mime::utc(email.received_at),"mailboxIds":memberships.iter().map(|(id,_)|(id.to_string(),true.into())).collect::<Map<String,Value>>(),"keywords":keywords(memberships.first().map(|row|row.1.as_slice()).unwrap_or_default())}),
            &options.properties,
        )));
    }
    let permit = app.cpu_permit()?;
    let raw: Vec<u8> = sqlx::query_scalar("SELECT raw FROM blobs WHERE id=$1")
        .bind(email.blob_id)
        .fetch_one(&mut **tx)
        .await?;
    let options = options.clone();
    Ok(Some(
        tokio::task::spawn_blocking(move || -> Result<Value> {
            let _permit = permit;
            let _hold = hold;
            let mut value = render(&raw, &BlobId::whole(email.blob_id), &options)?;
            value["id"] = email.id.to_string().into();
            value["threadId"] = email.thread_id.to_string().into();
            value["mailboxIds"] = Value::Object(
                memberships
                    .iter()
                    .map(|entry| (entry.0.to_string(), true.into()))
                    .collect(),
            );
            value["keywords"] = keywords(
                memberships
                    .first()
                    .map(|entry| entry.1.as_slice())
                    .unwrap_or_default(),
            );
            value["size"] = email.size.into();
            value["receivedAt"] = mime::utc(email.received_at).into();
            Ok(select(&value, &options.properties))
        })
        .await??,
    ))
}
fn render(raw: &[u8], blob: &BlobId, options: &Options) -> Result<Value> {
    let message = crate::mail::parsed(raw)?;
    let mut value = Value::Object(mime::email_headers(&message)?);
    value["blobId"] = blob.to_string().into();
    value["size"] = raw.len().into();
    value["hasAttachment"] = message.attachments().next().is_some().into();
    value["preview"] = message
        .body_preview(256)
        .map(|preview| preview.into_owned())
        .unwrap_or_default()
        .into();
    for property in &options.properties {
        match property.as_str() {
            "headers" => value[property] = mime::headers(message.headers()),
            "bodyStructure" => {
                value[property] =
                    mime::part(message.root_part(), blob, &options.body_properties, 0)?
            }
            "bodyValues" => {
                value[property] = mime::body_values(
                    &message,
                    options.all,
                    options.text,
                    options.html,
                    options.maximum,
                )
            }
            "textBody" | "htmlBody" | "attachments" => {
                let parts: Vec<_> = message
                    .root()
                    .parts()
                    .filter(|part| match property.as_str() {
                        "textBody" => part.in_text_body(),
                        "htmlBody" => part.in_html_body(),
                        _ => part.is_attachment(),
                    })
                    .map(|part| mime::part(part, blob, &options.body_properties, 0))
                    .collect::<Result<Vec<_>>>()?;
                value[property] = Value::Array(parts);
            }
            name if name.starts_with("header:") => {
                value[property] = mime::HeaderProperty::parse(property)?.get(message.headers())
            }
            _ => {}
        }
    }
    Ok(value)
}
pub async fn parse(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let options = Options::new(args, true)?;
    let ids = args
        .get("blobIds")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("invalidArguments"))?;
    ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
    let _permit = app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    let mut parsed = Map::new();
    let mut missing = Vec::new();
    let mut bad = Vec::new();
    let mut budget = context.budget.saturating_sub(1024);
    let mut memory = context.memory.saturating_sub(1024);
    for id in ids {
        let id = context.resolve(id.as_str().ok_or_else(|| fail("invalidArguments"))?)?;
        let raw = match mime::load_blob(app, user.id, &id).await {
            Ok(bytes) => bytes,
            Err(error)
                if matches!(error.downcast_ref::<CoreError>(), Some(CoreError::NotFound)) =>
            {
                missing.push(id);
                continue;
            }
            Err(error) => return Err(error),
        };
        let parent = BlobId::parse(&id)?;
        let opts = options.clone();
        let permit = app.cpu_permit()?;
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            render(&raw, &parent, &opts)
        })
        .await?;
        match result {
            Ok(mut value) => {
                for property in ["id", "threadId", "mailboxIds", "keywords", "receivedAt"] {
                    value[property] = Value::Null;
                }
                let value = select(&value, &options.properties);
                take_memory(&value, &mut memory)?;
                let size = encoded_size(&value, budget)?;
                budget -= size;
                parsed.insert(id, value);
            }
            Err(_) => bad.push(id),
        }
    }
    Ok(
        json!({"accountId":user.id.to_string(),"parsed":parsed,"notParsable":bad,"notFound":missing}),
    )
}

pub(super) async fn projection(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    args: &Value,
) -> Result<Option<Value>> {
    stored(app, tx, owner, id, &Options::new(args, false)?).await
}
pub(super) async fn projection_held(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    args: &Value,
    hold: Option<super::interop::Hold>,
) -> Result<Option<Value>> {
    stored_held(app, tx, owner, id, &Options::new(args, false)?, hold).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn jmap_keywords_share_imap_system_flags_and_keep_deleted_per_mailbox() {
        let stored_flags =
            flags(&json!({"$seen":true,"$flagged":true,"project/one":true})).unwrap();
        assert!(stored_flags.contains(&"\\Seen".into()));
        assert_eq!(
            keywords(&stored_flags),
            json!({"$seen":true,"$flagged":true,"project/one":true})
        );
        assert!(flags(&json!({"$Seen":true})).is_err());
        assert_eq!(keywords(&["\\Deleted".into()]), json!({}));
    }
}
