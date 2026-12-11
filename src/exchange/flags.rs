//! Follow-up metadata shared by Exchange clients; native keywords hold status.
use super::{
    ids::{Id, Kind},
    soap::{self, Out, T},
    wbxml::{Node, Tag, Writer},
};
use crate::{core, xml};
use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Transaction};
use std::collections::HashSet;
use uuid::Uuid;

const FIELDS: &[(&str, Tag)] = &[
    ("type", Tag(2, 0x3d)),
    ("complete", Tag(2, 0x3e)),
    ("completedDate", Tag(9, 0x0b)),
    ("due", Tag(9, 0x0c)),
    ("utcDue", Tag(9, 0x0d)),
    ("reminder", Tag(9, 0x1b)),
    ("reminderTime", Tag(9, 0x1c)),
    ("start", Tag(9, 0x1e)),
    ("utcStart", Tag(9, 0x1f)),
    ("subject", Tag(9, 0x20)),
    ("ordinal", Tag(9, 0x22)),
    ("subOrdinal", Tag(9, 0x23)),
];
async fn load(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
) -> Result<Map<String, Value>> {
    let value: Option<Value> = sqlx::query_scalar("SELECT properties->'followUp' FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted AND properties ? 'followUp'")
        .bind(owner).bind(source).fetch_optional(&mut **tx).await?;
    Ok(value
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default())
}
async fn save(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    fields: Map<String, Value>,
) -> Result<()> {
    if load(tx, owner, source).await? == fields {
        return Ok(());
    }
    let id = Id::for_source(tx, owner, Kind::Message, source).await?;
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,properties,change_seq) SELECT $1,'message',m.id,$3,jsonb_build_object('followUp',$4::jsonb),m.change_seq FROM messages m WHERE m.owner_id=$1 AND m.id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=jsonb_set(exchange_objects.properties,'{followUp}',EXCLUDED.properties->'followUp'),modified_at=now()")
        .bind(owner).bind(source).bind(id.public).bind(json!(fields)).execute(&mut **tx).await?;
    // Dates/reminders may change while native keyword status stays identical.
    // Give that metadata its own change key and notify every owned folder view.
    let seq = core::change(tx, owner, "Email", &source.to_string(), "updated").await?;
    sqlx::query("UPDATE mailbox_messages SET modseq=$1 WHERE owner_id=$2 AND message_id=$3")
        .bind(seq)
        .bind(owner)
        .bind(source)
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,is_read) SELECT $1,mailbox_id,'message',message_id,$3,'updated','\\Seen'=ANY(flags) FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2")
        .bind(owner).bind(source).bind(id.public).execute(&mut **tx).await?;
    Ok(())
}
fn validate(name: &str, value: &str) -> Result<()> {
    let text = matches!(name, "type" | "subject" | "subOrdinal");
    ensure!(
        value.len() <= if text { 1024 } else { 64 },
        core::invalid("follow-up property is too large")
    );
    if name == "reminder" {
        ensure!(
            matches!(value, "0" | "1"),
            core::invalid("invalid follow-up reminder")
        );
    } else if !text {
        chrono::DateTime::parse_from_rfc3339(value)
            .map_err(|_| core::invalid("invalid follow-up date"))?;
    }
    Ok(())
}
pub(super) async fn from_eas(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    node: &Node,
    previous: u8,
) -> Result<u8> {
    let mut fields = load(tx, owner, source).await?;
    let mut status = previous;
    if node.content.is_empty() {
        status = 0;
    }
    let mut seen = HashSet::new();
    for child in node.children() {
        ensure!(
            seen.insert((child.tag.0, child.tag.1)),
            core::invalid("duplicate follow-up property")
        );
        if child.tag == Tag(2, 0x3b) {
            let value = child.number()?;
            ensure!(value <= 2, core::invalid("invalid ActiveSync flag"));
            status = value as u8;
        } else {
            let name = FIELDS
                .iter()
                .find(|field| field.1 == child.tag)
                .map(|field| field.0)
                .ok_or_else(|| core::invalid("unsupported follow-up property"))?;
            let value = child.text()?;
            validate(name, &value)?;
            fields.insert(name.into(), value.into_owned().into());
        }
    }
    if status == 0 {
        fields.clear();
    }
    if status == 2 {
        ensure!(
            fields.contains_key("type")
                && ((["start", "utcStart", "due", "utcDue"]
                    .iter()
                    .all(|key| fields.contains_key(*key)))
                    || (fields.contains_key("complete") && fields.contains_key("completedDate"))),
            core::invalid("an active follow-up requires its type and dates")
        );
    }
    if status == 1 {
        ensure!(
            fields.contains_key("complete") && fields.contains_key("completedDate"),
            core::invalid("a completed follow-up requires completion dates")
        );
    }
    save(tx, owner, source, fields).await?;
    Ok(status)
}
pub(super) async fn eas(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    status: u8,
    out: &mut Writer,
) -> Result<()> {
    out.start(Tag(2, 0x3a))?;
    if status != 0 {
        out.number(Tag(2, 0x3b), status)?;
        let fields = load(tx, owner, source).await?;
        for (name, tag) in FIELDS {
            if let Some(value) = fields.get(*name).and_then(Value::as_str) {
                out.text(*tag, value)?;
            } else if *name == "type" && status == 2 {
                out.text(*tag, "Flag for follow up")?;
            }
        }
    }
    out.end()
}
pub(super) async fn from_ews(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    node: Option<&xml::Node>,
) -> Result<()> {
    let mut fields = Map::new();
    if let Some(node) = node {
        let mut seen = HashSet::new();
        for child in node.children() {
            ensure!(
                child.namespace == T && seen.insert(child.name.as_str()),
                soap::fail("ErrorInvalidPropertySet")
            );
            if child.name == "FlagStatus" {
                continue;
            }
            let keys = match child.name.as_str() {
                "StartDate" => ["start", "utcStart"],
                "DueDate" => ["due", "utcDue"],
                "CompleteDate" => ["complete", "completedDate"],
                _ => return Err(soap::fail("ErrorInvalidPropertySet")),
            };
            let value = child.text();
            validate(keys[0], &value).map_err(|_| soap::fail("ErrorInvalidPropertySet"))?;
            for key in keys {
                fields.insert(key.into(), value.clone().into());
            }
        }
        if node
            .child(T, "FlagStatus")
            .is_some_and(|node| node.text() != "NotFlagged")
        {
            fields.insert("type".into(), "Flag for follow up".into());
        } else {
            fields.clear();
        }
    }
    save(tx, owner, source, fields).await
}
pub(super) async fn ews(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    out: &mut Out,
) -> Result<()> {
    let fields = load(tx, owner, source).await?;
    for (name, key) in [
        ("StartDate", "utcStart"),
        ("DueDate", "utcDue"),
        ("CompleteDate", "complete"),
    ] {
        if let Some(value) = fields.get(key).and_then(Value::as_str) {
            out.element(&format!("t:{name}"), value)?;
        }
    }
    Ok(())
}
