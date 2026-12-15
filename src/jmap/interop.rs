//! Shared composition and MIME projection for the Exchange adapters.
//! The caller owns the transaction and account lock; never open a nested pool connection.
use super::{Context, compose, email_store, emails};
use crate::{
    core::{self, App},
    model::User,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;
/// A caller-owned allocation reservation follows every blocking MIME worker.
pub(crate) type Hold = std::sync::Arc<dyn Send + Sync>;
pub(crate) fn mime_part(part: mail_parser::MessagePart<'_>, root: Uuid) -> Result<Value> {
    let properties = [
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
        "subParts",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    super::mime::part(part, &super::types::BlobId::whole(root), &properties, 0)
}

pub(super) fn context(app: &App) -> Context {
    Context {
        created: Map::new(),
        responses: Vec::new(),
        budget: app.memory_capacity / 4,
        memory: app.memory_capacity / 4,
        projection: 0,
        mail: true,
        submission: true,
        pending_email: None,
    }
}
pub(crate) fn flags(value: &Value) -> Result<Vec<String>> {
    emails::flags(value)
}
pub(crate) async fn compose(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    value: &Value,
) -> Result<Vec<u8>> {
    compose::message(app, tx, user, value, &context(app)).await
}
pub(crate) async fn compose_held(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    value: &Value,
    hold: Hold,
) -> Result<Vec<u8>> {
    compose::message_held(app, tx, user, value, &context(app), Some(hold)).await
}
pub(crate) async fn compose_with_blobs(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    value: &Value,
    blobs: std::collections::BTreeMap<String, Vec<u8>>,
    hold: Hold,
) -> Result<Vec<u8>> {
    compose::message_with_blobs(app, tx, user, value, &context(app), Some(hold), blobs).await
}
pub(crate) async fn project_held(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    args: &Value,
    hold: Hold,
) -> Result<Option<Value>> {
    emails::projection_held(app, tx, owner, id, args, Some(hold)).await
}
pub(crate) async fn insert_held(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    raw: Vec<u8>,
    boxes: &BTreeSet<Uuid>,
    flags: &[String],
    received: Option<DateTime<Utc>>,
    hold: Hold,
) -> Result<Uuid> {
    let value = email_store::insert_held(
        app,
        tx,
        owner,
        raw,
        boxes,
        flags,
        received,
        app.config.max_message_bytes,
        Some(hold),
    )
    .await?;
    Ok(Uuid::parse_str(
        value["id"].as_str().expect("inserted Email has an id"),
    )?)
}
pub(crate) async fn project(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    args: &Value,
) -> Result<Option<Value>> {
    emails::projection(app, tx, owner, id, args).await
}
pub(crate) async fn insert(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    raw: Vec<u8>,
    boxes: &BTreeSet<Uuid>,
    flags: &[String],
    received: Option<DateTime<Utc>>,
) -> Result<Uuid> {
    let value = email_store::insert(
        app,
        tx,
        owner,
        raw,
        boxes,
        flags,
        received,
        app.config.max_message_bytes,
    )
    .await?;
    Ok(Uuid::parse_str(
        value["id"].as_str().expect("inserted Email has an id"),
    )?)
}
/// Replace immutable MIME while keeping every native MAPI view and the EWS
/// public identity. Caller owns the transaction and account fence.
pub(crate) async fn replace(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    raw: Vec<u8>,
    boxes: &BTreeSet<Uuid>,
    flags: &[String],
    received: Option<DateTime<Utc>>,
) -> Result<Uuid> {
    replace_held(app, tx, owner, source, raw, boxes, flags, received, None).await
}
pub(crate) async fn replace_held(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    raw: Vec<u8>,
    boxes: &BTreeSet<Uuid>,
    flags: &[String],
    received: Option<DateTime<Utc>>,
    hold: Option<Hold>,
) -> Result<Uuid> {
    let instances: Vec<(Uuid, i64, i64, bool)> = sqlx::query_as(
        r"SELECT mailbox_id,mapi_id,mapi_read_number,'\Seen'=ANY(flags) FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2",
    )
    .bind(owner)
    .bind(source)
    .fetch_all(&mut **tx)
    .await?;
    let thread: Uuid =
        sqlx::query_scalar("SELECT thread_id FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(owner)
            .bind(source)
            .fetch_one(&mut **tx)
            .await?;
    let mapping: Option<(Uuid,Value)> = sqlx::query_as("SELECT public_id,properties FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted")
        .bind(owner).bind(source).fetch_optional(&mut **tx).await?;
    let (public, properties) = mapping.unwrap_or((source, serde_json::json!({})));
    let notification_start: i64 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT current_seq FROM exchange_event_states WHERE owner_id=$1),0)",
    )
    .bind(owner)
    .fetch_one(&mut **tx)
    .await?;
    remove(tx, owner, source).await?;
    let saved = if let Some(hold) = hold {
        insert_held(app, tx, owner, raw, boxes, flags, received, hold).await?
    } else {
        insert(app, tx, owner, raw, boxes, flags, received).await?
    };
    for (mailbox, instance, read_number, seen) in &instances {
        sqlx::query(r"UPDATE mailbox_messages SET mapi_id=$1,mapi_read_number=CASE WHEN ('\Seen'=ANY(flags))=$6 THEN $5 ELSE mapi_read_number END WHERE owner_id=$2 AND mailbox_id=$3 AND message_id=$4")
            .bind(instance).bind(owner).bind(mailbox).bind(saved).bind(read_number).bind(seen).execute(&mut **tx).await?;
    }
    // Immutable MIME replacement retains the logical MAPI object. Rewrite
    // only this transaction's fresh journal records, after final IDs are known;
    // existing EWS creation/deletion history keeps its original semantics.
    let retained = instances
        .iter()
        .filter(|(mailbox, _, _, _)| boxes.contains(mailbox))
        .map(|(mailbox, _, _, _)| *mailbox)
        .collect::<Vec<_>>();
    sqlx::query("UPDATE exchange_events e SET mapi_mid=mm.mapi_id,mapi_operation=CASE WHEN mm.mailbox_id=ANY($4::uuid[]) THEN 'updated' ELSE 'created' END FROM mailbox_messages mm WHERE e.owner_id=$1 AND e.source_id=$2 AND e.kind='message' AND e.operation='created' AND e.seq>$3 AND mm.owner_id=e.owner_id AND mm.message_id=e.source_id AND mm.mailbox_id=e.collection_id")
        .bind(owner).bind(saved).bind(notification_start).bind(&retained).execute(&mut **tx).await?;
    sqlx::query("UPDATE exchange_events SET mapi_folder=NULL WHERE owner_id=$1 AND source_id=$2 AND kind='message' AND operation='destroyed' AND seq>$3 AND collection_id=ANY($4::uuid[])")
        .bind(owner).bind(source).bind(notification_start).bind(&retained).execute(&mut **tx).await?;
    let generated: Uuid =
        sqlx::query_scalar("SELECT thread_id FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(owner)
            .bind(saved)
            .fetch_one(&mut **tx)
            .await?;
    sqlx::query("UPDATE messages SET thread_id=$1 WHERE owner_id=$2 AND id=$3")
        .bind(thread)
        .bind(owner)
        .bind(saved)
        .execute(&mut **tx)
        .await?;
    core::thread_changed(tx, owner, thread).await?;
    if generated != thread {
        core::thread_changed(tx, owner, generated).await?;
    }
    let seq: i64 =
        sqlx::query_scalar("SELECT change_seq FROM messages WHERE id=$1 AND owner_id=$2")
            .bind(saved)
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?;
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) VALUES($1,'message',$2,$3,$4,$5) ON CONFLICT(owner_id,kind,public_id) DO UPDATE SET source_id=EXCLUDED.source_id,deleted=false,change_seq=EXCLUDED.change_seq,properties=EXCLUDED.properties,modified_at=now()")
            .bind(owner).bind(saved).bind(public).bind(seq).bind(properties).execute(&mut **tx).await?;
    sqlx::query("UPDATE exchange_events SET public_id=$1 WHERE owner_id=$2 AND kind='message' AND source_id=$3")
            .bind(public).bind(owner).bind(saved).execute(&mut **tx).await?;
    Ok(saved)
}
pub(crate) async fn remove(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
) -> Result<()> {
    email_store::destroy(tx, owner, id).await
}
pub(crate) async fn labels(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    changes: &Value,
) -> Result<()> {
    email_store::update(app, tx, owner, id, changes, &context(app)).await
}
pub(crate) async fn attachment(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    blob: &str,
) -> Result<Vec<u8>> {
    super::mime::load_blob_tx(app, tx, owner, blob).await
}
