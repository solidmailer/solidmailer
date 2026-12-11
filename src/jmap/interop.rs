//! Shared composition and MIME projection for the Exchange adapters.
//! The caller owns the transaction and account lock; never open a nested pool connection.
use super::{Context, compose, email_store, emails};
use crate::{core::App, model::User};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

fn context(app: &App) -> Context {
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
pub(crate) async fn compose(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    value: &Value,
) -> Result<Vec<u8>> {
    compose::message(app, tx, user, value, &context(app)).await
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
