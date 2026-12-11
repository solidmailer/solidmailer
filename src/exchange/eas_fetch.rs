use super::{
    eas_sync,
    eas_tags::{air, base},
    ids::{Id, Kind},
    wbxml::{Node, Tag, Writer},
};
use crate::{
    core::{self, App, CoreError},
    jmap,
    model::User,
};
use anyhow::{Result, ensure};
use axum::body::Bytes;
use base64::{Engine, engine::general_purpose::STANDARD};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

const ROOT: Tag = Tag(20, 5);
const FETCH: Tag = Tag(20, 6);
const STORE: Tag = Tag(20, 7);
const OPTIONS: Tag = Tag(20, 8);
const RANGE: Tag = Tag(20, 9);
const TOTAL: Tag = Tag(20, 10);
const PROPERTIES: Tag = Tag(20, 11);
const DATA: Tag = Tag(20, 12);
const STATUS: Tag = Tag(20, 13);
const RESPONSE: Tag = Tag(20, 14);
pub(super) async fn execute(app: &App, user: &User, node: &Node) -> Result<Bytes> {
    ensure!(
        node.tag == ROOT,
        core::invalid("unexpected ActiveSync root")
    );
    let requests = node.children().collect::<Vec<_>>();
    ensure!(
        !requests.is_empty() && requests.len() <= 32,
        core::invalid("ActiveSync fetch limit exceeded")
    );
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await?;
    let mut out = Writer::new(
        (app.config.max_message_bytes.div_ceil(3) * 4 + 1024 * 1024).min(96 * 1024 * 1024),
    );
    out.start(ROOT)?;
    out.number(STATUS, 1)?;
    out.start(RESPONSE)?;
    for request in requests {
        ensure!(
            request.tag == FETCH,
            core::invalid("unsupported ActiveSync item operation")
        );
        let checkpoint = out.checkpoint();
        if let Err(error) = fetch(app, &mut tx, user.id, request, &mut out).await {
            out.rewind(checkpoint);
            out.start(FETCH)?;
            out.number(
                STATUS,
                if matches!(core::classify_error(&error), Some(CoreError::Forbidden)) {
                    5
                } else if core::is_quota(&error) {
                    11
                } else {
                    6
                },
            )?;
            out.end()?;
        }
    }
    out.end()?;
    out.end()?;
    let bytes = out.finish()?;
    tx.commit().await?;
    Ok(bytes)
}
async fn fetch(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    node: &Node,
    out: &mut Writer,
) -> Result<()> {
    ensure!(
        node.required(STORE)?.text()? == "Mailbox",
        core::invalid("unsupported ActiveSync store")
    );
    out.start(FETCH)?;
    out.number(STATUS, 1)?;
    if let Some(reference) = node.child(base::FILE) {
        let reference = reference.text()?;
        let data = attachment(app, tx, owner, &reference).await?;
        let range = node
            .child(OPTIONS)
            .and_then(|options| options.child(RANGE))
            .map(Node::text)
            .transpose()?;
        let (start, end) = if let Some(range) = range.as_deref() {
            let (start, end) = range
                .split_once('-')
                .ok_or_else(|| core::invalid("invalid attachment byte range"))?;
            ensure!(
                start.len() <= 10 && end.len() <= 10,
                core::invalid("invalid attachment byte range")
            );
            let start: usize = start.parse()?;
            let end: usize = end.parse()?;
            ensure!(
                start <= end && start < data.len(),
                core::invalid("invalid attachment byte range")
            );
            (start, end.saturating_add(1).min(data.len()))
        } else {
            (0, data.len())
        };
        out.text(base::FILE, &reference)?;
        out.start(PROPERTIES)?;
        out.text(Tag(17, 0x17), "application/octet-stream")?;
        if range.is_some() {
            out.text(RANGE, &format!("{start}-{}", end - 1))?;
            out.number(TOTAL, data.len())?;
        }
        out.text(DATA, &STANDARD.encode(&data[start..end]))?;
        out.end()?;
    } else {
        let collection = node.required(air::COLLECTION_ID)?.text()?;
        let value = node.required(air::SERVER_ID)?.text()?;
        let folder = eas_sync::resolve(tx, owner, &collection).await?;
        ensure!(folder.id.kind == Kind::Folder, CoreError::NotFound);
        let id = Id::parse(owner, &value)?;
        ensure!(id.kind == Kind::Message, CoreError::NotFound);
        let source = id.source(tx, owner).await?;
        let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=$1 AND m.id=$2 AND mm.mailbox_id=$3)").bind(owner).bind(source).bind(folder.source).fetch_one(&mut **tx).await?;
        ensure!(exists, CoreError::NotFound);
        out.text(air::COLLECTION_ID, &collection)?;
        out.text(air::SERVER_ID, &value)?;
        out.start(PROPERTIES)?;
        eas_sync::render(app, tx, owner, source, node.child(OPTIONS), out).await?;
        out.end()?;
    }
    out.end()
}
async fn attachment(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    reference: &str,
) -> Result<Vec<u8>> {
    ensure!(reference.len() <= 1024, CoreError::NotFound);
    let bytes = STANDARD
        .decode(reference)
        .map_err(|_| CoreError::NotFound)?;
    ensure!(STANDARD.encode(&bytes) == reference, CoreError::NotFound);
    let text = std::str::from_utf8(&bytes).map_err(|_| CoreError::NotFound)?;
    let (item, blob) = text
        .strip_prefix("SMA1:")
        .and_then(|value| value.split_once(':'))
        .ok_or(CoreError::NotFound)?;
    let id = Id::parse(owner, item)?;
    ensure!(id.kind == Kind::Message, CoreError::NotFound);
    let source = id.source(tx, owner).await?;
    let blob_id = jmap::types::BlobId::parse(blob).map_err(|_| CoreError::NotFound)?;
    ensure!(!blob_id.path.is_empty(), CoreError::NotFound);
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND id=$2 AND blob_id=$3)",
    )
    .bind(owner)
    .bind(source)
    .bind(blob_id.root)
    .fetch_one(&mut **tx)
    .await?;
    ensure!(valid, CoreError::NotFound);
    jmap::interop::attachment(app, tx, owner, blob).await
}
