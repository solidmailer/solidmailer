//! Attached MIME messages retain only a root view, immutable MIME version and
//! bounded parser index in session handles. All MIME work owns CPU admission.
use super::{
    attachments::{self, Source},
    identifiers, messages,
    properties::Properties,
    rop::Failure,
    wire::Writer,
};
use crate::{
    core::{self, App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use mail_parser::PartKind;

pub(super) async fn open(
    app: &App,
    user: &User,
    source: Source,
    number: u32,
) -> Result<(Source, messages::Message)> {
    let (source, mut item) = attachments::load(app, user, source)
        .await?
        .run(move |raw, root| {
            let parsed = crate::mail::parsed(raw)?;
            let part = attachments::part(attachments::message(&parsed, source)?, number)?;
            let PartKind::Message(nested) = part.kind() else {
                return Err(CoreError::NotFound.into());
            };
            let source = Source {
                message: nested.id(),
                ..source
            };
            Ok((source, root.embedded(nested, 0)?))
        })
        .await?;
    // Serialize resource admission with account writes, then recheck the root
    // after parsing. No connection is retained during the preceding MIME work.
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    messages::check(
        &mut tx,
        user.id,
        source.folder,
        source.mid,
        Some(source.blob),
    )
    .await?;
    let root = identifiers::counter(source.mid)?;
    let existing: Option<i64> = sqlx::query_scalar("SELECT mapi_id FROM mapi_embedded_messages WHERE owner_id=$1 AND root_mid=$2 AND blob_id=$3 AND message_index=$4")
        .bind(user.id).bind(root).bind(source.blob).bind(source.message as i32).fetch_optional(&mut *tx).await?;
    item.counter = if let Some(id) = existing {
        id
    } else {
        sqlx::query_scalar("INSERT INTO mapi_embedded_messages(owner_id,root_mid,blob_id,message_index) VALUES($1,$2,$3,$4) RETURNING mapi_id")
            .bind(user.id).bind(root).bind(source.blob).bind(source.message as i32).fetch_one(&mut *tx).await?
    };
    if !item.is_conflict_version() {
        item.change_number = item.counter;
    }
    tx.commit().await?;
    Ok((source, item))
}
pub(super) async fn properties(
    app: &App,
    user: &User,
    source: Source,
    mid: u64,
    writable: bool,
) -> Result<Properties> {
    let identity = user.into();
    attachments::load(app, user, source)
        .await?
        .run(move |raw, root| {
            let parsed = crate::mail::parsed(raw)?;
            root.embedded(
                attachments::message(&parsed, source)?,
                identifiers::counter(mid)?,
            )?
            .embedded_properties(identity, writable)
        })
        .await
}
pub(super) async fn recipients(
    app: &App,
    user: &User,
    source: Source,
    mid: u64,
    start: u32,
    codepage: u32,
    maximum: usize,
) -> Result<(u8, Vec<u8>)> {
    attachments::load(app, user, source)
        .await?
        .run(move |raw, root| {
            let parsed = crate::mail::parsed(raw)?;
            let item = root.embedded(
                attachments::message(&parsed, source)?,
                identifiers::counter(mid)?,
            )?;
            let mut rows = Writer::new(maximum.saturating_sub(1));
            let count = item.recipient_rows(start as usize, true, codepage, &mut rows)?;
            ensure!(
                count > 0 || start as usize >= item.recipients()?.len(),
                Failure(0x47d)
            );
            Ok((count, rows.finish()))
        })
        .await
}
pub(super) async fn reload(
    app: &App,
    user: &User,
    source: Source,
    mid: u64,
    codepage: u32,
    out: &mut Writer,
) -> Result<Vec<u32>> {
    let maximum = out.remaining();
    let (columns, bytes) = attachments::load(app, user, source)
        .await?
        .run(move |raw, root| {
            let parsed = crate::mail::parsed(raw)?;
            let item = root.embedded(
                attachments::message(&parsed, source)?,
                identifiers::counter(mid)?,
            )?;
            let mut writer = Writer::new(maximum);
            let columns = item.opening(codepage, &mut writer)?;
            Ok((columns, writer.finish()))
        })
        .await?;
    out.raw(&bytes)?;
    Ok(columns)
}
