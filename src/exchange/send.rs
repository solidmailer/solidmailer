//! Delivery admission is shared with SMTP/JMAP, including lock order and DKIM.
use super::{folders, ids::Kind, items, soap::fail};
use crate::{
    core::{self, App},
    delivery_store, mail,
    model::User,
    xml::Node,
};
use anyhow::{Result, ensure};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

pub(super) struct Prepared {
    pub raw: Vec<u8>,
    pub senders: Vec<String>,
    pub recipients: Vec<String>,
}
#[derive(Debug, thiserror::Error)]
#[error("message recipient count violates sending policy")]
pub(super) struct RecipientCount(pub usize);
pub(super) struct Signed {
    pub raw: Vec<u8>,
    pub metadata: mail::Metadata,
}
pub(super) async fn prepare(
    app: &App,
    raw: Vec<u8>,
    hold: Option<crate::jmap::interop::Hold>,
) -> Result<Prepared> {
    let permit = app.cpu_permit()?;
    tokio::task::spawn_blocking(move || -> Result<_> {
        let _permit = permit;
        let _hold = hold;
        let senders = mail::sender_addresses(&raw).map_err(|_| fail("ErrorInvalidFrom"))?;
        let parsed = mail::parsed(&raw).map_err(|_| fail("ErrorInvalidMimeContent"))?;
        let mut recipients = BTreeSet::new();
        for list in [parsed.to(), parsed.cc(), parsed.bcc()]
            .into_iter()
            .flatten()
        {
            for address in list.mailboxes() {
                let email = address
                    .address()
                    .ok_or_else(|| fail("ErrorInvalidRecipients"))?;
                recipients.insert(crate::config::transport_email(email).map_err(core::invalid)?);
            }
        }
        if recipients.is_empty() || recipients.len() > 100 {
            return Err(fail("ErrorInvalidRecipients").context(RecipientCount(recipients.len())));
        }
        Ok(Prepared {
            raw,
            senders,
            recipients: recipients.into_iter().collect(),
        })
    })
    .await?
}
pub(super) async fn route(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    prepared: &Prepared,
) -> Result<delivery_store::Plan> {
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .execute(&mut **tx)
        .await?;
    for address in &prepared.senders {
        let permitted = delivery_store::allowed_sender(tx, user.id, address).await?;
        ensure!(permitted, fail("ErrorSendAsDenied"));
    }
    let plan =
        delivery_store::resolve(tx, &prepared.recipients, true, &prepared.senders[0]).await?;
    delivery_store::lock(tx, &[&plan], Some(user.id)).await?;
    Ok(plan)
}
pub(super) async fn sign(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    prepared: &Prepared,
    hold: Option<crate::jmap::interop::Hold>,
) -> Result<Signed> {
    let raw = app
        .sign_message_tx_held(
            tx,
            &prepared.senders[0],
            mail::without_bcc(&prepared.raw),
            hold.clone(),
        )
        .await?;
    ensure!(
        raw.len() <= app.config.max_message_bytes,
        core::CoreError::Quota
    );
    let permit = app.cpu_permit()?;
    tokio::task::spawn_blocking(move || -> Result<_> {
        let _permit = permit;
        let _hold = hold;
        let metadata = mail::metadata(&raw).map_err(|_| fail("ErrorInvalidMimeContent"))?;
        Ok(Signed { raw, metadata })
    })
    .await?
}
pub(super) async fn message(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    raw: Vec<u8>,
    existing: Option<&Node>,
    save: Option<Option<&Node>>,
) -> Result<Vec<(Uuid, i64)>> {
    let prepared = prepare(app, raw, None).await?;
    let plan = route(tx, user, &prepared).await?;
    let original = if let Some(node) = existing {
        let (_, source) = items::source(tx, user.id, node).await?;
        items::check(tx, user.id, source, node, false).await?;
        let draft:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2 AND '\\Draft'=ANY(flags))").bind(user.id).bind(source).fetch_one(&mut **tx).await?;
        ensure!(draft, fail("ErrorInvalidItemForOperationSendItem"));
        let current:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(user.id).bind(source).fetch_one(&mut **tx).await?;
        ensure!(current == prepared.raw, fail("ErrorIrresolvableConflict"));
        Some(source)
    } else {
        None
    };
    let destination = if let Some(save) = save {
        let folder = if let Some(node) = save {
            folders::resolve(tx, user.id, node).await?
        } else {
            folders::list(tx, user.id)
                .await?
                .into_iter()
                .find(|folder| folder.role.as_deref() == Some("sent"))
                .ok_or_else(|| fail("ErrorFolderNotFound"))?
        };
        ensure!(
            folder.id.kind == Kind::Folder,
            fail("ErrorInvalidFolderType")
        );
        Some(folder.source)
    } else {
        None
    };
    let Signed { raw, metadata } = sign(app, tx, &prepared, None).await?;
    let mut outcome = delivery_store::persist(
        app,
        tx,
        &plan,
        &prepared.senders[0],
        &raw,
        &metadata,
        Some(user.id),
        false,
        None,
    )
    .await?;
    if let Some(mailbox) = destination {
        let blob = core::store_blob(tx, &raw).await?;
        let (_, _, seq) = core::append_tx(
            tx,
            user.id,
            mailbox,
            blob,
            &metadata,
            raw.len() as i64,
            &["\\Seen".into()],
            None,
        )
        .await?;
        outcome.notices.push((user.id, seq));
    }
    if let Some(original) = original {
        crate::jmap::interop::remove(tx, user.id, original).await?;
        sqlx::query("UPDATE exchange_objects SET deleted=true WHERE owner_id=$1 AND kind='message' AND source_id=$2").bind(user.id).bind(original).execute(&mut **tx).await?;
    }
    Ok(outcome.notices)
}
