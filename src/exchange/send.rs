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

pub(super) async fn message(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    raw: Vec<u8>,
    existing: Option<&Node>,
    save: Option<Option<&Node>>,
) -> Result<Vec<(Uuid, i64)>> {
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .execute(&mut **tx)
        .await?;
    let permit = app.cpu_permit()?;
    let (raw, senders, recipients) = tokio::task::spawn_blocking(move || -> Result<_> {
        let _permit = permit;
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
        ensure!(
            !recipients.is_empty() && recipients.len() <= 100,
            fail("ErrorInvalidRecipients")
        );
        Ok((raw, senders, recipients.into_iter().collect::<Vec<_>>()))
    })
    .await??;
    for address in &senders {
        let permitted:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN domains d ON d.name=split_part($2,'@',2) WHERE u.id=$1 AND u.active AND d.active AND (u.email=lower($2) OR EXISTS(SELECT 1 FROM aliases a WHERE a.owner_id=u.id AND a.address=lower($2))))").bind(user.id).bind(address).fetch_one(&mut **tx).await?;
        ensure!(permitted, fail("ErrorSendAsDenied"));
    }
    let plan = delivery_store::resolve(tx, &recipients, true).await?;
    delivery_store::lock(tx, &[&plan], Some(user.id)).await?;
    let original = if let Some(node) = existing {
        let (_, source) = items::source(tx, user.id, node).await?;
        items::check(tx, user.id, source, node, false).await?;
        let draft:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2 AND '\\Draft'=ANY(flags))").bind(user.id).bind(source).fetch_one(&mut **tx).await?;
        ensure!(draft, fail("ErrorInvalidItemForOperationSendItem"));
        let current:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(user.id).bind(source).fetch_one(&mut **tx).await?;
        ensure!(current == raw, fail("ErrorIrresolvableConflict"));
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
    let raw = app
        .sign_message_tx(tx, &senders[0], mail::without_bcc(&raw))
        .await?;
    let permit = app.cpu_permit()?;
    let (raw, metadata) = tokio::task::spawn_blocking(move || -> Result<_> {
        let _permit = permit;
        let metadata = mail::metadata(&raw).map_err(|_| fail("ErrorInvalidMimeContent"))?;
        Ok((raw, metadata))
    })
    .await??;
    let mut outcome = delivery_store::persist(
        tx,
        &plan,
        &senders[0],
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
