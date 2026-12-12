//! Read status is shared with the native store, without creating a content
//! version or keeping a transaction open across another pool acquisition.
use super::{identifiers, messages, rop::Failure};
use crate::{
    core::{self, App, CoreError},
    model::User,
};
use anyhow::Result;
use sqlx::{Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

fn value(flags: u8) -> Result<Option<bool>> {
    // Reserved bits are ignored. No disposition notification is pending in the
    // native store, so notification-only requests have no read-state effect.
    Ok(match flags & !0x0a {
        0 | 1 => Some(true),
        5 => Some(false),
        0x10 | 0x20 | 0x40 | 0x60 => None,
        _ => return Err(Failure(0x80070057).into()),
    })
}
pub(super) async fn set(
    app: &App,
    user: &User,
    folder: u64,
    ids: &[u64],
    flags: u8,
) -> Result<bool> {
    let read = value(flags)?;
    let mut keys = BTreeSet::new();
    let mut partial = false;
    for id in ids {
        match identifiers::counter(*id) {
            Ok(id) => {
                keys.insert(id);
            }
            Err(_) => partial = true,
        }
    }
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    let mailbox = messages::mailbox(&mut tx, user.id, folder)
        .await?
        .ok_or(CoreError::NotFound)?;
    let keys = keys.into_iter().collect::<Vec<_>>();
    let found: Vec<(Uuid, bool)> = sqlx::query_as("SELECT message_id,'\\Seen'=ANY(flags) FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND mapi_id=ANY($3)")
        .bind(user.id).bind(mailbox).bind(&keys).fetch_all(&mut *tx).await?;
    partial |= found.len() != keys.len();
    let changed = found
        .into_iter()
        .filter(|(_, seen)| read.is_some_and(|read| read != *seen))
        .map(|(id, _)| id)
        .collect::<Vec<_>>();
    if changed.is_empty() {
        tx.commit().await?;
        return Ok(partial);
    }
    let read = read.expect("a changed read state has a value");
    apply(&mut tx, user.id, &changed, read).await?;
    let seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE(max(current_seq),0) FROM entity_states WHERE owner_id=$1",
    )
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("UPDATE users SET change_seq=$2 WHERE id=$1")
        .bind(user.id)
        .bind(seq)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    app.notify(user.id, seq, "Email");
    Ok(partial)
}

/// Apply already-filtered changes while the caller owns the account fence.
pub(super) async fn apply(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    changed: &[Uuid],
    read: bool,
) -> Result<()> {
    if changed.is_empty() {
        return Ok(());
    }
    sqlx::query("INSERT INTO changes(owner_id,entity,object_id,operation,read_state_only) SELECT $1,'Email',id::text,'updated',true FROM unnest($2::uuid[]) AS items(id)")
        .bind(owner).bind(changed).execute(&mut **tx).await?;
    // One bounded bulk mutation preserves every unrelated keyword and the
    // per-view Deleted flag, and emits the same EWS/EAS journal as IMAP/JMAP.
    sqlx::query("WITH updated AS (UPDATE mailbox_messages mm SET flags=CASE WHEN $3 THEN array_append(array_remove(mm.flags,'\\Seen'),'\\Seen') ELSE array_remove(mm.flags,'\\Seen') END,modseq=m.change_seq FROM messages m WHERE mm.owner_id=$1 AND m.owner_id=$1 AND m.id=mm.message_id AND mm.message_id=ANY($2) AND ('\\Seen'=ANY(mm.flags))<>$3 RETURNING mm.mailbox_id) INSERT INTO changes(owner_id,entity,object_id,operation) SELECT DISTINCT $1,'Mailbox',mailbox_id::text,'updated' FROM updated")
        .bind(owner).bind(changed).bind(read).execute(&mut **tx).await?;
    Ok(())
}
