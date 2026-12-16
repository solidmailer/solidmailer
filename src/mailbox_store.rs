//! Hierarchy changes shared by native clients and the management API.
use crate::{
    config,
    core::{self, CoreError},
};
use anyhow::{Result, ensure};
use sqlx::{Postgres, Transaction};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

// Delivery and webmail rely on these roles, even when a client renames a folder.
pub(crate) fn required(role: Option<&str>) -> bool {
    matches!(role, Some("inbox" | "sent" | "drafts" | "junk" | "trash"))
}

pub(crate) async fn create(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    name: &str,
) -> Result<(Uuid, i64)> {
    let name = config::mailbox_path(name).map_err(core::invalid)?;
    let rows: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id,name FROM mailboxes WHERE owner_id=$1")
            .bind(owner)
            .fetch_all(&mut **tx)
            .await?;
    let mut names = rows.iter().map(|row| row.1.clone()).collect::<HashSet<_>>();
    ensure!(!names.contains(&name), CoreError::Conflict);
    let mut path = String::new();
    let mut id = Uuid::nil();
    let mut seq = 0;
    for part in name.split('/') {
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(part);
        if names.insert(path.clone()) {
            ensure!(
                names.len() <= 1000,
                CoreError::Invalid("mailbox limit reached".into())
            );
            id = Uuid::new_v4();
            sqlx::query("INSERT INTO mailboxes(id,owner_id,name) VALUES($1,$2,$3)")
                .bind(id)
                .bind(owner)
                .bind(&path)
                .execute(&mut **tx)
                .await?;
            seq = core::change(tx, owner, "Mailbox", &id.to_string(), "created").await?;
        }
    }
    Ok((id, seq))
}
pub(crate) async fn rename(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    name: &str,
) -> Result<i64> {
    let name = config::mailbox_path(name).map_err(core::invalid)?;
    let rows: Vec<(Uuid, String, Option<String>)> =
        sqlx::query_as("SELECT id,name,role FROM mailboxes WHERE owner_id=$1")
            .bind(owner)
            .fetch_all(&mut **tx)
            .await?;
    let (_, old, role) = rows
        .iter()
        .find(|row| row.0 == id)
        .ok_or(CoreError::NotFound)?;
    ensure!(role.as_deref() != Some("inbox"), CoreError::Forbidden);
    if old == &name {
        return Ok(0);
    }
    ensure!(
        !name.starts_with(&format!("{old}/")),
        CoreError::Invalid("cannot move a mailbox into itself".into())
    );
    let affected = rows
        .iter()
        .filter(|row| row.0 == id || row.1.starts_with(&format!("{old}/")))
        .map(|row| {
            let path = format!("{name}{}", &row.1[old.len()..]);
            config::mailbox_path(&path).map_err(core::invalid)?;
            Ok((row.0, path))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let untouched = rows
        .iter()
        .filter(|row| !affected.contains_key(&row.0))
        .map(|row| row.1.as_str())
        .collect::<HashSet<_>>();
    ensure!(
        affected
            .values()
            .all(|path| !untouched.contains(path.as_str())),
        CoreError::Conflict
    );
    if let Some((parent, _)) = name.rsplit_once('/') {
        if !untouched.contains(parent) {
            create(tx, owner, parent).await?;
        }
    }
    sqlx::query("SET CONSTRAINTS mailboxes_owner_name DEFERRED")
        .execute(&mut **tx)
        .await?;
    let paths = affected
        .iter()
        .map(|(id, name)| serde_json::json!({"id":id,"name":name}))
        .collect::<Vec<_>>();
    // Keep parent lookup and native move notifications on one final subtree,
    // independent of whether a child's UUID sorts before its parent.
    sqlx::query("UPDATE mailboxes m SET name=n.name FROM jsonb_to_recordset($2::jsonb) n(id uuid,name text) WHERE m.owner_id=$1 AND m.id=n.id")
        .bind(owner).bind(serde_json::Value::Array(paths)).execute(&mut **tx).await?;
    let mut seq = 0;
    for id in affected.keys() {
        seq = core::change(tx, owner, "Mailbox", &id.to_string(), "updated").await?;
    }
    sqlx::query("SET CONSTRAINTS mailboxes_owner_name IMMEDIATE")
        .execute(&mut **tx)
        .await?;
    Ok(seq)
}

pub(crate) async fn rename_inbox(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    inbox: Uuid,
    name: &str,
) -> Result<i64> {
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailbox_messages WHERE mailbox_id=$1")
            .bind(inbox)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(
        count <= 100000,
        CoreError::Invalid("mailbox operation limit exceeded".into())
    );
    let (destination, _) = create(tx, owner, name).await?;
    // INBOX retains its identity and children. Only its messages move, keeping
    // Email ids, timestamps, labels in other folders and all stored flags.
    sqlx::query("WITH moved AS(DELETE FROM mailbox_messages WHERE mailbox_id=$1 RETURNING message_id,uid,flags,recent), numbered AS(SELECT *,row_number() OVER(ORDER BY uid)::bigint n FROM moved), changed AS(INSERT INTO changes(owner_id,entity,object_id,operation) SELECT $2,'Email',message_id::text,'updated' FROM moved RETURNING seq,object_id) INSERT INTO mailbox_messages(mailbox_id,message_id,uid,flags,recent,modseq) SELECT $3,n.message_id,n.n,n.flags,n.recent,c.seq FROM numbered n JOIN changed c ON c.object_id=n.message_id::text").bind(inbox).bind(owner).bind(destination).execute(&mut **tx).await?;
    sqlx::query("UPDATE mailboxes SET uid_next=$1 WHERE id=$2 AND owner_id=$3")
        .bind(count + 1)
        .bind(destination)
        .bind(owner)
        .execute(&mut **tx)
        .await?;
    core::change(tx, owner, "Mailbox", &destination.to_string(), "updated").await?;
    core::change(tx, owner, "Mailbox", &inbox.to_string(), "updated").await
}
