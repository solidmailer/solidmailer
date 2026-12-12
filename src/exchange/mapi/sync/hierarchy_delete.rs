//! Hierarchy hard deletes preflight an owned subtree and remove leaves in one
//! transaction. Normal mail and its other folder memberships share the core.
use super::*;
use sqlx::{Postgres, Transaction};

pub(super) async fn delete(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    scope: u64,
    requested: &[i64],
    account: &sync_memory::Account,
) -> Result<i64> {
    // Charge path decoding, graph indices and the descendant plan before any
    // rows are materialized. Folder provenance has its own measured charge.
    let estimate: i64 = sqlx::query_scalar("SELECT (8388608+COALESCE(sum(4096::bigint+6::bigint*octet_length(path)),0))::bigint FROM(SELECT name path FROM mailboxes WHERE owner_id=$1 UNION ALL SELECT path FROM dav_nodes WHERE owner_id=$1 AND collection AND content_type IN('text/calendar','text/vcard')) f")
        .bind(user.id).fetch_one(&mut **tx).await?;
    let _memory = account.reserve(usize::try_from(estimate).map_err(|_| CoreError::Quota)?)?;
    let folders = store::folders(app, tx, user.id).await?;
    ensure!(
        folders.all.iter().any(|folder| folder.id == scope),
        CoreError::NotFound
    );
    let mut by_id = HashMap::new();
    let mut children: HashMap<u64, Vec<usize>> = HashMap::new();
    for (index, folder) in folders.all.iter().enumerate() {
        by_id.insert(folder.id, index);
        if let Some(parent) = folder.parent {
            children.entry(parent).or_default().push(index);
        }
    }
    let mut allowed = HashSet::from([scope]);
    let mut pending = children.get(&scope).cloned().unwrap_or_default();
    while let Some(index) = pending.pop() {
        let folder = &folders.all[index];
        ensure!(allowed.insert(folder.id), Failure(0x80040109));
        if let Some(next) = children.get(&folder.id) {
            pending.extend_from_slice(next);
        }
    }
    let wrong: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailbox_messages WHERE owner_id=$1 AND mapi_id=ANY($2)) OR EXISTS(SELECT 1 FROM exchange_objects WHERE owner_id=$1 AND id=ANY($2) AND NOT deleted AND kind NOT IN('folder','dav_folder') AND NOT(kind='associated' AND properties ? 'folderRole'))")
        .bind(user.id).bind(requested).fetch_one(&mut **tx).await?;
    ensure!(!wrong, Failure(0x80070057));
    let mut selected = HashSet::new();
    let mut pending = Vec::new();
    for counter in requested {
        let id = identifiers::short(*counter)?;
        if let Some(index) = by_id.get(&id) {
            ensure!(id != scope, CoreError::Forbidden);
            ensure!(allowed.contains(&id), Failure(0x80040108));
            pending.push(*index);
        }
    }
    while let Some(index) = pending.pop() {
        if !selected.insert(index) {
            continue;
        }
        let folder = &folders.all[index];
        ensure!(!folders.defaults.contains(&folder.id), CoreError::Forbidden);
        ensure!(folder.kind == store::Kind::Mail, Failure(0x80040102));
        ensure!(
            !matches!(
                folder.role.as_deref(),
                Some("inbox" | "sent" | "trash" | "drafts" | "junk")
            ),
            CoreError::Forbidden
        );
        if let Some(next) = children.get(&folder.id) {
            pending.extend_from_slice(next);
        }
    }
    let mut order = selected
        .into_iter()
        .map(|index| &folders.all[index])
        .collect::<Vec<_>>();
    order.sort_by_key(|folder| std::cmp::Reverse(folder.path.len()));
    let sources = order.iter().map(|folder| folder.source).collect::<Vec<_>>();
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=ANY($2)",
    )
    .bind(user.id)
    .bind(&sources)
    .fetch_one(&mut **tx)
    .await?;
    ensure!(count <= 100000, CoreError::Quota);
    // Consume never-uploaded allocated FIDs too. Invalid future counters cannot
    // add anything to the ledger or alter the allocator's sequence boundary.
    replicas::discard(tx, user, requested).await?;
    let ids = order
        .iter()
        .map(|folder| identifiers::counter(folder.id))
        .collect::<Result<Vec<_>>>()?;
    sqlx::query("DELETE FROM mapi_folder_holes WHERE owner_id=$1 AND folder_id=ANY($2)")
        .bind(user.id)
        .bind(&ids)
        .execute(&mut **tx)
        .await?;
    let mut seq = 0;
    for folder in order {
        seq = core::delete_mailbox_tx(tx, user.id, folder.source).await?;
    }
    Ok(seq)
}
