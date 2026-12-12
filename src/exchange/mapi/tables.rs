//! Stable hierarchy cursors share the server-wide snapshot admission budget.
use super::{
    identifiers,
    properties::{Properties, Value},
    store::{self, Folder, Kind},
    wire::Writer,
};
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use sqlx::{Postgres, Transaction};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

pub(super) struct Snapshot {
    pub rows: Vec<(u64, u32)>,
    _permit: OwnedSemaphorePermit,
}
pub(super) async fn hierarchy(
    app: &App,
    user: &User,
    folder: u64,
    flags: u8,
) -> Result<Arc<Snapshot>> {
    ensure!(
        flags & 3 == 0,
        CoreError::Invalid("invalid hierarchy flags".into())
    );
    let mut tx = app.pool.begin().await?;
    let folders = store::folders(&mut tx, user.id).await?;
    ensure!(
        folders.all.iter().any(|entry| entry.id == folder),
        CoreError::NotFound
    );
    let mut children: HashMap<u64, Vec<&Folder>> = HashMap::new();
    for entry in &folders.all {
        if let Some(parent) = entry.parent {
            children.entry(parent).or_default().push(entry);
        }
    }
    for entries in children.values_mut() {
        entries.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
    }
    let permit = app
        .snapshot_budget
        .clone()
        .try_acquire_many_owned(folders.all.len() as u32)
        .map_err(|_| CoreError::RateLimited)?;
    let mut rows = Vec::new();
    if flags & 0x20 == 0 {
        let mut pending = children
            .get(&folder)
            .into_iter()
            .flatten()
            .rev()
            .map(|entry| (entry.id, 1u32))
            .collect::<Vec<_>>();
        while let Some((id, depth)) = pending.pop() {
            ensure!(rows.len() < 12000 && depth <= 64, CoreError::Quota);
            rows.push((id, depth));
            if flags & 4 != 0 {
                pending.extend(
                    children
                        .get(&id)
                        .into_iter()
                        .flatten()
                        .rev()
                        .map(|entry| (entry.id, depth + 1)),
                );
            }
        }
    }
    let mut permit = permit;
    if let Some(extra) = permit.split(folders.all.len() - rows.len()) {
        drop(extra);
    }
    tx.commit().await?;
    Ok(Arc::new(Snapshot {
        rows,
        _permit: permit,
    }))
}

fn folder_properties(
    owner: Uuid,
    folder: &Folder,
    depth: u32,
    children: usize,
    total: i64,
    unread: i64,
) -> Result<Properties> {
    let mut props = Properties::default();
    props.put(0x3001, Value::Text(folder.name.clone()));
    props.put(0x0ffe, Value::Int(3));
    props.put(0x6748, Value::Long(folder.id));
    if let Some(parent) = folder.parent {
        props.put(0x6749, Value::Long(parent));
        props.put(
            0x0e09,
            Value::Binary(identifiers::folder_entry(owner, parent)?),
        );
    }
    props.put(
        0x0fff,
        Value::Binary(identifiers::folder_entry(owner, folder.id)?),
    );
    props.put(
        0x0ff9,
        Value::Binary(identifiers::long_term(owner, folder.id)?),
    );
    props.put(0x0ff6, Value::Binary(folder.id.to_le_bytes().to_vec()));
    props.put(0x674d, Value::Long(folder.id));
    props.put(0x674e, Value::Int(0));
    props.put(0x0ff5, Value::Int(1));
    props.put(0x3005, Value::Int(depth));
    props.put(0x3601, Value::Int(1));
    props.put(0x3602, Value::Int(total.min(u32::MAX as i64) as u32));
    props.put(0x3603, Value::Int(unread.min(u32::MAX as i64) as u32));
    props.put(0x360a, Value::Bool(children != 0));
    props.put(0x6638, Value::Int(children as u32));
    props.put(0x3617, Value::Int(0));
    props.put(0x0ff4, Value::Int(0x3f));
    props.put(0x0ff7, Value::Int(1));
    props.put(0x6639, Value::Int(0x7fb));
    let class = match &folder.kind {
        Kind::Calendar => "IPF.Appointment",
        Kind::Contacts => "IPF.Contact",
        Kind::Private(name) if name == "tasks" => "IPF.Task",
        Kind::Private(name) if name == "notes" => "IPF.StickyNote",
        Kind::Private(name) if name == "journal" => "IPF.Journal",
        _ => "IPF.Note",
    };
    props.put(0x3613, Value::Text(class.into()));
    props.put(0x10f4,Value::Bool(matches!(&folder.kind,Kind::Private(name) if !matches!(name.as_str(),"root"|"ipm"|"tasks"|"notes"|"journal"))));
    Ok(props)
}

async fn counts(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folders: &[&Folder],
) -> Result<HashMap<Uuid, (i64, i64)>> {
    let sources = folders
        .iter()
        .map(|folder| folder.source)
        .collect::<Vec<_>>();
    let mail:Vec<(Uuid,i64,i64)>=sqlx::query_as("SELECT mailbox_id,count(*)::bigint,count(*) FILTER(WHERE NOT ('\\Seen'=ANY(flags)))::bigint FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=ANY($2) GROUP BY mailbox_id")
        .bind(owner).bind(&sources).fetch_all(&mut **tx).await?;
    let dav:Vec<(Uuid,i64)>=sqlx::query_as("SELECT exchange_parent_id,count(*) FROM dav_nodes WHERE owner_id=$1 AND exchange_parent_id=ANY($2) AND NOT collection GROUP BY exchange_parent_id")
        .bind(owner).bind(&sources).fetch_all(&mut **tx).await?;
    let mut result = mail
        .into_iter()
        .map(|(id, total, unread)| (id, (total, unread)))
        .collect::<HashMap<_, _>>();
    result.extend(dav.into_iter().map(|(id, total)| (id, (total, 0))));
    Ok(result)
}
pub(super) async fn query(
    app: &App,
    user: &User,
    snapshot: &Snapshot,
    columns: &[u32],
    position: usize,
    unicode: bool,
    codepage: u32,
    flags: u8,
    forward: bool,
    count: u16,
    out: &mut Writer,
) -> Result<usize> {
    ensure!(
        flags & !3 == 0 && !columns.is_empty(),
        CoreError::Invalid("invalid table query".into())
    );
    let mut tx = app.pool.begin().await?;
    let folders = store::folders(&mut tx, user.id).await?;
    let mapped = folders
        .all
        .iter()
        .map(|folder| (folder.id, folder))
        .collect::<HashMap<_, _>>();
    let mut children: HashMap<u64, usize> = HashMap::new();
    for folder in &folders.all {
        if let Some(parent) = folder.parent {
            *children.entry(parent).or_default() += 1;
        }
    }
    let mut cursor = position.min(snapshot.rows.len());
    let mut selected = Vec::new();
    // The response byte budget bounds rendering even for one-Boolean rows.
    // Deleted snapshot members cannot strand the cursor during paging.
    while selected.len() < usize::from(count).min(out.remaining().saturating_sub(3) / 2)
        && if forward {
            cursor < snapshot.rows.len()
        } else {
            cursor > 0
        }
    {
        let index = if forward {
            let index = cursor;
            cursor += 1;
            index
        } else {
            cursor -= 1;
            cursor
        };
        let (id, depth) = snapshot.rows[index];
        if let Some(folder) = mapped.get(&id) {
            selected.push((index, *folder, depth));
        }
    }
    let counts = counts(
        &mut tx,
        user.id,
        &selected
            .iter()
            .map(|(_, folder, _)| *folder)
            .collect::<Vec<_>>(),
    )
    .await?;
    let mut rows = Writer::new(out.remaining().saturating_sub(3));
    let mut returned = 0;
    for (index, folder, depth) in selected {
        // Leave the next row for another request when its minimum error row
        // cannot fit. Never advance past an unreturned live row.
        if rows.remaining() < Properties::minimum(columns) {
            cursor = if forward { index } else { index + 1 };
            break;
        }
        let (total, unread) = counts.get(&folder.source).copied().unwrap_or_default();
        let props = folder_properties(
            user.id,
            folder,
            depth,
            children.get(&folder.id).copied().unwrap_or_default(),
            total,
            unread,
        )?;
        rows.raw(&props.row(columns, unicode, codepage, 0, rows.remaining())?)?;
        returned += 1;
    }
    tx.commit().await?;
    out.byte(if cursor == 0 {
        0
    } else if cursor == snapshot.rows.len() {
        2
    } else {
        1
    })?;
    out.u16(returned)?;
    out.raw(&rows.finish())?;
    Ok(if flags & 1 != 0 { position } else { cursor })
}
