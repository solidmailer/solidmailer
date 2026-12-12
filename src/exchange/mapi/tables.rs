//! Stable hierarchy cursors share the server-wide snapshot admission budget.
use super::{
    attachment_state, attachments, identifiers, messages, notifications,
    properties::{Properties, Value},
    store::{self, Folder, Kind},
    wire::Writer,
};
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use futures::TryStreamExt;
use sqlx::{Acquire, Postgres, Transaction};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

pub(super) struct Snapshot {
    pub rows: Vec<(u64, u32)>,
    kind: TableKind,
    _permit: OwnedSemaphorePermit,
    pub head: i64,
    dirty: bool,
}
#[derive(Clone)]
enum TableKind {
    Hierarchy {
        folder: u64,
        flags: u8,
    },
    Contents {
        folder: u64,
        mailbox: Option<Uuid>,
        flags: u8,
    },
    Attachments {
        source: attachments::Source,
        writable: bool,
    },
    EditingAttachments {
        lease: Arc<attachment_state::Lease>,
    },
}
pub(super) enum Bookmark {
    Contents { boundary: Option<(i64, bool)> },
    Hierarchy { rows: Vec<u64>, position: usize },
    Other(usize),
}
impl Bookmark {
    pub fn capture(snapshot: &Snapshot, position: usize) -> Result<Self> {
        Ok(match snapshot.kind {
            TableKind::Contents { .. } => Self::Contents {
                boundary: if let Some(row) = snapshot.rows.get(position) {
                    Some((identifiers::counter(row.0)?, false))
                } else {
                    snapshot
                        .rows
                        .last()
                        .map(|row| identifiers::counter(row.0).map(|id| (id, true)))
                        .transpose()?
                },
            },
            TableKind::Hierarchy { .. } => Self::Hierarchy {
                rows: snapshot.rows.iter().map(|row| row.0).collect(),
                position,
            },
            _ => Self::Other(position),
        })
    }
    pub fn restore(self, snapshot: &Snapshot) -> Result<usize> {
        Ok(match self {
            Self::Contents { boundary: None } => 0,
            Self::Contents {
                boundary: Some((boundary, inclusive)),
            } => {
                // Native short-ID integers are not numerically ordered by
                // their global counters. Compare the decoded counters used by
                // the database's order, including when the anchor was deleted.
                let (mut low, mut high) = (0, snapshot.rows.len());
                while low < high {
                    let middle = low + (high - low) / 2;
                    let counter = identifiers::counter(snapshot.rows[middle].0)?;
                    if counter < boundary || (inclusive && counter == boundary) {
                        low = middle + 1;
                    } else {
                        high = middle;
                    }
                }
                low
            }
            Self::Hierarchy { rows, position } => {
                if let Some(index) = rows
                    .get(position)
                    .and_then(|id| snapshot.rows.iter().position(|row| row.0 == *id))
                {
                    return Ok(index);
                }
                let positions = snapshot
                    .rows
                    .iter()
                    .enumerate()
                    .map(|(index, row)| (row.0, index))
                    .collect::<HashMap<_, _>>();
                let split = position.min(rows.len());
                rows[split..]
                    .iter()
                    .find_map(|id| positions.get(id).copied())
                    .or_else(|| {
                        rows[..split]
                            .iter()
                            .rev()
                            .find_map(|id| positions.get(id).map(|index| index + 1))
                    })
                    .unwrap_or(0)
            }
            Self::Other(position) => position.min(snapshot.rows.len()),
        })
    }
}
pub(super) fn editing_root(snapshot: &Snapshot) -> Option<Arc<super::editors::Editor>> {
    match &snapshot.kind {
        TableKind::EditingAttachments { lease } => Some(lease.root.clone()),
        _ => None,
    }
}
pub(super) async fn editing_attachments(
    app: &App,
    user: &User,
    root: &Arc<super::editors::Editor>,
    flags: u8,
) -> Result<Arc<Snapshot>> {
    ensure!(
        matches!(flags, 0 | 0x40),
        CoreError::Invalid("invalid attachment table flags".into())
    );
    let ids = attachment_state::Set::numbers(root, app, user).await?;
    let permit = app
        .snapshot_budget
        .clone()
        .try_acquire_many_owned(ids.len() as u32)
        .map_err(|_| CoreError::RateLimited)?;
    Ok(Arc::new(Snapshot {
        rows: ids
            .into_iter()
            .map(|number| (u64::from(number), 0))
            .collect(),
        kind: TableKind::EditingAttachments {
            lease: Arc::new(attachment_state::Set::lease(root)),
        },
        _permit: permit,
        head: 0,
        dirty: false,
    }))
}
pub(super) async fn refresh(
    app: &App,
    user: &User,
    snapshot: &Arc<Snapshot>,
) -> Result<Option<Arc<Snapshot>>> {
    let TableKind::EditingAttachments { lease } = &snapshot.kind else {
        return Ok(None);
    };
    let ids = attachment_state::Set::numbers(&lease.root, app, user).await?;
    if snapshot
        .rows
        .iter()
        .map(|row| row.0)
        .eq(ids.iter().map(|number| u64::from(*number)))
    {
        return Ok(None);
    }
    let permit = app
        .snapshot_budget
        .clone()
        .try_acquire_many_owned(ids.len() as u32)
        .map_err(|_| CoreError::RateLimited)?;
    Ok(Some(Arc::new(Snapshot {
        rows: ids
            .into_iter()
            .map(|number| (u64::from(number), 0))
            .collect(),
        kind: TableKind::EditingAttachments {
            lease: lease.clone(),
        },
        _permit: permit,
        head: 0,
        dirty: false,
    })))
}
pub(super) async fn attachments(
    app: &App,
    user: &User,
    source: attachments::Source,
    flags: u8,
    writable: bool,
) -> Result<Arc<Snapshot>> {
    ensure!(
        matches!(flags, 0 | 0x40),
        CoreError::Invalid("invalid attachment table flags".into())
    );
    let ids = attachments::list(app, user, source).await?;
    let permit = app
        .snapshot_budget
        .clone()
        .try_acquire_many_owned(ids.len() as u32)
        .map_err(|_| CoreError::RateLimited)?;
    Ok(Arc::new(Snapshot {
        rows: ids
            .into_iter()
            .map(|number| (u64::from(number), 0))
            .collect(),
        kind: TableKind::Attachments { source, writable },
        _permit: permit,
        head: 0,
        dirty: false,
    }))
}
pub(super) async fn contents(
    app: &App,
    user: &User,
    folder: u64,
    flags: u8,
) -> Result<Arc<Snapshot>> {
    ensure!(
        flags & !0x7a == 0,
        CoreError::Invalid("unsupported contents table flags".into())
    );
    let mut tx = app.pool.begin().await?;
    crate::core::lock_owner(&mut tx, user.id).await?;
    ensure!(
        store::exists(&mut tx, user.id, folder).await?,
        CoreError::NotFound
    );
    let mailbox = messages::mailbox(&mut tx, user.id, folder).await?;
    if mailbox.is_none() {
        // DAV contents require their typed message adapter; never silently
        // report a populated calendar or address book as an empty mail table.
        let dav: bool = sqlx::query_scalar(
            "SELECT kind='dav_folder' FROM exchange_objects WHERE owner_id=$1 AND id=$2",
        )
        .bind(user.id)
        .bind(identifiers::counter(folder)?)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(!dav, super::rop::Failure(0x80040102));
    }
    let count: i64 = if flags & 0x22 == 0 {
        sqlx::query_scalar(
            "SELECT count(*) FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2",
        )
        .bind(user.id)
        .bind(mailbox)
        .fetch_one(&mut *tx)
        .await?
    } else {
        0
    };
    ensure!(count <= 300000, CoreError::Quota);
    let permit = app
        .snapshot_budget
        .clone()
        .try_acquire_many_owned(count as u32)
        .map_err(|_| CoreError::RateLimited)?;
    let ids: Vec<i64> = if count > 0 {
        sqlx::query_scalar("SELECT mapi_id FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 ORDER BY mapi_id LIMIT 300001")
            .bind(user.id).bind(mailbox).fetch_all(&mut *tx).await?
    } else {
        Vec::new()
    };
    ensure!(ids.len() == count as usize, CoreError::RateLimited);
    let rows = ids
        .into_iter()
        .map(|id| Ok((identifiers::short(id)?, 0)))
        .collect::<Result<Vec<_>>>()?;
    let (head, _) = notifications::head(&mut tx, user.id).await?;
    tx.commit().await?;
    Ok(Arc::new(Snapshot {
        rows,
        kind: TableKind::Contents {
            folder,
            mailbox,
            flags,
        },
        _permit: permit,
        head,
        dirty: false,
    }))
}
pub(super) async fn hierarchy(
    app: &App,
    user: &User,
    folder: u64,
    flags: u8,
) -> Result<Arc<Snapshot>> {
    ensure!(flags & 0x80 == 0, super::rop::Failure(0x80040102));
    ensure!(
        flags & !0xfc == 0,
        CoreError::Invalid("invalid hierarchy flags".into())
    );
    let mut tx = app.pool.begin().await?;
    let folders = store::folders(&mut tx, user.id).await?;
    ensure!(
        folders.all.iter().any(|entry| entry.id == folder),
        CoreError::NotFound
    );
    let mut count = 0;
    hierarchy_visit(&folders.all, folder, flags, |_, _| {
        count += 1;
        Ok(())
    })?;
    let permit = app
        .snapshot_budget
        .clone()
        .try_acquire_many_owned(count)
        .map_err(|_| CoreError::RateLimited)?;
    let mut rows = Vec::new();
    hierarchy_rows(&folders.all, folder, flags, &mut rows)?;
    let (head, _) = notifications::head(&mut tx, user.id).await?;
    tx.commit().await?;
    Ok(Arc::new(Snapshot {
        rows,
        kind: TableKind::Hierarchy { folder, flags },
        _permit: permit,
        head,
        dirty: false,
    }))
}

fn hierarchy_rows(
    folders: &[Folder],
    folder: u64,
    flags: u8,
    rows: &mut Vec<(u64, u32)>,
) -> Result<()> {
    rows.clear();
    hierarchy_visit(folders, folder, flags, |id, depth| {
        rows.push((id, depth));
        Ok(())
    })
}
fn hierarchy_visit(
    folders: &[Folder],
    folder: u64,
    flags: u8,
    mut visit: impl FnMut(u64, u32) -> Result<()>,
) -> Result<()> {
    let mut children: HashMap<u64, Vec<&Folder>> = HashMap::new();
    for entry in folders {
        if let Some(parent) = entry.parent {
            children.entry(parent).or_default().push(entry);
        }
    }
    for entries in children.values_mut() {
        entries.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
    }
    if flags & 0x20 == 0 {
        let mut pending = children
            .get(&folder)
            .into_iter()
            .flatten()
            .rev()
            .map(|entry| (entry.id, 1u32))
            .collect::<Vec<_>>();
        let mut count = 0;
        while let Some((id, depth)) = pending.pop() {
            ensure!(count < 12000 && depth <= 64, CoreError::Quota);
            count += 1;
            visit(id, depth)?;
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
    Ok(())
}

pub(super) fn scope(snapshot: &Snapshot, ipm: u64) -> Result<Option<notifications::TableScope>> {
    Ok(match snapshot.kind {
        TableKind::Contents {
            folder,
            mailbox: Some(_),
            flags,
        } if flags & 0x22 == 0 => Some(notifications::TableScope::Contents(identifiers::counter(
            folder,
        )?)),
        TableKind::Hierarchy { folder, flags } if flags & 0x20 == 0 => {
            let mut folders = snapshot
                .rows
                .iter()
                .map(|row| identifiers::counter(row.0))
                .collect::<Result<Vec<_>>>()?;
            folders.push(identifiers::counter(folder)?);
            Some(notifications::TableScope::Hierarchy {
                folders,
                ipm: identifiers::counter(ipm)?,
            })
        }
        _ => None,
    })
}
pub(super) fn notifies(snapshot: &Snapshot) -> bool {
    match snapshot.kind {
        TableKind::Contents { flags, .. } | TableKind::Hierarchy { flags, .. } => flags & 0x10 == 0,
        _ => false,
    }
}
fn reserve(snapshot: &mut Snapshot, app: &App, count: usize) -> Result<()> {
    if count > snapshot._permit.num_permits() {
        let extra = app
            .snapshot_budget
            .clone()
            .try_acquire_many_owned((count - snapshot._permit.num_permits()) as u32)
            .map_err(|_| CoreError::RateLimited)?;
        snapshot._permit.merge(extra);
    }
    Ok(())
}
// Reuse the original table's reservation and allocation. A full table can be
// refreshed without simultaneously charging a second full snapshot.
pub(super) async fn refresh_live(
    app: &App,
    user: &User,
    snapshot: &mut Arc<Snapshot>,
    ipm: u64,
) -> Result<bool> {
    let Some(scope) = scope(snapshot, ipm)? else {
        return Ok(false);
    };
    let snapshot = Arc::get_mut(snapshot).ok_or(CoreError::RateLimited)?;
    let mut connection = super::editors::SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("live table connection")
        .begin()
        .await?;
    crate::core::lock_owner(&mut tx, user.id).await?;
    let (head, floor) = notifications::head(&mut tx, user.id).await?;
    let changed = snapshot.dirty
        || snapshot.head < floor
        || (snapshot.head < head
            && notifications::table_changed(&mut tx, user.id, snapshot.head, &scope).await?);
    if changed {
        snapshot.dirty = true;
        match snapshot.kind.clone() {
            TableKind::Contents {
                folder, mailbox, ..
            } => {
                ensure!(
                    store::exists(&mut tx, user.id, folder).await?
                        && messages::mailbox(&mut tx, user.id, folder).await? == mailbox,
                    CoreError::NotFound
                );
                let count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2",
                )
                .bind(user.id)
                .bind(mailbox)
                .fetch_one(&mut *tx)
                .await?;
                ensure!(count <= 300000, CoreError::Quota);
                reserve(snapshot, app, count as usize)?;
                let mut ids = sqlx::query_scalar::<_, i64>("SELECT mapi_id FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 ORDER BY mapi_id LIMIT 300001").bind(user.id).bind(mailbox).fetch(&mut *tx);
                let mut index = 0;
                while let Some(id) = ids.try_next().await? {
                    ensure!(index < count as usize, CoreError::RateLimited);
                    let row = (identifiers::short(id)?, 0);
                    if let Some(existing) = snapshot.rows.get_mut(index) {
                        *existing = row;
                    } else {
                        snapshot.rows.push(row);
                    }
                    index += 1;
                }
                ensure!(index == count as usize, CoreError::RateLimited);
                snapshot.rows.truncate(index);
            }
            TableKind::Hierarchy { folder, flags } => {
                let folders = store::folders(&mut tx, user.id).await?;
                ensure!(
                    folders.all.iter().any(|entry| entry.id == folder),
                    CoreError::NotFound
                );
                let mut count = 0;
                hierarchy_visit(&folders.all, folder, flags, |_, _| {
                    count += 1;
                    Ok(())
                })?;
                reserve(snapshot, app, count)?;
                hierarchy_rows(&folders.all, folder, flags, &mut snapshot.rows)?;
            }
            _ => unreachable!("live scope belongs to a mail table"),
        }
    }
    // Hierarchy mapping may itself have created folders in the same fence.
    let (head, _) = notifications::head(&mut tx, user.id).await?;
    tx.commit().await?;
    connection.complete = true;
    snapshot.head = head;
    snapshot.dirty = false;
    if changed {
        snapshot.rows.shrink_to_fit();
        if let Some(extra) = snapshot
            ._permit
            .split(snapshot._permit.num_permits() - snapshot.rows.len())
        {
            drop(extra);
        }
    }
    Ok(changed)
}

pub(super) fn folder_properties(
    identity: identifiers::Identity,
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
    let change = identifiers::short(folder.change_number)?;
    props.put(0x67a4, Value::Long(change));
    props.put(
        0x65e2,
        Value::Binary(identifiers::long_term(identity.replica, change)?[..22].to_vec()),
    );
    props.put(
        0x65e3,
        Value::Binary(
            super::sync_state::Predecessors::native(identity.replica, folder.change_number)?
                .encode()?,
        ),
    );
    props.put(0x3008, Value::Time(messages::filetime(folder.modified_at)));
    props.put(
        0x65e0,
        Value::Binary(identifiers::long_term(identity.replica, folder.id)?[..22].to_vec()),
    );
    if let Some(parent) = folder.parent {
        props.put(0x6749, Value::Long(parent));
        props.put(
            0x65e1,
            Value::Binary(identifiers::long_term(identity.replica, parent)?[..22].to_vec()),
        );
        props.put(
            0x0e09,
            Value::Binary(identifiers::folder_entry(identity, parent)?),
        );
    }
    props.put(
        0x0fff,
        Value::Binary(identifiers::folder_entry(identity, folder.id)?),
    );
    props.put(
        0x0ff9,
        Value::Binary(identifiers::long_term(identity.replica, folder.id)?),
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

pub(super) async fn counts(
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
    if let TableKind::Contents {
        folder, mailbox, ..
    } = &snapshot.kind
    {
        return query_contents(
            app, user, snapshot, *folder, *mailbox, columns, position, unicode, codepage, flags,
            forward, count, out,
        )
        .await;
    }
    if let TableKind::Attachments { source, writable } = &snapshot.kind {
        let (cursor, returned, bytes, sizes) = attachments::query(
            app,
            user,
            *source,
            snapshot.rows.len(),
            columns.to_vec(),
            position,
            unicode,
            codepage,
            forward,
            count,
            out.remaining(),
            *writable,
        )
        .await?;
        write_rows(
            out,
            cursor,
            snapshot.rows.len(),
            forward,
            returned,
            bytes,
            sizes,
        )?;
        return Ok(if flags & 1 != 0 { position } else { cursor });
    }
    if let TableKind::EditingAttachments { lease } = &snapshot.kind {
        let mut cursor = position.min(snapshot.rows.len());
        let mut rows = Writer::new(out.remaining().saturating_sub(3));
        let mut returned = 0;
        let mut sizes = Vec::new();
        let indexes = if forward {
            (cursor..snapshot.rows.len())
                .take(usize::from(count))
                .collect::<Vec<_>>()
        } else {
            (0..cursor)
                .rev()
                .take(usize::from(count))
                .collect::<Vec<_>>()
        };
        let numbers = indexes
            .iter()
            .map(|index| snapshot.rows[*index].0 as u32)
            .collect::<Vec<_>>();
        let properties = if rows.remaining() >= Properties::minimum(columns) && !numbers.is_empty()
        {
            attachment_state::Set::properties_batch(
                &lease.root,
                app,
                user,
                &numbers,
                lease.root.writable()?,
            )
            .await?
        } else {
            Vec::new()
        };
        for (index, props) in indexes.into_iter().zip(properties) {
            if rows.remaining() < Properties::minimum(columns) {
                break;
            }
            let row = props.row(columns, unicode, codepage, 0, rows.remaining())?;
            sizes.push(row.len());
            rows.raw(&row)?;
            returned += 1;
            cursor = if forward { index + 1 } else { index };
        }
        write_rows(
            out,
            cursor,
            snapshot.rows.len(),
            forward,
            returned,
            rows.finish(),
            sizes,
        )?;
        return Ok(if flags & 1 != 0 { position } else { cursor });
    }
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
    let mut row_sizes = Vec::new();
    for (index, folder, depth) in selected {
        // Leave the next row for another request when its minimum error row
        // cannot fit. Never advance past an unreturned live row.
        if rows.remaining() < Properties::minimum(columns) {
            cursor = if forward { index } else { index + 1 };
            break;
        }
        let (total, unread) = counts.get(&folder.source).copied().unwrap_or_default();
        let props = folder_properties(
            user.into(),
            folder,
            depth,
            children.get(&folder.id).copied().unwrap_or_default(),
            total,
            unread,
        )?;
        let encoded = props.row(columns, unicode, codepage, 0, rows.remaining())?;
        row_sizes.push(encoded.len());
        rows.raw(&encoded)?;
        returned += 1;
    }
    tx.commit().await?;
    write_rows(
        out,
        cursor,
        snapshot.rows.len(),
        forward,
        returned,
        rows.finish(),
        row_sizes,
    )?;
    Ok(if flags & 1 != 0 { position } else { cursor })
}

async fn query_contents(
    app: &App,
    user: &User,
    snapshot: &Snapshot,
    folder: u64,
    mailbox: Option<Uuid>,
    columns: &[u32],
    position: usize,
    unicode: bool,
    codepage: u32,
    flags: u8,
    forward: bool,
    count: u16,
    out: &mut Writer,
) -> Result<usize> {
    let mut tx = app.pool.begin().await?;
    ensure!(
        store::exists(&mut tx, user.id, folder).await?,
        CoreError::NotFound
    );
    let mut cursor = position.min(snapshot.rows.len());
    let mut rows = Writer::new(out.remaining().saturating_sub(3));
    let mut returned = 0u16;
    let mut row_sizes = Vec::new();
    // At most 128 bounded metadata projections are resident at once. Indexed
    // range reads jump over deleted entries without false end-of-table rows or
    // thousands of empty metadata queries.
    while returned < count
        && rows.remaining() >= Properties::minimum(columns)
        && if forward {
            cursor < snapshot.rows.len()
        } else {
            cursor > 0
        }
    {
        let Some(mailbox) = mailbox else { break };
        let lower = identifiers::counter(snapshot.rows[if forward { cursor } else { 0 }].0)?;
        let upper = identifiers::counter(
            snapshot.rows[if forward {
                snapshot.rows.len() - 1
            } else {
                cursor - 1
            }]
            .0,
        )?;
        let messages = messages::range(
            &mut tx,
            user.id,
            folder,
            mailbox,
            lower,
            upper,
            forward,
            count - returned,
        )
        .await?;
        if messages.is_empty() {
            cursor = if forward { snapshot.rows.len() } else { 0 };
            break;
        }
        let mut exhausted = false;
        for message in messages {
            let index = snapshot.rows.partition_point(|(id, _)| {
                identifiers::counter(*id).expect("validated snapshot identifier") < message.counter
            });
            let present = snapshot
                .rows
                .get(index)
                .is_some_and(|(id, _)| identifiers::counter(*id).ok() == Some(message.counter));
            // Freshly inserted memberships outside the captured set cannot
            // appear in this cursor, including IDs allocated into a gap.
            if !present {
                cursor = index;
                continue;
            }
            if rows.remaining() < Properties::minimum(columns) {
                cursor = if forward { index } else { index + 1 };
                exhausted = true;
                break;
            }
            let encoded = message.properties(user.into())?.row(
                columns,
                unicode,
                codepage,
                0,
                rows.remaining(),
            )?;
            row_sizes.push(encoded.len());
            rows.raw(&encoded)?;
            returned += 1;
            cursor = if forward { index + 1 } else { index };
        }
        if exhausted {
            break;
        }
    }
    tx.commit().await?;
    write_rows(
        out,
        cursor,
        snapshot.rows.len(),
        forward,
        returned,
        rows.finish(),
        row_sizes,
    )?;
    Ok(if flags & 1 != 0 { position } else { cursor })
}

/// Backward reads select rows preceding the cursor, but the selected window
/// is serialized in table order (MS-OXCTABL 3.2.5.5), not in traversal order.
fn write_rows(
    out: &mut Writer,
    cursor: usize,
    total: usize,
    forward: bool,
    count: u16,
    bytes: Vec<u8>,
    sizes: Vec<usize>,
) -> Result<()> {
    out.byte(if forward && cursor == total {
        2
    } else if !forward && cursor == 0 {
        0
    } else {
        1
    })?;
    out.u16(count)?;
    if forward {
        out.raw(&bytes)?;
    } else {
        let mut end = bytes.len();
        for size in sizes.into_iter().rev() {
            end -= size;
            out.raw(&bytes[end..end + size])?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn snapshot(ids: &[i64], hierarchy: bool) -> Snapshot {
        let permit = Arc::new(tokio::sync::Semaphore::new(ids.len()))
            .try_acquire_many_owned(ids.len() as u32)
            .unwrap();
        Snapshot {
            rows: ids
                .iter()
                .map(|id| (identifiers::short(*id).unwrap(), 0))
                .collect(),
            kind: if hierarchy {
                TableKind::Hierarchy {
                    folder: identifiers::short(2).unwrap(),
                    flags: 0x40,
                }
            } else {
                TableKind::Contents {
                    folder: identifiers::short(2).unwrap(),
                    mailbox: Some(Uuid::new_v4()),
                    flags: 0x40,
                }
            },
            _permit: permit,
            head: 0,
            dirty: false,
        }
    }
    #[test]
    fn live_bookmarks_keep_successors_when_anchor_and_earlier_rows_disappear() {
        let old = snapshot(&[1, 255, 256, 257], false);
        let next = snapshot(&[255, 257, 300], false);
        assert_eq!(
            Bookmark::capture(&old, 2).unwrap().restore(&next).unwrap(),
            1
        );
        let next = snapshot(&[255, 300], false);
        assert_eq!(
            Bookmark::capture(&old, 4).unwrap().restore(&next).unwrap(),
            1
        );
        // The native integer's byte order reverses at the 255/256 boundary;
        // comparing short IDs directly would return the wrong position.
        assert!(identifiers::short(255).unwrap() > identifiers::short(256).unwrap());

        let old = snapshot(&[900, 100, 200], true);
        let next = snapshot(&[200, 300], true);
        assert_eq!(
            Bookmark::capture(&old, 1).unwrap().restore(&next).unwrap(),
            0
        );
        let reordered = snapshot(&[200, 100, 900], true);
        assert_eq!(
            Bookmark::capture(&old, 1)
                .unwrap()
                .restore(&reordered)
                .unwrap(),
            1
        );
        assert_eq!(
            Bookmark::capture(&old, 3)
                .unwrap()
                .restore(&reordered)
                .unwrap(),
            1
        );
    }
}
