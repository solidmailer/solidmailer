//! MS-OXCNOTIF subscriptions consume the durable, account-owned store journal.
//! No database connection or ordinary context guard is retained by an idle wait.
use super::{
    editors::SavingConnection,
    identifiers,
    session::{Context, Fault, Object},
    wire::{Reader, Writer},
};
use crate::core::{App, CoreError};
use anyhow::{Result, ensure};
use sqlx::{Acquire, Postgres, Transaction};
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::Notify;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(super) struct Registration {
    pub types: u16,
    pub scope: Option<(u64, u64)>,
}
impl Registration {
    pub fn read(input: &mut Reader<'_>) -> Result<Self> {
        let types = input.u16()?;
        if types & 0x400 != 0 {
            ensure!(input.byte()? == 0, Fault(12));
        }
        let whole = input.byte()? != 0;
        Ok(Self {
            types,
            scope: if whole {
                None
            } else {
                Some((input.u64()?, input.u64()?))
            },
        })
    }
}
#[derive(Default)]
pub(super) struct State {
    subscriptions: Mutex<Vec<Weak<Subscription>>>,
    closed: AtomicBool,
    pub changed: Notify,
}
impl State {
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
    pub fn valid(&self) -> Result<()> {
        ensure!(!self.closed.load(Ordering::Acquire), Fault(15));
        Ok(())
    }
    pub fn snapshot(&self) -> Result<Vec<Arc<Subscription>>> {
        self.valid()?;
        let mut subscriptions = self.subscriptions.lock().map_err(|_| Fault(1))?;
        subscriptions.retain(|entry| entry.upgrade().is_some_and(|s| s.active()));
        Ok(subscriptions.iter().filter_map(Weak::upgrade).collect())
    }
    pub fn insert(&self, subscription: &Arc<Subscription>) -> Result<()> {
        self.valid()?;
        let mut subscriptions = self.subscriptions.lock().map_err(|_| Fault(1))?;
        subscriptions.retain(|entry| entry.upgrade().is_some_and(|s| s.active()));
        ensure!(subscriptions.len() < 32, CoreError::Quota);
        subscriptions.push(Arc::downgrade(subscription));
        self.changed.notify_waiters();
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Cursor {
    seq: i64,
    partial: usize,
}
pub(super) struct Subscription {
    pub logon: u8,
    pub handle: u32,
    types: i32,
    folder: Option<i64>,
    message: Option<i64>,
    ipm: i64,
    cursor: Mutex<Cursor>,
    canceled: AtomicBool,
}
impl Subscription {
    pub fn new(logon: u8, handle: u32, request: Registration, ipm: u64, seq: i64) -> Result<Self> {
        ensure!(
            request.types & !0x05fe == 0,
            super::rop::Failure(0x80070057)
        );
        let (folder, message) = if let Some((folder, message)) = request.scope {
            (
                Some(identifiers::counter(folder)?),
                if message == 0 {
                    None
                } else {
                    Some(identifiers::counter(message)?)
                },
            )
        } else {
            (None, None)
        };
        Ok(Self {
            logon,
            handle,
            types: request.types.into(),
            folder,
            message,
            ipm: identifiers::counter(ipm)?,
            cursor: Mutex::new(Cursor { seq, partial: 0 }),
            canceled: AtomicBool::new(false),
        })
    }
    pub fn cancel(&self) {
        self.canceled.store(true, Ordering::Release);
    }
    fn active(&self) -> bool {
        !self.canceled.load(Ordering::Acquire)
    }
    fn cursor(&self) -> Result<Cursor> {
        Ok(*self.cursor.lock().map_err(|_| Fault(1))?)
    }
    fn advance(&self, cursor: Cursor) -> Result<()> {
        *self.cursor.lock().map_err(|_| Fault(1))? = cursor;
        Ok(())
    }
    fn skip_unmatched(&self, expected: Cursor, head: i64) -> Result<()> {
        let mut cursor = self.cursor.lock().map_err(|_| Fault(1))?;
        if *cursor == expected && head >= expected.seq {
            *cursor = Cursor {
                seq: head,
                partial: 0,
            };
        }
        Ok(())
    }
}
#[derive(sqlx::FromRow)]
struct Event {
    seq: i64,
    kind: String,
    operation: String,
    mapi_folder: i64,
    mapi_mid: Option<i64>,
    mapi_parent: Option<i64>,
    mapi_old_parent: Option<i64>,
    mapi_moved: bool,
    mapi_new_mail: bool,
    mapi_flags: i32,
}
impl Event {
    fn encode(&self, subscription: &Subscription) -> Result<Vec<Vec<u8>>> {
        let mut types = Vec::with_capacity(2);
        if self.mapi_new_mail && subscription.types & 2 != 0 {
            types.push(2u16);
        }
        let event = match self.operation.as_str() {
            "created" => 4,
            "destroyed" => 8,
            _ if self.mapi_moved => 0x20,
            _ => 0x10,
        };
        if subscription.types & i32::from(event) != 0 {
            types.push(event);
        }
        let mut output = Vec::with_capacity(types.len());
        for event in types {
            let mut out = Writer::new(128);
            out.byte(0x2a)?;
            out.u32(subscription.handle)?;
            out.byte(subscription.logon)?;
            out.u16(event | if self.kind == "message" { 0x8000 } else { 0 })?;
            let folder = identifiers::short(self.mapi_folder)?;
            out.u64(folder)?;
            if self.kind == "message" {
                out.u64(identifiers::short(self.mapi_mid.ok_or(Fault(1))?)?)?;
            } else if matches!(event, 4 | 8 | 0x20 | 0x40) {
                out.u64(identifiers::short(
                    self.mapi_parent.unwrap_or(subscription.ipm),
                )?)?;
            }
            if event == 0x20 {
                // Mail-folder reparenting preserves the folder's native ID.
                out.u64(folder)?;
                out.u64(identifiers::short(
                    self.mapi_old_parent.unwrap_or(subscription.ipm),
                )?)?;
            }
            if matches!(event, 4 | 0x10) {
                out.u16(0)?; // No changed-property list; the client may refetch.
            }
            if event == 2 {
                out.u32(self.mapi_flags as u32)?;
                out.byte(0)?;
                out.ascii("IPM.Note")?;
            }
            output.push(out.finish());
        }
        Ok(output)
    }
}

async fn rows(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    sub: &Subscription,
    cursor: Cursor,
    limit: i64,
) -> Result<Vec<Event>> {
    Ok(sqlx::query_as("SELECT seq,kind,COALESCE(mapi_operation,operation) operation,mapi_folder,mapi_mid,mapi_parent,mapi_old_parent,mapi_moved,mapi_new_mail,mapi_flags FROM exchange_events WHERE owner_id=$1 AND seq>$2 AND mapi_folder IS NOT NULL AND kind IN('message','folder') AND ($3::bigint IS NULL OR (mapi_folder=$3 AND ($4::bigint IS NULL OR mapi_mid=$4)) OR ($4 IS NULL AND kind='folder' AND (COALESCE(mapi_parent,$6)=$3 OR (mapi_moved AND COALESCE(mapi_old_parent,$6)=$3)))) AND ((COALESCE(mapi_operation,operation)='created' AND (($5 & 4)<>0 OR (mapi_new_mail AND ($5 & 2)<>0))) OR (COALESCE(mapi_operation,operation)='destroyed' AND ($5 & 8)<>0) OR (COALESCE(mapi_operation,operation)='updated' AND CASE WHEN mapi_moved THEN ($5 & 32)<>0 ELSE ($5 & 16)<>0 END)) ORDER BY seq LIMIT $7")
        .bind(owner).bind(cursor.seq).bind(sub.folder).bind(sub.message).bind(sub.types).bind(sub.ipm).bind(limit).fetch_all(&mut **tx).await?)
}
async fn head(tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<(i64, i64)> {
    Ok(
        sqlx::query_as("SELECT current_seq,floor_seq FROM exchange_event_states WHERE owner_id=$1")
            .bind(owner)
            .fetch_optional(&mut **tx)
            .await?
            .unwrap_or((0, 0)),
    )
}
pub(super) async fn pending(
    app: &App,
    owner: Uuid,
    state: &State,
    credential: Option<Uuid>,
) -> Result<bool> {
    let subscriptions = state.snapshot()?;
    let mut connection = SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("notification connection")
        .begin()
        .await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let live: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN domains d ON d.name=split_part(u.email,'@',2) WHERE u.id=$1 AND u.active AND d.active AND ($2::uuid IS NULL OR EXISTS(SELECT 1 FROM app_passwords p WHERE p.owner_id=u.id AND p.id=$2)))")
        .bind(owner).bind(credential).fetch_one(&mut *tx).await?;
    ensure!(live, Fault(11));
    let (head, floor) = head(&mut tx, owner).await?;
    let mut pending = false;
    for subscription in subscriptions {
        if !subscription.active() {
            continue;
        }
        let cursor = subscription.cursor()?;
        ensure!(cursor.seq >= floor, Fault(15));
        if cursor.seq >= head {
            continue;
        }
        if !rows(&mut tx, owner, &subscription, cursor, 1)
            .await?
            .is_empty()
            && subscription.active()
        {
            pending = true;
            break;
        } else {
            // A wait never consumes a pending detail. It may skip a snapshot
            // containing no matching events, provided Execute has not changed
            // this cursor in the meantime. This bounds repeated idle scans.
            subscription.skip_unmatched(cursor, head)?;
        }
    }
    tx.commit().await?;
    connection.complete = true;
    state.valid()?;
    Ok(pending)
}
pub(super) async fn drain(
    app: &App,
    owner: Uuid,
    context: &Context,
    out: &mut Writer,
) -> Result<()> {
    let subscriptions = context.notifications.snapshot()?;
    if subscriptions.is_empty() {
        return Ok(());
    }
    let mut connection = SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("notification connection")
        .begin()
        .await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let (head, floor) = head(&mut tx, owner).await?;
    let mut pending = false;
    for subscription in subscriptions {
        if !subscription.active() {
            continue;
        }
        let mut cursor = subscription.cursor()?;
        ensure!(cursor.seq >= floor, Fault(15));
        if cursor.seq >= head {
            continue;
        }
        let events = rows(&mut tx, owner, &subscription, cursor, 257).await?;
        let complete = events.len() <= 256;
        for event in events.into_iter().take(256) {
            let details = event.encode(&subscription)?;
            let start = cursor.partial;
            for detail in details.iter().skip(start) {
                // Reserve the optional RopPending marker whenever possible.
                if detail.len() + 3 > out.remaining() {
                    pending = true;
                    break;
                }
                out.raw(detail)?;
                cursor.partial += 1;
            }
            if cursor.partial != details.len() {
                break;
            }
            cursor = Cursor {
                seq: event.seq,
                partial: 0,
            };
        }
        if !pending && complete {
            cursor = Cursor {
                seq: head,
                partial: 0,
            };
        }
        subscription.advance(cursor)?;
        pending |= !complete;
        if pending {
            break;
        }
    }
    tx.commit().await?;
    connection.complete = true;
    if pending && out.remaining() >= 3 {
        out.byte(0x6e)?;
        out.u16(0)?; // This implementation does not link additional sessions.
    }
    context.notifications.changed.notify_waiters();
    Ok(())
}

pub(super) fn cancel(object: &Object) {
    if let Object::Notification { subscription, .. } = object {
        subscription.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn notification_records_use_view_ids_and_documented_conditional_fields() {
        let registration = Registration {
            types: 0x3e,
            scope: None,
        };
        let sub = Subscription::new(
            7,
            0x10203040,
            registration,
            identifiers::short(1).unwrap(),
            99,
        )
        .unwrap();
        let mut event = Event {
            seq: 100,
            kind: "message".into(),
            operation: "destroyed".into(),
            mapi_folder: 2,
            mapi_mid: Some(3),
            mapi_parent: None,
            mapi_old_parent: None,
            mapi_moved: false,
            mapi_new_mail: false,
            mapi_flags: 0,
        };
        let records = event.encode(&sub).unwrap();
        assert_eq!(
            records,
            [vec![
                0x2a, 0x40, 0x30, 0x20, 0x10, 7, 8, 0x80, 1, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0,
                0, 3
            ]]
        );
        event.operation = "created".into();
        event.mapi_new_mail = true;
        let records = event.encode(&sub).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(&records[0][6..8], &[2, 0x80]);
        assert_eq!(&records[0][24..], b"\0\0\0\0\0IPM.Note\0");
        assert_eq!(&records[1][6..8], &[4, 0x80]);
        assert_eq!(&records[1][24..], &[0, 0]);
        event.kind = "folder".into();
        event.mapi_mid = None;
        event.mapi_new_mail = false;
        event.operation = "updated".into();
        event.mapi_moved = true;
        event.mapi_old_parent = Some(4);
        let records = event.encode(&sub).unwrap();
        assert_eq!(records[0].len(), 40);
        assert_eq!(&records[0][6..8], &[0x20, 0]);
        let mut input = Reader::new(&records[0][8..]);
        assert_eq!(input.u64().unwrap(), identifiers::short(2).unwrap());
        assert_eq!(input.u64().unwrap(), identifiers::short(1).unwrap());
        assert_eq!(input.u64().unwrap(), identifiers::short(2).unwrap());
        assert_eq!(input.u64().unwrap(), identifiers::short(4).unwrap());
        input.finish().unwrap();
    }
    #[test]
    fn registration_parses_extended_reserved_and_nonzero_whole_store() {
        let mut input = Reader::new(&[4, 4, 0, 255]);
        let request = Registration::read(&mut input).unwrap();
        assert_eq!(request.types, 0x404);
        assert!(request.scope.is_none());
        input.finish().unwrap();
        assert!(Registration::read(&mut Reader::new(&[4, 4, 1, 1])).is_err());
        assert!(Registration::read(&mut Reader::new(&[4, 0, 0])).is_err());
    }
}
