//! Contents differences use a bounded metadata capture and one immutable MIME
//! item at a time. Prepared offsets become authoritative only after ROP output.
use super::super::{fast_transfer::Synchronized, messages};
use super::*;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[derive(Clone, sqlx::FromRow)]
struct Record {
    id: i64,
    cn: i64,
    rcn: i64,
    size: i64,
    seen: bool,
    flags: i64,
    received: DateTime<Utc>,
    modified: DateTime<Utc>,
    modified_ticks: Option<i64>,
    transfer_count: i32,
    transfer_size: i64,
}
impl Record {
    fn properties(&self) -> Properties {
        let mut props = Properties::default();
        props.put(0x0e06, Value::Time(messages::filetime(self.received)));
        props.put(
            0x3008,
            Value::Time(
                self.modified_ticks
                    .map_or_else(|| messages::filetime(self.modified), |ticks| ticks as u64),
            ),
        );
        props.put(
            0x0e08,
            Value::Int(self.size.clamp(0, u32::MAX as i64) as u32),
        );
        props.put(0x0e08, Value::Long(self.size.max(0) as u64));
        props.put(0x67aa, Value::Bool(false));
        props.put(0x0e07, Value::Int(self.flags as u32));
        props
    }
}
#[derive(Clone)]
struct Row {
    record: Record,
    selected: bool,
    sent: bool,
    gone: bool,
    outside: bool,
}
enum End {
    Start,
    Message(usize, Synchronized),
    Final,
}
struct Piece {
    cursor: Cursor,
    end: End,
}
pub(super) struct Plan {
    folder: u64,
    mailbox: Uuid,
    configuration: Configuration,
    codepage: u32,
    work: Option<Arc<sync_memory::Charge>>,
    initial: State,
    final_state: Option<State>,
    rows: Vec<Row>,
    given: Ranges,
    seen: Ranges,
    read: Ranges,
    deleted: Ranges,
    outside: Ranges,
    ceiling: u64,
    read_ceiling: u64,
    sent: Vec<Synchronized>,
    next: usize,
    started: bool,
    done: bool,
    current: Option<Piece>,
    prepared: Option<(Cursor, bool)>,
    prefix: Option<tokio::task::JoinHandle<Result<Arc<Download>>>>,
    footer: Option<tokio::task::JoinHandle<Result<Encoded>>>,
    checked: usize,
    live: HashSet<i64>,
}
impl Plan {
    pub async fn capture(
        app: &App,
        user: &User,
        folder: u64,
        configuration: Configuration,
        codepage: u32,
        account: sync_memory::Account,
        initial: State,
    ) -> Result<Self> {
        let cpu = app.cpu_permit()?;
        let mut connection = SavingConnection {
            connection: Some(app.pool.acquire().await?),
            complete: false,
        };
        let mut tx = connection
            .connection
            .as_mut()
            .expect("contents connection")
            .begin()
            .await?;
        core::lock_owner(&mut tx, user.id).await?;
        let mailbox = messages::mailbox(&mut tx, user.id, folder)
            .await?
            .ok_or(Failure(0x80040102))?;
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2",
        )
        .bind(user.id)
        .bind(mailbox)
        .fetch_one(&mut *tx)
        .await?;
        ensure!((0..=100000).contains(&count), CoreError::Quota);
        let states = [0, 1, 3]
            .iter()
            .map(|index| initial[*index].value.storage_bytes())
            .sum::<usize>();
        let work =
            account.reserve(8 * 1024 * 1024 + count as usize * 384 + states.saturating_mul(4))?;
        let records:Vec<Record>=sqlx::query_as("SELECT mm.mapi_id id,m.mapi_change_number cn,mm.mapi_read_number rcn,m.size,'\\Seen'=ANY(mm.flags) seen,(CASE WHEN '\\Seen'=ANY(mm.flags) THEN 1 ELSE 0 END+CASE WHEN '\\Draft'=ANY(mm.flags) THEN 8 ELSE 0 END+CASE WHEN b.has_attachment THEN 16 ELSE 0 END)::bigint flags,m.received_at received,m.mapi_modified_at modified,m.mapi_modified_ticks modified_ticks,CASE WHEN x.properties#>>'{mapiConflicts,counter}'=m.mapi_change_number::text THEN (x.properties#>>'{mapiConflicts,normal_count}')::integer ELSE 1 END transfer_count,CASE WHEN x.properties#>>'{mapiConflicts,counter}'=m.mapi_change_number::text THEN (x.properties#>>'{mapiConflicts,normal_size}')::bigint ELSE m.size END transfer_size FROM mailbox_messages mm JOIN messages m ON m.owner_id=mm.owner_id AND m.id=mm.message_id JOIN blob_mail_index b ON b.blob_id=m.blob_id LEFT JOIN exchange_objects x ON x.owner_id=m.owner_id AND x.kind='message' AND x.source_id=m.id AND NOT x.deleted WHERE mm.owner_id=$1 AND mm.mailbox_id=$2 ORDER BY mm.mapi_id LIMIT 100001").bind(user.id).bind(mailbox).fetch_all(&mut *tx).await?;
        ensure!(records.len() <= 100000, CoreError::Quota);
        tx.commit().await?;
        connection.complete = true;
        drop(connection);
        let replica = user.sync_id;
        tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let restriction = filter::Restriction::parse(&configuration.restriction)?;
            let given = ranges(&initial[0].value, replica);
            let seen = ranges(&initial[1].value, replica);
            let read = ranges(&initial[3].value, replica);
            let present = Ranges::values(records.iter().map(|row| row.id as u64))?;
            let mut rows = records
                .into_iter()
                .map(|record| Row {
                    selected: restriction.matches(&record.properties()),
                    record,
                    sent: false,
                    gone: false,
                    outside: false,
                })
                .collect::<Vec<_>>();
            let in_scope = Ranges::values(
                rows.iter()
                    .filter(|row| row.selected)
                    .map(|row| row.record.id as u64),
            )?;
            let deleted = if configuration.flags & 2 == 0 {
                bounded(given.difference(&present))?
            } else {
                Ranges::default()
            };
            let outside = if configuration.flags & 6 == 0 {
                bounded(bounded(given.intersection(&present))?.difference(&in_scope))?
            } else {
                Ranges::default()
            };
            let ceiling = rows
                .iter()
                .map(|row| row.record.cn as u64)
                .max()
                .unwrap_or(0);
            let read_ceiling = rows
                .iter()
                .map(|row| row.record.rcn as u64)
                .max()
                .unwrap_or(0);
            if configuration.extra & 8 != 0 {
                rows.sort_unstable_by_key(|row| {
                    (std::cmp::Reverse(row.record.received), row.record.id)
                });
            }
            let sent = Vec::with_capacity(rows.len());
            Ok(Self {
                folder,
                mailbox,
                configuration,
                codepage,
                work: Some(Arc::new(work)),
                initial,
                final_state: None,
                rows,
                given,
                seen,
                read,
                deleted,
                outside,
                ceiling,
                read_ceiling,
                sent,
                next: 0,
                started: false,
                done: false,
                current: None,
                prepared: None,
                prefix: None,
                footer: None,
                checked: 0,
                live: HashSet::new(),
            })
        })
        .await?
    }
    pub fn done(&self) -> bool {
        self.done
    }
    pub fn final_state(&self) -> &State {
        self.final_state.as_ref().expect("completed contents state")
    }
    async fn validate(&self, app: &App, user: &User) -> Result<()> {
        let mut tx = app.pool.begin().await?;
        ensure!(
            messages::mailbox(&mut tx, user.id, self.folder).await? == Some(self.mailbox),
            CoreError::NotFound
        );
        tx.commit().await?;
        Ok(())
    }
    pub async fn prepare(&mut self, app: &App, user: &User, count: usize) -> Result<Portion> {
        self.prepared = None;
        self.validate(app, user).await?;
        if self.done {
            return Ok(portion(3, u16::MAX, Vec::new()));
        }
        if self.current.is_none() && count == 0 {
            return Ok(portion(2, self.progress(), Vec::new()));
        }
        if !self.started && self.configuration.flags & 0x8000 != 0 {
            let count = self
                .rows
                .iter()
                .filter(|row| self.changed(row))
                .map(|row| row.record.transfer_count.clamp(1, 8) as u32)
                .sum::<u32>();
            let size = self
                .rows
                .iter()
                .filter(|row| self.changed(row))
                .map(|row| row.record.transfer_size.max(0) as u64)
                .sum::<u64>();
            if self.prefix.is_none() {
                self.prefix = Some(self.small(app, user, move |out| {
                    let mut progress = Vec::with_capacity(32);
                    progress.extend_from_slice(&0u32.to_le_bytes());
                    progress.extend_from_slice(&0u32.to_le_bytes());
                    progress.extend_from_slice(&0u64.to_le_bytes());
                    progress.extend_from_slice(&count.to_le_bytes());
                    progress.extend_from_slice(&0u32.to_le_bytes());
                    progress.extend_from_slice(&size.to_le_bytes());
                    out.marker(0x4074000b)?;
                    out.binary(0x102, &progress)
                })?);
            }
            let download = receive_worker(&mut self.prefix).await?;
            self.current = Some(Piece {
                cursor: Cursor::snapshot(download),
                end: End::Start,
            });
            self.started = true;
        } else {
            self.started = true;
        }
        while self.current.is_none() && self.next < self.rows.len() {
            if !self.changed(&self.rows[self.next]) {
                self.next += 1;
                continue;
            }
            if self.next >= self.checked {
                let checked = (self.next + 128).min(self.rows.len());
                let ids = self.rows[self.next..checked]
                    .iter()
                    .map(|row| row.record.id)
                    .collect::<Vec<_>>();
                let live=sqlx::query_scalar("SELECT mapi_id FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND mapi_id=ANY($3)").bind(user.id).bind(self.mailbox).bind(ids).fetch_all(&app.pool).await?.into_iter().collect();
                // A failed or cancelled lookup must leave the batch pending.
                // Otherwise its retry would treat the previous live set as a
                // successful result and falsely report still-live messages gone.
                self.live = live;
                self.checked = checked;
            }
            if !self.live.contains(&self.rows[self.next].record.id) {
                self.rows[self.next].gone = true;
                self.next += 1;
                continue;
            }
            let mid = identifiers::short(self.rows[self.next].record.id)?;
            match fast_transfer::synchronize(
                app,
                user,
                self.folder,
                mid,
                self.configuration.clone(),
                self.codepage,
            )
            .await
            {
                Ok(Some((download, actual))) => {
                    self.current = Some(Piece {
                        cursor: Cursor::snapshot(download),
                        end: End::Message(self.next, actual),
                    })
                }
                Ok(None) => {
                    self.rows[self.next].outside = true;
                    self.next += 1;
                }
                Err(error) if matches!(core::classify_error(&error), Some(CoreError::NotFound)) => {
                    self.rows[self.next].gone = true;
                    self.next += 1;
                }
                Err(error) => return Err(error),
            }
        }
        if self.current.is_none() {
            self.finish(app, user).await?;
        }
        let piece = self.current.as_ref().expect("contents piece");
        let mut cursor = piece.cursor.clone();
        let mut result = cursor.buffer(app, user, count).await?;
        let complete = result.status == 3;
        result.status = if complete && matches!(piece.end, End::Final) {
            3
        } else if result.bytes.is_empty() {
            2
        } else {
            1
        };
        result.progress = if result.status == 3 {
            u16::MAX
        } else {
            self.progress()
        };
        self.prepared = Some((cursor, complete));
        Ok(result)
    }
    pub fn commit(&mut self) {
        if let Some((cursor, complete)) = self.prepared.take() {
            let piece = self.current.as_mut().expect("prepared contents piece");
            piece.cursor = cursor;
            if complete {
                match self.current.take().expect("completed piece").end {
                    End::Start => {}
                    End::Message(index, actual) => {
                        self.rows[index].sent = true;
                        self.sent.push(actual);
                        self.next = index + 1;
                    }
                    End::Final => {
                        self.done = true;
                        self.rows = Vec::new();
                        self.sent = Vec::new();
                        self.live = HashSet::new();
                        self.given = Ranges::default();
                        self.seen = Ranges::default();
                        self.read = Ranges::default();
                        self.deleted = Ranges::default();
                        self.outside = Ranges::default();
                        self.work.take();
                    }
                }
            }
        }
    }
    fn changed(&self, row: &Row) -> bool {
        self.configuration.flags & 0x20 != 0
            && row.selected
            && !self.seen.contains(row.record.cn as u64)
    }
    fn progress(&self) -> u16 {
        ((self.next as u64 * 65534) / (self.rows.len().max(1) as u64)) as u16
    }
    fn small(
        &self,
        app: &App,
        user: &User,
        write: impl FnOnce(
            &mut Encoder<
                BufWriter<super::super::streams::Staging>,
                BufWriter<super::super::streams::Staging>,
            >,
        ) -> Result<()>
        + Send
        + 'static,
    ) -> Result<tokio::task::JoinHandle<Result<Arc<Download>>>> {
        let cpu = app.cpu_permit()?;
        let data = app.mapi_sessions.streams.admit(user.id)?;
        let index = app.mapi_sessions.streams.admit(user.id)?;
        let work = self.work.as_ref().expect("contents work").clone();
        let directory = app.config.data_dir.clone();
        let options = self.configuration.wire_options();
        let codepage = self.codepage;
        Ok(tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let _work = work;
            let mut out = Encoder::new(
                BufWriter::new(data.file(&directory)?),
                BufWriter::new(index.file(&directory)?),
                options,
                codepage,
            )?;
            write(&mut out)?;
            fast_transfer::finish(out, None, None)
        }))
    }
    async fn finish(&mut self, app: &App, user: &User) -> Result<()> {
        if self.footer.is_none() {
            let cpu = app.cpu_permit()?;
            let data = app.mapi_sessions.streams.admit(user.id)?;
            let index = app.mapi_sessions.streams.admit(user.id)?;
            // The owned input and result retain admission when the context is
            // released. While it lives, keep the same worker across cancelled
            // waits so retries cannot duplicate the metadata under one charge.
            let footer = Footer {
                rows: self.rows.clone(),
                sent: self.sent.clone(),
                given: self.given.clone(),
                seen: self.seen.clone(),
                read: self.read.clone(),
                deleted: self.deleted.clone(),
                outside: self.outside.clone(),
                ceiling: self.ceiling,
                read_ceiling: self.read_ceiling,
                initial: self.initial.clone(),
                configuration: self.configuration.clone(),
                memory: self.work.as_ref().expect("contents memory").clone(),
            };
            self.footer = Some(encode_footer(
                footer,
                app.config.data_dir.clone(),
                self.codepage,
                user.sync_id,
                data,
                index,
                cpu,
            ));
        }
        let encoded = receive_worker(&mut self.footer).await?;
        let Encoded {
            download,
            values,
            memory,
        } = encoded;
        drop(memory);
        let mut state = self.initial.clone();
        for (index, value) in values {
            let charge = Arc::get_mut(self.work.as_mut().expect("contents memory"))
                .expect("one contents worker")
                .split(value.storage_bytes())?;
            state[index] = Arc::new(Property {
                value,
                _memory: charge,
            });
        }
        self.final_state = Some(state);
        self.current = Some(Piece {
            cursor: Cursor::snapshot(download),
            end: End::Final,
        });
        Ok(())
    }
}
fn portion(status: u16, progress: u16, bytes: Vec<u8>) -> Portion {
    Portion {
        status,
        progress,
        total: u16::MAX,
        bytes,
    }
}
fn idset<W: std::io::Write, I: std::io::Write>(
    out: &mut Encoder<W, I>,
    tag: u32,
    value: &Ranges,
) -> Result<()> {
    if !value.intervals().is_empty() {
        out.binary(
            tag,
            &super::super::sync_state::IdSet::<u16>(BTreeMap::from([(1, value.clone())]))
                .encode()?,
        )?;
    }
    Ok(())
}

struct Footer {
    rows: Vec<Row>,
    sent: Vec<Synchronized>,
    given: Ranges,
    seen: Ranges,
    read: Ranges,
    deleted: Ranges,
    outside: Ranges,
    ceiling: u64,
    read_ceiling: u64,
    initial: State,
    configuration: Configuration,
    // Last field: copied metadata is destroyed before its charge.
    memory: Arc<sync_memory::Charge>,
}
struct Encoded {
    download: Arc<Download>,
    values: Vec<(usize, GuidSet)>,
    memory: Arc<sync_memory::Charge>,
}
async fn receive_worker<T>(worker: &mut Option<tokio::task::JoinHandle<Result<T>>>) -> Result<T> {
    let result = worker.as_mut().expect("started contents worker").await;
    worker.take();
    result?
}
fn encode_footer(
    footer: Footer,
    directory: std::path::PathBuf,
    codepage: u32,
    replica: Uuid,
    data: super::super::streams::Admission,
    index: super::super::streams::Admission,
    cpu: tokio::sync::OwnedSemaphorePermit,
) -> tokio::task::JoinHandle<Result<Encoded>> {
    // Consuming Footer captures its complete allocation charge, not just the
    // individual vectors read by the encoder.
    tokio::task::spawn_blocking(move || {
        let _cpu = cpu;
        footer.encode(directory, codepage, replica, data, index)
    })
}
impl Footer {
    fn encode(
        self,
        directory: std::path::PathBuf,
        codepage: u32,
        replica: Uuid,
        data: super::super::streams::Admission,
        index: super::super::streams::Admission,
    ) -> Result<Encoded> {
        let mut deleted = self.deleted.clone();
        let mut outside = self.outside.clone();
        if self.configuration.flags & 2 == 0 {
            deleted = bounded(
                deleted.union(&Ranges::values(
                    self.rows
                        .iter()
                        .filter(|row| row.gone && self.given.contains(row.record.id as u64))
                        .map(|row| row.record.id as u64),
                )?),
            )?;
            if self.configuration.flags & 4 == 0 {
                outside = bounded(
                    outside.union(&Ranges::values(
                        self.rows
                            .iter()
                            .filter(|row| row.outside && self.given.contains(row.record.id as u64))
                            .map(|row| row.record.id as u64),
                    )?),
                )?;
            }
        }
        let removed = bounded(deleted.union(&outside))?;
        let final_given = bounded(
            bounded(self.given.difference(&removed))?
                .union(&Ranges::values(self.sent.iter().map(|row| row.id))?),
        )?;
        let sent_cn = Ranges::values(self.sent.iter().map(|row| row.change))?;
        let current_cn = Ranges::values(self.rows.iter().map(|row| row.record.cn as u64))?;
        let free_cn = bounded(Ranges::new([(0, self.ceiling)])?.difference(&current_cn))?;
        let final_seen = bounded(Ranges::union_all(&[&self.seen, &sent_cn, &free_cn]))?;
        let mut reads = Vec::new();
        let mut unreads = Vec::new();
        let mut read_cn = self.sent.iter().map(|row| row.read).collect::<Vec<_>>();
        if self.configuration.flags & 8 != 0 {
            for row in &self.rows {
                let id = row.record.id as u64;
                if row.selected
                    && !row.sent
                    && !row.gone
                    && !row.outside
                    && self.given.contains(id)
                    && !removed.contains(id)
                    && !self.read.contains(row.record.rcn as u64)
                {
                    if row.record.seen {
                        reads.push(id);
                    } else {
                        unreads.push(id);
                    }
                    read_cn.push(row.record.rcn as u64);
                }
            }
        }
        let current_read = Ranges::values(self.rows.iter().map(|row| row.record.rcn as u64))?;
        let free_read = bounded(Ranges::new([(0, self.read_ceiling)])?.difference(&current_read))?;
        let read_cn = Ranges::values(read_cn)?;
        let final_read = bounded(Ranges::union_all(&[&self.read, &read_cn, &free_read]))?;

        let values = vec![
            (0, GuidSet::one(replica, final_given)),
            (1, GuidSet::one(replica, final_seen)),
            (3, GuidSet::one(replica, final_read)),
        ];
        let read = Ranges::values(reads)?;
        let unread = Ranges::values(unreads)?;
        let mut out = Encoder::new(
            BufWriter::new(data.file(&directory)?),
            BufWriter::new(index.file(&directory)?),
            self.configuration.wire_options(),
            codepage,
        )?;
        if !deleted.intervals().is_empty() || !outside.intervals().is_empty() {
            out.marker(0x40130003)?;
            for (tag, value) in [(0x67e50102, &deleted), (0x40210102, &outside)] {
                idset(&mut out, tag, value)?;
            }
        }
        if !read.intervals().is_empty() || !unread.intervals().is_empty() {
            out.marker(0x402f0003)?;
            for (tag, value) in [(0x402d0102, &read), (0x402e0102, &unread)] {
                idset(&mut out, tag, value)?;
            }
        }
        state_values(
            &mut out,
            [
                &values[0].1,
                &values[1].1,
                &self.initial[2].value,
                &values[2].1,
            ],
        )?;
        out.marker(0x40140003)?;
        Ok(Encoded {
            download: fast_transfer::finish(out, None, None)?,
            values,
            memory: self.memory,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_wait_preserves_the_original_pending_worker() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let mut worker: Option<tokio::task::JoinHandle<Result<()>>> =
            Some(runtime.spawn_blocking(move || {
                release_rx.recv().unwrap();
                Err(Failure(0x8004010b).into())
            }));
        runtime.block_on(async {
            let mut wait = std::pin::pin!(receive_worker(&mut worker));
            std::future::poll_fn(|context| {
                assert!(std::future::Future::poll(wait.as_mut(), context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
        });
        assert!(worker.is_some(), "cancellation detached the encoder worker");
        release_tx.send(()).unwrap();
        let result = runtime.block_on(receive_worker(&mut worker));
        assert_eq!(
            result.err().unwrap().downcast_ref::<Failure>().unwrap().0,
            0x8004010b
        );
        assert!(worker.is_none());
    }
    #[test]
    fn cancelled_queued_footer_keeps_metadata_memory_and_cpu_until_work_finishes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let _blocker = runtime.spawn_blocking(move || {
            started_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .unwrap();
        let budgets = sync_memory::Budgets::default();
        let owner = Uuid::new_v4();
        let account = budgets.account(owner).unwrap();
        let before = account.available();
        let empty = Arc::new(Property {
            value: GuidSet::default(),
            _memory: account.reserve(256).unwrap(),
        });
        let footer = Footer {
            rows: Vec::new(),
            sent: Vec::new(),
            given: Ranges::default(),
            seen: Ranges::default(),
            read: Ranges::default(),
            deleted: Ranges::default(),
            outside: Ranges::default(),
            ceiling: 0,
            read_ceiling: 0,
            initial: vec![empty; 4],
            configuration: Configuration {
                kind: 1,
                options: 9,
                flags: 1,
                restriction: Vec::new(),
                extra: 0,
                tags: Vec::new(),
            },
            memory: Arc::new(account.reserve(8192).unwrap()),
        };
        let files = super::super::super::streams::Budgets::default();
        let directory = tempfile::tempdir().unwrap();
        let cpus = Arc::new(tokio::sync::Semaphore::new(1));
        let cpu = cpus.clone().try_acquire_owned().unwrap();
        let worker = {
            let _entered = runtime.enter();
            encode_footer(
                footer,
                directory.path().to_path_buf(),
                1252,
                owner,
                files.admit(owner).unwrap(),
                files.admit(owner).unwrap(),
                cpu,
            )
        };
        drop(worker);
        assert_eq!(
            account.available(),
            (before.0 - 8192 - 256, before.1 - 8192 - 256)
        );
        assert_eq!(cpus.available_permits(), 0);
        release_tx.send(()).unwrap();
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        assert_eq!(account.available(), before);
        assert_eq!(cpus.available_permits(), 1);
    }
}
