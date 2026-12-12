//! MS-OXCFXICS synchronization contexts. Input state is immutable once a
//! download starts; checkpoint handles retain a snapshot independent of their
//! parent. The initial checkpoint remains authoritative until delivery ends.
use super::{
    editors::SavingConnection,
    fast_transfer::{self, Cursor, Download, Portion},
    fx_wire::Encoder,
    identifiers,
    properties::{Properties, Value},
    read_flags, replicas,
    rop::Failure,
    store, sync_memory,
    sync_state::{GuidSet, Ranges},
    tables,
};
mod folder_upload;
mod hierarchy_delete;
mod message_move;
use crate::{
    core::{self, App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use sqlx::Acquire;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::BufWriter,
    sync::Arc,
};

pub(super) mod collector;
mod contents;
mod filter;
pub(super) fn matches(restriction: &[u8], props: &Properties) -> Result<bool> {
    Ok(filter::Restriction::parse(restriction)?.matches(props))
}

const MAX_WIRE: usize = 2 * 1024 * 1024;
const MAX_DECODE: usize = 131072 * 64 + 128 * 256 + 8192;
const GIVEN: u32 = 0x40170003;
const SEEN: u32 = 0x67960102;

#[derive(Clone)]
pub(super) struct Configuration {
    pub kind: u8,
    pub options: u8,
    pub flags: u16,
    pub restriction: Vec<u8>,
    pub extra: u32,
    pub tags: Vec<u32>,
}
impl Configuration {
    fn validate(&self) -> Result<()> {
        ensure!(matches!(self.kind, 1 | 2), Failure(0x80070057));
        let allowed = if self.kind == 2 { 0x0103 } else { 0xe1bf };
        ensure!(self.flags & !allowed == 0, Failure(0x80070057));
        if self.kind == 2 {
            ensure!(self.restriction.is_empty(), Failure(0x80070057));
        } else {
            filter::Restriction::parse(&self.restriction)?;
        }
        ensure!(
            (self.flags & 1 != 0) == (self.options & 1 != 0),
            Failure(0x80070057)
        );
        // Exercise the common send-option validation without allocating files.
        let _ = Encoder::new(std::io::sink(), std::io::sink(), self.wire_options(), 1252)?;
        Ok(())
    }
    fn wire_options(&self) -> u8 {
        if self.kind == 1 {
            self.options & !0x10
        } else {
            self.options
        }
    }
}
struct Property {
    value: GuidSet,
    _memory: sync_memory::Charge,
}
type State = Vec<Arc<Property>>;
struct Upload {
    index: usize,
    length: usize,
    bytes: Vec<u8>,
    _memory: sync_memory::Charge,
}
struct Hierarchy {
    cursor: Cursor,
    final_state: State,
    done: bool,
    prepared: Option<(Cursor, bool)>,
}
enum Plan {
    Hierarchy(Hierarchy),
    Contents(contents::Plan),
}
pub(super) struct Context {
    folder: u64,
    configuration: Configuration,
    codepage: u32,
    memory: sync_memory::Account,
    _configuration_memory: sync_memory::Charge,
    state: State,
    pending: Option<Upload>,
    plan: Option<Plan>,
    collector: Option<Arc<collector::Collector>>,
    pub error: Option<u32>,
    pub version: Option<[u16; 3]>,
}
impl Context {
    pub async fn new(
        app: &App,
        user: &User,
        folder: u64,
        configuration: &Configuration,
        codepage: u32,
    ) -> Result<Self> {
        configuration.validate()?;
        ensure!(matches!(codepage, 1252 | 65001), Failure(0x80040102));
        let mut tx = app.pool.begin().await?;
        ensure!(
            store::exists(&mut tx, user.id, folder).await?,
            CoreError::NotFound
        );
        if configuration.kind == 1 {
            ensure!(
                super::messages::mailbox(&mut tx, user.id, folder)
                    .await?
                    .is_some(),
                Failure(0x80040102)
            );
        }
        tx.commit().await?;
        let memory = app.mapi_sessions.sync_memory.account(user.id)?;
        let configuration_memory = memory
            .reserve(1024 + configuration.tags.len() * 4 + configuration.restriction.len() * 4)?;
        let mut configuration = configuration.clone();
        configuration.tags.sort_unstable_by_key(|tag| *tag >> 16);
        configuration.tags.dedup_by_key(|tag| *tag >> 16);
        let empty = Arc::new(Property {
            value: GuidSet::default(),
            _memory: memory.reserve(256)?,
        });
        let state_count = if configuration.kind == 2 { 2 } else { 4 };
        Ok(Self {
            folder,
            configuration,
            codepage,
            memory,
            _configuration_memory: configuration_memory,
            state: vec![empty; state_count],
            pending: None,
            plan: None,
            collector: None,
            error: None,
            version: None,
        })
    }
    pub async fn collecting(
        app: &App,
        user: &User,
        folder: u64,
        contents: bool,
        codepage: u32,
    ) -> Result<Self> {
        let configuration = Configuration {
            kind: if contents { 1 } else { 2 },
            options: 9,
            flags: 1,
            restriction: Vec::new(),
            extra: 0,
            tags: Vec::new(),
        };
        let mut context = Self::new(app, user, folder, &configuration, codepage).await?;
        context.collector = Some(Arc::new(collector::Collector::new(
            folder,
            contents,
            context.memory.clone(),
            context.state.clone(),
        )));
        Ok(context)
    }
    pub fn upload(&self) -> Result<Arc<collector::Collector>> {
        self.collector
            .clone()
            .ok_or_else(|| Failure(0x80040108).into())
    }
    pub fn begin(&mut self, tag: u32, length: usize) -> Result<()> {
        ensure!(
            self.plan.is_none()
                && self.pending.is_none()
                && self
                    .collector
                    .as_ref()
                    .is_none_or(|upload| !upload.started()),
            Failure(0x80040102)
        );
        let index = match tag {
            GIVEN | 0x40170102 if self.collector.is_none() => 0,
            SEEN => 1,
            0x67da0102 if self.configuration.kind == 1 => 2,
            0x67d20102 if self.configuration.kind == 1 => 3,
            _ => return Err(Failure(0x80070057).into()),
        };
        ensure!(length <= MAX_WIRE, Failure(0x8004060c));
        let memory = self.memory.reserve(length + 256)?;
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| CoreError::Quota)?;
        self.pending = Some(Upload {
            index,
            length,
            bytes,
            _memory: memory,
        });
        Ok(())
    }
    pub fn append(&mut self, bytes: &[u8]) -> Result<()> {
        let pending = self.pending.as_mut().ok_or(Failure(0x80040102))?;
        ensure!(
            bytes.len() <= pending.length - pending.bytes.len(),
            Failure(0x80070057)
        );
        pending.bytes.extend_from_slice(bytes);
        Ok(())
    }
    pub async fn end(&mut self, app: &App, user: &User) -> Result<()> {
        let pending = self.pending.as_ref().ok_or(Failure(0x80040102))?;
        ensure!(pending.bytes.len() == pending.length, Failure(0x80070057));
        let charge = self
            .memory
            .reserve((pending.length.saturating_mul(256) + 8192).min(MAX_DECODE))?;
        let cpu = app.cpu_permit()?;
        let pending = self.pending.take().expect("validated pending upload");
        let replica = user.sync_id.to_bytes_le();
        let (index, property) = decode_upload(pending, charge, cpu, replica).await??;
        if let Some(upload) = &self.collector {
            upload.input(index, property.clone())?;
        }
        self.state[index] = property;
        Ok(())
    }
    pub async fn checkpoint(&self, app: &App, user: &User) -> Result<Arc<Download>> {
        let state = if let Some(upload) = &self.collector {
            upload.snapshot()
        } else {
            match &self.plan {
                Some(Plan::Hierarchy(plan)) if plan.done => plan.final_state.clone(),
                Some(Plan::Contents(plan)) if plan.done() => plan.final_state().clone(),
                _ => self.state.clone(),
            }
        };
        let skip = usize::from(self.collector.is_some());
        let memory = self
            .memory
            .reserve(2 * (state.len() - skip) * MAX_WIRE + 65536)?;
        let cpu = app.cpu_permit()?;
        let data = app.mapi_sessions.streams.admit(user.id)?;
        let index = app.mapi_sessions.streams.admit(user.id)?;
        let directory = app.config.data_dir.clone();
        let options = self.configuration.wire_options();
        let codepage = self.codepage;
        tokio::task::spawn_blocking(move || {
            let _memory = memory;
            let _cpu = cpu;
            let mut out = Encoder::new(
                BufWriter::new(data.file(&directory)?),
                BufWriter::new(index.file(&directory)?),
                options,
                codepage,
            )?;
            state_properties(
                &mut out,
                [GIVEN, SEEN, 0x67da0102, 0x67d20102]
                    .into_iter()
                    .zip(state.iter().map(|property| &property.value))
                    .skip(skip),
            )?;
            fast_transfer::finish(out, None, None)
        })
        .await?
    }
    pub async fn prepare(&mut self, app: &App, user: &User, count: usize) -> Result<Portion> {
        ensure!(self.collector.is_none(), Failure(0x80040108));
        ensure!(self.pending.is_none(), Failure(0x80040102));
        if self.plan.is_none() {
            if count == 0 {
                return Ok(Portion {
                    status: 2,
                    progress: 0,
                    total: u16::MAX,
                    bytes: Vec::new(),
                });
            }
            self.plan = Some(if self.configuration.kind == 2 {
                Plan::Hierarchy(self.hierarchy(app, user).await?)
            } else {
                Plan::Contents(
                    contents::Plan::capture(
                        app,
                        user,
                        self.folder,
                        self.configuration.clone(),
                        self.codepage,
                        self.memory.clone(),
                        self.state.clone(),
                    )
                    .await?,
                )
            });
        }
        match self.plan.as_mut().expect("built download") {
            Plan::Hierarchy(plan) => {
                let mut candidate = plan.cursor.clone();
                let portion = candidate.buffer(app, user, count).await?;
                plan.prepared = Some((candidate, portion.status == 3));
                Ok(portion)
            }
            Plan::Contents(plan) => plan.prepare(app, user, count).await,
        }
    }
    pub fn commit(&mut self) {
        match self.plan.as_mut() {
            Some(Plan::Hierarchy(plan)) => {
                if let Some((cursor, done)) = plan.prepared.take() {
                    plan.cursor = cursor;
                    plan.done = done;
                }
            }
            Some(Plan::Contents(plan)) => plan.commit(),
            None => {}
        }
    }
    async fn hierarchy(&self, app: &App, user: &User) -> Result<Hierarchy> {
        let cpu = app.cpu_permit()?;
        let data = app.mapi_sessions.streams.admit(user.id)?;
        let index = app.mapi_sessions.streams.admit(user.id)?;
        let mut connection = SavingConnection {
            connection: Some(app.pool.acquire().await?),
            complete: false,
        };
        let mut tx = connection
            .connection
            .as_mut()
            .expect("hierarchy connection")
            .begin()
            .await?;
        core::lock_owner(&mut tx, user.id).await?;
        // Count path bytes before loading/duplicating metadata. This includes
        // row/property overhead and state-set algebra, not mailbox MIME.
        let estimate:i64=sqlx::query_scalar("SELECT (8388608+COALESCE(sum(4096::bigint+6::bigint*octet_length(path)),0))::bigint FROM(SELECT name path FROM mailboxes WHERE owner_id=$1 UNION ALL SELECT path FROM dav_nodes WHERE owner_id=$1 AND collection AND content_type IN('text/calendar','text/vcard')) f")
            .bind(user.id).fetch_one(&mut *tx).await?;
        let state_bytes = self
            .state
            .iter()
            .map(|property| property.value.storage_bytes())
            .sum::<usize>();
        let estimate = usize::try_from(estimate)
            .map_err(|_| CoreError::Quota)?
            .saturating_add(state_bytes.saturating_mul(8));
        let memory = self.memory.reserve(estimate)?;
        let folders = store::folders(app, &mut tx, user.id).await?;
        ensure!(
            folders.all.iter().any(|folder| folder.id == self.folder),
            CoreError::NotFound
        );
        let counts =
            tables::counts(&mut tx, user.id, &folders.all.iter().collect::<Vec<_>>()).await?;
        tx.commit().await?;
        connection.complete = true;
        // No backend or account fence is retained during file work or network
        // backpressure. Every row below belongs to this one captured view.
        drop(connection);
        let state = self.state.clone();
        let configuration = self.configuration.clone();
        let directory = app.config.data_dir.clone();
        let folder = self.folder;
        let codepage = self.codepage;
        let identity = identifiers::Identity::from(user);
        let (download, final_state) = tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            let mut memory = memory;
            let mut children: HashMap<u64, Vec<usize>> = HashMap::new();
            for (position, entry) in folders.all.iter().enumerate() {
                if let Some(parent) = entry.parent {
                    children.entry(parent).or_default().push(position);
                }
            }
            let mut order = Vec::new();
            let mut pending = children.get(&folder).cloned().unwrap_or_default();
            let mut visited = HashSet::new();
            while let Some(position) = pending.pop() {
                let entry = &folders.all[position];
                ensure!(visited.insert(entry.id), Failure(0x80040109));
                order.push(position);
                if let Some(next) = children.get(&entry.id) {
                    pending.extend_from_slice(next);
                }
            }
            let given = ranges(&state[0].value, identity.replica);
            let seen = ranges(&state[1].value, identity.replica);
            let present = Ranges::values(
                order
                    .iter()
                    .map(|position| {
                        identifiers::counter(folders.all[*position].id).map(|id| id as u64)
                    })
                    .collect::<Result<Vec<_>>>()?,
            )?;
            // Hierarchy removals use IdsetDeleted, including descendants moved
            // outside this subtree. NoLongerInScope is contents-only
            // (MS-OXCFXICS 2.2.4.3.3).
            let deleted = if configuration.flags & 2 == 0 {
                bounded(given.difference(&present))?
            } else {
                Ranges::default()
            };
            let mut sent_ids = Vec::new();
            let mut out = Encoder::new(
                BufWriter::with_capacity(65536, data.file(&directory)?),
                BufWriter::with_capacity(8192, index.file(&directory)?),
                configuration.options,
                codepage,
            )?;
            for position in order {
                let entry = &folders.all[position];
                if seen.contains(entry.change_number as u64) {
                    continue;
                }
                let (total, unread) = counts.get(&entry.source).copied().unwrap_or_default();
                let mut props = tables::folder_properties(
                    identity,
                    entry,
                    0,
                    children.get(&entry.id).map_or(0, Vec::len),
                    total,
                    unread,
                )?;
                if entry.parent == Some(folder) {
                    props.put(0x65e1, Value::Binary(Vec::new()));
                }
                out.marker(0x40120003)?;
                folder_properties(&mut out, &props, &configuration)?;
                sent_ids.push(identifiers::counter(entry.id)? as u64);
            }
            if !deleted.intervals().is_empty() {
                out.marker(0x40130003)?;
                out.binary(
                    0x67e50102,
                    &super::sync_state::IdSet::<u16>(BTreeMap::from([(1, deleted.clone())]))
                        .encode()?,
                )?;
            }
            // Subtract first: a legal full Given set can have a large deleted
            // history while its final state fits easily after those removals.
            let retained = bounded(given.difference(&deleted))?;
            let final_given = bounded(retained.union(&Ranges::values(sent_ids)?))?;
            // This owner-fenced snapshot covers every descendant change through
            // this ceiling. Unused/out-of-scope CN gaps can be compacted; future
            // writes receive larger CNs and remain unseen in the next sync.
            let ceiling = folders
                .all
                .iter()
                .map(|entry| entry.change_number as u64)
                .max()
                .unwrap_or(0);
            let final_seen = bounded(seen.union(&Ranges::new([(0, ceiling)])?))?;
            let final_state = [
                GuidSet::one(identity.replica, final_given),
                GuidSet::one(identity.replica, final_seen),
            ]
            .map(|value| -> Result<_> {
                let charge = memory.split(value.storage_bytes())?;
                Ok(Arc::new(Property {
                    value,
                    _memory: charge,
                }))
            });
            let [given, seen] = final_state;
            let final_state = vec![given?, seen?];
            state_element(&mut out, &final_state)?;
            out.marker(0x40140003)?;
            Ok((fast_transfer::finish(out, None, Some(folder))?, final_state))
        })
        .await??;
        Ok(Hierarchy {
            cursor: Cursor::snapshot(download),
            final_state,
            done: false,
            prepared: None,
        })
    }
}
fn ranges(value: &GuidSet, replica: uuid::Uuid) -> Ranges {
    value
        .0
        .get(&replica.to_bytes_le())
        .cloned()
        .unwrap_or_default()
}
fn state_element<W: std::io::Write, I: std::io::Write>(
    out: &mut Encoder<W, I>,
    state: &State,
) -> Result<()> {
    state_values(out, state.iter().map(|property| &property.value))
}
fn state_values<'a, W: std::io::Write, I: std::io::Write>(
    out: &mut Encoder<W, I>,
    values: impl IntoIterator<Item = &'a GuidSet>,
) -> Result<()> {
    state_properties(
        out,
        [GIVEN, SEEN, 0x67da0102, 0x67d20102]
            .into_iter()
            .zip(values),
    )
}
fn state_properties<'a, W: std::io::Write, I: std::io::Write>(
    out: &mut Encoder<W, I>,
    values: impl IntoIterator<Item = (u32, &'a GuidSet)>,
) -> Result<()> {
    out.marker(0x403a0003)?;
    // Given keeps its Integer32 tag but serializes a Binary value.
    for (tag, value) in values {
        out.binary(tag, &value.encode()?)?;
    }
    out.marker(0x403b0003)
}
fn folder_properties<W: std::io::Write, I: std::io::Write>(
    out: &mut Encoder<W, I>,
    props: &Properties,
    configuration: &Configuration,
) -> Result<()> {
    for tag in props.tags(true) {
        let id = (tag >> 16) as u16;
        let mandatory = matches!(id, 0x65e0 | 0x65e1 | 0x3008 | 0x65e2 | 0x65e3 | 0x3001);
        let extra = match id {
            0x6748 => configuration.extra & 1 != 0,
            0x6749 => configuration.extra & 1 != 0 || configuration.flags & 0x100 != 0,
            _ => false,
        };
        if !mandatory
            && !extra
            && ((0x6600..=0x67ff).contains(&id)
                || configuration
                    .tags
                    .binary_search_by_key(&(tag >> 16), |value| *value >> 16)
                    .is_ok())
        {
            continue;
        }
        out.property(tag, props.value(tag, true).ok_or(CoreError::NotFound)?.1)?;
    }
    Ok(())
}

fn bounded(result: Result<Ranges>) -> Result<Ranges> {
    result.map_err(|_| Failure(0x8004060c).into())
}
fn decode_upload(
    pending: Upload,
    charge: sync_memory::Charge,
    cpu: tokio::sync::OwnedSemaphorePermit,
    replica: [u8; 16],
) -> tokio::task::JoinHandle<Result<(usize, Arc<Property>)>> {
    // Calling a consuming method captures the entire upload. Capturing only
    // pending.bytes/index would drop its unused wire-memory charge in the
    // caller while the blocking task can still be queued or running.
    tokio::task::spawn_blocking(move || pending.decode(charge, cpu, replica))
}
impl Upload {
    fn decode(
        self,
        mut charge: sync_memory::Charge,
        cpu: tokio::sync::OwnedSemaphorePermit,
        replica: [u8; 16],
    ) -> Result<(usize, Arc<Property>)> {
        let _cpu = cpu;
        let value = GuidSet::decode(&self.bytes).map_err(|_| Failure(0x80070057))?;
        ensure!(
            value.0.keys().all(|guid| *guid == replica),
            Failure(0x80040109)
        );
        charge.retain(value.storage_bytes())?;
        Ok((
            self.index,
            Arc::new(Property {
                value,
                _memory: charge,
            }),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_queued_decoder_retains_wire_memory_and_cpu_admission() {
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
        let memory = budgets.account(uuid::Uuid::new_v4()).unwrap();
        let before = memory.available();
        let replica = uuid::Uuid::new_v4().to_bytes_le();
        let mut bytes = replica.to_vec();
        bytes.extend_from_slice(&[6, 0, 0, 0, 0, 0, 1, 0]);
        let wire = bytes.len() + 256;
        let decoding = 8192 + bytes.len() * 256;
        let upload = Upload {
            index: 0,
            length: bytes.len(),
            bytes,
            _memory: memory.reserve(wire).unwrap(),
        };
        let charge = memory.reserve(decoding).unwrap();
        let cpus = Arc::new(tokio::sync::Semaphore::new(1));
        let cpu = cpus.clone().try_acquire_owned().unwrap();
        let task = {
            let _entered = runtime.enter();
            decode_upload(upload, charge, cpu, replica)
        };
        // Dropping the join handle models a cancelled request while the owned
        // blocking task is queued, before it has had a chance to parse bytes.
        drop(task);
        assert_eq!(
            memory.available(),
            (before.0 - wire - decoding, before.1 - wire - decoding)
        );
        assert_eq!(cpus.available_permits(), 0);
        release_tx.send(()).unwrap();
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        assert_eq!(memory.available(), before);
        assert_eq!(cpus.available_permits(), 1);
    }
}
