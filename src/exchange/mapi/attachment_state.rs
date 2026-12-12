//! Private attachment revisions belong to the open message, not the database.
//! Child saves stage immutable bytes; only the containing message persists them.
use super::{
    attachment_edit, attachments,
    editors::{Editor, Memory, value_bytes},
    properties::{Input, Properties, Value},
    rop::Failure,
    streams,
};
use crate::{
    core::{App, CoreError},
    jmap::interop,
    model::User,
};
use anyhow::{Result, ensure};
use serde_json::{Value as Json, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use uuid::Uuid;

const MAXIMUM: usize = 128;
#[derive(Clone)]
struct Base {
    number: u32,
    fingerprint: String,
    mime: Json,
    extras: BTreeMap<u16, Value>,
    part_id: u32,
    record: Vec<u8>,
}
pub(super) struct Snapshot {
    properties: Properties,
    body: Arc<streams::Buffer>,
    key: String,
    _memory: Memory,
}
pub(super) struct Plan {
    source: Option<Uuid>,
    base: Vec<Base>,
    pending: BTreeMap<u32, Option<Arc<Snapshot>>>,
}
pub(super) struct Ready {
    base: Vec<Base>,
}
#[derive(Default)]
struct State {
    initialized: bool,
    source: Option<Uuid>,
    base: Vec<Base>,
    next: u32,
    pending: BTreeMap<u32, Option<Arc<Snapshot>>>,
    reserved: BTreeMap<u32, Weak<Token>>,
    revisions: BTreeMap<u32, u64>,
    memory: Option<Memory>,
}
#[derive(Default)]
pub(super) struct Set {
    state: Mutex<State>,
    leases: AtomicUsize,
    epoch: AtomicU64,
}
pub(super) struct Lease {
    pub root: Arc<Editor>,
    _token: Arc<Token>,
    epoch: u64,
}
impl Lease {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.epoch == self.root.attachments.epoch.load(Ordering::Acquire),
            Failure(0x80040109)
        );
        Ok(())
    }
}
struct Token {
    created: u64,
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.root.attachments.leases.fetch_sub(1, Ordering::AcqRel);
    }
}
impl Set {
    pub fn changed(&self) -> Result<bool> {
        Ok(!self
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .pending
            .is_empty())
    }
    pub fn plan(&self) -> Result<Option<Plan>> {
        let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        Ok(state.initialized.then(|| Plan {
            source: state.source,
            base: state.base.clone(),
            pending: state.pending.clone(),
        }))
    }
    pub fn commit(&self, ready: Ready, blob: Uuid) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        state.base = ready.base;
        for base in &mut state.base {
            base.mime["blobId"] = crate::jmap::types::BlobId::whole(blob)
                .child(base.part_id)?
                .to_string()
                .into();
        }
        state.source = Some(blob);
        state.pending.clear();
        let size = state_bytes(&state);
        state
            .memory
            .as_mut()
            .expect("initialized attachments")
            .resize(size)?;
        Ok(())
    }
    pub fn commit_conflict(&self, ready: Ready, blob: Uuid) -> Result<()> {
        // The temporary winning message can have a completely different
        // attachment layout. Old child editors must never retarget by ordinal.
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.commit(ready, blob)?;
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        state.next = state.base.len() as u32;
        state.reserved.clear();
        state.revisions.clear();
        let bytes = state_bytes(&state);
        state
            .memory
            .as_mut()
            .expect("initialized attachments")
            .resize(bytes)?;
        Ok(())
    }
    pub fn lease(root: &Arc<Editor>) -> Lease {
        root.attachments.leases.fetch_add(1, Ordering::AcqRel);
        Lease {
            root: root.clone(),
            epoch: root.attachments.epoch.load(Ordering::Acquire),
            _token: Arc::new(Token {
                created: super::messages::filetime(chrono::Utc::now()),
            }),
        }
    }
    pub fn retained(&self) -> Result<bool> {
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        state.reserved.retain(|_, token| token.strong_count() > 0);
        let live = state
            .base
            .iter()
            .map(|base| base.number)
            .chain(state.pending.keys().copied())
            .chain(state.reserved.keys().copied())
            .collect::<std::collections::BTreeSet<_>>();
        state.revisions.retain(|number, _| live.contains(number));
        let size = state_bytes(&state);
        if let Some(memory) = &mut state.memory {
            memory.resize(size)?;
        }
        Ok(self.leases.load(Ordering::Acquire) > 0 || !state.pending.is_empty())
    }
    pub fn has_attachments(&self) -> Result<Option<bool>> {
        let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        Ok(state.initialized.then(|| {
            state
                .base
                .iter()
                .any(|base| !state.pending.get(&base.number).is_some_and(Option::is_none))
                || state.pending.values().any(Option::is_some)
                || state.reserved.iter().any(|(number, token)| {
                    token.strong_count() > 0
                        && !state.pending.get(number).is_some_and(Option::is_none)
                })
        }))
    }
    pub async fn initialize(root: &Arc<Editor>, app: &App, user: &User) -> Result<()> {
        root.validate(app, user).await?;
        if root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .initialized
        {
            return Ok(());
        }
        let saved = root.saved()?;
        let (base, source) = if let Some(saved) = saved {
            let mut tx = app.pool.begin().await?;
            let item = super::messages::open(&mut tx, user.id, root.folder, saved.mid).await?;
            ensure!(item.blob_id == saved.blob, Failure(0x80040109));
            let (record_root, stored): (Uuid, Option<Json>) = sqlx::query_as("SELECT public_id,properties->'mapiAttachments' FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted")
                .bind(user.id).bind(item.id).fetch_optional(&mut *tx).await?.unwrap_or((item.id,None));
            tx.commit().await?;
            let source = attachments::Source {
                folder: root.folder,
                mid: saved.mid,
                blob: saved.blob,
                message: 0,
            };
            let held = root.clone();
            let base = attachments::load(app, user, source)
                .await?
                .run(move |raw, _| {
                    let _held = held;
                    inspect(raw, source.blob, record_root, stored.as_ref())
                })
                .await?;
            (base, Some(saved.blob))
        } else {
            (Vec::new(), None)
        };
        let size = layout_bytes(&base);
        let memory = root.reserve_metadata(size)?;
        let mut state = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?;
        if !state.initialized {
            state.next = base.len() as u32;
            state.base = base;
            state.source = source;
            state.memory = Some(memory);
            state.initialized = true;
        }
        Ok(())
    }
    pub async fn numbers(root: &Arc<Editor>, app: &App, user: &User) -> Result<Vec<u32>> {
        Self::initialize(root, app, user).await?;
        root.validate(app, user).await?;
        let mut state = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?;
        state.reserved.retain(|_, token| token.strong_count() > 0);
        let mut ids = state
            .base
            .iter()
            .map(|base| base.number)
            .chain(state.reserved.keys().copied())
            .chain(
                state
                    .pending
                    .iter()
                    .filter_map(|(id, value)| value.as_ref().map(|_| *id)),
            )
            .collect::<std::collections::BTreeSet<_>>();
        for (number, value) in &state.pending {
            if value.is_none() {
                ids.remove(number);
            }
        }
        Ok(ids.into_iter().collect())
    }
    fn entry(root: &Arc<Editor>, number: u32) -> Result<Entry> {
        let saved = root.saved()?;
        let state = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?;
        if let Some(value) = state.pending.get(&number) {
            return value
                .clone()
                .map(Entry::Staged)
                .ok_or_else(|| CoreError::NotFound.into());
        }
        if let Some((ordinal, base)) = state
            .base
            .iter()
            .enumerate()
            .find(|(_, base)| base.number == number)
        {
            let saved = saved.ok_or(Failure(0x80040109))?;
            ensure!(state.source == Some(saved.blob), Failure(0x80040109));
            return Ok(Entry::Stored {
                source: attachments::Source {
                    folder: root.folder,
                    mid: saved.mid,
                    blob: saved.blob,
                    message: 0,
                },
                ordinal: ordinal as u32,
                extras: base.extras.clone(),
                record: base.record.clone(),
            });
        }
        ensure!(
            state
                .reserved
                .get(&number)
                .is_some_and(|token| token.strong_count() > 0),
            CoreError::NotFound
        );
        let token = state
            .reserved
            .get(&number)
            .and_then(Weak::upgrade)
            .ok_or(CoreError::NotFound)?;
        Ok(Entry::New {
            created: token.created,
        })
    }
    pub fn revision(root: &Arc<Editor>, number: u32) -> Result<u64> {
        Self::entry(root, number)?;
        Ok(*root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .revisions
            .get(&number)
            .unwrap_or(&0))
    }
    pub async fn properties(
        root: &Arc<Editor>,
        app: &App,
        user: &User,
        number: u32,
        writable: bool,
    ) -> Result<Properties> {
        Self::properties_batch(root, app, user, &[number], writable)
            .await?
            .pop()
            .ok_or_else(|| CoreError::NotFound.into())
    }
    pub async fn properties_batch(
        root: &Arc<Editor>,
        app: &App,
        user: &User,
        numbers: &[u32],
        writable: bool,
    ) -> Result<Vec<Properties>> {
        Self::initialize(root, app, user).await?;
        root.validate(app, user).await?;
        let writable = writable && root.writable()?;
        let entries = numbers
            .iter()
            .map(|number| Ok((*number, Self::entry(root, *number)?)))
            .collect::<Result<Vec<_>>>()?;
        let source = entries.iter().find_map(|(_, entry)| match entry {
            Entry::Stored { source, .. } => Some(*source),
            _ => None,
        });
        let held = root.clone();
        let render = move |parsed: Option<&mail_parser::Message<'_>>,
                           item: Option<&super::messages::Message>|
              -> Result<Vec<Properties>> {
            let mut rows = Vec::with_capacity(entries.len());
            for (number, entry) in entries {
                let mut props = match entry {
                    Entry::New { created } => defaults(&held, number, created),
                    Entry::Staged(snapshot) => snapshot.properties.clone(),
                    Entry::Stored {
                        source,
                        ordinal,
                        extras,
                        record,
                    } => {
                        let parsed = parsed.ok_or(Failure(0x8004011b))?;
                        let item = item.ok_or(Failure(0x8004011b))?;
                        let part =
                            attachments::part(attachments::message(parsed, source)?, ordinal)?;
                        let mut props = attachments::project(source, number, part, writable)?;
                        props.put(0x0ff9, Value::Binary(record));
                        props.put(
                            0x3007,
                            Value::Time(super::messages::filetime(item.received_at)),
                        );
                        props.put(
                            0x3008,
                            Value::Time(super::messages::filetime(item.modified_at)),
                        );
                        for (id, value) in extras {
                            props.put(id, value);
                        }
                        props.put(
                            0x666c,
                            Value::Bool(item.conflict_attachment(source.message, ordinal)?),
                        );
                        props
                    }
                };
                props.put(0x0ff4, Value::Int(if writable { 7 } else { 2 }));
                props.put(0x0ff7, Value::Int(u32::from(writable)));
                props.put(0x0e21, Value::Int(number));
                if matches!(props.value(0x37050003, true), Some((_, Value::Int(5)))) {
                    props.remove(0x3701);
                }
                rows.push(props);
            }
            Ok(rows)
        };
        if let Some(source) = source {
            // A table window parses its immutable message once. The loaded
            // buffer, permits and editor stay owned by the worker on cancel.
            attachments::load(app, user, source)
                .await?
                .run(move |raw, item| {
                    let parsed = crate::mail::parsed(raw)?;
                    render(Some(&parsed), Some(item))
                })
                .await
        } else {
            render(None, None)
        }
    }
    pub async fn body(
        root: &Arc<Editor>,
        app: &App,
        user: &User,
        number: u32,
    ) -> Result<Arc<streams::Buffer>> {
        root.validate(app, user).await?;
        match Self::entry(root, number)? {
            Entry::Staged(snapshot) => Ok(snapshot.body.clone()),
            Entry::Stored {
                source, ordinal, ..
            } => streams::attachment_bytes(app, user, source, ordinal).await,
            Entry::New { .. } => {
                let mut props = Properties::default();
                props.put(0x3701, Value::Binary(Vec::new()));
                streams::projected(app, user, props, 0x37010102, root.codepage, root.clone()).await
            }
        }
    }
    fn reserve(root: &Arc<Editor>, lease: &Lease) -> Result<u32> {
        let mut state = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?;
        state.reserved.retain(|_, token| token.strong_count() > 0);
        let deleted = state
            .pending
            .iter()
            .filter(|(number, value)| {
                value.is_none() && state.base.iter().any(|base| base.number == **number)
            })
            .count();
        let added = state
            .pending
            .iter()
            .filter(|(number, value)| {
                value.is_some() && !state.base.iter().any(|base| base.number == **number)
            })
            .count();
        ensure!(
            state.base.len() - deleted + added + state.reserved.len() < MAXIMUM,
            Failure(0x4db)
        );
        let number = state.next;
        let next = number.checked_add(1).ok_or(CoreError::Quota)?;
        let size = state_bytes(&state) + 256;
        state
            .memory
            .as_mut()
            .expect("initialized attachments")
            .resize(size)?;
        state.reserved.insert(number, Arc::downgrade(&lease._token));
        state.revisions.insert(number, 0);
        state.next = next;
        Ok(number)
    }
    fn publish(
        root: &Arc<Editor>,
        number: u32,
        expected: u64,
        force: bool,
        snapshot: Arc<Snapshot>,
    ) -> Result<u64> {
        ensure!(root.writable()?, CoreError::Forbidden);
        Self::entry(root, number)?;
        let mut state = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?;
        let revision = *state.revisions.get(&number).unwrap_or(&0);
        ensure!(force || revision == expected, Failure(0x80040109));
        let next = revision.checked_add(1).ok_or(CoreError::Quota)?;
        let size = state_bytes(&state) + 256;
        state
            .memory
            .as_mut()
            .expect("initialized attachments")
            .resize(size)?;
        state.pending.insert(number, Some(snapshot));
        state.reserved.remove(&number);
        state.revisions.insert(number, next);
        Ok(next)
    }
    pub fn source(root: &Arc<Editor>, number: u32) -> Result<(attachments::Source, u32)> {
        let saved = root.saved()?.ok_or(CoreError::NotFound)?;
        let state = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?;
        ensure!(
            !state.pending.get(&number).is_some_and(Option::is_none),
            CoreError::NotFound
        );
        let ordinal = state
            .base
            .iter()
            .position(|base| base.number == number)
            .ok_or(CoreError::NotFound)?;
        Ok((
            attachments::Source {
                folder: root.folder,
                mid: saved.mid,
                blob: saved.blob,
                message: 0,
            },
            ordinal as u32,
        ))
    }
    pub async fn remove(root: &Arc<Editor>, app: &App, user: &User, number: u32) -> Result<()> {
        ensure!(root.writable()?, CoreError::Forbidden);
        ensure!(
            Self::numbers(root, app, user).await?.contains(&number),
            CoreError::NotFound
        );
        let mut state = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?;
        let size = state_bytes(&state) + 256;
        state
            .memory
            .as_mut()
            .expect("initialized attachment budget")
            .resize(size)?;
        state.pending.insert(number, None);
        state.reserved.remove(&number);
        let revision = state.revisions.entry(number).or_default();
        *revision = revision.checked_add(1).ok_or(CoreError::Quota)?;
        Ok(())
    }
}

impl Plan {
    pub fn changed(&self) -> bool {
        !self.pending.is_empty()
    }
    pub async fn rebase(
        &mut self,
        app: &App,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        owner: Uuid,
        id: Uuid,
        blob: Uuid,
        hold: interop::Hold,
    ) -> Result<()> {
        if self.source == Some(blob) {
            return Ok(());
        }
        let raw: Vec<u8> = sqlx::query_scalar("SELECT raw FROM blobs WHERE id=$1")
            .bind(blob)
            .fetch_one(&mut **tx)
            .await?;
        let stored:Option<Json>=sqlx::query_scalar("SELECT properties->'mapiAttachments' FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted").bind(owner).bind(id).fetch_optional(&mut **tx).await?.flatten();
        let cpu = app.cpu_permit()?;
        let current = tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let _hold = hold;
            inspect(&raw, blob, id, stored.as_ref())
        })
        .await??;
        ensure!(
            current
                .iter()
                .map(|base| &base.fingerprint)
                .eq(self.base.iter().map(|base| &base.fingerprint)),
            Failure(0x80040109)
        );
        self.base = current
            .into_iter()
            .zip(&self.base)
            .map(|(mut base, old)| {
                base.number = old.number;
                base.record = old.record.clone();
                base
            })
            .collect();
        self.source = Some(blob);
        Ok(())
    }
    pub fn ready_without_changes(&self, root: &Arc<Editor>) -> Result<Ready> {
        reserve_layout(root, &self.base)?;
        Ok(Ready {
            base: self.base.clone(),
        })
    }
    pub async fn apply(
        &self,
        app: &App,
        value: &mut Json,
        hold: interop::Hold,
    ) -> Result<(BTreeMap<String, Vec<u8>>, Vec<u32>)> {
        let mut originals = BTreeMap::new();
        let parts = value["attachments"].as_array().cloned().unwrap_or_default();
        ensure!(parts.len() == self.base.len(), Failure(0x80040109));
        for (part, base) in parts.iter().zip(&self.base) {
            let blob = part["blobId"].as_str().ok_or(Failure(0x8004011b))?;
            originals.insert(blob.to_owned(), base.number);
        }
        let mut total = 0u64;
        for snapshot in self.pending.values().flatten() {
            total = total
                .checked_add(snapshot.body.length)
                .ok_or(CoreError::Quota)?;
        }
        ensure!(
            total <= app.config.max_message_bytes as u64,
            CoreError::Quota
        );
        let mut replacements = BTreeMap::new();
        let mut added = Vec::new();
        let mut blobs = BTreeMap::new();
        for (number, snapshot) in &self.pending {
            let node = if let Some(snapshot) = snapshot {
                blobs.insert(
                    snapshot.key.clone(),
                    snapshot
                        .body
                        .bytes(app, app.config.max_message_bytes, hold.clone())
                        .await?,
                );
                Some(snapshot_node(snapshot)?)
            } else {
                None
            };
            if self.base.iter().any(|base| base.number == *number) {
                replacements.insert(*number, node);
            } else if let Some(node) = node {
                added.push((*number, node));
            }
        }
        let body = if value["bodyStructure"].is_object() {
            value["bodyStructure"].clone()
        } else {
            let mut bodies = Vec::new();
            for name in ["textBody", "htmlBody"] {
                if let Some(items) = value[name].as_array() {
                    bodies.extend(items.clone());
                }
            }
            let body = match bodies.len() {
                0 => {
                    value["bodyValues"][attachment_edit::EMPTY_BODY] = json!({"value":""});
                    json!({"type":"text/plain","partId":attachment_edit::EMPTY_BODY})
                }
                1 => bodies.remove(0),
                _ => json!({"type":"multipart/alternative","subParts":bodies}),
            };
            if parts.is_empty() {
                body
            } else {
                let mut children = vec![body];
                children.extend(parts);
                json!({"type":"multipart/mixed","subParts":children})
            }
        };
        let changed = attachment_edit::structure(&body, &originals, &replacements, &added)?;
        if changed.empty_body {
            value["bodyValues"][attachment_edit::EMPTY_BODY] = json!({"value":""});
        }
        for name in ["textBody", "htmlBody", "attachments"] {
            value
                .as_object_mut()
                .expect("composition object")
                .remove(name);
        }
        value["bodyStructure"] = changed.body;
        Ok((blobs, changed.order))
    }
    pub async fn inspect(
        &self,
        root: &Arc<Editor>,
        app: &App,
        raw: Vec<u8>,
        order: Vec<u32>,
        hold: interop::Hold,
    ) -> Result<(Vec<u8>, Ready)> {
        let cpu = app.cpu_permit()?;
        let (raw, mut base) = tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            let _hold = hold;
            let base = inspect(&raw, Uuid::nil(), Uuid::nil(), None)?;
            Ok((raw, base))
        })
        .await??;
        ensure!(base.len() == order.len(), Failure(0x8004011b));
        for (base, number) in base.iter_mut().zip(order) {
            base.number = number;
            base.record = match self.pending.get(&number) {
                Some(Some(snapshot)) => match snapshot.properties.value(0x0ff90102, true) {
                    Some((_, Value::Binary(value))) => value.clone(),
                    _ => return Err(Failure(0x8004011b).into()),
                },
                _ => self
                    .base
                    .iter()
                    .find(|old| old.number == number)
                    .map(|old| old.record.clone())
                    .ok_or(Failure(0x8004011b))?,
            };
            base.extras = match self.pending.get(&number) {
                Some(Some(snapshot)) => extras(&snapshot.properties),
                _ => self
                    .base
                    .iter()
                    .find(|old| old.number == number)
                    .map(|old| old.extras.clone())
                    .unwrap_or_default(),
            };
        }
        reserve_layout(root, &base)?;
        Ok((raw, Ready { base }))
    }
}
impl Ready {
    pub fn stored(&self, blob: Uuid) -> Json {
        let rows = self.base.iter().map(|base| json!({"hash":base.fingerprint,"record":hex::encode(&base.record),"values":base.extras})).collect::<Vec<_>>();
        json!({"version":1,"blob":blob,"items":rows})
    }
    pub fn conflict(
        root: &Arc<Editor>,
        raw: &[u8],
        record: Uuid,
        stored: Option<&Json>,
        records: &[(u32, Vec<u8>)],
    ) -> Result<Self> {
        let mut base = inspect(raw, Uuid::nil(), record, stored)?;
        for (number, record) in records {
            base.get_mut(*number as usize)
                .ok_or(Failure(0x8004011b))?
                .record = record.clone();
        }
        reserve_layout(root, &base)?;
        Ok(Self { base })
    }
    pub async fn persist(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        owner: Uuid,
        id: Uuid,
        blob: Uuid,
    ) -> Result<()> {
        let value = self.stored(blob);
        sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT owner_id,'message',id,id,change_seq,jsonb_build_object('mapiAttachments',$3::jsonb) FROM messages WHERE owner_id=$1 AND id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=exchange_objects.properties||EXCLUDED.properties").bind(owner).bind(id).bind(value).execute(&mut **tx).await?;
        Ok(())
    }
}
fn reserve_layout(root: &Arc<Editor>, base: &[Base]) -> Result<()> {
    ensure!(layout_bytes(base) <= 512 * 1024, CoreError::Quota);
    let mut state = root
        .attachments
        .state
        .lock()
        .map_err(|_| CoreError::RateLimited)?;
    let current = state_bytes(&state);
    let next = layout_bytes(base) + 128 * (state.reserved.len() + state.revisions.len());
    state
        .memory
        .as_mut()
        .expect("initialized attachments")
        .resize(current.max(next))?;
    Ok(())
}
fn extras(props: &Properties) -> BTreeMap<u16, Value> {
    [
        0x30070040, 0x30080040, 0x370b0003, 0x37140003, 0x7ffe000b, 0x3704001f, 0x3703001f,
    ]
    .into_iter()
    .filter_map(|tag| {
        props
            .value(tag, true)
            .map(|(_, value)| ((tag >> 16) as u16, value.clone()))
    })
    .collect()
}
fn snapshot_node(snapshot: &Snapshot) -> Result<Json> {
    let text = |tag, default: &str| match snapshot.properties.value(tag, true) {
        Some((_, Value::Text(value))) => value.clone(),
        _ => default.into(),
    };
    let typ = text(0x370e001f, "application/octet-stream");
    ensure!(mime_type(&typ), Failure(0x8004011b));
    let inline = matches!(
        snapshot.properties.value(0x7ffe000b, true),
        Some((_, Value::Bool(true)))
    ) || matches!(snapshot.properties.value(0x37140003,true),Some((_,Value::Int(value)))if value&4!=0);
    let mut node = json!({"type":typ,"name":text(0x3707001f,"attachment"),"blobId":snapshot.key,"disposition":if inline{"inline"}else{"attachment"}});
    for (name, tag) in [("cid", 0x3712001f), ("location", 0x3713001f)] {
        let value = text(tag, "");
        if !value.is_empty() {
            node[name] = value.into();
        }
    }
    if typ.starts_with("text/") {
        node["charset"] = text(0x371b001f, "utf-8").into();
    }
    Ok(node)
}

enum Entry {
    New {
        created: u64,
    },
    Staged(Arc<Snapshot>),
    Stored {
        source: attachments::Source,
        ordinal: u32,
        extras: BTreeMap<u16, Value>,
        record: Vec<u8>,
    },
}
fn defaults(root: &Arc<Editor>, number: u32, now: u64) -> Properties {
    let mut props = Properties::default();
    for (id, value) in [
        (0x0ffe, 7),
        (0x0e21, number),
        (0x0e20, 64),
        (0x3705, 1),
        (0x370b, u32::MAX),
    ] {
        props.put(id, Value::Int(value));
    }
    for id in [0x3001, 0x3707] {
        props.put(id, Value::Text("attachment".into()));
    }
    props.put(
        0x3704,
        Value::Text(attachments::short_filename("attachment", number)),
    );
    props.put(0x3703, Value::Text(String::new()));
    props.put(0x370e, Value::Text("application/octet-stream".into()));
    props.put(0x3701, Value::Binary(Vec::new()));
    props.put(0x7ffe, Value::Bool(false));
    props.put(0x3714, Value::Int(0));
    props.put(0x3007, Value::Time(now));
    props.put(0x3008, Value::Time(now));
    let mut record = root.record_id().as_bytes().to_vec();
    record.extend_from_slice(&number.to_le_bytes());
    props.put(0x0ff9, Value::Binary(record));
    props.put(0x0ff6, Value::Binary(number.to_le_bytes().to_vec()));
    props.put(0x0ff5, Value::Int(1));
    props.put(0x674d, Value::Long(u64::from(number)));
    props.put(0x674e, Value::Int(0));
    props
}

struct ChildState {
    values: BTreeMap<u16, Value>,
    data: Option<Arc<streams::Editable>>,
    revision: u64,
    writable: bool,
    created: u64,
    memory: Memory,
}
pub(super) struct Attachment {
    pub number: u32,
    pub lease: Lease,
    state: Mutex<ChildState>,
}
impl Attachment {
    pub async fn create(root: &Arc<Editor>, app: &App, user: &User) -> Result<Arc<Self>> {
        ensure!(root.writable()?, CoreError::Forbidden);
        Set::initialize(root, app, user).await?;
        let memory = root.reserve_metadata(512)?;
        let lease = Set::lease(root);
        let number = Set::reserve(root, &lease)?;
        let created = lease._token.created;
        Ok(Arc::new(Self {
            number,
            lease,
            state: Mutex::new(ChildState {
                values: BTreeMap::new(),
                data: None,
                revision: 0,
                writable: true,
                created,
                memory,
            }),
        }))
    }
    pub async fn open(
        root: &Arc<Editor>,
        app: &App,
        user: &User,
        number: u32,
        writable: bool,
    ) -> Result<Arc<Self>> {
        Set::initialize(root, app, user).await?;
        let props = Set::properties(root, app, user, number, writable).await?;
        let created = match props.value(0x30070040, true) {
            Some((_, Value::Time(value))) => *value,
            _ => super::messages::filetime(chrono::Utc::now()),
        };
        let revision = Set::revision(root, number)?;
        let memory = root.reserve_metadata(512)?;
        let mut lease = Set::lease(root);
        if let Some(token) = root
            .attachments
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .reserved
            .get(&number)
            .and_then(Weak::upgrade)
        {
            lease._token = token;
        }
        Ok(Arc::new(Self {
            number,
            lease,
            state: Mutex::new(ChildState {
                values: BTreeMap::new(),
                data: None,
                revision,
                writable,
                created,
                memory,
            }),
        }))
    }
    pub async fn validate(&self, app: &App, user: &User) -> Result<()> {
        self.lease.validate()?;
        self.lease.root.validate(app, user).await?;
        Set::entry(&self.lease.root, self.number)?;
        Ok(())
    }
    pub fn writable(&self) -> Result<bool> {
        self.lease.validate()?;
        Ok(self.lease.root.writable()?
            && self
                .state
                .lock()
                .map_err(|_| CoreError::RateLimited)?
                .writable)
    }
    pub fn check_stream(&self, data: &Arc<streams::Editable>) -> Result<()> {
        ensure!(self.writable()?, Failure(0x80030005));
        ensure!(
            self.state
                .lock()
                .map_err(|_| CoreError::RateLimited)?
                .data
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, data)),
            Failure(0x80040109)
        );
        Ok(())
    }
    pub async fn properties(self: &Arc<Self>, app: &App, user: &User) -> Result<Properties> {
        self.validate(app, user).await?;
        let writable = self.writable()?;
        let (values, data, created) = {
            let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            (state.values.clone(), state.data.clone(), state.created)
        };
        let mut props = Set::properties(&self.lease.root, app, user, self.number, writable).await?;
        props.put(0x3007, Value::Time(created));
        if matches!(
            Set::entry(&self.lease.root, self.number)?,
            Entry::New { .. }
        ) {
            props.put(0x3008, Value::Time(created));
        }
        let binary_changed = values.contains_key(&0x3701);
        for (id, value) in values {
            props.put(id, value);
        }
        if let Some(data) = data.filter(|data| data.changed()) {
            props.put(
                0x3701,
                data.value(
                    app,
                    super::properties::ROW_LIMIT,
                    self.lease.root.clone(),
                    Some(self.clone()),
                )
                .await?,
            );
            props.put(0x0e20, Value::Int(data.length()? as u32));
        } else if let Some((_, Value::Binary(bytes))) = props.value(0x37010102, true) {
            let size = bytes.len() as u32;
            if size > 0 || binary_changed {
                props.put(0x0e20, Value::Int(size));
            }
        }
        Ok(props)
    }
    pub async fn set(
        self: &Arc<Self>,
        app: &App,
        user: &User,
        inputs: &[(u32, Input)],
    ) -> Result<Vec<(u16, u32, u32)>> {
        self.validate(app, user).await?;
        ensure!(self.writable()?, CoreError::Forbidden);
        let current = self.properties(app, user).await?;
        let embedded = matches!(current.value(0x37050003, true), Some((_, Value::Int(5))));
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        let mut pending = state.values.clone();
        let mut problems = Vec::new();
        let mut replaces_data = false;
        for (index, (tag, input)) in inputs.iter().enumerate() {
            let id = (tag >> 16) as u16;
            let value = match input {
                Input::Value(value) => Some(value.clone()),
                Input::String8(bytes) => {
                    super::properties::string8(bytes, self.lease.root.codepage)
                        .ok()
                        .map(Value::Text)
                }
                Input::Other => None,
            };
            let accepted = match (id, *tag as u16, &value) {
                (
                    0x3001 | 0x3703 | 0x3704 | 0x3707 | 0x370e | 0x3712 | 0x3713 | 0x371b,
                    0x1e | 0x1f,
                    Some(Value::Text(text)),
                ) => {
                    let maximum = if id == 0x370e || id == 0x371b {
                        127
                    } else {
                        255
                    };
                    text.len() <= maximum
                        && !text.chars().any(char::is_control)
                        && (id != 0x370e || mime_type(text))
                        && (id != 0x371b
                            || text
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)))
                }
                (0x3705, 3, Some(Value::Int(value))) => *value == if embedded { 5 } else { 1 },
                (0x370b, 3, Some(Value::Int(_))) => true,
                (0x3714, 3, Some(Value::Int(value))) => value & !7 == 0,
                (0x7ffe, 0xb, Some(Value::Bool(_))) => true,
                (0x3701, 0x102, Some(Value::Binary(_))) => !embedded,
                _ => false,
            };
            if !accepted {
                problems.push((index as u16, *tag, 0x80070005));
                continue;
            }
            let mut value = value.expect("accepted attachment property");
            if id == 0x370e
                && let Value::Text(value) = &mut value
            {
                *value = value.to_ascii_lowercase();
            }
            if matches!(id, 0x3001 | 0x3707) {
                if let Value::Text(text) = &mut value {
                    *text = attachments::filename(text);
                    pending.insert(
                        0x3704,
                        Value::Text(attachments::short_filename(text, self.number)),
                    );
                    pending.insert(0x3703, Value::Text(attachments::extension(text)));
                }
                pending.insert(0x3001, value.clone());
                pending.insert(0x3707, value.clone());
            }
            pending.insert(id, value);
            replaces_data |= id == 0x3701;
        }
        let size = value_bytes(&pending);
        ensure!(size <= 128 * 1024, CoreError::Quota);
        state.memory.resize(512 + size)?;
        state.values = pending;
        if replaces_data {
            state.data = None;
        }
        Ok(problems)
    }
    pub fn active_stream(&self) -> Result<Option<Arc<streams::Editable>>> {
        Ok(self
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .data
            .as_ref()
            .filter(|data| data.changed())
            .cloned())
    }
    pub async fn buffer(self: &Arc<Self>, app: &App, user: &User) -> Result<Arc<streams::Buffer>> {
        self.validate(app, user).await?;
        if let Some(data) = self.active_stream()? {
            return data
                .snapshot(app, user, app.config.max_message_bytes, self.clone())
                .await;
        }
        let props = self.properties(app, user).await?;
        if let Some((_, Value::Binary(_))) = props.value(0x37010102, true) {
            return streams::projected(
                app,
                user,
                props,
                0x37010102,
                self.lease.root.codepage,
                self.lease.root.clone(),
            )
            .await;
        }
        Set::body(&self.lease.root, app, user, self.number).await
    }
    pub async fn open_stream(
        self: &Arc<Self>,
        app: &App,
        user: &User,
        mode: u8,
    ) -> Result<Arc<streams::Editable>> {
        self.validate(app, user).await?;
        ensure!(self.writable()?, Failure(0x80030005));
        let props = self.properties(app, user).await?;
        ensure!(
            !matches!(props.value(0x37050003, true), Some((_, Value::Int(5)))),
            Failure(0x80040102)
        );
        if mode == 1
            && let Some(data) = self.active_stream()?
        {
            return Ok(data);
        }
        let mut buffer = if mode == 2 {
            let mut props = Properties::default();
            props.put(0x3701, Value::Binary(Vec::new()));
            streams::projected(
                app,
                user,
                props,
                0x37010102,
                self.lease.root.codepage,
                self.lease.root.clone(),
            )
            .await?
        } else {
            self.buffer(app, user).await?
        };
        if Arc::strong_count(&buffer) > 1 {
            buffer = buffer.duplicate(app, user, self.clone()).await?;
        }
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        let changed = mode == 2 || state.values.contains_key(&0x3701);
        let data = streams::Editable::from_buffer(
            buffer,
            0x37010102,
            self.lease.root.codepage,
            65001,
            app.config.max_message_bytes,
            changed,
        )?;
        state.values.remove(&0x3701);
        let size = 512 + value_bytes(&state.values);
        state.memory.resize(size)?;
        state.data = Some(data.clone());
        Ok(data)
    }
    pub async fn save(self: &Arc<Self>, app: &App, user: &User, flags: u8) -> Result<()> {
        self.validate(app, user).await?;
        let flags = flags & 7;
        ensure!(matches!(flags, 0 | 1 | 2 | 4), Failure(0x80040102));
        ensure!(self.writable()?, CoreError::Forbidden);
        let (revision, dirty) = {
            let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            (
                state.revision,
                !state.values.is_empty()
                    || state.data.as_ref().is_some_and(|data| data.changed())
                    || matches!(
                        Set::entry(&self.lease.root, self.number)?,
                        Entry::New { .. }
                    ),
            )
        };
        ensure!(
            flags == 4 || revision == Set::revision(&self.lease.root, self.number)?,
            Failure(0x80040109)
        );
        if !dirty {
            self.state
                .lock()
                .map_err(|_| CoreError::RateLimited)?
                .writable = matches!(flags, 2 | 4);
            return Ok(());
        }
        let mut props = self.properties(app, user).await?;
        let body = if let Some(data) = self.active_stream()? {
            data.snapshot(app, user, app.config.max_message_bytes, self.clone())
                .await?
        } else {
            self.buffer(app, user).await?
        };
        props.put(0x3701, Value::TooLarge(0x102));
        props.put(0x0e20, Value::Int(body.length as u32));
        props.put(
            0x3008,
            Value::Time(super::messages::filetime(chrono::Utc::now())),
        );
        let memory = self.lease.root.reserve_metadata(256 + props.memory())?;
        let snapshot = Arc::new(Snapshot {
            properties: props,
            body,
            key: format!("mapi_{}", Uuid::new_v4()),
            _memory: memory,
        });
        let revision = Set::publish(
            &self.lease.root,
            self.number,
            revision,
            flags == 4,
            snapshot,
        )?;
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        state.revision = revision;
        state.values.clear();
        state.writable = matches!(flags, 2 | 4);
        if let Some(data) = &state.data {
            data.clean();
            if Arc::strong_count(data) == 1 {
                state.data = None;
            }
        }
        state.memory.resize(512)?;
        Ok(())
    }
}

fn mime_type(value: &str) -> bool {
    value.len() <= 127
        && value.split('/').count() == 2
        && !value.to_ascii_lowercase().starts_with("multipart/")
        && value.split('/').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&byte))
        })
}

fn layout_bytes(base: &[Base]) -> usize {
    base.iter()
        .map(|item| {
            256 + item.record.len() + item.mime.to_string().len() + value_bytes(&item.extras)
        })
        .sum()
}
fn state_bytes(state: &State) -> usize {
    layout_bytes(&state.base)
        + 128 * (state.pending.len() + state.reserved.len() + state.revisions.len())
}
pub(super) fn fingerprint(part: mail_parser::MessagePart<'_>, mime: &Json) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for key in [
        "type",
        "name",
        "charset",
        "disposition",
        "cid",
        "language",
        "location",
    ] {
        hash.update(key.as_bytes());
        let mut value = mime[key].clone();
        if matches!(key, "type" | "charset" | "disposition")
            && let Some(text) = value.as_str()
        {
            value = text.to_ascii_lowercase().into();
        }
        hash.update(serde_json::to_vec(&value)?);
        hash.update([0]);
    }
    hash.update(part.decoded().as_ref());
    Ok(hex::encode(hash.finalize()))
}
fn stored_extras(value: &Json) -> BTreeMap<u16, Value> {
    let values: BTreeMap<u16, Value> = serde_json::from_value(value.clone()).unwrap_or_default();
    values
        .into_iter()
        .filter(|(id, value)| match (id, value) {
            (0x3007 | 0x3008, Value::Time(_))
            | (0x370b, Value::Int(_))
            | (0x7ffe, Value::Bool(_)) => true,
            (0x3714, Value::Int(value)) => value & !7 == 0,
            (0x3704 | 0x3703, Value::Text(value)) => {
                value.len() <= 255 && !value.chars().any(char::is_control)
            }
            _ => false,
        })
        .collect()
}
fn stored_record(row: &Json) -> Option<Vec<u8>> {
    row["record"]
        .as_str()
        .filter(|value| matches!(value.len(), 32 | 40 | 48))
        .and_then(|value| hex::decode(value).ok())
}
pub(super) fn apply_stored(
    props: &mut Properties,
    stored: Option<&Json>,
    number: u32,
    part: mail_parser::MessagePart<'_>,
    blob: Uuid,
) -> Result<()> {
    let Some(stored) = stored.filter(|value| value["version"] == 1) else {
        return Ok(());
    };
    let Some(row) = stored["items"]
        .as_array()
        .and_then(|rows| rows.get(number as usize))
    else {
        return Ok(());
    };
    if stored["blob"] != blob.to_string()
        && row["hash"] != fingerprint(part, &interop::mime_part(part, blob)?)?
    {
        return Ok(());
    }
    if let Some(record) = stored_record(row) {
        props.put(0x0ff9, Value::Binary(record));
    }
    for (id, value) in stored_extras(&row["values"]) {
        props.put(id, value);
    }
    Ok(())
}
fn inspect(raw: &[u8], blob: Uuid, record_root: Uuid, stored: Option<&Json>) -> Result<Vec<Base>> {
    let parsed = crate::mail::parsed(raw)?;
    ensure!(parsed.attachments().len() <= MAXIMUM, Failure(0x4db));
    let stored = stored
        .filter(|value| value["version"] == 1)
        .and_then(|value| value["items"].as_array());
    let mut result = Vec::new();
    for (index, part) in parsed.attachments().enumerate() {
        let mime = interop::mime_part(part, blob)?;
        let fingerprint = fingerprint(part, &mime)?;
        let row = stored
            .and_then(|rows| rows.get(index))
            .filter(|row| row["hash"] == fingerprint);
        let record = row
            .and_then(stored_record)
            .unwrap_or_else(|| attachments::record_key(record_root, 0, index as u32));
        let extras = row
            .map(|row| stored_extras(&row["values"]))
            .unwrap_or_default();
        result.push(Base {
            number: index as u32,
            fingerprint,
            mime,
            extras,
            part_id: part.id(),
            record,
        });
    }
    ensure!(layout_bytes(&result) <= 512 * 1024, CoreError::Quota);
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn attachment_extras_follow_payloads_across_header_edits_and_reject_identity_overrides() {
        let raw=b"From: one@example.test\r\nTo: two@example.test\r\nSubject: Original\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=test\r\n\r\n--test\r\nContent-Type: text/plain\r\n\r\nBody.\r\n--test\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=one.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n/wAB\r\n--test--\r\n";
        let blob = Uuid::new_v4();
        let layout = inspect(raw, blob, blob, None).unwrap();
        let values = BTreeMap::from([
            (0x370b, Value::Int(7)),
            (0x0e21, Value::Int(9000)),
            (0x3714, Value::Int(u32::MAX)),
            (0x3703, Value::Text("bad\r\nheader".into())),
        ]);
        let record = Uuid::new_v4().as_bytes().to_vec();
        let metadata = json!({"version":1,"blob":blob,"items":[{"hash":layout[0].fingerprint,"record":hex::encode(&record),"values":values}]});
        let edited = String::from_utf8_lossy(raw).replace("Subject: Original", "Subject: Edited");
        let parsed = crate::mail::parsed(edited.as_bytes()).unwrap();
        let part = parsed.attachments().next().unwrap();
        let source = attachments::Source {
            folder: 0,
            mid: 0,
            blob: Uuid::new_v4(),
            message: 0,
        };
        let mut props = attachments::project(source, 0, part, false).unwrap();
        apply_stored(&mut props, Some(&metadata), 0, part, source.blob).unwrap();
        assert!(
            matches!(props.value(0x0ff90102,true),Some((_,Value::Binary(value))) if value==&record)
        );
        assert!(matches!(
            props.value(0x370b0003, true),
            Some((_, Value::Int(7)))
        ));
        assert!(matches!(
            props.value(0x0e210003, true),
            Some((_, Value::Int(0)))
        ));
        assert!(matches!(
            props.value(0x37140003, true),
            Some((_, Value::Int(0)))
        ));
        assert!(
            matches!(props.value(0x3703001f,true),Some((_,Value::Text(value)))if value==".bin")
        );
        let changed = edited.replace("/wAB", "YWJj");
        let parsed = crate::mail::parsed(changed.as_bytes()).unwrap();
        let part = parsed.attachments().next().unwrap();
        let mut props = attachments::project(source, 0, part, false).unwrap();
        apply_stored(&mut props, Some(&metadata), 0, part, source.blob).unwrap();
        assert!(matches!(
            props.value(0x370b0003, true),
            Some((_, Value::Int(u32::MAX)))
        ));
    }
}
