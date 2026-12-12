//! Handle-local changes remain private until SaveChanges. Fixed admission bounds
//! retained metadata across every context belonging to an account.
use super::{
    identifiers, messages,
    properties::{self, Input, Properties, Value},
    recipients,
    rop::Failure,
    streams,
};
use crate::{
    core::{self, App, CoreError},
    jmap::interop,
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::Acquire;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

const MAXIMUM: usize = 128 * 1024;
struct Owner {
    slots: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
}
pub(super) struct Budgets {
    slots: Arc<Semaphore>,
    bytes: Arc<Semaphore>,
    owners: Mutex<HashMap<Uuid, Weak<Owner>>>,
}
impl Default for Budgets {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(64)),
            bytes: Arc::new(Semaphore::new(8 * 1024 * 1024)),
            owners: Mutex::new(HashMap::new()),
        }
    }
}
struct Admission {
    _global: OwnedSemaphorePermit,
    _own: OwnedSemaphorePermit,
    _owner: Arc<Owner>,
    bytes: Arc<Semaphore>,
}
impl Budgets {
    fn admit(&self, id: Uuid) -> Result<Admission> {
        let mut owners = self.owners.lock().map_err(|_| CoreError::RateLimited)?;
        owners.retain(|_, entry| entry.strong_count() > 0);
        let owner = owners.get(&id).and_then(Weak::upgrade).unwrap_or_else(|| {
            Arc::new(Owner {
                slots: Arc::new(Semaphore::new(16)),
                bytes: Arc::new(Semaphore::new(2 * 1024 * 1024)),
            })
        });
        owners.insert(id, Arc::downgrade(&owner));
        Ok(Admission {
            _global: self
                .slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| CoreError::RateLimited)?,
            _own: owner
                .slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| CoreError::RateLimited)?,
            _owner: owner,
            bytes: self.bytes.clone(),
        })
    }
}
pub(super) struct Memory {
    global: OwnedSemaphorePermit,
    own: OwnedSemaphorePermit,
    global_bytes: Arc<Semaphore>,
    owner_bytes: Arc<Semaphore>,
    _owner: Arc<Owner>,
}
impl Admission {
    fn memory(&self) -> Result<Memory> {
        Ok(Memory {
            global: self
                .bytes
                .clone()
                .try_acquire_many_owned(0)
                .map_err(|_| CoreError::RateLimited)?,
            own: self
                ._owner
                .bytes
                .clone()
                .try_acquire_many_owned(0)
                .map_err(|_| CoreError::RateLimited)?,
            global_bytes: self.bytes.clone(),
            owner_bytes: self._owner.bytes.clone(),
            _owner: self._owner.clone(),
        })
    }
}
impl Memory {
    pub fn resize(&mut self, size: usize) -> Result<()> {
        let current = self.global.num_permits();
        if size > current {
            let size = u32::try_from(size - current).map_err(|_| CoreError::Quota)?;
            let own = self
                .owner_bytes
                .clone()
                .try_acquire_many_owned(size)
                .map_err(|_| CoreError::Quota)?;
            let global = self
                .global_bytes
                .clone()
                .try_acquire_many_owned(size)
                .map_err(|_| CoreError::RateLimited)?;
            self.global.merge(global);
            self.own.merge(own);
        } else {
            drop(self.global.split(current - size));
            drop(self.own.split(current - size));
        }
        Ok(())
    }
}
pub(super) fn value_bytes(values: &BTreeMap<u16, Value>) -> usize {
    values
        .values()
        .map(|value| {
            64 + match value {
                Value::Text(v) => v.len(),
                Value::Binary(v) | Value::ServerId(v) => v.len(),
                _ => 0,
            }
        })
        .sum()
}
fn row_bytes(values: &BTreeMap<u32, Option<recipients::Row>>) -> usize {
    values
        .values()
        .map(|value| value.as_ref().map_or(64, recipients::Row::memory))
        .sum()
}
#[derive(Clone, Copy)]
pub(super) struct Saved {
    pub mid: u64,
    pub blob: Uuid,
    pub version: i64,
}
struct State {
    saved: Option<Saved>,
    import: Option<Arc<super::origin::Import>>,
    values: BTreeMap<u16, Value>,
    clear_recipients: bool,
    recipients: BTreeMap<u32, Option<recipients::Row>>,
    memory: Memory,
    streams: BTreeMap<u16, Arc<streams::Editable>>,
    writable: bool,
}
struct SaveHold {
    _transfer: OwnedSemaphorePermit,
    _editor: Arc<Editor>,
}
pub(super) struct SavingConnection {
    pub connection: Option<sqlx::pool::PoolConnection<sqlx::Postgres>>,
    pub complete: bool,
}
impl Drop for SavingConnection {
    fn drop(&mut self) {
        if !self.complete {
            if let Some(connection) = self.connection.take() {
                // Hard-drop the socket and its large protocol buffers rather
                // than returning a canceled query to an asynchronous drainer.
                drop(connection.detach());
            }
        }
    }
}
pub(super) struct Editor {
    pub folder: u64,
    pub codepage: u32,
    pub mid: u64,
    owner: Uuid,
    identity: super::identifiers::Identity,
    id: Uuid,
    created: DateTime<Utc>,
    state: Mutex<State>,
    _admission: Admission,
    pub attachments: super::attachment_state::Set,
}
impl Editor {
    pub fn new(
        app: &App,
        user: &User,
        folder: u64,
        codepage: u32,
        mid: u64,
        saved: Option<Saved>,
    ) -> Result<Arc<Self>> {
        app.mapi_sessions.collect()?;
        let admission = app.mapi_sessions.editors.admit(user.id)?;
        let memory = admission.memory()?;
        Ok(Arc::new(Self {
            folder,
            codepage,
            mid,
            owner: user.id,
            identity: user.into(),
            id: Uuid::new_v4(),
            created: Utc::now(),
            state: Mutex::new(State {
                saved,
                import: None,
                values: BTreeMap::new(),
                clear_recipients: false,
                recipients: BTreeMap::new(),
                memory,
                streams: BTreeMap::new(),
                writable: true,
            }),
            _admission: admission,
            attachments: super::attachment_state::Set::default(),
        }))
    }
    pub fn importing(
        app: &App,
        user: &User,
        folder: u64,
        codepage: u32,
        mid: u64,
        import: Arc<super::origin::Import>,
    ) -> Result<Arc<Self>> {
        let editor = Self::new(app, user, folder, codepage, mid, None)?;
        {
            let mut state = editor.state.lock().map_err(|_| CoreError::RateLimited)?;
            state.import = Some(import);
            state.clear_recipients = true;
            state.values.insert(0x0e07, Value::Int(0));
            let bytes = value_bytes(&state.values);
            state.memory.resize(bytes)?;
        }
        Ok(editor)
    }
    pub fn saved(&self) -> Result<Option<Saved>> {
        Ok(self.state.lock().map_err(|_| CoreError::RateLimited)?.saved)
    }
    pub fn writable(&self) -> Result<bool> {
        Ok(self
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .writable)
    }
    pub fn set_writable(&self, value: bool) -> Result<()> {
        self.state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .writable = value;
        Ok(())
    }
    pub fn submitted(&self, saved: Saved) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        state.saved = Some(saved);
        state.writable = false;
        Ok(())
    }
    pub fn retained(&self) -> Result<bool> {
        let attachments = self.attachments.retained()?;
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        state
            .streams
            .retain(|_, data| data.changed() || Arc::strong_count(data) > 1);
        let size =
            value_bytes(&state.values) + row_bytes(&state.recipients) + 512 * state.streams.len();
        state.memory.resize(size)?;
        Ok(attachments
            || !state.streams.is_empty()
            || !state.values.is_empty()
            || state.clear_recipients
            || !state.recipients.is_empty())
    }
    pub fn pristine(&self) -> Result<bool> {
        if self.attachments.changed()? {
            return Ok(false);
        }
        let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        Ok(state.values.is_empty()
            && !state.clear_recipients
            && state.recipients.is_empty()
            && !state.streams.values().any(|data| data.changed()))
    }
    pub fn reserve_metadata(&self, size: usize) -> Result<Memory> {
        let mut memory = self._admission.memory()?;
        memory.resize(size)?;
        Ok(memory)
    }
    pub fn record_id(&self) -> Uuid {
        self.id
    }
    pub fn identity(&self) -> identifiers::Identity {
        self.identity
    }
    pub fn active_stream(&self, tag: u32) -> Result<Option<Arc<streams::Editable>>> {
        let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        Ok(state
            .streams
            .get(&((tag >> 16) as u16))
            .filter(|data| data.changed())
            .cloned())
    }
    pub fn check_stream(&self, data: &Arc<streams::Editable>) -> Result<()> {
        let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        ensure!(state.writable, Failure(0x80030005));
        ensure!(
            state
                .streams
                .get(&((data.tag >> 16) as u16))
                .is_some_and(|active| Arc::ptr_eq(active, data)),
            Failure(0x80040109)
        );
        Ok(())
    }
    pub fn attach_stream(&self, data: Arc<streams::Editable>) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        ensure!(state.writable, Failure(0x80030005));
        let id = (data.tag >> 16) as u16;
        let mut values = state.values.clone();
        let changed = values.remove(&id).is_some()
            || state.streams.get(&id).is_some_and(|prior| prior.changed());
        let count = state.streams.len() + usize::from(!state.streams.contains_key(&id));
        let size = value_bytes(&values) + row_bytes(&state.recipients) + 512 * count;
        state.memory.resize(size)?;
        if changed {
            data.mark_changed();
        }
        state.values = values;
        state.streams.insert(id, data);
        Ok(())
    }
    pub async fn validate(&self, app: &App, user: &User) -> Result<()> {
        ensure!(self.owner == user.id, CoreError::Forbidden);
        if let Some(saved) = self.saved()? {
            let mut tx = app.pool.begin().await?;
            messages::check(&mut tx, user.id, self.folder, saved.mid, None).await?;
            tx.commit().await?;
        }
        Ok(())
    }
    pub fn set(&self, values: &[(u32, Input)]) -> Result<Vec<(u16, u32, u32)>> {
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        ensure!(state.writable, CoreError::Forbidden);
        let mut pending = state.values.clone();
        let mut problems = Vec::new();
        for (index, (tag, input)) in values.iter().enumerate() {
            let id = (tag >> 16) as u16;
            let normalized = match input {
                Input::Value(value) => Some(value.clone()),
                Input::String8(bytes) => properties::string8(bytes, self.codepage)
                    .ok()
                    .map(Value::Text),
                Input::Other => None,
            };
            let accepted = match (id, tag & 0xffff, &normalized) {
                (0x0037 | 0x1000, 0x1e | 0x1f, Some(Value::Text(_))) => true,
                (0x001a, 0x1e | 0x1f, Some(Value::Text(value))) => {
                    value.eq_ignore_ascii_case("IPM.Note")
                }
                (0x1013, 0x102, Some(Value::Binary(value))) => !value.contains(&0),
                (0x3fde, 3, Some(Value::Int(value))) => matches!(value, 1252 | 65001),
                (0x0e07, 3, Some(Value::Int(value))) => value & !0x3ff == 0,
                _ => normalized.as_ref().is_some_and(|value| {
                    super::submission::valid(self.identity, id, *tag as u16, value)
                        || super::senders::valid(id, *tag as u16, value, self.codepage)
                }),
            };
            if accepted {
                let mut value = normalized.unwrap();
                if id == 0x0e07 {
                    if let Value::Int(flags) = &mut value {
                        *flags &= 9;
                    }
                }
                pending.insert(id, value);
            } else {
                problems.push((index as u16, *tag, 0x80070005));
            }
        }
        let size = value_bytes(&pending);
        ensure!(size <= MAXIMUM, CoreError::Quota);
        let removed: Vec<_> = pending
            .keys()
            .filter(|id| {
                values.iter().any(|(tag, _)| (tag >> 16) as u16 == **id)
                    && state.streams.contains_key(id)
            })
            .copied()
            .collect();
        let size =
            size + row_bytes(&state.recipients) + 512 * (state.streams.len() - removed.len());
        state.memory.resize(size)?;
        state.values = pending;
        for id in removed {
            state.streams.remove(&id);
        }
        if let Some(Value::Int(codepage)) = state.values.get(&0x3fde) {
            if let Some(data) = state.streams.get(&0x1013) {
                data.set_html_codepage(*codepage);
            }
        }
        Ok(problems)
    }
    pub async fn recipients(&self, app: &App, user: &User) -> Result<recipients::Set> {
        ensure!(self.owner == user.id, CoreError::Forbidden);
        let (saved, clear, changes) = {
            let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            (
                state.saved,
                state.clear_recipients,
                state.recipients.clone(),
            )
        };
        let mut rows = if let Some(saved) = saved {
            let mut tx = app.pool.begin().await?;
            let rows = messages::open(&mut tx, user.id, self.folder, saved.mid)
                .await?
                .recipient_set()?;
            tx.commit().await?;
            rows
        } else {
            recipients::Set::default()
        };
        if clear || !changes.is_empty() {
            rows.apply(clear, &changes)?;
        }
        Ok(rows)
    }
    pub async fn change_recipients(
        &self,
        app: &App,
        user: &User,
        clear: bool,
        changes: Option<&recipients::Changes>,
    ) -> Result<()> {
        self.validate(app, user).await?;
        let normalized = if let Some(changes) = changes {
            changes.normalize(app, self.codepage).await?
        } else {
            Vec::new()
        };
        let mut rows = self.recipients(app, user).await?;
        let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
        let mut pending = if clear {
            BTreeMap::new()
        } else {
            state.recipients.clone()
        };
        for (id, row) in normalized {
            pending.insert(id, row);
        }
        rows.apply(clear, &pending)?;
        rows.columns()?;
        ensure!(state.writable, CoreError::Forbidden);
        let size = value_bytes(&state.values) + row_bytes(&pending) + 512 * state.streams.len();
        state.memory.resize(size)?;
        state.clear_recipients |= clear;
        state.recipients = pending;
        Ok(())
    }
    pub async fn opening(
        self: &Arc<Self>,
        app: &App,
        user: &User,
        out: &mut super::wire::Writer,
    ) -> Result<Vec<u32>> {
        let props = self.properties(app, user).await?;
        let subject = match props.value(0x0037001f, true) {
            Some((_, Value::Text(value))) => Some(value.as_str()),
            _ => None,
        };
        messages::opening(
            subject,
            &self.recipients(app, user).await?,
            self.codepage,
            out,
        )
    }
    pub async fn properties(self: &Arc<Self>, app: &App, user: &User) -> Result<Properties> {
        ensure!(self.owner == user.id, CoreError::Forbidden);
        let (saved, import, mut values, recipient_changed, files, writable) = {
            let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            (
                state.saved,
                state.import.clone(),
                state.values.clone(),
                state.clear_recipients || !state.recipients.is_empty(),
                state.streams.clone(),
                state.writable,
            )
        };
        for (id, data) in files {
            if data.changed() {
                values.insert(
                    id,
                    data.value(app, super::properties::ROW_LIMIT, self.clone(), None)
                        .await?,
                );
                if id == 0x1013 && !values.contains_key(&0x3fde) {
                    values.insert(0x3fde, Value::Int(data.html_codepage()));
                }
            }
        }
        let mut props = if let Some(saved) = saved {
            let mut tx = app.pool.begin().await?;
            let item = messages::open(&mut tx, user.id, self.folder, saved.mid).await?;
            let props = item.properties(user.into())?;
            tx.commit().await?;
            props
        } else {
            let mut props = Properties::default();
            props.put(0x0ffe, Value::Int(5));
            props.put(0x001a, Value::Text("IPM.Note".into()));
            props.put(0x674a, Value::Long(self.mid));
            props.put(0x0e07, Value::Int(8));
            props.put(0x0e1b, Value::Bool(false));
            props.put(0x0e69, Value::Bool(false));
            props.put(0x0037, Value::Text(String::new()));
            props.put(0x1000, Value::Text(String::new()));
            props.put(0x1016, Value::Int(1));
            props
        };
        if values.contains_key(&0x1000) || values.contains_key(&0x1013) {
            props.remove(0x1000);
            props.remove(0x1013);
            props.put(0x0e1f, Value::Bool(false));
            props.put(
                0x1016,
                Value::Int(if values.contains_key(&0x1013) { 3 } else { 1 }),
            );
            if !values.contains_key(&0x1000) {
                if let Some(Value::Binary(bytes)) = values.get(&0x1013) {
                    let cpid = match values.get(&0x3fde) {
                        Some(Value::Int(value)) => *value,
                        _ => 65001,
                    };
                    match properties::string8(bytes, cpid) {
                        Ok(html) if !html.contains('\0') => {
                            props.put(0x1000, Value::Text(mail_parser::html_to_text(&html)))
                        }
                        _ => props.put(0x1000, Value::Error(0x1f, 0x8004011b)),
                    }
                } else if let Some(Value::TooLarge(_)) = values.get(&0x1013) {
                    props.put(0x1000, Value::TooLarge(0x1f));
                }
            }
        }
        super::senders::preview(
            app,
            user,
            &mut props,
            &values,
            self.codepage,
            saved.is_none(),
        )
        .await?;
        for (id, value) in values {
            if super::senders::field(id) {
                continue;
            }
            if id == 0x0037 {
                if let Value::Text(text) = &value {
                    let (prefix, normalized) = messages::split_subject(text);
                    props.put(0x003d, Value::Text(prefix));
                    props.put(0x0e1d, Value::Text(normalized.into()));
                }
            }
            if id == 0x0e07 {
                if let Value::Int(flags) = value {
                    props.put(0x0e69, Value::Bool(flags & 1 != 0));
                    let original = match props.value(0x0e070003, true) {
                        Some((_, Value::Int(value))) => *value,
                        _ => 0,
                    };
                    props.put(0x0e07, Value::Int((original & !9) | (flags & 9)));
                    continue;
                }
            }
            if id == 0x1013 {
                props.put(0x1016, Value::Int(3));
            }
            props.put(id, value);
        }
        if saved.is_none() || recipient_changed {
            self.recipients(app, user).await?.display(&mut props);
        }
        if let Some(import) = import {
            props.put(
                0x65e0,
                Value::Binary(identifiers::long_term(user.sync_id, self.mid)?[..22].to_vec()),
            );
            props.put(0x65e2, Value::Binary(import.header.key.clone()));
            props.put(0x65e3, Value::Binary(import.header.predecessors.encode()?));
            props.put(
                0x3008,
                Value::Time(messages::filetime(import.header.modified)),
            );
        }
        if let Some(has) = self.attachments.has_attachments()? {
            props.put(0x0e1b, Value::Bool(has));
            let flags = match props.value(0x0e070003, true) {
                Some((_, Value::Int(value))) => *value,
                _ => 0,
            };
            props.put(
                0x0e07,
                Value::Int(if has { flags | 16 } else { flags & !16 }),
            );
        }
        props.put(0x0ff4, Value::Int(if writable { 7 } else { 2 }));
        props.put(0x0ff7, Value::Int(u32::from(writable)));
        Ok(props)
    }
    pub async fn save(self: &Arc<Self>, app: &App, user: &User, force: bool) -> Result<Saved> {
        ensure!(self.owner == user.id, CoreError::Forbidden);
        let mut attachment_plan = self.attachments.plan()?;
        let (saved, import, mut values, clear, changes, files) = {
            let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            ensure!(state.writable, CoreError::Forbidden);
            (
                state.saved,
                state.import.clone(),
                state.values.clone(),
                state.clear_recipients,
                state.recipients.clone(),
                state.streams.clone(),
            )
        };
        if import
            .as_ref()
            .is_some_and(|import| import.flags & 0x40 == 0)
        {
            super::attachment_state::Set::initialize(self, app, user).await?;
        }
        let transfer = app
            .transfer_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let hold: interop::Hold = Arc::new(SaveHold {
            _transfer: transfer,
            _editor: self.clone(),
        });
        for (id, data) in &files {
            if data.changed() {
                let value = data
                    .value(app, usize::MAX, self.clone(), Some(hold.clone()))
                    .await?;
                if let Value::Error(_, code) = &value {
                    return Err(Failure(*code).into());
                }
                values.insert(*id, value);
                if *id == 0x1013 && !values.contains_key(&0x3fde) {
                    values.insert(0x3fde, Value::Int(data.html_codepage()));
                }
            }
        }
        let mut connection = SavingConnection {
            connection: Some(app.pool.acquire().await?),
            complete: false,
        };
        let mut tx = connection
            .connection
            .as_mut()
            .expect("live saving connection")
            .begin()
            .await?;
        if import.is_some() {
            super::replicas::lock(&mut tx, user).await?;
        } else {
            core::lock_owner(&mut tx, user.id).await?;
        }
        let mailbox = messages::mailbox(&mut tx, user.id, self.folder)
            .await?
            .ok_or(CoreError::NotFound)?;
        let mut recipient_rows = recipients::Set::default();
        let recipient_changed = clear || !changes.is_empty();
        let current = if import.is_some() {
            messages::batch(
                &mut tx,
                user.id,
                self.folder,
                mailbox,
                &[identifiers::counter(self.mid)?],
                false,
            )
            .await?
            .pop()
        } else if let Some(saved) = saved {
            Some(messages::open(&mut tx, user.id, self.folder, saved.mid).await?)
        } else {
            None
        };
        let mut conflict = None;
        if let Some(import) = &import {
            if let Some(current) = &current {
                let props = current.properties(user.into())?;
                let (_, Value::Binary(bytes)) =
                    props.value(0x65e30102, true).ok_or(Failure(0x8004011b))?
                else {
                    return Err(Failure(0x8004011b).into());
                };
                match import
                    .header
                    .compare(&super::sync_state::Predecessors::decode(bytes)?)?
                {
                    super::origin::Relation::Ignore => return Err(Failure(0x80040801).into()),
                    super::origin::Relation::Conflict => {
                        ensure!(import.flags & 0x40 == 0, Failure(0x80040802));
                        conflict = Some(
                            super::conflicts::capture(app, &mut tx, user, self, current).await?,
                        );
                    }
                    super::origin::Relation::Supersedes => {}
                }
            } else {
                ensure!(import.base.is_none(), Failure(0x80040800));
                super::replicas::usable(
                    &mut tx,
                    user,
                    self.folder,
                    identifiers::counter(self.mid)?,
                )
                .await?;
                super::replicas::claim(&mut tx, user, identifiers::counter(self.mid)?).await?;
            }
        }
        let mut import_received = None;
        let source = if let Some(current) = current {
            ensure!(
                import.is_some()
                    || force
                    || saved.is_some_and(|saved| current.change_number == saved.version),
                Failure(0x80040109)
            );
            if import.is_none() {
                if let Some(plan) = &mut attachment_plan {
                    plan.rebase(
                        app,
                        &mut tx,
                        user.id,
                        current.id,
                        current.blob_id,
                        hold.clone(),
                    )
                    .await?;
                }
            }
            if import.is_none()
                && values.is_empty()
                && !recipient_changed
                && !attachment_plan.as_ref().is_some_and(|plan| plan.changed())
            {
                let saved = Saved {
                    mid: self.mid,
                    blob: current.blob_id,
                    version: current.change_number,
                };
                sqlx::query("UPDATE messages SET mapi_committed_at=clock_timestamp() WHERE owner_id=$1 AND id=$2").bind(user.id).bind(current.id).execute(&mut *tx).await?;
                let attachments = attachment_plan
                    .as_ref()
                    .map(|plan| plan.ready_without_changes(self))
                    .transpose()?;
                tx.commit().await?;
                connection.complete = true;
                if let Some(ready) = attachments {
                    self.attachments.commit(ready, saved.blob)?;
                }
                self.state.lock().map_err(|_| CoreError::RateLimited)?.saved = Some(saved);
                return Ok(saved);
            }
            if recipient_changed && import.is_none() {
                recipient_rows = current.recipient_set()?;
            }
            import_received = Some(current.received_at);
            Some(current.id)
        } else {
            None
        };
        if recipient_changed {
            recipient_rows.apply(clear, &changes)?;
        }
        let mut value = if let Some(source) = source.filter(|_| import.is_none()) {
            interop::project_held(app, &mut tx, user.id, source, &json!({"properties":["mailboxIds","keywords","receivedAt","from","sender","replyTo","to","cc","bcc","messageId","inReplyTo","references","subject","sentAt","bodyStructure","attachments"]}),hold.clone()).await?.ok_or(CoreError::NotFound)?
        } else {
            let domain = user
                .email
                .rsplit_once('@')
                .map(|(_, domain)| domain)
                .ok_or(CoreError::NotFound)?;
            json!({"mailboxIds":{mailbox.to_string():true},"keywords":{"$draft":true},"from":[{"name":user.display_name,"email":user.email}],"subject":"","messageId":[format!("{}@{}",self.id.simple(),domain)],"sentAt":self.created.to_rfc3339()})
        };
        if import.is_some() {
            if let Some(source) = source {
                let boxes: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT mailbox_id FROM mailbox_messages WHERE owner_id=$1 AND message_id=$2",
                )
                .bind(user.id)
                .bind(source)
                .fetch_all(&mut *tx)
                .await?;
                value["mailboxIds"] = serde_json::Value::Object(
                    boxes
                        .into_iter()
                        .map(|id| (id.to_string(), true.into()))
                        .collect(),
                );
                if let Some(received) = import_received {
                    value["receivedAt"] = received.to_rfc3339().into();
                }
            }
        }
        if recipient_changed {
            recipient_rows.composition(&mut value);
        }
        if let Some(Value::Text(subject)) = values.get(&0x0037) {
            value["subject"] = subject.clone().into();
        }
        let sender_links = super::senders::change(
            &mut tx,
            user,
            &mut value,
            &values,
            self.codepage,
            source.is_none() || import.is_some(),
        )
        .await?;
        if values.contains_key(&0x1000) || values.contains_key(&0x1013) {
            value.as_object_mut().unwrap().remove("bodyStructure");
            value.as_object_mut().unwrap().remove("textBody");
            value.as_object_mut().unwrap().remove("htmlBody");
            value["bodyValues"] = json!({});
            if let Some(Value::Text(text)) = values.get(&0x1000) {
                value["textBody"] = json!([{"partId":"text","type":"text/plain"}]);
                value["bodyValues"]["text"] = json!({"value":text});
            }
            if let Some(Value::Binary(bytes)) = values.get(&0x1013) {
                ensure!(!bytes.contains(&0), Failure(0x8004011b));
                let cpid = match values.get(&0x3fde) {
                    Some(Value::Int(value)) => *value,
                    _ => 65001,
                };
                let html = properties::string8_limited(bytes, cpid, app.config.max_message_bytes)
                    .map_err(|error| {
                    if core::is_quota(&error) {
                        error
                    } else {
                        Failure(0x8004011b).into()
                    }
                })?;
                value["htmlBody"] = json!([{"partId":"html","type":"text/html"}]);
                value["bodyValues"]["html"] = json!({"value":html});
            }
        }
        if let Some(Value::Int(flags)) = values.get(&0x0e07) {
            let keywords = value["keywords"].as_object_mut().unwrap();
            for (name, bit) in [("$seen", 1), ("$draft", 8)] {
                if flags & bit != 0 {
                    keywords.insert(name.into(), true.into());
                } else {
                    keywords.remove(name);
                }
            }
        }
        let (attachment_blobs, attachment_order) = if let Some(plan) = &attachment_plan {
            plan.apply(app, &mut value, hold.clone()).await?
        } else {
            (BTreeMap::new(), Vec::new())
        };
        if value.get("bodyStructure").is_some() {
            value.as_object_mut().unwrap().remove("attachments");
            crate::exchange::ews::composition_part(&mut value["bodyStructure"]);
        } else {
            for name in ["textBody", "htmlBody", "attachments"] {
                if let Some(parts) = value[name].as_array_mut() {
                    for part in parts {
                        crate::exchange::ews::composition_part(part);
                    }
                }
            }
        }
        let boxes = value["mailboxIds"]
            .as_object()
            .unwrap()
            .keys()
            .map(|id| Uuid::parse_str(id))
            .collect::<std::result::Result<BTreeSet<_>, _>>()?;
        let mut flags = interop::flags(&value["keywords"])?;
        let received = value["receivedAt"]
            .as_str()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&Utc));
        let raw = if attachment_plan.is_some() {
            interop::compose_with_blobs(app, &mut tx, user, &value, attachment_blobs, hold.clone())
                .await?
        } else {
            interop::compose_held(app, &mut tx, user, &value, hold.clone()).await?
        };
        let (raw, mut ready) = if let Some(plan) = &attachment_plan {
            let (raw, ready) = plan
                .inspect(self, app, raw, attachment_order, hold.clone())
                .await?;
            (raw, Some(ready))
        } else {
            (raw, None)
        };
        let (raw, resolution) = if let Some(captured) = conflict {
            let incoming = super::conflicts::Incoming {
                raw,
                import: import.as_ref().expect("conflicting import").clone(),
                ready: ready.take(),
                recipients: recipient_rows.clone(),
                senders: sender_links,
                values: values.clone(),
                flags: flags.clone(),
            };
            let mut resolution =
                super::conflicts::prepare(app, self, captured, incoming, hold.clone()).await?;
            flags = resolution.flags.clone();
            ready = resolution.ready.take();
            (
                resolution.raw.take().expect("prepared conflict MIME"),
                Some(resolution),
            )
        } else {
            (raw, None)
        };
        let id = if let Some(source) = source {
            interop::replace_held(
                app,
                &mut tx,
                user.id,
                source,
                raw,
                &boxes,
                &flags,
                received,
                Some(hold.clone()),
            )
            .await?
        } else {
            let id = interop::insert_held(
                app,
                &mut tx,
                user.id,
                raw,
                &boxes,
                &flags,
                received,
                hold.clone(),
            )
            .await?;
            sqlx::query("UPDATE mailbox_messages SET mapi_id=$1 WHERE owner_id=$2 AND mailbox_id=$3 AND message_id=$4").bind(identifiers::counter(self.mid)?).bind(user.id).bind(mailbox).bind(id).execute(&mut *tx).await?;
            sqlx::query("UPDATE exchange_events SET mapi_mid=$1 WHERE owner_id=$2 AND collection_id=$3 AND source_id=$4 AND kind='message' AND operation='created'")
                .bind(identifiers::counter(self.mid)?).bind(user.id).bind(mailbox).bind(id).execute(&mut *tx).await?;
            id
        };
        let (blob, version): (Uuid, i64) = sqlx::query_as(
            "SELECT blob_id,mapi_change_number FROM messages WHERE owner_id=$1 AND id=$2",
        )
        .bind(user.id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if let Some(import) = &import {
            let (metadata, modified) = if let Some(resolution) = &resolution {
                (
                    resolution.stored(version, blob)?,
                    resolution.winner.modified_at()?,
                )
            } else {
                (
                    json!({"mapiSync":import.header.stored(user.sync_id, version)?}),
                    import.header.modified,
                )
            };
            sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties,modified_at) SELECT owner_id,'message',id,id,change_seq,$3::jsonb,$4 FROM messages WHERE owner_id=$1 AND id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=(exchange_objects.properties-ARRAY['mapiRecipients','mapiAttachments','mapiSenders','mapiTransport','mapiProperties','mapiConflicts'])||EXCLUDED.properties,modified_at=EXCLUDED.modified_at,change_seq=EXCLUDED.change_seq,deleted=false").bind(user.id).bind(id).bind(metadata).bind(modified).execute(&mut *tx).await?;
            sqlx::query("UPDATE messages SET mapi_modified_at=$3,mapi_modified_ticks=$4 WHERE owner_id=$1 AND id=$2")
                .bind(user.id)
                .bind(id)
                .bind(modified)
                .bind(messages::filetime(modified) as i64)
                .execute(&mut *tx)
                .await?;
        }
        if recipient_changed && resolution.is_none() {
            recipient_rows.save(&mut tx, user.id, id).await?;
        }
        if resolution.is_none() {
            super::submission::persist(&mut tx, user.into(), id, &values).await?;
            if let Some(links) = sender_links {
                super::senders::persist(&mut tx, user.id, id, links).await?;
            }
        }
        if let Some(ready) = &ready {
            ready.persist(&mut tx, user.id, id, blob).await?;
        }
        sqlx::query(
            "UPDATE messages SET mapi_committed_at=clock_timestamp() WHERE owner_id=$1 AND id=$2",
        )
        .bind(user.id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        let seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(max(current_seq),0) FROM entity_states WHERE owner_id=$1",
        )
        .bind(user.id)
        .fetch_one(&mut *tx)
        .await?;
        let uploaded = if let Some(import) = &import {
            let read:i64=sqlx::query_scalar("SELECT mapi_read_number FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND message_id=$3").bind(user.id).bind(mailbox).bind(id).fetch_one(&mut *tx).await?;
            Some(
                import
                    .collector
                    .acknowledge(
                        app,
                        user,
                        resolution.is_none().then_some(version),
                        Some(read),
                    )
                    .await?,
            )
        } else {
            None
        };
        tx.commit().await?;
        connection.complete = true;
        if let (Some(import), Some(uploaded)) = (&import, uploaded) {
            import.collector.commit(uploaded);
        }
        if let Some(ready) = ready {
            if resolution.is_some() {
                self.attachments.commit_conflict(ready, blob)?;
            } else {
                self.attachments.commit(ready, blob)?;
            }
        }
        let saved = Saved {
            mid: self.mid,
            blob,
            version,
        };
        {
            let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            state.saved = Some(saved);
            state.import = None;
            state.values.clear();
            state.recipients.clear();
            state.clear_recipients = false;
            for data in state.streams.values() {
                data.clean();
            }
            let bytes = 512 * state.streams.len();
            state.memory.resize(bytes)?;
        }
        app.notify(user.id, seq, "Email");
        Ok(saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn editing_bytes_share_owner_and_global_limits_and_failed_growth_keeps_no_permits() {
        let budgets = Budgets::default();
        let owner = Uuid::new_v4();
        let first = budgets.admit(owner).unwrap();
        let second = budgets.admit(owner).unwrap();
        let mut a = first.memory().unwrap();
        let mut b = second.memory().unwrap();
        a.resize(1536 * 1024).unwrap();
        assert!(b.resize(1024 * 1024).is_err());
        assert_eq!(
            budgets.bytes.available_permits(),
            8 * 1024 * 1024 - 1536 * 1024
        );
        assert_eq!(first._owner.bytes.available_permits(), 512 * 1024);
        a.resize(0).unwrap();
        b.resize(2 * 1024 * 1024).unwrap();
        let mut others = Vec::new();
        for _ in 0..3 {
            let admission = budgets.admit(Uuid::new_v4()).unwrap();
            let mut memory = admission.memory().unwrap();
            memory.resize(2 * 1024 * 1024).unwrap();
            others.push((admission, memory));
        }
        let denied = budgets.admit(Uuid::new_v4()).unwrap();
        let mut memory = denied.memory().unwrap();
        assert!(memory.resize(1).is_err());
        assert_eq!(denied._owner.bytes.available_permits(), 2 * 1024 * 1024);
        others.pop();
        memory.resize(1).unwrap();
        drop(memory);
        drop(others);
        drop(b);
        assert_eq!(budgets.bytes.available_permits(), 8 * 1024 * 1024);
    }
}
