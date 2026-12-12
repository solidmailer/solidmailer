//! MAPI contexts are separate from HTTP authentication. Every lookup is bound
//! to the authenticated account, replica, application credential and endpoint.
use super::identifiers::Identity;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Instant,
};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard, Semaphore};
use uuid::Uuid;

const IDLE: u64 = 900;
const LIFETIME: u64 = 12 * 3600;
#[derive(Debug, thiserror::Error)]
#[error("MAPI session is unavailable")]
pub(super) struct Fault(pub u8);
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Endpoint {
    Mail,
    AddressBook,
}
pub(super) struct Context {
    pub codepage: u32,
    pub client: Uuid,
    pub handles: HashMap<u32, Object>,
    pub logons: HashMap<u8, [u64; 13]>,
    pub notifications: Arc<super::notifications::State>,
    next_handle: u32,
}
#[derive(Clone)]
pub(super) enum Object {
    Synchronization {
        logon: u8,
        context: Arc<AsyncMutex<super::sync::Context>>,
    },
    FastTransfer {
        logon: u8,
        cursor: super::fast_transfer::Cursor,
        error: Option<u32>,
        version: Option<[u16; 3]>,
    },
    Notification {
        logon: u8,
        subscription: Arc<super::notifications::Subscription>,
    },
    Store {
        logon: u8,
    },
    Folder {
        logon: u8,
        id: u64,
    },
    Message {
        logon: u8,
        folder: u64,
        id: u64,
        blob: Uuid,
        codepage: u32,
        writable: bool,
        version: i64,
        editor: Option<Arc<super::editors::Editor>>,
        recipient_columns: Arc<Vec<u32>>,
    },
    Draft {
        logon: u8,
        editor: Arc<super::editors::Editor>,
        recipient_columns: Arc<Vec<u32>>,
    },
    Embedded {
        logon: u8,
        source: super::attachments::Source,
        mid: u64,
        codepage: u32,
        writable: bool,
    },
    Stream {
        logon: u8,
        folder: u64,
        message: u64,
        version: Option<Uuid>,
        data: Arc<super::streams::Buffer>,
        position: u64,
        editor: Option<Arc<super::editors::Editor>>,
        attachment: Option<Arc<super::attachment_state::Attachment>>,
    },
    EditableStream {
        logon: u8,
        editor: Arc<super::editors::Editor>,
        data: Arc<super::streams::Editable>,
        position: u64,
        writable: bool,
        attachment: Option<Arc<super::attachment_state::Attachment>>,
    },
    EditableAttachment {
        logon: u8,
        attachment: Arc<super::attachment_state::Attachment>,
    },
    Attachment {
        logon: u8,
        source: super::attachments::Source,
        number: u32,
        codepage: u32,
        writable: bool,
    },
    Table {
        logon: u8,
        rows: Arc<super::tables::Snapshot>,
        columns: Vec<u32>,
        position: usize,
        unicode: bool,
        watch: Option<Arc<super::notifications::Subscription>>,
    },
}
impl Object {
    pub fn logon(&self) -> u8 {
        match self {
            Self::Synchronization { logon, .. }
            | Self::FastTransfer { logon, .. }
            | Self::Notification { logon, .. }
            | Self::Store { logon }
            | Self::Folder { logon, .. }
            | Self::Message { logon, .. }
            | Self::Draft { logon, .. }
            | Self::Embedded { logon, .. }
            | Self::Stream { logon, .. }
            | Self::EditableStream { logon, .. }
            | Self::EditableAttachment { logon, .. }
            | Self::Attachment { logon, .. }
            | Self::Table { logon, .. } => *logon,
        }
    }
}
impl Context {
    pub fn can_allocate(&self) -> Result<()> {
        ensure!(
            self.handles.len() < 256
                && self
                    .next_handle
                    .checked_add(1)
                    .is_some_and(|id| id != u32::MAX),
            crate::core::CoreError::Quota
        );
        Ok(())
    }
    pub fn allocate(&mut self, object: Object) -> Result<u32> {
        ensure!(self.handles.len() < 256, crate::core::CoreError::Quota);
        if matches!(object, Object::Table { .. }) {
            ensure!(
                self.handles
                    .values()
                    .filter(|object| matches!(object, Object::Table { .. }))
                    .count()
                    < 32,
                crate::core::CoreError::Quota
            );
        }
        self.next_handle = self
            .next_handle
            .checked_add(1)
            .filter(|id| *id != u32::MAX)
            .ok_or(crate::core::CoreError::Quota)?;
        self.handles.insert(self.next_handle, object);
        Ok(self.next_handle)
    }
    pub fn release_logon(&mut self, logon: u8) {
        self.logons.remove(&logon);
        self.handles.retain(|_, object| {
            if object.logon() == logon {
                super::notifications::cancel(object);
                false
            } else {
                true
            }
        });
        self.notifications.changed.notify_waiters();
    }
}
pub(super) struct Session {
    owner: Uuid,
    replica: Uuid,
    credential: Option<Uuid>,
    endpoint: Endpoint,
    created: u64,
    expires: AtomicU64,
    invalid: AtomicBool,
    context: Arc<AsyncMutex<Context>>,
    pub client: Uuid,
    pub notifications: Arc<super::notifications::State>,
    waiting: Mutex<std::sync::Weak<WaitState>>,
    started: Instant,
}
impl Session {
    pub fn valid(&self) -> Result<()> {
        ensure!(!self.invalid.load(Ordering::Acquire), Fault(15));
        let now = self.started.elapsed().as_secs();
        ensure!(
            self.expires.load(Ordering::Acquire) > now
                && now.saturating_sub(self.created) < LIFETIME,
            Fault(10)
        );
        Ok(())
    }
    pub fn begin_wait(self: &Arc<Self>, client: Uuid) -> Result<WaitGuard> {
        self.valid()?;
        ensure!(self.client == client, Fault(4));
        let mut waiting = self.waiting.lock().map_err(|_| Fault(1))?;
        ensure!(
            !waiting
                .upgrade()
                .is_some_and(|wait| !wait.closed.load(Ordering::Acquire)),
            Fault(15)
        );
        let state = Arc::new(WaitState {
            session: self.clone(),
            closed: AtomicBool::new(false),
        });
        *waiting = Arc::downgrade(&state);
        Ok(WaitGuard(state))
    }
    pub fn invalidate(&self) {
        self.invalid.store(true, Ordering::Release);
        self.notifications.close();
    }
    pub fn operation(self: &Arc<Self>) -> Operation {
        Operation {
            session: self.clone(),
            complete: false,
        }
    }
    /// MS-OXCMAPIHTTP permits one active ordinary request per context. A
    /// sequencing violation invalidates that context; NotificationWait will
    /// use a separate path without taking this request guard.
    pub fn enter(&self) -> Result<OwnedMutexGuard<Context>> {
        ensure!(!self.invalid.load(Ordering::Acquire), Fault(15));
        match self.context.clone().try_lock_owned() {
            Ok(guard) => Ok(guard),
            Err(_) => {
                self.invalidate();
                Err(Fault(15).into())
            }
        }
    }
}
struct WaitState {
    session: Arc<Session>,
    closed: AtomicBool,
}
#[derive(Clone)]
pub(super) struct WaitGuard(Arc<WaitState>);
impl WaitGuard {
    pub fn valid(&self) -> Result<()> {
        ensure!(!self.0.closed.load(Ordering::Acquire), Fault(15));
        self.0.session.valid()
    }
}
impl Drop for WaitGuard {
    fn drop(&mut self) {
        if !self.0.closed.swap(true, Ordering::AcqRel) {
            let session = &self.0.session;
            let now = session.started.elapsed().as_secs();
            if !session.invalid.load(Ordering::Acquire)
                && now.saturating_sub(session.created) < LIFETIME
            {
                session.expires.store(
                    (now + IDLE).min(session.created + LIFETIME),
                    Ordering::Release,
                );
            }
            session.notifications.changed.notify_waiters();
        }
    }
}
/// A canceled operation can have allocated handles or committed earlier ROPs
/// without delivering their response. Such a context must never be resumed.
pub(super) struct Operation {
    session: Arc<Session>,
    complete: bool,
}
impl Operation {
    pub fn complete(&mut self) {
        self.complete = true;
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        if !self.complete {
            self.session.invalidate();
        }
    }
}
pub(crate) struct Registry {
    started: Instant,
    sessions: Mutex<HashMap<[u8; 32], Arc<Session>>>,
    pub streams: super::streams::Budgets,
    pub editors: super::editors::Budgets,
    pub sync_memory: super::sync_memory::Budgets,
    // HTTP handler admission ends at the response headers. A streamed request
    // retains this separate admission until both work and body are released.
    pub executions: Arc<Semaphore>,
}
impl Default for Registry {
    fn default() -> Self {
        Self {
            executions: Arc::new(Semaphore::new(8)),
            started: Instant::now(),
            sessions: Mutex::new(HashMap::new()),
            streams: super::streams::Budgets::default(),
            editors: super::editors::Budgets::default(),
            sync_memory: super::sync_memory::Budgets::default(),
        }
    }
}
fn digest(token: &str) -> Result<[u8; 32]> {
    ensure!(token.len() == 43, Fault(6));
    let bytes = URL_SAFE_NO_PAD.decode(token).map_err(|_| Fault(6))?;
    ensure!(
        bytes.len() == 32 && URL_SAFE_NO_PAD.encode(&bytes) == token,
        Fault(6)
    );
    Ok(Sha256::digest(token.as_bytes()).into())
}
impl Registry {
    pub fn collect(&self) -> Result<()> {
        let now = self.started.elapsed().as_secs();
        self.sessions
            .lock()
            .map_err(|_| Fault(1))?
            .retain(|_, session| {
                session.expires.load(Ordering::Acquire) > now
                    && now.saturating_sub(session.created) < LIFETIME
                    && !session.invalid.load(Ordering::Acquire)
            });
        Ok(())
    }
    pub(super) fn create(
        &self,
        identity: Identity,
        credential: Option<Uuid>,
        endpoint: Endpoint,
        codepage: u32,
        client: Uuid,
    ) -> Result<String> {
        let now = self.started.elapsed().as_secs();
        let mut sessions = self.sessions.lock().map_err(|_| Fault(1))?;
        sessions.retain(|_, session| {
            if session.owner == identity.mailbox && session.replica != identity.replica {
                session.invalidate();
            }
            session.expires.load(Ordering::Acquire) > now
                && now.saturating_sub(session.created) < LIFETIME
                && !session.invalid.load(Ordering::Acquire)
        });
        ensure!(
            sessions.len() < 1024
                && sessions
                    .values()
                    .filter(|session| session.owner == identity.mailbox)
                    .count()
                    < 16,
            crate::core::CoreError::RateLimited
        );
        let mut bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let notifications = Arc::new(super::notifications::State::default());
        sessions.insert(
            digest(&token)?,
            Arc::new(Session {
                owner: identity.mailbox,
                replica: identity.replica,
                credential,
                endpoint,
                created: now,
                expires: AtomicU64::new(now + IDLE),
                invalid: AtomicBool::new(false),
                client,
                notifications: notifications.clone(),
                waiting: Mutex::new(std::sync::Weak::new()),
                started: self.started,
                context: Arc::new(AsyncMutex::new(Context {
                    codepage,
                    client,
                    handles: HashMap::new(),
                    logons: HashMap::new(),
                    notifications,
                    next_handle: 0,
                })),
            }),
        );
        Ok(token)
    }
    pub(super) fn get(
        &self,
        token: &str,
        identity: Identity,
        credential: Option<Uuid>,
        endpoint: Endpoint,
    ) -> Result<Arc<Session>> {
        let id = digest(token)?;
        let now = self.started.elapsed().as_secs();
        let sessions = self.sessions.lock().map_err(|_| Fault(1))?;
        let session = sessions.get(&id).ok_or(Fault(10))?;
        ensure!(
            session.owner == identity.mailbox
                && session.credential == credential
                && session.endpoint == endpoint,
            Fault(11)
        );
        if session.replica != identity.replica {
            session.invalidate();
            return Err(Fault(15).into());
        }
        ensure!(
            session.expires.load(Ordering::Acquire) > now
                && now.saturating_sub(session.created) < LIFETIME,
            Fault(10)
        );
        ensure!(!session.invalid.load(Ordering::Acquire), Fault(15));
        session.expires.store(
            (now + IDLE).min(session.created + LIFETIME),
            Ordering::Release,
        );
        Ok(session.clone())
    }
    pub(super) fn remove(
        &self,
        token: &str,
        owner: Uuid,
        credential: Option<Uuid>,
        endpoint: Endpoint,
    ) -> Result<()> {
        let id = digest(token)?;
        let mut sessions = self.sessions.lock().map_err(|_| Fault(1))?;
        if let Some(session) = sessions.get(&id) {
            ensure!(
                session.owner == owner
                    && session.credential == credential
                    && session.endpoint == endpoint,
                Fault(11)
            );
            session.invalidate();
        }
        sessions.remove(&id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn notification_waits_have_independent_cancelable_leases() {
        let registry = Registry::default();
        let owner = Identity {
            mailbox: Uuid::new_v4(),
            replica: Uuid::new_v4(),
        };
        let client = Uuid::new_v4();
        let token = registry
            .create(owner, None, Endpoint::Mail, 1252, client)
            .unwrap();
        let session = registry.get(&token, owner, None, Endpoint::Mail).unwrap();
        assert!(session.begin_wait(Uuid::new_v4()).is_err());
        let body = session.begin_wait(client).unwrap();
        let worker = body.clone();
        assert!(session.begin_wait(client).is_err());
        // A waiting request neither takes the ordinary mutex nor invalidates
        // its session when a second wait violates sequencing.
        drop(session.enter().unwrap());
        session.valid().unwrap();
        drop(body);
        let replacement = session.begin_wait(client).unwrap();
        assert!(worker.valid().is_err());
        drop(worker);
        replacement.valid().unwrap();
        assert!(
            session.begin_wait(client).is_err(),
            "an old worker released a replacement wait"
        );
        session.invalidate();
        assert!(replacement.valid().is_err());
        assert!(session.notifications.snapshot().is_err());
    }
    #[test]
    fn contexts_are_scoped_bounded_expiring_and_invalidated_on_overlap() {
        let registry = Registry::default();
        let owner = Identity {
            mailbox: Uuid::new_v4(),
            replica: Uuid::new_v4(),
        };
        let credential = Some(Uuid::new_v4());
        let client = Uuid::new_v4();
        let token = registry
            .create(owner, credential, Endpoint::Mail, 1252, client)
            .unwrap();
        assert!(
            registry
                .get(
                    &token,
                    Identity {
                        mailbox: Uuid::new_v4(),
                        replica: owner.replica
                    },
                    credential,
                    Endpoint::Mail
                )
                .is_err()
        );
        assert!(registry.get(&token, owner, None, Endpoint::Mail).is_err());
        assert!(
            registry
                .get(&token, owner, credential, Endpoint::AddressBook)
                .is_err()
        );
        let session = registry
            .get(&token, owner, credential, Endpoint::Mail)
            .unwrap();
        let guard = session.enter().unwrap();
        assert_eq!(guard.codepage, 1252);
        assert_eq!(guard.client, client);
        assert!(session.enter().is_err());
        drop(guard);
        assert!(
            registry
                .get(&token, owner, credential, Endpoint::Mail)
                .is_err()
        );
        registry
            .remove(&token, owner.mailbox, credential, Endpoint::Mail)
            .unwrap();
        for _ in 0..16 {
            registry
                .create(owner, credential, Endpoint::Mail, 1252, Uuid::new_v4())
                .unwrap();
        }
        assert!(
            registry
                .create(owner, credential, Endpoint::Mail, 1252, client)
                .is_err()
        );
        for session in registry.sessions.lock().unwrap().values() {
            session.expires.store(0, Ordering::Release);
        }
        let token = registry
            .create(owner, credential, Endpoint::Mail, 1252, client)
            .unwrap();
        assert!(
            registry
                .get(&token, owner, credential, Endpoint::Mail)
                .is_ok()
        );
    }

    #[test]
    fn a_new_replica_retires_old_contexts_without_exhausting_account_admission() {
        let registry = Registry::default();
        let owner = Identity {
            mailbox: Uuid::new_v4(),
            replica: Uuid::new_v4(),
        };
        let token = registry
            .create(owner, None, Endpoint::Mail, 1252, Uuid::new_v4())
            .unwrap();
        let old = registry.get(&token, owner, None, Endpoint::Mail).unwrap();
        let wait = old.begin_wait(old.client).unwrap();
        for _ in 1..16 {
            registry
                .create(owner, None, Endpoint::Mail, 1252, Uuid::new_v4())
                .unwrap();
        }
        let other = Identity {
            mailbox: Uuid::new_v4(),
            replica: Uuid::new_v4(),
        };
        let other_token = registry
            .create(other, None, Endpoint::Mail, 1252, Uuid::new_v4())
            .unwrap();
        let current = Identity {
            replica: Uuid::new_v4(),
            ..owner
        };
        let new_token = registry
            .create(current, None, Endpoint::Mail, 1252, Uuid::new_v4())
            .unwrap();
        assert!(old.valid().is_err());
        assert!(wait.valid().is_err());
        assert!(registry.get(&token, current, None, Endpoint::Mail).is_err());
        assert!(
            registry
                .get(&new_token, current, None, Endpoint::Mail)
                .is_ok()
        );
        assert!(
            registry
                .get(&other_token, other, None, Endpoint::Mail)
                .is_ok()
        );
        registry
            .remove(&new_token, owner.mailbox, None, Endpoint::Mail)
            .unwrap();
    }
}
