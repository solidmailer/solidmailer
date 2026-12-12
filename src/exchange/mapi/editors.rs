//! Handle-local changes remain private until SaveChanges. Fixed admission bounds
//! retained metadata across every context belonging to an account.
use super::{
    identifiers, messages,
    properties::{self, Input, Properties, Value},
    rop::Failure,
};
use crate::{
    core::{self, App, CoreError},
    jmap::interop,
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

const MAXIMUM: usize = 128 * 1024;
struct Owner {
    slots: Arc<Semaphore>,
}
pub(super) struct Budgets {
    slots: Arc<Semaphore>,
    owners: Mutex<HashMap<Uuid, Weak<Owner>>>,
}
impl Default for Budgets {
    fn default() -> Self {
        Self {
            slots: Arc::new(Semaphore::new(64)),
            owners: Mutex::new(HashMap::new()),
        }
    }
}
struct Admission {
    _global: OwnedSemaphorePermit,
    _own: OwnedSemaphorePermit,
    _owner: Arc<Owner>,
}
impl Budgets {
    fn admit(&self, id: Uuid) -> Result<Admission> {
        let mut owners = self.owners.lock().map_err(|_| CoreError::RateLimited)?;
        owners.retain(|_, entry| entry.strong_count() > 0);
        let owner = owners.get(&id).and_then(Weak::upgrade).unwrap_or_else(|| {
            Arc::new(Owner {
                slots: Arc::new(Semaphore::new(16)),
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
        })
    }
}
#[derive(Clone, Copy)]
pub(super) struct Saved {
    pub mid: u64,
    pub blob: Uuid,
    pub version: i64,
}
struct State {
    saved: Option<Saved>,
    values: BTreeMap<u16, Value>,
}
pub(super) struct Editor {
    pub folder: u64,
    pub codepage: u32,
    pub mid: u64,
    owner: Uuid,
    id: Uuid,
    created: DateTime<Utc>,
    state: Mutex<State>,
    _admission: Admission,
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
        Ok(Arc::new(Self {
            folder,
            codepage,
            mid,
            owner: user.id,
            id: Uuid::new_v4(),
            created: Utc::now(),
            state: Mutex::new(State {
                saved,
                values: BTreeMap::new(),
            }),
            _admission: app.mapi_sessions.editors.admit(user.id)?,
        }))
    }
    pub fn saved(&self) -> Result<Option<Saved>> {
        Ok(self.state.lock().map_err(|_| CoreError::RateLimited)?.saved)
    }
    pub fn dirty(&self) -> Result<bool> {
        Ok(!self
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .values
            .is_empty())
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
                (0x0e07, 3, Some(Value::Int(value))) => value & !9 == 0,
                _ => false,
            };
            if accepted {
                pending.insert(id, normalized.unwrap());
            } else {
                problems.push((index as u16, *tag, 0x80070005));
            }
        }
        let size: usize = pending
            .values()
            .map(|value| match value {
                Value::Text(value) => value.len() + 64,
                Value::Binary(value) => value.len() + 64,
                _ => 64,
            })
            .sum();
        ensure!(size <= MAXIMUM, CoreError::Quota);
        state.values = pending;
        Ok(problems)
    }
    pub async fn properties(&self, app: &App, user: &User) -> Result<Properties> {
        ensure!(self.owner == user.id, CoreError::Forbidden);
        let (saved, values) = {
            let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            (state.saved, state.values.clone())
        };
        let mut props = if let Some(saved) = saved {
            let mut tx = app.pool.begin().await?;
            let item = messages::open(&mut tx, user.id, self.folder, saved.mid).await?;
            let props = item.properties(user.id)?;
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
                    let html = properties::string8(bytes, cpid).map_err(|_| Failure(0x80070057))?;
                    props.put(0x1000, Value::Text(mail_parser::html_to_text(&html)));
                }
            }
        }
        for (id, value) in values {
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
                }
            }
            if id == 0x1013 {
                props.put(0x1016, Value::Int(3));
            }
            props.put(id, value);
        }
        props.put(0x0ff4, Value::Int(7));
        props.put(0x0ff7, Value::Int(1));
        Ok(props)
    }
    pub async fn save(&self, app: &App, user: &User, force: bool) -> Result<Saved> {
        ensure!(self.owner == user.id, CoreError::Forbidden);
        let (saved, values) = {
            let state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            (state.saved, state.values.clone())
        };
        let _transfer = app
            .transfer_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let mut tx = app.pool.begin().await?;
        core::lock_owner(&mut tx, user.id).await?;
        let mailbox = messages::mailbox(&mut tx, user.id, self.folder)
            .await?
            .ok_or(CoreError::NotFound)?;
        let source = if let Some(saved) = saved {
            let current = messages::open(&mut tx, user.id, self.folder, saved.mid).await?;
            ensure!(
                force || current.change_number == saved.version,
                Failure(0x80040109)
            );
            if values.is_empty() {
                let saved = Saved {
                    mid: self.mid,
                    blob: current.blob_id,
                    version: current.change_number,
                };
                sqlx::query("UPDATE messages SET mapi_committed_at=clock_timestamp() WHERE owner_id=$1 AND id=$2").bind(user.id).bind(current.id).execute(&mut *tx).await?;
                tx.commit().await?;
                self.state.lock().map_err(|_| CoreError::RateLimited)?.saved = Some(saved);
                return Ok(saved);
            }
            Some(current.id)
        } else {
            None
        };
        let mut value = if let Some(source) = source {
            interop::project(app, &mut tx, user.id, source, &json!({"properties":["mailboxIds","keywords","receivedAt","from","sender","replyTo","to","cc","bcc","messageId","inReplyTo","references","subject","sentAt","bodyStructure","attachments"]})).await?.ok_or(CoreError::NotFound)?
        } else {
            let domain = user
                .email
                .rsplit_once('@')
                .map(|(_, domain)| domain)
                .ok_or(CoreError::NotFound)?;
            json!({"mailboxIds":{mailbox.to_string():true},"keywords":{"$draft":true},"from":[{"name":user.display_name,"email":user.email}],"subject":"","messageId":[format!("{}@{}",self.id.simple(),domain)],"sentAt":self.created.to_rfc3339()})
        };
        if let Some(Value::Text(subject)) = values.get(&0x0037) {
            value["subject"] = subject.clone().into();
        }
        if values.contains_key(&0x1000) || values.contains_key(&0x1013) {
            value.as_object_mut().unwrap().remove("bodyStructure");
            value["bodyValues"] = json!({});
            if let Some(Value::Text(text)) = values.get(&0x1000) {
                value["textBody"] = json!([{"partId":"text","type":"text/plain"}]);
                value["bodyValues"]["text"] = json!({"value":text});
            }
            if let Some(Value::Binary(bytes)) = values.get(&0x1013) {
                let cpid = match values.get(&0x3fde) {
                    Some(Value::Int(value)) => *value,
                    _ => 65001,
                };
                let html = properties::string8(bytes, cpid).map_err(|_| Failure(0x80070057))?;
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
        let flags = interop::flags(&value["keywords"])?;
        let received = value["receivedAt"]
            .as_str()
            .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&Utc));
        let raw = interop::compose(app, &mut tx, user, &value).await?;
        let id = if let Some(source) = source {
            interop::replace(app, &mut tx, user.id, source, raw, &boxes, &flags, received).await?
        } else {
            let id = interop::insert(app, &mut tx, user.id, raw, &boxes, &flags, received).await?;
            sqlx::query("UPDATE mailbox_messages SET mapi_id=$1 WHERE owner_id=$2 AND mailbox_id=$3 AND message_id=$4").bind(identifiers::counter(self.mid)?).bind(user.id).bind(mailbox).bind(id).execute(&mut *tx).await?;
            id
        };
        let (blob, version): (Uuid, i64) = sqlx::query_as(
            "SELECT blob_id,mapi_change_number FROM messages WHERE owner_id=$1 AND id=$2",
        )
        .bind(user.id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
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
        tx.commit().await?;
        let saved = Saved {
            mid: self.mid,
            blob,
            version,
        };
        {
            let mut state = self.state.lock().map_err(|_| CoreError::RateLimited)?;
            state.saved = Some(saved);
            state.values.clear();
        }
        app.notify(user.id, seq, "Email");
        Ok(saved)
    }
}
