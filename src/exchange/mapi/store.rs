//! Stable, account-owned folder mappings over native mailbox and DAV storage.
use super::{
    identifiers,
    properties::{Properties, Value as Property},
    session::Object,
};
use crate::{
    core::{self, App, CoreError},
    mailbox_store,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use uuid::Uuid;

const PRIVATE: &[(&str, &str)] = &[
    ("root", "Root"),
    ("deferred", "Deferred Action"),
    ("spooler", "Spooler Queue"),
    ("ipm", "Top of Information Store"),
    ("commonviews", "Common Views"),
    ("schedule", "Schedule"),
    ("search", "Finder"),
    ("views", "Views"),
    ("shortcuts", "Shortcuts"),
    ("tasks", "Tasks"),
    ("notes", "Notes"),
    ("journal", "Journal"),
];
#[derive(Clone, PartialEq, Eq)]
pub(super) enum Kind {
    Mail,
    Calendar,
    Contacts,
    Private(String),
}
#[derive(Clone)]
pub(super) struct Folder {
    pub id: u64,
    pub source: Uuid,
    pub kind: Kind,
    pub name: String,
    pub path: String,
    pub role: Option<String>,
    pub parent: Option<u64>,
    pub change_number: i64,
    pub modified_at: chrono::DateTime<chrono::Utc>,
    pub sync: Option<Value>,
    values: Option<Value>,
    _history: Arc<super::sync_memory::Charge>,
}
impl Folder {
    pub fn changes(&self, identity: identifiers::Identity, props: &mut Properties) -> Result<()> {
        let change = identifiers::short(self.change_number)?;
        let (key, history) =
            super::origin::current(identity.replica, self.change_number, self.sync.as_ref())?;
        props.put(0x67a4, Property::Long(change));
        props.put(0x65e2, Property::Binary(key));
        props.put(0x65e3, Property::Binary(history.encode()?));
        let exact = self
            .sync
            .as_ref()
            .filter(|value| value["counter"].as_i64() == Some(self.change_number))
            .and_then(|value| value["modified"].as_u64());
        props.put(
            0x3008,
            Property::Time(exact.unwrap_or_else(|| super::messages::filetime(self.modified_at))),
        );
        Ok(())
    }
    pub fn extras(&self, props: &mut Properties) -> Result<()> {
        if let Some(values) = &self.values {
            let values: BTreeMap<u16, Property> = serde_json::from_value(values.clone())?;
            for (id, value) in values {
                if matches!(
                    (id, &value),
                    (0x3004, Property::Text(_))
                        | (0x3613, Property::Text(_))
                        | (0x10f4, Property::Bool(_))
                ) {
                    props.put(id, value);
                }
            }
        }
        Ok(())
    }
}
pub(super) struct Folders {
    pub defaults: [u64; 13],
    pub all: Vec<Folder>,
}
fn private_source(owner: Uuid, name: &str) -> Uuid {
    let mut hash = Sha256::new();
    hash.update(b"solidmailer.mapi.private-folder.v1");
    hash.update(owner.as_bytes());
    hash.update(name.as_bytes());
    let mut bytes: [u8; 16] = hash.finalize()[..16].try_into().unwrap();
    // Namespace version 8 cannot collide with native server-generated v4 IDs.
    bytes[6] = (bytes[6] & 15) | 0x80;
    bytes[8] = (bytes[8] & 63) | 0x80;
    Uuid::from_bytes(bytes)
}
async fn outbox(tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<Uuid> {
    let source = private_source(owner, "outbox-pointer");
    let previous:Option<Value>=sqlx::query_scalar("SELECT properties FROM exchange_objects WHERE owner_id=$1 AND kind='associated' AND source_id=$2 AND NOT deleted").bind(owner).bind(source).fetch_optional(&mut **tx).await?;
    if let Some(id) = previous
        .as_ref()
        .and_then(|value| value["mailboxId"].as_str())
        .and_then(|value| Uuid::parse_str(value).ok())
    {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mailboxes WHERE owner_id=$1 AND id=$2)",
        )
        .bind(owner)
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
        if exists {
            return Ok(id);
        }
    }
    let existing: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM mailboxes WHERE owner_id=$1 AND name='Outbox'")
            .bind(owner)
            .fetch_optional(&mut **tx)
            .await?;
    let mailbox = match existing {
        Some(id) => id,
        None => mailbox_store::create(tx, owner, "Outbox").await?.0,
    };
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,properties) VALUES($1,'associated',$2,$2,$3) ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=EXCLUDED.properties,deleted=false,modified_at=now()")
        .bind(owner).bind(source).bind(json!({"mailboxId":mailbox})).execute(&mut **tx).await?;
    Ok(mailbox)
}
#[derive(sqlx::FromRow)]
struct Row {
    id: i64,
    source_id: Uuid,
    kind: String,
    properties: Value,
    path: String,
    role: Option<String>,
    content_type: Option<String>,
    change_number: i64,
    modified_at: chrono::DateTime<chrono::Utc>,
}
pub(super) async fn folders(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
) -> Result<Folders> {
    core::lock_owner(tx, owner).await?;
    let outbox = outbox(tx, owner).await?;
    // Statement-level accounting keeps these bulk mappings linear in folder
    // count. Alive mappings are not rewritten on subsequent hierarchy reads.
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq) SELECT owner_id,'folder',id,id,change_seq FROM mailboxes WHERE owner_id=$1 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET deleted=false WHERE exchange_objects.deleted")
        .bind(owner).execute(&mut **tx).await?;
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq) SELECT owner_id,'dav_folder',id,id,change_seq FROM dav_nodes WHERE owner_id=$1 AND collection AND content_type IN('text/calendar','text/vcard') ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET deleted=false WHERE exchange_objects.deleted")
        .bind(owner).execute(&mut **tx).await?;
    for (role, name) in PRIVATE {
        let source = private_source(owner, role);
        sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,properties) VALUES($1,'associated',$2,$2,$3) ON CONFLICT(owner_id,kind,source_id) DO NOTHING")
            .bind(owner).bind(source).bind(json!({"folderRole":role,"name":name})).execute(&mut **tx).await?;
    }
    // Imported history is additional metadata, not part of the existing path
    // allowance. Charge it before decoding; clones keep admission alive too.
    let bytes:i64=sqlx::query_scalar("SELECT COALESCE(sum(6::bigint*(COALESCE(octet_length((properties->'mapiSync')::text),0)+COALESCE(octet_length((properties->'mapiFolderValues')::text),0))),0)::bigint FROM exchange_objects WHERE owner_id=$1 AND NOT deleted AND (kind IN('folder','dav_folder') OR (kind='associated' AND properties ? 'folderRole'))").bind(owner).fetch_one(&mut **tx).await?;
    let history = Arc::new(
        app.mapi_sessions
            .sync_memory
            .account(owner)?
            .reserve(usize::try_from(bytes).map_err(|_| CoreError::Quota)?)?,
    );
    let rows:Vec<Row>=sqlx::query_as("SELECT x.id,x.source_id,x.kind,jsonb_build_object('folderRole',x.properties->'folderRole','name',x.properties->'name','sync',x.properties->'mapiSync','values',x.properties->'mapiFolderValues') properties,COALESCE(m.name,d.path,'') path,m.role,d.content_type,x.mapi_change_number change_number,x.modified_at FROM exchange_objects x LEFT JOIN mailboxes m ON x.kind='folder' AND m.owner_id=x.owner_id AND m.id=x.source_id LEFT JOIN dav_nodes d ON x.kind='dav_folder' AND d.owner_id=x.owner_id AND d.id=x.source_id AND d.collection WHERE x.owner_id=$1 AND NOT x.deleted AND ((x.kind='folder' AND m.id IS NOT NULL) OR (x.kind='dav_folder' AND d.content_type IN('text/calendar','text/vcard')) OR (x.kind='associated' AND x.properties ? 'folderRole')) ORDER BY x.id LIMIT 12001")
        .bind(owner).fetch_all(&mut **tx).await?;
    ensure!(rows.len() <= 12000, CoreError::Quota);
    let mut all = Vec::new();
    for row in rows {
        let kind = match row.kind.as_str() {
            "folder" => Kind::Mail,
            "dav_folder" if row.content_type.as_deref() == Some("text/calendar") => Kind::Calendar,
            "dav_folder" => Kind::Contacts,
            _ => Kind::Private(
                row.properties["folderRole"]
                    .as_str()
                    .ok_or(CoreError::NotFound)?
                    .into(),
            ),
        };
        let name = match &kind {
            Kind::Private(_) => row.properties["name"]
                .as_str()
                .ok_or(CoreError::NotFound)?
                .to_string(),
            Kind::Calendar if row.path == "calendars/default" => "Calendar".into(),
            Kind::Contacts if row.path == "addressbooks/default" => "Contacts".into(),
            _ => row.path.rsplit('/').next().unwrap_or(&row.path).to_string(),
        };
        all.push(Folder {
            id: identifiers::short(row.id)?,
            source: row.source_id,
            kind,
            name,
            path: row.path,
            role: row.role,
            parent: None,
            change_number: row.change_number,
            modified_at: row.modified_at,
            sync: row
                .properties
                .get("sync")
                .filter(|value| !value.is_null())
                .cloned(),
            values: row
                .properties
                .get("values")
                .filter(|value| !value.is_null())
                .cloned(),
            _history: history.clone(),
        });
    }
    let private = all
        .iter()
        .filter_map(|folder| {
            if let Kind::Private(role) = &folder.kind {
                Some((role.clone(), folder.id))
            } else {
                None
            }
        })
        .collect::<HashMap<_, _>>();
    let mail = all
        .iter()
        .filter(|folder| folder.kind == Kind::Mail)
        .map(|folder| (folder.path.clone(), folder.id))
        .collect::<HashMap<_, _>>();
    let root = *private.get("root").ok_or(CoreError::NotFound)?;
    let ipm = *private.get("ipm").ok_or(CoreError::NotFound)?;
    for folder in &mut all {
        folder.parent = match &folder.kind {
            Kind::Private(role) if role == "root" => None,
            Kind::Private(role) if matches!(role.as_str(), "tasks" | "notes" | "journal") => {
                Some(ipm)
            }
            Kind::Private(_) => Some(root),
            Kind::Mail => Some(
                folder
                    .path
                    .rsplit_once('/')
                    .and_then(|(path, _)| mail.get(path).copied())
                    .unwrap_or(ipm),
            ),
            _ => Some(ipm),
        };
    }
    let default = |role: &str| -> Result<u64> {
        all.iter()
            .find(|folder| folder.kind == Kind::Mail && folder.role.as_deref() == Some(role))
            .map(|folder| folder.id)
            .ok_or_else(|| CoreError::NotFound.into())
    };
    let outbox = all
        .iter()
        .find(|folder| folder.kind == Kind::Mail && folder.source == outbox)
        .ok_or(CoreError::NotFound)?
        .id;
    let reserved = |role: &str| private.get(role).copied().ok_or(CoreError::NotFound);
    let defaults = [
        root,
        reserved("deferred")?,
        reserved("spooler")?,
        ipm,
        default("inbox")?,
        outbox,
        default("sent")?,
        default("trash")?,
        reserved("commonviews")?,
        reserved("schedule")?,
        reserved("search")?,
        reserved("views")?,
        reserved("shortcuts")?,
    ];
    Ok(Folders { defaults, all })
}

/// A read-only folder check; opening an existing folder must not bulk rewrite
/// mappings or take the account mutation fence.
pub(super) async fn exists(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: u64,
) -> Result<bool> {
    let Ok(counter) = identifiers::counter(folder) else {
        return Ok(false);
    };
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM exchange_objects x WHERE x.owner_id=$1 AND x.id=$2 AND NOT x.deleted AND ((x.kind='folder' AND EXISTS(SELECT 1 FROM mailboxes m WHERE m.owner_id=$1 AND m.id=x.source_id)) OR (x.kind='dav_folder' AND EXISTS(SELECT 1 FROM dav_nodes d WHERE d.owner_id=$1 AND d.id=x.source_id AND d.collection AND d.content_type IN('text/calendar','text/vcard'))) OR (x.kind='associated' AND x.properties ? 'folderRole')))")
        .bind(owner).bind(counter).fetch_one(&mut **tx).await?)
}

pub(super) async fn properties(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &crate::model::User,
    object: &Object,
    defaults: &[u64; 13],
    maximum_message: usize,
) -> Result<Properties> {
    if let Object::Message { folder, id, .. } = object {
        return super::messages::open(tx, user.id, *folder, *id)
            .await?
            .properties(user.into());
    }
    let folders = folders(app, tx, user.id).await?;
    let mut props = Properties::default();
    let hostname: String = sqlx::query_scalar("SELECT hostname FROM settings WHERE singleton")
        .fetch_one(&mut **tx)
        .await?;
    let store_entry = identifiers::store_entry(user.id, &hostname)?;
    props.put(0x0ffb, Property::Binary(store_entry.clone()));
    props.put(0x0ffa, Property::Binary(user.id.to_bytes_le().to_vec()));
    match object {
        Object::Store { .. } => {
            let (total, size): (i64, i64) = sqlx::query_as("SELECT count(*)::bigint,COALESCE(sum(size),0)::bigint FROM messages WHERE owner_id=$1")
                .bind(user.id).fetch_one(&mut **tx).await?;
            props.put(0x0fff, Property::Binary(store_entry));
            props.put(0x0ffe, Property::Int(1));
            props.put(0x3001, Property::Text(user.display_name.clone()));
            props.put(0x0ff9, Property::Binary(user.id.to_bytes_le().to_vec()));
            // Only advertise facilities implemented by this adapter.
            props.put(0x340d, Property::Int(0x00040000)); // Unicode
            props.put(0x340e, Property::Int(0));
            props.put(0x3400, Property::Bool(true));
            props.put(0x3602, Property::Int(total.min(u32::MAX as i64) as u32));
            props.put(0x0e08, Property::Int(size.min(u32::MAX as i64) as u32));
            props.put(0x0e08, Property::Long(size as u64));
            for id in [0x6619, 0x661b] {
                props.put(id, Property::Binary(identifiers::address_entry(user.id)?));
            }
            props.put(0x661c, Property::Text(user.display_name.clone()));
            props.put(0x661d, Property::Bool(false)); // OOF
            props.put(0x66a1, Property::Int(1033));
            props.put(
                0x666d,
                Property::Int(maximum_message.div_ceil(1024).min(u32::MAX as usize) as u32),
            );
            for id in [0x666a, 0x666e] {
                props.put(
                    id,
                    Property::Int((user.quota_bytes / 1024).min(u32::MAX as i64) as u32),
                );
            }
            let mut replicas = 1u16.to_le_bytes().to_vec();
            replicas.extend_from_slice(&user.sync_id.to_bytes_le());
            props.put(0x6638, Property::Binary(replicas));
        }
        Object::Folder { id, .. } => {
            let folder = folders
                .all
                .iter()
                .find(|folder| folder.id == *id)
                .ok_or(CoreError::NotFound)?;
            folder.changes(user.into(), &mut props)?;
            let children = folders
                .all
                .iter()
                .filter(|child| child.parent == Some(*id))
                .count();
            let (total, unread):(i64,i64) = match folder.kind {
                Kind::Mail => sqlx::query_as("SELECT count(*)::bigint,count(*) FILTER(WHERE NOT ('\\Seen'=ANY(flags)))::bigint FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2")
                    .bind(user.id).bind(folder.source).fetch_one(&mut **tx).await?,
                Kind::Calendar | Kind::Contacts => {
                    let total:i64=sqlx::query_scalar("SELECT count(*) FROM dav_nodes WHERE owner_id=$1 AND exchange_parent_id=$2 AND NOT collection")
                        .bind(user.id).bind(folder.source).fetch_one(&mut **tx).await?;
                    (total,0)
                }
                _ => (0,0),
            };
            props.put(
                0x0fff,
                Property::Binary(identifiers::folder_entry(user.into(), *id)?),
            );
            props.put(
                0x0ff9,
                Property::Binary(identifiers::long_term(user.sync_id, *id)?),
            );
            props.put(
                0x65e0,
                Property::Binary(identifiers::long_term(user.sync_id, *id)?[..22].to_vec()),
            );
            props.put(0x0ffe, Property::Int(3));
            props.put(0x3001, Property::Text(folder.name.clone()));
            props.put(0x6748, Property::Long(*id));
            if let Some(parent) = folder.parent {
                props.put(0x6749, Property::Long(parent));
                props.put(
                    0x0e09,
                    Property::Binary(identifiers::folder_entry(user.into(), parent)?),
                );
                props.put(
                    0x65e1,
                    Property::Binary(identifiers::long_term(user.sync_id, parent)?[..22].to_vec()),
                );
            }
            props.put(
                0x3601,
                Property::Int(if folder.parent.is_none() { 0 } else { 1 }),
            );
            props.put(0x3602, Property::Int(total.min(u32::MAX as i64) as u32));
            props.put(0x3603, Property::Int(unread.min(u32::MAX as i64) as u32));
            props.put(0x360a, Property::Bool(children != 0));
            props.put(0x6638, Property::Int(children as u32));
            props.put(0x3617, Property::Int(0)); // FAI count
            props.put(0x0ff4, Property::Int(0x3f)); // owner access
            props.put(0x0ff7, Property::Int(1));
            props.put(0x6639, Property::Int(0x7fb));
            let class = match &folder.kind {
                Kind::Calendar => "IPF.Appointment",
                Kind::Contacts => "IPF.Contact",
                Kind::Private(name) if name == "tasks" => "IPF.Task",
                Kind::Private(name) if name == "notes" => "IPF.StickyNote",
                Kind::Private(name) if name == "journal" => "IPF.Journal",
                _ => "IPF.Note",
            };
            props.put(0x3613, Property::Text(class.into()));
            props.put(0x10f4, Property::Bool(matches!(folder.kind,Kind::Private(ref name) if !matches!(name.as_str(),"root"|"ipm"|"tasks"|"notes"|"journal"))));
            folder.extras(&mut props)?;
        }
        Object::Notification { .. }
        | Object::Table { .. }
        | Object::Stream { .. }
        | Object::EditableStream { .. }
        | Object::EditableAttachment { .. }
        | Object::Attachment { .. }
        | Object::Draft { .. }
        | Object::Embedded { .. } => {
            return Err(CoreError::Forbidden.into());
        }
        Object::FastTransfer { .. } | Object::Synchronization { .. } => {
            return Err(super::rop::Failure(0x80040108).into());
        }
        Object::Message { .. } => unreachable!("message properties handled above"),
    }
    // Both the store and Inbox expose the default folders used by clients.
    for (property, index) in [
        (0x35e0, 3),
        (0x35e2, 5),
        (0x35e3, 7),
        (0x35e4, 6),
        (0x35e7, 10),
    ] {
        props.put(
            property,
            Property::Binary(identifiers::folder_entry(user.into(), defaults[index])?),
        );
    }
    for (property, kind, path, role) in [
        (0x36d0, Kind::Calendar, "calendars/default", None),
        (0x36d1, Kind::Contacts, "addressbooks/default", None),
        (0x36d7, Kind::Mail, "", Some("drafts")),
        (0x36d4, Kind::Private("tasks".into()), "", None),
        (0x36d3, Kind::Private("notes".into()), "", None),
        (0x36d2, Kind::Private("journal".into()), "", None),
    ] {
        if let Some(folder) = folders.all.iter().find(|folder| {
            folder.kind == kind
                && (path.is_empty() || folder.path == path)
                && (role.is_none() || folder.role.as_deref() == role)
        }) {
            props.put(
                property,
                Property::Binary(identifiers::folder_entry(user.into(), folder.id)?),
            );
        }
    }
    Ok(props)
}
