//! Bounded, account/collection-bound sync cursors shared by Exchange adapters.
use super::{ids::Kind, soap::fail};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Scope {
    Hierarchy = 1,
    Mail = 2,
    Dav = 3,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cursors_bind_to_account_collection_and_sync_scope() {
        let owner = Uuid::new_v4();
        let collection = Uuid::new_v4();
        let cursor = Cursor::new(owner, owner, collection, Scope::Mail, 42).encode();
        assert_eq!(
            Cursor::parse(&cursor, owner, owner, collection, Scope::Mail)
                .unwrap()
                .since,
            42
        );
        assert!(Cursor::parse(&cursor, owner, Uuid::new_v4(), collection, Scope::Mail).is_err());
        assert!(Cursor::parse(&cursor, owner, owner, Uuid::new_v4(), Scope::Mail).is_err());
        assert!(Cursor::parse(&cursor, owner, owner, collection, Scope::Dav).is_err());
        assert!(Cursor::parse(&(cursor + "="), owner, owner, collection, Scope::Mail).is_err());
    }
}
impl Scope {
    fn kinds(self) -> Vec<&'static str> {
        match self {
            Self::Hierarchy => vec!["folder", "dav_folder"],
            Self::Mail => vec!["message"],
            Self::Dav => vec!["dav_item"],
        }
    }
}
#[derive(Clone)]
pub(super) struct Cursor {
    owner: Uuid,
    namespace: Uuid,
    collection: Uuid,
    scope: Scope,
    initial: bool,
    since: i64,
    last_kind: u8,
    last: Uuid,
}
impl Cursor {
    pub fn new(owner: Uuid, namespace: Uuid, collection: Uuid, scope: Scope, since: i64) -> Self {
        Self {
            owner,
            namespace,
            collection,
            scope,
            initial: true,
            since,
            last_kind: 0,
            last: Uuid::nil(),
        }
    }
    pub fn compact(&self) -> [u8; 27] {
        let mut bytes = [0u8; 27];
        bytes[0] = self.scope as u8;
        bytes[1] = u8::from(self.initial);
        bytes[2] = self.last_kind;
        bytes[3..11].copy_from_slice(&self.since.to_be_bytes());
        bytes[11..].copy_from_slice(self.last.as_bytes());
        bytes
    }
    pub fn from_compact(
        owner: Uuid,
        namespace: Uuid,
        collection: Uuid,
        scope: Scope,
        bytes: &[u8],
    ) -> Result<Self> {
        ensure!(
            bytes.len() == 27 && bytes[0] == scope as u8 && bytes[1] <= 1 && bytes[2] <= 4,
            fail("ErrorInvalidSyncStateData")
        );
        let since = i64::from_be_bytes(bytes[3..11].try_into().unwrap());
        ensure!(since >= 0, fail("ErrorInvalidSyncStateData"));
        Ok(Self {
            owner,
            namespace,
            collection,
            scope,
            initial: bytes[1] == 1,
            last_kind: bytes[2],
            since,
            last: Uuid::from_slice(&bytes[11..])?,
        })
    }
    pub fn incremental(mut self) -> Self {
        self.initial = false;
        self.last = Uuid::nil();
        self.last_kind = 0;
        self
    }
    pub fn sequence(&self) -> i64 {
        self.since
    }
    pub fn is_initial(&self) -> bool {
        self.initial
    }
    pub fn encode(&self) -> String {
        let mut bytes = b"SMS1".to_vec();
        bytes.extend_from_slice(self.namespace.as_bytes());
        bytes.extend_from_slice(self.collection.as_bytes());
        bytes.extend([self.scope as u8, u8::from(self.initial), self.last_kind]);
        bytes.extend_from_slice(&self.since.to_be_bytes());
        bytes.extend_from_slice(self.last.as_bytes());
        STANDARD.encode(bytes)
    }
    fn parse(
        value: &str,
        owner: Uuid,
        namespace: Uuid,
        collection: Uuid,
        scope: Scope,
    ) -> Result<Self> {
        ensure!(value.len() <= 128, fail("ErrorInvalidSyncStateData"));
        let bytes = STANDARD
            .decode(value)
            .map_err(|_| fail("ErrorInvalidSyncStateData"))?;
        ensure!(
            bytes.len() == 63 && &bytes[..4] == b"SMS1" && STANDARD.encode(&bytes) == value,
            fail("ErrorInvalidSyncStateData")
        );
        ensure!(
            &bytes[4..20] == namespace.as_bytes()
                && &bytes[20..36] == collection.as_bytes()
                && bytes[36] == scope as u8
                && bytes[37] <= 1
                && bytes[38] <= 4,
            fail("ErrorInvalidSyncStateData")
        );
        let since = i64::from_be_bytes(bytes[39..47].try_into().unwrap());
        ensure!(since >= 0, fail("ErrorInvalidSyncStateData"));
        Ok(Self {
            owner,
            namespace,
            collection,
            scope,
            initial: bytes[37] == 1,
            last_kind: bytes[38],
            since,
            last: Uuid::from_slice(&bytes[47..])?,
        })
    }
}
pub(super) struct Delta {
    pub kind: Kind,
    pub source: Uuid,
    pub public: Uuid,
    pub operation: &'static str,
}
pub(super) struct Page {
    pub cursor: Cursor,
    pub more: bool,
    pub changes: Vec<Delta>,
}
fn kind(value: &str) -> Result<Kind> {
    match value {
        "folder" => Ok(Kind::Folder),
        "message" => Ok(Kind::Message),
        "dav_folder" => Ok(Kind::DavFolder),
        "dav_item" => Ok(Kind::DavItem),
        _ => Err(fail("ErrorInternalServerError")),
    }
}
pub(super) async fn page(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    collection: Uuid,
    scope: Scope,
    state: Option<&str>,
    maximum: usize,
) -> Result<Page> {
    ensure!((1..=512).contains(&maximum), fail("ErrorInvalidRequest"));
    let namespace = crate::db::sync_identity(tx, owner).await?;
    let (current,floor):(i64,i64)=sqlx::query_as("SELECT COALESCE((SELECT current_seq FROM exchange_event_states WHERE owner_id=$1),0),COALESCE((SELECT floor_seq FROM exchange_event_states WHERE owner_id=$1),0)").bind(owner).fetch_one(&mut **tx).await?;
    let mut cursor = match state {
        Some(value) => Cursor::parse(value, owner, namespace, collection, scope)?,
        None => Cursor::new(owner, namespace, collection, scope, current),
    };
    ensure!(
        cursor.since >= floor && cursor.since <= current,
        fail("ErrorInvalidSyncStateData")
    );
    if cursor.initial {
        let rows:Vec<(i16,Uuid,Uuid)>=match scope {
            Scope::Mail=>sqlx::query_as("SELECT 2::smallint,m.id,COALESCE(x.public_id,m.id) FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id LEFT JOIN exchange_objects x ON x.owner_id=m.owner_id AND x.kind='message' AND x.source_id=m.id AND NOT x.deleted WHERE m.owner_id=$1 AND mm.mailbox_id=$2 AND m.id>$3 ORDER BY m.id LIMIT $4").bind(owner).bind(collection).bind(cursor.last).bind(maximum as i64+1).fetch_all(&mut **tx).await?,
            Scope::Dav=>sqlx::query_as("SELECT 4::smallint,n.id,COALESCE(x.public_id,n.id) FROM dav_nodes n LEFT JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='dav_item' AND x.source_id=n.id AND NOT x.deleted WHERE n.owner_id=$1 AND n.exchange_parent_id=$2 AND NOT n.collection AND n.id>$3 ORDER BY n.id LIMIT $4").bind(owner).bind(collection).bind(cursor.last).bind(maximum as i64+1).fetch_all(&mut **tx).await?,
            Scope::Hierarchy=>sqlx::query_as("SELECT r.typ,r.id,COALESCE(x.public_id,r.id) FROM(SELECT 1::smallint typ,id,'folder' kind FROM mailboxes WHERE owner_id=$1 UNION ALL SELECT 3::smallint,id,'dav_folder' FROM dav_nodes WHERE owner_id=$1 AND collection AND content_type IN('text/calendar','text/vcard')) r LEFT JOIN exchange_objects x ON x.owner_id=$1 AND x.kind=r.kind AND x.source_id=r.id AND NOT x.deleted WHERE (r.typ,r.id)>($2,$3) ORDER BY r.typ,r.id LIMIT $4").bind(owner).bind(cursor.last_kind as i16).bind(cursor.last).bind(maximum as i64+1).fetch_all(&mut **tx).await?,
        };
        let more = rows.len() > maximum;
        let mut changes = Vec::new();
        for (typ, source, public) in rows.into_iter().take(maximum) {
            let kind = match typ {
                1 => Kind::Folder,
                2 => Kind::Message,
                3 => Kind::DavFolder,
                4 => Kind::DavItem,
                _ => return Err(fail("ErrorInternalServerError")),
            };
            cursor.last = source;
            cursor.last_kind = typ as u8;
            changes.push(Delta {
                kind,
                source,
                public,
                operation: "Create",
            });
        }
        if !more {
            cursor.initial = false;
            cursor.last_kind = 0;
            cursor.last = Uuid::nil();
        }
        return Ok(Page {
            cursor,
            more,
            changes,
        });
    }
    let mut rows:Vec<(i64,String,Uuid,Uuid,String)>=sqlx::query_as("SELECT seq,kind,source_id,public_id,operation FROM exchange_events WHERE owner_id=$1 AND collection_id=$2 AND seq>$3 AND seq<=$4 AND kind=ANY($5) ORDER BY seq LIMIT $6").bind(owner).bind(collection).bind(cursor.since).bind(current).bind(scope.kinds()).bind(maximum as i64+1).fetch_all(&mut **tx).await?;
    let more = rows.len() > maximum;
    rows.truncate(maximum);
    cursor.since = if more {
        rows.last().map(|row| row.0).unwrap_or(cursor.since)
    } else {
        current
    };
    let mut grouped = BTreeMap::<(u8, Uuid), (Kind, Uuid, String, String)>::new();
    for (_, typ, source, public, operation) in rows {
        let typ = kind(&typ)?;
        grouped
            .entry((typ as u8, public))
            .and_modify(|entry| {
                entry.1 = source;
                entry.3 = operation.clone();
            })
            .or_insert((typ, source, operation.clone(), operation));
    }
    let changes = grouped
        .into_iter()
        .filter_map(|((_, public), (kind, source, first, last))| {
            if first == "created" && last == "destroyed" {
                None
            } else {
                Some(Delta {
                    kind,
                    source,
                    public,
                    operation: if last == "destroyed" {
                        "Delete"
                    } else if first == "created" {
                        "Create"
                    } else {
                        "Update"
                    },
                })
            }
        })
        .collect();
    Ok(Page {
        cursor,
        more,
        changes,
    })
}
pub(super) async fn begin(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    collection: Uuid,
    scope: Scope,
) -> Result<Cursor> {
    let namespace = crate::db::sync_identity(tx, owner).await?;
    let seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT current_seq FROM exchange_event_states WHERE owner_id=$1),0)",
    )
    .bind(owner)
    .fetch_one(&mut **tx)
    .await?;
    Ok(Cursor::new(owner, namespace, collection, scope, seq))
}

/// A bounded SQL estimate, including the initial snapshot and subsequent events.
/// Multiple updates may count separately, as they do across Sync response pages.
pub(super) async fn estimate_mail(
    tx: &mut Transaction<'_, Postgres>,
    cursor: &Cursor,
) -> Result<i64> {
    ensure!(
        cursor.scope == Scope::Mail,
        fail("ErrorInvalidSyncStateData")
    );
    let (current, floor): (i64, i64) = sqlx::query_as("SELECT COALESCE((SELECT current_seq FROM exchange_event_states WHERE owner_id=$1),0),COALESCE((SELECT floor_seq FROM exchange_event_states WHERE owner_id=$1),0)").bind(cursor.owner).fetch_one(&mut **tx).await?;
    ensure!(
        cursor.since >= floor && cursor.since <= current,
        fail("ErrorInvalidSyncStateData")
    );
    let initial: i64 = if cursor.initial {
        sqlx::query_scalar("SELECT count(*) FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id WHERE m.owner_id=$1 AND mm.mailbox_id=$2 AND m.id>$3")
            .bind(cursor.owner).bind(cursor.collection).bind(cursor.last).fetch_one(&mut **tx).await?
    } else {
        0
    };
    let changes: i64 = sqlx::query_scalar("SELECT count(*) FROM exchange_events WHERE owner_id=$1 AND collection_id=$2 AND seq>$3 AND seq<=$4 AND kind='message'")
        .bind(cursor.owner).bind(cursor.collection).bind(cursor.since).bind(current).fetch_one(&mut **tx).await?;
    Ok(initial + changes)
}
