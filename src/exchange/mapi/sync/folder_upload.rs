//! Hierarchy imports commit their final path, provenance and Seen acknowledgement
//! together. Folder conflicts use LWW; equal timestamps keep the server version.
use super::super::{
    messages, origin,
    properties::{self, Input, Value},
    sync_state::Predecessors,
};
use super::*;
use crate::{config, mailbox_store};
use base64::{Engine, engine::general_purpose::STANDARD};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

fn text(input: &Input, codepage: u32) -> Result<String> {
    match input {
        Input::Value(Value::Text(value)) => Ok(value.clone()),
        Input::String8(bytes) => properties::string8(bytes, codepage),
        _ => Err(Failure(0x80070057).into()),
    }
}
fn binary(input: &Input) -> Result<&[u8]> {
    match input {
        Input::Value(Value::Binary(bytes)) => Ok(bytes),
        _ => Err(Failure(0x80070057).into()),
    }
}
fn gid(user: &User, bytes: &[u8]) -> Result<u64> {
    ensure!(
        bytes.len() == 22 && bytes[..16] == user.sync_id.to_bytes_le(),
        Failure(0x80070057)
    );
    let mut counter = [0u8; 8];
    counter[2..].copy_from_slice(&bytes[16..]);
    identifiers::short(i64::from_be_bytes(counter))
}
fn input_values(values: &[(u32, Input)], codepage: u32) -> Result<BTreeMap<u16, Value>> {
    ensure!(
        !values.is_empty() && values.len() <= 256,
        Failure(0x80070057)
    );
    let mut result = BTreeMap::new();
    for (tag, input) in values {
        let id = (tag >> 16) as u16;
        if matches!(id, 0x65e1 | 0x65e0 | 0x3008 | 0x65e2 | 0x65e3 | 0x3001) {
            continue;
        }
        let value = match id {
            0x3004 => {
                let text = text(input, codepage)?;
                ensure!(text.len() <= 8192, CoreError::Quota);
                Value::Text(text)
            }
            0x3613 => {
                let class = text(input, codepage)?;
                ensure!(class.eq_ignore_ascii_case("IPF.Note"), Failure(0x80040102));
                Value::Text("IPF.Note".into())
            }
            0x10f4 => {
                let Input::Value(Value::Bool(hidden)) = input else {
                    return Err(Failure(0x80070057).into());
                };
                Value::Bool(*hidden)
            }
            _ => return Err(Failure(0x80040102).into()),
        };
        ensure!(result.insert(id, value).is_none(), Failure(0x80070057));
    }
    Ok(result)
}

pub(super) async fn import(
    app: &App,
    user: &User,
    scope: u64,
    collector: &super::collector::Collector,
    hierarchy: &[(u32, Input)],
    values: &[(u32, Input)],
    codepage: u32,
) -> Result<()> {
    ensure!(hierarchy.len() == 6, Failure(0x80070057));
    ensure!(
        hierarchy[0].0 == 0x65e10102 && hierarchy[5].0 >> 16 == 0x3001,
        Failure(0x80070057)
    );
    let mut header = origin::Header::parse(user, &hierarchy[1..5])?;
    let name = text(&hierarchy[5].1, codepage)?;
    ensure!(
        !name.is_empty() && name.len() <= 255 && !name.contains('/') && name.nfc().eq(name.chars()),
        Failure(0x80070057)
    );
    let changed = input_values(values, codepage)?;
    let parent_key = binary(&hierarchy[0].1)?;
    let parent_id = if parent_key.is_empty() {
        scope
    } else {
        gid(user, parent_key)?
    };
    ensure!(header.mid != parent_id, Failure(0x80070057));
    collector.start();
    let mut connection = SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("folder import connection")
        .begin()
        .await?;
    replicas::lock(&mut tx, user).await?;
    let folders = store::folders(app, &mut tx, user.id).await?;
    ensure!(
        folders.all.iter().any(|folder| folder.id == scope),
        CoreError::NotFound
    );
    let parent = folders
        .all
        .iter()
        .find(|folder| folder.id == parent_id)
        .ok_or(Failure(0x80040800))?;
    ensure!(
        parent.kind == store::Kind::Mail
            || matches!(&parent.kind,store::Kind::Private(role) if role=="ipm"),
        Failure(0x80040102)
    );
    let path = if parent.kind == store::Kind::Mail {
        format!("{}/{}", parent.path, name)
    } else {
        name
    };
    let path = config::mailbox_path(&path).map_err(|_| Failure(0x80070057))?;
    let current = folders.all.iter().find(|folder| folder.id == header.mid);
    let mut conflict = false;
    let mut incoming = true;
    let mut current_key = None;
    let mut modified = header.modified;
    if let Some(current) = current {
        ensure!(current.kind == store::Kind::Mail, Failure(0x80040102));
        let mut props = Properties::default();
        current.changes(user.into(), &mut props)?;
        let Some((_, Value::Binary(bytes))) = props.value(0x65e30102, true) else {
            return Err(Failure(0x8004011b).into());
        };
        let history = Predecessors::decode(bytes)?;
        match header.compare(&history)? {
            origin::Relation::Ignore => return Err(Failure(0x80040801).into()),
            origin::Relation::Supersedes => {}
            origin::Relation::Conflict => {
                conflict = true;
                let Some((_, Value::Time(ticks))) = props.value(0x30080040, true) else {
                    return Err(Failure(0x8004011b).into());
                };
                incoming = messages::filetime(header.modified) > *ticks;
                header.predecessors.merge(&history)?;
                if !incoming {
                    let Some((_, Value::Binary(key))) = props.value(0x65e20102, true) else {
                        return Err(Failure(0x8004011b).into());
                    };
                    current_key = Some(key.clone());
                    modified = chrono::DateTime::from_timestamp(
                        (*ticks / 10000000) as i64 - 11644473600,
                        ((*ticks % 10000000) * 100) as u32,
                    )
                    .ok_or(Failure(0x8004011b))?;
                }
            }
        }
    }
    ensure!(header.key.len() != 22, Failure(0x80070057));
    let mut retained: BTreeMap<u16, Value> = if let Some(current) = current {
        let stored:Option<serde_json::Value>=sqlx::query_scalar("SELECT properties->'mapiFolderValues' FROM exchange_objects WHERE owner_id=$1 AND id=$2 AND NOT deleted")
            .bind(user.id).bind(identifiers::counter(current.id)?).fetch_one(&mut *tx).await?;
        stored
            .map(serde_json::from_value)
            .transpose()?
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };
    if incoming {
        retained.extend(changed);
    }
    let (source, mut seq) = if let Some(current) = current {
        let seq = if incoming && path != current.path {
            mailbox_store::rename(&mut tx, user.id, current.source, &path).await?
        } else {
            0
        };
        (current.source, seq)
    } else {
        replicas::claim(&mut tx, user, identifiers::counter(header.mid)?).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM mailboxes WHERE owner_id=$1")
            .bind(user.id)
            .fetch_one(&mut *tx)
            .await?;
        ensure!(count < 1000, CoreError::Quota);
        let source = Uuid::new_v4();
        // The mailbox INSERT trigger sees the permanent client ID immediately;
        // no temporary folder ID can escape through its parent/event journals.
        sqlx::query("INSERT INTO exchange_objects(id,owner_id,kind,source_id,public_id) OVERRIDING SYSTEM VALUE VALUES($1,$2,'folder',$3,$3)")
            .bind(identifiers::counter(header.mid)?).bind(user.id).bind(source).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mailboxes(id,owner_id,name) VALUES($1,$2,$3)")
            .bind(source)
            .bind(user.id)
            .bind(&path)
            .execute(&mut *tx)
            .await?;
        (
            source,
            core::change(&mut tx, user.id, "Mailbox", &source.to_string(), "created").await?,
        )
    };
    if seq == 0 {
        seq = core::change(&mut tx, user.id, "Mailbox", &source.to_string(), "updated").await?;
    }
    sqlx::query("UPDATE exchange_objects SET properties=jsonb_set(properties,'{mapiFolderValues}',$3::jsonb) WHERE owner_id=$1 AND source_id=$2 AND kind='folder' AND NOT deleted")
        .bind(user.id).bind(source).bind(serde_json::to_value(retained)?).execute(&mut *tx).await?;
    // Even an import changing only foreign history has its own internal CN.
    // Ordinary count/read updates deliberately do not advance folder CNs.
    sqlx::query("UPDATE exchange_objects SET mapi_change_number=nextval('exchange_objects_id_seq'),modified_at=clock_timestamp() WHERE owner_id=$1 AND source_id=$2 AND kind='folder' AND NOT deleted")
        .bind(user.id).bind(source).execute(&mut *tx).await?;
    if current.is_some() {
        sqlx::query("INSERT INTO exchange_events(owner_id,collection_id,kind,source_id,public_id,operation,mapi_folder,mapi_parent) SELECT owner_id,'00000000-0000-0000-0000-000000000000','folder',source_id,public_id,'updated',id,mapi_parent_id FROM exchange_objects WHERE owner_id=$1 AND source_id=$2 AND kind='folder' AND NOT deleted")
            .bind(user.id).bind(source).execute(&mut *tx).await?;
    }
    let counter:i64=sqlx::query_scalar("SELECT mapi_change_number FROM exchange_objects WHERE owner_id=$1 AND source_id=$2 AND kind='folder' AND NOT deleted")
        .bind(user.id).bind(source).fetch_one(&mut *tx).await?;
    let mut origin = header.stored(user.sync_id, counter)?;
    if let Some(key) = current_key {
        origin["key"] = STANDARD.encode(key).into();
    }
    origin["modified"] = messages::filetime(modified).into();
    sqlx::query("UPDATE exchange_objects SET properties=jsonb_set(properties,'{mapiSync}',$3::jsonb),modified_at=$4 WHERE owner_id=$1 AND source_id=$2 AND kind='folder' AND NOT deleted")
        .bind(user.id).bind(source).bind(origin).bind(modified).execute(&mut *tx).await?;
    let prepared = collector
        .acknowledge(app, user, (!conflict).then_some(counter), None)
        .await?;
    tx.commit().await?;
    connection.complete = true;
    collector.commit(prepared);
    app.notify(user.id, seq, "Mailbox");
    Ok(())
}
