//! Native submissions save private edits, then atomically deliver and apply
//! sender-side disposition under the shared settings/queue/account lock order.
use super::{
    editors::{Editor, Saved, SavingConnection},
    identifiers, messages,
    properties::{Properties, Value},
    rop::Failure,
    wire::Reader,
};
use crate::{
    core::{self, App, CoreError},
    delivery_store,
    jmap::interop,
    model::User,
};
use anyhow::{Result, ensure};
use serde_json::{Value as Json, json};
use sqlx::{Acquire, Postgres, Transaction};
use std::{collections::BTreeMap, sync::Arc};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

pub(super) fn option(id: u16) -> bool {
    matches!(id, 0x0e01 | 0x0e0a | 0x6740)
}
pub(super) fn sender(id: u16) -> bool {
    matches!(id, 0x0042 | 0x0064 | 0x0065 | 0x5d02)
}
pub(super) fn valid(owner: Uuid, id: u16, kind: u16, value: &Value) -> bool {
    match (id, kind, value) {
        (0x0e01, 0xb, Value::Bool(_)) => true,
        (0x0e0a, 0x102, Value::Binary(bytes)) => {
            identifiers::folder_from_entry(owner, bytes).is_ok()
        }
        (0x6740, 0xfb, Value::ServerId(bytes)) => server_folder(bytes).is_ok(),
        (0x0042 | 0x0064 | 0x0065 | 0x5d02, 0x1e | 0x1f, Value::Text(text)) => {
            !text.chars().any(char::is_control)
                && text.len() <= if id == 0x0042 { 256 } else { 512 }
                && (id != 0x0064
                    || text.eq_ignore_ascii_case("SMTP")
                    || text.eq_ignore_ascii_case("EX"))
                && (id != 0x5d02 || crate::config::email(text).is_ok())
        }
        _ => false,
    }
}
fn server_folder(bytes: &[u8]) -> Result<u64> {
    let mut input = Reader::new(bytes);
    ensure!(input.byte()? == 1, Failure(0x80040102));
    let folder = input.u64()?;
    identifiers::counter(folder)?;
    ensure!(input.u64()? == 0 && input.u32()? == 0, Failure(0x80070057));
    input.finish()?;
    Ok(folder)
}
fn values(owner: Uuid, stored: Option<&Json>) -> BTreeMap<u16, Value> {
    let map: BTreeMap<u16, Value> = stored
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    map.into_iter()
        .filter(|(id, value)| option(*id) && valid(owner, *id, value.kind(), value))
        .collect()
}
pub(super) fn project(owner: Uuid, props: &mut Properties, state: Option<&Json>) {
    for (id, value) in values(owner, state.and_then(|s| s.get("options"))) {
        props.put(id, value);
    }
    if let Some(sent) = state
        .and_then(|s| s.get("submission"))
        .filter(|s| s["submitted"] == true)
    {
        if let Some(at) = sent["at"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        {
            props.put(
                0x0039,
                Value::Time(messages::filetime(at.with_timezone(&chrono::Utc))),
            );
        }
        if sent["pending"] == true {
            let flags = match props.value(0x0e070003, true) {
                Some((_, Value::Int(v))) => *v,
                _ => 0,
            };
            props.put(0x0e07, Value::Int(flags | 4));
        }
    }
}
pub(super) async fn persist(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    changes: &BTreeMap<u16, Value>,
) -> Result<()> {
    if !changes.keys().any(|id| option(*id)) {
        return Ok(());
    }
    let stored:Option<Json>=sqlx::query_scalar("SELECT properties->'mapiTransport' FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted").bind(owner).bind(id).fetch_optional(&mut **tx).await?.flatten();
    let mut options = values(owner, stored.as_ref());
    options.extend(
        changes
            .iter()
            .filter(|(id, _)| option(**id))
            .map(|(id, v)| (*id, v.clone())),
    );
    let options = serde_json::to_value(options)?;
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT owner_id,'message',id,id,change_seq,jsonb_build_object('mapiTransport',$3::jsonb) FROM messages WHERE owner_id=$1 AND id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=exchange_objects.properties||EXCLUDED.properties").bind(owner).bind(id).bind(options).execute(&mut **tx).await?;
    Ok(())
}
pub(super) async fn from(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    value: &mut Json,
    changes: &BTreeMap<u16, Value>,
) -> Result<()> {
    if !changes.keys().any(|id| sender(*id)) {
        return Ok(());
    }
    let text = |id| match changes.get(&id) {
        Some(Value::Text(s)) => Some(s.as_str()),
        _ => None,
    };
    let base = value["from"]
        .as_array()
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or(json!({}));
    let mut address = text(0x5d02)
        .or_else(|| text(0x0065))
        .or_else(|| base["email"].as_str())
        .ok_or(Failure(0x80070057))?
        .to_owned();
    if text(0x5d02).is_none() && text(0x0064).is_some_and(|s| s.eq_ignore_ascii_case("EX")) {
        let prefix = crate::exchange::discovery::legacy_dn(Uuid::nil());
        let prefix = &prefix[..prefix.len() - 32];
        ensure!(
            address
                .get(..prefix.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(prefix)),
            Failure(0x8004010f)
        );
        let owner = Uuid::parse_str(&address[prefix.len()..]).map_err(|_| Failure(0x8004010f))?;
        address = sqlx::query_scalar("SELECT email FROM users WHERE id=$1 AND active")
            .bind(owner)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(Failure(0x8004010f))?;
    }
    address = crate::config::email(&address).map_err(|_| Failure(0x80070057))?;
    value["from"] = json!([{"email":address,"name":text(0x0042).or_else(||base["name"].as_str()).unwrap_or("")}]);
    if address != user.email {
        value["sender"] = json!([{"email":user.email,"name":user.display_name}]);
    } else {
        value
            .as_object_mut()
            .expect("message composition")
            .remove("sender");
    }
    Ok(())
}
struct Hold {
    _transfer: OwnedSemaphorePermit,
    _editor: Arc<Editor>,
}
async fn metadata(tx: &mut Transaction<'_, Postgres>, owner: Uuid, id: Uuid) -> Result<Json> {
    Ok(sqlx::query_scalar::<_,Json>("SELECT properties FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted").bind(owner).bind(id).fetch_optional(&mut **tx).await?.unwrap_or(json!({})))
}
async fn mark(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    value: &Json,
) -> Result<()> {
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT owner_id,'message',id,id,change_seq,jsonb_build_object('mapiSubmission',$3::jsonb) FROM messages WHERE owner_id=$1 AND id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=exchange_objects.properties||EXCLUDED.properties").bind(owner).bind(id).bind(value).execute(&mut **tx).await?;
    Ok(())
}
fn native(error: anyhow::Error) -> anyhow::Error {
    if let Some(count) = error.downcast_ref::<crate::exchange::send::RecipientCount>() {
        return Failure(if count.0 > 100 { 0x505 } else { 0x80040607 }).into();
    }
    if let Some(fault) = error.downcast_ref::<crate::exchange::soap::Fault>() {
        return Failure(match fault.0 {
            "ErrorSendAsDenied" => 0x80070005,
            "ErrorInvalidFrom" | "ErrorInvalidRecipients" => 0x80070057,
            "ErrorInvalidMimeContent" => 0x8004011b,
            _ => 0x80004005,
        })
        .into();
    }
    error
}
pub(super) async fn submit(
    app: &App,
    user: &User,
    editor: &Arc<Editor>,
    flags: u8,
) -> Result<Saved> {
    ensure!(flags <= 1, Failure(0x80040102));
    ensure!(editor.writable()?, CoreError::Forbidden);
    let saved = editor.save(app, user, false).await?;
    let hold: interop::Hold = Arc::new(Hold {
        _transfer: app
            .transfer_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?,
        _editor: editor.clone(),
    });
    let mut read = app.pool.begin().await?;
    let original = messages::open(&mut read, user.id, editor.folder, saved.mid).await?;
    ensure!(
        original.blob_id == saved.blob && original.change_number == saved.version,
        Failure(0x80040109)
    );
    read.commit().await?;
    let raw = messages::raw(app, user.id, original.id, saved.mid, saved.blob).await?;
    let prepared = crate::exchange::send::prepare(app, raw, Some(hold.clone()))
        .await
        .map_err(native)?;
    let mut connection = SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("native send connection")
        .begin()
        .await?;
    let plan = crate::exchange::send::route(&mut tx, user, &prepared)
        .await
        .map_err(native)?;
    let current = messages::open(&mut tx, user.id, editor.folder, saved.mid).await?;
    ensure!(
        current.id == original.id
            && current.blob_id == saved.blob
            && current.change_number == saved.version,
        Failure(0x80040109)
    );
    let meta = metadata(&mut tx, user.id, current.id).await?;
    ensure!(
        meta["mapiSubmission"]["submitted"] != true,
        Failure(0x80040102)
    );
    let options = values(user.id, meta.get("mapiTransport"));
    let delete = matches!(options.get(&0x0e01), Some(Value::Bool(true)));
    let mut destination = None;
    if let Some(Value::Binary(bytes)) = options.get(&0x0e0a) {
        destination = Some(identifiers::folder_from_entry(user.id, bytes)?);
    }
    if let Some(Value::ServerId(bytes)) = options.get(&0x6740) {
        let folder = server_folder(bytes)?;
        ensure!(
            destination.is_none_or(|old| old == folder),
            Failure(0x80070057)
        );
        destination = Some(folder);
    }
    let destination = if let Some(folder) = destination {
        Some(
            messages::mailbox(&mut tx, user.id, folder)
                .await?
                .ok_or(CoreError::NotFound)?,
        )
    } else {
        None
    };
    let signed = crate::exchange::send::sign(app, &mut tx, &prepared, Some(hold.clone()))
        .await
        .map_err(native)?;
    let mut outcome = delivery_store::persist(
        &mut tx,
        &plan,
        &prepared.senders[0],
        &signed.raw,
        &signed.metadata,
        Some(user.id),
        false,
        None,
    )
    .await?;
    let submitted =
        json!({"submitted":true,"at":chrono::Utc::now().to_rfc3339(),"jobs":outcome.jobs});
    if let Some(destination) = destination {
        // The sender's archive retains its Bcc information. The delivered and
        // queued signed MIME above has no Bcc header.
        let cpu = app.cpu_permit()?;
        let archive = prepared.raw;
        let held = hold.clone();
        let (archive, index) = tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            let _held = held;
            let index = crate::mail::metadata(&archive)?;
            Ok((archive, index))
        })
        .await??;
        let blob = core::store_blob(&mut tx, &archive).await?;
        let (copy, _, seq) = core::append_tx(
            &mut tx,
            user.id,
            destination,
            blob,
            &index,
            archive.len() as i64,
            &["\\Seen".into()],
            None,
        )
        .await?;
        core::copy_exchange_metadata(&mut tx, user.id, current.id, copy).await?;
        mark(&mut tx, user.id, copy, &submitted).await?;
        outcome.notices.push((user.id, seq));
    }
    let result = if delete {
        interop::remove(&mut tx, user.id, current.id).await?;
        saved
    } else {
        interop::labels(
            app,
            &mut tx,
            user.id,
            current.id,
            &json!({"keywords/$draft":null}),
        )
        .await?;
        mark(&mut tx, user.id, current.id, &submitted).await?;
        // Submission itself is a content-property change even for a message
        // whose Draft keyword was already clear.
        core::change(
            &mut tx,
            user.id,
            "Email",
            &current.id.to_string(),
            "updated",
        )
        .await?;
        let current = messages::open(&mut tx, user.id, editor.folder, saved.mid).await?;
        Saved {
            mid: saved.mid,
            blob: current.blob_id,
            version: current.change_number,
        }
    };
    let seq: i64 = sqlx::query_scalar(
        "SELECT COALESCE(max(current_seq),0) FROM entity_states WHERE owner_id=$1",
    )
    .bind(user.id)
    .fetch_one(&mut *tx)
    .await?;
    outcome.notices.push((user.id, seq));
    tx.commit().await?;
    connection.complete = true;
    editor.submitted(result)?;
    for (owner, seq) in outcome.notices {
        app.notify(owner, seq, "Email");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destinations_and_persisted_options_cannot_override_foreign_objects_or_protected_properties()
    {
        let owner = Uuid::new_v4();
        let folder = identifiers::short(91).unwrap();
        let eid = identifiers::folder_entry(owner, folder).unwrap();
        assert!(valid(owner, 0x0e0a, 0x102, &Value::Binary(eid.clone())));
        assert!(!valid(Uuid::new_v4(), 0x0e0a, 0x102, &Value::Binary(eid)));
        let mut server = vec![1];
        server.extend_from_slice(&folder.to_le_bytes());
        server.extend_from_slice(&[0; 12]);
        assert_eq!(server_folder(&server).unwrap(), folder);
        assert!(valid(owner, 0x6740, 0xfb, &Value::ServerId(server.clone())));
        assert!(!valid(owner, 0x6740, 0x102, &Value::Binary(server.clone())));
        server[9] = 1;
        assert!(server_folder(&server).is_err());
        let payload = BTreeMap::from([
            (0x0e01, Value::Bool(true)),
            (
                0x0e0a,
                Value::Binary(identifiers::folder_entry(Uuid::new_v4(), folder).unwrap()),
            ),
            (0x0ff7, Value::Int(1)),
            (0x0039, Value::Time(u64::MAX)),
        ]);
        let state = json!({"options":payload});
        let mut props = Properties::default();
        props.put(0x0ff7, Value::Int(0));
        project(owner, &mut props, Some(&state));
        assert!(matches!(
            props.value(0x0e01000b, true),
            Some((_, Value::Bool(true)))
        ));
        assert!(props.value(0x0e0a0102, true).is_none());
        assert!(props.value(0x00390040, true).is_none());
        assert!(matches!(
            props.value(0x0ff70003, true),
            Some((_, Value::Int(0)))
        ));
    }
}
