use super::{Context, emails, mime, mutation, types::*};
use crate::{
    core::{self, App, CoreError},
    mail,
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{Acquire, Postgres, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use uuid::Uuid;

pub(super) fn boxes(value: &Value, context: &Context) -> Result<BTreeSet<Uuid>> {
    let map = object(value).map_err(|_| invalid(&["mailboxIds"]))?;
    ensure!(!map.is_empty(), invalid(&["mailboxIds"]));
    ensure!(map.len() <= 1000, fail("tooManyMailboxes"));
    map.iter()
        .map(|(key, value)| {
            ensure!(value == true, invalid(&["mailboxIds"]));
            uuid(&context.resolve(key).map_err(|_| invalid(&["mailboxIds"]))?)
                .map_err(|_| invalid(&["mailboxIds"]))
        })
        .collect()
}
pub(super) fn received(args: &Value) -> Result<Option<DateTime<Utc>>> {
    match args.get("receivedAt") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.len() <= 64 && value.ends_with('Z') => Ok(Some(
            DateTime::parse_from_rfc3339(value)
                .map_err(|_| invalid(&["receivedAt"]))?
                .with_timezone(&Utc),
        )),
        _ => Err(invalid(&["receivedAt"])),
    }
}
async fn validate_boxes(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    boxes: &BTreeSet<Uuid>,
) -> Result<()> {
    let ids = boxes.iter().copied().collect::<Vec<_>>();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailboxes WHERE owner_id=$1 AND id=ANY($2)")
            .bind(owner)
            .bind(&ids)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(count == ids.len() as i64, invalid(&["mailboxIds"]));
    Ok(())
}
async fn link(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    mailbox: Uuid,
    flags: &[String],
    seq: i64,
) -> Result<()> {
    let uid: Option<i64> = sqlx::query_scalar(
        "UPDATE mailboxes SET uid_next=uid_next+1 WHERE id=$1 AND owner_id=$2 RETURNING uid_next-1",
    )
    .bind(mailbox)
    .bind(owner)
    .fetch_optional(&mut **tx)
    .await?;
    let uid = uid.ok_or_else(|| invalid(&["mailboxIds"]))?;
    ensure!(uid <= u32::MAX as i64, fail("overQuota"));
    sqlx::query("INSERT INTO mailbox_messages(mailbox_id,message_id,uid,flags,modseq) VALUES($1,$2,$3,$4,$5)").bind(mailbox).bind(id).bind(uid).bind(flags).bind(seq).execute(&mut **tx).await?;
    core::change(tx, owner, "Mailbox", &mailbox.to_string(), "updated").await?;
    Ok(())
}
pub(super) async fn insert(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    raw: Vec<u8>,
    boxes: &BTreeSet<Uuid>,
    flags: &[String],
    received: Option<DateTime<Utc>>,
    maximum: usize,
) -> Result<Value> {
    insert_held(app, tx, owner, raw, boxes, flags, received, maximum, None).await
}
pub(super) async fn insert_held(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    raw: Vec<u8>,
    boxes: &BTreeSet<Uuid>,
    flags: &[String],
    received: Option<DateTime<Utc>>,
    maximum: usize,
    hold: Option<super::interop::Hold>,
) -> Result<Value> {
    validate_boxes(tx, owner, boxes).await?;
    if let Some(grant) = crate::teams::current(owner)
        && !grant.has('i')
    {
        ensure!(
            grant.has('p')
                && boxes.len() == 1
                && flags.iter().any(|f| f == "\\Draft")
                && sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT FROM mailboxes WHERE id=$1 AND role='drafts')"
                )
                .bind(boxes.first())
                .fetch_one(&mut **tx)
                .await?,
            fail("forbidden")
        );
    }
    let raw = mail::canonicalize(raw).map_err(|_| fail("invalidEmail"))?;
    ensure!(raw.len() <= maximum, fail("tooLarge"));
    let permit = app.cpu_permit()?;
    let (metadata, received, raw) = tokio::task::spawn_blocking(move || -> Result<_> {
        let _permit = permit;
        let _hold = hold;
        let received = if received.is_some() {
            received
        } else {
            mail::parsed(&raw).ok().and_then(|message| {
                message
                    .all_received()
                    .find_map(|received| received.date())
                    .and_then(|date| DateTime::from_timestamp(date.to_timestamp(), 0))
            })
        };
        Ok((
            mail::metadata(&raw).map_err(|_| fail("invalidEmail"))?,
            received,
            raw,
        ))
    })
    .await??;
    let blob = app.write_blob(tx, &raw).await?;
    let first = *boxes.first().ok_or_else(|| invalid(&["mailboxIds"]))?;
    let (id, _, seq) = core::append_tx(
        tx,
        owner,
        first,
        blob,
        &metadata,
        raw.len() as i64,
        flags,
        received,
    )
    .await?;
    for mailbox in boxes.iter().skip(1) {
        link(tx, owner, id, *mailbox, flags, seq).await?;
    }
    let thread: Uuid =
        sqlx::query_scalar("SELECT thread_id FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(owner)
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
    Ok(
        json!({"id":id.to_string(),"blobId":blob.to_string(),"threadId":thread.to_string(),"size":raw.len()}),
    )
}
pub(super) async fn update(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    changes: &Value,
    context: &Context,
) -> Result<()> {
    let mut properties = vec![
        "id".to_string(),
        "mailboxIds".to_string(),
        "keywords".to_string(),
    ];
    for property in object(changes)?.keys() {
        let property = decode_pointer(property.split('/').next().unwrap_or_default())
            .map_err(|_| fail("invalidPatch"))?;
        if !properties.contains(&property) {
            properties.push(property);
        }
    }
    let old = emails::projection(
        app,
        tx,
        owner,
        id,
        &json!({"properties":properties,"fetchAllBodyValues":true}),
    )
    .await?
    .ok_or_else(|| fail("notFound"))?;
    let value = patch(&old, changes)?;
    let changed = object(&value)?
        .iter()
        .filter(|(key, value)| {
            !matches!(key.as_str(), "mailboxIds" | "keywords") && old.get(key) != Some(*value)
        })
        .map(|(key, _)| key.clone())
        .chain(
            object(&old)?
                .keys()
                .filter(|key| {
                    !matches!(key.as_str(), "mailboxIds" | "keywords")
                        && !object(&value).unwrap().contains_key(*key)
                })
                .cloned(),
        )
        .collect::<Vec<_>>();
    ensure!(changed.is_empty(), mutation::invalid_names(changed));
    let boxes = boxes(
        value
            .get("mailboxIds")
            .ok_or_else(|| invalid(&["mailboxIds"]))?,
        context,
    )?;
    validate_boxes(tx, owner, &boxes).await?;
    let flags = emails::flags(value.get("keywords").unwrap_or(&json!({})))?;
    let memberships:Vec<(Uuid,Vec<String>)>=sqlx::query_as("SELECT mm.mailbox_id,mm.flags FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE m.owner_id=$1 AND m.id=$2").bind(owner).bind(id).fetch_all(&mut **tx).await?;
    let original = memberships.into_iter().collect::<BTreeMap<_, _>>();
    let old_boxes = original.keys().copied().collect::<BTreeSet<_>>();
    if boxes == old_boxes && value.get("keywords") == old.get("keywords") {
        return Ok(());
    }
    if boxes != old_boxes {
        crate::screening::learning::movement(
            tx,
            owner,
            id,
            &old_boxes.iter().copied().collect::<Vec<_>>(),
            &boxes.iter().copied().collect::<Vec<_>>(),
        )
        .await?;
    }
    let mut before = old["keywords"].clone();
    before.as_object_mut().unwrap().remove("$seen");
    let mut after = value.get("keywords").cloned().unwrap_or_else(|| json!({}));
    after.as_object_mut().unwrap().remove("$seen");
    let seq = if boxes == old_boxes && before == after {
        core::read_state_change(tx, owner, id).await?
    } else {
        core::change(tx, owner, "Email", &id.to_string(), "updated").await?
    };
    for mailbox in old_boxes.union(&boxes) {
        if !boxes.contains(mailbox) {
            sqlx::query("DELETE FROM mailbox_messages WHERE mailbox_id=$1 AND message_id=$2")
                .bind(mailbox)
                .bind(id)
                .execute(&mut **tx)
                .await?;
        } else if let Some(old) = original.get(mailbox) {
            let mut shared = flags.clone();
            if old.iter().any(|flag| flag == "\\Deleted") {
                shared.push("\\Deleted".into());
            }
            sqlx::query("UPDATE mailbox_messages SET flags=$1,modseq=$2 WHERE mailbox_id=$3 AND message_id=$4").bind(shared).bind(seq).bind(mailbox).bind(id).execute(&mut **tx).await?;
        } else {
            link(tx, owner, id, *mailbox, &flags, seq).await?;
            continue;
        }
        core::change(tx, owner, "Mailbox", &mailbox.to_string(), "updated").await?;
    }
    Ok(())
}
impl App {
    /// Retire the old immutable draft only while it is still an unsent draft.
    /// The mailbox lock serializes this with scheduled and direct submissions.
    pub async fn retire_draft(&self, user: &User, id: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, user.id).await?;
        let editable: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM messages m
              JOIN mailbox_messages mm ON mm.message_id=m.id
              JOIN mailboxes b ON b.id=mm.mailbox_id
              WHERE m.owner_id=$1 AND m.id=$2 AND b.role='drafts'
              AND $3=ANY(mm.flags) AND NOT $4=ANY(mm.flags))
              AND NOT EXISTS(SELECT 1 FROM scheduled_mail WHERE message_id=$2)
              AND NOT EXISTS(SELECT 1 FROM submissions WHERE owner_id=$1 AND email_id=$2)",
        )
        .bind(user.id)
        .bind(id)
        .bind("\\Draft")
        .bind("\\Deleted")
        .fetch_one(&mut *tx)
        .await?;
        ensure!(
            editable,
            core::invalid("Draft changed. Check Drafts and Scheduled before sending.")
        );
        destroy(&mut tx, user.id, id).await?;
        let seq: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1")
            .bind(user.id)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        self.notify(user.id, seq, "Email");
        Ok(())
    }
}

pub(super) async fn destroy(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
) -> Result<()> {
    let boxes:Vec<Uuid>=sqlx::query_scalar("SELECT mm.mailbox_id FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE m.owner_id=$1 AND m.id=$2").bind(owner).bind(id).fetch_all(&mut **tx).await?;
    let thread: Option<Uuid> =
        sqlx::query_scalar("DELETE FROM messages WHERE owner_id=$1 AND id=$2 RETURNING thread_id")
            .bind(owner)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?;
    let thread = thread.ok_or_else(|| fail("notFound"))?;
    core::change(tx, owner, "Email", &id.to_string(), "destroyed").await?;
    core::thread_changed(tx, owner, thread).await?;
    for mailbox in boxes {
        core::change(tx, owner, "Mailbox", &mailbox.to_string(), "updated").await?;
    }
    Ok(())
}
pub async fn import(app: &App, user: &User, args: &Value, context: &mut Context) -> Result<Value> {
    account(args, user.id)?;
    let imports = object(args.get("emails").ok_or_else(|| fail("invalidArguments"))?)?;
    let wrapper = json!({"create":imports});
    let request = mutation::Request::new(&wrapper, context)?;
    let _permit = app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    let old = mutation::check_state(&mut tx, user, "Email", args).await?;
    let mut response = mutation::Response::default();
    for (key, value) in request.create.into_iter().flatten() {
        let mut item = tx.begin().await?;
        let result = async {
            let unknown = object(value)?
                .keys()
                .filter(|key| {
                    !matches!(
                        key.as_str(),
                        "blobId" | "mailboxIds" | "keywords" | "receivedAt"
                    )
                })
                .cloned()
                .collect::<Vec<_>>();
            ensure!(unknown.is_empty(), mutation::invalid_names(unknown));
            let boxes = boxes(
                value
                    .get("mailboxIds")
                    .ok_or_else(|| invalid(&["mailboxIds"]))?,
                context,
            )?;
            let flags = emails::flags(value.get("keywords").unwrap_or(&json!({})))?;
            let blob = string(value, "blobId").map_err(|_| invalid(&["blobId"]))?;
            let blob = context.resolve(blob).map_err(|_| invalid(&["blobId"]))?;
            let raw = mime::load_blob_tx(app, &mut item, user.id, &blob)
                .await
                .map_err(|failure| {
                    if matches!(
                        failure.downcast_ref::<CoreError>(),
                        Some(CoreError::NotFound)
                    ) {
                        invalid(&["blobId"])
                    } else {
                        failure
                    }
                })?;
            insert(
                app,
                &mut item,
                user.id,
                raw,
                &boxes,
                &flags,
                received(value)?,
                app.config.max_message_bytes,
            )
            .await
        }
        .await;
        match result {
            Ok(value) => {
                item.commit().await?;
                response.created.insert(key.clone(), value);
            }
            Err(failure) => {
                item.rollback().await?;
                response.not_created.insert(key.clone(), error(failure));
            }
        }
    }
    let new = current(&mut tx, user.id, "Email").await?;
    tx.commit().await?;
    for (key, value) in &response.created {
        mutation::remember(
            context,
            key,
            uuid(value["id"].as_str().unwrap_or_default())?,
        );
    }
    if new != old {
        app.notify(user.id, new, "Email");
    }
    let mut result = response.finish(user, "Email", old, new);
    for property in ["updated", "destroyed", "notUpdated", "notDestroyed"] {
        result.as_object_mut().unwrap().remove(property);
    }
    Ok(result)
}

pub async fn set(app: &App, user: &User, args: &Value, context: &mut Context) -> Result<Value> {
    account(args, user.id)?;
    let request = mutation::Request::new(args, context)?;
    let _permit = app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    let old = mutation::check_state(&mut tx, user, "Email", args).await?;
    let mut response = mutation::Response::default();
    // Keep creation references local until the outer transaction commits.
    let mut local = Context {
        created: context.created.clone(),
        responses: Vec::new(),
        budget: context.budget,
        memory: context.memory,
        projection: context.projection,
        mail: context.mail,
        submission: context.submission,
        pending_email: None,
    };
    for (key, value) in request.create.into_iter().flatten() {
        let mut item = tx.begin().await?;
        let result = async {
            let boxes = boxes(
                value
                    .get("mailboxIds")
                    .ok_or_else(|| invalid(&["mailboxIds"]))?,
                &local,
            )?;
            let flags = emails::flags(value.get("keywords").unwrap_or(&json!({})))?;
            validate_boxes(&mut item, user.id, &boxes).await?;
            let raw = super::compose::message(app, &mut item, user, value, &local).await?;
            insert(
                app,
                &mut item,
                user.id,
                raw,
                &boxes,
                &flags,
                received(value)?,
                app.config.max_message_bytes,
            )
            .await
        }
        .await;
        match result {
            Ok(value) => {
                item.commit().await?;
                local.created.insert(key.clone(), value["id"].clone());
                response.created.insert(key.clone(), value);
            }
            Err(failure) => {
                item.rollback().await?;
                response.not_created.insert(key.clone(), error(failure));
            }
        }
    }
    let destroyed = request
        .destroy
        .iter()
        .filter_map(|id| local.resolve(id).ok())
        .collect::<HashSet<_>>();
    for (key, changes) in request.update.into_iter().flatten() {
        let mut item = tx.begin().await?;
        let result = async {
            let id = local.resolve(key).map_err(|_| fail("notFound"))?;
            ensure!(!destroyed.contains(&id), fail("willDestroy"));
            let id = uuid(&id).map_err(|_| fail("notFound"))?;
            update(app, &mut item, user.id, id, changes, &local).await?;
            Ok::<_, anyhow::Error>(id)
        }
        .await;
        match result {
            Ok(id) => {
                item.commit().await?;
                response.updated.insert(id.to_string(), Value::Null);
            }
            Err(failure) => {
                item.rollback().await?;
                response.not_updated.insert(key.clone(), error(failure));
            }
        }
    }
    let mut seen = HashSet::new();
    for key in &request.destroy {
        let mut item = tx.begin().await?;
        let result = async {
            let id = uuid(&local.resolve(key).map_err(|_| fail("notFound"))?)
                .map_err(|_| fail("notFound"))?;
            ensure!(seen.insert(id), fail("notFound"));
            destroy(&mut item, user.id, id).await?;
            Ok::<_, anyhow::Error>(id)
        }
        .await;
        match result {
            Ok(id) => {
                item.commit().await?;
                response.destroyed.push(id.to_string());
            }
            Err(failure) => {
                item.rollback().await?;
                response.not_destroyed.insert(key.clone(), error(failure));
            }
        }
    }
    let new = current(&mut tx, user.id, "Email").await?;
    tx.commit().await?;
    for (key, value) in &response.created {
        mutation::remember(
            context,
            key,
            uuid(value["id"].as_str().unwrap_or_default())?,
        );
    }
    if new != old {
        app.notify(user.id, new, "Email");
    }
    Ok(response.finish(user, "Email", old, new))
}
