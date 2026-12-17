use super::{Context, mime, mutation, types::*};
use crate::{
    config,
    core::{self, App, CoreError},
    delivery_store, mail,
    model::{self, User},
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value, json};
use sqlx::{Acquire, Postgres, Row, Transaction};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use uuid::Uuid;

const PROPERTIES: &[&str] = &[
    "id",
    "identityId",
    "emailId",
    "threadId",
    "envelope",
    "sendAt",
    "undoStatus",
    "deliveryStatus",
    "dsnBlobIds",
    "mdnBlobIds",
];

#[derive(sqlx::FromRow)]
struct Submission {
    id: Uuid,
    email_id: Option<Uuid>,
    thread_id: Uuid,
    identity_address: String,
    envelope: Value,
    send_at: DateTime<Utc>,
    undo_status: String,
    delivery_status: Option<Value>,
    dsn_blob_ids: Vec<Uuid>,
    mdn_blob_ids: Vec<Uuid>,
}
impl Submission {
    fn value(&self, owner: Uuid) -> Value {
        json!({"id":self.id,"identityId":model::identity_id(owner,&self.identity_address),"emailId":self.email_id,"threadId":self.thread_id,"envelope":self.envelope,"sendAt":mime::utc(self.send_at),"undoStatus":self.undo_status,"deliveryStatus":self.delivery_status,"dsnBlobIds":self.dsn_blob_ids,"mdnBlobIds":self.mdn_blob_ids})
    }
}
pub async fn get(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let properties = properties(args, PROPERTIES)?;
    let requested = match args.get("ids").filter(|value| !value.is_null()) {
        None => None,
        Some(value) => {
            let values = value.as_array().ok_or_else(|| fail("invalidArguments"))?;
            ensure!(values.len() <= MAX_GET, fail("requestTooLarge"));
            Some(
                values
                    .iter()
                    .map(|value| {
                        context.resolve(value.as_str().ok_or_else(|| fail("invalidArguments"))?)
                    })
                    .collect::<Result<Vec<_>>>()?,
            )
        }
    };
    let ids = requested.as_ref().map(|values| {
        values
            .iter()
            .filter_map(|value| uuid(value).ok())
            .collect::<Vec<_>>()
    });
    let mut tx = snapshot(app, user.id).await?;
    let newest = current(&mut tx, user.id, "EmailSubmission").await?;
    let rows:Vec<Submission>=sqlx::query_as("SELECT id,email_id,thread_id,identity_address,envelope,send_at,undo_status,delivery_status,dsn_blob_ids,mdn_blob_ids FROM submissions WHERE owner_id=$1 AND ($2::uuid[] IS NULL OR id=ANY($2)) ORDER BY send_at,id LIMIT $3").bind(user.id).bind(ids).bind(MAX_GET as i64+1).fetch_all(&mut *tx).await?;
    ensure!(rows.len() <= MAX_GET, fail("requestTooLarge"));
    let rows = rows
        .into_iter()
        .map(|row| (row.id.to_string(), row))
        .collect::<BTreeMap<_, _>>();
    let ids = requested.unwrap_or_else(|| rows.keys().cloned().collect());
    let (mut list, mut missing, mut seen) = (Vec::new(), Vec::new(), HashSet::new());
    let mut budget = context.budget.saturating_sub(1024);
    let mut memory = context.memory.saturating_sub(1024);
    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(row) = rows.get(&id) {
            let value = select(&row.value(user.id), &properties);
            take_memory(&value, &mut memory)?;
            budget -= encoded_size(&value, budget)?;
            list.push(value);
        } else {
            missing.push(id);
        }
    }
    tx.commit().await?;
    Ok(
        json!({"accountId":user.id,"state":state(user.sync_id,"EmailSubmission",newest),"list":list,"notFound":missing}),
    )
}

struct Prepared {
    email: Uuid,
    blob: Uuid,
    thread: Uuid,
    identity: String,
    envelope: Value,
    from: String,
    plan: delivery_store::Plan,
}
fn detail(kind: &'static str, name: &str, value: Value) -> anyhow::Error {
    Fault {
        kind,
        extra: Map::from_iter([(name.into(), value)]),
    }
    .into()
}
fn envelope_address(value: &Value, from: bool, maximum: usize) -> Result<String> {
    let names = object(value).map_err(|_| invalid(&["envelope"]))?;
    ensure!(
        names
            .keys()
            .all(|name| matches!(name.as_str(), "email" | "parameters")),
        invalid(&["envelope"])
    );
    let text = string(value, "email").map_err(|_| invalid(&["envelope"]))?;
    let email = config::transport_email(text).map_err(|_| {
        if from {
            fail("forbiddenMailFrom")
        } else {
            detail("invalidRecipients", "invalidRecipients", json!([text]))
        }
    })?;
    if let Some(parameters) = value.get("parameters").filter(|value| !value.is_null()) {
        for (name, value) in object(parameters).map_err(|_| invalid(&["envelope"]))? {
            let supported = match (from, name.to_ascii_uppercase().as_str()) {
                (true, "BODY") => value.as_str().is_some_and(|value| {
                    matches!(value.to_ascii_uppercase().as_str(), "7BIT" | "8BITMIME")
                }),
                (true, "SIZE") => value.as_str().is_some_and(|value| {
                    value.parse::<usize>().is_ok_and(|value| value <= maximum)
                }),
                _ => false,
            };
            ensure!(supported, invalid(&["envelope"]));
        }
    }
    Ok(email)
}
async fn prepare(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    value: &Value,
    context: &Context,
) -> Result<Prepared> {
    let unknown = object(value)?
        .keys()
        .filter(|name| !matches!(name.as_str(), "identityId" | "emailId" | "envelope"))
        .cloned()
        .collect::<Vec<_>>();
    ensure!(unknown.is_empty(), mutation::invalid_names(unknown));
    let identity = context
        .resolve(string(value, "identityId").map_err(|_| invalid(&["identityId"]))?)
        .map_err(|_| invalid(&["identityId"]))?;
    let addresses:Vec<String>=sqlx::query_scalar("SELECT u.email FROM users u JOIN domains d ON d.name=u.domain WHERE u.id=$1 AND u.active AND d.active UNION SELECT a.address FROM sending_aliases a JOIN users u ON u.id=a.owner_id JOIN domains d ON d.name=split_part(a.address,'@',2) WHERE u.id=$1 AND u.active AND d.active").bind(user.id).fetch_all(&mut **tx).await?;
    let identity = addresses
        .into_iter()
        .find(|address| model::identity_id(user.id, address) == identity)
        .ok_or_else(|| invalid(&["identityId"]))?;
    if crate::teams::current(user.id).is_some() {
        ensure!(identity == user.email, fail("forbidden"));
    }
    let email = uuid(
        &context
            .resolve(string(value, "emailId").map_err(|_| invalid(&["emailId"]))?)
            .map_err(|_| invalid(&["emailId"]))?,
    )
    .map_err(|_| invalid(&["emailId"]))?;
    // Load only a bounded header prefix while planning a batch. Complete message
    // bytes are loaded one at a time after the account locks are held.
    let row=sqlx::query("SELECT m.blob_id,m.thread_id,m.size,substring(b.raw FROM 1 FOR 262144) raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(user.id).bind(email).fetch_optional(&mut **tx).await?.ok_or_else(||invalid(&["emailId"]))?;
    ensure!(
        row.get::<i64, _>("size") <= app.config.max_message_bytes as i64,
        detail("tooLarge", "maxSize", app.config.max_message_bytes.into())
    );
    let raw: Vec<u8> = row.get("raw");
    let parsed = mail::parser()
        .parse(&raw)
        .ok_or_else(|| fail("invalidEmail"))?;
    ensure!(
        parsed.all_from().count() == 1
            && parsed
                .headers()
                .iter()
                .filter(|header| header.raw_name().eq_ignore_ascii_case("sender"))
                .count()
                <= 1,
        fail("invalidEmail")
    );
    let froms = parsed
        .from()
        .into_iter()
        .flat_map(|list| list.mailboxes())
        .filter_map(|mailbox| mailbox.address().map(str::to_string))
        .collect::<Vec<_>>();
    ensure!(froms.len() == 1, fail("invalidEmail"));
    ensure!(
        config::email(&froms[0]).ok().as_deref() == Some(identity.as_str()),
        fail("forbiddenFrom")
    );
    let senders = parsed
        .sender()
        .into_iter()
        .flat_map(|list| list.mailboxes())
        .filter_map(|mailbox| mailbox.address().map(str::to_string))
        .collect::<Vec<_>>();
    ensure!(senders.len() <= 1, fail("invalidEmail"));
    for sender in &senders {
        if crate::teams::current(user.id).is_some() {
            ensure!(sender.eq_ignore_ascii_case(&user.email), fail("forbidden"));
        }
        ensure!(
            delivery_store::allowed_sender(tx, user.id, sender).await?,
            fail("forbiddenFrom")
        );
    }
    let generated = json!({"mailFrom":{"email":identity,"parameters":null},"rcptTo":parsed.all_to().chain(parsed.all_cc()).chain(parsed.all_bcc()).flat_map(|list|list.mailboxes()).filter_map(|mailbox|mailbox.address().map(|email|json!({"email":email,"parameters":null}))).collect::<Vec<_>>()});
    let envelope = value
        .get("envelope")
        .filter(|value| !value.is_null())
        .unwrap_or(&generated);
    ensure!(
        object(envelope)?
            .keys()
            .all(|name| matches!(name.as_str(), "mailFrom" | "rcptTo")),
        invalid(&["envelope"])
    );
    let from = envelope_address(
        envelope
            .get("mailFrom")
            .ok_or_else(|| invalid(&["envelope"]))?,
        true,
        app.config.max_message_bytes,
    )?;
    ensure!(
        config::email(&from).ok().as_deref() == Some(identity.as_str()),
        fail("forbiddenMailFrom")
    );
    let values = envelope
        .get("rcptTo")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid(&["envelope"]))?;
    // Generated envelopes deduplicate before applying the recipient count.
    let mut recipients = BTreeSet::new();
    for value in values {
        recipients.insert(envelope_address(
            value,
            false,
            app.config.max_message_bytes,
        )?);
    }
    ensure!(!recipients.is_empty(), fail("noRecipients"));
    ensure!(
        recipients.len() <= 100
            && (value.get("envelope").is_none_or(Value::is_null) || values.len() <= 100),
        detail("tooManyRecipients", "maxRecipients", 100.into())
    );
    let recipients = recipients.into_iter().collect::<Vec<_>>();
    let plan = delivery_store::resolve(tx, &recipients, true, &from)
        .await
        .map_err(
            |error| match error.downcast_ref::<delivery_store::InvalidRecipients>() {
                Some(invalid) => detail("invalidRecipients", "invalidRecipients", json!(invalid.0)),
                None => error,
            },
        )?;
    let envelope = json!({"mailFrom":{"email":from,"parameters":null},"rcptTo":recipients.iter().map(|email|json!({"email":email,"parameters":null})).collect::<Vec<_>>()});
    Ok(Prepared {
        email,
        blob: row.get("blob_id"),
        thread: row.get("thread_id"),
        identity,
        envelope,
        from,
        plan,
    })
}

fn followups(args: &Value, context: &Context) -> Result<(Map<String, Value>, Vec<String>)> {
    let update = match args
        .get("onSuccessUpdateEmail")
        .filter(|value| !value.is_null())
    {
        None => Map::new(),
        Some(value) => object(value)?.clone(),
    };
    let destroy = match args
        .get("onSuccessDestroyEmail")
        .filter(|value| !value.is_null())
    {
        None => Vec::new(),
        Some(value) => value
            .as_array()
            .ok_or_else(|| fail("invalidArguments"))?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_string)
                    .ok_or_else(|| fail("invalidArguments"))
            })
            .collect::<Result<Vec<_>>>()?,
    };
    ensure!(
        update.len() + destroy.len() <= MAX_SET,
        fail("requestTooLarge")
    );
    for key in update.keys().chain(destroy.iter()) {
        ensure!(
            id(key.strip_prefix('#').unwrap_or(key)),
            fail("invalidArguments")
        );
    }
    for value in update.values() {
        object(value)?;
    }
    // Validate the implicit Email/set request and its possible response before
    // releasing any mail. The real call runs after the submission commit.
    mutation::Request::new(&json!({"update":update,"destroy":destroy}), context)?;
    Ok((update, destroy))
}

pub async fn set(
    app: &App,
    user: &User,
    args: &Value,
    context: &mut Context,
) -> Result<(Value, Option<Value>)> {
    account(args, user.id)?;
    let request = mutation::Request::new(args, context)?;
    let (on_update, on_destroy) = followups(args, context)?;
    let _transfer = app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    let mut tx = app.pool.begin().await?;
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .execute(&mut *tx)
        .await?;
    let mut response = mutation::Response::default();
    let mut prepared = BTreeMap::new();
    let mut reserve = 16384 + (on_update.len() + on_destroy.len()) * 32768;
    for (key, value) in request.create.into_iter().flatten() {
        match prepare(app, &mut tx, user, value, context).await {
            Ok(item) => {
                reserve += encoded_size(&item.envelope, MAX_RESPONSE)? * 4 + 16384;
                prepared.insert(key.clone(), item);
            }
            Err(error) => {
                response
                    .not_created
                    .insert(key.clone(), super::types::error(error));
            }
        }
    }
    ensure!(
        context.budget >= reserve && context.memory >= reserve.saturating_mul(2),
        fail("requestTooLarge")
    );
    delivery_store::lock(
        &mut tx,
        &prepared.values().map(|item| &item.plan).collect::<Vec<_>>(),
        Some(user.id),
    )
    .await?;
    let old = mutation::check_state(&mut tx, user, "EmailSubmission", args).await?;
    let mut success = BTreeMap::<String, Uuid>::new();
    let mut notices = Vec::new();
    let mut created_ids = Vec::new();
    for (key, prepared) in prepared {
        let mut item = tx.begin().await?;
        let generated = request
            .create
            .and_then(|map| map.get(&key))
            .and_then(|value| value.get("envelope"))
            .is_none_or(Value::is_null);
        let shared = crate::teams::current(user.id);
        let file_sent = shared.is_some() && !on_update.contains_key(&format!("#{key}"));
        let result = async{
            let draft=if file_sent{
                sqlx::query_scalar::<_,bool>("SELECT count(*)=1 AND bool_and(b.role='drafts') FROM mailbox_messages m JOIN mailboxes b ON b.id=m.mailbox_id WHERE m.message_id=$1").bind(prepared.email).fetch_one(&mut *item).await?
            }else{false};
            let mut committed=commit_submission(app,&mut item,user,&prepared,generated,file_sent&&!draft).await?;
            if draft{
                let sent:Uuid=sqlx::query_scalar("SELECT id FROM mailboxes WHERE owner_id=$1 AND role='sent'").bind(user.id).fetch_one(&mut *item).await?;
                super::email_store::update(app,&mut item,user.id,prepared.email,&json!({"mailboxIds":{sent.to_string():true},"keywords/$draft":null,"keywords/$seen":true}),context).await?;
                committed.2.notices.push((user.id,sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1").bind(user.id).fetch_one(&mut *item).await?));
            }
            if let Some(grant)=shared{
                sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'team.sent',$2)").bind(grant.member).bind(&user.email).execute(&mut *item).await?;
            }
            Ok::<_,anyhow::Error>(committed)
        }.await;
        match result {
            Ok((id, value, outcome)) => {
                item.commit().await?;

                success.insert(format!("#{key}"), prepared.email);
                success.insert(id.to_string(), prepared.email);
                created_ids.push((key.clone(), id));
                notices.extend(outcome.notices);
                response.created.insert(key, value);
            }
            Err(error) => {
                item.rollback().await?;
                response.not_created.insert(key, super::types::error(error));
            }
        }
    }
    let resolve_local = |key: &str| -> Result<Uuid> {
        key.strip_prefix('#')
            .and_then(|key| {
                created_ids
                    .iter()
                    .find(|(name, _)| name == key)
                    .map(|(_, id)| *id)
            })
            .or_else(|| {
                context
                    .resolve(key)
                    .ok()
                    .and_then(|value| uuid(&value).ok())
            })
            .ok_or_else(|| fail("notFound"))
    };
    let destroyed = request
        .destroy
        .iter()
        .filter_map(|key| resolve_local(key).ok())
        .collect::<HashSet<_>>();
    for (key, changes) in request.update.into_iter().flatten() {
        let result = async {
            let id = resolve_local(key)?;
            ensure!(!destroyed.contains(&id), fail("willDestroy"));
            let row: Option<Uuid> =
                sqlx::query_scalar("SELECT email_id FROM submissions WHERE owner_id=$1 AND id=$2")
                    .bind(user.id)
                    .bind(id)
                    .fetch_optional(&mut *tx)
                    .await?
                    .flatten();
            let email = row.ok_or_else(|| fail("notFound"))?;
            let changes = object(changes)?;
            let unknown = changes
                .keys()
                .filter(|name| name.as_str() != "undoStatus")
                .cloned()
                .collect::<Vec<_>>();
            ensure!(unknown.is_empty(), mutation::invalid_names(unknown));
            if let Some(status) = changes.get("undoStatus") {
                ensure!(
                    status == "final" || status == "canceled",
                    invalid(&["undoStatus"])
                );
                ensure!(status != "canceled", fail("cannotUnsend"));
            }
            Ok::<_, anyhow::Error>((id, email))
        }
        .await;
        match result {
            Ok((id, email)) => {
                success.insert(id.to_string(), email);
                response.updated.insert(id.to_string(), Value::Null);
            }
            Err(error) => {
                response
                    .not_updated
                    .insert(key.clone(), super::types::error(error));
            }
        }
    }
    let mut seen = HashSet::new();
    for key in &request.destroy {
        let mut item = tx.begin().await?;
        let result = async {
            let resolved = resolve_local(key)?;
            ensure!(seen.insert(resolved), fail("notFound"));
            let email: Option<Uuid> = sqlx::query_scalar(
                "DELETE FROM submissions WHERE owner_id=$1 AND id=$2 RETURNING email_id",
            )
            .bind(user.id)
            .bind(resolved)
            .fetch_optional(&mut *item)
            .await?
            .flatten();
            let email = email.ok_or_else(|| fail("notFound"))?;
            core::change(
                &mut item,
                user.id,
                "EmailSubmission",
                &resolved.to_string(),
                "destroyed",
            )
            .await?;
            Ok::<_, anyhow::Error>((resolved, email))
        }
        .await;
        match result {
            Ok((id, email)) => {
                item.commit().await?;
                success.insert(key.clone(), email);
                success.insert(id.to_string(), email);
                response.destroyed.push(id.to_string());
            }
            Err(error) => {
                item.rollback().await?;
                response
                    .not_destroyed
                    .insert(key.clone(), super::types::error(error));
            }
        }
    }
    let new = current(&mut tx, user.id, "EmailSubmission").await?;
    tx.commit().await?;
    for (key, id) in created_ids {
        mutation::remember(context, &key, id);
    }
    for (owner, seq) in notices {
        app.notify(owner, seq, "Email");
    }
    if new != old {
        app.notify(user.id, new, "EmailSubmission");
    }
    let mut update = Map::new();
    let mut destroy = BTreeSet::new();
    for (key, value) in on_update {
        if let Some(email) = success.get(&key) {
            update.insert(email.to_string(), value);
        }
    }
    for key in on_destroy {
        if let Some(email) = success.get(&key) {
            destroy.insert(email.to_string());
        }
    }
    let followup = if update.is_empty() && destroy.is_empty() {
        None
    } else {
        Some(json!({"accountId":user.id,"update":update,"destroy":destroy}))
    };
    Ok((response.finish(user, "EmailSubmission", old, new), followup))
}

pub(crate) mod scheduled;
async fn commit_submission(
    app: &App,
    item: &mut Transaction<'_, Postgres>,
    user: &User,
    prepared: &Prepared,
    generated: bool,
    save_sent: bool,
) -> Result<(Uuid, Value, delivery_store::Outcome)> {
    ensure!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM scheduled_mail WHERE message_id=$1)"
        )
        .bind(prepared.email)
        .fetch_one(&mut **item)
        .await?,
        fail("forbidden")
    );
    let raw:Option<Vec<u8>>=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2 AND m.blob_id=$3").bind(user.id).bind(prepared.email).bind(prepared.blob).fetch_optional(&mut **item).await?;
    let raw = raw.ok_or_else(|| invalid(&["emailId"]))?;
    let raw = mail::without_bcc(&raw);
    let raw = app.sign_message_tx(item, &prepared.identity, raw).await?;
    let permit = app.cpu_permit()?;
    let (raw, metadata) = tokio::task::spawn_blocking(move || -> Result<_> {
        let _permit = permit;
        let metadata = mail::metadata(&raw).map_err(|_| fail("invalidEmail"))?;
        Ok((raw, metadata))
    })
    .await??;
    let id = Uuid::new_v4();
    let mut status = Map::new();
    for address in prepared.plan.local.values().flatten() {
        status.insert(address.clone(),json!({"smtpReply":"250 2.0.0 Delivered to local mailbox","delivered":"yes","displayed":"unknown"}));
    }
    for address in &prepared.plan.remote {
        status.insert(address.clone(),json!({"smtpReply":"250 2.0.0 Queued for delivery","delivered":"queued","displayed":"unknown"}));
    }
    let now = Utc::now();
    let seq = core::change(item, user.id, "EmailSubmission", &id.to_string(), "created").await?;
    sqlx::query("INSERT INTO submissions(id,owner_id,email_id,thread_id,identity_address,envelope,send_at,delivery_status,change_seq) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)").bind(id).bind(user.id).bind(prepared.email).bind(prepared.thread).bind(&prepared.identity).bind(&prepared.envelope).bind(now).bind(json!(status)).bind(seq).execute(&mut **item).await?;
    let outcome = delivery_store::persist(
        app,
        item,
        &prepared.plan,
        &prepared.from,
        &raw,
        &metadata,
        Some(user.id),
        save_sent,
        Some(id),
    )
    .await?;
    let mut created = json!({"id":id,"threadId":prepared.thread,"sendAt":mime::utc(now),"undoStatus":"final","deliveryStatus":status,"dsnBlobIds":[],"mdnBlobIds":[]});
    if generated {
        created["envelope"] = prepared.envelope.clone();
    }
    Ok::<_, anyhow::Error>((id, created, outcome))
}
