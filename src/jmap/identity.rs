use super::{Context, mutation, types::*};
use crate::{
    config,
    core::{self, App},
    model::{self, User},
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use sqlx::{Acquire, Postgres, Transaction};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

const PROPERTIES: &[&str] = &[
    "id",
    "name",
    "email",
    "replyTo",
    "bcc",
    "textSignature",
    "htmlSignature",
    "mayDelete",
];
#[derive(sqlx::FromRow)]
struct Identity {
    address: String,
    name: String,
    reply_to: Option<Value>,
    bcc: Option<Value>,
    text_signature: String,
    html_signature: String,
}
impl Identity {
    fn value(&self, owner: Uuid) -> Value {
        json!({"id":model::identity_id(owner,&self.address),"name":self.name,"email":self.address,"replyTo":self.reply_to,"bcc":self.bcc,"textSignature":self.text_signature,"htmlSignature":self.html_signature,"mayDelete":false})
    }
}
async fn read(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    ids: Option<&[String]>,
    limit: usize,
) -> Result<Vec<Identity>> {
    let rows:Vec<Identity>=sqlx::query_as("WITH addresses AS(SELECT u.email address,u.display_name name FROM users u JOIN domains d ON d.name=u.domain WHERE u.id=$1 AND u.active AND d.active UNION SELECT a.address,u.display_name FROM sending_aliases a JOIN users u ON u.id=a.owner_id JOIN domains d ON d.name=split_part(a.address,'@',2) WHERE u.id=$1 AND u.active AND d.active) SELECT a.address,COALESCE(p.name,a.name) name,p.reply_to,p.bcc,COALESCE(p.text_signature,'') text_signature,COALESCE(p.html_signature,'') html_signature FROM addresses a LEFT JOIN identity_settings p ON p.owner_id=$1 AND p.address=a.address WHERE ($2::text[] IS NULL OR 'i_'||encode(sha256(convert_to('solidmailer.identity.v1:'||$1::uuid::text||':'||a.address,'UTF8')),'hex')=ANY($2)) ORDER BY a.address LIMIT $3").bind(owner).bind(ids.map(|ids|ids.to_vec())).bind(limit as i64+1).fetch_all(&mut **tx).await?;
    ensure!(rows.len() <= limit, fail("requestTooLarge"));
    Ok(rows)
}
pub async fn get(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let properties = properties(args, PROPERTIES)?;
    let requested = match args.get("ids").filter(|value| !value.is_null()) {
        None => None,
        Some(value) => {
            let ids = value.as_array().ok_or_else(|| fail("invalidArguments"))?;
            ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
            Some(
                ids.iter()
                    .map(|value| {
                        context.resolve(value.as_str().ok_or_else(|| fail("invalidArguments"))?)
                    })
                    .collect::<Result<Vec<_>>>()?,
            )
        }
    };
    let mut tx = snapshot(app, user.id).await?;
    let newest = current(&mut tx, user.id, "Identity").await?;
    let map = read(&mut tx, user.id, requested.as_deref(), MAX_GET)
        .await?
        .into_iter()
        .filter(|row| crate::teams::current(user.id).is_none() || row.address == user.email)
        .map(|row| {
            (
                model::identity_id(user.id, &row.address),
                row.value(user.id),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let ids = requested.unwrap_or_else(|| map.keys().cloned().collect());
    let mut list = Vec::new();
    let mut missing = Vec::new();
    let mut seen = HashSet::new();
    let mut budget = context.budget.saturating_sub(1024);
    let mut memory = context.memory.saturating_sub(1024);
    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        if let Some(value) = map.get(&id) {
            let value = select(value, &properties);
            take_memory(&value, &mut memory)?;
            budget -= encoded_size(&value, budget)?;
            list.push(value);
        } else {
            missing.push(id);
        }
    }
    tx.commit().await?;
    Ok(
        json!({"accountId":user.id.to_string(),"state":state(user.sync_id,"Identity",newest),"list":list,"notFound":missing}),
    )
}
fn text(value: &Value, property: &str, maximum: usize) -> Result<String> {
    let value = match value.get(property) {
        None | Some(Value::Null) => "",
        Some(Value::String(value)) => value,
        _ => return Err(invalid(&[property])),
    };
    ensure!(
        value.len() <= maximum && !value.contains('\0'),
        invalid(&[property])
    );
    if property == "name" {
        ensure!(!value.chars().any(char::is_control), invalid(&[property]));
    }
    Ok(value.to_string())
}
fn addresses(value: &Value, property: &str) -> Result<Option<Value>> {
    let Some(value) = value.get(property).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let rows = value.as_array().ok_or_else(|| invalid(&[property]))?;
    ensure!(rows.len() <= 100, invalid(&[property]));
    let mut list = Vec::new();
    for value in rows {
        let email =
            config::transport_email(string(value, "email").map_err(|_| invalid(&[property]))?)
                .map_err(|_| invalid(&[property]))?;
        let name = match value.get("name") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => {
                ensure!(
                    value.len() <= 256 && !value.chars().any(char::is_control),
                    invalid(&[property])
                );
                Some(value.clone())
            }
            _ => return Err(invalid(&[property])),
        };
        ensure!(
            object(value)?
                .keys()
                .all(|key| matches!(key.as_str(), "name" | "email")),
            invalid(&[property])
        );
        list.push(json!({"name":name,"email":email}));
    }
    Ok(Some(json!(list)))
}
pub async fn set(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let request = mutation::Request::new(args, context)?;
    let mut tx = app.pool.begin().await?;
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .execute(&mut *tx)
        .await?;
    core::lock_owner(&mut tx, user.id).await?;
    let old = mutation::check_state(&mut tx, user, "Identity", args).await?;
    let selected = request
        .update
        .into_iter()
        .flatten()
        .map(|(key, _)| key)
        .chain(request.destroy.iter())
        .filter_map(|key| context.resolve(key).ok())
        .collect::<Vec<_>>();
    let map = read(&mut tx, user.id, Some(&selected), MAX_SET)
        .await?
        .into_iter()
        .map(|row| {
            (
                model::identity_id(user.id, &row.address),
                row.value(user.id),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut response = mutation::Response::default();
    for (key, value) in request.create.into_iter().flatten() {
        let known = if let Some(email) = string(value, "email")
            .ok()
            .and_then(|email| config::email(email).ok())
        {
            sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM users u JOIN domains d ON d.name=split_part($2,'@',2) WHERE u.id=$1 AND u.active AND d.active AND (u.email=$2 OR EXISTS(SELECT 1 FROM sending_aliases a WHERE a.owner_id=u.id AND a.address=$2)))").bind(user.id).bind(email).fetch_one(&mut *tx).await?
        } else {
            false
        };
        response.not_created.insert(
            key.clone(),
            json!({"type":if known{"forbidden"}else{"forbiddenFrom"}}),
        );
    }
    let mut seen = HashSet::new();
    for (key, changes) in request.update.into_iter().flatten() {
        let mut item = tx.begin().await?;
        let result=async{
            let id=context.resolve(key).map_err(|_|fail("notFound"))?;
            ensure!(seen.insert(id.clone()),fail("invalidArguments"));
            let original=map.get(&id).ok_or_else(||fail("notFound"))?;
            let value=patch(original,changes)?;
            let unknown=object(&value)?.iter().filter(|(key,value)|!matches!(key.as_str(),"name"|"replyTo"|"bcc"|"textSignature"|"htmlSignature")&&original.get(key)!=Some(*value)).map(|(key,_)|key.clone()).chain(["id","email","mayDelete"].into_iter().filter(|property|!object(&value).unwrap().contains_key(*property)).map(str::to_string)).collect::<Vec<_>>();
            ensure!(unknown.is_empty(),mutation::invalid_names(unknown));
            let name=text(&value,"name",256)?;
            let text_signature=text(&value,"textSignature",32768)?;
            let html_signature=text(&value,"htmlSignature",65536)?;
            let reply_to=addresses(&value,"replyTo")?;
            let bcc=addresses(&value,"bcc")?;
            sqlx::query("INSERT INTO identity_settings(owner_id,address,name,reply_to,bcc,text_signature,html_signature) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(owner_id,address) DO UPDATE SET name=EXCLUDED.name,reply_to=EXCLUDED.reply_to,bcc=EXCLUDED.bcc,text_signature=EXCLUDED.text_signature,html_signature=EXCLUDED.html_signature").bind(user.id).bind(original["email"].as_str().unwrap_or_default()).bind(name).bind(reply_to).bind(bcc).bind(text_signature).bind(html_signature).execute(&mut *item).await?;
            core::change(&mut item,user.id,"Identity",&id,"updated").await?;
            Ok::<_,anyhow::Error>(id)
        }.await;
        match result {
            Ok(id) => {
                item.commit().await?;
                response.updated.insert(id, Value::Null);
            }
            Err(failure) => {
                item.rollback().await?;
                response.not_updated.insert(key.clone(), error(failure));
            }
        }
    }
    for key in &request.destroy {
        let id = context.resolve(key).unwrap_or_default();
        response.not_destroyed.insert(
            key.clone(),
            json!({"type":if map.contains_key(&id){"forbidden"}else{"notFound"}}),
        );
    }
    let new = current(&mut tx, user.id, "Identity").await?;
    tx.commit().await?;
    if new != old {
        app.notify(user.id, new, "Identity");
    }
    Ok(response.finish(user, "Identity", old, new))
}
