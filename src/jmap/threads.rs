use super::{Context, types::*};
use crate::{core::App, model::User};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::HashSet;
use uuid::Uuid;

pub async fn get(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let properties = properties(args, &["id", "emailIds"])?;
    let mut tx = snapshot(app, user.id).await?;
    let newest = current(&mut tx, user.id, "Thread").await?;
    let ids = if let Some(ids) = args.get("ids").filter(|value| !value.is_null()) {
        let ids = ids.as_array().ok_or_else(|| fail("invalidArguments"))?;
        ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
        ids.iter()
            .map(|id| context.resolve(id.as_str().ok_or_else(|| fail("invalidArguments"))?))
            .collect::<Result<Vec<_>>>()?
    } else {
        let ids: Vec<Uuid> = sqlx::query_scalar(
            "SELECT DISTINCT thread_id FROM messages WHERE owner_id=$1 ORDER BY thread_id LIMIT $2",
        )
        .bind(user.id)
        .bind(MAX_GET as i64 + 1)
        .fetch_all(&mut *tx)
        .await?;
        ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
        ids.into_iter().map(|id| id.to_string()).collect()
    };
    let mut seen = HashSet::new();
    let mut list = Vec::new();
    let mut missing = Vec::new();
    let mut budget = context.budget.saturating_sub(1024);
    let mut memory = context.memory.saturating_sub(1024);
    for id in ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let emails: Vec<Uuid> = if let Ok(id) = uuid(&id) {
            sqlx::query_scalar("SELECT id FROM messages WHERE owner_id=$1 AND thread_id=$2 ORDER BY received_at,id LIMIT 100001").bind(user.id).bind(id).fetch_all(&mut *tx).await?
        } else {
            Vec::new()
        };
        ensure!(emails.len() <= 100000, fail("requestTooLarge"));
        if emails.is_empty() {
            missing.push(id);
        } else {
            let value = select(&json!({"id":id,"emailIds":emails}), &properties);
            take_memory(&value, &mut memory)?;
            budget -= encoded_size(&value, budget)?;
            list.push(value);
        }
    }
    tx.commit().await?;
    Ok(
        json!({"accountId":user.id.to_string(),"state":state(user.sync_id,"Thread",newest),"list":list,"notFound":missing}),
    )
}
