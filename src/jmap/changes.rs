use super::types::*;
use crate::{core::App, model::User};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Page a prefix of the change log before coalescing. Grouping by each object's
/// latest change across the entire log could put an update before its creation.
pub async fn changes(app: &App, user: &User, entity: &str, args: &Value) -> Result<Value> {
    account(args, user.id)?;
    let since = string(args, "sinceState")?;
    let limit = number(args, "maxChanges", 1000)?.min(10000) as usize;
    ensure!(limit > 0, fail("invalidArguments"));
    let mut tx = snapshot(app, user.id).await?;
    let newest = current(&mut tx, user.id, entity).await?;
    let sequence = sequence(user.sync_id, entity, since, newest)?;
    let floor: i64 = sqlx::query_scalar(
        "SELECT COALESCE((SELECT floor_seq FROM entity_states WHERE owner_id=$1 AND entity=$2),0)",
    )
    .bind(user.id)
    .bind(entity)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(sequence >= floor, fail("cannotCalculateChanges"));
    let mut rows:Vec<(i64,String,String)>=sqlx::query_as("SELECT seq,object_id,operation FROM changes WHERE owner_id=$1 AND entity=$2 AND seq>$3 AND seq<=$4 ORDER BY seq LIMIT $5")
        .bind(user.id).bind(entity).bind(sequence).bind(newest).bind(limit as i64+1).fetch_all(&mut *tx).await?;
    let more = rows.len() > limit;
    rows.truncate(limit);
    let end = if more {
        rows.last().map(|row| row.0).unwrap_or(sequence)
    } else {
        newest
    };
    let mut grouped: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (_, id, operation) in rows {
        grouped
            .entry(id)
            .and_modify(|entry| entry.1 = operation.clone())
            .or_insert((operation.clone(), operation));
    }
    let (mut created, mut updated, mut destroyed) = (Vec::new(), Vec::new(), Vec::new());
    for (id, (first, last)) in grouped {
        match (first.as_str(), last.as_str()) {
            ("created", "destroyed") => {}
            ("created", _) => created.push(id),
            (_, "destroyed") => destroyed.push(id),
            _ => updated.push(id),
        }
    }
    tx.commit().await?;
    let mut result = json!({"accountId":user.id.to_string(),"oldState":since,"newState":state(user.sync_id,entity,end),"hasMoreChanges":more,"created":created,"updated":updated,"destroyed":destroyed});
    if entity == "Mailbox" {
        result["updatedProperties"] = Value::Null;
    }
    Ok(result)
}
