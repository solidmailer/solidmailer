use super::{Context, query, types::*};
use crate::{core::App, model::User};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;
type Sql = QueryBuilder<Postgres>;
fn filter(
    sql: &mut Sql,
    value: &Value,
    context: &Context,
    depth: usize,
    nodes: &mut usize,
) -> Result<()> {
    *nodes += 1;
    ensure!(depth <= 16 && *nodes <= 128, fail("unsupportedFilter"));
    if value.is_null() {
        sql.push("TRUE");
        return Ok(());
    }
    let map = object(value)?;
    if map.contains_key("operator") {
        ensure!(map.len() == 2, fail("invalidArguments"));
        let operator = string(value, "operator")?;
        ensure!(
            matches!(operator, "AND" | "OR" | "NOT"),
            fail("invalidArguments")
        );
        let children = value
            .get("conditions")
            .and_then(Value::as_array)
            .ok_or_else(|| fail("invalidArguments"))?;
        ensure!(children.len() <= 128, fail("unsupportedFilter"));
        if operator == "NOT" {
            sql.push("NOT ");
        }
        sql.push("(");
        if children.is_empty() {
            sql.push(if operator == "AND" { "TRUE" } else { "FALSE" });
        }
        for (index, child) in children.iter().enumerate() {
            if index > 0 {
                sql.push(if operator == "AND" { " AND " } else { " OR " });
            }
            filter(sql, child, context, depth + 1, nodes)?;
        }
        sql.push(")");
        return Ok(());
    }
    sql.push("(TRUE");
    for (name, value) in map {
        sql.push(" AND ");
        match name.as_str() {
            "identityIds" | "emailIds" | "threadIds" => {
                let values = value.as_array().ok_or_else(|| fail("invalidArguments"))?;
                ensure!(values.len() <= MAX_GET, fail("unsupportedFilter"));
                let ids = values
                    .iter()
                    .map(|value| {
                        context.resolve(value.as_str().ok_or_else(|| fail("invalidArguments"))?)
                    })
                    .collect::<Result<Vec<_>>>()?;
                sql.push(match name.as_str(){"identityIds"=>"('i_'||encode(sha256(convert_to('solidmailer.identity.v1:'||s.owner_id::text||':'||s.identity_address,'UTF8')),'hex'))", "emailIds"=>"s.email_id::text",_=>"s.thread_id::text"}).push("=ANY(").push_bind(ids).push(")");
            }
            "undoStatus" => {
                let status = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
                ensure!(
                    matches!(status, "pending" | "final" | "canceled"),
                    fail("invalidArguments")
                );
                sql.push("s.undo_status=").push_bind(status.to_string());
            }
            "before" | "after" => {
                let text = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
                ensure!(
                    text.len() <= 64 && text.ends_with('Z'),
                    fail("invalidArguments")
                );
                let date = DateTime::parse_from_rfc3339(text)
                    .map_err(|_| fail("invalidArguments"))?
                    .with_timezone(&Utc);
                sql.push(if name == "before" {
                    "s.send_at<"
                } else {
                    "s.send_at>="
                })
                .push_bind(date);
            }
            _ => return Err(fail("unsupportedFilter")),
        }
    }
    sql.push(")");
    Ok(())
}
fn ranked(owner: Uuid, args: &Value, context: &Context) -> Result<Sql> {
    let mut sql = Sql::new("WITH ranked AS(SELECT s.id,row_number() OVER(ORDER BY ");
    let default = json!([{"property":"sendAt","isAscending":false}]);
    let sorts = args
        .get("sort")
        .filter(|value| !value.is_null())
        .unwrap_or(&default)
        .as_array()
        .ok_or_else(|| fail("invalidArguments"))?;
    ensure!(sorts.len() <= 8, fail("unsupportedSort"));
    for sort in sorts {
        ensure!(
            sort.get("collation").is_none_or(Value::is_null),
            fail("unsupportedSort")
        );
        sql.push(match string(sort, "property")? {
            "emailId" => "s.email_id",
            "threadId" => "s.thread_id",
            "sentAt" | "sendAt" => "s.send_at",
            _ => return Err(fail("unsupportedSort")),
        });
        sql.push(if boolean(sort, "isAscending", true)? {
            " ASC,"
        } else {
            " DESC,"
        });
    }
    sql.push("s.id ASC)-1 pos FROM submissions s WHERE s.owner_id=")
        .push_bind(owner)
        .push(" AND ");
    filter(
        &mut sql,
        args.get("filter").unwrap_or(&Value::Null),
        context,
        0,
        &mut 0,
    )?;
    sql.push(") ");
    Ok(sql)
}
pub async fn query(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let requested = number(args, "limit", MAX_GET as u64)?;
    let limit = requested.min(MAX_GET as u64);
    let mut tx = snapshot(app, user.id).await?;
    let newest = current(&mut tx, user.id, "EmailSubmission").await?;
    let mut count = ranked(user.id, args, context)?;
    count.push("SELECT count(*)::bigint FROM ranked");
    let total: i64 = count.build_query_scalar().fetch_one(&mut *tx).await?;
    let position = if let Some(anchor) = args.get("anchor").filter(|value| !value.is_null()) {
        let id = uuid(&context.resolve(anchor.as_str().ok_or_else(|| fail("invalidArguments"))?)?)
            .map_err(|_| fail("anchorNotFound"))?;
        let mut sql = ranked(user.id, args, context)?;
        sql.push("SELECT pos FROM ranked WHERE id=").push_bind(id);
        let found: Option<i64> = sql.build_query_scalar().fetch_optional(&mut *tx).await?;
        found
            .ok_or_else(|| fail("anchorNotFound"))?
            .saturating_add(query::integer(args, "anchorOffset", 0)?)
            .max(0)
    } else {
        let position = query::integer(args, "position", 0)?;
        if position < 0 {
            total.saturating_add(position).max(0)
        } else {
            position
        }
    };
    let mut sql = ranked(user.id, args, context)?;
    sql.push("SELECT id FROM ranked WHERE pos>=")
        .push_bind(position)
        .push(" ORDER BY pos LIMIT ")
        .push_bind(limit as i64);
    let ids: Vec<Uuid> = sql.build_query_scalar().fetch_all(&mut *tx).await?;
    tx.commit().await?;
    let mut result = json!({"accountId":user.id,"queryState":state(user.sync_id,"EmailSubmissionQuery",newest),"canCalculateChanges":false,"position":position,"ids":ids});
    if boolean(args, "calculateTotal", false)? {
        result["total"] = total.into();
    }
    if requested > limit || args.get("limit").is_none_or(Value::is_null) {
        result["limit"] = limit.into();
    }
    Ok(result)
}
