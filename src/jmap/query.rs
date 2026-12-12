use super::{Context, emails, types::*};
use crate::{core::App, model::User};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use sqlx::{Postgres, QueryBuilder};
use uuid::Uuid;

type Sql = QueryBuilder<Postgres>;
pub const SORTS: &[&str] = &[
    "receivedAt",
    "size",
    "from",
    "to",
    "subject",
    "sentAt",
    "hasKeyword",
    "allInThreadHaveKeyword",
    "someInThreadHaveKeyword",
];

pub fn integer(args: &Value, name: &str, default: i64) -> Result<i64> {
    let value = match args.get(name) {
        None | Some(Value::Null) => default,
        Some(value) => value.as_i64().ok_or_else(|| fail("invalidArguments"))?,
    };
    ensure!(
        value.unsigned_abs() <= 9_007_199_254_740_991,
        fail("invalidArguments")
    );
    Ok(value)
}
pub fn tokens(text: &str) -> Result<Vec<String>> {
    ensure!(text.len() <= 4096, fail("unsupportedFilter"));
    let mut tokens = Vec::new();
    let mut token = String::new();
    let mut quote = None;
    let mut escaped = false;
    for character in text.chars() {
        if escaped {
            token.push(character);
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if Some(character) == quote {
            quote = None;
        } else if quote.is_none() && matches!(character, '\'' | '"') {
            quote = Some(character);
        } else if quote.is_none() && character.is_whitespace() {
            if !token.is_empty() {
                tokens.push(crate::mail::search_normalize(&token));
                token.clear();
            }
        } else {
            token.push(character);
        }
    }
    ensure!(!escaped && quote.is_none(), fail("invalidArguments"));
    if !token.is_empty() {
        tokens.push(crate::mail::search_normalize(&token));
    }
    ensure!(tokens.len() <= 64, fail("unsupportedFilter"));
    Ok(tokens)
}
fn keyword(value: &Value) -> Result<String> {
    let value = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
    emails::flags(&json!({value:true}))
        .map_err(|_| fail("invalidArguments"))?
        .pop()
        .ok_or_else(|| fail("invalidArguments"))
}
fn keyword_sql(sql: &mut Sql, property: &str, flag: String) {
    match property {
        "hasKeyword" | "notKeyword" => {
            if property == "notKeyword" {
                sql.push("NOT ");
            }
            sql.push("EXISTS(SELECT 1 FROM mailbox_messages kw WHERE kw.message_id=m.id AND ")
                .push_bind(flag)
                .push("=ANY(kw.flags))");
        }
        "allInThreadHaveKeyword" => {
            sql.push("NOT EXISTS(SELECT 1 FROM messages kt WHERE kt.owner_id=m.owner_id AND kt.thread_id=m.thread_id AND NOT EXISTS(SELECT 1 FROM mailbox_messages kw WHERE kw.message_id=kt.id AND ").push_bind(flag).push("=ANY(kw.flags)))");
        }
        "someInThreadHaveKeyword" | "noneInThreadHaveKeyword" => {
            if property == "noneInThreadHaveKeyword" {
                sql.push("NOT ");
            }
            sql.push("EXISTS(SELECT 1 FROM messages kt WHERE kt.owner_id=m.owner_id AND kt.thread_id=m.thread_id AND EXISTS(SELECT 1 FROM mailbox_messages kw WHERE kw.message_id=kt.id AND ").push_bind(flag).push("=ANY(kw.flags)))");
        }
        _ => unreachable!(),
    }
}
fn text_sql(sql: &mut Sql, expression: &str, text: &str) -> Result<()> {
    sql.push("(TRUE");
    for token in tokens(text)? {
        sql.push(" AND position(")
            .push_bind(token)
            .push(" in ")
            .push(expression)
            .push(")>0");
    }
    sql.push(")");
    Ok(())
}
fn date(value: &Value) -> Result<DateTime<Utc>> {
    let text = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
    ensure!(
        text.len() <= 64 && text.ends_with('Z'),
        fail("invalidArguments")
    );
    Ok(DateTime::parse_from_rfc3339(text)
        .map_err(|_| fail("invalidArguments"))?
        .with_timezone(&Utc))
}
pub fn filter(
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
    for (property, value) in map {
        sql.push(" AND ");
        match property.as_str() {
            "inMailbox" => {
                let id =
                    context.resolve(value.as_str().ok_or_else(|| fail("invalidArguments"))?)?;
                sql.push("EXISTS(SELECT 1 FROM mailbox_messages fm WHERE fm.message_id=m.id AND fm.mailbox_id=").push_bind(uuid(&id).unwrap_or_default()).push(")");
            }
            "inMailboxOtherThan" => {
                let values = value.as_array().ok_or_else(|| fail("invalidArguments"))?;
                ensure!(values.len() <= 1000, fail("unsupportedFilter"));
                let ids = values
                    .iter()
                    .map(|value| {
                        let value = context
                            .resolve(value.as_str().ok_or_else(|| fail("invalidArguments"))?)?;
                        Ok(uuid(&value).unwrap_or_default())
                    })
                    .collect::<Result<Vec<Uuid>>>()?;
                sql.push("EXISTS(SELECT 1 FROM mailbox_messages fm WHERE fm.message_id=m.id AND NOT fm.mailbox_id=ANY(").push_bind(ids).push("))");
            }
            "before" | "after" => {
                sql.push("m.received_at ")
                    .push(if property == "before" { "<" } else { ">=" })
                    .push_bind(date(value)?);
            }
            "minSize" | "maxSize" => {
                let number = value
                    .as_u64()
                    .filter(|value| *value <= 9_007_199_254_740_991)
                    .ok_or_else(|| fail("invalidArguments"))?;
                sql.push("m.size ")
                    .push(if property == "minSize" { ">=" } else { "<" })
                    .push_bind(number as i64);
            }
            "hasAttachment" => {
                sql.push("bm.has_attachment=")
                    .push_bind(value.as_bool().ok_or_else(|| fail("invalidArguments"))?);
            }
            "hasKeyword"
            | "notKeyword"
            | "allInThreadHaveKeyword"
            | "someInThreadHaveKeyword"
            | "noneInThreadHaveKeyword" => keyword_sql(sql, property, keyword(value)?),
            "text" | "subject" | "from" | "to" | "cc" | "bcc" | "body" => {
                let expression = match property.as_str() {
                    "text" => "bm.search_text",
                    "subject" => "(bm.search_fields->>'subject')",
                    "from" => "(bm.search_fields->>'from')",
                    "to" => "(bm.search_fields->>'to')",
                    "cc" => "(bm.search_fields->>'cc')",
                    "bcc" => "(bm.search_fields->>'bcc')",
                    _ => "(bm.search_fields->>'body')",
                };
                text_sql(
                    sql,
                    expression,
                    value.as_str().ok_or_else(|| fail("invalidArguments"))?,
                )?;
            }
            "header" => {
                let values = value.as_array().ok_or_else(|| fail("invalidArguments"))?;
                ensure!((1..=2).contains(&values.len()), fail("invalidArguments"));
                let name = values[0].as_str().ok_or_else(|| fail("invalidArguments"))?;
                ensure!(
                    !name.is_empty()
                        && name.len() <= 256
                        && name
                            .bytes()
                            .all(|byte| (33..=126).contains(&byte) && byte != b':'),
                    fail("invalidArguments")
                );
                sql.push("EXISTS(SELECT 1 FROM jsonb_array_elements_text(COALESCE(bm.search_fields->'headers'->").push_bind(name.to_ascii_lowercase()).push(",'[]'::jsonb)) hv(value) WHERE ");
                text_sql(
                    sql,
                    "hv.value",
                    if values.len() == 2 {
                        values[1].as_str().ok_or_else(|| fail("invalidArguments"))?
                    } else {
                        ""
                    },
                )?;
                sql.push(")");
            }
            _ => return Err(fail("unsupportedFilter")),
        }
    }
    sql.push(")");
    Ok(())
}
fn sort(sql: &mut Sql, args: &Value) -> Result<()> {
    let default = json!([{"property":"receivedAt","isAscending":false}]);
    let values = args
        .get("sort")
        .filter(|value| !value.is_null())
        .unwrap_or(&default)
        .as_array()
        .ok_or_else(|| fail("invalidArguments"))?;
    ensure!(values.len() <= 8, fail("unsupportedSort"));
    for value in values {
        let property = string(value, "property")?;
        ensure!(SORTS.contains(&property), fail("unsupportedSort"));
        let ascending = boolean(value, "isAscending", true)?;
        let collation = match value.get("collation") {
            None | Some(Value::Null) => "i;unicode-casemap",
            Some(Value::String(value)) => value.as_str(),
            _ => return Err(fail("invalidArguments")),
        };
        if matches!(property, "subject" | "from" | "to") {
            match collation {
                "i;unicode-casemap" => {
                    sql.push(match property {
                        "subject" => "bm.sort_subject",
                        "from" => "bm.sort_from",
                        _ => "bm.sort_to",
                    });
                }
                "i;ascii-casemap" | "i;octet" => {
                    sql.push("convert_to(");
                    if collation == "i;ascii-casemap" {
                        sql.push("translate(");
                    }
                    sql.push("COALESCE(bm.search_fields->>")
                        .push_bind(
                            match property {
                                "subject" => "sortSubject",
                                "from" => "sortFrom",
                                _ => "sortTo",
                            }
                            .to_string(),
                        )
                        .push(",'')");
                    if collation == "i;ascii-casemap" {
                        sql.push(",'abcdefghijklmnopqrstuvwxyz','ABCDEFGHIJKLMNOPQRSTUVWXYZ')");
                    }
                    sql.push(",'UTF8')");
                }
                _ => return Err(fail("unsupportedSort")),
            }
        } else {
            ensure!(
                !value.get("collation").is_some_and(|value| !value.is_null()),
                fail("unsupportedSort")
            );
            match property {
                "receivedAt" => {
                    sql.push("m.received_at");
                }
                "sentAt" => {
                    sql.push("COALESCE(bm.sent_at,'-infinity'::timestamptz)");
                }
                "size" => {
                    sql.push("m.size");
                }
                _ => keyword_sql(
                    sql,
                    property,
                    keyword(
                        value
                            .get("keyword")
                            .ok_or_else(|| fail("invalidArguments"))?,
                    )?,
                ),
            }
        }
        sql.push(if ascending { " ASC," } else { " DESC," });
    }
    sql.push("m.id ASC");
    Ok(())
}
fn ranked(owner: Uuid, args: &Value, context: &Context) -> Result<Sql> {
    let mut sql = Sql::new("WITH filtered AS(SELECT m.id,m.thread_id,row_number() OVER(ORDER BY ");
    sort(&mut sql, args)?;
    sql.push(
        ") ord FROM messages m JOIN blob_mail_index bm ON bm.blob_id=m.blob_id WHERE m.owner_id=",
    )
    .push_bind(owner)
    .push(" AND ");
    filter(
        &mut sql,
        args.get("filter").unwrap_or(&Value::Null),
        context,
        0,
        &mut 0,
    )?;
    sql.push("),selected AS(");
    if boolean(args, "collapseThreads", false)? {
        sql.push("SELECT id,ord FROM(SELECT id,ord,row_number() OVER(PARTITION BY thread_id ORDER BY ord) thread_rank FROM filtered) f WHERE thread_rank=1");
    } else {
        sql.push("SELECT id,ord FROM filtered");
    }
    sql.push("),ranked AS(SELECT id,row_number() OVER(ORDER BY ord)-1 pos FROM selected) ");
    Ok(sql)
}
pub async fn query(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let requested = number(args, "limit", MAX_GET as u64)?;
    let limit = requested.min(MAX_GET as u64);
    let calculate = boolean(args, "calculateTotal", false)?;
    let mut count = ranked(user.id, args, context)?;
    count.push("SELECT count(*)::bigint FROM ranked");
    let mut tx = snapshot(app, user.id).await?;
    let total: i64 = count.build_query_scalar().fetch_one(&mut *tx).await?;
    let newest = current(&mut tx, user.id, "Email").await?;
    let position = if let Some(anchor) = args.get("anchor").filter(|value| !value.is_null()) {
        let id = context.resolve(anchor.as_str().ok_or_else(|| fail("invalidArguments"))?)?;
        let id = uuid(&id).map_err(|_| fail("anchorNotFound"))?;
        let mut sql = ranked(user.id, args, context)?;
        sql.push("SELECT pos FROM ranked WHERE id=").push_bind(id);
        let found: Option<i64> = sql.build_query_scalar().fetch_optional(&mut *tx).await?;
        found
            .ok_or_else(|| fail("anchorNotFound"))?
            .saturating_add(integer(args, "anchorOffset", 0)?)
            .max(0)
    } else {
        let position = integer(args, "position", 0)?;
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
    let mut result = json!({"accountId":user.id.to_string(),"queryState":state(user.sync_id,"EmailQuery",newest),"canCalculateChanges":false,"position":position,"ids":ids});
    if calculate {
        result["total"] = total.into();
    }
    if requested > limit || args.get("limit").is_none_or(Value::is_null) {
        result["limit"] = limit.into();
    }
    Ok(result)
}

pub fn page(
    user: &User,
    entity: &str,
    newest: i64,
    args: &Value,
    context: &Context,
    ids: &[Uuid],
) -> Result<Value> {
    let total = ids.len() as i64;
    let position = if let Some(anchor) = args.get("anchor").filter(|value| !value.is_null()) {
        let id = context.resolve(anchor.as_str().ok_or_else(|| fail("invalidArguments"))?)?;
        let id = uuid(&id).map_err(|_| fail("anchorNotFound"))?;
        let position = ids
            .iter()
            .position(|value| *value == id)
            .ok_or_else(|| fail("anchorNotFound"))? as i64;
        position
            .saturating_add(integer(args, "anchorOffset", 0)?)
            .max(0)
    } else {
        let position = integer(args, "position", 0)?;
        if position < 0 {
            total.saturating_add(position).max(0)
        } else {
            position
        }
    };
    let requested = number(args, "limit", MAX_GET as u64)?;
    let limit = requested.min(MAX_GET as u64);
    let page = ids
        .iter()
        .skip(usize::try_from(position).unwrap_or(usize::MAX))
        .take(limit as usize)
        .collect::<Vec<_>>();
    let mut result = json!({"accountId":user.id.to_string(),"queryState":state(user.sync_id,entity,newest),"canCalculateChanges":false,"position":position,"ids":page});
    if boolean(args, "calculateTotal", false)? {
        result["total"] = total.into();
    }
    if requested > limit || args.get("limit").is_none_or(Value::is_null) {
        result["limit"] = limit.into();
    }
    Ok(result)
}
