use super::{Context, query, types::*};
use crate::{core::App, dav::collation::Collation, model::User};
use anyhow::{Result, ensure};
use serde_json::Value;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, HashSet},
};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct Mailbox {
    id: Uuid,
    name: String,
    parent_id: Option<Uuid>,
    role: Option<String>,
    sort_order: i32,
    subscribed: bool,
}
impl Mailbox {
    fn name(&self) -> &str {
        if self.parent_id.is_some() {
            self.name.rsplit('/').next().unwrap_or(&self.name)
        } else {
            &self.name
        }
    }
}
enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Vec<Filter>),
    Parent(Option<String>),
    Name(Vec<String>),
    Role(Option<String>),
    HasRole(bool),
    Subscribed(bool),
}
impl Filter {
    fn parse(value: &Value, context: &Context, depth: usize, nodes: &mut usize) -> Result<Self> {
        *nodes += 1;
        ensure!(depth <= 16 && *nodes <= 128, fail("unsupportedFilter"));
        if value.is_null() {
            return Ok(Self::And(Vec::new()));
        }
        let map = object(value)?;
        if map.contains_key("operator") {
            ensure!(map.len() == 2, fail("invalidArguments"));
            let children = value
                .get("conditions")
                .and_then(Value::as_array)
                .ok_or_else(|| fail("invalidArguments"))?;
            ensure!(children.len() <= 128, fail("unsupportedFilter"));
            let children = children
                .iter()
                .map(|value| Self::parse(value, context, depth + 1, nodes))
                .collect::<Result<Vec<_>>>()?;
            return Ok(match string(value, "operator")? {
                "AND" => Self::And(children),
                "OR" => Self::Or(children),
                "NOT" => Self::Not(children),
                _ => return Err(fail("invalidArguments")),
            });
        }
        let mut conditions = Vec::new();
        for (name, value) in map {
            conditions.push(match name.as_str() {
                "parentId" => Self::Parent(if value.is_null() {
                    None
                } else {
                    Some(context.resolve(value.as_str().ok_or_else(|| fail("invalidArguments"))?)?)
                }),
                "name" => Self::Name(query::tokens(
                    value.as_str().ok_or_else(|| fail("invalidArguments"))?,
                )?),
                "role" => Self::Role(if value.is_null() {
                    None
                } else {
                    Some(
                        value
                            .as_str()
                            .ok_or_else(|| fail("invalidArguments"))?
                            .to_string(),
                    )
                }),
                "hasAnyRole" => {
                    Self::HasRole(value.as_bool().ok_or_else(|| fail("invalidArguments"))?)
                }
                "isSubscribed" => {
                    Self::Subscribed(value.as_bool().ok_or_else(|| fail("invalidArguments"))?)
                }
                _ => return Err(fail("unsupportedFilter")),
            });
        }
        Ok(Self::And(conditions))
    }
    fn matches(&self, mailbox: &Mailbox) -> bool {
        match self {
            Self::And(children) => children.iter().all(|child| child.matches(mailbox)),
            Self::Or(children) => children.iter().any(|child| child.matches(mailbox)),
            Self::Not(children) => !children.iter().any(|child| child.matches(mailbox)),
            Self::Parent(id) => mailbox.parent_id.map(|id| id.to_string()) == *id,
            Self::Name(tokens) => {
                let name = crate::mail::search_normalize(mailbox.name());
                tokens.iter().all(|token| name.contains(token))
            }
            Self::Role(role) => mailbox.role == *role,
            Self::HasRole(value) => mailbox.role.is_some() == *value,
            Self::Subscribed(value) => mailbox.subscribed == *value,
        }
    }
}
enum Sort {
    Name(Collation, bool),
    Order(bool),
}
pub async fn query(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let filter = Filter::parse(
        args.get("filter").unwrap_or(&Value::Null),
        context,
        0,
        &mut 0,
    )?;
    let sort_tree = boolean(args, "sortAsTree", false)?;
    let filter_tree = boolean(args, "filterAsTree", false)?;
    let default = serde_json::json!([{"property":"name"}]);
    let sorts = args
        .get("sort")
        .filter(|value| !value.is_null())
        .unwrap_or(&default)
        .as_array()
        .ok_or_else(|| fail("invalidArguments"))?;
    ensure!(sorts.len() <= 8, fail("unsupportedSort"));
    let sorts = sorts
        .iter()
        .map(|sort| -> Result<Sort> {
            let ascending = boolean(sort, "isAscending", true)?;
            Ok(match string(sort, "property")? {
                "name" => Sort::Name(
                    Collation::parse(match sort.get("collation") {
                        None | Some(Value::Null) => "i;unicode-casemap",
                        Some(Value::String(value)) => value,
                        _ => return Err(fail("invalidArguments")),
                    })
                    .map_err(|_| fail("unsupportedSort"))?,
                    ascending,
                ),
                "sortOrder" => {
                    ensure!(
                        sort.get("collation").is_none_or(Value::is_null),
                        fail("unsupportedSort")
                    );
                    Sort::Order(ascending)
                }
                _ => return Err(fail("unsupportedSort")),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut tx = snapshot(app, user.id).await?;
    let newest = current(&mut tx, user.id, "Mailbox").await?;
    let rows:Vec<Mailbox>=sqlx::query_as("SELECT mb.id,mb.name,mb.role,mb.sort_order,mb.subscribed,(SELECT p.id FROM mailboxes p WHERE p.owner_id=mb.owner_id AND p.name=substring(mb.name from '^(.*)/[^/]*$')) parent_id FROM mailboxes mb WHERE mb.owner_id=$1 LIMIT 1001").bind(user.id).fetch_all(&mut *tx).await?;
    ensure!(rows.len() <= 1000, fail("requestTooLarge"));
    tx.commit().await?;
    let map = rows
        .iter()
        .map(|row| (row.id, row))
        .collect::<BTreeMap<_, _>>();
    let compare = |a: &&Mailbox, b: &&Mailbox| {
        for sort in &sorts {
            let (order, ascending) = match sort {
                Sort::Name(collation, ascending) => (
                    collation
                        .prepare(a.name())
                        .cmp(&collation.prepare(b.name())),
                    ascending,
                ),
                Sort::Order(ascending) => (a.sort_order.cmp(&b.sort_order), ascending),
            };
            if order != Ordering::Equal {
                return if *ascending { order } else { order.reverse() };
            }
        }
        a.id.cmp(&b.id)
    };
    let mut sorted = rows.iter().collect::<Vec<_>>();
    sorted.sort_by(compare);
    let sorted = if sort_tree {
        let mut children = BTreeMap::<Option<Uuid>, Vec<&Mailbox>>::new();
        for row in sorted {
            children.entry(row.parent_id).or_default().push(row);
        }
        fn walk<'a>(
            parent: Option<Uuid>,
            children: &BTreeMap<Option<Uuid>, Vec<&'a Mailbox>>,
            output: &mut Vec<&'a Mailbox>,
            seen: &mut HashSet<Uuid>,
        ) {
            if let Some(rows) = children.get(&parent) {
                for row in rows {
                    if seen.insert(row.id) {
                        output.push(*row);
                        walk(Some(row.id), children, output, seen);
                    }
                }
            }
        }
        let mut output = Vec::new();
        walk(None, &children, &mut output, &mut HashSet::new());
        output
    } else {
        sorted
    };
    let ids = sorted
        .into_iter()
        .filter(|row| {
            if !filter.matches(row) {
                return false;
            }
            if filter_tree {
                let mut parent = row.parent_id;
                let mut seen = HashSet::new();
                while let Some(id) = parent {
                    if !seen.insert(id) {
                        return false;
                    }
                    let Some(row) = map.get(&id) else {
                        return false;
                    };
                    if !filter.matches(row) {
                        return false;
                    }
                    parent = row.parent_id;
                }
            }
            true
        })
        .map(|row| row.id)
        .collect::<Vec<_>>();
    query::page(user.id, "MailboxQuery", newest, args, context, &ids)
}
