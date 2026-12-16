use super::{Context, types::*};
use crate::{core::App, model::User};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

const PROPERTIES: &[&str] = &[
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
];
#[derive(Clone, sqlx::FromRow)]
pub(super) struct Mailbox {
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) parent_id: Option<Uuid>,
    pub(super) role: Option<String>,
    pub(super) sort_order: i32,
    pub(super) subscribed: bool,
    pub(super) total: i64,
    pub(super) unread: i64,
    pub(super) total_threads: i64,
    pub(super) unread_threads: i64,
}
impl Mailbox {
    pub(super) fn value(&self) -> Value {
        json!({"id":self.id.to_string(),"name":if self.parent_id.is_some(){self.name.rsplit('/').next().unwrap_or(&self.name)}else{&self.name},"parentId":self.parent_id.map(|id|id.to_string()),"role":self.role,"sortOrder":self.sort_order,"isSubscribed":self.subscribed,
            "totalEmails":self.total,"unreadEmails":self.unread,"totalThreads":self.total_threads,"unreadThreads":self.unread_threads,
            "myRights":{"mayReadItems":true,"mayAddItems":true,"mayRemoveItems":true,"maySetSeen":true,"maySetKeywords":true,"mayCreateChild":true,"mayRename":self.role.as_deref()!=Some("inbox"),"mayDelete":!crate::mailbox_store::required(self.role.as_deref()),"maySubmit":true,"mayAdmin":false}})
    }
}
pub async fn get(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let properties = properties(args, PROPERTIES)?;
    let mut tx = snapshot(app, user.id).await?;
    let state = current(&mut tx, user.id, "Mailbox").await?;
    let rows = read(&mut tx, user.id).await?;
    let mut list = Vec::new();
    let mut missing = Vec::new();
    if let Some(ids) = args.get("ids").filter(|value| !value.is_null()) {
        let ids = ids.as_array().ok_or_else(|| fail("invalidArguments"))?;
        ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
        let by_id: BTreeMap<_, _> = rows.iter().map(|row| (row.id, row)).collect();
        let mut seen = HashSet::new();
        for id in ids {
            let id = context.resolve(id.as_str().ok_or_else(|| fail("invalidArguments"))?)?;
            if !seen.insert(id.clone()) {
                continue;
            }
            if let Some(row) = uuid(&id).ok().and_then(|id| by_id.get(&id)) {
                list.push(select(&row.value(), &properties));
            } else {
                missing.push(id);
            }
        }
    } else {
        ensure!(rows.len() <= MAX_GET, fail("requestTooLarge"));
        for row in rows {
            list.push(select(&row.value(), &properties));
        }
    }
    tx.commit().await?;
    Ok(
        json!({"accountId":user.id.to_string(),"state":super::types::state(user.sync_id,"Mailbox",state),"list":list,"notFound":missing}),
    )
}

pub(super) async fn read(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner: Uuid,
) -> Result<Vec<Mailbox>> {
    let rows:Vec<Mailbox>=sqlx::query_as("SELECT mb.id,mb.name,mb.role,mb.sort_order,mb.subscribed,(SELECT p.id FROM mailboxes p WHERE p.owner_id=mb.owner_id AND p.name=substring(mb.name from '^(.*)/[^/]*$')) parent_id,count(mm.message_id)::bigint total,count(mm.message_id) FILTER(WHERE NOT mm.flags && $2::text[])::bigint unread,count(DISTINCT m.thread_id)::bigint total_threads,count(DISTINCT m.thread_id) FILTER(WHERE NOT mm.flags && $2::text[])::bigint unread_threads FROM mailboxes mb LEFT JOIN mailbox_messages mm ON mm.mailbox_id=mb.id LEFT JOIN messages m ON m.id=mm.message_id WHERE mb.owner_id=$1 GROUP BY mb.id ORDER BY mb.sort_order,mb.name LIMIT 1001").bind(owner).bind(vec!["\\Seen".to_string(),"\\Draft".to_string()]).fetch_all(&mut **tx).await?;
    ensure!(rows.len() <= 1000, fail("requestTooLarge"));
    Ok(rows)
}
