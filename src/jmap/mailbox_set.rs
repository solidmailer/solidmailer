use super::{Context, mailboxes, mutation, types::*};
use crate::{
    config,
    core::{self, App},
    model::User,
};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

#[derive(Clone, PartialEq)]
struct Node {
    name: String,
    parent: Option<Uuid>,
    role: Option<String>,
    order: i32,
    subscribed: bool,
}
type Graph = BTreeMap<Uuid, Node>;
#[derive(Clone)]
enum Operation {
    Create(String, Uuid, Node),
    Update(String, Uuid, Node),
    Destroy(String, Uuid),
}
impl Operation {
    fn id(&self) -> Uuid {
        match self {
            Self::Create(_, id, _) | Self::Update(_, id, _) | Self::Destroy(_, id) => *id,
        }
    }
    fn apply(&self, graph: &mut Graph) -> Result<()> {
        match self {
            Self::Create(_, id, node) => {
                ensure!(!graph.contains_key(id), fail("alreadyExists"));
                graph.insert(*id, node.clone());
            }
            Self::Update(_, id, node) => {
                ensure!(graph.contains_key(id), fail("notFound"));
                graph.insert(*id, node.clone());
            }
            Self::Destroy(_, id) => {
                ensure!(graph.contains_key(id), fail("notFound"));
                ensure!(
                    !graph.values().any(|node| node.parent == Some(*id)),
                    fail("mailboxHasChild")
                );
                graph.remove(id);
            }
        }
        Ok(())
    }
    fn reject(&self, response: &mut mutation::Response, failure: anyhow::Error) {
        match self {
            Self::Create(key, _, _) => {
                response.not_created.insert(key.clone(), error(failure));
            }
            Self::Update(key, _, _) => {
                response.not_updated.insert(key.clone(), error(failure));
            }
            Self::Destroy(key, _) => {
                response.not_destroyed.insert(key.clone(), error(failure));
            }
        }
    }
}
fn resolve(value: &str, context: &Context, new: &BTreeMap<String, Uuid>) -> Result<Uuid> {
    if let Some(id) = value.strip_prefix('#').and_then(|key| new.get(key)) {
        return Ok(*id);
    }
    uuid(&context.resolve(value)?)
}
fn parse(
    value: &Value,
    old: Option<&Value>,
    context: &Context,
    new: &BTreeMap<String, Uuid>,
) -> Result<Node> {
    const WRITABLE: &[&str] = &["name", "parentId", "role", "sortOrder", "isSubscribed"];
    let map = object(value)?;
    let invalid = map
        .iter()
        .filter(|(key, value)| {
            !WRITABLE.contains(&key.as_str()) && old.and_then(|old| old.get(key)) != Some(*value)
        })
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    ensure!(invalid.is_empty(), mutation::invalid_names(invalid));
    let name = value
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| super::types::invalid(&["name"]))?;
    ensure!(
        !name.is_empty()
            && name.len() <= 255
            && !name.contains('/')
            && !name.chars().any(char::is_control)
            && name != "."
            && name != ".."
            && name.nfc().eq(name.chars()),
        super::types::invalid(&["name"])
    );
    let parent = match value.get("parentId") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => {
            Some(resolve(value, context, new).map_err(|_| super::types::invalid(&["parentId"]))?)
        }
        _ => return Err(super::types::invalid(&["parentId"])),
    };
    let role = match value.get("role") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => {
            ensure!(
                [
                    "all",
                    "archive",
                    "drafts",
                    "flagged",
                    "important",
                    "inbox",
                    "junk",
                    "sent",
                    "subscribed",
                    "trash"
                ]
                .contains(&value.as_str()),
                super::types::invalid(&["role"])
            );
            Some(value.clone())
        }
        _ => return Err(super::types::invalid(&["role"])),
    };
    let order = number(value, "sortOrder", 0).map_err(|_| super::types::invalid(&["sortOrder"]))?;
    ensure!(
        order <= i32::MAX as u64,
        super::types::invalid(&["sortOrder"])
    );
    let subscribed = boolean(value, "isSubscribed", true)
        .map_err(|_| super::types::invalid(&["isSubscribed"]))?;
    if let Some(old) = old.filter(|old| old["role"] == "inbox") {
        ensure!(
            old["name"] == name && parent.is_none() && role.as_deref() == Some("inbox"),
            fail("forbidden")
        );
    }
    Ok(Node {
        name: name.to_string(),
        parent,
        role,
        order: order as i32,
        subscribed,
    })
}
fn paths(graph: &Graph, required: &HashSet<&str>) -> Result<BTreeMap<Uuid, String>> {
    ensure!(graph.len() <= 1000, fail("overQuota"));
    fn path(
        id: Uuid,
        graph: &Graph,
        cache: &mut BTreeMap<Uuid, String>,
        stack: &mut HashSet<Uuid>,
    ) -> Result<String> {
        if let Some(path) = cache.get(&id) {
            return Ok(path.clone());
        }
        ensure!(stack.len() < 32 && stack.insert(id), invalid(&["parentId"]));
        let node = graph.get(&id).ok_or_else(|| invalid(&["parentId"]))?;
        let full = if let Some(parent) = node.parent {
            format!("{}/{}", path(parent, graph, cache, stack)?, node.name)
        } else {
            node.name.clone()
        };
        let full = config::mailbox_path(&full).map_err(|_| invalid(&["name"]))?;
        stack.remove(&id);
        cache.insert(id, full.clone());
        Ok(full)
    }
    let mut cache = BTreeMap::new();
    let mut names = HashSet::new();
    let mut roles = HashSet::new();
    for (id, node) in graph {
        ensure!(
            names.insert(path(*id, graph, &mut cache, &mut HashSet::new())?),
            invalid(&["name"])
        );
        if let Some(role) = &node.role {
            ensure!(roles.insert(role.as_str()), invalid(&["role"]));
        }
    }
    ensure!(required.is_subset(&roles), fail("forbidden"));
    Ok(cache)
}
fn node(row: &mailboxes::Mailbox) -> Node {
    Node {
        name: if row.parent_id.is_some() {
            row.name.rsplit('/').next().unwrap_or(&row.name).to_string()
        } else {
            row.name.clone()
        },
        parent: row.parent_id,
        role: row.role.clone(),
        order: row.sort_order,
        subscribed: row.subscribed,
    }
}
pub async fn set(app: &App, user: &User, args: &Value, context: &mut Context) -> Result<Value> {
    account(args, user.id)?;
    let request = mutation::Request::new(args, context)?;
    let remove_emails = boolean(args, "onDestroyRemoveEmails", false)?;
    let new = request
        .create
        .into_iter()
        .flatten()
        .map(|(key, _)| (key.clone(), Uuid::new_v4()))
        .collect::<BTreeMap<_, _>>();
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    let old_state = mutation::check_state(&mut tx, user, "Mailbox", args).await?;
    let rows = mailboxes::read(&mut tx, user.id).await?;
    let by_id = rows
        .iter()
        .map(|row| (row.id, row))
        .collect::<BTreeMap<_, _>>();
    let original = rows
        .iter()
        .map(|row| (row.id, node(row)))
        .collect::<Graph>();
    let mut response = mutation::Response::default();
    let destroyed = request
        .destroy
        .iter()
        .filter_map(|key| resolve(key, context, &new).ok())
        .collect::<HashSet<_>>();
    let mut operations = Vec::new();
    for (key, value) in request.create.into_iter().flatten() {
        match parse(value, None, context, &new) {
            Ok(node) => operations.push(Operation::Create(key.clone(), new[key], node)),
            Err(failure) => {
                response.not_created.insert(key.clone(), error(failure));
            }
        }
    }
    let mut updated = HashSet::new();
    for (key, changes) in request.update.into_iter().flatten() {
        let result = (|| -> Result<Operation> {
            let id = resolve(key, context, &new).map_err(|_| fail("notFound"))?;
            ensure!(!destroyed.contains(&id), fail("willDestroy"));
            ensure!(updated.insert(id), fail("invalidArguments"));
            let old=by_id.get(&id).map(|row|row.value()).or_else(||operations.iter().find_map(|operation|match operation{Operation::Create(_,created,node) if *created==id=>Some(json!({"id":id,"name":node.name,"parentId":node.parent,"role":node.role,"sortOrder":node.order,"isSubscribed":node.subscribed})),_=>None})).ok_or_else(||fail("notFound"))?;
            let value = patch(&old, changes)?;
            Ok(Operation::Update(
                key.clone(),
                id,
                parse(&value, Some(&old), context, &new)?,
            ))
        })();
        match result {
            Ok(operation) => operations.push(operation),
            Err(failure) => {
                response.not_updated.insert(key.clone(), error(failure));
            }
        }
    }
    let mut destroys = Vec::new();
    let mut seen = HashSet::new();
    for key in &request.destroy {
        let result = (|| -> Result<Operation> {
            let id = resolve(key, context, &new).map_err(|_| fail("notFound"))?;
            ensure!(seen.insert(id), fail("invalidArguments"));
            if let Some(row) = by_id.get(&id) {
                ensure!(
                    !crate::mailbox_store::required(row.role.as_deref()),
                    fail("forbidden")
                );
                ensure!(remove_emails || row.total == 0, fail("mailboxHasEmail"));
                ensure!(row.total <= 100000, fail("requestTooLarge"));
            } else {
                ensure!(operations.iter().any(|operation|matches!(operation,Operation::Create(_,created,_) if *created==id)),fail("notFound"));
            }
            Ok(Operation::Destroy(key.clone(), id))
        })();
        match result {
            Ok(operation) => destroys.push(operation),
            Err(failure) => {
                response.not_destroyed.insert(key.clone(), error(failure));
            }
        }
    }
    destroys.sort_by_key(|operation| {
        std::cmp::Reverse(
            by_id
                .get(&operation.id())
                .map_or(0, |row| row.name.matches('/').count()),
        )
    });
    operations.extend(destroys);
    // Validate the final graph first so atomic name and role transfers
    // can succeed. Accounts already missing a role may still repair it.
    let required = original
        .values()
        .filter_map(|row| row.role.as_deref())
        .filter(|role| crate::mailbox_store::required(Some(role)))
        .collect::<HashSet<_>>();
    let mut draft = original.clone();
    for operation in &operations {
        match operation {
            Operation::Create(_, id, node) | Operation::Update(_, id, node) => {
                draft.insert(*id, node.clone());
            }
            Operation::Destroy(_, id) => {
                draft.remove(id);
            }
        }
    }
    let (graph, accepted) = if paths(&draft, &required).is_ok() {
        (draft, operations)
    } else {
        let mut graph = original.clone();
        let mut accepted = Vec::new();
        let mut pending = operations
            .into_iter()
            .collect::<std::collections::VecDeque<_>>();
        let mut deferred = 0;
        while let Some(operation) = pending.pop_front() {
            if let Operation::Create(_, _, node) = &operation {
                if node.parent.is_some_and(|parent|!graph.contains_key(&parent)&&pending.iter().any(|candidate|matches!(candidate,Operation::Create(_,id,_) if *id==parent)))&&deferred<=pending.len(){pending.push_back(operation);deferred+=1;continue;}
            }
            deferred = 0;
            let mut candidate = graph.clone();
            match operation
                .apply(&mut candidate)
                .and_then(|_| paths(&candidate, &required))
            {
                Ok(_) => {
                    graph = candidate;
                    accepted.push(operation);
                }
                Err(failure) => operation.reject(&mut response, failure),
            }
        }
        (graph, accepted)
    };
    let full_paths = paths(&graph, &required)?;
    sqlx::query("SET CONSTRAINTS mailboxes_owner_name,mailboxes_owner_role DEFERRED")
        .execute(&mut *tx)
        .await?;
    for (id, old) in &by_id {
        if !graph.contains_key(id) {
            let ids: Vec<Uuid> = sqlx::query_scalar(
                "SELECT message_id FROM mailbox_messages WHERE mailbox_id=$1 LIMIT 100001",
            )
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
            core::unlink_tx(&mut tx, user.id, *id, &ids).await?;
            sqlx::query("DELETE FROM mailboxes WHERE id=$1 AND owner_id=$2")
                .bind(id)
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
            core::change(
                &mut tx,
                user.id,
                "Mailbox",
                &old.id.to_string(),
                "destroyed",
            )
            .await?;
        }
    }
    let mut changed = Vec::new();
    let mut notifications = Vec::new();
    for (id, node) in &graph {
        if let Some(old) = by_id.get(id) {
            if original.get(id) == Some(node) && old.name == full_paths[id] {
                continue;
            }
            notifications.push((*id, "updated"));
        } else {
            notifications.push((*id, "created"));
        }
        changed.push(json!({"id":id,"name":full_paths[id],"role":node.role,"sort_order":node.order,"subscribed":node.subscribed}));
    }
    if !changed.is_empty() {
        let expected = changed.len() as u64;
        // Statement triggers must see the final graph. Updating paths one at a
        // time exposes duplicate parents during swaps or missing parents during
        // a move under a newly created folder, despite deferred constraints.
        // MERGE evaluates insertion defaults only for new folders; an UPDATE
        // must not consume the finite 32-bit IMAP UIDVALIDITY allocator.
        let written = sqlx::query("MERGE INTO mailboxes existing USING (SELECT * FROM jsonb_to_recordset($2::jsonb) n(id uuid,name text,role text,sort_order integer,subscribed boolean)) n ON existing.id=n.id WHEN MATCHED AND existing.owner_id=$1 THEN UPDATE SET name=n.name,role=n.role,sort_order=n.sort_order,subscribed=n.subscribed WHEN NOT MATCHED THEN INSERT(id,owner_id,name,role,sort_order,subscribed) VALUES(n.id,$1,n.name,n.role,n.sort_order,n.subscribed)")
            .bind(user.id).bind(Value::Array(changed)).execute(&mut *tx).await?.rows_affected();
        ensure!(written == expected, crate::core::CoreError::Conflict);
    }
    for (id, operation) in notifications {
        core::change(&mut tx, user.id, "Mailbox", &id.to_string(), operation).await?;
    }
    // A created object may also be destroyed in this call; retain its tombstone.
    for operation in &accepted {
        if let Operation::Create(_, id, _) = operation {
            if !graph.contains_key(id) {
                core::change(&mut tx, user.id, "Mailbox", &id.to_string(), "created").await?;
                core::change(&mut tx, user.id, "Mailbox", &id.to_string(), "destroyed").await?;
            }
        }
    }
    sqlx::query("SET CONSTRAINTS mailboxes_owner_name,mailboxes_owner_role IMMEDIATE")
        .execute(&mut *tx)
        .await?;
    let new_state = current(&mut tx, user.id, "Mailbox").await?;
    tx.commit().await?;
    for operation in accepted {
        match operation {
            Operation::Create(key, id, _) => {
                mutation::remember(context, &key, id);
                response.created.insert(key, json!({"id":id.to_string()}));
            }
            Operation::Update(_, id, _) => {
                response.updated.insert(id.to_string(), Value::Null);
            }
            Operation::Destroy(_, id) => response.destroyed.push(id.to_string()),
        }
    }
    if new_state != old_state {
        app.notify(user.id, new_state, "Mailbox");
    }
    Ok(response.finish(user, "Mailbox", old_state, new_state))
}
