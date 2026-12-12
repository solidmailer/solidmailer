use super::{Context, types::*};
use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub struct Request<'a> {
    pub create: Option<&'a Map<String, Value>>,
    pub update: Option<&'a Map<String, Value>>,
    pub destroy: Vec<String>,
}
impl<'a> Request<'a> {
    pub fn new(args: &'a Value, context: &Context) -> Result<Self> {
        fn map<'a>(args: &'a Value, name: &str) -> Result<Option<&'a Map<String, Value>>> {
            match args.get(name) {
                None | Some(Value::Null) => Ok(None),
                Some(value) => Ok(Some(object(value)?)),
            }
        }
        let create = map(args, "create")?;
        let update = map(args, "update")?;
        let destroy = match args.get("destroy") {
            None | Some(Value::Null) => Vec::new(),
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
        let count = create.map_or(0, Map::len) + update.map_or(0, Map::len) + destroy.len();
        ensure!(count <= MAX_SET, fail("requestTooLarge"));
        // Reserve before any writes: errors and creation-id echoes are bounded
        // too, so response exhaustion cannot hide already committed mutations.
        let mut reserve = count * 4096 + 4096;
        for (key, value) in create.into_iter().flatten() {
            ensure!(id(key), fail("invalidArguments"));
            let map = object(value)?;
            ensure!(
                map.len() <= 64 && map.keys().all(|key| key.len() <= 255),
                fail("invalidArguments")
            );
            reserve += key.len() * 6 + map.keys().map(|name| name.len() * 6 + 16).sum::<usize>();
        }
        for (key, value) in update.into_iter().flatten() {
            ensure!(
                id(key.strip_prefix('#').unwrap_or(key)),
                fail("invalidArguments")
            );
            let map = object(value)?;
            ensure!(
                map.len() <= 256 && map.keys().all(|key| key.len() <= 4096),
                fail("invalidArguments")
            );
            reserve += key.len() * 6 + map.keys().map(|name| name.len() * 6 + 16).sum::<usize>();
        }
        for key in &destroy {
            ensure!(
                id(key.strip_prefix('#').unwrap_or(key)),
                fail("invalidArguments")
            );
            reserve += key.len() * 6;
        }
        ensure!(context.budget >= reserve, fail("requestTooLarge"));
        ensure!(
            context.memory >= reserve.saturating_mul(2),
            fail("requestTooLarge")
        );
        Ok(Self {
            create,
            update,
            destroy,
        })
    }
}
#[derive(Default)]
pub struct Response {
    pub created: Map<String, Value>,
    pub updated: Map<String, Value>,
    pub destroyed: Vec<String>,
    pub not_created: Map<String, Value>,
    pub not_updated: Map<String, Value>,
    pub not_destroyed: Map<String, Value>,
}
impl Response {
    pub fn finish(self, user: &crate::model::User, entity: &str, old: i64, new: i64) -> Value {
        fn map(value: Map<String, Value>) -> Value {
            if value.is_empty() {
                Value::Null
            } else {
                value.into()
            }
        }
        json!({"accountId":user.id.to_string(),"oldState":state(user.sync_id,entity,old),"newState":state(user.sync_id,entity,new),"created":map(self.created),"updated":map(self.updated),"destroyed":if self.destroyed.is_empty(){Value::Null}else{json!(self.destroyed)},"notCreated":map(self.not_created),"notUpdated":map(self.not_updated),"notDestroyed":map(self.not_destroyed)})
    }
}
pub async fn check_state(
    tx: &mut Transaction<'_, Postgres>,
    user: &crate::model::User,
    entity: &str,
    args: &Value,
) -> Result<i64> {
    let old = current(tx, user.id, entity).await?;
    if let Some(value) = args.get("ifInState").filter(|value| !value.is_null()) {
        let value = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
        ensure!(
            value == state(user.sync_id, entity, old),
            fail("stateMismatch")
        );
    }
    Ok(old)
}
pub fn remember(context: &mut Context, key: &str, id: Uuid) {
    context.budget = context.budget.saturating_sub(key.len() + 64);
    context.memory = context.memory.saturating_sub((key.len() + 128) * 2);
    context
        .created
        .insert(key.to_string(), id.to_string().into());
}
pub fn invalid_names(names: Vec<String>) -> anyhow::Error {
    Fault {
        kind: "invalidProperties",
        extra: Map::from_iter([("properties".into(), json!(names))]),
    }
    .into()
}
