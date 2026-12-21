use crate::core::CoreError;
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Map, Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const MAX_GET: usize = 256;
pub const MAX_SET: usize = 64;
pub const MAX_CALLS: usize = 32;
pub const MAX_RESPONSE: usize = 32 * 1024 * 1024;

/// A part identifier is an opaque, canonical, URL-safe encoding of the root
/// blob and a bounded path through decoded MIME messages. ACLs always use root.
#[derive(Clone)]
pub struct BlobId {
    pub root: Uuid,
    pub path: Vec<u16>,
}
impl BlobId {
    pub fn whole(root: Uuid) -> Self {
        Self {
            root,
            path: Vec::new(),
        }
    }
    pub fn parse(value: &str) -> Result<Self> {
        ensure!(id(value), fail("notFound"));
        if let Some(encoded) = value.strip_prefix("p_") {
            let bytes = URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| fail("notFound"))?;
            ensure!(
                (18..=80).contains(&bytes.len())
                    && bytes.len() % 2 == 0
                    && URL_SAFE_NO_PAD.encode(&bytes) == encoded,
                fail("notFound")
            );
            let root = Uuid::from_slice(&bytes[..16]).map_err(|_| fail("notFound"))?;
            let path = bytes[16..]
                .chunks_exact(2)
                .map(|part| u16::from_be_bytes([part[0], part[1]]))
                .collect::<Vec<_>>();
            ensure!(path.iter().all(|index| *index < 4096), fail("notFound"));
            Ok(Self { root, path })
        } else {
            Ok(Self::whole(uuid(value)?))
        }
    }
    pub fn child(&self, index: u32) -> Result<Self> {
        ensure!(
            self.path.len() < 32 && index < 4096,
            fail("requestTooLarge")
        );
        let mut child = self.clone();
        child.path.push(index as u16);
        Ok(child)
    }
}
impl std::fmt::Display for BlobId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.path.is_empty() {
            return self.root.fmt(formatter);
        }
        let mut bytes = self.root.as_bytes().to_vec();
        for part in &self.path {
            bytes.extend_from_slice(&part.to_be_bytes());
        }
        write!(formatter, "p_{}", URL_SAFE_NO_PAD.encode(bytes))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("JMAP {kind}")]
pub struct Fault {
    pub kind: &'static str,
    pub extra: Map<String, Value>,
}
pub fn fail(kind: &'static str) -> anyhow::Error {
    Fault {
        kind,
        extra: Map::new(),
    }
    .into()
}
pub fn invalid(properties: &[&str]) -> anyhow::Error {
    Fault {
        kind: "invalidProperties",
        extra: Map::from_iter([("properties".into(), json!(properties))]),
    }
    .into()
}
pub fn error(error: anyhow::Error) -> Value {
    if let Some(fault) = error.downcast_ref::<Fault>() {
        let mut object = fault.extra.clone();
        object.insert("type".into(), fault.kind.into());
        return Value::Object(object);
    }
    if error.is::<crate::antivirus::Unavailable>() {
        return json!({"type":"serverUnavailable","description":"Antivirus temporarily unavailable"});
    }
    if error.is::<crate::antivirus::Blocked>() {
        return json!({"type":"forbiddenToSend","description":"Blocked by antivirus policy"});
    }
    if error.is::<crate::traffic::SendingLimit>() {
        return json!({"type":"overQuota","description":"Hourly or daily sending limit reached"});
    }
    let kind = match crate::core::classify_error(&error) {
        Some(CoreError::NotFound) => "notFound",
        Some(CoreError::Forbidden | CoreError::Unauthorized) => "forbidden",
        Some(CoreError::Quota) => "overQuota",
        Some(CoreError::RateLimited) => "serverUnavailable",
        Some(CoreError::Invalid(_)) => "invalidArguments",
        Some(CoreError::Conflict) => "alreadyExists",
        None => {
            tracing::error!(error=%error,"JMAP operation failed");
            "serverFail"
        }
    };
    json!({"type":kind})
}
pub fn object(value: &Value) -> Result<&Map<String, Value>> {
    value.as_object().ok_or_else(|| fail("invalidArguments"))
}
pub fn string<'a>(value: &'a Value, name: &str) -> Result<&'a str> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| fail("invalidArguments"))
}
pub fn boolean(value: &Value, name: &str, default: bool) -> Result<bool> {
    match value.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(value)) => Ok(*value),
        _ => Err(fail("invalidArguments")),
    }
}
pub fn number(value: &Value, name: &str, default: u64) -> Result<u64> {
    match value.get(name) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => value.as_u64().ok_or_else(|| fail("invalidArguments")),
    }
}
pub fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}
pub fn uuid(value: &str) -> Result<Uuid> {
    let id = Uuid::parse_str(value).map_err(|_| fail("notFound"))?;
    ensure!(id.to_string() == value, fail("notFound"));
    Ok(id)
}
pub fn account(arguments: &Value, owner: Uuid) -> Result<()> {
    ensure!(
        string(arguments, "accountId")? == owner.to_string(),
        fail("accountNotFound")
    );
    Ok(())
}
pub fn state(owner: Uuid, entity: &str, sequence: i64) -> String {
    format!("s1-{entity}-{owner}-{sequence}")
}
pub fn sequence(owner: Uuid, entity: &str, state_value: &str, current: i64) -> Result<i64> {
    let prefix = format!("s1-{entity}-{owner}-");
    let seq = state_value
        .strip_prefix(&prefix)
        .and_then(|value| value.parse::<i64>().ok())
        .ok_or_else(|| fail("cannotCalculateChanges"))?;
    ensure!(seq >= 0 && seq <= current, fail("cannotCalculateChanges"));
    Ok(seq)
}
pub async fn current(tx: &mut Transaction<'_, Postgres>, owner: Uuid, entity: &str) -> Result<i64> {
    if entity == "EmailDelivery" {
        return Ok(sqlx::query_scalar("SELECT COALESCE((SELECT created_seq FROM entity_states WHERE owner_id=$1 AND entity='Email'),0)").bind(owner).fetch_one(&mut **tx).await?);
    }
    Ok(sqlx::query_scalar(
        "SELECT COALESCE((SELECT current_seq FROM entity_states WHERE owner_id=$1 AND entity=$2),0)",
    )
    .bind(owner)
    .bind(entity)
    .fetch_one(&mut **tx)
    .await?)
}
pub async fn snapshot(
    app: &crate::core::App,
    owner: Uuid,
) -> Result<Transaction<'static, Postgres>> {
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL statement_timeout='15s'")
        .execute(&mut *tx)
        .await?;
    let active: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND active)")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(active, fail("accountNotFound"));
    Ok(tx)
}
pub fn properties(arguments: &Value, allowed: &[&str]) -> Result<Vec<String>> {
    let Some(value) = arguments.get("properties").filter(|value| !value.is_null()) else {
        return Ok(allowed.iter().map(|value| value.to_string()).collect());
    };
    let values = value.as_array().ok_or_else(|| fail("invalidArguments"))?;
    ensure!(values.len() <= 128, fail("invalidArguments"));
    let mut result = vec!["id".to_string()];
    for value in values {
        let value = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
        ensure!(allowed.contains(&value), fail("invalidArguments"));
        if !result.iter().any(|entry| entry == value) {
            result.push(value.to_string());
        }
    }
    Ok(result)
}
pub fn select(value: &Value, properties: &[String]) -> Value {
    Value::Object(
        properties
            .iter()
            .filter_map(|name| value.get(name).map(|value| (name.clone(), value.clone())))
            .collect(),
    )
}

/// Count encoded JSON without allocating another copy of a potentially large
/// response. The whole request has a single response budget across all calls.
pub fn encoded_size(value: &impl serde::Serialize, limit: usize) -> Result<usize> {
    struct Counter {
        bytes: usize,
        limit: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.bytes = self
                .bytes
                .checked_add(bytes.len())
                .ok_or(std::io::ErrorKind::FileTooLarge)?;
            if self.bytes > self.limit {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = Counter { bytes: 0, limit };
    serde_json::to_writer(&mut counter, value).map_err(|_| fail("requestTooLarge"))?;
    Ok(counter.bytes)
}

pub fn pointer(value: &Value, path: &str) -> Result<Value> {
    let mut budget = MAX_RESPONSE;
    pointer_bounded(value, path, &mut budget)
}
fn pointer_bounded(value: &Value, path: &str, budget: &mut usize) -> Result<Value> {
    ensure!(path.len() <= 4096, fail("invalidResultReference"));
    if path.is_empty() {
        return walk(value, &[], budget);
    }
    let path = path
        .strip_prefix('/')
        .ok_or_else(|| fail("invalidResultReference"))?;
    let segments = path
        .split('/')
        .map(decode_pointer)
        .collect::<Result<Vec<_>>>()?;
    ensure!(segments.len() <= 64, fail("invalidResultReference"));
    walk(value, &segments, budget)
}
pub(super) fn decode_pointer(value: &str) -> Result<String> {
    let mut result = String::new();
    let mut chars = value.chars();
    while let Some(character) = chars.next() {
        if character == '~' {
            result.push(match chars.next() {
                Some('0') => '~',
                Some('1') => '/',
                _ => return Err(fail("invalidResultReference")),
            });
        } else {
            result.push(character);
        }
    }
    Ok(result)
}
fn walk(value: &Value, path: &[String], budget: &mut usize) -> Result<Value> {
    let Some((head, tail)) = path.split_first() else {
        take_memory(value, budget)?;
        return Ok(value.clone());
    };
    if head == "*" {
        let array = value
            .as_array()
            .ok_or_else(|| fail("invalidResultReference"))?;
        let mut result = Vec::new();
        for value in array {
            let selected = walk(value, tail, budget)?;
            if let Value::Array(values) = selected {
                result.extend(values);
            } else {
                result.push(selected);
            }
        }
        return Ok(Value::Array(result));
    }
    let child = match value {
        Value::Object(map) => map.get(head),
        Value::Array(values) => head
            .parse::<usize>()
            .ok()
            .filter(|index| index.to_string() == *head)
            .and_then(|index| values.get(index)),
        _ => None,
    }
    .ok_or_else(|| fail("invalidResultReference"))?;
    walk(child, tail, budget)
}
pub fn references(arguments: &Value, responses: &[Value]) -> Result<Value> {
    references_bounded(arguments, responses, MAX_RESPONSE)
}
pub fn references_bounded(
    arguments: &Value,
    responses: &[Value],
    mut budget: usize,
) -> Result<Value> {
    let mut result = object(arguments)?.clone();
    for (name, reference) in object(arguments)?
        .iter()
        .filter(|(name, _)| name.starts_with('#'))
    {
        let name = name.strip_prefix('#').unwrap_or_default();
        ensure!(
            !name.is_empty() && !result.contains_key(name),
            fail("invalidResultReference")
        );
        let call = string(reference, "resultOf").map_err(|_| fail("invalidResultReference"))?;
        let method = string(reference, "name").map_err(|_| fail("invalidResultReference"))?;
        let path = string(reference, "path").map_err(|_| fail("invalidResultReference"))?;
        let response = responses
            .iter()
            .rev()
            .find(|response| {
                response[2].as_str() == Some(call) && response[0].as_str() == Some(method)
            })
            .ok_or_else(|| fail("invalidResultReference"))?;
        result.insert(
            name.to_string(),
            pointer_bounded(&response[1], path, &mut budget)?,
        );
        result.remove(&format!("#{name}"));
    }
    Ok(Value::Object(result))
}

pub fn take_memory(value: &Value, budget: &mut usize) -> Result<()> {
    let size = super::json_budget::value(value, *budget).ok_or_else(|| fail("requestTooLarge"))?;
    *budget -= size;
    Ok(())
}

/// JSON Pointer patching follows RFC 8620: arrays are replaced as a whole,
/// ancestors must exist, and overlapping paths are invalid regardless of order.
pub fn patch(original: &Value, patch: &Value) -> Result<Value> {
    let patch = object(patch).map_err(|_| fail("invalidPatch"))?;
    let entries = patch
        .keys()
        .map(|path| {
            path.split('/')
                .map(decode_pointer)
                .collect::<Result<Vec<_>>>()
                .map_err(|_| fail("invalidPatch"))
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(entries.len() <= 256, fail("invalidPatch"));
    for (i, path) in entries.iter().enumerate() {
        ensure!(path.len() <= 32, fail("invalidPatch"));
        for other in entries.iter().skip(i + 1) {
            ensure!(
                !path.starts_with(other) && !other.starts_with(path),
                fail("invalidPatch")
            );
        }
    }
    let mut result = original.clone();
    for ((_, value), path) in patch.iter().zip(entries) {
        let (last, parents) = path.split_last().ok_or_else(|| fail("invalidPatch"))?;
        let mut parent = &mut result;
        for segment in parents {
            parent = parent
                .as_object_mut()
                .and_then(|map| map.get_mut(segment))
                .ok_or_else(|| fail("invalidPatch"))?;
        }
        let map = parent.as_object_mut().ok_or_else(|| fail("invalidPatch"))?;
        if value.is_null() {
            map.remove(last);
        } else {
            map.insert(last.clone(), value.clone());
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn result_references_flatten_wildcards_and_do_not_confuse_pointer_escapes() {
        let responses =
            vec![json!(["Thread/get",{"list":[{"emailIds":["a","b"]},{"emailIds":["c"]}]},"t"])];
        let args = references(
            &json!({"#ids":{"resultOf":"t","name":"Thread/get","path":"/list/*/emailIds"}}),
            &responses,
        )
        .unwrap();
        assert_eq!(args["ids"], json!(["a", "b", "c"]));
        assert_eq!(pointer(&json!({"a/b":{"~1":42}}), "/a~1b/~01").unwrap(), 42);
        assert!(
            references(
                &json!({"ids":[],"#ids":{"resultOf":"t","name":"Thread/get","path":"/list"}}),
                &responses
            )
            .is_err()
        );
        assert!(pointer(&json!([1]), "/00").is_err());
        assert!(pointer(&json!({}), "/~2").is_err());
    }
    #[test]
    fn patches_are_atomic_and_reject_arrays_missing_parents_and_overlaps() {
        let original = json!({"keywords":{"a":true},"mailboxIds":{"box":true},"array":[1,2]});
        let changed = patch(&original, &json!({"keywords/a":null,"keywords/a~1b":true})).unwrap();
        assert_eq!(changed["keywords"], json!({"a/b":true}));
        for invalid in [
            json!({"keywords":{},"keywords/a":true}),
            json!({"missing/x":true}),
            json!({"array/0":5}),
        ] {
            assert!(patch(&original, &invalid).is_err());
        }
        assert_eq!(original["array"], json!([1, 2]));
    }
}
