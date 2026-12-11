//! RFC 4918 write locks and tagged/untagged If conditions. All writes serialize
//! through the same owner row lock as mail quotas and DAV resource mutations.
use super::{
    props::{self, DAV},
    store::{Conditions, DavError, Resource, touch_parents},
};
use crate::{
    auth,
    core::{self, App, CoreError},
    model::User,
    xml::{self, Node},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use sqlx::{Postgres, Transaction};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
#[error("resource requires a submitted lock token")]
pub struct Locked;

#[derive(Clone, Debug)]
enum State {
    Tag(String),
    Token(String),
}
#[derive(Clone, Debug)]
struct Condition {
    negated: bool,
    state: State,
}
#[derive(Clone, Debug, Default)]
pub struct IfHeader {
    groups: BTreeMap<String, Vec<Vec<Condition>>>,
}

impl IfHeader {
    pub fn parse(
        value: &str,
        request_path: &str,
        mut resource: impl FnMut(&str) -> Result<String>,
    ) -> Result<Self> {
        ensure!(value.len() <= 16384, "If header exceeds size limit");
        let mut parser = Parser {
            input: value.as_bytes(),
            offset: 0,
        };
        let mut result = Self::default();
        parser.space();
        let tagged = parser.peek() == Some(b'<');
        let mut count = 0;
        while parser.peek().is_some() {
            let path = if tagged {
                resource(&parser.enclosed(b'<', b'>')?)?
            } else {
                request_path.to_string()
            };
            parser.space();
            let lists = result.groups.entry(path).or_default();
            let start = lists.len();
            while parser.peek() == Some(b'(') {
                parser.offset += 1;
                let mut conditions = Vec::new();
                loop {
                    parser.space();
                    if parser.peek() == Some(b')') {
                        parser.offset += 1;
                        break;
                    }
                    let negated = parser.word(b"Not");
                    if negated {
                        ensure!(
                            parser.peek().is_some_and(|byte| byte.is_ascii_whitespace()),
                            "Not requires whitespace"
                        );
                        parser.space();
                    }
                    let state = match parser.peek() {
                        Some(b'<') => State::Token(parser.enclosed(b'<', b'>')?),
                        Some(b'[') => {
                            let value = parser.enclosed(b'[', b']')?;
                            ensure!(
                                (value.starts_with('"') || value.starts_with("W/\""))
                                    && value.ends_with('"'),
                                "invalid If entity tag"
                            );
                            State::Tag(value)
                        }
                        _ => return Err(anyhow::anyhow!("invalid If condition")),
                    };
                    count += 1;
                    ensure!(count <= 128, "If condition limit exceeded");
                    conditions.push(Condition { negated, state });
                }
                ensure!(!conditions.is_empty(), "empty If condition list");
                lists.push(conditions);
                parser.space();
            }
            ensure!(lists.len() > start, "If resource requires a condition list");
            if !tagged {
                ensure!(
                    parser.peek().is_none(),
                    "cannot mix tagged and untagged If lists"
                );
            }
        }
        ensure!(!result.groups.is_empty(), "empty If header");
        Ok(result)
    }
    fn submitted(&self) -> HashSet<&str> {
        self.groups
            .values()
            .flatten()
            .flatten()
            .filter_map(|condition| {
                if let State::Token(token) = &condition.state {
                    if !condition.negated {
                        return Some(token.as_str());
                    }
                }
                None
            })
            .collect()
    }
    pub async fn check(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: Uuid,
        locks: &[Lock],
    ) -> Result<()> {
        for (path, lists) in &self.groups {
            let etag: Option<String> =
                sqlx::query_scalar("SELECT etag FROM dav_nodes WHERE owner_id=$1 AND path=$2")
                    .bind(owner)
                    .bind(path)
                    .fetch_optional(&mut **tx)
                    .await?;
            let okay = lists.iter().any(|conditions| {
                conditions.iter().all(|condition| {
                    let matches = match &condition.state {
                        State::Tag(value) => etag.as_ref().is_some_and(|tag| {
                            value.trim_start_matches("W/") == format!("\"{tag}\"")
                        }),
                        State::Token(value) => locks
                            .iter()
                            .any(|lock| lock.covers(path) && value == &lock.uri()),
                    };
                    matches != condition.negated
                })
            });
            ensure!(okay, DavError::Precondition);
        }
        Ok(())
    }
}
struct Parser<'a> {
    input: &'a [u8],
    offset: usize,
}
impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.input.get(self.offset).copied()
    }
    fn space(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.offset += 1;
        }
    }
    fn word(&mut self, value: &[u8]) -> bool {
        if self.input[self.offset..].starts_with(value) {
            self.offset += value.len();
            true
        } else {
            false
        }
    }
    fn enclosed(&mut self, open: u8, close: u8) -> Result<String> {
        ensure!(self.peek() == Some(open), "invalid If delimiter");
        self.offset += 1;
        let start = self.offset;
        while self.peek().is_some_and(|byte| byte != close) {
            self.offset += 1;
        }
        ensure!(
            self.peek() == Some(close) && self.offset > start,
            "unterminated or empty If value"
        );
        let value = std::str::from_utf8(&self.input[start..self.offset])?.to_string();
        self.offset += 1;
        ensure!(
            !value.chars().any(char::is_control),
            "control character in If value"
        );
        Ok(value)
    }
}

#[derive(Clone, sqlx::FromRow)]
pub struct Lock {
    pub token: Uuid,
    pub path: String,
    pub deep: bool,
    pub shared: bool,
    pub owner_xml: String,
    pub expires_at: DateTime<Utc>,
}
impl Lock {
    fn covers(&self, path: &str) -> bool {
        self.path == path || self.deep && descendant(path, &self.path)
    }
    pub fn uri(&self) -> String {
        format!("urn:uuid:{}", self.token)
    }
    pub fn render(&self, user: &User) -> String {
        format!(
            "<d:activelock><d:locktype><d:write/></d:locktype><d:lockscope><d:{}/></d:lockscope><d:depth>{}</d:depth><d:owner>{}</d:owner><d:timeout>Second-{}</d:timeout><d:locktoken><d:href>{}</d:href></d:locktoken><d:lockroot><d:href>{}</d:href></d:lockroot></d:activelock>",
            if self.shared { "shared" } else { "exclusive" },
            if self.deep { "infinity" } else { "0" },
            self.owner_xml,
            (self.expires_at - Utc::now()).num_seconds().max(0),
            self.uri(),
            xml::escape(&props::href(user, &self.path, false))
        )
    }
}
fn descendant(path: &str, parent: &str) -> bool {
    path.strip_prefix(parent)
        .is_some_and(|tail| tail.starts_with('/'))
}
pub async fn load(tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<Vec<Lock>> {
    Ok(sqlx::query_as("SELECT token,path,deep,shared,owner_xml,expires_at FROM dav_locks WHERE owner_id=$1 AND expires_at>transaction_timestamp() ORDER BY path").bind(owner).fetch_all(&mut **tx).await?)
}
pub fn discovery(user: &User, node: &Resource, locks: &[Lock]) -> String {
    locks
        .iter()
        .filter(|lock| lock.covers(&node.path))
        .map(|lock| lock.render(user))
        .collect()
}

pub async fn guard(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    path: &str,
    descendants: bool,
    member_change: bool,
    conditions: &Conditions,
) -> Result<()> {
    let locks = load(tx, owner).await?;
    if let Some(header) = &conditions.dav_if {
        header.check(tx, owner, &locks).await?;
    }
    if conditions.if_match.is_none() {
        if let Some(since) = conditions.if_unmodified_since {
            let modified: Option<DateTime<Utc>> = sqlx::query_scalar(
                "SELECT modified_at FROM dav_nodes WHERE owner_id=$1 AND path=$2",
            )
            .bind(owner)
            .bind(path)
            .fetch_optional(&mut **tx)
            .await?;
            ensure!(
                modified.is_none_or(|date| date.timestamp() <= since.timestamp()),
                DavError::Precondition
            );
        }
    }
    check_locks(&locks, path, descendants, member_change, conditions)
}
fn check_locks(
    locks: &[Lock],
    path: &str,
    descendants: bool,
    member_change: bool,
    conditions: &Conditions,
) -> Result<()> {
    let submitted = conditions
        .dav_if
        .as_ref()
        .map(IfHeader::submitted)
        .unwrap_or_default();
    let parent = path.rsplit_once('/').map(|pair| pair.0);
    let mut shared: BTreeMap<&str, Vec<&Lock>> = BTreeMap::new();
    for lock in locks.iter().filter(|lock| {
        lock.covers(path)
            || descendants && descendant(&lock.path, path)
            || member_change && parent.is_some_and(|parent| lock.covers(parent))
    }) {
        if lock.shared {
            shared.entry(&lock.path).or_default().push(lock);
        } else {
            ensure!(submitted.contains(lock.uri().as_str()), Locked);
        }
    }
    for locks in shared.values() {
        ensure!(
            locks
                .iter()
                .any(|lock| submitted.contains(lock.uri().as_str())),
            Locked
        );
    }
    Ok(())
}
pub async fn removed(tx: &mut Transaction<'_, Postgres>, owner: Uuid, path: &str) -> Result<()> {
    sqlx::query(
        "DELETE FROM dav_locks WHERE owner_id=$1 AND (path=$2 OR left(path,length($3))=$3)",
    )
    .bind(owner)
    .bind(path)
    .bind(format!("{path}/"))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

impl App {
    pub async fn dav_node_with_if(
        &self,
        owner: Uuid,
        path: &str,
        condition: Option<&IfHeader>,
    ) -> Result<Option<crate::model::DavNode>> {
        let Some(condition) = condition else {
            return self.dav_node(owner, path).await;
        };
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let locks = load(&mut tx, owner).await?;
        condition.check(&mut tx, owner, &locks).await?;
        let node = sqlx::query_as("SELECT * FROM dav_nodes WHERE owner_id=$1 AND path=$2")
            .bind(owner)
            .bind(path)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(node)
    }
    #[allow(clippy::too_many_arguments)]
    pub async fn dav_lock(
        &self,
        owner: Uuid,
        path: &str,
        deep: bool,
        seconds: i64,
        body: Option<&Node>,
        conditions: &Conditions,
    ) -> Result<(Lock, bool)> {
        let path = crate::config::dav_path(path)?;
        ensure!(!path.is_empty(), CoreError::Forbidden);
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        sqlx::query("DELETE FROM dav_locks WHERE owner_id=$1 AND expires_at<=now()")
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        let locks = load(&mut tx, owner).await?;
        if let Some(header) = &conditions.dav_if {
            header.check(&mut tx, owner, &locks).await?;
        }
        let expires_at = Utc::now() + Duration::seconds(seconds.clamp(1, 3600));
        let Some(body) = body else {
            let submitted = conditions
                .dav_if
                .as_ref()
                .map(IfHeader::submitted)
                .unwrap_or_default();
            ensure!(submitted.len() == 1, DavError::Precondition);
            let mut lock = locks
                .into_iter()
                .find(|lock| lock.path == path && submitted.contains(lock.uri().as_str()))
                .ok_or(DavError::Precondition)?;
            lock.expires_at = expires_at;
            sqlx::query("UPDATE dav_locks SET expires_at=$1 WHERE token=$2 AND owner_id=$3")
                .bind(expires_at)
                .bind(lock.token)
                .bind(owner)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Ok((lock, false));
        };
        ensure!(
            body.is(DAV, "lockinfo")
                && body
                    .child(DAV, "locktype")
                    .and_then(|node| node.child(DAV, "write"))
                    .is_some(),
            "only DAV write locks are supported"
        );
        let scope = body
            .child(DAV, "lockscope")
            .context("lockscope is required")?;
        let shared = scope.child(DAV, "shared").is_some();
        ensure!(
            scope.children().count() == 1 && (shared || scope.child(DAV, "exclusive").is_some()),
            "invalid lock scope"
        );
        ensure!(locks.len() < 256, CoreError::RateLimited);
        for lock in &locks {
            if lock.covers(&path) || deep && descendant(&lock.path, &path) {
                ensure!(shared && lock.shared, Locked);
            }
        }
        let tag: Option<String> =
            sqlx::query_scalar("SELECT etag FROM dav_nodes WHERE owner_id=$1 AND path=$2")
                .bind(owner)
                .bind(&path)
                .fetch_optional(&mut *tx)
                .await?;
        conditions.check(tag.as_deref())?;
        let created = tag.is_none();
        if created {
            let parent = super::store::parent(&path)?;
            let kind: Option<String> = sqlx::query_scalar(
                "SELECT content_type FROM dav_nodes WHERE owner_id=$1 AND path=$2 AND collection",
            )
            .bind(owner)
            .bind(parent)
            .fetch_optional(&mut *tx)
            .await?;
            ensure!(
                kind.as_deref() == Some("httpd/unix-directory") && path.starts_with("files/"),
                CoreError::Conflict
            );
            guard(&mut tx, owner, &path, false, true, conditions).await?;
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dav_nodes WHERE owner_id=$1")
                .bind(owner)
                .fetch_one(&mut *tx)
                .await?;
            ensure!(count < 10000, CoreError::Quota);
            let seq = core::change(&mut tx, owner, "Dav", &path, "created").await?;
            sqlx::query(
                "INSERT INTO dav_nodes(id,owner_id,path,etag,change_seq) VALUES($1,$2,$3,$4,$5)",
            )
            .bind(Uuid::new_v4())
            .bind(owner)
            .bind(&path)
            .bind(auth::token())
            .bind(seq)
            .execute(&mut *tx)
            .await?;
            touch_parents(&mut tx, owner, &path, seq).await?;
        }
        let owner_xml = body
            .child(DAV, "owner")
            .map(|node| {
                node.content
                    .iter()
                    .map(|content| match content {
                        xml::Content::Text(value) => xml::escape(value),
                        xml::Content::Element(node) => node.render(),
                    })
                    .collect::<String>()
            })
            .unwrap_or_default();
        ensure!(owner_xml.len() <= 8192, "lock owner exceeds size limit");
        let lock = Lock {
            token: Uuid::new_v4(),
            path,
            deep,
            shared,
            owner_xml,
            expires_at,
        };
        sqlx::query("INSERT INTO dav_locks(token,owner_id,path,deep,shared,owner_xml,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7)").bind(lock.token).bind(owner).bind(&lock.path).bind(deep).bind(shared).bind(&lock.owner_xml).bind(expires_at).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok((lock, created))
    }
    pub async fn dav_unlock(
        &self,
        owner: Uuid,
        path: &str,
        token: &str,
        conditions: &Conditions,
    ) -> Result<()> {
        let token = token
            .strip_prefix("<urn:uuid:")
            .and_then(|token| token.strip_suffix('>'))
            .context("invalid Lock-Token")?;
        let token = Uuid::parse_str(token)?;
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        let locks = load(&mut tx, owner).await?;
        if let Some(header) = &conditions.dav_if {
            header.check(&mut tx, owner, &locks).await?;
        }
        ensure!(
            locks
                .iter()
                .any(|lock| lock.token == token && lock.covers(path)),
            CoreError::Conflict
        );
        sqlx::query("DELETE FROM dav_locks WHERE owner_id=$1 AND token=$2")
            .bind(owner)
            .bind(token)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_tagged_lists_and_keeps_negation_and_submitted_tokens_distinct() {
        let header = IfHeader::parse(
            "</a> (<urn:uuid:one> [\"tag\"]) (Not <DAV:no-lock>) </b> ([W/\"other\"])",
            "request",
            |path| Ok(path.to_string()),
        )
        .unwrap();
        assert_eq!(header.groups.len(), 2);
        assert!(header.submitted().contains("urn:uuid:one"));
        assert!(!header.submitted().contains("DAV:no-lock"));
        assert!(
            IfHeader::parse("(<one>) </mixed> (<two>)", "request", |path| Ok(
                path.to_string()
            ))
            .is_err()
        );
        assert!(IfHeader::parse("()", "request", |path| Ok(path.to_string())).is_err());
        assert!(IfHeader::parse("(Not<one>)", "request", |path| Ok(path.to_string())).is_err());
    }
}
