use super::content;
use crate::{
    auth, config,
    core::{self, App, CoreError},
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum DavError {
    #[error("resource precondition failed")]
    Precondition,
    #[error("UID already exists in this collection")]
    UidConflict(&'static str),
}

#[derive(Clone, Default)]
pub struct Conditions {
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub if_unmodified_since: Option<DateTime<Utc>>,
    pub dav_if: Option<super::locking::IfHeader>,
}
impl Conditions {
    pub fn check(&self, current: Option<&str>) -> Result<()> {
        if let Some(value) = &self.if_match {
            let matched = current.is_some_and(|etag| {
                value.trim() == "*"
                    || value
                        .split(',')
                        .any(|value| value.trim() == format!("\"{etag}\""))
            });
            ensure!(matched, DavError::Precondition);
        }
        if let Some(value) = &self.if_none_match {
            let matched = current.is_some_and(|etag| {
                value.trim() == "*"
                    || value
                        .split(',')
                        .any(|value| value.trim().trim_start_matches("W/") == format!("\"{etag}\""))
            });
            ensure!(!matched, DavError::Precondition);
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, sqlx::FromRow)]
pub struct Resource {
    pub id: Uuid,
    pub path: String,
    pub collection: bool,
    pub content_type: String,
    pub size: i64,
    pub etag: String,
    pub properties: Value,
    pub modified_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub change_seq: i64,
    pub resource_uid: Option<String>,
    pub resource_type: Option<String>,
    pub start_at: Option<DateTime<Utc>>,
    pub end_at: Option<DateTime<Utc>>,
    #[sqlx(skip)]
    pub lock_discovery: String,
}

#[derive(Debug)]
pub struct WriteResult {
    pub id: Uuid,
    pub etag: String,
    pub created: bool,
}
#[derive(Clone, Copy, PartialEq)]
pub enum CollectionKind {
    Directory,
    Calendar,
    Addressbook,
}

pub fn protected(path: &str) -> bool {
    matches!(
        path,
        "files" | "calendars" | "addressbooks" | "calendars/default" | "addressbooks/default"
    )
}
pub(super) fn parent(path: &str) -> Result<&str> {
    path.rsplit_once('/')
        .map(|value| value.0)
        .context("a resource parent is required")
}
fn invalid(error: impl std::fmt::Display) -> anyhow::Error {
    core::invalid(error)
}

impl App {
    pub async fn dav_resources(
        &self,
        owner: Uuid,
        path: &str,
        children: bool,
    ) -> Result<Vec<Resource>> {
        Ok(self.dav_snapshot(owner, path, children).await?.0)
    }

    pub async fn dav_snapshot(
        &self,
        owner: Uuid,
        path: &str,
        children: bool,
    ) -> Result<(Vec<Resource>, i64)> {
        self.dav_snapshot_conditional(owner, path, children, &Conditions::default())
            .await
    }

    pub async fn dav_snapshot_conditional(
        &self,
        owner: Uuid,
        path: &str,
        children: bool,
        conditions: &Conditions,
    ) -> Result<(Vec<Resource>, i64)> {
        let path = config::dav_path(path).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let state: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1 AND active")
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(CoreError::NotFound)?;
        let mut resources:Vec<Resource>=sqlx::query_as("SELECT id,path,collection,content_type,octet_length(content)::bigint size,etag,properties,modified_at,created_at,change_seq,resource_uid,resource_type,start_at,end_at FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR ($3 AND (parent_path=$2 OR ($2='' AND parent_path IS NULL)))) ORDER BY path LIMIT 10001")
            .bind(owner).bind(&path).bind(children).fetch_all(&mut *tx).await?;
        ensure!(
            resources.len() <= 10000,
            CoreError::Invalid("collection result limit exceeded".into())
        );
        let locks = super::locking::load(&mut tx, owner).await?;
        if let Some(header) = &conditions.dav_if {
            header.check(&mut tx, owner, &locks).await?;
        }
        let current = resources.iter().find(|node| node.path == path);
        conditions.check(current.map(|node| node.etag.as_str()))?;
        if conditions.if_match.is_none() {
            if let Some(since) = conditions.if_unmodified_since {
                ensure!(
                    current.is_none_or(|node| node.modified_at.timestamp() <= since.timestamp()),
                    DavError::Precondition
                );
            }
        }
        let user: crate::model::User = sqlx::query_as("SELECT id,COALESCE(sync_identity,id) AS sync_id,email,display_name,role,active,quota_bytes,change_seq FROM users WHERE id=$1 AND active").bind(owner).fetch_optional(&mut *tx).await?.ok_or(CoreError::Unauthorized)?;
        for node in &mut resources {
            node.lock_discovery = super::locking::discovery(&user, node, &locks);
        }
        tx.commit().await?;
        Ok((resources, state))
    }

    pub async fn dav_put(
        &self,
        owner: Uuid,
        path: &str,
        bytes: Vec<u8>,
        content_type: &str,
        conditions: &Conditions,
    ) -> Result<WriteResult> {
        self.write_resource(owner, path, bytes, content_type, conditions, true)
            .await
    }

    pub(crate) async fn write_resource(
        &self,
        owner: Uuid,
        path: &str,
        bytes: Vec<u8>,
        content_type: &str,
        conditions: &Conditions,
        schedule: bool,
    ) -> Result<WriteResult> {
        let mut tx = self.pool.begin().await?;
        if schedule && path.starts_with("calendars/") {
            super::scheduling::admission(&mut tx).await?;
        }
        core::lock_owner(&mut tx, owner).await?;
        let (result, latest) = self
            .dav_put_tx(
                &mut tx,
                owner,
                path,
                bytes,
                content_type,
                conditions,
                schedule,
            )
            .await?;
        tx.commit().await?;
        self.notify(owner, latest, "Dav");
        Ok(result)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn dav_put_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: Uuid,
        path: &str,
        bytes: Vec<u8>,
        content_type: &str,
        conditions: &Conditions,
        schedule: bool,
    ) -> Result<(WriteResult, i64)> {
        let path = config::dav_path(path).map_err(invalid)?;
        ensure!(!protected(&path), CoreError::Forbidden);
        ensure!(
            bytes.len() <= self.config.max_message_bytes,
            CoreError::Invalid("resource size limit exceeded".into())
        );
        ensure!(
            content_type.len() <= 256
                && content_type.is_ascii()
                && !content_type.chars().any(char::is_control),
            CoreError::Invalid("invalid content type".into())
        );

        if path.starts_with("files/") {
            let av = crate::antivirus::scoped(&mut **tx, Some(owner)).await?;
            if av.webdav {
                self.av_check(
                    &av,
                    crate::antivirus::Source::Webdav,
                    None,
                    &bytes,
                    Some((&path, content_type)),
                )
                .await?;
            }
        }
        let parent = parent(&path).map_err(invalid)?;
        let parent_type: Option<String> = sqlx::query_scalar(
            "SELECT content_type FROM dav_nodes WHERE owner_id=$1 AND path=$2 AND collection",
        )
        .bind(owner)
        .bind(parent)
        .fetch_optional(&mut **tx)
        .await?;
        let parent_type = parent_type.ok_or(CoreError::Conflict)?;
        ensure!(
            !matches!(parent, "calendars" | "addressbooks"),
            CoreError::Conflict
        );
        let previous=sqlx::query("SELECT id,collection,etag,resource_uid,octet_length(content)::bigint size FROM dav_nodes WHERE owner_id=$1 AND path=$2").bind(owner).bind(&path).fetch_optional(&mut **tx).await?;
        ensure!(
            !previous
                .as_ref()
                .is_some_and(|row| row.get::<bool, _>("collection")),
            CoreError::Conflict
        );
        let tag = previous.as_ref().map(|row| row.get::<String, _>("etag"));
        conditions.check(tag.as_deref())?;
        super::locking::guard(tx, owner, &path, false, previous.is_none(), conditions).await?;
        let bytes = if schedule && parent_type == "text/calendar" {
            super::scheduling::on_write(self, tx, owner, &path, Some(bytes))
                .await?
                .context("Calendar update")?
        } else {
            bytes
        };
        let typed = parent_type.clone();
        let (bytes, metadata) = tokio::task::spawn_blocking(move || -> Result<_> {
            let metadata = match typed.as_str() {
                "text/calendar" => Some(content::calendar(&bytes).map_err(invalid)?),
                "text/vcard" => Some(content::card(&bytes).map_err(invalid)?),
                _ => None,
            };
            Ok((bytes, metadata))
        })
        .await??;
        let id = previous
            .as_ref()
            .map(|row| row.get::<Uuid, _>("id"))
            .unwrap_or_else(Uuid::new_v4);
        if let Some(metadata) = &metadata {
            let namespace = if metadata.kind == "VCARD" {
                super::props::CARD
            } else {
                super::props::CAL
            };
            if let Some(row) = &previous {
                ensure!(
                    row.get::<Option<String>, _>("resource_uid")
                        .is_none_or(|uid| uid == metadata.uid),
                    DavError::UidConflict(namespace)
                );
            }
            let duplicate:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM dav_nodes WHERE owner_id=$1 AND parent_path=$2 AND resource_uid=$3 AND id<>$4)").bind(owner).bind(parent).bind(&metadata.uid).bind(id).fetch_one(&mut **tx).await?;
            ensure!(!duplicate, DavError::UidConflict(namespace));
        }
        let old_size = previous
            .as_ref()
            .map(|row| row.get::<i64, _>("size"))
            .unwrap_or(0);
        if bytes.len() as i64 > old_size {
            self.check_space(tx, bytes.len() as u64).await?;
        }
        check_quota(tx, owner, bytes.len() as i64 - old_size).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dav_nodes WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?;
        ensure!(
            previous.is_some() || count < 10000,
            CoreError::Invalid("resource count limit exceeded".into())
        );
        let content_type = match parent_type.as_str() {
            "text/calendar" => "text/calendar",
            "text/vcard" => "text/vcard",
            _ => content_type,
        };
        let etag = hex::encode(Sha256::digest(&bytes));
        let seq = core::change(
            tx,
            owner,
            "Dav",
            &path,
            if previous.is_none() {
                "created"
            } else {
                "updated"
            },
        )
        .await?;
        sqlx::query("INSERT INTO dav_nodes(id,owner_id,path,content,content_type,etag,change_seq,resource_uid,resource_type,start_at,end_at,search_text) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT(owner_id,path) DO UPDATE SET content=EXCLUDED.content,content_type=EXCLUDED.content_type,etag=EXCLUDED.etag,change_seq=EXCLUDED.change_seq,resource_uid=EXCLUDED.resource_uid,resource_type=EXCLUDED.resource_type,start_at=EXCLUDED.start_at,end_at=EXCLUDED.end_at,search_text=EXCLUDED.search_text,modified_at=now()")
            .bind(id).bind(owner).bind(&path).bind(bytes).bind(content_type).bind(&etag).bind(seq).bind(metadata.as_ref().map(|m|&m.uid)).bind(metadata.as_ref().map(|m|&m.kind)).bind(metadata.as_ref().and_then(|m|m.start)).bind(metadata.as_ref().and_then(|m|m.end)).bind(metadata.as_ref().map(|m|m.text.to_lowercase()).unwrap_or_default()).execute(&mut **tx).await?;
        let latest = touch_parents(tx, owner, &path, seq).await?;
        Ok((
            WriteResult {
                id,
                etag,
                created: previous.is_none(),
            },
            latest,
        ))
    }

    pub async fn dav_create_collection(
        &self,
        owner: Uuid,
        path: &str,
        kind: CollectionKind,
        properties: Value,
    ) -> Result<Uuid> {
        self.dav_create_collection_conditional(
            owner,
            path,
            kind,
            properties,
            &Conditions::default(),
        )
        .await
    }

    pub async fn dav_create_collection_conditional(
        &self,
        owner: Uuid,
        path: &str,
        kind: CollectionKind,
        properties: Value,
        conditions: &Conditions,
    ) -> Result<Uuid> {
        let path = config::dav_path(path).map_err(invalid)?;
        ensure!(
            !protected(&path) && properties.is_object(),
            CoreError::Forbidden
        );
        ensure!(
            serde_json::to_vec(&properties)?.len() <= 256 * 1024,
            CoreError::Invalid("collection properties exceed size limit".into())
        );
        let parent = parent(&path).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        conditions.check(None)?;
        super::locking::guard(&mut tx, owner, &path, false, true, conditions).await?;
        let parent_type: Option<String> = sqlx::query_scalar(
            "SELECT content_type FROM dav_nodes WHERE owner_id=$1 AND path=$2 AND collection",
        )
        .bind(owner)
        .bind(parent)
        .fetch_optional(&mut *tx)
        .await?;
        let parent_type = parent_type.ok_or(CoreError::Conflict)?;
        ensure!(
            parent_type != "text/calendar" && parent_type != "text/vcard",
            CoreError::Conflict
        );
        let content_type = match kind {
            CollectionKind::Directory => "httpd/unix-directory",
            CollectionKind::Calendar => {
                ensure!(path.starts_with("calendars/"), CoreError::Forbidden);
                "text/calendar"
            }
            CollectionKind::Addressbook => {
                ensure!(path.starts_with("addressbooks/"), CoreError::Forbidden);
                "text/vcard"
            }
        };
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dav_nodes WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
        ensure!(
            count < 10000,
            CoreError::Invalid("resource count limit exceeded".into())
        );
        let id = Uuid::new_v4();
        let seq = core::change(&mut tx, owner, "Dav", &path, "created").await?;
        let inserted=sqlx::query("INSERT INTO dav_nodes(id,owner_id,path,collection,content_type,etag,properties,change_seq) VALUES($1,$2,$3,true,$4,$5,$6,$7) ON CONFLICT(owner_id,path) DO NOTHING")
            .bind(id).bind(owner).bind(&path).bind(content_type).bind(auth::token()).bind(properties).bind(seq).execute(&mut *tx).await?;
        ensure!(inserted.rows_affected() == 1, CoreError::Conflict);
        let latest = touch_parents(&mut tx, owner, &path, seq).await?;
        tx.commit().await?;
        self.notify(owner, latest, "Dav");
        Ok(id)
    }

    pub async fn dav_delete(&self, owner: Uuid, path: &str, conditions: &Conditions) -> Result<()> {
        let path = config::dav_path(path).map_err(invalid)?;
        ensure!(!protected(&path) && !path.is_empty(), CoreError::Forbidden);
        let mut tx = self.pool.begin().await?;
        if path.starts_with("calendars/") {
            super::scheduling::admission(&mut tx).await?;
        }
        core::lock_owner(&mut tx, owner).await?;
        let tag: Option<String> =
            sqlx::query_scalar("SELECT etag FROM dav_nodes WHERE owner_id=$1 AND path=$2")
                .bind(owner)
                .bind(&path)
                .fetch_optional(&mut *tx)
                .await?;
        conditions.check(tag.as_deref())?;
        ensure!(tag.is_some(), CoreError::NotFound);
        super::locking::guard(&mut tx, owner, &path, true, true, conditions).await?;
        if path.starts_with("calendars/") {
            let paths:Vec<String>=sqlx::query_scalar("SELECT path FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR starts_with(path,$2||'/')) AND resource_type='VEVENT' ORDER BY path").bind(owner).bind(&path).fetch_all(&mut *tx).await?;
            for event in paths {
                super::scheduling::on_write(self, &mut tx, owner, &event, None).await?;
            }
        }
        let prefix = format!("{path}/");
        let removed:Vec<String>=sqlx::query_scalar("DELETE FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR left(path,length($3))=$3) RETURNING path")
            .bind(owner).bind(&path).bind(prefix).fetch_all(&mut *tx).await?;
        let mut latest = 0;
        for path in removed {
            latest = core::change(&mut tx, owner, "Dav", &path, "destroyed").await?;
        }
        super::locking::removed(&mut tx, owner, &path).await?;
        latest = touch_parents(&mut tx, owner, &path, latest).await?;
        tx.commit().await?;
        self.notify(owner, latest, "Dav");
        Ok(())
    }

    pub async fn dav_patch_properties(
        &self,
        owner: Uuid,
        path: &str,
        patch: &[(String, Option<Value>)],
        conditions: &Conditions,
    ) -> Result<()> {
        let path = config::dav_path(path).map_err(invalid)?;
        ensure!(
            patch.len() <= 256,
            CoreError::Invalid("property update limit exceeded".into())
        );
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        let row: Option<(String, Value)> =
            sqlx::query_as("SELECT etag,properties FROM dav_nodes WHERE owner_id=$1 AND path=$2")
                .bind(owner)
                .bind(&path)
                .fetch_optional(&mut *tx)
                .await?;
        let (tag, mut properties) = row.ok_or(CoreError::NotFound)?;
        conditions.check(Some(&tag))?;
        super::locking::guard(&mut tx, owner, &path, false, false, conditions).await?;
        let map = properties
            .as_object_mut()
            .context("invalid stored resource properties")?;
        for (name, value) in patch {
            if let Some(value) = value {
                map.insert(name.clone(), value.clone());
            } else {
                map.remove(name);
            }
        }
        ensure!(
            serde_json::to_vec(&properties)?.len() <= 256 * 1024,
            CoreError::Invalid("resource properties exceed size limit".into())
        );
        let seq = core::change(&mut tx, owner, "Dav", &path, "updated").await?;
        sqlx::query("UPDATE dav_nodes SET properties=$1,modified_at=now(),change_seq=$2 WHERE owner_id=$3 AND path=$4").bind(properties).bind(seq).bind(owner).bind(&path).execute(&mut *tx).await?;
        let latest = touch_parents(&mut tx, owner, &path, seq).await?;
        tx.commit().await?;
        self.notify(owner, latest, "Dav");
        Ok(())
    }
}

pub(super) async fn touch_parents(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    path: &str,
    mut latest: i64,
) -> Result<i64> {
    let mut path = path;
    while let Some((head, _)) = path.rsplit_once('/') {
        latest = core::change(tx, owner, "Dav", head, "updated").await?;
        sqlx::query("UPDATE dav_nodes SET modified_at=now(),etag=$1,change_seq=$2 WHERE owner_id=$3 AND path=$4 AND collection").bind(auth::token()).bind(latest).bind(owner).bind(head).execute(&mut **tx).await?;
        path = head;
    }
    Ok(latest)
}

pub(super) async fn check_quota(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    delta: i64,
) -> Result<()> {
    crate::storage::check(tx, owner, delta).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn entity_tag_preconditions_are_strong_for_if_match_and_weak_for_if_none_match() {
        assert!(
            Conditions {
                if_match: Some("\"old\"".into()),
                ..Conditions::default()
            }
            .check(Some("new"))
            .is_err()
        );
        assert!(
            Conditions {
                if_match: Some("W/\"same\"".into()),
                ..Conditions::default()
            }
            .check(Some("same"))
            .is_err()
        );
        assert!(
            Conditions {
                if_match: Some("*".into()),
                ..Conditions::default()
            }
            .check(None)
            .is_err()
        );
        assert!(
            Conditions {
                if_none_match: Some("W/\"same\"".into()),
                ..Conditions::default()
            }
            .check(Some("same"))
            .is_err()
        );
        assert!(
            Conditions {
                if_none_match: Some("*".into()),
                ..Conditions::default()
            }
            .check(None)
            .is_ok()
        );
    }
}
