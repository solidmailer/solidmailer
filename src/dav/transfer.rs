use super::{
    content,
    store::{Conditions, DavError, check_quota, parent, protected, touch_parents},
};
use crate::{
    config,
    core::{self, App, CoreError, invalid},
};
use anyhow::{Context, Result, ensure};
use sqlx::Row;
use uuid::Uuid;

impl App {
    #[allow(clippy::too_many_arguments)]
    pub async fn dav_copy_or_move(
        &self,
        owner: Uuid,
        source: &str,
        target: &str,
        moving: bool,
        deep: bool,
        overwrite: bool,
        conditions: &Conditions,
    ) -> Result<bool> {
        let source = config::dav_path(source).map_err(invalid)?;
        let target = config::dav_path(target).map_err(invalid)?;
        ensure!(
            !source.is_empty()
                && !target.is_empty()
                && !protected(&target)
                && (!moving || !protected(&source)),
            CoreError::Forbidden
        );
        ensure!(
            source != target
                && !target.starts_with(&format!("{source}/"))
                && !source.starts_with(&format!("{target}/")),
            CoreError::Conflict
        );
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        let source_row=sqlx::query("SELECT id,collection,content_type,etag,resource_uid FROM dav_nodes WHERE owner_id=$1 AND path=$2").bind(owner).bind(&source).fetch_optional(&mut *tx).await?.ok_or(CoreError::NotFound)?;
        conditions.check(Some(&source_row.get::<String, _>("etag")))?;
        let locks = super::locking::load(&mut tx, owner).await?;
        if let Some(header) = &conditions.dav_if {
            header.check(&mut tx, owner, &locks).await?;
        }
        if moving {
            super::locking::guard(&mut tx, owner, &source, true, true, conditions).await?;
        }
        let parent = parent(&target).map_err(invalid)?;
        let parent_type: Option<String> = sqlx::query_scalar(
            "SELECT content_type FROM dav_nodes WHERE owner_id=$1 AND path=$2 AND collection",
        )
        .bind(owner)
        .bind(parent)
        .fetch_optional(&mut *tx)
        .await?;
        let parent_type = parent_type.ok_or(CoreError::Conflict)?;
        let collection: bool = source_row.get("collection");
        let source_type: String = source_row.get("content_type");
        if collection {
            ensure!(
                !matches!(parent_type.as_str(), "text/calendar" | "text/vcard"),
                CoreError::Conflict
            );
            ensure!(
                source_type != "text/calendar" || target.starts_with("calendars/"),
                CoreError::Forbidden
            );
            ensure!(
                source_type != "text/vcard" || target.starts_with("addressbooks/"),
                CoreError::Forbidden
            );
        } else {
            ensure!(
                !matches!(parent, "calendars" | "addressbooks"),
                CoreError::Conflict
            );
        }
        let existing: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM dav_nodes WHERE owner_id=$1 AND path=$2)",
        )
        .bind(owner)
        .bind(&target)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(overwrite || !existing, DavError::Precondition);
        // HTTP preconditions apply to the source; tagged If conditions may also
        // cover the destination. Lock requirements apply to every affected tree.
        let target_conditions = Conditions {
            dav_if: conditions.dav_if.clone(),
            ..Conditions::default()
        };
        super::locking::guard(&mut tx, owner, &target, true, true, &target_conditions).await?;
        let source_prefix = format!("{source}/");
        let target_prefix = format!("{target}/");
        let source_paths:Vec<String>=sqlx::query_scalar("SELECT path FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR ($4 AND left(path,length($3))=$3)) ORDER BY path").bind(owner).bind(&source).bind(&source_prefix).bind(deep||moving).fetch_all(&mut *tx).await?;
        let source_size:i64=sqlx::query_scalar("SELECT COALESCE(sum(octet_length(content)),0)::bigint FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR ($4 AND left(path,length($3))=$3))").bind(owner).bind(&source).bind(&source_prefix).bind(deep||moving).fetch_one(&mut *tx).await?;
        // A rename can change the attachment policy even for unchanged bytes.
        if !collection && target.starts_with("files/") {
            let av = crate::antivirus::scoped(&mut *tx, Some(owner)).await?;
            if av.webdav {
                let content: Vec<u8> = sqlx::query_scalar(
                    "SELECT content FROM dav_nodes WHERE owner_id=$1 AND path=$2",
                )
                .bind(owner)
                .bind(&source)
                .fetch_one(&mut *tx)
                .await?;
                self.av_check(
                    &av,
                    crate::antivirus::Source::Webdav,
                    None,
                    &content,
                    Some((&target, &source_type)),
                )
                .await?;
            }
        }
        let mut metadata = None;
        if !collection && matches!(parent_type.as_str(), "text/calendar" | "text/vcard") {
            let raw: Vec<u8> =
                sqlx::query_scalar("SELECT content FROM dav_nodes WHERE owner_id=$1 AND path=$2")
                    .bind(owner)
                    .bind(&source)
                    .fetch_one(&mut *tx)
                    .await?;
            let typed = parent_type.clone();
            metadata = Some(
                tokio::task::spawn_blocking(move || {
                    if typed == "text/calendar" {
                        content::calendar(&raw)
                    } else {
                        content::card(&raw)
                    }
                })
                .await?
                .map_err(invalid)?,
            );
            let duplicate:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM dav_nodes WHERE owner_id=$1 AND parent_path=$2 AND resource_uid=$3 AND path<>$4 AND (NOT $5 OR path<>$6))").bind(owner).bind(parent).bind(&metadata.as_ref().context("missing calendar metadata")?.uid).bind(&target).bind(moving).bind(&source).fetch_one(&mut *tx).await?;
            ensure!(
                !duplicate,
                DavError::UidConflict(if metadata.as_ref().is_some_and(|m| m.kind == "VCARD") {
                    super::props::CARD
                } else {
                    super::props::CAL
                })
            );
        }
        let replaced_size:i64=sqlx::query_scalar("SELECT COALESCE(sum(octet_length(content)),0)::bigint FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR left(path,length($3))=$3)").bind(owner).bind(&target).bind(&target_prefix).fetch_one(&mut *tx).await?;
        if !moving && source_size > replaced_size {
            self.check_space(&mut tx, source_size as u64).await?;
        }
        check_quota(
            &mut tx,
            owner,
            if moving {
                -replaced_size
            } else {
                source_size - replaced_size
            },
        )
        .await?;
        let replaced:Vec<String>=sqlx::query_scalar("DELETE FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR left(path,length($3))=$3) RETURNING path").bind(owner).bind(&target).bind(&target_prefix).fetch_all(&mut *tx).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM dav_nodes WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
        ensure!(
            moving || count + source_paths.len() as i64 <= 10000,
            CoreError::Invalid("resource count limit exceeded".into())
        );
        if moving {
            super::locking::removed(&mut tx, owner, &source).await?;
            sqlx::query("UPDATE dav_nodes SET path=$4||substring(path from length($2)+1),modified_at=now() WHERE owner_id=$1 AND (path=$2 OR left(path,length($3))=$3)").bind(owner).bind(&source).bind(&source_prefix).bind(&target).execute(&mut *tx).await?;
        } else {
            sqlx::query("INSERT INTO dav_nodes(id,owner_id,path,collection,content,content_type,properties,resource_uid,resource_type,start_at,end_at,search_text,etag) SELECT gen_random_uuid(),owner_id,$4||substring(path from length($2)+1),collection,content,content_type,properties,resource_uid,resource_type,start_at,end_at,search_text,etag FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR ($5 AND left(path,length($3))=$3))")
                .bind(owner).bind(&source).bind(&source_prefix).bind(&target).bind(deep).execute(&mut *tx).await?;
        }
        if !collection {
            let content_type = match parent_type.as_str() {
                "text/calendar" => "text/calendar",
                "text/vcard" => "text/vcard",
                _ => source_type.as_str(),
            };
            sqlx::query("UPDATE dav_nodes SET content_type=$1,resource_uid=$2,resource_type=$3,start_at=$4,end_at=$5,search_text=$6 WHERE owner_id=$7 AND path=$8")
                .bind(content_type).bind(metadata.as_ref().map(|m|&m.uid)).bind(metadata.as_ref().map(|m|&m.kind)).bind(metadata.as_ref().and_then(|m|m.start)).bind(metadata.as_ref().and_then(|m|m.end)).bind(metadata.as_ref().map(|m|m.text.to_lowercase()).unwrap_or_default()).bind(owner).bind(&target).execute(&mut *tx).await?;
        }
        let mut latest = 0;
        for path in replaced {
            core::change(&mut tx, owner, "Dav", &path, "destroyed").await?;
        }
        for old in source_paths {
            if moving {
                core::change(&mut tx, owner, "Dav", &old, "destroyed").await?;
            }
            let new = format!("{target}{}", &old[source.len()..]);
            latest = core::change(&mut tx, owner, "Dav", &new, "created").await?;
            sqlx::query("UPDATE dav_nodes SET change_seq=$1 WHERE owner_id=$2 AND path=$3")
                .bind(latest)
                .bind(owner)
                .bind(new)
                .execute(&mut *tx)
                .await?;
        }
        if moving {
            latest = touch_parents(&mut tx, owner, &source, latest).await?;
        }
        latest = touch_parents(&mut tx, owner, &target, latest).await?;
        tx.commit().await?;
        self.notify(owner, latest, "Dav");
        Ok(!existing)
    }
}
