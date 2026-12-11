//! Account-scoped blob grants, shared mail/DAV/spool quotas and bounded cleanup.
use crate::core::{self, App, CoreError};
use anyhow::{Result, ensure};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub async fn check(tx: &mut Transaction<'_, Postgres>, owner: Uuid, delta: i64) -> Result<()> {
    let (quota, used): (i64, i64) =
        sqlx::query_as("SELECT quota_bytes,used_bytes FROM account_storage WHERE id=$1")
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(
        delta <= 0 || used.checked_add(delta).is_some_and(|total| total <= quota),
        CoreError::Quota
    );
    Ok(())
}
pub async fn holds(tx: &mut Transaction<'_, Postgres>, owner: Uuid, blob: Uuid) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND blob_id=$2) OR EXISTS(SELECT 1 FROM queue WHERE owner_id=$1 AND blob_id=$2 AND status='pending') OR EXISTS(SELECT 1 FROM uploads WHERE owner_id=$1 AND blob_id=$2 AND expires_at>now())").bind(owner).bind(blob).fetch_one(&mut **tx).await?)
}
/// A pending/uploaded blob transitions into a message, releasing its extra
/// storage charge. Further message copies still consume their full size.
pub async fn message_delta(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    blob: Uuid,
    size: i64,
) -> Result<i64> {
    let represented: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND blob_id=$2)",
    )
    .bind(owner)
    .bind(blob)
    .fetch_one(&mut **tx)
    .await?;
    Ok(if !represented && holds(tx, owner, blob).await? {
        0
    } else {
        size
    })
}

impl App {
    pub(crate) async fn append_delivery_notice(
        &self,
        owner: Uuid,
        mailbox: Uuid,
        raw: Vec<u8>,
        notice: Uuid,
    ) -> Result<()> {
        ensure!(
            raw.len() <= 16384,
            CoreError::Invalid("delivery notice exceeds size limit".into())
        );
        let parsed = crate::mail::metadata(&raw).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND delivery_notice_id=$2)",
        )
        .bind(owner)
        .bind(notice)
        .fetch_one(&mut *tx)
        .await?;
        if exists {
            return Ok(());
        }
        let blob = core::store_blob(&mut tx, &raw).await?;
        let (id, _, seq) = core::append_tx(
            &mut tx,
            owner,
            mailbox,
            blob,
            &parsed,
            raw.len() as i64,
            &[],
            None,
        )
        .await?;
        sqlx::query("UPDATE messages SET delivery_notice_id=$1 WHERE id=$2")
            .bind(notice)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.notify(owner, seq, "Email");
        Ok(())
    }
    pub async fn storage_usage(&self, owner: Uuid) -> Result<(i64, i64)> {
        Ok(
            sqlx::query_as("SELECT used_bytes,quota_bytes FROM account_storage WHERE id=$1")
                .bind(owner)
                .fetch_one(&self.pool)
                .await?,
        )
    }
    pub async fn upload_blob(
        &self,
        owner: Uuid,
        raw: Vec<u8>,
        content_type: &str,
        name: &str,
    ) -> Result<Uuid> {
        ensure!(
            raw.len() <= self.config.max_message_bytes,
            CoreError::Invalid("upload exceeds message size limit".into())
        );
        ensure!(
            content_type.len() <= 256
                && content_type.is_ascii()
                && !content_type.chars().any(char::is_control)
                && name.len() <= 255
                && !name.chars().any(char::is_control),
            CoreError::Invalid("invalid upload metadata".into())
        );
        let _permit = self
            .transfer_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        sqlx::query("DELETE FROM uploads WHERE owner_id=$1 AND expires_at<=now()")
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        let blob = core::store_blob(&mut tx, &raw).await?;
        let old: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM uploads WHERE owner_id=$1 AND blob_id=$2)",
        )
        .bind(owner)
        .bind(blob)
        .fetch_one(&mut *tx)
        .await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM uploads WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
        ensure!(old || count < 256, CoreError::Quota);
        let delta = if holds(&mut tx, owner, blob).await? {
            0
        } else {
            raw.len() as i64
        };
        check(&mut tx, owner, delta).await?;
        sqlx::query("INSERT INTO uploads(owner_id,blob_id,content_type,name) VALUES($1,$2,$3,$4) ON CONFLICT(owner_id,blob_id) DO UPDATE SET content_type=EXCLUDED.content_type,name=EXCLUDED.name,expires_at=now()+interval '1 day'").bind(owner).bind(blob).bind(content_type).bind(name).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(blob)
    }
    pub async fn download_blob(&self, owner: Uuid, blob: Uuid) -> Result<Vec<u8>> {
        sqlx::query_scalar("SELECT b.raw FROM blobs b WHERE b.id=$2 AND (EXISTS(SELECT 1 FROM messages m WHERE m.owner_id=$1 AND m.blob_id=b.id) OR EXISTS(SELECT 1 FROM uploads a WHERE a.owner_id=$1 AND a.blob_id=b.id AND a.expires_at>now()))").bind(owner).bind(blob).fetch_optional(&self.pool).await?.ok_or_else(||CoreError::NotFound.into())
    }
    pub async fn import_blob(
        &self,
        owner: Uuid,
        blob: Uuid,
        mailbox: Uuid,
        flags: Vec<String>,
    ) -> Result<(Uuid, i64)> {
        let flags = crate::mail::normalize_flags(&flags).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        // The ACL and byte snapshot are checked under the same owner fence as import.
        let raw:Vec<u8>=sqlx::query_scalar("SELECT b.raw FROM blobs b WHERE b.id=$2 AND (EXISTS(SELECT 1 FROM messages m WHERE m.owner_id=$1 AND m.blob_id=b.id) OR EXISTS(SELECT 1 FROM uploads a WHERE a.owner_id=$1 AND a.blob_id=b.id AND a.expires_at>now())) FOR KEY SHARE OF b").bind(owner).bind(blob).fetch_optional(&mut *tx).await?.ok_or(CoreError::NotFound)?;
        ensure!(
            raw.len() <= self.config.max_message_bytes,
            CoreError::Invalid("message size limit exceeded".into())
        );
        let raw = crate::mail::canonicalize(raw).map_err(core::invalid)?;
        ensure!(
            raw.len() <= self.config.max_message_bytes,
            CoreError::Invalid("message size limit exceeded".into())
        );
        let blob = core::store_blob(&mut tx, &raw).await?;
        let parsed = crate::mail::metadata(&raw).map_err(core::invalid)?;
        let (id, uid, seq) = core::append_tx(
            &mut tx,
            owner,
            mailbox,
            blob,
            &parsed,
            raw.len() as i64,
            &flags,
            None,
        )
        .await?;
        tx.commit().await?;
        self.notify(owner, seq, "Email");
        Ok((id, uid))
    }
    /// Delete only unreferenced blobs; KEY SHARE locks in writers make concurrent
    /// creation/import safe. Work is bounded to keep cleanup from starving mail.
    pub async fn collect_blobs(&self) -> Result<u64> {
        let removed=sqlx::query("WITH garbage AS (SELECT id FROM blobs b WHERE NOT EXISTS(SELECT 1 FROM messages m WHERE m.blob_id=b.id) AND NOT EXISTS(SELECT 1 FROM queue q WHERE q.blob_id=b.id) AND NOT EXISTS(SELECT 1 FROM uploads a WHERE a.blob_id=b.id) ORDER BY id FOR UPDATE SKIP LOCKED LIMIT 128) DELETE FROM blobs b USING garbage g WHERE b.id=g.id").execute(&self.pool).await?;
        Ok(removed.rows_affected())
    }
}
