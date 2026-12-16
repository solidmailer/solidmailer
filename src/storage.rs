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
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND blob_id=$2) OR EXISTS(SELECT 1 FROM queue WHERE owner_id=$1 AND blob_id=$2 AND status='pending')").bind(owner).bind(blob).fetch_one(&mut **tx).await?)
}
/// A pending queued blob transitions into a message, releasing its extra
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

#[derive(Debug, thiserror::Error)]
#[error("The server data volume has reached the configured reserve")]
pub struct DiskReserve;

impl App {
    /// Keep a local headroom for recovery and queues. A remote PostgreSQL
    /// host has its own volume and should be monitored independently.
    pub(crate) async fn check_space(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        bytes: u64,
    ) -> Result<()> {
        let reserve: i32 =
            sqlx::query_scalar("SELECT reserve_mib FROM traffic_policy WHERE singleton")
                .fetch_one(&mut **tx)
                .await?;
        crate::volumes::mail_space(&self.config, reserve, bytes)
    }

    pub(crate) async fn write_blob(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        raw: &[u8],
    ) -> Result<Uuid> {
        self.check_space(tx, raw.len() as u64).await?;
        core::store_blob(tx, raw).await
    }

    // The shared writers still generate native tombstones when the optional
    // Exchange endpoints are disabled. Keep that metadata bounded in every build.
    pub(crate) async fn collect_exchange_state(&self) -> Result<()> {
        let owners:Vec<uuid::Uuid>=sqlx::query_scalar("SELECT owner_id FROM(SELECT owner_id FROM exchange_objects WHERE deleted AND modified_at<now()-interval '30 days' UNION SELECT owner_id FROM exchange_devices WHERE seen_at<now()-interval '30 days' UNION SELECT owner_id FROM exchange_client_requests WHERE created_at<now()-interval '7 days' UNION SELECT c.owner_id FROM exchange_device_collections c WHERE NOT EXISTS(SELECT 1 FROM mailboxes m WHERE m.owner_id=c.owner_id AND m.id=c.collection_id) AND NOT EXISTS(SELECT 1 FROM dav_nodes d WHERE d.owner_id=c.owner_id AND d.id=c.collection_id AND d.collection)) owners ORDER BY owner_id LIMIT 100").fetch_all(&self.pool).await?;
        for owner in owners {
            let mut tx = self.pool.begin().await?;
            sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
                .bind(owner)
                .fetch_optional(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM exchange_objects WHERE id IN(SELECT id FROM exchange_objects WHERE owner_id=$1 AND deleted AND modified_at<now()-interval '30 days' ORDER BY id LIMIT 1000)").bind(owner).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM exchange_client_requests WHERE (owner_id,device_id,command,request_id) IN(SELECT owner_id,device_id,command,request_id FROM exchange_client_requests WHERE owner_id=$1 AND created_at<now()-interval '7 days' LIMIT 1000)").bind(owner).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM exchange_device_collections c WHERE c.owner_id=$1 AND NOT EXISTS(SELECT 1 FROM mailboxes m WHERE m.owner_id=$1 AND m.id=c.collection_id) AND NOT EXISTS(SELECT 1 FROM dav_nodes d WHERE d.owner_id=$1 AND d.id=c.collection_id AND d.collection)").bind(owner).execute(&mut *tx).await?;
            sqlx::query(
                "DELETE FROM exchange_devices WHERE owner_id=$1 AND seen_at<now()-interval '30 days'",
            )
            .bind(owner)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
        }
        Ok(())
    }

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
        let blob = self.write_blob(&mut tx, &raw).await?;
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
    pub async fn upload_storage_usage(&self, owner: Uuid) -> Result<(i64, i64)> {
        let bytes:i64=sqlx::query_scalar("SELECT COALESCE(sum(octet_length(b.raw)),0)::bigint FROM uploads a JOIN blobs b ON b.id=a.blob_id WHERE a.owner_id=$1 AND a.expires_at>now()").bind(owner).fetch_one(&self.pool).await?;
        Ok((bytes, (self.config.max_message_bytes as i64) * 4))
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
        let blob = self.write_blob(&mut tx, &raw).await?;
        let quota = (self.config.max_message_bytes as i64) * 4;
        let uploads:Vec<(Uuid,i64)>=sqlx::query_as("SELECT a.blob_id,octet_length(b.raw)::bigint FROM uploads a JOIN blobs b ON b.id=a.blob_id WHERE a.owner_id=$1 AND a.blob_id<>$2 ORDER BY a.created_at,a.blob_id").bind(owner).bind(blob).fetch_all(&mut *tx).await?;
        let mut bytes = uploads.iter().map(|row| row.1).sum::<i64>();
        let mut count = uploads.len();
        for (old, size) in uploads {
            if bytes + raw.len() as i64 <= quota && count < 256 {
                break;
            }
            sqlx::query("DELETE FROM uploads WHERE owner_id=$1 AND blob_id=$2")
                .bind(owner)
                .bind(old)
                .execute(&mut *tx)
                .await?;
            bytes -= size;
            count -= 1;
        }
        ensure!(
            bytes + raw.len() as i64 <= quota && count < 256,
            CoreError::Quota
        );
        sqlx::query("INSERT INTO uploads(owner_id,blob_id,content_type,name) VALUES($1,$2,$3,$4) ON CONFLICT(owner_id,blob_id) DO UPDATE SET content_type=EXCLUDED.content_type,name=EXCLUDED.name,created_at=now(),expires_at=now()+interval '1 day'").bind(owner).bind(blob).bind(content_type).bind(name).execute(&mut *tx).await?;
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
        let blob = self.write_blob(&mut tx, &raw).await?;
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
        let pressure = crate::volumes::status(
            &self.config,
            self.traffic_policy().await?.storage_warning_percent,
        )
        .iter()
        .any(|v| v.warning);
        let mut removed = 0;
        let start = std::time::Instant::now();
        for _ in 0..if pressure { 128 } else { 32 } {
            let mut tx = self.pool.begin().await?;
            // Lock bytes and candidate together. A concurrent release either
            // precedes the fresh reference check or enqueues another pass.
            let ids: Vec<Uuid> = sqlx::query_scalar(
                "SELECT c.id FROM blob_candidates c JOIN blobs b USING(id)
                ORDER BY c.id FOR UPDATE OF b,c SKIP LOCKED LIMIT 256",
            )
            .fetch_all(&mut *tx)
            .await?;
            if !ids.is_empty() {
                removed+=sqlx::query("DELETE FROM blobs WHERE id IN (SELECT id FROM reclaimable_blobs WHERE id=ANY($1))")
                    .bind(&ids).execute(&mut *tx).await?.rows_affected();
                sqlx::query("DELETE FROM blob_candidates WHERE id=ANY($1)")
                    .bind(&ids)
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await?;
            if ids.len() < 256 || start.elapsed().as_secs() >= if pressure { 15 } else { 3 } {
                break;
            }
            tokio::task::yield_now().await;
        }
        Ok(removed)
    }
}
