//! Only a final unlink retains a message. The normal store owns quota, flags and change events.
use crate::{
    core::{self, App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;
use uuid::Uuid;

#[derive(Clone, Copy, Deserialize, Serialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Retention {
    pub trash_days: i32,
    pub junk_days: i32,
    pub recover_days: i32,
    pub limit_mib: i32,
}
impl App {
    pub async fn retention(&self) -> Result<Retention> {
        Ok(sqlx::query_as("SELECT * FROM retention")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn set_retention(&self, actor: &User, p: Retention) -> Result<()> {
        ensure!(
            (0..=3650).contains(&p.trash_days)
                && (0..=3650).contains(&p.junk_days)
                && (0..=365).contains(&p.recover_days)
                && (0..=1048576).contains(&p.limit_mib),
            invalid("Invalid retention period or storage limit")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        sqlx::query("UPDATE retention SET trash_days=$1,junk_days=$2,recover_days=$3,limit_mib=$4")
            .bind(p.trash_days)
            .bind(p.junk_days)
            .bind(p.recover_days)
            .bind(p.limit_mib)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE deleted_mail SET expires_at=deleted_at+make_interval(days=>$1) WHERE expires_at>deleted_at+make_interval(days=>$1)")
            .bind(p.recover_days).execute(&mut *tx).await?;
        sqlx::query("SELECT sm_trim_deleted(owner_id,$1) FROM deleted_usage WHERE bytes>$1")
            .bind(i64::from(p.limit_mib) * 1048576)
            .execute(&mut *tx)
            .await?;
        directory::audit(&mut tx, actor, "retention.updated", "").await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn deleted_mail(&self, actor: &User, search: &str) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        ensure!(search.len() <= 500, invalid("Shorten the search"));
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',d.id,'email',u.email,'subject',d.subject,'sender',d.sender,'size',d.size,'received_at',d.received_at,'deleted_at',d.deleted_at,'expires_at',d.expires_at)
            FROM deleted_mail d JOIN users u ON u.id=d.owner_id WHERE d.expires_at>now() AND ($1='' OR strpos(lower(u.email||' '||d.subject||' '||d.sender),lower($1))>0)
            ORDER BY d.deleted_at DESC,d.id LIMIT 100").bind(search.trim()).fetch_all(&self.pool).await?)
    }

    pub async fn recover_mail(&self, actor: &User, id: Uuid) -> Result<()> {
        let _slot = self.transfer_slots.acquire().await?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let owner: Uuid = sqlx::query_scalar("SELECT owner_id FROM deleted_mail WHERE id=$1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(CoreError::NotFound)?;
        core::lock_owner(&mut tx, owner).await?;
        let row=sqlx::query("SELECT d.blob_id,b.raw,m.id,d.received_at FROM deleted_mail d JOIN blobs b ON b.id=d.blob_id JOIN mailboxes m ON m.owner_id=d.owner_id AND m.role='inbox' WHERE d.owner_id=$1 AND d.id=$2 AND d.expires_at>clock_timestamp() FOR UPDATE OF d")
            .bind(owner).bind(id).fetch_optional(&mut *tx).await?.ok_or(CoreError::NotFound)?;
        let raw: Vec<u8> = row.get("raw");
        let meta = crate::mail::metadata(&raw)?;
        self.check_space(&mut tx, 0).await?;
        let (_, _, seq) = core::append_tx(
            &mut tx,
            owner,
            row.get("id"),
            row.get("blob_id"),
            &meta,
            raw.len() as i64,
            &[],
            Some(row.get("received_at")),
        )
        .await?;
        sqlx::query("DELETE FROM deleted_mail WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        directory::audit(&mut tx, actor, "message.recovered", &id.to_string()).await?;
        tx.commit().await?;
        self.notify(owner, seq, "Email");
        Ok(())
    }

    pub async fn expire_mail(&self) -> Result<()> {
        sqlx::query("DELETE FROM deleted_mail WHERE id IN (SELECT id FROM deleted_mail WHERE expires_at<=now() ORDER BY expires_at LIMIT 2000 FOR UPDATE SKIP LOCKED)").execute(&self.pool).await?;
        let folders:Vec<(Uuid,Uuid)>=sqlx::query_as("SELECT b.owner_id,b.id FROM mailboxes b JOIN users u ON u.id=b.owner_id CROSS JOIN retention p CROSS JOIN LATERAL
          (SELECT entered_at FROM mailbox_messages WHERE mailbox_id=b.id ORDER BY entered_at LIMIT 1) oldest
          WHERE u.active AND oldest.entered_at <= now()-make_interval(days=>nullif(CASE b.role WHEN 'trash' THEN p.trash_days WHEN 'junk' THEN p.junk_days END,0))
          ORDER BY oldest.entered_at LIMIT 12").fetch_all(&self.pool).await?;
        for (owner, folder) in folders {
            let mut tx = self.pool.begin().await?;
            core::lock_owner(&mut tx, owner).await?;
            let ids:Vec<Uuid>=sqlx::query_scalar("SELECT message_id FROM mailbox_messages mm JOIN mailboxes b ON b.id=mm.mailbox_id CROSS JOIN retention p
              WHERE b.owner_id=$1 AND b.id=$2 AND mm.entered_at<=now()-make_interval(days=>nullif(CASE b.role WHEN 'trash' THEN p.trash_days WHEN 'junk' THEN p.junk_days END,0))
              ORDER BY entered_at LIMIT 250").bind(owner).bind(folder).fetch_all(&mut *tx).await?;
            if !ids.is_empty() {
                let seq = core::unlink_tx(&mut tx, owner, folder, &ids).await?;
                tx.commit().await?;
                self.notify(owner, seq, "Email");
            }
        }
        Ok(())
    }
}
