//! Managed backups. A single database lease covers manual and scheduled jobs.
mod archive;
mod full;
pub use full::restore_server;
mod remote;
mod restore;
pub use archive::unlock;
pub use remote::Storage;

use crate::{
    core::{self, App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;
#[derive(Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub schedule: String,
    pub hour_utc: i32,
    pub retention: i32,
    #[sqlx(json(nullable))]
    pub storage: Option<Storage>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Create,
    Verify { snapshot: Uuid },
    Restore { snapshot: Uuid, mailbox: String },
}
impl App {
    fn archive_path(&self, id: Uuid) -> PathBuf {
        self.config
            .data_dir
            .join("backups")
            .join(format!("{id}.smbak"))
    }
    fn recovery_path(&self) -> PathBuf {
        self.config.data_dir.join("backup-recovery.key")
    }
    async fn schedule(&self) -> Result<Schedule> {
        Ok(sqlx::query_as("SELECT * FROM snapshot_policy")
            .fetch_one(&self.pool)
            .await?)
    }
    pub async fn backup_status(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let policy = self.schedule().await?;
        let jobs: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(j) FROM snapshot_jobs j ORDER BY created_at DESC LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(
            json!({"health":self.backup_health().await?,"settings":policy,"jobs":jobs,"directory":self.config.data_dir.join("backups"),"key":self.recovery_path(),"key_created":self.recovery_path().is_file()}),
        )
    }
    pub(crate) async fn set_backup_policy(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        policy: Schedule,
    ) -> Result<()> {
        ensure!(
            matches!(policy.schedule.as_str(), "off" | "daily" | "weekly")
                && (0..24).contains(&policy.hour_utc)
                && (1..=365).contains(&policy.retention),
            invalid("Invalid backup schedule")
        );
        if let Some(s) = &policy.storage {
            s.validate()?;
            if !s.secret.is_empty() {
                self.save_service_secret(tx, "s3", Some(&s.secret)).await?;
            } else {
                ensure!(
                    sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS(SELECT 1 FROM snapshot_policy WHERE storage=$1)"
                    )
                    .bind(json!(s))
                    .fetch_one(&mut **tx)
                    .await?,
                    invalid("Enter the secret for this storage destination")
                );
            }
        } else {
            self.save_service_secret(tx, "s3", None).await?;
        }
        sqlx::query("UPDATE snapshot_policy SET schedule=$1,hour_utc=$2,retention=$3,storage=$4")
            .bind(policy.schedule)
            .bind(policy.hour_utc)
            .bind(policy.retention)
            .bind(policy.storage.map(|s| json!(s)))
            .execute(&mut **tx)
            .await?;
        Ok(())
    }
    pub(crate) async fn backup_health(&self) -> Result<Value> {
        let policy = self.schedule().await?;
        let remote = policy.storage.as_ref().map(|s| s.id());
        let latest:Option<chrono::DateTime<chrono::Utc>>=sqlx::query_scalar("SELECT max(created_at) FROM snapshot_jobs WHERE remote=$1 AND remote_pruned_at IS NULL AND verified_at IS NOT NULL")
            .bind(&remote).fetch_one(&self.pool).await?;
        let age = if policy.schedule == "weekly" { 192 } else { 30 };
        let offsite = if remote.is_none() {
            "disabled"
        } else if latest.is_none() {
            "missing"
        } else if latest.is_some_and(|t| t < chrono::Utc::now() - chrono::Duration::hours(age)) {
            "stale"
        } else {
            "verified"
        };
        Ok(json!({"offsite":offsite,"last_offsite":latest,"schedule":policy.schedule}))
    }
    pub async fn backup_schedule(&self, actor: &User, policy: Schedule) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        self.set_backup_policy(&mut tx, policy).await?;
        directory::audit(&mut tx, actor, "backups.updated", "").await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn queue_backup(&self, actor: &User, request: Request) -> Result<Uuid> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let id = Uuid::new_v4();
        let (action, snapshot, target) = match request {
            Request::Create => ("create", id, None),
            Request::Verify { snapshot } => ("verify", snapshot, None),
            Request::Restore { snapshot, mailbox } => (
                "restore",
                snapshot,
                Some(crate::config::email(&mailbox).map_err(invalid)?),
            ),
        };
        let owner: Option<Uuid> = if let Some(address) = &target {
            Some(
                sqlx::query_scalar("SELECT id FROM users WHERE email=$1 AND active")
                    .bind(address)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or(CoreError::NotFound)?,
            )
        } else {
            None
        };
        if action != "create" {
            ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM snapshot_jobs WHERE id=$1 AND action='create' AND pruned_at IS NULL AND verified_at IS NOT NULL)").bind(snapshot).fetch_one(&mut *tx).await?,CoreError::NotFound);
        }
        let queued=sqlx::query("INSERT INTO snapshot_jobs(id,action,snapshot,owner_id,address) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
            .bind(id).bind(action).bind(snapshot).bind(owner).bind(&target).execute(&mut *tx).await?;
        ensure!(
            queued.rows_affected() == 1,
            invalid("A backup operation is already in progress")
        );
        directory::audit(
            &mut tx,
            actor,
            &format!("backups.{action}"),
            &snapshot.to_string(),
        )
        .await?;
        tx.commit().await?;
        Ok(id)
    }
    async fn scheduled_backup(&self) -> Result<()> {
        let id = Uuid::new_v4();
        sqlx::query("WITH slot AS (SELECT now() AT TIME ZONE 'UTC' AS current), started AS (
            INSERT INTO snapshot_jobs(id,action,snapshot)
            SELECT $1,'create',$1 FROM snapshot_policy,slot WHERE schedule<>'off' AND last_slot IS DISTINCT FROM current::date
            AND extract(hour FROM current)>=hour_utc AND (schedule='daily' OR extract(isodow FROM current)=7)
            ON CONFLICT DO NOTHING RETURNING id)
            UPDATE snapshot_policy SET last_slot=(now() AT TIME ZONE 'UTC')::date WHERE EXISTS(SELECT 1 FROM started)")
            .bind(id).execute(&self.pool).await?;
        Ok(())
    }
    pub async fn run_backup_jobs(&self) -> Result<()> {
        use sqlx::Connection;
        let mut connection = crate::db::maintenance(&self.config).await?;
        if !sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock(833742944)")
            .fetch_one(&mut connection)
            .await?
        {
            return Ok(());
        }
        sqlx::query("UPDATE snapshot_jobs SET status='failed',finished_at=now(),message='Interrupted. Retry the operation.' WHERE status='running'").execute(&self.pool).await?;
        self.scheduled_backup().await?;
        let Some(row)=sqlx::query("UPDATE snapshot_jobs SET status='running',started_at=now() WHERE status='pending' RETURNING *").fetch_optional(&self.pool).await? else{return Ok(())};
        let id: Uuid = row.get("id");
        let result = self.execute_snapshot(&row).await;
        let message = if result.is_err() {
            Some("Check free space, recovery key, PostgreSQL tools and storage settings.")
        } else {
            None
        };
        sqlx::query("UPDATE snapshot_jobs SET status=$2,finished_at=now(),message=$3 WHERE id=$1")
            .bind(id)
            .bind(if result.is_ok() { "complete" } else { "failed" })
            .bind(message)
            .execute(&self.pool)
            .await?;
        connection.close().await?;
        if result.is_err() {
            self.alert(
                None,
                "Backup error",
                "A backup operation failed. Review Backups and server logs.",
            )
            .await?;
        }
        result
    }
    async fn execute_snapshot(&self, row: &sqlx::postgres::PgRow) -> Result<()> {
        let job: Uuid = row.get("id");
        let snapshot: Uuid = row.get("snapshot");
        let action: String = row.get("action");
        let dest = self.archive_path(snapshot);
        let root = dest.parent().unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(root)?;
        ensure!(
            fs::symlink_metadata(root)?.is_dir(),
            "Invalid backup directory"
        );
        let tmp = tempfile::Builder::new()
            .prefix(".snapshot-")
            .tempdir_in(root)?;
        let key = self.recovery_path();
        let mut tx = self.pool.begin().await?;
        let estimate: i64 = sqlx::query_scalar("SELECT pg_database_size(current_database())")
            .fetch_one(&mut *tx)
            .await?;
        let reserve: i32 = sqlx::query_scalar("SELECT reserve_mib FROM traffic_policy")
            .fetch_one(&mut *tx)
            .await?;
        let source_size = if action == "create" {
            0
        } else {
            fs::metadata(&dest)?.len()
        };
        crate::volumes::require(
            root,
            reserve,
            (estimate as u64).max(source_size).saturating_mul(3),
        )?;
        tx.commit().await?;
        if action == "create" {
            let plain = tmp.path().join("source.tar.gz");
            crate::backup::create_archive(&self.config, &plain, true).await?;
            let output = tmp.path().join("encrypted");
            let recovery = key.clone();
            tokio::task::spawn_blocking(move || -> Result<()> {
                archive::encrypt(&plain, &output, &recovery)?;
                fs::remove_file(plain)?;
                Ok(())
            })
            .await??;
        }
        let input = if action == "create" {
            tmp.path().join("encrypted")
        } else {
            dest.clone()
        };
        let work = tmp.path().to_owned();
        tokio::task::spawn_blocking(move || archive::verify(&input, &key, &work)).await??;
        if action == "create" {
            fs::hard_link(tmp.path().join("encrypted"), &dest)?;
            fs::File::open(root)?.sync_all()?;
            sqlx::query("UPDATE snapshot_jobs SET bytes=$2,verified_at=now() WHERE id=$1")
                .bind(job)
                .bind(fs::metadata(&dest)?.len() as i64)
                .execute(&self.pool)
                .await?;
            drop(tmp);
            let mut policy = self.schedule().await?;
            // Local and remote retention count independently verified archives.
            // A storage outage must neither fill the mail disk nor prune the last
            // recoverable objects at the destination.
            self.prune_backups(&policy).await?;
            if let Some(s) = &mut policy.storage {
                let stored:Vec<u8>=sqlx::query_scalar("SELECT value FROM service_secrets,snapshot_policy WHERE purpose='s3' AND storage=$1").bind(json!(s)).fetch_one(&self.pool).await?;
                let key = self.credential_key.unprotect("s3", &stored)?;
                s.secret = std::str::from_utf8(&key)?.to_owned();
                remote::upload(s, job, &dest).await?;
                sqlx::query("UPDATE snapshot_jobs SET remote=$2 WHERE id=$1")
                    .bind(job)
                    .bind(s.id())
                    .execute(&self.pool)
                    .await?;
                let old: Vec<Uuid> = sqlx::query_scalar(
                    "SELECT id FROM snapshot_jobs WHERE remote=$1 AND remote_pruned_at IS NULL
                     ORDER BY created_at DESC OFFSET $2",
                )
                .bind(s.id())
                .bind(policy.retention as i64)
                .fetch_all(&self.pool)
                .await?;
                for id in old {
                    remote::remove(s, id).await?;
                    sqlx::query("UPDATE snapshot_jobs SET remote_pruned_at=now() WHERE id=$1")
                        .bind(id)
                        .execute(&self.pool)
                        .await?;
                }
            }
        } else {
            sqlx::query("UPDATE snapshot_jobs SET verified_at=now() WHERE id=$1 OR id=$2")
                .bind(snapshot)
                .bind(job)
                .execute(&self.pool)
                .await?;
            if action == "restore" {
                restore::mailbox(
                    self,
                    tmp.path(),
                    job,
                    snapshot,
                    row.get("owner_id"),
                    row.get("address"),
                )
                .await?;
            }
        }
        Ok(())
    }
    async fn prune_backups(&self, policy: &Schedule) -> Result<()> {
        let old: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM snapshot_jobs WHERE action='create' AND verified_at IS NOT NULL AND pruned_at IS NULL ORDER BY created_at DESC OFFSET $1")
            .bind(policy.retention as i64).fetch_all(&self.pool).await?;
        for id in old {
            match fs::remove_file(self.archive_path(id)) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            sqlx::query("UPDATE snapshot_jobs SET pruned_at=now() WHERE id=$1")
                .bind(id)
                .execute(&self.pool)
                .await?;
            sqlx::query("DELETE FROM restored_messages WHERE snapshot=$1")
                .bind(id)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }
}
pub(crate) async fn worker(app: Arc<App>) {
    loop {
        let due=sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM snapshot_jobs WHERE status IN ('pending','running')) OR
             EXISTS(SELECT 1 FROM snapshot_policy WHERE schedule<>'off' AND last_slot IS DISTINCT FROM (now() AT TIME ZONE 'UTC')::date
             AND hour_utc<=extract(hour FROM now() AT TIME ZONE 'UTC') AND (schedule='daily' OR extract(isodow FROM now() AT TIME ZONE 'UTC')=7))").fetch_one(&app.pool).await;
        if matches!(due, Ok(true))
            && let Err(e) = app.run_backup_jobs().await
        {
            tracing::error!(error=%e,"Backup operation failed");
        }
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    }
}
