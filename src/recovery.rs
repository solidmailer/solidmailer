//! Offline completion of a PostgreSQL/file restore. Never infer recovery from
//! ordinary restarts or updates: those must preserve existing client identities.
use crate::{config::Config, db};
use anyhow::{Result, ensure};
use serde::Serialize;
use sqlx::Connection;
use std::time::Duration;

#[derive(Debug, Serialize)]
pub struct Report {
    pub accounts: u64,
    pub mailboxes: u64,
    pub uid_validity: u32,
    pub held_deliveries: u64,
    pub held_schedules: u64,
    pub revoked_sessions: u64,
}

/// Call only after restoring into an offline destination. A shared lease on
/// every application connection excludes recovery while a server/CLI is live.
/// The caller may supply the last source-server UIDVALIDITY high-water mark,
/// particularly when recovering after a clock rollback.
pub async fn complete(config: &Config, validity_floor: Option<u32>) -> Result<Report> {
    config.validate()?;
    let mut connection = db::unfenced(config).await?;
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(db::RECOVERY_LOCK)
        .fetch_one(&mut connection)
        .await?;
    ensure!(
        acquired,
        "Stop solidMailer and other database CLI operations before completing a restore"
    );
    finish(config, validity_floor, connection).await
}

pub(crate) async fn finish(
    config: &Config,
    validity_floor: Option<u32>,
    mut connection: sqlx::PgConnection,
) -> Result<Report> {
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.set_ignore_missing(true);
    migrations.run(&mut connection).await?;
    let mut tx = connection.begin().await?;
    sqlx::raw_sql("SET LOCAL statement_timeout='5min'; SET LOCAL lock_timeout='10s'")
        .execute(&mut *tx)
        .await?;
    let generation: i32 =
        sqlx::query_scalar("SELECT database_schema FROM settings WHERE singleton FOR UPDATE")
            .fetch_one(&mut *tx)
            .await?;
    ensure!(
        generation == db::DATABASE_SCHEMA as i32,
        "Unsupported database compatibility generation {generation}"
    );
    let credential: Option<(uuid::Uuid, uuid::Uuid, Vec<u8>)> = sqlx::query_as(
        "SELECT owner_id,id,ntlm_verifier FROM app_passwords WHERE ntlm_verifier IS NOT NULL ORDER BY id LIMIT 1",
    ).fetch_optional(&mut *tx).await?;
    if let Some((owner, id, encrypted)) = credential {
        let key = crate::credentials::Key::existing(&config.data_dir)?;
        let mut secret = key.open_secret(owner, id, &encrypted)?;
        secret.fill(0);
    }
    let integration_key = crate::credentials::Key::existing(&config.data_dir).ok();
    crate::integrations::validate_key(&mut tx, integration_key.as_ref()).await?;
    let previous: i64 = sqlx::query_scalar("SELECT greatest(COALESCE((SELECT max(uid_validity) FROM mailboxes),0),(SELECT last_value FROM mailboxes_uid_validity_seq))")
        .fetch_one(&mut *tx).await?;
    let second = chrono::Utc::now().timestamp();
    let validity = previous.max(i64::from(validity_floor.unwrap_or(0))) + 1;
    let validity = validity.max(second);
    let mailbox_count: i64 = sqlx::query_scalar("SELECT count(*) FROM mailboxes")
        .fetch_one(&mut *tx)
        .await?;
    let last_validity = validity + mailbox_count.max(1) - 1;
    ensure!(
        last_validity > 0 && last_validity <= i64::from(u32::MAX),
        "IMAP UIDVALIDITY space is exhausted"
    );
    let uid_validity = u32::try_from(last_validity)?;
    let accounts = sqlx::query("UPDATE users SET sync_identity=gen_random_uuid()")
        .execute(&mut *tx)
        .await?
        .rows_affected();
    sqlx::query("UPDATE settings SET nspi_guid=gen_random_uuid(),updated_at=now() WHERE singleton")
        .execute(&mut *tx)
        .await?;
    // Distinct values also prevent a folder renamed into another deleted
    // folder's name from aliasing that name's previously cached UID tuple.
    let mailboxes = sqlx::query("WITH recovered AS (SELECT id,row_number() OVER(ORDER BY owner_id,id)-1 ordinal FROM mailboxes) UPDATE mailboxes m SET uid_validity=$1+r.ordinal FROM recovered r WHERE m.id=r.id")
        .bind(validity)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    sqlx::query("SELECT setval('mailboxes_uid_validity_seq',$1,true)")
        .bind(last_validity)
        .execute(&mut *tx)
        .await?;
    let revoked_sessions = sqlx::query("DELETE FROM sessions")
        .execute(&mut *tx)
        .await?
        .rows_affected();
    sqlx::raw_sql(
        "DELETE FROM console_sessions; DELETE FROM console_factors WHERE pending_until IS NOT NULL; DELETE FROM console_recovery; DELETE FROM browser_access_sessions;
         DELETE FROM api_keys;
         DELETE FROM mail_webhook_jobs;
         UPDATE mail_webhook SET events='{}',revision=gen_random_uuid();
         DELETE FROM service_secrets WHERE purpose IN ('mail-hook-url','mail-hook-key');
         UPDATE api_access SET enabled=false,revision=gen_random_uuid();
         DELETE FROM mail_factors WHERE pending_until IS NOT NULL;
         UPDATE browser_access SET version=gen_random_uuid();
         UPDATE snapshot_policy SET schedule='off' WHERE storage IS NOT NULL;
         UPDATE snapshot_jobs SET status='failed',finished_at=now(),message='Interrupted by recovery'
            WHERE status IN ('pending','running');
         UPDATE imports SET status='failed',updated_at=now() WHERE status='running';
         UPDATE notifications SET external_status='held' WHERE external_status='pending';",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::raw_sql("DELETE FROM sync_states; DELETE FROM exchange_devices;")
        .execute(&mut *tx)
        .await?;
    if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM pg_attribute WHERE attrelid='settings'::regclass AND attname='panel_until' AND NOT attisdropped)").fetch_one(&mut *tx).await? {
        // Never restore a temporary grant, even if its deadline is in the future.
        sqlx::query("UPDATE settings SET panel_enabled=panel_enabled AND panel_until IS NULL,panel_until=NULL,panel_recovery_until=NULL,interface_revision=gen_random_uuid()")
            .execute(&mut *tx).await?;
    }
    if sqlx::query_scalar::<_, bool>("SELECT to_regclass('ai_policy') IS NOT NULL")
        .fetch_one(&mut *tx)
        .await?
    {
        sqlx::query("UPDATE ai_policy SET settings=jsonb_set(settings,'{enabled}','false'),revision=gen_random_uuid()")
            .execute(&mut *tx).await?;
    }
    // A snapshot predates everything already sent from the original instance.
    // Preserve each draft and require an explicit cancellation and reschedule.
    let held_schedules=sqlx::query("UPDATE scheduled_mail SET failure='Restored draft. Cancel and reschedule to send.' WHERE failure IS NULL")
        .execute(&mut *tx).await?.rows_affected();
    let held_deliveries = sqlx::query("UPDATE queue SET recovery_hold=true,lease_until=NULL,lease_token=NULL WHERE status IN ('pending','local') OR notification_pending")
        .execute(&mut *tx).await?.rows_affected();
    sqlx::query("INSERT INTO audit_log(action,target) VALUES('backup.recovery',$1)")
        .bind(serde_json::json!({"accounts":accounts,"mailboxes":mailboxes,"uidValidity":uid_validity,"heldDeliveries":held_deliveries,"heldSchedules":held_schedules}).to_string())
        .execute(&mut *tx).await?;
    tx.commit().await?;
    // Let this wall-clock second pass before releasing the exclusive lease, so
    // an immediate sequential recovery cannot reuse its timestamp validity.
    let remaining = (second + 1) * 1000 - chrono::Utc::now().timestamp_millis();
    if remaining > 0 {
        tokio::time::sleep(Duration::from_millis(remaining.min(1000) as u64)).await;
    }
    connection.close().await?;
    Ok(Report {
        accounts,
        mailboxes,
        uid_validity,
        held_deliveries,
        held_schedules,
        revoked_sessions,
    })
}
