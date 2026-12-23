use crate::{
    config::Config,
    model::{Settings, User},
};
use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};
use std::time::Duration;
use uuid::Uuid;
pub const DATABASE_SCHEMA: u32 = 6;

pub(crate) async fn maintenance(config: &Config) -> Result<PgConnection> {
    let mut connection = unfenced(config).await?;
    shared_lease(&mut connection).await?;
    Ok(connection)
}

// Every runtime connection holds a database-scoped shared lease. Recovery
// obtains the exclusive counterpart before touching any restored client state.
pub(crate) const RECOVERY_LOCK: i64 = 0x534d_5245_434f_5652;
pub(crate) async fn shared_lease(connection: &mut PgConnection) -> Result<()> {
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock_shared($1)")
        .bind(RECOVERY_LOCK)
        .fetch_one(connection)
        .await?;
    ensure!(
        acquired,
        "Database recovery is in progress; retry after it completes"
    );
    Ok(())
}
pub(crate) async fn unfenced(config: &Config) -> Result<PgConnection> {
    tokio::time::timeout(
        Duration::from_secs(10),
        PgConnection::connect(&config.database_url),
    )
    .await
    .context("PostgreSQL connection timed out")?
    .context("Cannot connect to PostgreSQL; check database settings and service availability")
}
pub async fn connect(config: &Config) -> Result<PgPool> {
    let mut migration = maintenance(config).await?;
    let pool = connect_on(config, &mut migration).await?;
    migration.close().await?;
    Ok(pool)
}
pub(crate) async fn connect_on(config: &Config, migration: &mut PgConnection) -> Result<PgPool> {
    // Use the application's lifetime lease for migration too. A separate
    // shared lease from this same startup would prevent an exclusive reader
    // boundary even when no other application exists. Runtime deadlines do not
    // apply to this dedicated maintenance connection.
    // Future releases in this compatibility generation must use additive migrations.
    // This lets a reviewed previous binary run after a failed health check.
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.set_ignore_missing(true);
    migrations
        .run(&mut *migration)
        .await
        .context("Database migration failed")?;
    let generation: i32 =
        sqlx::query_scalar("SELECT database_schema FROM settings WHERE singleton")
            .fetch_one(&mut *migration)
            .await?;
    ensure!(
        generation == DATABASE_SCHEMA as i32,
        "This binary cannot read the database compatibility generation {generation}"
    );
    // Backend loss can remove every advisory lease while an old App still
    // retains native handles and actors. Reconnection after offline recovery
    // must require a fresh process, before any old IDs reach the restored DB.
    let instance: Uuid = sqlx::query_scalar("SELECT id FROM database_identity WHERE singleton")
        .fetch_one(&mut *migration)
        .await?;
    let statement = format!("{}s", config.database_statement_timeout_secs);
    let lock = format!("{}s", config.database_lock_timeout_secs);
    Ok(PgPoolOptions::new()
        .max_connections(config.database_connections)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |connection,_| {
            let statement=statement.clone();let lock=lock.clone();
            Box::pin(async move {
                shared_lease(connection).await.map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                // Configure bounded waits and disconnect checks before even
                // the admission query can block on a table lock.
                sqlx::query("SELECT pg_catalog.set_config('statement_timeout',$1,false),pg_catalog.set_config('lock_timeout',$2,false),pg_catalog.set_config('idle_in_transaction_session_timeout','60s',false),pg_catalog.set_config('client_connection_check_interval','1s',false)")
                    .bind(statement).bind(lock).execute(&mut *connection).await?;
                let current: Uuid = sqlx::query_scalar("SELECT id FROM database_identity WHERE singleton")
                    .fetch_one(&mut *connection).await?;
                if current != instance {
                    return Err(sqlx::Error::Protocol("Database instance identity changed; restart solidMailer before reconnecting".into()));
                }
                Ok(())
            })
        })
        .connect(&config.database_url).await
        .context("Cannot open the PostgreSQL runtime connection pool")?)
}

pub async fn settings(pool: &PgPool) -> Result<Settings> {
    Ok(sqlx::query_as::<_, Settings>("SELECT configured, hostname, webmail_hostname, webmail_enabled, primary_domain, timezone, notification_email, tls_mode, tls_status, tls_error FROM settings WHERE singleton = true")
        .fetch_one(pool).await?)
}

pub async fn user(pool: &PgPool, id: Uuid) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>("SELECT id, COALESCE(sync_identity,id) AS sync_id, email, display_name, role, active, quota_bytes, change_seq FROM users WHERE id = $1 AND active")
        .bind(id).fetch_optional(pool).await?)
}

pub(crate) async fn sync_identity(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    owner: Uuid,
) -> Result<Uuid> {
    Ok(
        sqlx::query_scalar("SELECT COALESCE(sync_identity,id) FROM users WHERE id=$1")
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?,
    )
}
