use crate::{
    config::Config,
    model::{Settings, User},
};
use anyhow::{Context, Result, ensure};
use sqlx::{Connection, PgConnection, PgPool, postgres::PgPoolOptions};
use std::time::Duration;
use uuid::Uuid;

pub(crate) async fn maintenance(config: &Config) -> Result<PgConnection> {
    tokio::time::timeout(
        Duration::from_secs(10),
        PgConnection::connect(&config.database_url),
    )
    .await
    .context("PostgreSQL connection timed out")?
    .context("Cannot connect to PostgreSQL; check database settings and service availability")
}
pub async fn connect(config: &Config) -> Result<PgPool> {
    // Schema changes have their own connection. Runtime request deadlines must
    // not interrupt an otherwise valid migration on a large existing database.
    let mut migration = maintenance(config).await?;
    // Future releases in this compatibility generation must use additive migrations.
    // This lets a reviewed previous binary run after a failed health check.
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.set_ignore_missing(true);
    migrations
        .run(&mut migration)
        .await
        .context("Database migration failed")?;
    let generation: i32 =
        sqlx::query_scalar("SELECT database_schema FROM settings WHERE singleton")
            .fetch_one(&mut migration)
            .await?;
    ensure!(
        generation == 2,
        "This binary cannot read the database compatibility generation {generation}"
    );
    migration.close().await?;
    let statement = format!("{}s", config.database_statement_timeout_secs);
    let lock = format!("{}s", config.database_lock_timeout_secs);
    Ok(PgPoolOptions::new()
        .max_connections(config.database_connections)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(move |connection,_| {
            let statement=statement.clone();let lock=lock.clone();
            Box::pin(async move {
                // A hard-dropped request socket must also interrupt a blocked
                // backend, rather than occupying PostgreSQL until its deadline.
                sqlx::query("SELECT pg_catalog.set_config('statement_timeout',$1,false),pg_catalog.set_config('lock_timeout',$2,false),pg_catalog.set_config('idle_in_transaction_session_timeout','60s',false),pg_catalog.set_config('client_connection_check_interval','1s',false)")
                    .bind(statement).bind(lock).execute(connection).await?;
                Ok(())
            })
        })
        .connect(&config.database_url).await
        .context("Cannot open the PostgreSQL runtime connection pool")?)
}

pub async fn settings(pool: &PgPool) -> Result<Settings> {
    Ok(sqlx::query_as::<_, Settings>("SELECT configured, hostname, primary_domain, acme_email, tls_mode, tls_status, tls_error FROM settings WHERE singleton = true")
        .fetch_one(pool).await?)
}

pub async fn user(pool: &PgPool, id: Uuid) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>("SELECT id, email, display_name, role, active, quota_bytes, change_seq FROM users WHERE id = $1 AND active")
        .bind(id).fetch_optional(pool).await?)
}
