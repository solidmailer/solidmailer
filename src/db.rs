use crate::{
    config::Config,
    model::{Settings, User},
};
use anyhow::{Context, Result, ensure};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::time::Duration;
use uuid::Uuid;

pub async fn connect(config: &Config) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(config.database_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await
        .context(
            "Cannot connect to PostgreSQL; check database settings and service availability",
        )?;
    // Future releases in this compatibility generation must use additive migrations.
    // This lets a reviewed previous binary run after a failed health check.
    let mut migrations = sqlx::migrate!("./migrations");
    migrations.set_ignore_missing(true);
    migrations
        .run(&pool)
        .await
        .context("Database migration failed")?;
    let generation: i32 =
        sqlx::query_scalar("SELECT database_schema FROM settings WHERE singleton")
            .fetch_one(&pool)
            .await?;
    ensure!(
        generation == 2,
        "This binary cannot read the database compatibility generation {generation}"
    );
    Ok(pool)
}

pub async fn settings(pool: &PgPool) -> Result<Settings> {
    Ok(sqlx::query_as::<_, Settings>("SELECT configured, hostname, primary_domain, acme_email, tls_mode, tls_status, tls_error FROM settings WHERE singleton = true")
        .fetch_one(pool).await?)
}

pub async fn user(pool: &PgPool, id: Uuid) -> Result<Option<User>> {
    Ok(sqlx::query_as::<_, User>("SELECT id, email, display_name, role, active, quota_bytes, change_seq FROM users WHERE id = $1 AND active")
        .bind(id).fetch_optional(pool).await?)
}
