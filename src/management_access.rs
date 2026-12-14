use crate::{
    auth,
    core::{App, CoreError},
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const COOKIE_NAME: &str = "solidmailer_management_access";
pub const SESSION_SECONDS: u32 = 12 * 60 * 60;

#[derive(Serialize)]
pub struct Status {
    pub enabled: bool,
    pub username: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub enabled: bool,
    #[serde(default)]
    pub username: String,
    pub password: Option<String>,
}

pub struct Change {
    pub status: Status,
    pub session: Option<String>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Policy {
    pub enabled: bool,
    pub username: String,
    password_hash: Option<String>,
    version: Uuid,
}

impl App {
    pub async fn management_access(&self) -> Result<Status> {
        let policy = self.management_access_policy().await?;
        Ok(Status {
            enabled: policy.enabled,
            username: policy.username,
        })
    }

    pub(crate) async fn management_access_policy(&self) -> Result<Policy> {
        Ok(sqlx::query_as(
            "SELECT enabled, username, password_hash, version FROM management_access WHERE singleton",
        )
        .fetch_one(&self.pool)
        .await?)
    }

    /// HTTP callers supply the administrator. The local operator CLI uses None.
    pub async fn set_management_access(
        &self,
        actor: Option<&User>,
        input: Update,
    ) -> Result<Change> {
        if input.enabled {
            ensure!(
                !input.username.is_empty()
                    && input.username.len() <= 128
                    && input.username.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || b"._-".contains(&byte)
                    }),
                CoreError::Invalid(
                    "management username must contain 1 to 128 letters, digits, dots, underscores or hyphens"
                        .into()
                )
            );
        }
        let password_hash = if input.enabled {
            match input.password.filter(|value| !value.is_empty()) {
                Some(password) => Some(
                    auth::hash_password(password)
                        .await
                        .map_err(|error| CoreError::Invalid(error.to_string()))?,
                ),
                None => None,
            }
        } else {
            None
        };
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            lock_admin(&mut tx, actor).await?;
        }
        let previous: Option<String> = sqlx::query_scalar(
            "SELECT password_hash FROM management_access WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await?;
        let password_hash = if input.enabled {
            password_hash.or(previous)
        } else {
            None
        };
        ensure!(
            !input.enabled || password_hash.is_some(),
            CoreError::Invalid("set a management password before enabling the gate".into())
        );
        let version = Uuid::new_v4();
        sqlx::query(
            "UPDATE management_access SET enabled=$1, username=$2, password_hash=$3, version=$4 WHERE singleton",
        )
        .bind(input.enabled)
        .bind(&input.username)
        .bind(password_hash)
        .bind(version)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM management_access_sessions")
            .execute(&mut *tx)
            .await?;
        let session = if input.enabled && actor.is_some() {
            let token = auth::token();
            sqlx::query(
                "INSERT INTO management_access_sessions(token_hash, access_version, expires_at)
                 VALUES ($1, $2, now() + interval '12 hours')",
            )
            .bind(auth::digest(&token))
            .bind(version)
            .execute(&mut *tx)
            .await?;
            Some(token)
        } else {
            None
        };
        tx.commit().await?;
        Ok(Change {
            status: Status {
                enabled: input.enabled,
                username: input.username,
            },
            session,
        })
    }

    pub(crate) async fn management_session(&self, token: &str) -> Result<bool> {
        if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(false);
        }
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM management_access_sessions s
                JOIN management_access a ON a.version=s.access_version
                WHERE a.enabled AND s.token_hash=$1 AND s.expires_at>now()
            )",
        )
        .bind(auth::digest(token))
        .fetch_one(&self.pool)
        .await?)
    }

    pub(crate) async fn unlock_management(
        &self,
        policy: &Policy,
        username: &str,
        password: String,
        peer: std::net::IpAddr,
    ) -> Result<Option<String>> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let valid = policy.enabled
            && username == policy.username
            && match &policy.password_hash {
                Some(hash) => auth::verify_password(password, hash.clone()).await,
                None => false,
            };
        if !valid {
            self.auth_rate.failed(peer);
            return Ok(None);
        }
        let token = auth::token();
        let mut tx = self.pool.begin().await?;
        let current: Uuid =
            sqlx::query_scalar("SELECT version FROM management_access WHERE singleton FOR SHARE")
                .fetch_one(&mut *tx)
                .await?;
        if current != policy.version {
            // Credentials may have changed while Argon2 was running. Ask for
            // the gate's current credentials without issuing an obsolete token.
            return Ok(None);
        }
        sqlx::query("DELETE FROM management_access_sessions WHERE expires_at<=now()")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO management_access_sessions(token_hash, access_version, expires_at)
             VALUES ($1, $2, now() + interval '12 hours')",
        )
        .bind(auth::digest(&token))
        .bind(current)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(token))
    }
}
