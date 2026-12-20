use crate::model::User;
use anyhow::{Context, Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

/// Retain a fingerprint of the verifier. Check permissions, expiry and
/// revocation again before subsequent commands on long-lived connections.
pub(crate) struct Principal {
    pub user: User,
    pub(crate) protocol: &'static str,
    pub(crate) credential: Credential,
    pub(crate) permissions: Vec<String>,
    fingerprint: String,
}
#[derive(Clone, Copy)]
pub(crate) enum Credential {
    Password,
    Application(Uuid),
}
impl Principal {
    pub fn new(user: User, protocol: &'static str, credential: Credential, hash: &str) -> Self {
        Self {
            user,
            protocol,
            credential,
            permissions: Vec::new(),
            fingerprint: digest(hash),
        }
    }
    pub async fn valid(&self, pool: &sqlx::PgPool) -> Result<bool> {
        Ok(self.permissions(pool).await?.is_some())
    }
    pub async fn permissions(&self, pool: &sqlx::PgPool) -> Result<Option<Vec<String>>> {
        self.check(&mut *pool.acquire().await?, false).await
    }
    /// The caller holds its active owner lock. Lock this verifier during capture.
    pub async fn valid_locked(&self, connection: &mut sqlx::PgConnection) -> Result<bool> {
        Ok(self.check(connection, true).await?.is_some())
    }
    async fn check(
        &self,
        conn: &mut sqlx::PgConnection,
        lock: bool,
    ) -> Result<Option<Vec<String>>> {
        type Access = (String, Vec<String>, Vec<String>, Vec<String>);
        let row: Option<Access> = match self.credential {
            Credential::Password => {
                sqlx::query_as(
                    "SELECT password_hash,server_protocols,client_protocols,client_protocols
                FROM client_access WHERE id=$1 AND email=$2 AND NOT app_only",
                )
                .bind(self.user.id)
                .bind(&self.user.email)
                .fetch_optional(conn)
                .await?
            }
            Credential::Application(id) => {
                macro_rules! verifier {() => {"SELECT a.secret_hash,u.server_protocols,u.client_protocols,a.protocols
                    FROM client_access u JOIN app_passwords a ON a.owner_id=u.id
                    WHERE u.id=$1 AND u.email=$2 AND a.id=$3 AND (a.expires_at IS NULL OR a.expires_at>now())"}}
                let sql = if lock {
                    concat!(verifier!(), " FOR SHARE OF a")
                } else {
                    verifier!()
                };
                sqlx::query_as(sql)
                    .bind(self.user.id)
                    .bind(&self.user.email)
                    .bind(id)
                    .fetch_optional(conn)
                    .await?
            }
        };
        let Some((hash, server, mailbox, mut scopes)) = row else {
            return Ok(None);
        };
        if !verify_token(&hash, &self.fingerprint) {
            return Ok(None);
        }
        scopes.retain(|p| server.contains(p) && mailbox.contains(p));
        let ok = match self.protocol {
            "" => scopes.len() == crate::client_access::PROTOCOLS.len(),
            "dav" => scopes
                .iter()
                .any(|v| matches!(v.as_str(), "caldav" | "carddav" | "webdav")),
            name => scopes.iter().any(|v| v == name),
        };
        Ok(ok.then_some(scopes))
    }
}
static PASSWORD_WORK: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));

pub fn token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

pub fn verify_token(provided: &str, stored_hash: &str) -> bool {
    digest(provided)
        .as_bytes()
        .ct_eq(stored_hash.as_bytes())
        .into()
}

pub async fn hash_password(password: String) -> Result<String> {
    let permit = PASSWORD_WORK.clone().acquire_owned().await?;
    ensure!(
        !password.starts_with("smapp_"),
        "smapp_ is reserved for generated application credentials"
    );
    ensure!(
        (12..=1024).contains(&password.len()),
        "password must contain 12 to 1024 bytes"
    );
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
        Argon2::default()
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|_| anyhow::anyhow!("password hashing failed"))
    })
    .await
    .context("password worker failed")?
}

pub async fn verify_password(password: String, hash: String) -> bool {
    if password.len() > 1024 {
        return false;
    }
    let Ok(permit) = PASSWORD_WORK.clone().acquire_owned().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        PasswordHash::new(&hash).ok().is_some_and(|parsed| {
            Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok()
        })
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn credentials_are_hashed_and_checked() {
        let hash = hash_password("correct example password".into())
            .await
            .unwrap();
        assert!(verify_password("correct example password".into(), hash.clone()).await);
        assert!(!verify_password("wrong example password".into(), hash).await);
        let value = token();
        assert!(verify_token(&value, &digest(&value)));
        assert!(!verify_token("incorrect", &digest(&value)));
        assert!(hash_password("short".into()).await.is_err());
    }
}
