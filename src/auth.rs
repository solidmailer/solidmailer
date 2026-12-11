use anyhow::{Context, Result, ensure};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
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
