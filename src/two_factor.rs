//! Optional console TOTP (RFC 6238). Each counter is accepted at most once.
use crate::{
    auth,
    core::{App, CoreError, invalid},
    credentials::Key,
    directory,
    model::User,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use data_encoding::BASE32_NOPAD;
use qrcode::{QrCode, render::svg};
use rand::RngCore;
use ring::hmac;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use std::net::IpAddr;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

pub(crate) async fn validate_key(
    connection: &mut sqlx::PgConnection,
    key: Option<&Key>,
) -> Result<()> {
    crate::mail_security::validate_key(connection, key).await?;
    if sqlx::query_scalar::<_, bool>("SELECT to_regclass('console_factors') IS NOT NULL")
        .fetch_one(&mut *connection)
        .await?
    {
        for (id, encrypted) in sqlx::query_as::<_, (Uuid, Vec<u8>)>(
            "SELECT principal,encrypted_seed FROM console_factors",
        )
        .fetch_all(&mut *connection)
        .await?
        {
            key.context("Restore the authenticator credential key")?
                .open_factor(id, &encrypted)?;
        }
    }
    Ok(())
}

fn totp(seed: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, seed);
    let mac = hmac::sign(&key, &step.to_be_bytes());
    let bytes = mac.as_ref();
    let offset = (bytes[19] & 15) as usize;
    let value = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", value % 1_000_000)
}

pub(crate) fn matches(seed: &[u8], code: &str, now: i64, last: i64) -> Option<i64> {
    let mut matched = None;
    if code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()) {
        for step in (now - 1)..=(now + 1) {
            if bool::from(totp(seed, step).as_bytes().ct_eq(code.as_bytes())) && step > last {
                matched = Some(step);
            }
        }
    }
    matched
}
pub(crate) fn step() -> i64 {
    chrono::Utc::now().timestamp() / 30
}

impl App {
    pub(crate) async fn check_factor(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        code: &str,
        peer: IpAddr,
    ) -> Result<bool> {
        let row:Option<(Vec<u8>,i64)>=sqlx::query_as("SELECT encrypted_seed,last_step FROM console_factors WHERE principal=$1 AND pending_until IS NULL FOR UPDATE").bind(id).fetch_optional(&mut **tx).await?;
        let Some((encrypted, last)) = row else {
            return Ok(true);
        };
        if code.is_empty() {
            return Ok(false);
        }
        let seed = self.credential_key.open_factor(id, &encrypted)?;
        let Some(counter) = matches(&seed, code.trim(), step(), last) else {
            self.auth_rate.failed(peer);
            return Err(CoreError::Unauthorized.into());
        };
        sqlx::query("UPDATE console_factors SET last_step=$2 WHERE principal=$1")
            .bind(id)
            .bind(counter)
            .execute(&mut **tx)
            .await?;
        Ok(true)
    }

    pub async fn start_factor(
        &self,
        actor: &User,
        session: &str,
        password: String,
        peer: IpAddr,
    ) -> Result<Value> {
        let mut tx = self.confirm_console(actor, session, password, peer).await?;
        let mut seed = Zeroizing::new([0u8; 20]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        let encrypted = self.credential_key.seal_factor(actor.id, &seed)?;
        ensure!(sqlx::query("INSERT INTO console_factors(principal,encrypted_seed,pending_until,enrolled_by) VALUES($1,$2,now()+interval '10 minutes',$3)
            ON CONFLICT(principal) DO UPDATE SET encrypted_seed=$2,pending_until=excluded.pending_until,enrolled_by=$3 WHERE console_factors.pending_until IS NOT NULL")
            .bind(actor.id).bind(encrypted).bind(auth::digest(session)).execute(&mut *tx).await?.rows_affected()==1,CoreError::Conflict);
        let hostname: String = sqlx::query_scalar("SELECT hostname FROM settings WHERE singleton")
            .fetch_one(&mut *tx)
            .await?;
        let secret = BASE32_NOPAD.encode(&*seed);
        let label: String =
            url::form_urlencoded::byte_serialize(format!("{}@{hostname}", actor.email).as_bytes())
                .collect();
        let uri = format!(
            "otpauth://totp/solidMailer:{label}?secret={secret}&issuer=solidMailer&digits=6&period=30"
        );
        let svg = QrCode::new(uri.as_bytes())?.render::<svg::Color>().build();
        tx.commit().await?;
        Ok(
            json!({"secret":secret,"qr":format!("data:image/svg+xml;base64,{}",STANDARD.encode(svg))}),
        )
    }

    pub async fn finish_factor(
        &self,
        actor: &User,
        session: &str,
        code: &str,
        peer: IpAddr,
    ) -> Result<()> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let mut tx = self.pool.begin().await?;
        directory::Scope::load(&mut tx, actor, true).await?;
        let encrypted:Vec<u8>=sqlx::query_scalar("SELECT f.encrypted_seed FROM console_factors f JOIN console_sessions s ON s.token_hash=f.enrolled_by AND s.principal=f.principal WHERE f.principal=$1 AND f.enrolled_by=$2 AND f.pending_until>now() AND s.expires_at>now() FOR UPDATE")
            .bind(actor.id).bind(auth::digest(session)).fetch_optional(&mut *tx).await?.ok_or_else(||invalid("Enrollment expired. Start again."))?;
        let seed = self.credential_key.open_factor(actor.id, &encrypted)?;
        let Some(counter) = matches(&seed, code.trim(), step(), -1) else {
            self.auth_rate.failed(peer);
            return Err(invalid("Check the six-digit code and your device clock"));
        };
        sqlx::query("UPDATE console_factors SET pending_until=NULL,enrolled_by=NULL,last_step=$2 WHERE principal=$1").bind(actor.id).bind(counter).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM console_sessions WHERE principal=$1 AND token_hash<>$2")
            .bind(actor.id)
            .bind(auth::digest(session))
            .execute(&mut *tx)
            .await?;
        directory::audit(&mut tx, actor, "administrator.totp.enabled", &actor.email).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn disable_factor(
        &self,
        actor: &User,
        session: &str,
        password: String,
        code: &str,
        peer: IpAddr,
    ) -> Result<()> {
        let mut tx = self.confirm_console(actor, session, password, peer).await?;
        ensure!(
            self.check_factor(&mut tx, actor.id, code, peer)
                .await
                .map_err(|e| {
                    if matches!(
                        crate::core::classify_error(&e),
                        Some(CoreError::Unauthorized)
                    ) {
                        invalid("Enter a new code from your authenticator")
                    } else {
                        e
                    }
                })?,
            invalid("Enter your authenticator code")
        );
        ensure!(
            sqlx::query("DELETE FROM console_factors WHERE principal=$1 AND pending_until IS NULL")
                .bind(actor.id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1,
            CoreError::Conflict
        );
        sqlx::query("DELETE FROM console_sessions WHERE principal=$1 AND token_hash<>$2")
            .bind(actor.id)
            .bind(auth::digest(session))
            .execute(&mut *tx)
            .await?;
        directory::audit(&mut tx, actor, "administrator.totp.disabled", &actor.email).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn reset_factor_locally(&self, login: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let login = login.trim().to_ascii_lowercase();
        let id: Uuid = sqlx::query_scalar("SELECT id FROM console_accounts WHERE login=$1")
            .bind(&login)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(CoreError::NotFound)?;
        sqlx::query("DELETE FROM console_factors WHERE principal=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM console_sessions WHERE principal=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM console_recovery WHERE administrator=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log(action,target) VALUES('administrator.totp.reset_locally',$1)",
        )
        .bind(login)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_sha1_short_codes_and_replay() {
        let seed = b"12345678901234567890";
        for (seconds, code) in [
            (59, "287082"),
            (1111111109, "081804"),
            (1111111111, "050471"),
            (1234567890, "005924"),
            (2000000000, "279037"),
            (20000000000, "353130"),
        ] {
            let counter = seconds / 30;
            assert_eq!(totp(seed, counter), code);
            assert_eq!(matches(seed, code, counter + 1, -1), Some(counter));
            assert_eq!(matches(seed, code, counter, counter), None);
            assert_eq!(matches(seed, code, counter + 2, -1), None);
        }
    }
}
