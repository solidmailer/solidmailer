//! Mailbox authentication is independent of the operator console.
use crate::{
    auth, config,
    core::{self, App, CoreError, invalid},
    model::User,
    two_factor::{matches, step},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use data_encoding::BASE32_NOPAD;
use qrcode::{QrCode, render::svg};
use rand::RngCore;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use std::net::IpAddr;
use uuid::Uuid;
use zeroize::Zeroizing;
type Tx<'a> = Transaction<'a, Postgres>;

fn purpose(id: Uuid) -> String {
    format!("mailbox.totp.{id}")
}
pub(crate) async fn validate_key(
    connection: &mut sqlx::PgConnection,
    key: Option<&crate::credentials::Key>,
) -> Result<()> {
    if sqlx::query_scalar::<_, bool>("SELECT to_regclass('mail_factors') IS NOT NULL")
        .fetch_one(&mut *connection)
        .await?
    {
        for (id, encrypted) in
            sqlx::query_as::<_, (Uuid, Vec<u8>)>("SELECT owner_id,seed FROM mail_factors")
                .fetch_all(&mut *connection)
                .await?
        {
            let _ = key
                .context("Restore the authenticator credential key")?
                .unprotect(&purpose(id), &encrypted)?;
        }
    }
    Ok(())
}
impl App {
    async fn confirm_mail(
        &self,
        address: &str,
        password: &str,
        peer: IpAddr,
        login_revision: Option<Uuid>,
    ) -> Result<(Tx<'_>, User)> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        ensure!(
            !password.starts_with("smapp_") && password.len() <= 1024,
            CoreError::Unauthorized
        );
        let _slot = self
            .auth_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let address = config::email(address).map_err(|_| CoreError::Unauthorized)?;
        let creds: Option<(Uuid, String)> =
            sqlx::query_as("SELECT id,password_hash FROM users WHERE email=$1 AND active")
                .bind(&address)
                .fetch_optional(&self.pool)
                .await?;
        let (id, hash) = creds.unwrap_or_else(|| (Uuid::nil(), self.dummy_password.clone()));
        if !auth::verify_password(password.to_owned(), hash.clone()).await || id.is_nil() {
            self.auth_rate.failed(peer);
            return Err(CoreError::Unauthorized.into());
        }
        let mut tx = self.pool.begin().await?;
        if let Some(revision) = login_revision {
            ensure!(sqlx::query_scalar::<_,Uuid>("SELECT interface_revision FROM settings WHERE singleton AND webmail_enabled FOR SHARE")
                .fetch_optional(&mut *tx).await?==Some(revision),CoreError::NotFound);
        }
        let user:User=sqlx::query_as("SELECT id,COALESCE(sync_identity,id) AS sync_id,email,display_name,role,active,quota_bytes,change_seq
            FROM users WHERE id=$1 AND active AND email=$2 AND password_hash=$3 FOR UPDATE")
            .bind(id).bind(address).bind(hash).fetch_optional(&mut *tx).await?.ok_or(CoreError::Unauthorized)?;
        Ok((tx, user))
    }
    pub(crate) async fn confirm_mail_password(
        &self,
        actor: &User,
        password: &str,
        peer: IpAddr,
    ) -> Result<()> {
        let (tx, user) = self
            .confirm_mail(&actor.email, password, peer, None)
            .await?;
        ensure!(user.id == actor.id, CoreError::Unauthorized);
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn web_login(
        &self,
        address: &str,
        password: &str,
        code: &str,
        peer: IpAddr,
        agent: &str,
        revision: Uuid,
    ) -> Result<Option<(User, String)>> {
        let (mut tx, user) = self
            .confirm_mail(address, password, peer, Some(revision))
            .await?;
        let factor:Option<(Vec<u8>,i64)>=sqlx::query_as("SELECT seed,last_step FROM mail_factors WHERE owner_id=$1 AND pending_until IS NULL FOR UPDATE")
            .bind(user.id).fetch_optional(&mut *tx).await?;
        if let Some((encrypted, last)) = factor {
            if code.is_empty() {
                return Ok(None);
            }
            let seed = self
                .credential_key
                .unprotect(&purpose(user.id), &encrypted)?;
            let Some(counter) = matches(&seed, code.trim(), step(), last) else {
                self.auth_rate.failed(peer);
                return Err(CoreError::Unauthorized.into());
            };
            sqlx::query("UPDATE mail_factors SET last_step=$2 WHERE owner_id=$1")
                .bind(user.id)
                .bind(counter)
                .execute(&mut *tx)
                .await?;
        }
        let secret = auth::token();
        let device = Uuid::new_v4();
        sqlx::query("INSERT INTO sessions(token_hash,owner_id,expires_at,agent,peer,device) VALUES($1,$2,now()+interval '12 hours',left($3,256),$4::text::inet,$5)")
          .bind(auth::digest(&secret)).bind(user.id).bind(agent).bind(peer.to_string()).bind(device).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO mail_logins(device,owner_id,agent,peer) VALUES($1,$2,left($3,256),$4::text::inet)")
          .bind(device).bind(user.id).bind(agent).bind(peer.to_string()).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Some((user, secret)))
    }
    pub async fn devices(&self, user: &User, session: &str) -> Result<Value> {
        let active:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',device,'current',token_hash=$2,'agent',agent,'peer',host(peer),'created_at',created_at,'last_seen',last_seen,'expires_at',expires_at) FROM sessions WHERE owner_id=$1 AND expires_at>now() ORDER BY last_seen DESC LIMIT 100")
             .bind(user.id).bind(auth::digest(session)).fetch_all(&self.pool).await?;
        let history:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('agent',agent,'peer',host(peer),'login',created_at,'id',device) FROM mail_logins WHERE owner_id=$1 ORDER BY created_at DESC LIMIT 20").bind(user.id).fetch_all(&self.pool).await?;
        let enabled: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mail_factors WHERE owner_id=$1 AND pending_until IS NULL)",
        )
        .bind(user.id)
        .fetch_one(&self.pool)
        .await?;
        Ok(json!({"active":active,"history":history,"totp":enabled}))
    }
    pub async fn revoke_device(&self, user: &User, device: Uuid) -> Result<()> {
        ensure!(
            sqlx::query("DELETE FROM sessions WHERE owner_id=$1 AND device=$2")
                .bind(user.id)
                .bind(device)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1,
            CoreError::NotFound
        );
        Ok(())
    }
    pub(crate) async fn mail_factor(
        &self,
        user: &User,
        session: &str,
        action: &str,
        password: &str,
        code: &str,
        peer: IpAddr,
    ) -> Result<Value> {
        let mut tx = if action == "finish" {
            ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
            let mut tx = self.pool.begin().await?;
            core::lock_owner(&mut tx, user.id).await?;
            tx
        } else {
            let (tx, verified) = self.confirm_mail(&user.email, password, peer, None).await?;
            ensure!(verified.id == user.id, CoreError::Unauthorized);
            tx
        };
        let device:Uuid=sqlx::query_scalar("SELECT device FROM sessions WHERE owner_id=$1 AND token_hash=$2 AND expires_at>now() FOR UPDATE")
          .bind(user.id).bind(auth::digest(session)).fetch_optional(&mut *tx).await?.ok_or(CoreError::Unauthorized)?;
        let result = match action {
            "start" => {
                let mut seed = Zeroizing::new([0u8; 20]);
                rand::rngs::OsRng.fill_bytes(&mut *seed);
                let encrypted = self
                    .credential_key
                    .protect(&purpose(user.id), seed.as_ref())?;
                ensure!(sqlx::query("INSERT INTO mail_factors(owner_id,seed,pending_until,enrolled_by) VALUES($1,$2,now()+interval '10 minutes',$3)
                    ON CONFLICT(owner_id) DO UPDATE SET seed=$2,enrolled_by=$3,pending_until=excluded.pending_until WHERE mail_factors.pending_until IS NOT NULL")
                   .bind(user.id).bind(encrypted).bind(device).execute(&mut *tx).await?.rows_affected()==1,CoreError::Conflict);
                let secret = BASE32_NOPAD.encode(seed.as_ref());
                let label: String =
                    url::form_urlencoded::byte_serialize(user.email.as_bytes()).collect();
                let uri = format!(
                    "otpauth://totp/solidMailer:{label}?secret={secret}&issuer=solidMailer&digits=6&period=30"
                );
                let svg = QrCode::new(uri.as_bytes())?.render::<svg::Color>().build();
                json!({"secret":secret,"qr":format!("data:image/svg+xml;base64,{}",STANDARD.encode(svg))})
            }
            "finish" | "disable" => {
                let enable = action == "finish";
                let (encrypted,last):(Vec<u8>,i64)=sqlx::query_as("SELECT seed,last_step FROM mail_factors WHERE owner_id=$1 AND
                     (($2 AND enrolled_by=$3 AND pending_until>now()) OR (NOT $2 AND pending_until IS NULL)) FOR UPDATE")
                   .bind(user.id).bind(enable).bind(device).fetch_optional(&mut *tx).await?.ok_or_else(||invalid("Enrollment expired or no longer active"))?;
                let seed = self
                    .credential_key
                    .unprotect(&purpose(user.id), &encrypted)?;
                let Some(counter) = matches(&seed, code.trim(), step(), last) else {
                    self.auth_rate.failed(peer);
                    return Err(invalid("Check the six-digit code"));
                };
                if enable {
                    sqlx::query("UPDATE mail_factors SET pending_until=NULL,enrolled_by=NULL,last_step=$2 WHERE owner_id=$1")
                      .bind(user.id).bind(counter).execute(&mut *tx).await?;
                } else {
                    sqlx::query("DELETE FROM mail_factors WHERE owner_id=$1")
                        .bind(user.id)
                        .execute(&mut *tx)
                        .await?;
                }
                sqlx::query("DELETE FROM sessions WHERE owner_id=$1 AND device<>$2")
                    .bind(user.id)
                    .bind(device)
                    .execute(&mut *tx)
                    .await?;
                json!({"totp":enable})
            }
            _ => return Err(CoreError::NotFound.into()),
        };
        tx.commit().await?;
        Ok(result)
    }
    pub async fn reset_mail_factor(&self, actor: &User, email: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email=$1 FOR UPDATE")
            .bind(config::email(email)?)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(CoreError::NotFound)?;
        sqlx::query("DELETE FROM mail_factors WHERE owner_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE owner_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        crate::directory::audit(&mut tx, actor, "mailbox.totp.reset", email).await?;
        tx.commit().await?;
        Ok(())
    }
}
