//! Server administrators and delegated operators use an independent console session.
use crate::{
    auth, config,
    core::{App, CoreError, invalid},
    db, directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use std::net::IpAddr;
use uuid::Uuid;
type Tx<'a> = Transaction<'a, Postgres>;

pub(crate) fn username(value: &str) -> Result<String> {
    let name = value.trim().to_ascii_lowercase();
    ensure!(
        (1..=64).contains(&name.len())
            && name.as_bytes()[0].is_ascii_alphanumeric()
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        invalid(
            "Use 1–64 letters, numbers, dots, underscores or hyphens. Start with a letter or number."
        )
    );
    Ok(name)
}
pub(crate) fn optional_email(value: &str) -> Result<String> {
    if value.trim().is_empty() {
        Ok(String::new())
    } else {
        config::transport_email(value).map_err(invalid)
    }
}
async fn external(tx: &mut Tx<'_>, address: &str) -> Result<()> {
    ensure!(
        !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1)")
            .bind(directory::host(address))
            .fetch_one(&mut **tx)
            .await?,
        invalid("Use an external recovery address that is independent of this server")
    );
    Ok(())
}
pub(crate) async fn insert_admin(
    tx: &mut Tx<'_>,
    name: &str,
    display: &str,
    password: &str,
    recovery: &str,
) -> Result<Uuid> {
    external(tx, recovery).await?;
    ensure!(display.len() <= 256, invalid("Display name is too long"));
    let id = Uuid::new_v4();
    ensure!(sqlx::query("INSERT INTO server_admins(id,username,display_name,password_hash,recovery_email) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
        .bind(id).bind(name).bind(display.trim()).bind(password).bind(recovery).execute(&mut **tx).await?.rows_affected()==1,CoreError::Conflict);
    Ok(id)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAdmin {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    pub password: String,
    #[serde(default)]
    pub recovery_email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateProfile {
    pub current_password: String,
    pub display_name: String,
    pub recovery_email: String,
    #[serde(default)]
    pub password: String,
}

pub(crate) async fn issue(
    tx: &mut Tx<'_>,
    principal: Uuid,
    until: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<String> {
    let token = auth::token();
    sqlx::query("INSERT INTO console_sessions(token_hash,principal,expires_at) VALUES($1,$2,LEAST(now()+interval '12 hours',$3::timestamptz))")
        .bind(auth::digest(&token)).bind(principal).bind(until).execute(&mut **tx).await?;
    Ok(token)
}

impl App {
    pub async fn first_admin(&self) -> Result<User> {
        let id = sqlx::query_scalar(
            "SELECT id FROM server_admins WHERE active ORDER BY created_at,id LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?
        .context("Complete first-run setup before managing accounts")?;
        self.server_admin(id).await
    }
    pub async fn set_admin_active_locally(&self, login: &str, active: bool) -> Result<()> {
        let login = username(login)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let current: bool =
            sqlx::query_scalar("SELECT active FROM server_admins WHERE username=$1")
                .bind(&login)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(CoreError::NotFound)?;
        if current == active {
            return Ok(());
        }
        ensure!(
            active
                || sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM server_admins WHERE active AND username<>$1)"
                )
                .bind(&login)
                .fetch_one(&mut *tx)
                .await?,
            invalid("Keep at least one active administrator")
        );
        sqlx::query("UPDATE server_admins SET active=$2 WHERE username=$1")
            .bind(&login)
            .bind(active)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO audit_log(action,target) VALUES($1,$2)")
            .bind(if active {
                "administrator.enabled_locally"
            } else {
                "administrator.disabled_locally"
            })
            .bind(login)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn server_admin(&self, id: Uuid) -> Result<User> {
        sqlx::query_as("SELECT id,id AS sync_id,username AS email,display_name,'admin'::text AS role,active,0::bigint AS quota_bytes,0::bigint AS change_seq FROM server_admins WHERE id=$1 AND active").bind(id).fetch_optional(&self.pool).await?.ok_or_else(||CoreError::Unauthorized.into())
    }
    pub async fn console_login(
        &self,
        login: &str,
        password: String,
        code: &str,
        peer: IpAddr,
    ) -> Result<Option<(User, String)>> {
        self.routed_login(login, password, code, peer, None).await
    }

    pub(crate) async fn routed_login(
        &self,
        login: &str,
        password: String,
        code: &str,
        peer: IpAddr,
        grant: Option<crate::web_interfaces::Grant>,
    ) -> Result<Option<(User, String)>> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let _slot = self
            .auth_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let name = login.trim().to_ascii_lowercase();
        let row: Option<(Uuid, String, bool)> = sqlx::query_as(
            "SELECT id,password_hash,is_server FROM console_accounts WHERE login=$1",
        )
        .bind(&name)
        .fetch_optional(&self.pool)
        .await?;
        let verified = auth::verify_password(
            password,
            row.as_ref()
                .map(|a| &a.1)
                .unwrap_or(&self.dummy_password)
                .clone(),
        )
        .await;
        let Some((id, hash, server)) = row.filter(|_| verified) else {
            self.auth_rate.failed(peer);
            return Err(CoreError::Unauthorized.into());
        };
        let mut tx = self.pool.begin().await?;
        // A CLI policy change during password verification cancels the login.
        let (revision,until,active):(Uuid,Option<chrono::DateTime<chrono::Utc>>,bool)=sqlx::query_as(
            "SELECT interface_revision,panel_until,panel_enabled AND (panel_until IS NULL OR panel_until>clock_timestamp()) FROM settings WHERE singleton FOR UPDATE")
            .fetch_one(&mut *tx).await?;
        let deadline = if let Some(grant) = grant {
            ensure!(
                grant.revision == revision && grant.until.is_none_or(|d| d > chrono::Utc::now()),
                CoreError::NotFound
            );
            grant.until
        } else {
            ensure!(active, CoreError::NotFound);
            until
        };
        ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM console_accounts WHERE id=$1 AND password_hash=$2 AND login=$3)").bind(id).bind(hash).bind(name).fetch_one(&mut *tx).await?,CoreError::Unauthorized);
        if !self.check_factor(&mut tx, id, code, peer).await? {
            return Ok(None);
        }
        let token = issue(&mut tx, id, deadline).await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action) VALUES($1,'console.login')")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let user = if server {
            self.server_admin(id).await?
        } else {
            db::user(&self.pool, id)
                .await?
                .ok_or(CoreError::Unauthorized)?
        };
        Ok(Some((user, token)))
    }

    pub async fn console_session(&self, token: &str) -> Result<Option<User>> {
        if token.len() != 64 {
            return Ok(None);
        }
        let account:Option<(Uuid,bool)>=sqlx::query_as("SELECT a.id,a.is_server FROM console_sessions s JOIN console_accounts a ON a.id=s.principal WHERE token_hash=$1 AND expires_at>now()").bind(auth::digest(token)).fetch_optional(&self.pool).await?;
        match account {
            Some((id, true)) => Ok(Some(self.server_admin(id).await?)),
            Some((id, false)) => db::user(&self.pool, id).await,
            None => Ok(None),
        }
    }

    pub async fn console_profile(&self, actor: &User) -> Result<Value> {
        let mut tx = self.pool.begin().await?;
        let scope = directory::Scope::load(&mut tx, actor, false).await?;
        let mut profile = json!({"id":actor.id,"role":actor.role,"display_name":actor.display_name,"username":actor.email,"email":if scope.global{""}else{&actor.email},"managed_domains":scope.domains});
        profile["two_factor"]=json!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM console_factors WHERE principal=$1 AND pending_until IS NULL)").bind(actor.id).fetch_one(&mut *tx).await?);
        if scope.global {
            let (recovery, verified): (String, bool) = sqlx::query_as(
                "SELECT recovery_email,recovery_verified FROM server_admins WHERE id=$1",
            )
            .bind(actor.id)
            .fetch_one(&mut *tx)
            .await?;
            profile["recovery_email"] = json!(recovery);
            profile["recovery_verified"] = json!(verified);
        }
        tx.commit().await?;
        Ok(profile)
    }

    pub async fn administrators(&self, actor: &User) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',id,'username',username,'display_name',display_name,'active',active,'recovery_verified',recovery_verified,'two_factor',EXISTS(SELECT 1 FROM console_factors WHERE principal=id AND pending_until IS NULL)) FROM server_admins ORDER BY username").fetch_all(&self.pool).await?)
    }
    pub async fn add_admin(&self, actor: &User, input: NewAdmin) -> Result<Uuid> {
        self.require_admin(actor).await?;
        let login = username(&input.username)?;
        let recovery = optional_email(&input.recovery_email)?;
        let _slot = self.auth_slots.acquire().await?;
        let hash = auth::hash_password(input.password).await.map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let id = insert_admin(&mut tx, &login, &input.display_name, &hash, &recovery).await?;
        directory::audit(&mut tx, actor, "administrator.created", &login).await?;
        tx.commit().await?;
        Ok(id)
    }
    pub async fn set_admin_active(&self, actor: &User, id: Uuid, active: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            active || id != actor.id,
            invalid("You cannot suspend your own administrator account")
        );
        let username: String =
            sqlx::query_scalar("UPDATE server_admins SET active=$2 WHERE id=$1 RETURNING username")
                .bind(id)
                .bind(active)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(CoreError::NotFound)?;
        directory::audit(
            &mut tx,
            actor,
            if active {
                "administrator.enabled"
            } else {
                "administrator.disabled"
            },
            &username,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Check the current password outside the settings lock, then bind the
    /// change to that credential and the still-active console session.
    pub(crate) async fn confirm_console(
        &self,
        actor: &User,
        session: &str,
        password: String,
        peer: IpAddr,
    ) -> Result<Tx<'static>> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let _slot = self
            .auth_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let hash: String =
            sqlx::query_scalar("SELECT password_hash FROM console_accounts WHERE id=$1")
                .bind(actor.id)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(CoreError::Unauthorized)?;
        if !auth::verify_password(password, hash.clone()).await {
            self.auth_rate.failed(peer);
            return Err(invalid("Check your current password"));
        }
        let mut tx = self.pool.begin().await?;
        directory::Scope::load(&mut tx, actor, true).await?;
        ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM console_accounts a JOIN console_sessions s ON s.principal=a.id WHERE id=$1 AND password_hash=$2 AND s.token_hash=$3 AND s.expires_at>now())").bind(actor.id).bind(hash).bind(auth::digest(session)).fetch_one(&mut *tx).await?,CoreError::Unauthorized);
        Ok(tx)
    }
    pub async fn update_admin_profile(
        &self,
        actor: &User,
        session: &str,
        input: UpdateProfile,
        peer: IpAddr,
    ) -> Result<()> {
        self.require_admin(actor).await?;
        let recovery = optional_email(&input.recovery_email)?;
        ensure!(
            input.display_name.len() <= 256,
            invalid("Display name is too long")
        );
        let new_hash = if input.password.is_empty() {
            None
        } else {
            Some(auth::hash_password(input.password).await.map_err(invalid)?)
        };
        let mut tx = self
            .confirm_console(actor, session, input.current_password, peer)
            .await?;
        external(&mut tx, &recovery).await?;
        sqlx::query("DELETE FROM console_recovery WHERE administrator IN (SELECT id FROM server_admins WHERE id=$1 AND recovery_email<>$2)").bind(actor.id).bind(&recovery).execute(&mut *tx).await?;
        sqlx::query("UPDATE server_admins SET display_name=$2,recovery_verified=recovery_verified AND recovery_email=$3,recovery_email=$3 WHERE id=$1")
            .bind(actor.id).bind(input.display_name.trim()).bind(recovery).execute(&mut *tx).await?;
        if let Some(hash) = new_hash {
            sqlx::query("UPDATE server_admins SET password_hash=$2 WHERE id=$1")
                .bind(actor.id)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
        }
        directory::audit(&mut tx, actor, "administrator.profile", &actor.email).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Local CLI recovery is available even with no working outbound mail.
    pub async fn recover_admin_locally(&self, login: &str, password: String) -> Result<()> {
        let login = username(login)?;
        let hash = auth::hash_password(password).await.map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let id:Uuid=sqlx::query_scalar("UPDATE server_admins SET password_hash=$2,active=true,recovery_verified=false,recovery_email='' WHERE username=$1 RETURNING id").bind(&login).bind(hash).fetch_optional(&mut *tx).await?.ok_or(CoreError::NotFound)?;
        sqlx::query("DELETE FROM console_factors WHERE principal=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log(action,target) VALUES('administrator.recovered_locally',$1)",
        )
        .bind(login)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
