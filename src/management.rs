use crate::{
    auth, config,
    core::{App, CoreError},
    db,
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

pub async fn lock_admin(tx: &mut Transaction<'_, Postgres>, actor: &User) -> Result<()> {
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
        .execute(&mut **tx)
        .await?;
    ensure!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND active AND role='admin')"
        )
        .bind(actor.id)
        .fetch_one(&mut **tx)
        .await?,
        CoreError::Forbidden
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserUpdate {
    pub display_name: String,
    pub role: String,
    pub active: bool,
    pub quota_bytes: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityUpdate {
    pub hostname: String,
    pub acme_email: String,
    pub tls_mode: String,
    #[serde(default)]
    pub accept_acme_terms: bool,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct DomainInfo {
    pub name: String,
    pub active: bool,
    pub dkim_selector: String,
    pub dkim_public_key: String,
}

impl App {
    pub async fn require_admin(&self, actor: &User) -> Result<()> {
        ensure!(
            db::user(&self.pool, actor.id)
                .await?
                .is_some_and(|user| user.is_admin()),
            CoreError::Forbidden
        );
        Ok(())
    }

    pub async fn users(&self, actor: &User) -> Result<Vec<User>> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_as("SELECT id,COALESCE(sync_identity,id) AS sync_id,email,display_name,role,active,quota_bytes,change_seq FROM users ORDER BY email LIMIT 10000").fetch_all(&self.pool).await?)
    }

    pub async fn update_user(&self, actor: &User, id: Uuid, update: UserUpdate) -> Result<()> {
        ensure!(
            update.display_name.len() <= 256
                && matches!(update.role.as_str(), "admin" | "user")
                && update.quota_bytes > 0,
            CoreError::Invalid("invalid account options".into())
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        // Serialize administrator changes and address allocation, including concurrent requests.
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let permitted: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND active AND role='admin')",
        )
        .bind(actor.id)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(permitted, CoreError::Forbidden);
        let previous: Option<(String, bool)> =
            sqlx::query_as("SELECT role,active FROM users WHERE id=$1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let (role, active) = previous.ok_or(CoreError::NotFound)?;
        if role == "admin" && active && (!update.active || update.role != "admin") {
            let count: i64 =
                sqlx::query_scalar("SELECT count(*) FROM users WHERE active AND role='admin'")
                    .fetch_one(&mut *tx)
                    .await?;
            ensure!(
                count > 1,
                CoreError::Invalid("at least one active administrator is required".into())
            );
        }
        sqlx::query(
            "UPDATE users SET display_name=$1,role=$2,active=$3,quota_bytes=$4 WHERE id=$5",
        )
        .bind(update.display_name)
        .bind(update.role)
        .bind(update.active)
        .bind(update.quota_bytes)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if !update.active {
            sqlx::query("DELETE FROM sessions WHERE owner_id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'user.updated',$2)")
            .bind(actor.id)
            .bind(id.to_string())
            .execute(&mut *tx)
            .await?;
        let addresses:Vec<String>=sqlx::query_scalar("SELECT email FROM users WHERE id=$1 UNION SELECT address FROM aliases WHERE owner_id=$1").bind(id).fetch_all(&mut *tx).await?;
        let mut seq = 0;
        for address in addresses {
            seq = crate::core::change(
                &mut tx,
                id,
                "Identity",
                &crate::model::identity_id(id, &address),
                "updated",
            )
            .await?;
        }
        tx.commit().await?;
        if seq > 0 {
            self.notify(id, seq, "Identity");
        }
        Ok(())
    }

    pub async fn domains(&self, actor: &User) -> Result<Vec<DomainInfo>> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_as(
            "SELECT name,active,dkim_selector,dkim_public_key FROM domains ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn add_alias(&self, actor: &User, address: &str, owner: Uuid) -> Result<()> {
        self.require_admin(actor).await?;
        let address = config::email(address).map_err(crate::core::invalid)?;
        let domain = address
            .rsplit_once('@')
            .ok_or_else(|| CoreError::Invalid("invalid address".into()))?
            .1;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND active)"
            )
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?,
            CoreError::NotFound
        );
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1 AND active)"
            )
            .bind(domain)
            .fetch_one(&mut *tx)
            .await?,
            CoreError::NotFound
        );
        ensure!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM users WHERE email=$1 UNION ALL SELECT 1 FROM aliases WHERE address=$1)").bind(&address).fetch_one(&mut *tx).await?,CoreError::Conflict);
        ensure!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM aliases WHERE owner_id=$1")
                .bind(owner)
                .fetch_one(&mut *tx)
                .await?
                < 255,
            CoreError::Quota
        );
        sqlx::query("INSERT INTO aliases(address,owner_id) VALUES($1,$2)")
            .bind(&address)
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        let seq = crate::core::change(
            &mut tx,
            owner,
            "Identity",
            &crate::model::identity_id(owner, &address),
            "created",
        )
        .await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'alias.created',$2)")
            .bind(actor.id)
            .bind(address)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.notify(owner, seq, "Identity");
        Ok(())
    }

    pub async fn aliases(&self, actor: &User) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        let rows=sqlx::query("SELECT a.address,a.owner_id,u.email FROM aliases a JOIN users u ON u.id=a.owner_id ORDER BY a.address LIMIT 10000").fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|row|json!({"address":row.get::<String,_>("address"),"owner_id":row.get::<Uuid,_>("owner_id"),"email":row.get::<String,_>("email")})).collect())
    }

    pub async fn remove_alias(&self, actor: &User, address: &str) -> Result<()> {
        self.require_admin(actor).await?;
        let address = config::email(address).map_err(crate::core::invalid)?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let owner: Option<Uuid> =
            sqlx::query_scalar("DELETE FROM aliases WHERE address=$1 RETURNING owner_id")
                .bind(&address)
                .fetch_optional(&mut *tx)
                .await?;
        let notice = if let Some(owner) = owner {
            sqlx::query("DELETE FROM identity_settings WHERE owner_id=$1 AND address=$2")
                .bind(owner)
                .bind(&address)
                .execute(&mut *tx)
                .await?;
            Some((
                owner,
                crate::core::change(
                    &mut tx,
                    owner,
                    "Identity",
                    &crate::model::identity_id(owner, &address),
                    "destroyed",
                )
                .await?,
            ))
        } else {
            None
        };
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'alias.deleted',$2)")
            .bind(actor.id)
            .bind(address)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        if let Some((owner, seq)) = notice {
            self.notify(owner, seq, "Identity");
        }
        Ok(())
    }

    pub async fn update_identity(&self, actor: &User, update: IdentityUpdate) -> Result<()> {
        self.require_admin(actor).await?;
        let hostname = config::domain(&update.hostname).map_err(crate::core::invalid)?;
        let email = config::email(&update.acme_email).map_err(crate::core::invalid)?;
        ensure!(
            matches!(update.tls_mode.as_str(), "automatic" | "manual"),
            CoreError::Invalid("invalid TLS mode".into())
        );
        ensure!(
            update.tls_mode != "automatic" || update.accept_acme_terms,
            CoreError::Invalid(
                "accept the certificate authority terms to enable automatic TLS".into()
            )
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        sqlx::query("UPDATE settings SET hostname=$1,acme_email=$2,tls_mode=$3,tls_status=$4,tls_error=NULL,updated_at=now() WHERE singleton")
            .bind(hostname).bind(email).bind(&update.tls_mode).bind(if update.tls_mode=="automatic"{"pending"}else{"manual"}).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action) VALUES($1,'identity.updated')")
            .bind(actor.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.configured.notify_one();
        Ok(())
    }

    pub async fn create_app_password(&self, owner: Uuid, label: &str) -> Result<(Uuid, String)> {
        ensure!(
            !label.trim().is_empty() && label.len() <= 128,
            CoreError::Invalid("a label of up to 128 bytes is required".into())
        );
        let mut tx = self.pool.begin().await?;
        crate::core::lock_owner(&mut tx, owner).await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM app_passwords WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
        ensure!(
            count < 100,
            CoreError::Invalid("application credential limit reached".into())
        );
        let id = Uuid::new_v4();
        let secret = format!("smapp_{id}_{}", auth::token());
        let mut verifier = crate::credentials::nt_hash(&secret);
        let encrypted = self.credential_key.seal(owner, id, &verifier)?;
        verifier.fill(0);
        sqlx::query("INSERT INTO app_passwords(id,owner_id,label,secret_hash,ntlm_verifier) VALUES($1,$2,$3,$4,$5)")
            .bind(id)
            .bind(owner)
            .bind(label)
            .bind(auth::digest(&secret))
            .bind(encrypted)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log(actor_id,action,target) VALUES($1,'credential.created',$2)",
        )
        .bind(owner)
        .bind(id.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((id, secret))
    }

    pub async fn app_passwords(&self, owner: Uuid) -> Result<Vec<Value>> {
        let rows=sqlx::query("SELECT id,label,created_at FROM app_passwords WHERE owner_id=$1 ORDER BY created_at DESC").bind(owner).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|row|json!({"id":row.get::<Uuid,_>("id"),"label":row.get::<String,_>("label"),"created_at":row.get::<chrono::DateTime<chrono::Utc>,_>("created_at")})).collect())
    }

    pub async fn remove_app_password(&self, owner: Uuid, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM app_passwords WHERE owner_id=$1 AND id=$2")
            .bind(owner)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn queue(&self, actor: &User) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        let rows=sqlx::query("SELECT id,envelope_from,recipient,status,recovery_hold,attempts,last_error,next_attempt,created_at FROM queue ORDER BY created_at DESC LIMIT 1000").fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|row|json!({"id":row.get::<Uuid,_>("id"),"from":row.get::<String,_>("envelope_from"),"recipient":row.get::<String,_>("recipient"),"status":row.get::<String,_>("status"),"held":row.get::<bool,_>("recovery_hold"),"attempts":row.get::<i32,_>("attempts"),"error":row.get::<Option<String>,_>("last_error"),"next_attempt":row.get::<chrono::DateTime<chrono::Utc>,_>("next_attempt"),"created_at":row.get::<chrono::DateTime<chrono::Utc>,_>("created_at")})).collect())
    }

    pub async fn retry_queue(&self, actor: &User, id: Uuid) -> Result<()> {
        self.require_admin(actor).await?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let result=sqlx::query("UPDATE queue SET recovery_hold=false,next_attempt=now(),notification_next_at=now(),last_error=CASE WHEN status='pending' THEN NULL ELSE last_error END WHERE id=$1 AND (status='pending' OR (status='failed' AND notification_pending AND recovery_hold)) AND (lease_until IS NULL OR lease_until<now())").bind(id).execute(&mut *tx).await?;
        ensure!(result.rows_affected() == 1, CoreError::Conflict);
        tx.commit().await?;
        Ok(())
    }
}
