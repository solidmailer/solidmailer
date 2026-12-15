use crate::directory::{AliasOptions, Scope};
use crate::{
    auth, config,
    core::{App, CoreError},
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
            "SELECT EXISTS(SELECT 1 FROM server_admins WHERE id=$1 AND active)"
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
    pub timezone: String,
    #[serde(default)]
    pub notification_email: String,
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
    pub plus_addressing: bool,
    pub catch_all: Option<Uuid>,
    pub mailboxes: i64,
    pub used_bytes: i64,
    pub quota_bytes: i64,
    pub aliases: i64,
    pub forwarders: i64,
    pub service_addresses: bool,
    pub dns_verified: bool,
}

impl App {
    pub async fn require_admin(&self, actor: &User) -> Result<()> {
        ensure!(
            actor.is_admin()
                && sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM server_admins WHERE id=$1 AND active)"
                )
                .bind(actor.id)
                .fetch_one(&self.pool)
                .await?,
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
                && update.role == "user"
                && (1..=107374182400000).contains(&update.quota_bytes),
            CoreError::Invalid("invalid account options".into())
        );
        let mut tx = self.pool.begin().await?;
        let scope = Scope::load(&mut tx, actor, true).await?;
        scope.account(&mut tx, id).await?;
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
        let mut tx = self.pool.begin().await?;
        let scope = Scope::load(&mut tx, actor, false).await?;
        let result=sqlx::query_as(
            "SELECT d.name,d.active,d.dkim_selector,d.dkim_public_key,d.plus_addressing,d.catch_all,
                COALESCE(d.dns_passed_at>now()-interval '1 day',false) AS dns_verified,
                (EXISTS(SELECT 1 FROM sm_recipient('postmaster@'||d.name) WHERE kind IN ('alias','mailbox'))
                AND EXISTS(SELECT 1 FROM sm_recipient('abuse@'||d.name) WHERE kind IN ('alias','mailbox'))) AS service_addresses,
                (SELECT count(*) FROM aliases a WHERE split_part(a.address,'@',2)=d.name) aliases,
                (SELECT count(*) FROM forward_routes r WHERE split_part(r.address,'@',2)=d.name) forwarders,
                s.* FROM domains d CROSS JOIN LATERAL
                (SELECT count(*) mailboxes,COALESCE(sum(a.used_bytes),0)::bigint used_bytes,COALESCE(sum(a.quota_bytes),0)::bigint quota_bytes
                 FROM users u JOIN account_storage a ON a.id=u.id WHERE u.domain=d.name) s
             WHERE $1 OR d.name=ANY($2) ORDER BY d.name",
        ).bind(scope.global).bind(scope.domains).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(result)
    }
    pub async fn add_alias(&self, actor: &User, address: &str, owner: Uuid) -> Result<()> {
        self.write_alias(
            actor,
            address,
            Some(AliasOptions {
                owner_id: owner,
                send_as: true,
                receive: true,
                expires_at: None,
            }),
            true,
        )
        .await
    }
    pub async fn aliases(&self, actor: &User) -> Result<Vec<Value>> {
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, false).await?;
        let rows=sqlx::query_scalar("SELECT (to_jsonb(a)-'expiry_reported') || jsonb_build_object('email',u.email,'editable',$1 OR sm_delegable(u.id,$2)) FROM aliases a JOIN users u ON u.id=a.owner_id WHERE $1 OR (split_part(a.address,'@',2)=ANY($2) AND u.domain=ANY($2)) ORDER BY a.address LIMIT 10000").bind(s.global).bind(s.domains).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(rows)
    }
    pub async fn remove_alias(&self, actor: &User, address: &str) -> Result<()> {
        self.write_alias(actor, address, None, false).await
    }

    pub async fn update_identity(&self, actor: &User, update: IdentityUpdate) -> Result<()> {
        self.require_admin(actor).await?;
        let hostname = config::domain(&update.hostname).map_err(crate::core::invalid)?;
        let contact = crate::onboarding::validate_settings(
            &update.timezone,
            &update.notification_email,
            &update.tls_mode,
            update.accept_acme_terms,
        )?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let webmail: String =
            sqlx::query_scalar("SELECT webmail_hostname FROM settings WHERE singleton")
                .fetch_one(&mut *tx)
                .await?;
        crate::management_access::distinct_hostnames(&hostname, &webmail)?;
        ensure!(
            !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM browser_names WHERE hostname=$1)
                OR EXISTS(SELECT 1 FROM webmail_hosts WHERE hostname=$1)
                OR EXISTS(SELECT 1 FROM sts_domains WHERE 'mta-sts.'||domain=$1)"
            )
            .bind(&hostname)
            .fetch_one(&mut *tx)
            .await?,
            crate::core::invalid("Hostname is already in use")
        );
        sqlx::query("UPDATE sts_domains SET revision=left(replace(gen_random_uuid()::text,'-',''),24) WHERE (SELECT hostname<>$1 FROM settings)").bind(&hostname).execute(&mut *tx).await?;
        sqlx::query("UPDATE domains SET dns_revision=gen_random_uuid(),dns_passed_at=NULL WHERE (SELECT hostname<>$1 FROM settings WHERE singleton)").bind(&hostname).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM server_alerts WHERE (SELECT notification_email<>$1 FROM settings WHERE singleton)").bind(&contact).execute(&mut *tx).await?;
        sqlx::query("UPDATE settings SET hostname=$1,timezone=$2,notification_email=$3,tls_mode=$4,
            tls_status=CASE WHEN hostname=$1 AND tls_mode=$4 AND tls_status='ready' THEN 'ready'
                WHEN $4='automatic' THEN 'pending' WHEN $4='later' THEN 'deferred' ELSE 'manual' END,
            tls_error=NULL,updated_at=now() WHERE singleton")
            .bind(hostname).bind(update.timezone).bind(contact).bind(&update.tls_mode).execute(&mut *tx).await?;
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
