use crate::directory::{AliasOptions, Scope};
use crate::{
    auth, config,
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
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
        let mut result: Vec<DomainInfo>=sqlx::query_as(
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
        for domain in &mut result {
            domain.dkim_public_key = crate::dkim::export(&domain.dkim_public_key);
        }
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
        self.issue_app_password(owner, label, crate::client_access::all(), None)
            .await
    }
    pub async fn issue_app_password(
        &self,
        owner: Uuid,
        label: &str,
        protocols: Vec<String>,
        days: Option<i32>,
    ) -> Result<(Uuid, String)> {
        crate::client_access::validate(&protocols, false)?;
        ensure!(
            days.is_none_or(|v| (1..=3650).contains(&v)),
            CoreError::Invalid("Expiry must be 1 to 3650 days".into())
        );
        ensure!(
            !label.trim().is_empty() && label.len() <= 128 && !label.contains(char::is_control),
            CoreError::Invalid("a label of up to 128 bytes is required".into())
        );
        let mut tx = self.pool.begin().await?;
        crate::core::lock_owner(&mut tx, owner).await?;
        sqlx::query("DELETE FROM app_passwords WHERE owner_id=$1 AND expires_at<=now()")
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM app_passwords WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
        ensure!(
            count < 100,
            CoreError::Invalid("application credential limit reached".into())
        );
        let id = Uuid::new_v4();
        let unrestricted =
            protocols.len() == crate::client_access::PROTOCOLS.len() && days.is_none();
        let secret = if unrestricted {
            format!("smapp_{id}_{}", auth::token())
        } else {
            // 38 ASCII characters fit clients with a short password field.
            use rand::RngCore;
            let mut randomness = [0u8; 20];
            rand::rngs::OsRng.fill_bytes(&mut randomness);
            format!("smapp_{}", data_encoding::BASE32_NOPAD.encode(&randomness))
        };
        let encrypted = if unrestricted {
            let mut verifier = crate::credentials::nt_hash(&secret);
            let value = self.credential_key.seal(owner, id, &verifier)?;
            verifier.fill(0);
            Some(value)
        } else {
            None
        };
        sqlx::query("INSERT INTO app_passwords(id,owner_id,label,secret_hash,ntlm_verifier,protocols,expires_at) VALUES($1,$2,$3,$4,$5,$6,now()+$7::int*interval '1 day')")
            .bind(id)
            .bind(owner)
            .bind(label)
            .bind(auth::digest(&secret))
            .bind(encrypted).bind(protocols).bind(days)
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
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',id,'label',label,'created_at',created_at,'protocols',protocols,
            'expires_at',expires_at,'last_used',last_used,'last_protocol',last_protocol)
            FROM app_passwords WHERE owner_id=$1 ORDER BY created_at DESC").bind(owner).fetch_all(&self.pool).await?)
    }

    pub async fn remove_app_password(&self, owner: Uuid, id: Uuid) -> Result<()> {
        sqlx::query("WITH revoked AS (DELETE FROM app_passwords WHERE owner_id=$1 AND id=$2 RETURNING id)
            INSERT INTO audit_log(actor_id,action,target) SELECT $1,'credential.revoked',id::text FROM revoked")
            .bind(owner).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn queue(&self, actor: &User) -> Result<Vec<Value>> {
        self.queue_page(actor, "all", 0).await
    }

    pub async fn queue_page(&self, actor: &User, view: &str, offset: u32) -> Result<Vec<Value>> {
        self.queue_scoped(actor, "", view, offset).await
    }
    pub(crate) async fn queue_scoped(
        &self,
        actor: &User,
        domain: &str,
        view: &str,
        offset: u32,
    ) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        ensure!(
            matches!(view, "all" | "active" | "review" | "failed" | "expired"),
            CoreError::Invalid("Unknown queue view".into())
        );
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',id,'from',envelope_from,'recipient',recipient,
            'status',CASE WHEN expired THEN 'expired' WHEN status='local' THEN 'pending' ELSE status END,
            'review',CASE WHEN status='pending' AND automation IS NULL THEN CASE
              WHEN outbound_review='cancel' THEN 'cancelling'
              WHEN outbound_review='flagged' THEN 'flagged'
              WHEN EXISTS(SELECT FROM sender_guard g WHERE g.owner_id=queue.owner_id AND g.paused_at IS NOT NULL) THEN 'paused'
            END END,
            'held',recovery_hold,'attempts',attempts,'error',last_error,'next_attempt',next_attempt,'created_at',created_at,
            'until',recover_until,'restored',restored,'retried',retried,
            'recoverable',COALESCE(recover_until>now() AND recovery_blob IS NOT NULL AND owner_id IS NOT NULL,false),
            'retryable',COALESCE(recover_until>now() AND retried IS NULL AND owner_id IS NOT NULL AND (automation IS NULL OR automation IN ('forward','local')),false))
            FROM queue WHERE ($3='' OR lower(split_part(envelope_from,'@',2))=$3 OR lower(split_part(recipient,'@',2))=$3) AND ($1='all' OR ($1='active' AND status IN ('pending','local'))
               OR ($1='review' AND status='pending' AND automation IS NULL AND (outbound_review='cancel' OR
                    EXISTS(SELECT FROM sender_guard g WHERE g.owner_id=queue.owner_id AND g.paused_at IS NOT NULL)))
               OR ($1='failed' AND status='failed' AND NOT expired) OR ($1='expired' AND expired))
            ORDER BY created_at DESC,id LIMIT 1000 OFFSET $2")
            .bind(view).bind(i64::from(offset)).bind(domain).fetch_all(&self.pool).await?)
    }

    pub async fn restore_queue(&self, actor: &User, id: Uuid) -> Result<()> {
        let _slot = self.transfer_slots.acquire().await?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let owner = failed_owner(&mut tx, id).await?;
        let row=sqlx::query("SELECT b.id,b.raw,m.id AS mailbox FROM queue q JOIN blobs b ON b.id=COALESCE(q.original_id,q.recovery_blob)
            JOIN mailboxes m ON m.owner_id=q.owner_id AND m.role='inbox'
            WHERE q.id=$1 AND q.owner_id=$2 AND q.status='failed' AND q.recover_until>now() AND NOT q.restored FOR UPDATE OF q")
            .bind(id).bind(owner).fetch_optional(&mut *tx).await?.ok_or(CoreError::Conflict)?;
        let raw: Vec<u8> = row.get("raw");
        let parsed = crate::mail::metadata(&raw)?;
        self.check_space(&mut tx, 0).await?;
        let (_, _, seq) = crate::core::append_tx(
            &mut tx,
            owner,
            row.get("mailbox"),
            row.get("id"),
            &parsed,
            raw.len() as i64,
            &[],
            None,
        )
        .await?;
        sqlx::query("UPDATE queue SET restored=true WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        crate::directory::audit(&mut tx, actor, "queue.restore", &id.to_string()).await?;
        tx.commit().await?;
        self.notify(owner, seq, "Email");
        Ok(())
    }

    pub async fn retry_queue(&self, actor: &User, id: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let result=sqlx::query("UPDATE queue SET recovery_hold=false,next_attempt=now(),notification_next_at=now(),last_error=CASE WHEN status IN ('pending','local') THEN NULL ELSE last_error END WHERE id=$1 AND (status IN ('pending','local') OR (status='failed' AND notification_pending AND recovery_hold)) AND (lease_until IS NULL OR lease_until<now())").bind(id).execute(&mut *tx).await?;
        if result.rows_affected() == 0 {
            sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
                .execute(&mut *tx)
                .await?;
            let owner = failed_owner(&mut tx, id).await?;
            let row=sqlx::query("SELECT q.*,octet_length(b.raw)::bigint bytes FROM queue q JOIN blobs b ON b.id=q.recovery_blob
                WHERE q.id=$1 AND q.owner_id=$2 AND status='failed' AND q.recover_until>now()
                AND NOT q.recovery_hold AND q.retried IS NULL AND (q.automation IS NULL OR q.automation IN ('forward','local')) FOR UPDATE OF q")
                .bind(id).bind(owner).fetch_optional(&mut *tx).await?.ok_or(CoreError::Conflict)?;
            let address: String = row.get("envelope_from");
            let blob: Uuid = row.get("recovery_blob");
            let kind = row.get::<Option<String>, _>("automation");
            crate::delivery_store::capacity(&mut tx, owner, 1).await?;
            self.check_space(&mut tx, 0).await?;
            if kind.is_none() {
                ensure!(
                    crate::delivery_store::allowed_sender(&mut tx, owner, &address).await?,
                    CoreError::Forbidden
                );
                crate::guard::admit(&mut tx, owner, 1).await?;
                crate::traffic::reserve(&mut tx, owner, &address, "", 1).await?;
                if !crate::storage::holds(&mut tx, owner, blob).await? {
                    crate::storage::check(&mut tx, owner, row.get("bytes")).await?;
                }
            } else if kind.as_deref() == Some("forward") && !address.is_empty() {
                ensure!(sqlx::query("UPDATE forward_receipts SET expires_at=now()+interval '10 days' WHERE address=$1 AND owner_id=$2")
                    .bind(&address).bind(owner).execute(&mut *tx).await?.rows_affected()==1,CoreError::Conflict);
            }
            // New attempt, new lifetime. The previous failure and submission receipt remain historical.
            let new = Uuid::new_v4();
            sqlx::query("INSERT INTO queue(id,owner_id,blob_id,original_id,recovery_blob,envelope_from,recipient,status,automation,message_ref,local_addresses,junk)
            SELECT $2,owner_id,CASE WHEN automation IS NULL THEN recovery_blob END,original_id,CASE WHEN automation IS NOT NULL THEN recovery_blob END,
              envelope_from,recipient,CASE WHEN automation IS NULL THEN 'pending' ELSE 'local' END,automation,message_ref,local_addresses,junk FROM queue WHERE id=$1")
                .bind(id).bind(new).execute(&mut *tx).await?;
            sqlx::query("UPDATE queue SET retried=$2 WHERE id=$1")
                .bind(id)
                .bind(new)
                .execute(&mut *tx)
                .await?;
        }
        crate::directory::audit(&mut tx, actor, "queue.retry", &id.to_string()).await?;
        tx.commit().await?;
        Ok(())
    }
}
async fn failed_owner(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Uuid> {
    let owner = sqlx::query_scalar::<_, Uuid>(
        "SELECT owner_id FROM queue WHERE id=$1 AND status='failed' AND owner_id IS NOT NULL",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(CoreError::Conflict)?;
    crate::core::lock_owner(tx, owner).await?;
    Ok(owner)
}
