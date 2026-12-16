//! Server administrators delegate domains explicitly. Read scope and writes
//! share the settings lock with grant changes and address allocation.
use crate::{
    config,
    core::{self, App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
type Tx<'a> = Transaction<'a, Postgres>;

pub(crate) struct Scope {
    pub global: bool,
    pub domains: Vec<String>,
}

impl Scope {
    pub async fn load(tx: &mut Tx<'_>, actor: &User, write: bool) -> Result<Self> {
        sqlx::query(if write {
            "SELECT singleton FROM settings WHERE singleton FOR UPDATE"
        } else {
            "SELECT singleton FROM settings WHERE singleton FOR SHARE"
        })
        .execute(&mut **tx)
        .await?;
        let (global,domains):(bool,Vec<String>)=sqlx::query_as("SELECT is_server, ARRAY(SELECT domain FROM domain_admins WHERE owner_id=u.id) FROM console_accounts u WHERE u.id=$1").bind(actor.id).fetch_optional(&mut **tx).await?.ok_or(CoreError::Forbidden)?;
        ensure!(global || !domains.is_empty(), CoreError::Forbidden);
        Ok(Self { global, domains })
    }
    pub fn domain(&self, domain: &str) -> Result<()> {
        ensure!(
            self.global || self.domains.iter().any(|d| d == domain),
            CoreError::Forbidden
        );
        Ok(())
    }
    pub async fn account(&self, tx: &mut Tx<'_>, id: Uuid) -> Result<String> {
        // Privileged accounts and multi-domain principals are never controlled
        // through a single tenant, even for password or forwarding changes.
        let row: Option<(String, bool)> =
            sqlx::query_as("SELECT email,sm_delegable(u.id,$2) FROM users u WHERE id=$1")
                .bind(id)
                .bind(&self.domains)
                .fetch_optional(&mut **tx)
                .await?;
        let (address, allowed) = row.ok_or(CoreError::NotFound)?;
        ensure!(self.global || allowed, CoreError::Forbidden);
        Ok(address)
    }
}
pub(crate) fn host(address: &str) -> &str {
    address.rsplit_once('@').map(|a| a.1).unwrap_or_default()
}
pub(crate) async fn vacant(tx: &mut Tx<'_>, address: &str) -> Result<()> {
    ensure!(
        !address.starts_with("srs0=") && !address.starts_with("srs1="),
        CoreError::Invalid("Reserved return address".into())
    );
    ensure!(
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1 AND active)"
        )
        .bind(host(address))
        .fetch_one(&mut **tx)
        .await?,
        CoreError::NotFound
    );
    ensure!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM users WHERE email=$1 UNION ALL SELECT 1 FROM aliases WHERE address=$1 UNION ALL SELECT 1 FROM forward_routes WHERE address=$1)").bind(address).fetch_one(&mut **tx).await?,CoreError::Conflict);
    Ok(())
}
pub(crate) async fn audit(tx: &mut Tx<'_>, actor: &User, verb: &str, target: &str) -> Result<()> {
    sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,$2,$3)")
        .bind(actor.id)
        .bind(verb)
        .bind(target)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DomainOptions {
    pub plus_addressing: bool,
    pub catch_all: Option<Uuid>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AliasOptions {
    pub owner_id: Uuid,
    #[serde(default = "yes")]
    pub receive: bool,
    #[serde(default = "yes")]
    pub send_as: bool,
    pub expires_at: Option<DateTime<Utc>>,
}
fn yes() -> bool {
    true
}
impl App {
    pub async fn profile(&self, user: &User) -> Result<Value> {
        let mut profile = json!(user);
        profile["managed_domains"] = json!(
            sqlx::query_scalar::<_, String>(
                "SELECT domain FROM domain_admins WHERE owner_id=$1 ORDER BY domain"
            )
            .bind(user.id)
            .fetch_all(&self.pool)
            .await?
        );
        profile["default_sender"]=json!(sqlx::query_scalar::<_,String>("SELECT a.address FROM users u JOIN sending_aliases a ON a.owner_id=u.id AND a.address=u.default_sender WHERE u.id=$1").bind(user.id).fetch_optional(&self.pool).await?);
        profile["used_bytes"] = json!(self.storage_usage(user.id).await?.0);
        Ok(profile)
    }
    pub async fn directory(&self, actor: &User) -> Result<Vec<Value>> {
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, false).await?;
        let rows=sqlx::query_scalar("SELECT jsonb_build_object('id',u.id,'email',u.email,'display_name',u.display_name,'role',u.role,'active',u.active,'quota_bytes',u.quota_bytes,'used_bytes',a.used_bytes,'change_seq',u.change_seq,'managed_domains',ARRAY(SELECT domain FROM domain_admins WHERE owner_id=u.id AND ($1 OR domain=ANY($2)) ORDER BY domain),'editable',$1 OR sm_delegable(u.id,$2)) FROM users u JOIN account_storage a ON a.id=u.id WHERE $1 OR u.domain=ANY($2) ORDER BY u.email LIMIT 10000").bind(s.global).bind(&s.domains).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(rows)
    }
    pub async fn set_delegate(
        &self,
        actor: &User,
        domain: &str,
        id: Uuid,
        grant: bool,
    ) -> Result<()> {
        let domain = config::domain(domain).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        if grant {
            ensure!(sqlx::query("INSERT INTO domain_admins(domain,owner_id) SELECT d.name,u.id FROM domains d,users u WHERE d.name=$1 AND d.active AND u.id=$2 AND u.active AND u.role='user' ON CONFLICT DO NOTHING").bind(&domain).bind(id).execute(&mut *tx).await?.rows_affected()==1,CoreError::Conflict);
        } else {
            sqlx::query("DELETE FROM domain_admins WHERE domain=$1 AND owner_id=$2")
                .bind(&domain)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        audit(
            &mut tx,
            actor,
            if grant {
                "domain.admin.granted"
            } else {
                "domain.admin.revoked"
            },
            &format!("{id}@{domain}"),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn domain_options(
        &self,
        actor: &User,
        domain: &str,
        input: DomainOptions,
    ) -> Result<()> {
        let domain = config::domain(domain).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, true).await?;
        s.domain(&domain)?;
        if let Some(id) = input.catch_all {
            ensure!(
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND domain=$2 AND active)"
                )
                .bind(id)
                .bind(&domain)
                .fetch_one(&mut *tx)
                .await?,
                CoreError::Invalid("Choose an active mailbox in this domain".into())
            );
        }
        ensure!(
            sqlx::query(
                "UPDATE domains SET plus_addressing=$1,catch_all=$2 WHERE name=$3 AND active"
            )
            .bind(input.plus_addressing)
            .bind(input.catch_all)
            .bind(&domain)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1,
            CoreError::NotFound
        );
        audit(&mut tx, actor, "domain.routing", &domain).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn rename_account(
        &self,
        actor: &User,
        id: Uuid,
        new_address: &str,
        retain: bool,
    ) -> Result<()> {
        let address = config::email(new_address).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, true).await?;
        let old = s.account(&mut tx, id).await?;
        ensure!(
            host(&old) == host(&address),
            CoreError::Invalid("Rename within the same mail domain".into())
        );
        vacant(&mut tx, &address).await?;
        sqlx::query("UPDATE users SET email=$2 WHERE id=$1")
            .bind(id)
            .bind(&address)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE forward_routes SET address=$2 WHERE address=$1 AND NOT standalone")
            .bind(&old)
            .bind(&address)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE forward_targets SET destination=$2 WHERE local_id=$1")
            .bind(id)
            .bind(&address)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE identity_settings SET address=$2 WHERE owner_id=$1 AND address=$3")
            .bind(id)
            .bind(&address)
            .bind(&old)
            .execute(&mut *tx)
            .await?;
        if retain {
            alias_capacity(&mut tx, id).await?;
            sqlx::query("INSERT INTO aliases(address,owner_id) VALUES($1,$2)")
                .bind(&old)
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        for stmt in [
            "DELETE FROM sessions WHERE owner_id=$1",
            "DELETE FROM app_passwords WHERE owner_id=$1",
        ] {
            sqlx::query(stmt).bind(id).execute(&mut *tx).await?;
        }
        identity(
            &mut tx,
            id,
            &old,
            if retain { "updated" } else { "destroyed" },
        )
        .await?;
        let seq = identity(&mut tx, id, &address, "created").await?;
        audit(
            &mut tx,
            actor,
            "user.renamed",
            &format!("{old} -> {address}"),
        )
        .await?;
        tx.commit().await?;
        self.notify(id, seq, "Identity");
        Ok(())
    }
    pub async fn delete_account(&self, actor: &User, id: Uuid, confirmation: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, true).await?;
        let address = s.account(&mut tx, id).await?;
        ensure!(
            address == confirmation && actor.id != id,
            CoreError::Invalid("Confirm the exact email address of another account".into())
        );
        let removable:bool=sqlx::query_scalar("SELECT NOT active AND role='user' AND NOT EXISTS(SELECT 1 FROM domain_admins WHERE owner_id=$1) FROM users WHERE id=$1 FOR UPDATE").bind(id).fetch_one(&mut *tx).await?;
        ensure!(
            removable,
            CoreError::Invalid("Remove administrative roles and suspend this account first".into())
        );
        ensure!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM queue WHERE owner_id=$1 AND (status IN ('pending','local') OR notification_pending) UNION ALL SELECT 1 FROM forward_targets WHERE local_id=$1 UNION ALL SELECT 1 FROM forward_routes WHERE owner_id=$1 AND standalone UNION ALL SELECT 1 FROM domains WHERE catch_all=$1)").bind(id).fetch_one(&mut *tx).await?,CoreError::Invalid("Clear dependent forwarders, catch-all, pending mail and failure notices first".into()));
        // Run journal triggers while their owner still exists, then cascade
        // account metadata. Blobs may also belong to other accounts.
        for stmt in [
            "DELETE FROM messages WHERE owner_id=$1",
            "DELETE FROM mailboxes WHERE owner_id=$1",
            "DELETE FROM dav_nodes WHERE owner_id=$1",
            "DELETE FROM users WHERE id=$1",
        ] {
            sqlx::query(stmt).bind(id).execute(&mut *tx).await?;
        }
        sqlx::query("UPDATE domains SET assign_service_addresses=true WHERE name=$1 AND NOT EXISTS(SELECT 1 FROM users WHERE domain=$1)")
            .bind(host(&address)).execute(&mut *tx).await?;
        audit(&mut tx, actor, "user.deleted", &address).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn write_alias(
        &self,
        actor: &User,
        address: &str,
        input: Option<AliasOptions>,
        create: bool,
    ) -> Result<()> {
        let address = config::email(address).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, true).await?;
        s.domain(host(&address))?;
        let old: Option<Uuid> = sqlx::query_scalar("SELECT owner_id FROM aliases WHERE address=$1")
            .bind(&address)
            .fetch_optional(&mut *tx)
            .await?;
        if create {
            vacant(&mut tx, &address).await?;
        } else if let Some(owner) = old {
            s.account(&mut tx, owner).await?;
        } else if input.is_some() {
            return Err(CoreError::NotFound.into());
        }
        let mut notices = Vec::new();
        if let Some(owner) = old
            && input.as_ref().is_none_or(|i| i.owner_id != owner)
        {
            sqlx::query("UPDATE users SET default_sender=NULL WHERE id=$1 AND default_sender=$2")
                .bind(owner)
                .bind(&address)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM identity_settings WHERE owner_id=$1 AND address=$2")
                .bind(owner)
                .bind(&address)
                .execute(&mut *tx)
                .await?;
            notices.push((
                owner,
                identity(&mut tx, owner, &address, "destroyed").await?,
            ));
        }
        let action = if let Some(input) = input {
            let owner = input.owner_id;
            s.account(&mut tx, owner).await?;
            ensure!(
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND active)"
                )
                .bind(owner)
                .fetch_one(&mut *tx)
                .await?,
                CoreError::NotFound
            );
            if old != Some(owner) {
                alias_capacity(&mut tx, owner).await?;
            }
            sqlx::query("INSERT INTO aliases(address,owner_id,receive,send_as,expires_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(address) DO UPDATE SET owner_id=$2,receive=$3,send_as=$4,expires_at=$5,expiry_reported=false").bind(&address).bind(owner).bind(input.receive).bind(input.send_as).bind(input.expires_at).execute(&mut *tx).await?;
            let visible = input.send_as && input.expires_at.is_none_or(|v| v > Utc::now());
            notices.push((
                owner,
                identity(
                    &mut tx,
                    owner,
                    &address,
                    if !visible {
                        "destroyed"
                    } else if old == Some(owner) {
                        "updated"
                    } else {
                        "created"
                    },
                )
                .await?,
            ));
            if create {
                "alias.created"
            } else {
                "alias.updated"
            }
        } else {
            sqlx::query("DELETE FROM aliases WHERE address=$1")
                .bind(&address)
                .execute(&mut *tx)
                .await?;
            "alias.deleted"
        };
        audit(&mut tx, actor, action, &address).await?;
        tx.commit().await?;
        for (owner, seq) in notices {
            self.notify(owner, seq, "Identity");
        }
        Ok(())
    }
}
async fn identity(tx: &mut Tx<'_>, id: Uuid, address: &str, operation: &str) -> Result<i64> {
    core::change(
        tx,
        id,
        "Identity",
        &crate::model::identity_id(id, address),
        operation,
    )
    .await
}
pub(crate) async fn alias_capacity(tx: &mut Tx<'_>, id: Uuid) -> Result<()> {
    ensure!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM aliases WHERE owner_id=$1")
            .bind(id)
            .fetch_one(&mut **tx)
            .await?
            < 255,
        CoreError::Quota
    );
    Ok(())
}
impl App {
    pub async fn require_operator(&self, actor: &User) -> Result<()> {
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM console_accounts WHERE id=$1)"
            )
            .bind(actor.id)
            .fetch_one(&self.pool)
            .await?,
            CoreError::Forbidden
        );
        Ok(())
    }
}

impl App {
    pub async fn default_sender(&self, actor: &User, owner: Uuid, address: &str) -> Result<()> {
        let address = config::email(address).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        if actor.id != owner {
            Scope::load(&mut tx, actor, true)
                .await?
                .account(&mut tx, owner)
                .await?;
        } else {
            sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
                .execute(&mut *tx)
                .await?;
        }
        ensure!(
            crate::delivery_store::allowed_sender(&mut tx, owner, &address).await?,
            CoreError::Forbidden
        );
        sqlx::query("UPDATE users SET default_sender=NULLIF($1,email) WHERE id=$2")
            .bind(&address)
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

impl App {
    // Sender authorization checks the timestamp directly. Also tell connected
    // JMAP clients when a previously visible identity has expired.
    pub(crate) async fn expire_aliases(&self) -> Result<()> {
        if !sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM aliases WHERE NOT expiry_reported AND send_as AND expires_at<=now())").fetch_one(&self.pool).await? {return Ok(());}
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let expired:Vec<(Uuid,String)>=sqlx::query_as("UPDATE aliases SET expiry_reported=true WHERE address IN (SELECT address FROM aliases WHERE NOT expiry_reported AND send_as AND expires_at<=now() ORDER BY expires_at LIMIT 100) RETURNING owner_id,address").fetch_all(&mut *tx).await?;
        let mut notices = Vec::new();
        for (owner, address) in expired {
            notices.push((
                owner,
                identity(&mut tx, owner, &address, "destroyed").await?,
            ));
        }
        tx.commit().await?;
        for (owner, seq) in notices {
            self.notify(owner, seq, "Identity");
        }
        Ok(())
    }
}
