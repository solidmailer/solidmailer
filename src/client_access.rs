//! Native protocol controls shared by the console, CLI and mail clients.
use crate::{
    auth::{Credential, Principal},
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

pub(crate) const PROTOCOLS: [&str; 7] = [
    "imap", "smtp", "pop3", "jmap", "caldav", "carddav", "webdav",
];
pub fn all() -> Vec<String> {
    PROTOCOLS.map(str::to_owned).to_vec()
}
pub(crate) fn validate(items: &[String], allow_empty: bool) -> Result<()> {
    ensure!(
        (allow_empty || !items.is_empty())
            && items.len() <= PROTOCOLS.len()
            && items
                .iter()
                .enumerate()
                .all(|(i, s)| PROTOCOLS.contains(&s.as_str()) && !items[..i].contains(s)),
        CoreError::Invalid("Choose distinct supported client protocols".into())
    );
    Ok(())
}

#[derive(Deserialize, serde::Serialize, sqlx::FromRow, Default)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub protocols: Vec<String>,
    pub app_only: bool,
}
impl Policy {
    pub(crate) fn allows(&self, protocol: &str) -> bool {
        self.protocols.iter().any(|v| v == protocol)
    }
}
impl App {
    pub(crate) async fn server_policy(&self) -> Result<Policy> {
        Ok(
            sqlx::query_as("SELECT protocols,app_only FROM client_policy")
                .fetch_one(&self.pool)
                .await?,
        )
    }
    pub(crate) async fn effective_policy(&self, owner: Uuid) -> Result<Policy> {
        Ok(sqlx::query_as("SELECT app_only,ARRAY(SELECT p FROM unnest(client_protocols) p WHERE p=ANY(server_protocols)) protocols FROM client_access WHERE id=$1")
        .bind(owner).fetch_optional(&self.pool).await?.unwrap_or_default())
    }

    pub(crate) async fn note_client_usage(&self, p: &Principal) -> Result<()> {
        let Credential::Application(id) = p.credential else {
            return Ok(());
        };
        sqlx::query(
            "UPDATE app_passwords SET last_used=now(),last_protocol=$2 WHERE id=$1 AND
            (last_used IS NULL OR last_protocol<>$2 OR last_used<now()-interval '5 minutes')",
        )
        .bind(id)
        .bind(p.protocol)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn client_access(&self, actor: &User, owner: Option<Uuid>) -> Result<Value> {
        self.require_admin(actor).await?;
        let policy: Value = if let Some(id) = owner {
            sqlx::query_scalar("SELECT jsonb_build_object('protocols',client_protocols,'app_only',client_app_only) FROM users WHERE id=$1")
                .bind(id).fetch_optional(&self.pool).await?.ok_or(CoreError::NotFound)?
        } else {
            sqlx::query_scalar("SELECT jsonb_build_object('protocols',protocols,'app_only',app_only) FROM client_policy").fetch_one(&self.pool).await?
        };
        let credentials = if let Some(id) = owner {
            self.app_passwords(id).await?
        } else {
            vec![]
        };
        Ok(json!({"policy":policy,"credentials":credentials}))
    }

    pub async fn set_client_access(
        &self,
        actor: &User,
        owner: Option<Uuid>,
        policy: Policy,
    ) -> Result<()> {
        self.require_admin(actor).await?;
        validate(&policy.protocols, true)?;
        let mut tx = self.pool.begin().await?;
        if let Some(id) = owner {
            ensure!(
                sqlx::query("UPDATE users SET client_protocols=$2,client_app_only=$3 WHERE id=$1")
                    .bind(id)
                    .bind(&policy.protocols)
                    .bind(policy.app_only)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected()
                    == 1,
                CoreError::NotFound
            );
        } else {
            sqlx::query("UPDATE client_policy SET protocols=$1,app_only=$2 WHERE singleton")
                .bind(&policy.protocols)
                .bind(policy.app_only)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'clients.policy',$2)")
            .bind(actor.id)
            .bind(owner.map_or_else(|| "server".to_string(), |id| id.to_string()))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn revoke_client_credentials(
        &self,
        actor: &User,
        owner: Uuid,
        credential: Option<Uuid>,
    ) -> Result<()> {
        self.require_admin(actor).await?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT id FROM users WHERE id=$1 FOR UPDATE")
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(CoreError::NotFound)?;
        let removed = sqlx::query(
            "DELETE FROM app_passwords WHERE owner_id=$1 AND ($2::uuid IS NULL OR id=$2)",
        )
        .bind(owner)
        .bind(credential)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        ensure!(credential.is_none() || removed == 1, CoreError::NotFound);
        sqlx::query(
            "INSERT INTO audit_log(actor_id,action,target) VALUES($1,'clients.revoked',$2)",
        )
        .bind(actor.id)
        .bind(credential.map_or_else(|| owner.to_string(), |id| format!("{owner}/{id}")))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
