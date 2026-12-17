//! Destination pacing is independent of the sender's chosen transport.
use crate::{
    config::{self, Relay},
    core::{App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Rule {
    Destination {
        domain: String,
        per_minute: i32,
    },
    Route {
        domain: String,
        transactional: bool,
        relays: Vec<Relay>,
    },
    Remove {
        domain: String,
    },
}

fn purpose(domain: &str, relay: &Relay) -> String {
    format!(
        "outbound:{}",
        crate::auth::digest(&format!("{domain}:{}", json!(relay)))
    )
}

impl App {
    pub async fn routing(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let routes: Vec<Value> =
            sqlx::query_scalar("SELECT to_jsonb(r)-'secrets' FROM sender_routes r ORDER BY domain")
                .fetch_all(&self.pool)
                .await?;
        let destinations:Vec<Value>=sqlx::query_scalar("WITH stats AS (
         SELECT lower(split_part(recipient,'@',2)) domain,count(*) FILTER(WHERE status='delivered') delivered,
           count(*) FILTER(WHERE status='failed') failed,count(*) FILTER(WHERE status='deferred') deferred
         FROM mail_events WHERE happened_at>=now()-interval '7 days' AND direction='outgoing' AND status IN ('failed','delivered','deferred')
         GROUP BY 1 ORDER BY count(*) DESC LIMIT 200
        ) SELECT jsonb_build_object('domain',domain,'per_minute',coalesce(per_minute,0),'paused_until',CASE WHEN paused_until>now() THEN paused_until END,
           'delivered',coalesce(delivered,0),'failed',coalesce(failed,0),'deferred',coalesce(deferred,0),
           'warning',coalesce((failed>=3 AND failed*20>=delivered+failed) OR (deferred>=5 AND deferred*4>=delivered+failed+deferred),false) OR coalesce(paused_until>now(),false))
           FROM destination_pacing FULL JOIN stats USING(domain) WHERE domain<>'' AND (per_minute>0 OR paused_until>now() OR delivered IS NOT NULL)
           ORDER BY per_minute DESC NULLS LAST,domain").fetch_all(&self.pool).await?;
        Ok(json!({"routes":routes,"destinations":destinations}))
    }

    pub async fn set_routing(&self, actor: &User, rule: Rule) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let domain = match &rule {
            Rule::Destination { domain, .. } => config::domain(domain).map_err(invalid)?,
            Rule::Route { domain, .. } | Rule::Remove { domain } if domain == "*" => {
                "*".to_string()
            }
            Rule::Route { domain, .. } | Rule::Remove { domain } => {
                config::domain(domain).map_err(invalid)?
            }
        };
        match rule {
            Rule::Destination { per_minute, .. } => {
                ensure!(
                    (0..=60000).contains(&per_minute),
                    invalid("Use 0 to 60000 deliveries per minute")
                );
                sqlx::query("INSERT INTO destination_pacing(domain,per_minute) VALUES($1,$2) ON CONFLICT(domain) DO UPDATE SET per_minute=$2,next_slot=NULL")
                    .bind(&domain).bind(per_minute).execute(&mut *tx).await?;
            }
            Rule::Remove { .. } => {
                sqlx::query("DELETE FROM sender_routes WHERE domain=$1")
                    .bind(&domain)
                    .execute(&mut *tx)
                    .await?;
            }
            Rule::Route {
                transactional,
                mut relays,
                ..
            } => {
                ensure!(relays.len() <= 4, invalid("Use up to four relays"));
                ensure!(
                    domain == "*"
                        || sqlx::query_scalar::<_, bool>(
                            "SELECT EXISTS(SELECT FROM domains WHERE name=$1 AND active)"
                        )
                        .bind(&domain)
                        .fetch_one(&mut *tx)
                        .await?,
                    CoreError::NotFound
                );
                let mut secrets = Vec::new();
                for relay in &mut relays {
                    relay.host = config::domain(&relay.host).map_err(invalid)?;
                    ensure!(relay.port != 0, invalid("Choose a relay port"));
                    let password = relay
                        .password
                        .take()
                        .filter(|s| !s.is_empty())
                        .map(zeroize::Zeroizing::new);
                    secrets.push(if let Some(name)=&relay.username {
                        ensure!(!name.trim().is_empty() && name.len()<320 && !name.chars().any(char::is_control),invalid("Invalid username"));
                        if let Some(password)=password{
                            ensure!(password.len()<=4096,invalid("Password too long"));
                            self.credential_key.protect(&purpose(&domain,relay),password.as_bytes())?
                        }else{
                            sqlx::query_scalar::<_,Vec<u8>>("SELECT secrets[pos] FROM sender_routes r, jsonb_array_elements(r.relays) WITH ORDINALITY AS x(config,pos) WHERE domain=$1 AND config=$2 LIMIT 1")
                                .bind(&domain).bind(json!(relay)).fetch_optional(&mut *tx).await?.ok_or_else(||invalid("Enter the relay password"))?
                        }
                    }else{
                        ensure!(password.is_none(),invalid("A username is required")); Vec::new()
                    });
                }
                sqlx::query("INSERT INTO sender_routes(domain,transactional,relays,secrets) VALUES($1,$2,$3,$4)
                   ON CONFLICT(domain) DO UPDATE SET transactional=$2,relays=$3,secrets=$4").bind(&domain).bind(transactional).bind(json!(relays)).bind(secrets).execute(&mut *tx).await?;
            }
        }
        directory::audit(&mut tx, actor, "routing.updated", &domain).await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn relays_for(&self, sender: &str) -> Result<Vec<Relay>> {
        let domain = sender.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
        let Some(row)=sqlx::query("SELECT * FROM sender_routes WHERE domain IN (lower($1),'*') ORDER BY domain='*' LIMIT 1").bind(domain).fetch_optional(&self.pool).await? else{return Ok(vec![])};
        let mut relays: Vec<Relay> = serde_json::from_value(row.get("relays"))?;
        let secrets: Vec<Vec<u8>> = row.get("secrets");
        ensure!(relays.len() == secrets.len(), "Invalid route");
        for (relay, protected) in relays.iter_mut().zip(secrets) {
            if relay.username.is_some() {
                let secret = self
                    .credential_key
                    .unprotect(&purpose(row.get("domain"), relay), &protected)?;
                relay.password = Some(std::str::from_utf8(&secret)?.to_owned());
            }
        }
        Ok(relays)
    }
}

pub(crate) async fn validate_key(
    connection: &mut sqlx::PgConnection,
    key: Option<&crate::credentials::Key>,
) -> Result<()> {
    if !sqlx::query_scalar::<_, bool>("SELECT to_regclass('sender_routes') IS NOT NULL")
        .fetch_one(&mut *connection)
        .await?
    {
        return Ok(());
    }
    for (domain, relays, secrets) in sqlx::query_as::<_, (String, Value, Vec<Vec<u8>>)>(
        "SELECT domain,relays,secrets FROM sender_routes",
    )
    .fetch_all(&mut *connection)
    .await?
    {
        let relays: Vec<Relay> = serde_json::from_value(relays)?;
        ensure!(relays.len() == secrets.len(), "Incomplete route");
        for (relay, protected) in relays.iter().zip(secrets) {
            if relay.username.is_some() {
                let _ = key
                    .ok_or_else(|| anyhow::anyhow!("Restore the matching service key"))?
                    .unprotect(&purpose(&domain, relay), &protected)?;
            }
        }
    }
    Ok(())
}
