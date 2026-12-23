//! Server automation is opt-in. Browser sessions have no authority on v1.
use crate::{
    auth,
    core::{App, CoreError, invalid},
    directory::audit,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Basic {
    username: String,
    password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub enabled: bool,
    pub basic: Option<Basic>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    public_https: Option<bool>,
    enabled: bool,
    basic: Option<Basic>,
    allowed_ips: Vec<String>,
    requests_per_minute: i32,
    revision: Uuid,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(crate) enum Scope {
    #[default]
    AdminRead,
    AdminWrite,
    MailRead,
    MailSend,
    MailReadSend,
    Webmail,
}
impl Scope {
    pub fn admin(self) -> bool {
        matches!(self, Self::AdminRead | Self::AdminWrite)
    }
    pub fn read_mail(self) -> bool {
        matches!(self, Self::MailRead | Self::MailReadSend | Self::Webmail)
    }
    pub fn send_mail(self) -> bool {
        matches!(self, Self::MailSend | Self::MailReadSend | Self::Webmail)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewKey {
    name: String,
    #[serde(default)]
    scope: Scope,
    mailbox: Option<String>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Policy {
    public_https: bool,
    pub enabled: bool,
    pub basic_username: String,
    pub password_hash: Option<String>,
    pub allowed_ips: Vec<String>,
    pub requests_per_minute: i32,
    pub revision: Uuid,
}

pub(crate) struct Prepared {
    enabled: bool,
    username: String,
    hash: Option<String>,
    ips: Vec<String>,
    rate: i32,
    revision: Option<Uuid>,
}

fn network(value: &str) -> Result<IpNet> {
    let value = value.trim();
    let net = value
        .parse::<IpAddr>()
        .map(|ip| IpNet::from(ip.to_canonical()))
        .or_else(|_| value.parse::<IpNet>())
        .map_err(|_| invalid("Enter an IPv4 or IPv6 address or a CIDR network"))?;
    ensure!(
        net.addr() == net.network(),
        invalid("Use the network address with a CIDR prefix")
    );
    ensure!(
        net.addr() == net.addr().to_canonical(),
        invalid("Use IPv4 notation for mapped IPv4 networks")
    );
    Ok(net)
}

impl Setup {
    pub(crate) async fn prepare(self) -> Result<Prepared> {
        let (username, hash) = match self.basic {
            Some(basic) => {
                let name = basic.username.trim();
                ensure!(
                    (1..=128).contains(&name.len())
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
                    invalid(
                        "Use letters, numbers, dots, underscores or hyphens for the API username"
                    )
                );
                let hash = match basic.password.filter(|value| !value.is_empty()) {
                    Some(password) => Some(auth::hash_password(password).await.map_err(invalid)?),
                    None => None,
                };
                (name.to_owned(), hash)
            }
            None => (String::new(), None),
        };
        Ok(Prepared {
            enabled: self.enabled,
            username,
            hash,
            ips: vec![],
            rate: 60,
            revision: None,
        })
    }
}

impl Prepared {
    // The setup transaction or lock_admin already holds the settings lock.
    pub(crate) async fn save(self, tx: &mut Transaction<'_, Postgres>, actor: Uuid) -> Result<()> {
        let (revision, previous): (Uuid, Option<String>) = sqlx::query_as(
            "SELECT revision,password_hash FROM api_access WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut **tx)
        .await?;
        ensure!(
            self.revision.is_none_or(|v| v == revision),
            CoreError::Conflict
        );
        let hash = if self.username.is_empty() {
            None
        } else {
            Some(
                self.hash
                    .or(previous)
                    .ok_or_else(|| invalid("Set a password before enabling API Basic Auth"))?,
            )
        };
        sqlx::query(
            "UPDATE api_access SET enabled=$1,basic_username=$2,password_hash=$3,
            allowed_ips=$4,requests_per_minute=$5,revision=gen_random_uuid() WHERE singleton",
        )
        .bind(self.enabled)
        .bind(&self.username)
        .bind(hash)
        .bind(self.ips)
        .bind(self.rate)
        .execute(&mut **tx)
        .await?;
        audit_change(tx, actor, self.enabled).await
    }
}

// The caller holds the settings lock and has checked the API revision.
pub(crate) async fn switch(
    tx: &mut Transaction<'_, Postgres>,
    actor: Uuid,
    enabled: bool,
) -> Result<()> {
    sqlx::query("UPDATE api_access SET enabled=$1,revision=gen_random_uuid() WHERE singleton")
        .bind(enabled)
        .execute(&mut **tx)
        .await?;
    audit_change(tx, actor, enabled).await
}

async fn audit_change(
    tx: &mut Transaction<'_, Postgres>,
    actor: Uuid,
    enabled: bool,
) -> Result<()> {
    if !enabled {
        // Keep the configured destination but never resume an old event backlog.
        sqlx::raw_sql(
            "UPDATE mail_webhook SET revision=gen_random_uuid(); DELETE FROM mail_webhook_jobs",
        )
        .execute(&mut **tx)
        .await?;
    }
    sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'api.settings',$2)")
        .bind(actor)
        .bind(if enabled { "enabled" } else { "disabled" })
        .execute(&mut **tx)
        .await?;
    Ok(())
}

impl Policy {
    pub fn allows(&self, peer: IpAddr) -> bool {
        self.allowed_ips.is_empty()
            || self.allowed_ips.iter().any(|ip| {
                ip.parse::<IpNet>()
                    .is_ok_and(|net| net.contains(&peer.to_canonical()))
            })
    }
}

impl App {
    pub(crate) async fn api_policy(&self) -> Result<Policy> {
        Ok(sqlx::query_as(
            "SELECT public_https,enabled,basic_username,password_hash,allowed_ips,requests_per_minute,revision
            FROM api_access WHERE singleton",
        )
        .fetch_one(&self.pool)
        .await?)
    }

    pub(crate) async fn api_status(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let p = self.api_policy().await?;
        let keys: Vec<Value> = sqlx::query_scalar(
            "SELECT jsonb_build_object('id',k.id,'name',k.name,'scope',k.scope,'mailbox',u.email,
                'created_at',k.created_at,'owner',a.username)
               FROM api_keys k JOIN server_admins a ON a.id=k.admin_id
               LEFT JOIN users u ON u.id=k.mailbox_id ORDER BY k.name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(
            json!({"enabled":p.enabled,"public_https":p.public_https,"basic_username":p.basic_username,"allowed_ips":p.allowed_ips,
            "requests_per_minute":p.requests_per_minute,"revision":p.revision,"keys":keys,"webhook":self.hook_status().await?}),
        )
    }

    pub(crate) async fn update_api(&self, actor: &User, input: Update) -> Result<()> {
        self.require_admin(actor).await?;
        ensure!(
            (1..=6000).contains(&input.requests_per_minute),
            invalid("Choose 1 to 6000 requests per minute")
        );
        ensure!(
            input.allowed_ips.len() <= 128,
            invalid("Use at most 128 IP addresses or networks")
        );
        let mut ips = Vec::new();
        for entry in input.allowed_ips {
            let net = network(&entry)?.to_string();
            if !ips.contains(&net) {
                ips.push(net);
            }
        }
        let _slot = self.auth_slots.acquire().await?;
        let mut prepared = Setup {
            enabled: input.enabled,
            basic: input.basic,
        }
        .prepare()
        .await?;
        prepared.ips = ips;
        prepared.rate = input.requests_per_minute;
        prepared.revision = Some(input.revision);
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        if let Some(public) = input.public_https {
            ensure!(
                public || crate::web_interfaces::management_address(&self.config).is_some(),
                invalid("Keep a separate management listener enabled")
            );
            sqlx::query("UPDATE api_access SET public_https=$1 WHERE singleton")
                .bind(public)
                .execute(&mut *tx)
                .await?;
        }
        prepared.save(&mut tx, actor.id).await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn issue_api_key(&self, actor: &User, input: NewKey) -> Result<Value> {
        let name = input.name.trim();
        ensure!(
            (1..=80).contains(&name.chars().count()) && !name.chars().any(char::is_control),
            invalid("Use a key name of 1 to 80 characters")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            sqlx::query_scalar::<_, bool>("SELECT enabled FROM api_access WHERE singleton")
                .fetch_one(&mut *tx)
                .await?,
            invalid("Enable API access first")
        );
        ensure!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM api_keys")
                .fetch_one(&mut *tx)
                .await?
                < 100,
            invalid("Revoke an unused API key before creating another")
        );
        let mailbox = match (input.scope.admin(), input.mailbox) {
            (true, None) => None,
            (false, Some(address)) => {
                let email = crate::config::email(&address).map_err(invalid)?;
                let id: Uuid = sqlx::query_scalar(
                    "SELECT u.id FROM users u JOIN domains d ON d.name=u.domain
                      WHERE u.email=$1 AND u.active AND d.active",
                )
                .bind(email)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(|| invalid("Choose an active mailbox address"))?;
                Some(id)
            }
            _ => {
                return Err(invalid(
                    "Only mail and webmail keys require a mailbox address",
                ));
            }
        };
        let secret = format!("smapi_{}", auth::token());
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO api_keys(admin_id,name,secret_hash,scope,mailbox_id)
            VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING id",
        )
        .bind(actor.id)
        .bind(name)
        .bind(auth::digest(&secret))
        .bind(input.scope)
        .bind(mailbox)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(CoreError::Conflict)?;
        let target = json!({"id":id,"scope":input.scope,"mailbox_id":mailbox});
        audit(&mut tx, actor, "api.key.created", &target.to_string()).await?;
        tx.commit().await?;
        Ok(json!({"id":id,"key":secret}))
    }

    pub(crate) async fn revoke_api_key(&self, actor: &User, id: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            sqlx::query("DELETE FROM api_keys WHERE id=$1")
                .bind(id)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1,
            CoreError::NotFound
        );
        audit(&mut tx, actor, "api.key.revoked", &id.to_string()).await?;
        tx.commit().await?;
        Ok(())
    }
}

// One bounded map for all listeners. Unused while the API is off.
#[derive(Default)]
pub(crate) struct RateLimit {
    windows: Mutex<HashMap<IpAddr, Window>>,
}
struct Window {
    revision: Uuid,
    start: Instant,
    used: i32,
}
impl RateLimit {
    pub fn admit(&self, peer: IpAddr, policy: &Policy) -> Result<(), u64> {
        self.at(peer.to_canonical(), policy, Instant::now())
    }

    fn at(&self, peer: IpAddr, policy: &Policy, now: Instant) -> Result<(), u64> {
        const MINUTE: Duration = Duration::from_secs(60);
        let mut windows = self.windows.lock().map_err(|_| 1u64)?;
        let expired =
            |v: &Window| v.revision != policy.revision || now.duration_since(v.start) >= MINUTE;
        if windows.len() >= 8192 && !windows.contains_key(&peer) {
            windows.retain(|_, v| !expired(v));
            if windows.len() >= 8192 {
                return Err(60);
            }
        }
        let fresh = || Window {
            revision: policy.revision,
            start: now,
            used: 0,
        };
        let window = windows.entry(peer).or_insert_with(fresh);
        if expired(window) {
            *window = fresh();
        }
        if window.used >= policy.requests_per_minute {
            return Err(60 - now.duration_since(window.start).as_secs());
        }
        window.used += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn address_validation_and_window_boundaries() {
        assert_eq!(network("192.0.2.1").unwrap().to_string(), "192.0.2.1/32");
        assert!(network("192.0.2.1/24").is_err());
        assert!(network("invalid").is_err());
        assert!(network("::ffff:192.0.2.1/128").is_err());
        let mut policy = Policy {
            public_https: true,
            enabled: true,
            basic_username: String::new(),
            password_hash: None,
            allowed_ips: vec!["192.0.2.0/24".into(), "2001:db8::/32".into()],
            requests_per_minute: 1,
            revision: Uuid::new_v4(),
        };
        assert!(policy.allows("::ffff:192.0.2.1".parse().unwrap()));
        assert!(policy.allows("2001:db8::1".parse().unwrap()));
        assert!(!policy.allows("2001:db9::1".parse().unwrap()));
        let peer = "192.0.2.1".parse().unwrap();
        let limit = RateLimit::default();
        let now = Instant::now();
        assert_eq!(limit.at(peer, &policy, now), Ok(()));
        assert_eq!(
            limit.at(peer, &policy, now + Duration::from_millis(59999)),
            Err(1)
        );
        assert_eq!(
            limit.at(peer, &policy, now + Duration::from_secs(60)),
            Ok(())
        );
        policy.revision = Uuid::new_v4();
        assert_eq!(
            limit.at(peer, &policy, now + Duration::from_secs(60)),
            Ok(())
        );
    }
}
