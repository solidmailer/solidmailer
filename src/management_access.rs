//! Independent, optional browser gates for the two portals. Only a portal's
//! active policy version can authorize its additional browser cookie.
use crate::{
    auth, config,
    core::{App, CoreError, invalid},
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub const COOKIE_NAME: &str = "solidmailer_management_access";
pub const SESSION_SECONDS: u32 = 12 * 60 * 60;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Portal {
    Management,
    Webmail,
}
impl Portal {
    pub fn name(self) -> &'static str {
        match self {
            Self::Management => "management",
            Self::Webmail => "webmail",
        }
    }
    pub fn cookie(self) -> &'static str {
        match self {
            Self::Management => COOKIE_NAME,
            Self::Webmail => "__Host-solidmailer_webmail_access",
        }
    }
}

#[derive(Serialize)]
pub struct Status {
    pub enabled: bool,
    pub username: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    pub enabled: bool,
    #[serde(default)]
    pub username: String,
    pub password: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebmailUpdate {
    pub hostname: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub username: String,
    pub password: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct WebmailStatus {
    pub hostname: String,
    pub enabled: bool,
    pub username: String,
}

pub struct Change {
    pub status: Status,
    pub session: Option<String>,
}

#[derive(sqlx::FromRow)]
pub(crate) struct Policy {
    pub enabled: bool,
    pub username: String,
    password_hash: Option<String>,
    version: Uuid,
}

pub(crate) fn distinct_hostnames(server: &str, webmail: &str) -> Result<()> {
    ensure!(
        webmail.is_empty() || webmail != server,
        invalid("Choose a webmail hostname different from the server hostname")
    );
    Ok(())
}

pub(crate) struct PreparedWebmail {
    hostname: String,
    gate: PreparedGate,
}
struct PreparedGate {
    status: Status,
    hash: Option<String>,
}

impl Update {
    async fn prepare(self) -> Result<PreparedGate> {
        if self.enabled {
            ensure!(
                !self.username.is_empty()
                    && self.username.len() <= 128
                    && self
                        .username
                        .bytes()
                        .all(|byte| { byte.is_ascii_alphanumeric() || b"._-".contains(&byte) }),
                invalid(
                    "Use 1 to 128 letters, digits, dots, underscores or hyphens for the browser username"
                )
            );
        }
        let hash = match self
            .password
            .filter(|value| self.enabled && !value.is_empty())
        {
            Some(password) => Some(auth::hash_password(password).await.map_err(invalid)?),
            None => None,
        };
        let username = if self.enabled {
            self.username
        } else {
            String::new()
        };
        Ok(PreparedGate {
            status: Status {
                enabled: self.enabled,
                username,
            },
            hash,
        })
    }
}

impl PreparedGate {
    async fn save(&self, tx: &mut Transaction<'_, Postgres>, portal: Portal) -> Result<Uuid> {
        let (version, previous): (Uuid, Option<String>) = sqlx::query_as(
            "SELECT version,password_hash FROM browser_access WHERE portal=$1 FOR UPDATE",
        )
        .bind(portal.name())
        .fetch_one(&mut **tx)
        .await?;
        let hash = if self.status.enabled {
            Some(
                self.hash
                    .as_ref()
                    .or(previous.as_ref())
                    .ok_or_else(|| invalid("Set a password before enabling the browser prompt"))?,
            )
        } else {
            None
        };
        sqlx::query("DELETE FROM browser_access_sessions WHERE access_version=$1")
            .bind(version)
            .execute(&mut **tx)
            .await?;
        Ok(sqlx::query_scalar(
            "UPDATE browser_access SET enabled=$1, username=$2, password_hash=$3,
                version=gen_random_uuid() WHERE portal=$4 RETURNING version",
        )
        .bind(self.status.enabled)
        .bind(&self.status.username)
        .bind(hash)
        .bind(portal.name())
        .fetch_one(&mut **tx)
        .await?)
    }
}

impl WebmailUpdate {
    pub(crate) async fn prepare(self) -> Result<PreparedWebmail> {
        let hostname = if self.hostname.trim().is_empty() {
            ensure!(
                !self.enabled,
                invalid("A webmail browser password requires its own hostname")
            );
            String::new()
        } else {
            let name = config::domain(&self.hostname).map_err(invalid)?;
            ensure!(
                matches!(url::Host::parse(&name),Ok(url::Host::Domain(ref domain)) if domain==&name),
                invalid("Use a fully qualified webmail hostname")
            );
            name
        };
        let gate = Update {
            enabled: self.enabled,
            username: self.username,
            password: self.password,
        }
        .prepare()
        .await?;
        Ok(PreparedWebmail { hostname, gate })
    }
}
impl PreparedWebmail {
    /// Caller holds the singleton settings lock. During setup the server name
    /// is still pending, so use the name from the same setup request.
    pub(crate) async fn save(
        self,
        tx: &mut Transaction<'_, Postgres>,
        server: &str,
    ) -> Result<WebmailStatus> {
        distinct_hostnames(server, &self.hostname)?;
        ensure!(sqlx::query_scalar::<_,bool>("SELECT $1='' OR ($1<>admin_hostname AND NOT EXISTS(SELECT 1 FROM sts_domains WHERE 'mta-sts.'||domain=$1)) FROM settings")
          .bind(&self.hostname).fetch_one(&mut **tx).await?,invalid("Hostname is already in use"));
        self.gate.save(tx, Portal::Webmail).await?;
        let changed = sqlx::query(
            "UPDATE settings SET webmail_hostname=$1,updated_at=now(),
                tls_status=CASE WHEN tls_mode='automatic' THEN 'pending'
                  WHEN tls_mode='later' THEN 'deferred'
                  WHEN $1='' AND tls_status='ready' THEN 'ready' ELSE 'manual' END,
                tls_error=NULL WHERE singleton AND webmail_hostname<>$1",
        )
        .bind(&self.hostname)
        .execute(&mut **tx)
        .await?;
        if changed.rows_affected() != 0 {
            sqlx::query("UPDATE domains SET dns_revision=gen_random_uuid(),dns_passed_at=NULL")
                .execute(&mut **tx)
                .await?;
        }
        Ok(WebmailStatus {
            hostname: self.hostname,
            enabled: self.gate.status.enabled,
            username: self.gate.status.username,
        })
    }
}

async fn issue(tx: &mut Transaction<'_, Postgres>, version: Uuid) -> Result<String> {
    let token = auth::token();
    // Also bound the extra Basic Auth unlock to temporary panel access.
    // Apply this to cookies issued when changing the gate itself, too.
    sqlx::query(
        "INSERT INTO browser_access_sessions(token_hash,access_version,expires_at)
            SELECT $1,$2,LEAST(now()+interval '12 hours',
                CASE WHEN portal='management' AND panel_enabled AND panel_until>now() THEN panel_until END,
                CASE WHEN portal='management' AND panel_recovery_until>now() THEN panel_recovery_until END)
            FROM browser_access CROSS JOIN settings WHERE singleton AND version=$2",
    )
    .bind(auth::digest(&token))
    .bind(version)
    .execute(&mut **tx)
    .await?;
    Ok(token)
}

impl App {
    pub async fn management_access(&self) -> Result<Status> {
        let policy = self.browser_policy_for_host(Portal::Management, "").await?;
        Ok(Status {
            enabled: policy.enabled,
            username: policy.username,
        })
    }
    pub async fn webmail_access(&self) -> Result<WebmailStatus> {
        Ok(sqlx::query_as(
            "SELECT webmail_hostname AS hostname,enabled,username FROM settings CROSS JOIN browser_access
                WHERE singleton AND portal='webmail'")
            .fetch_one(&self.pool).await?)
    }
    // Do not apply a replacement webmail policy to an in-flight request
    // routed for a previous hostname.
    pub(crate) async fn browser_policy_for_host(
        &self,
        portal: Portal,
        hostname: &str,
    ) -> Result<Policy> {
        Ok(sqlx::query_as(
            "SELECT enabled,username,password_hash,version FROM browser_access
                WHERE portal=$1 AND ($1='management' OR
                    EXISTS(SELECT 1 FROM settings WHERE singleton AND webmail_hostname=$2)
                    OR EXISTS(SELECT 1 FROM webmail_hosts w LEFT JOIN domains d ON d.name=w.domain WHERE w.hostname=$2 AND (w.domain IS NULL OR d.active)))",
        )
        .bind(portal.name())
        .bind(hostname)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(CoreError::Conflict)?)
    }

    /// HTTP callers supply the administrator. The local operator CLI uses None.
    pub async fn set_management_access(
        &self,
        actor: Option<&User>,
        input: Update,
    ) -> Result<Change> {
        let _slot = self.auth_slots.acquire().await?;
        let gate = input.prepare().await?;
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            lock_admin(&mut tx, actor).await?;
        }
        let version = gate.save(&mut tx, Portal::Management).await?;
        let session = if gate.status.enabled && actor.is_some() {
            Some(issue(&mut tx, version).await?)
        } else {
            None
        };
        tx.commit().await?;
        Ok(Change {
            status: gate.status,
            session,
        })
    }

    pub async fn set_webmail_access(
        &self,
        actor: Option<&User>,
        input: WebmailUpdate,
    ) -> Result<WebmailStatus> {
        let _slot = self.auth_slots.acquire().await?;
        let prepared = input.prepare().await?;
        let mut tx = self.pool.begin().await?;
        if let Some(actor) = actor {
            lock_admin(&mut tx, actor).await?;
        }
        let server: String = sqlx::query_scalar(
            "SELECT hostname FROM settings WHERE singleton AND configured FOR UPDATE",
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| invalid("Complete server setup first"))?;
        let status = prepared.save(&mut tx, &server).await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action) VALUES($1,'webmail.updated')")
            .bind(actor.map(|user| user.id))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.configured.notify_one();
        Ok(status)
    }

    pub(crate) async fn browser_session(&self, policy: &Policy, token: &str) -> Result<bool> {
        if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(false);
        }
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM browser_access_sessions
              WHERE token_hash=$1 AND access_version=$2 AND expires_at>now())",
        )
        .bind(auth::digest(token))
        .bind(policy.version)
        .fetch_one(&self.pool)
        .await?)
    }

    pub(crate) async fn unlock_browser(
        &self,
        policy: &Policy,
        username: &str,
        password: String,
        peer: std::net::IpAddr,
    ) -> Result<Option<String>> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let _slot = self.auth_slots.acquire().await?;
        let valid = policy.enabled
            && username == policy.username
            && match &policy.password_hash {
                Some(hash) => auth::verify_password(password, hash.clone()).await,
                None => false,
            };
        if !valid {
            self.auth_rate.failed(peer);
            return Ok(None);
        }
        let mut tx = self.pool.begin().await?;
        // Never issue an old policy's cookie after a password or hostname change.
        let current: Option<Uuid> = sqlx::query_scalar(
            "SELECT version FROM browser_access WHERE version=$1 AND enabled FOR SHARE",
        )
        .bind(policy.version)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(version) = current else {
            return Ok(None);
        };
        sqlx::query("DELETE FROM browser_access_sessions WHERE expires_at<=now()")
            .execute(&mut *tx)
            .await?;
        let token = issue(&mut tx, version).await?;
        tx.commit().await?;
        Ok(Some(token))
    }
}
