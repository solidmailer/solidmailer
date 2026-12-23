//! Browser policy is stored in PostgreSQL so CLI changes and deadlines also
//! apply to an already-running server. No scheduled job is required for expiry.
use crate::{
    config::Config,
    core::{App, CoreError, invalid},
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use std::net::{IpAddr, SocketAddr};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Public,
    Restricted,
    Local,
    Disabled,
}

#[derive(Clone, Copy)]
pub(crate) struct Grant {
    pub revision: Uuid,
    pub until: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct State {
    configured: bool,
    admin_hostname: String,
    admin_on_https: bool,
    panel_management: bool,
    panel_local_only: bool,
    enabled: bool,
    panel_until: Option<DateTime<Utc>>,
    recovery_until: Option<DateTime<Utc>>,
    webmail_enabled: bool,
    interface_revision: Uuid,
    api_enabled: bool,
    api_revision: Uuid,
    api_public: bool,
}

impl State {
    fn mode(&self) -> Mode {
        if !self.enabled {
            Mode::Disabled
        } else {
            self.scope()
        }
    }

    fn scope(&self) -> Mode {
        if self.panel_local_only {
            Mode::Local
        } else if self.admin_on_https {
            Mode::Public
        } else {
            Mode::Restricted
        }
    }

    async fn read(tx: &mut Tx<'_>, lock: bool) -> Result<Self> {
        if lock {
            sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
                .execute(&mut **tx)
                .await?;
        }
        Ok(sqlx::query_as(
            "SELECT configured,admin_hostname,admin_on_https,panel_management,panel_local_only,
                panel_enabled AND (panel_until IS NULL OR panel_until>clock_timestamp()) AS enabled,
                panel_until,CASE WHEN panel_recovery_until>clock_timestamp() THEN panel_recovery_until END AS recovery_until,
                webmail_enabled,interface_revision,a.enabled AS api_enabled,a.revision AS api_revision,
                a.public_https AS api_public
            FROM settings CROSS JOIN api_access a WHERE settings.singleton AND a.singleton"
        ).fetch_one(&mut **tx).await?)
    }
}

pub(crate) fn management_address(c: &Config) -> Option<SocketAddr> {
    c.management_https_bind.filter(|a| Some(*a) != c.https_bind)
}

fn loopback(c: &Config) -> Option<SocketAddr> {
    let mut address = management_address(c)?;
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    address.ip().is_loopback().then_some(address)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    revision: Uuid,
    api_revision: Uuid,
    hostname: String,
    mode: Mode,
    management: bool,
    webmail: bool,
    api: bool,
    confirm: bool,
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    permanent: bool,
}

async fn audit(tx: &mut Tx<'_>, actor: Option<Uuid>, action: &str, detail: Value) -> Result<()> {
    sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,$2,$3)")
        .bind(actor)
        .bind(action)
        .bind(detail.to_string())
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn revoke(tx: &mut Tx<'_>, panel: bool) -> Result<()> {
    // Unlock cookies and sign-in sessions are separate. Preserve gate credentials.
    let portal = if panel { "management" } else { "webmail" };
    // Take the lock before the DELETE acquires its snapshot. A concurrent
    // unlock holding FOR SHARE can still be completing an INSERT.
    let version: Uuid =
        sqlx::query_scalar("SELECT version FROM browser_access WHERE portal=$1 FOR UPDATE")
            .bind(portal)
            .fetch_one(&mut **tx)
            .await?;
    sqlx::query("DELETE FROM browser_access_sessions WHERE access_version=$1")
        .bind(version)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE browser_access SET version=gen_random_uuid() WHERE portal=$1")
        .bind(portal)
        .execute(&mut **tx)
        .await?;
    sqlx::query(if panel {
        "DELETE FROM console_sessions"
    } else {
        "DELETE FROM sessions"
    })
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn webmail(tx: &mut Tx<'_>, actor: Option<Uuid>, on: bool) -> Result<()> {
    sqlx::query("UPDATE settings SET webmail_enabled=$1,interface_revision=gen_random_uuid() WHERE singleton")
        .bind(on).execute(&mut **tx).await?;
    revoke(tx, false).await?;
    audit(tx, actor, "webmail.access", json!({"enabled":on})).await
}

impl App {
    pub async fn web_interfaces(&self) -> Result<Value> {
        let mut tx = self.pool.begin().await?;
        let state = State::read(&mut tx, false).await?;
        tx.commit().await?;
        let management = management_address(&self.config);
        Ok(json!({
            "configured":state.configured,"mode":state.mode(),"enabled":state.enabled,
            "hostname":state.admin_hostname,"saved_scope":state.scope(),
            "public_https":state.enabled && state.admin_on_https && self.config.https_bind.is_some(),
            "management_https":state.enabled && state.panel_management && management.is_some(),
            "management":state.panel_management, "management_port":management.map(|a|a.port()),
            "public_port":self.config.https_bind.map(|a|a.port()),"local_available":loopback(&self.config).is_some(),
            "until":state.panel_until.filter(|_|state.enabled),"recovery_until":state.recovery_until,
            "webmail":state.webmail_enabled,"api":state.api_enabled,"api_public":state.api_public,
            "revision":state.interface_revision,"api_revision":state.api_revision,
        }))
    }

    pub async fn panel_diagnostics(&self) -> Result<Value> {
        let mut report = self.web_interfaces().await?;
        let address = loopback(&self.config);
        let admins: i64 = sqlx::query_scalar("SELECT count(*) FROM server_admins WHERE active")
            .fetch_one(&self.pool)
            .await?;
        report["active_administrators"] = json!(admins);
        report["management_password"] = json!(self.management_access().await?.enabled);
        report["management_bind"] = json!(management_address(&self.config));
        report["public_bind"] = json!(self.config.https_bind);
        if let Some(address) = address {
            let open = matches!(
                tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    tokio::net::TcpStream::connect(address)
                )
                .await,
                Ok(Ok(_))
            );
            report["local_tcp_reachable"] = json!(open);
            report["local_url"] = json!(format!("https://{address}/admin/"));
            report["ssh_forward"] =
                json!(format!("ssh -N -L 127.0.0.1:18443:{address} USER@SERVER"));
            report["tunnel_url"] = json!("https://127.0.0.1:18443/admin/");
        }
        let mut advice = Vec::new();
        if report["configured"] != true {
            advice.push("Complete first-run setup before changing panel access.");
        } else {
            if address.is_none() {
                advice.push("Local recovery needs a separate management HTTPS listener accepting loopback connections.");
            } else if report["local_tcp_reachable"] == false {
                advice.push("Check the service and management HTTPS listener. The local TCP connection failed.");
            } else if report["enabled"] == false && report["recovery_until"].is_null() {
                advice.push("The panel is disabled. Run sudo solidmailer doctor --recover-panel for 30 minutes of local access.");
            }
            if admins == 0 {
                advice.push("No active server administrator. Check sudo solidmailer admin list.");
            }
            if report["management_password"] == true {
                advice.push("A separate management password is required before account sign-in.");
            }
        }
        report["advice"] = json!(advice);
        Ok(report)
    }

    pub async fn recover_panel(&self) -> Result<()> {
        ensure!(
            loopback(&self.config).is_some(),
            invalid("Use a separate management HTTPS listener that accepts loopback connections")
        );
        let mut tx = self.pool.begin().await?;
        let state = State::read(&mut tx, true).await?;
        ensure!(state.configured, invalid("Complete server setup first"));
        // Add only a local exception. Never widen the configured public listeners.
        if !(state.enabled && state.panel_management && state.panel_until.is_none()) {
            let until: DateTime<Utc> = sqlx::query_scalar("UPDATE settings SET panel_recovery_until=clock_timestamp()+interval '30 minutes',interface_revision=gen_random_uuid() WHERE singleton RETURNING panel_recovery_until")
                .fetch_one(&mut *tx).await?;
            audit(
                &mut tx,
                None,
                "webpanel.recovery",
                json!({"local_until":until}),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_webmail_enabled(&self, enabled: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let state = State::read(&mut tx, true).await?;
        ensure!(state.configured, invalid("Complete server setup first"));
        if enabled != state.webmail_enabled {
            webmail(&mut tx, None, enabled).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_panel(&self, mode: Option<Mode>, seconds: Option<u32>) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let state = State::read(&mut tx, true).await?;
        ensure!(state.configured, invalid("Complete server setup first"));
        let selected = mode.unwrap_or(state.scope());
        self.panel_policy(
            &mut tx,
            None,
            &state,
            selected,
            mode.is_some() || state.panel_management,
            seconds,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    async fn panel_policy(
        &self,
        tx: &mut Tx<'_>,
        actor: Option<Uuid>,
        state: &State,
        mode: Mode,
        management: bool,
        seconds: Option<u32>,
    ) -> Result<()> {
        let on = mode != Mode::Disabled;
        ensure!(
            seconds.is_none_or(|s| on && (1..=86400).contains(&s)),
            invalid("Choose a duration of at most 24 hours")
        );
        let (public, management, local) = match mode {
            Mode::Disabled => (
                state.admin_on_https,
                state.panel_management,
                state.panel_local_only,
            ),
            Mode::Public => (true, management, false),
            Mode::Restricted => (false, true, false),
            Mode::Local => (false, true, true),
        };
        if on {
            ensure!(
                (public && self.config.https_bind.is_some())
                    || (management && management_address(&self.config).is_some()),
                invalid("Choose an available HTTPS listener")
            );
            ensure!(
                !local || loopback(&self.config).is_some(),
                invalid("Local access needs management HTTPS on loopback")
            );
        }
        let until: Option<DateTime<Utc>>=sqlx::query_scalar(
            "UPDATE settings SET panel_enabled=$1,admin_on_https=$2,panel_management=$3,panel_local_only=$4,
             panel_until=clock_timestamp()+$5::bigint*interval '1 second',panel_recovery_until=NULL,
             interface_revision=gen_random_uuid() WHERE singleton RETURNING panel_until")
            .bind(on).bind(public).bind(management).bind(local).bind(seconds.map(i64::from)).fetch_one(&mut **tx).await?;
        revoke(tx, true).await?;
        audit(
            tx,
            actor,
            "webpanel.access",
            json!({"mode":mode,"management":management,"until":until}),
        )
        .await
    }

    pub(crate) async fn change_interfaces(
        &self,
        actor: &User,
        session: &str,
        peer: IpAddr,
        input: Update,
    ) -> Result<bool> {
        self.require_admin(actor).await?;
        ensure!(input.confirm, invalid("Confirm the access change first"));
        let mut tx = self
            .confirm_console(actor, session, input.password, peer)
            .await?;
        let state = State::read(&mut tx, false).await?;
        ensure!(
            state.configured
                && state.interface_revision == input.revision
                && state.api_revision == input.api_revision,
            CoreError::Conflict
        );
        match self
            .check_factor(&mut tx, actor.id, &input.code, peer)
            .await
        {
            Ok(true) => (),
            Ok(false) => return Err(invalid("Enter a fresh authenticator code")),
            Err(e)
                if matches!(
                    crate::core::classify_error(&e),
                    Some(CoreError::Unauthorized)
                ) =>
            {
                return Err(invalid("Check your authenticator code"));
            }
            Err(e) => return Err(e),
        }
        let hostname = if input.hostname.trim().is_empty() {
            String::new()
        } else {
            crate::config::domain(&input.hostname).map_err(invalid)?
        };
        let renamed = state.admin_hostname != hostname;
        ensure!(
            !renamed || input.mode == Mode::Public,
            invalid("Change the hostname in public HTTPS mode")
        );
        let panel_changed = renamed
            || input.mode != state.mode()
            || (input.mode == Mode::Public && input.management != state.panel_management)
            || input.permanent;
        if panel_changed {
            ensure!(
                state.panel_until.is_none()
                    || !state.enabled
                    || input.mode == Mode::Disabled
                    || input.permanent,
                invalid("Confirm permanent access or wait for temporary access to end")
            );
            if renamed {
                crate::hosts::console_hostname(&mut tx, actor, &hostname).await?;
            }
            self.panel_policy(
                &mut tx,
                Some(actor.id),
                &state,
                input.mode,
                input.management,
                None,
            )
            .await?;
        }
        if input.webmail != state.webmail_enabled {
            webmail(&mut tx, Some(actor.id), input.webmail).await?;
        }
        if input.api != state.api_enabled {
            crate::api_access::switch(&mut tx, actor.id, input.api).await?;
        }
        tx.commit().await?;
        if renamed {
            self.configured.notify_one();
        }
        Ok(panel_changed)
    }
}
