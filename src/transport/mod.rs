//! Outbound TLS policy, optional relay and published domain policies.
mod dane;
mod reports;
mod sts;
use crate::{
    config::{self, Relay},
    core::{App, CoreError, invalid},
    directory, dns,
    management::lock_admin,
    model::User,
};
use anyhow::{Context, Result, ensure};
pub(crate) use dane::Route;
use hickory_resolver::{TokioResolver, proto::rr::RecordType};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
pub(crate) use sts::{Policy, fetch};

#[derive(Serialize, Deserialize, Default, Clone, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub sts: bool,
    pub dane: bool,
    pub send_reports: bool,
    pub strict_tls: bool,
    #[sqlx(json(nullable))]
    pub relay: Option<Relay>,
}
#[derive(Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct DomainPolicy {
    pub mode: String,
    pub max_age: i32,
    pub reports: bool,
}
impl App {
    pub(crate) async fn save_service_secret(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        purpose: &str,
        value: Option<&str>,
    ) -> Result<()> {
        if let Some(value) = value {
            let secret = self.credential_key.protect(purpose, value.as_bytes())?;
            sqlx::query("INSERT INTO service_secrets(purpose,value) VALUES($1,$2) ON CONFLICT(purpose) DO UPDATE SET value=$2")
                .bind(purpose).bind(secret).execute(&mut **tx).await?;
        } else {
            sqlx::query("DELETE FROM service_secrets WHERE purpose=$1")
                .bind(purpose)
                .execute(&mut **tx)
                .await?;
        }
        Ok(())
    }
    pub(crate) async fn service_secret(&self, purpose: &str) -> Result<zeroize::Zeroizing<String>> {
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT value FROM service_secrets WHERE purpose=$1")
                .bind(purpose)
                .fetch_one(&self.pool)
                .await?;
        let bytes = self.credential_key.unprotect(purpose, &stored)?;
        Ok(zeroize::Zeroizing::new(
            std::str::from_utf8(&bytes)?.to_owned(),
        ))
    }
    pub(crate) async fn transport(&self) -> Result<Transport> {
        Ok(sqlx::query_as("SELECT * FROM transport_policy")
            .fetch_one(&self.pool)
            .await?)
    }
    pub async fn transport_status(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let t = self.transport().await?;
        let published: Vec<Value> =
            sqlx::query_scalar("SELECT to_jsonb(p) FROM sts_domains p ORDER BY domain")
                .fetch_all(&self.pool)
                .await?;
        let summary:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('domain',domain,'day',day,'mx',mx,'policy',policy_kind,'result',result,'count',count,'published',published_at) FROM tls_outcomes ORDER BY day DESC,count DESC LIMIT 100").fetch_all(&self.pool).await?;
        let received: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(r) FROM tls_received r ORDER BY received_at DESC LIMIT 50",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(
            json!({"settings":t,"published":published,"tls":summary,"received":received,"file_relay":self.config.outbound_relay.is_some(),"file_strict":self.config.outbound_require_tls}),
        )
    }
    pub async fn set_transport(&self, actor: &User, mut input: Transport) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let mut retain = false;
        let mut password = None;
        if let Some(relay) = &mut input.relay {
            relay.host = config::domain(&relay.host).map_err(invalid)?;
            ensure!(relay.port != 0, invalid("Choose a relay port"));
            if let Some(name) = &relay.username {
                ensure!(
                    !name.trim().is_empty()
                        && name.len() < 320
                        && !name.chars().any(char::is_control),
                    invalid("Invalid relay username")
                );
                if let Some(secret) = relay.password.take().filter(|s| !s.is_empty()) {
                    ensure!(secret.len() <= 4096, invalid("Relay password too long"));
                    password = Some(zeroize::Zeroizing::new(secret));
                } else {
                    retain = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM transport_policy WHERE relay=$1)",
                    )
                    .bind(json!(relay))
                    .fetch_one(&mut *tx)
                    .await?;
                    ensure!(retain, invalid("Enter the password for this relay"));
                }
            } else {
                ensure!(
                    relay.password.is_none(),
                    invalid("A relay username is required")
                );
            }
        }
        if !retain {
            self.save_service_secret(&mut tx, "relay", password.as_ref().map(|s| s.as_str()))
                .await?;
        }
        sqlx::query(
            "UPDATE transport_policy SET sts=$1,dane=$2,send_reports=$3,strict_tls=$4,relay=$5",
        )
        .bind(input.sts)
        .bind(input.dane)
        .bind(input.send_reports)
        .bind(input.strict_tls)
        .bind(input.relay.map(|r| json!(r)))
        .execute(&mut *tx)
        .await?;
        directory::audit(&mut tx, actor, "transport.updated", "").await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn set_domain_policy(
        &self,
        actor: &User,
        domain: &str,
        input: DomainPolicy,
    ) -> Result<()> {
        let domain = config::domain(domain).map_err(invalid)?;
        ensure!(
            matches!(input.mode.as_str(), "testing" | "enforce" | "none")
                && (0..=31557600).contains(&input.max_age),
            invalid("Invalid MTA-STS policy")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let site = config::domain(&format!("mta-sts.{domain}")).map_err(invalid)?;
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT $1 NOT IN (hostname, webmail_hostname, admin_hostname)
                 AND NOT EXISTS (SELECT 1 FROM webmail_hosts WHERE hostname=$1) FROM settings"
            )
            .bind(site)
            .fetch_one(&mut *tx)
            .await?,
            invalid("The MTA-STS hostname is already in use")
        );
        let revision = uuid::Uuid::new_v4().simple().to_string()[..24].to_owned();
        ensure!(
            sqlx::query(
                "UPDATE domains SET dns_revision=gen_random_uuid(),dns_passed_at=NULL WHERE name=$1"
            )
            .bind(&domain)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1,
            CoreError::NotFound
        );
        sqlx::query(
            "INSERT INTO sts_domains(domain,mode,max_age,revision,reports) VALUES($1,$2,$3,$4,$5)
           ON CONFLICT(domain) DO UPDATE SET mode=$2,max_age=$3,revision=$4,reports=$5",
        )
        .bind(&domain)
        .bind(input.mode)
        .bind(input.max_age)
        .bind(revision)
        .bind(input.reports)
        .execute(&mut *tx)
        .await?;
        directory::audit(&mut tx, actor, "transport.domain", &domain).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn sts_document(&self, host: &str) -> Result<String> {
        let domain = host.strip_prefix("mta-sts.").ok_or(CoreError::NotFound)?;
        let (mode,age,mx):(String,i32,String)=sqlx::query_as("SELECT p.mode,p.max_age,s.hostname FROM sts_domains p JOIN domains d ON d.name=p.domain,settings s WHERE p.domain=$1 AND d.active")
            .bind(domain).fetch_optional(&self.pool).await?.ok_or(CoreError::NotFound)?;
        Ok(format!(
            "version: STSv1\r\nmode: {mode}\r\nmx: {mx}\r\nmax_age: {age}\r\n"
        ))
    }
}
/// Resolve once and connect only to those addresses, retaining the hostname
/// for certificate verification. Never follow redirects or inherited proxies.
pub(crate) async fn public_addresses(resolver: &TokioResolver, host: &str) -> Result<Vec<IpAddr>> {
    let ips: Vec<_> = resolver
        .lookup_ip(host)
        .await?
        .iter()
        .filter(|ip| crate::delivery::public_destination(*ip))
        .take(8)
        .collect();
    ensure!(!ips.is_empty(), "No public address for provider");
    Ok(ips)
}
pub(crate) async fn https(url: &reqwest::Url) -> Result<reqwest::Client> {
    ensure!(
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "Expected an HTTPS provider URL"
    );
    let host = url.domain().context("Expected a provider hostname")?;
    let resolver = TokioResolver::builder_tokio()?.build()?;
    let addrs: Vec<_> = public_addresses(&resolver, host)
        .await?
        .into_iter()
        .map(|ip| SocketAddr::new(ip, url.port().unwrap_or(443)))
        .collect();
    Ok(reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, &addrs)
        .timeout(Duration::from_secs(15))
        .build()?)
}
