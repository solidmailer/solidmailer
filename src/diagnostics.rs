//! Admin-only evidence from the configured server. Optional external checks
//! never transmit mail, issue delivery commands, or follow arbitrary URLs.
use crate::{
    config,
    core::{App, CoreError, invalid},
    dns,
    management::lock_admin,
    model::User,
};
use anyhow::{Context, Result, ensure};
use hickory_resolver::{TokioResolver, proto::rr::RecordType};
use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
use tokio::{io::AsyncReadExt, net::TcpStream, time::timeout};
use uuid::Uuid;

#[derive(Clone, Deserialize, Serialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Plan {
    pub domain: String,
    pub target: String,
    pub zone: String,
    pub monitor: bool,
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Check {
    pub name: String,
    pub status: String,
    pub detail: String,
}
impl Check {
    fn new(name: &str, status: &str, detail: &str) -> Self {
        Self {
            name: name.into(),
            status: status.into(),
            detail: detail.chars().take(320).collect(),
        }
    }
}
fn verify_certificate(pem: &[u8], name: &str) -> Result<()> {
    let chain = CertificateDer::pem_slice_iter(pem).collect::<std::result::Result<Vec<_>, _>>()?;
    let (leaf, issuers) = chain.split_first().context("No leaf certificate")?;
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    WebPkiServerVerifier::builder(roots.into())
        .build()?
        .verify_server_cert(
            leaf,
            issuers,
            &ServerName::try_from(name)?,
            &[],
            UnixTime::now(),
        )?;
    Ok(())
}
async fn greeting(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<()> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix).await?;
    ensure!(
        &prefix == b"220 " || &prefix == b"220-",
        "SMTP greeting unavailable"
    );
    Ok(())
}
async fn smtp(resolver: &TokioResolver, target: &str, v6: bool) -> Result<String> {
    let records = dns::lookup(resolver, target, RecordType::MX).await?;
    let mut choices = records
        .iter()
        .filter_map(|s| {
            let (p, h) = s.split_once(' ')?;
            Some((p.parse::<u16>().ok()?, h.trim_end_matches('.')))
        })
        .collect::<Vec<_>>();
    choices.sort();
    let host = config::domain(choices.first().context("No MX")?.1)?;
    for ip in crate::transport::public_addresses(resolver, &host)
        .await?
        .into_iter()
        .filter(|ip| ip.is_ipv6() == v6)
        .take(2)
    {
        if let Ok(Ok(())) = timeout(Duration::from_secs(5), async {
            greeting(&mut TcpStream::connect((ip, 25)).await?).await
        })
        .await
        {
            return Ok(host);
        }
    }
    anyhow::bail!("No greeting")
}
fn list_check(answers: &[String]) -> Check {
    if answers.is_empty() {
        Check::new(
            "IP blocklist",
            "pass",
            "No listing returned for the configured IPv4 address",
        )
    } else if answers.iter().all(|s| {
        s.parse::<Ipv4Addr>()
            .is_ok_and(|v| v.octets()[..3] == [127, 0, 0])
    }) {
        Check::new(
            "IP blocklist",
            "warn",
            "The configured zone returned a listing. Confirm its meaning with the provider and review sender activity.",
        )
    } else {
        Check::new(
            "IP blocklist",
            "warn",
            "Unexpected DNSBL response. Check resolver access and the provider’s return codes.",
        )
    }
}
fn declined(previous: &[Check], current: &[Check]) -> Vec<String> {
    current
        .iter()
        .filter(|c| {
            matches!(c.status.as_str(), "warn" | "fail")
                && !previous.iter().any(|old| {
                    old.name == c.name && (old.status == c.status || old.status == "fail")
                })
        })
        .map(|c| c.name.clone())
        .collect()
}
impl App {
    pub async fn diagnostic_history(&self, actor: &User, domain: &str) -> Result<Value> {
        self.require_admin(actor).await?;
        let domain = config::domain(domain).map_err(invalid)?;
        let plan:Value=sqlx::query_scalar("SELECT jsonb_build_object('target',coalesce(target,''),'zone',coalesce(zone,''),'monitor',coalesce(monitor,false))
            FROM domains d LEFT JOIN diagnostic_plans p ON p.domain=d.name WHERE d.name=$1 AND d.active")
            .bind(&domain).fetch_optional(&self.pool).await?.ok_or(CoreError::NotFound)?;
        let history: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(r) FROM diagnostic_runs r WHERE domain=$1 ORDER BY id DESC LIMIT 20",
        )
        .bind(&domain)
        .fetch_all(&self.pool)
        .await?;
        Ok(json!({"plan":plan,"history":history}))
    }
    pub async fn run_diagnostics(&self, actor: &User, mut p: Plan) -> Result<Vec<Check>> {
        p.domain = config::domain(&p.domain).map_err(invalid)?;
        for v in [&mut p.target, &mut p.zone] {
            if !v.trim().is_empty() {
                *v = config::domain(v).map_err(invalid)?
            } else {
                v.clear()
            }
        }
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let rev:Uuid=sqlx::query_scalar("INSERT INTO diagnostic_plans(domain,target,zone,monitor,operator_id,due)
            SELECT name,$2,$3,$4,$5,now()+interval '6 hours' FROM domains WHERE name=$1 AND active
            ON CONFLICT(domain) DO UPDATE SET target=$2,zone=$3,monitor=$4,operator_id=$5,due=excluded.due,revision=gen_random_uuid()
            RETURNING revision").bind(&p.domain).bind(&p.target).bind(&p.zone).bind(p.monitor).bind(actor.id).fetch_optional(&mut *tx).await?.ok_or(CoreError::NotFound)?;
        crate::directory::audit(&mut tx, actor, "diagnostics.run", &p.domain).await?;
        tx.commit().await?;
        self.diagnostic_run(actor, &p, rev).await
    }
    pub(crate) async fn scheduled_diagnostics(&self) -> Result<()> {
        let due:Option<(String,String,String,Uuid,Uuid)>=sqlx::query_as("WITH ready AS (SELECT p.domain FROM diagnostic_plans p JOIN domains d ON p.domain=d.name
          WHERE monitor AND operator_id IS NOT NULL AND d.active AND due<=now() ORDER BY due FOR UPDATE OF p SKIP LOCKED LIMIT 1)
          UPDATE diagnostic_plans p SET due=now()+interval '6 hours' FROM ready WHERE p.domain=ready.domain
          RETURNING p.domain,p.target,p.zone,p.operator_id,p.revision").fetch_optional(&self.pool).await?;
        if let Some((domain, target, zone, admin, rev)) = due {
            let actor = self.server_admin(admin).await?;
            self.require_admin(&actor).await?;
            self.diagnostic_run(
                &actor,
                &Plan {
                    domain,
                    target,
                    zone,
                    monitor: true,
                },
                rev,
            )
            .await?;
        }
        Ok(())
    }
    async fn diagnostic_run(&self, actor: &User, p: &Plan, rev: Uuid) -> Result<Vec<Check>> {
        let settings = self.settings().await?;
        let address = self.dns_identity().await?;
        let mut out = Vec::new();
        let results = timeout(Duration::from_secs(50), self.check_dns(actor, &p.domain)).await;
        match results {
            Ok(Ok(r)) => {
                for c in r.checks.into_iter().take(80) {
                    let label = if c.kind == "TXT" {
                        if c.name.contains("._domainkey.") {
                            "DKIM"
                        } else if c.name.starts_with("_dmarc.") {
                            "DMARC"
                        } else if c.name == p.domain {
                            "SPF"
                        } else {
                            &c.kind
                        }
                    } else {
                        &c.kind
                    };
                    let name = format!("{label} · {}", c.name);
                    out.push(if c.status == "pass" {
                        Check::new(&name, "pass", "Matches the published record")
                    } else {
                        Check::new(
                            &name,
                            if c.status == "warning" {
                                "warn"
                            } else {
                                "fail"
                            },
                            &format!("{} Review Domains → DNS records.", c.detail),
                        )
                    });
                }
            }
            _ => out.push(Check::new(
                "DNS",
                "fail",
                "Check the resolver and retry the domain check.",
            )),
        }
        let cert = tokio::fs::read(self.config.tls_certificate())
            .await
            .unwrap_or_default();
        out.push(if verify_certificate(&cert,&settings.hostname).is_ok(){Check::new("TLS certificate","pass","Chain and hostname verified against public roots")}
            else{Check::new("TLS certificate","warn","Check the hostname, certificate expiry and intermediate chain. The initial self-signed certificate is not publicly trusted.")});
        let scan = self.screening_policy().await?;
        out.push(if !scan.rspamd{Check::new("Rspamd","off","Local scanning is disabled")}
            else if matches!(timeout(Duration::from_secs(8), self.scan_outbound("probe@example.invalid","test@example.invalid",Uuid::new_v4(),
                b"From: probe@example.invalid\r\nTo: test@example.invalid\r\nSubject: Scanner check\r\n\r\nLocal test\r\n",1000.)).await,Ok(Ok(_))){
                Check::new("Rspamd","pass","The local worker scored a synthetic message")
            }else{Check::new("Rspamd","fail","Check the local worker, port and resolver.")});
        let resolver = TokioResolver::builder_tokio()?.build()?;
        out.push(if p.target.is_empty(){Check::new("Outbound SMTP","off","Set a recipient domain to test its public MX on port 25 without sending mail.")}
            else if let Ok(Ok(host))=timeout(Duration::from_secs(14),smtp(&resolver,&p.target,false)).await{Check::new("Outbound SMTP","pass",&format!("IPv4 SMTP greeting from {host} on port 25"))}
            else{Check::new("Outbound SMTP","fail","No IPv4 greeting from the preferred MX. Check MX, firewall and provider port 25 policy or configure a relay.")});
        let v6 = address.ipv6;
        out.push(if !self.config.outbound_ipv6 {
            Check::new("Outbound IPv6", "off", "IPv6 delivery is disabled")
        } else if v6.is_none_or(|ip| !crate::delivery::public_destination(IpAddr::V6(ip))) {
            Check::new(
                "Outbound IPv6",
                "warn",
                "Configure the public IPv6 address and its AAAA and PTR records.",
            )
        } else if p.target.is_empty(){
            Check::new("Outbound IPv6","off","Set an IPv6-capable receiving domain for a connection test. Review AAAA and PTR in the DNS results.")
        } else if matches!(
                timeout(Duration::from_secs(14), smtp(&resolver, &p.target, true)).await,
                Ok(Ok(_))
            )
        {
            Check::new(
                "Outbound IPv6",
                "pass",
                "IPv6 SMTP greeting received. Check AAAA and PTR results separately.",
            )
        } else {
            Check::new(
                "Outbound IPv6",
                "warn",
                "Set an IPv6-capable receiving domain and check routing on port 25.",
            )
        });
        let stats:(i64,i64)=sqlx::query_as("SELECT count(*),count(*) FILTER(WHERE status='failed') FROM mail_events WHERE direction='outgoing' AND status IN ('failed','delivered') AND happened_at>=now()-interval '24 hours'").fetch_one(&self.pool).await?;
        let poor = stats.0 >= 10 && stats.1 * 5 >= stats.0;
        out.push(Check::new("Delivery history",if poor{"warn"}else if stats.0==0{"off"}else{"pass"},
            &format!("{} failed out of {} completed in 24 hours. Review Tracking for provider responses.",stats.1,stats.0)));
        out.push(if p.zone.is_empty() {
            Check::new(
                "IP blocklist",
                "off",
                "Set an authorized IPv4 DNSBL zone to check reputation.",
            )
        } else if let Some(ip) = address
            .ipv4
            .filter(|ip| crate::delivery::public_destination(IpAddr::V4(*ip)))
        {
            let [a, b, c, d] = ip.octets();
            match dns::lookup(
                &resolver,
                &format!("{d}.{c}.{b}.{a}.{}.", p.zone),
                RecordType::A,
            )
            .await
            {
                Ok(answers) => list_check(&answers),
                Err(_) => Check::new(
                    "IP blocklist",
                    "warn",
                    "Lookup failed. Check resolver and provider access.",
                ),
            }
        } else {
            Check::new(
                "IP blocklist",
                "warn",
                "Set the public IPv4 address in Domains.",
            )
        });
        self.save_diagnostics(actor, p, rev, &out).await?;
        Ok(out)
    }
    async fn save_diagnostics(
        &self,
        actor: &User,
        p: &Plan,
        rev: Uuid,
        out: &[Check],
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT FROM diagnostic_plans WHERE domain=$1 AND revision=$2)"
            )
            .bind(&p.domain)
            .bind(rev)
            .fetch_one(&mut *tx)
            .await?,
            invalid("Diagnostic settings changed during the run")
        );
        let previous: Option<sqlx::types::Json<Vec<Check>>> = sqlx::query_scalar(
            "SELECT checks FROM diagnostic_runs WHERE domain=$1 ORDER BY id DESC LIMIT 1",
        )
        .bind(&p.domain)
        .fetch_optional(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO diagnostic_runs(domain,checks) VALUES($1,$2)")
            .bind(&p.domain)
            .bind(json!(out))
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM diagnostic_runs WHERE domain=$1 AND id IN (SELECT id FROM diagnostic_runs WHERE domain=$1 ORDER BY id DESC OFFSET 30)").bind(&p.domain).execute(&mut *tx).await?;
        tx.commit().await?;
        let worse = declined(
            previous
                .as_ref()
                .map(|j| j.0.as_slice())
                .unwrap_or_default(),
            out,
        );
        if p.monitor && !worse.is_empty() {
            self.alert(
                None,
                &format!("Diagnostic warning for {}", p.domain),
                &format!(
                    "Review Diagnostics for {}.",
                    worse.into_iter().take(5).collect::<Vec<_>>().join(", ")
                ),
            )
            .await?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn no_message_is_sent() {
        let (mut client, mut server) = tokio::io::duplex(128);
        use tokio::io::AsyncWriteExt;
        server.write_all(b"220 mx.example ESMTP\r\n").await.unwrap();
        greeting(&mut client).await.unwrap();
        drop(client);
        assert_eq!(
            server.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
    }
    #[test]
    fn history_and_reputation() {
        assert_eq!(list_check(&[]).status, "pass");
        assert_eq!(list_check(&["127.0.0.2".into()]).status, "warn");
        assert_eq!(
            declined(
                &[Check::new("TLS", "pass", "")],
                &[Check::new("TLS", "fail", "")]
            ),
            ["TLS"]
        );
        assert!(
            declined(
                &[Check::new("TLS", "warn", "")],
                &[Check::new("TLS", "warn", "")]
            )
            .is_empty()
        );
    }
}
