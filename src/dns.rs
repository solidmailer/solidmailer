//! Mail DNS diagnostics and the shared desired-record model used by providers.
use crate::{
    config,
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use hickory_resolver::{TokioResolver, proto::rr::RecordType};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    pub kind: String,
    pub name: String,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
}

#[derive(Serialize)]
pub struct Check {
    pub kind: String,
    pub name: String,
    pub status: String,
    pub expected: String,
    pub observed: Vec<String>,
    pub detail: String,
}
#[derive(Serialize)]
pub struct Report {
    pub domain: String,
    pub checked_at: chrono::DateTime<chrono::Utc>,
    pub checks: Vec<Check>,
    pub passed: bool,
}

pub fn txt(value: &str) -> String {
    // Hickory renders multi-string TXT RDATA using quoted DNS presentation.
    if value.starts_with('"') {
        value
            .replace("\" \"", "")
            .trim_matches('"')
            .replace("\\\"", "\"")
    } else {
        value.to_owned()
    }
}
fn tags(value: &str) -> std::collections::BTreeMap<String, String> {
    let mut result = std::collections::BTreeMap::new();
    for part in value.split(';').map(str::trim).filter(|v| !v.is_empty()) {
        let Some((key, value)) = part.split_once('=') else {
            return Default::default();
        };
        if result
            .insert(key.trim().to_ascii_lowercase(), value.trim().to_owned())
            .is_some()
        {
            return Default::default();
        }
    }
    result
}
pub fn relevant(record: &Record, content: &str) -> bool {
    let content = content.trim_start_matches('"');
    if record.kind != "TXT" {
        return true;
    }
    if record.name.starts_with("_ua-auto-config.") {
        return content.starts_with("v=UAAC1");
    }
    if record.name.starts_with("_mta-sts.") {
        return content.starts_with("v=STSv1");
    }
    if record.name.starts_with("_smtp._tls.") {
        return content.starts_with("v=TLSRPTv1");
    }
    if record.name.starts_with("_dmarc.") {
        return content.to_ascii_lowercase().starts_with("v=dmarc1");
    }
    if record.name.contains("._domainkey.") {
        return true;
    }
    content.to_ascii_lowercase().starts_with("v=spf1")
}
pub fn matches(record: &Record, content: &str, priority: Option<u16>) -> bool {
    match record.kind.as_str() {
        "SRV" => content
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&record.content),
        "TXT" if record.name.starts_with("_ua-auto-config.") => content == record.content,
        "CNAME" => content
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&record.content),
        "MX" => {
            content
                .trim_end_matches('.')
                .eq_ignore_ascii_case(&record.content)
                && priority == record.priority
        }
        "A" | "AAAA" => content.parse::<IpAddr>().ok() == record.content.parse::<IpAddr>().ok(),
        "TXT" if record.name.starts_with("_mta-sts.") || record.name.starts_with("_smtp._tls.") => {
            tags(content) == tags(&record.content)
        }
        "TXT" if record.name.starts_with("_dmarc.") => {
            let values = tags(content);
            values
                .get("v")
                .is_some_and(|v| v.eq_ignore_ascii_case("DMARC1"))
                && values
                    .get("p")
                    .is_some_and(|v| matches!(v.as_str(), "none" | "quarantine" | "reject"))
        }
        "TXT" if record.name.contains("._domainkey.") => {
            let expected = tags(&record.content);
            let values = tags(content);
            values.get("p") == expected.get("p")
                && values
                    .get("k")
                    .is_none_or(|v| v.eq_ignore_ascii_case("rsa"))
                && values
                    .get("v")
                    .is_none_or(|v| v.eq_ignore_ascii_case("DKIM1"))
        }
        "TXT" => {
            let parts: Vec<_> = content.split_whitespace().collect();
            parts
                .first()
                .is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))
                && parts
                    .iter()
                    .any(|v| v.eq_ignore_ascii_case("mx") || v.eq_ignore_ascii_case("+mx"))
                && parts
                    .last()
                    .is_some_and(|v| matches!(*v, "~all" | "-all" | "?all"))
        }
        _ => content == record.content,
    }
}

impl App {
    pub async fn dns_identity(&self) -> Result<Identity> {
        let (ipv4, ipv6): (Option<String>, Option<String>) =
            sqlx::query_as("SELECT host(ipv4),host(ipv6) FROM dns_identity WHERE singleton")
                .fetch_one(&self.pool)
                .await?;
        Ok(Identity {
            ipv4: ipv4.map(|v| v.parse()).transpose()?,
            ipv6: ipv6.map(|v| v.parse()).transpose()?,
        })
    }
    pub async fn set_dns_identity(&self, actor: &User, input: Identity) -> Result<Identity> {
        for ip in input
            .ipv4
            .map(IpAddr::V4)
            .into_iter()
            .chain(input.ipv6.map(IpAddr::V6))
        {
            ensure!(
                !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast(),
                CoreError::Invalid("Use the public server address".into())
            );
        }
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        sqlx::query(
            "UPDATE dns_identity SET ipv4=$1::text::inet,ipv6=$2::text::inet WHERE singleton",
        )
        .bind(input.ipv4.map(|v| v.to_string()))
        .bind(input.ipv6.map(|v| v.to_string()))
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE domains SET dns_revision=gen_random_uuid(),dns_passed_at=NULL")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(input)
    }
    pub async fn desired_dns(&self, actor: &User, domain: &str) -> Result<Vec<Record>> {
        self.require_admin(actor).await?;
        let domain = config::domain(domain).map_err(crate::core::invalid)?;
        let (selector, key): (String, String) = sqlx::query_as(
            "SELECT dkim_selector,dkim_public_key FROM domains WHERE name=$1 AND active",
        )
        .bind(&domain)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(CoreError::NotFound)?;
        let settings = self.settings().await?;
        let hostname = settings.hostname;
        let mut records = vec![
            Record {
                kind: "MX".into(),
                name: domain.clone(),
                content: hostname.clone(),
                priority: Some(10),
            },
            Record {
                kind: "TXT".into(),
                name: domain.clone(),
                content: "v=spf1 mx ~all".into(),
                priority: None,
            },
            Record {
                kind: "TXT".into(),
                name: format!("{selector}._domainkey.{domain}"),
                content: format!("v=DKIM1; k=rsa; p={key}"),
                priority: None,
            },
            Record {
                kind: "TXT".into(),
                name: format!("_dmarc.{domain}"),
                content: "v=DMARC1; p=none".into(),
                priority: None,
            },
        ];
        if let Some((selector,key))=sqlx::query_as::<_,(String,String)>("SELECT selector,public_key FROM dkim_rotation WHERE domain=$1 AND (retire_at IS NULL OR retire_at>now())")
            .bind(&domain).fetch_optional(&self.pool).await? {
            records.push(Record{kind:"TXT".into(), name:format!("{selector}._domainkey.{domain}"),content:format!("v=DKIM1; k=rsa; p={key}"),priority:None});
        }
        let publish: Option<(String, bool)> =
            sqlx::query_as("SELECT revision,reports FROM sts_domains WHERE domain=$1")
                .bind(&domain)
                .fetch_optional(&self.pool)
                .await?;
        records.extend(crate::http::devices::records(
            &self.config,
            &domain,
            &hostname,
            &self.server_policy().await?,
        ));
        let mut names = vec![
            hostname.clone(),
            settings.webmail_hostname.clone(),
            format!("autoconfig.{domain}"),
            format!("ua-auto-config.{domain}"),
        ];
        let sites:Vec<String>=sqlx::query_scalar("SELECT hostname FROM browser_names WHERE left(hostname,2)<>'*.' AND right(hostname,length($1)+1)='.'||$1 AND hostname<>$2").bind(&domain).bind(&hostname).fetch_all(&self.pool).await?;
        names.extend(sites);
        if let Some((revision, reports)) = publish {
            records.push(Record {
                kind: "TXT".into(),
                name: format!("_mta-sts.{domain}"),
                content: format!("v=STSv1; id={revision}"),
                priority: None,
            });
            if reports {
                records.push(Record {
                    kind: "TXT".into(),
                    name: format!("_smtp._tls.{domain}"),
                    content: format!("v=TLSRPTv1; rua=mailto:tlsrpt@{domain}"),
                    priority: None,
                });
            }
            names.push(format!("mta-sts.{domain}"));
        }
        let identity = self.dns_identity().await?;
        if identity.ipv4.is_none() && identity.ipv6.is_none() {
            for name in [
                format!("autoconfig.{domain}"),
                format!("ua-auto-config.{domain}"),
            ] {
                if name != hostname {
                    records.push(Record {
                        kind: "CNAME".into(),
                        name,
                        content: hostname.clone(),
                        priority: None,
                    });
                }
            }
        }
        names.sort();
        names.dedup();
        for (kind, ip) in [
            ("A", identity.ipv4.map(|v| v.to_string())),
            ("AAAA", identity.ipv6.map(|v| v.to_string())),
        ] {
            if let Some(content) = ip {
                for name in names.iter().filter(|name| !name.is_empty()) {
                    records.push(Record {
                        kind: kind.into(),
                        name: name.clone(),
                        content: content.clone(),
                        priority: None,
                    });
                }
            }
        }
        Ok(records)
    }
    pub async fn check_dns(&self, actor: &User, domain: &str) -> Result<Report> {
        self.require_admin(actor).await?;
        let _slot = self
            .dns_check_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let normalized = config::domain(domain).map_err(crate::core::invalid)?;
        let domain = normalized.as_str();
        let revision: uuid::Uuid =
            sqlx::query_scalar("SELECT dns_revision FROM domains WHERE name=$1")
                .bind(domain)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(CoreError::NotFound)?;
        let desired = self.desired_dns(actor, domain).await?;
        let settings = self.settings().await?;
        let hostname = settings.hostname;
        let mut builder = TokioResolver::builder_tokio()?;
        builder.options_mut().timeout = Duration::from_secs(3);
        builder.options_mut().attempts = 1;
        let resolver = builder.build()?;
        let mut checks = Vec::new();
        for record in desired {
            let kind = match record.kind.as_str() {
                "MX" => RecordType::MX,
                "SRV" => RecordType::SRV,
                "CNAME" => RecordType::CNAME,
                "A" => RecordType::A,
                "AAAA" => RecordType::AAAA,
                _ => RecordType::TXT,
            };
            let result = lookup(&resolver, &record.name, kind).await;
            let observed = result.as_ref().cloned().unwrap_or_default();
            let candidates: Vec<_> = observed
                .iter()
                .filter(|v| relevant(&record, &txt(v)))
                .collect();
            let correct = candidates.len() == 1
                && candidates.iter().any(|value| {
                    if record.kind == "MX" {
                        value
                            .split_once(' ')
                            .is_some_and(|(p, host)| matches(&record, host, p.parse().ok()))
                    } else {
                        matches(&record, &txt(value), None)
                    }
                });
            checks.push(Check {
                kind: record.kind,
                name: record.name,
                status: if result.is_err() {
                    "error"
                } else if correct {
                    "pass"
                } else {
                    "fail"
                }
                .into(),
                expected: record.priority.map_or(record.content.clone(), |p| {
                    format!("{p} {}", record.content)
                }),
                observed,
                detail: if result.is_err() {
                    "DNS lookup failed or timed out. Retry after checking the resolver."
                } else if correct {
                    "Record is configured correctly."
                } else {
                    "Missing, conflicting or unexpected records. Check the expected value."
                }
                .into(),
            });
        }
        let identity = self.dns_identity().await?;
        let mut addresses = Vec::new();
        let aliases = lookup(&resolver, &hostname, RecordType::CNAME).await;
        checks.push(Check {
            kind: "CNAME".into(),
            name: hostname.clone(),
            status: match &aliases {
                Ok(v) if v.is_empty() => "pass",
                Ok(_) => "fail",
                Err(_) => "error",
            }
            .into(),
            expected: "Direct A/AAAA records for the MX hostname".into(),
            observed: aliases.unwrap_or_default(),
            detail: "An MX target must resolve directly, without a CNAME alias.".into(),
        });
        for kind in [RecordType::A, RecordType::AAAA] {
            addresses.extend(
                lookup(&resolver, &hostname, kind)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|v| v.parse::<IpAddr>().ok()),
            );
        }
        if identity.ipv4.is_none() && identity.ipv6.is_none() {
            if !settings.webmail_hostname.is_empty() {
                let mut observed = Vec::new();
                for kind in [RecordType::A, RecordType::AAAA] {
                    observed.extend(
                        lookup(&resolver, &settings.webmail_hostname, kind)
                            .await
                            .unwrap_or_default(),
                    );
                }
                checks.push(Check {
                    kind: "Webmail address".into(),
                    name: settings.webmail_hostname,
                    status: if observed.is_empty() {
                        "fail"
                    } else {
                        "warning"
                    }
                    .into(),
                    expected: "Your public VPS IPv4 and/or IPv6 address".into(),
                    observed,
                    detail: "Set the expected public server IPs to verify the webmail hostname."
                        .into(),
                });
            }
            checks.push(Check {kind:"Address".into(),name:hostname.clone(),status:if addresses.is_empty(){"fail"}else{"warning"}.into(),expected:"Your public VPS IPv4 and/or IPv6 address".into(),observed:addresses.iter().map(ToString::to_string).collect(),detail:"Set the expected public server IPs using DNS settings to verify address ownership.".into()});
        }
        if identity.ipv4.is_some() || identity.ipv6.is_some() {
            let expected: Vec<_> = identity
                .ipv4
                .map(IpAddr::V4)
                .into_iter()
                .chain(identity.ipv6.map(IpAddr::V6))
                .collect();
            if addresses.iter().any(|ip| !expected.contains(ip)) {
                checks.push(Check {kind:"Address set".into(),name:hostname.clone(),status:"warning".into(),expected:expected.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "),observed:addresses.iter().map(ToString::to_string).collect(),detail:"The hostname has additional addresses. Confirm every address belongs to this mail server, including IPv6.".into()});
            }
        }
        addresses.sort();
        addresses.dedup();
        for address in addresses.into_iter().take(8) {
            let reverse = match address {
                IpAddr::V4(v) => format!(
                    "{}.in-addr.arpa",
                    v.octets()
                        .iter()
                        .rev()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(".")
                ),
                IpAddr::V6(v) => format!(
                    "{}.ip6.arpa",
                    format!("{:032x}", u128::from(v))
                        .chars()
                        .rev()
                        .map(|c| c.to_string())
                        .collect::<Vec<_>>()
                        .join(".")
                ),
            };
            let names = lookup(&resolver, &reverse, RecordType::PTR)
                .await
                .unwrap_or_default();
            let correct = names
                .iter()
                .any(|v| v.trim_end_matches('.').eq_ignore_ascii_case(&hostname));
            checks.push(Check {
                kind: "PTR".into(),
                name: address.to_string(),
                status: if correct { "pass" } else { "fail" }.into(),
                expected: hostname.clone(),
                observed: names,
                detail: "Set reverse DNS with the VPS provider; Cloudflare cannot configure it."
                    .into(),
            });
        }
        let passed = checks.iter().all(|c| c.status == "pass");
        sqlx::query("UPDATE domains SET dns_passed_at=CASE WHEN $3 THEN now() END WHERE name=$1 AND dns_revision=$2")
            .bind(domain).bind(revision).bind(passed).execute(&self.pool).await?;
        Ok(Report {
            domain: domain.into(),
            checked_at: chrono::Utc::now(),
            checks,
            passed,
        })
    }
}

pub(crate) async fn lookup(
    resolver: &TokioResolver,
    name: &str,
    kind: RecordType,
) -> Result<Vec<String>> {
    let response =
        match tokio::time::timeout(Duration::from_secs(5), resolver.lookup(name, kind)).await? {
            Ok(value) => value,
            Err(error) if error.is_no_records_found() || error.is_nx_domain() => return Ok(vec![]),
            Err(error) => return Err(error.into()),
        };
    Ok(response
        .answers()
        .iter()
        .filter(|r| r.record_type() == kind)
        .map(|r| r.data.to_string())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_stricter_policies_and_checks_exact_signing_keys() {
        let mut r = Record {
            kind: "TXT".into(),
            name: "_dmarc.example.test".into(),
            content: "v=DMARC1; p=none".into(),
            priority: None,
        };
        assert!(matches(
            &r,
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.test",
            None
        ));
        r.name = "default._domainkey.example.test".into();
        r.content = "v=DKIM1; k=rsa; p=ABCdef".into();
        assert!(matches(&r, "p=ABCdef; v=DKIM1; k=rsa", None));
        assert!(!matches(&r, "p=abcdef", None));
        r.name = "example.test".into();
        r.content = "v=spf1 mx ~all".into();
        assert!(matches(&r, "v=spf1 mx include:_spf.example.net -all", None));
        assert!(!matches(&r, "v=spf1 -mx +all", None));
        assert_eq!(txt("\"v=DKIM1; p=ABC\" \"def\""), "v=DKIM1; p=ABCdef");
    }
}
