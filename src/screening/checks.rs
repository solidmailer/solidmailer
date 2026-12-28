use super::*;
use anyhow::bail;
use base64::{Engine, engine::general_purpose::STANDARD};
use mail_auth::{
    AuthenticatedMessage, AuthenticationResults, DkimResult, DmarcResult, MessageAuthenticator,
    SpfResult,
    arc::ArcSealer,
    crypto::{RsaKey, Sha256},
    dmarc::{Policy, verify::DmarcParameters},
    headers::HeaderWriter,
    spf::verify::SpfParameters,
};
use std::{
    net::IpAddr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{sync::OnceCell, time::timeout};

/// Reuse DNS caches and scanner connections. CLI invocations and servers
/// without inbound mail need neither client.
#[derive(Default)]
pub(crate) struct Clients {
    auth: OnceCell<MessageAuthenticator>,
    scanner: OnceCell<reqwest::Client>,
    checked: AtomicU64,
    flagged: AtomicU64,
}

pub(crate) struct Connection<'a> {
    pub ip: IpAddr,
    pub helo: &'a str,
    pub hostname: &'a str,
    pub sender: &'a str,
    pub recipients: &'a [String],
    pub trace: Uuid,
}
#[derive(Default, Clone)]
pub(crate) struct Decision {
    pub policy: Option<Settings>,
    pub scanned: bool,
    pub internal: bool,
    pub locked: bool,
    pub score: f32,
    pub threshold: f32,
    pub antivirus_hold: bool,
    pub heuristic: Option<&'static str>,
    pub hold: Option<&'static str>,
    pub junk: bool,
    pub allowed: bool,
    pub aligned: bool,
    pub headers: String,
    pub arc: String,
}
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub(crate) struct Rejection(pub &'static str);
const RETRY: &str = "451 4.7.1 Message checks unavailable, try again later\r\n";
pub(super) const SPAM: &str = "550 5.7.1 Rejected by spam policy\r\n";

impl App {
    /// Recompute against the original wire image and current DNS. No filing,
    /// signing, spam training or delivery occurs during this diagnostic.
    pub async fn analyze_authentication(
        &self,
        actor: &User,
        ip: IpAddr,
        helo: &str,
        sender: &str,
        raw: &[u8],
    ) -> Result<Value> {
        self.require_admin(actor).await?;
        let _slot = self
            .dns_check_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        ensure!(
            raw.len() <= 2 * 1024 * 1024,
            invalid("Message exceeds the 2 MiB analysis limit")
        );
        let helo = config::domain(helo).map_err(invalid)?;
        let sender = if sender.trim().is_empty() {
            String::new()
        } else {
            config::transport_email(sender).map_err(invalid)?
        };
        let msg =
            AuthenticatedMessage::parse(raw).ok_or_else(|| invalid("Invalid original message"))?;
        let auth = self
            .screening
            .auth
            .get_or_try_init(|| async {
                MessageAuthenticator::new_system_conf().map_err(|_| invalid("Resolver unavailable"))
            })
            .await?;
        let hostname = self.settings().await?.hostname;
        let params = if sender.is_empty() {
            SpfParameters::helo(ip, &helo, &hostname)
        } else {
            SpfParameters::mail_from(ip, &helo, &hostname, &sender)
        };
        let domain = if sender.is_empty() {
            &helo
        } else {
            directory::host(&sender)
        };
        let result = timeout(Duration::from_secs(30), async {
            let (dkim, spf, arc) = tokio::join!(
                auth.verify_dkim(&msg),
                auth.verify_spf(params),
                auth.verify_arc(&msg)
            );
            let dm = auth
                .verify_dmarc(DmarcParameters::new(&msg, &dkim, domain, &spf))
                .await;
            let details = AuthenticationResults::new(&hostname)
                .with_spf_result(&spf, &params)
                .with_dkim_results(&dkim, msg.first_from_address())
                .with_dmarc_result(&dm)
                .with_arc_result(&arc, ip)
                .to_header();
            json!({"aligned":matches!(dm.result(),DmarcResult::Pass)&&msg.from_addresses().len()==1,
                "results":details.chars().take(6000).collect::<String>()})
        })
        .await
        .map_err(|_| invalid("Authentication lookup timed out"))?;
        Ok(result)
    }
    pub(crate) async fn scan_outbound(
        &self,
        from: &str,
        to: &str,
        id: Uuid,
        raw: &[u8],
        threshold: f32,
    ) -> Result<bool> {
        let settings = self.screening_policy().await?;
        if !settings.rspamd {
            return Ok(false);
        }
        let hostname = self.settings().await?.hostname;
        let conn = Connection {
            ip: std::net::Ipv4Addr::LOCALHOST.into(),
            helo: &hostname,
            hostname: &hostname,
            sender: from,
            recipients: &[to.to_owned()],
            trace: id,
        };
        let scan = self
            .screening
            .rspamd(&settings, &conn, raw, Some(from))
            .await?;
        ensure!(
            scan.score.is_finite() && !matches!(scan.action.as_str(), "soft reject" | "greylist"),
            "Scan deferred"
        );
        Ok(scan.score >= threshold
            || matches!(scan.action.as_str(), "reject" | "quarantine" | "discard")
            || scan
                .symbols
                .keys()
                .any(|s| matches!(s.as_str(), "CLAM_VIRUS" | "VIRUS" | "SOPHOS_VIRUS")))
    }
    pub(crate) async fn screen(&self, c: &Connection<'_>, raw: &[u8]) -> Result<Decision> {
        crate::mail::parsed(raw).map_err(invalid)?;
        let policy = self.screening_policy().await?;
        let mut v = Decision {
            policy: Some(policy.clone()),
            threshold: policy.junk_score,
            ..Default::default()
        };
        let msg =
            AuthenticatedMessage::parse(raw).ok_or_else(|| invalid("Invalid mail headers"))?;
        let visible = msg.first_from_address();
        if policy.denied_ips.contains(&c.ip.to_string())
            || listed(&policy.block_list, c.sender)
            || listed(&policy.block_list, visible)
        {
            bail!(Rejection("550 5.7.1 Sender blocked by local policy\r\n"))
        }
        if !c.ip.is_loopback() {
            timeout(
                Duration::from_secs(30),
                self.authenticate_inbound(&policy, c, &msg, &mut v),
            )
            .await
            .map_err(|_| Rejection(RETRY))??;
        } else {
            v.headers = format!("Authentication-Results: {}; none\r\n", c.hostname);
        }
        v.allowed = policy.trusted_ips.contains(&c.ip.to_string())
            || (v.aligned && listed(&policy.allow_list, visible));
        if policy.antivirus {
            let av = crate::antivirus::policy(&self.pool).await?;
            let (hold, heuristic) = self
                .av_inspect(
                    &av,
                    crate::antivirus::Source::Inbound,
                    Some(c.trace),
                    raw,
                    None,
                )
                .await?;
            v.heuristic = heuristic;
            if hold {
                v.hold = Some("Antivirus policy");
                v.antivirus_hold = true;
                return Ok(v);
            }
        }
        if policy.rspamd {
            match self.screening.rspamd(&policy, c, raw, None).await {
                Ok(scan) => {
                    self.screening.checked.fetch_add(1, Ordering::Relaxed);
                    if scan.action != "no action"
                        || scan.score >= policy.junk_score
                        || scan.symbols.keys().any(|key| {
                            matches!(key.as_str(), "CLAM_VIRUS" | "VIRUS" | "SOPHOS_VIRUS")
                        })
                    {
                        self.screening.flagged.fetch_add(1, Ordering::Relaxed);
                    }
                    apply_score(&policy, scan, &mut v)?
                }
                Err(_) => {
                    tracing::warn!("Local Rspamd scan failed");
                    if policy.defer_on_error {
                        bail!(Rejection(RETRY))
                    }
                    v.headers.push_str("X-solidMailer-Scan: unavailable\r\n");
                }
            }
        }
        v.headers
            .push_str(&format!("X-solidMailer-Score: {:.2}\r\n", v.score));
        Ok(v)
    }
    async fn authenticate_inbound(
        &self,
        p: &Settings,
        c: &Connection<'_>,
        msg: &AuthenticatedMessage<'_>,
        v: &mut Decision,
    ) -> Result<()> {
        let auth = self
            .screening
            .auth
            .get_or_try_init(|| async {
                MessageAuthenticator::new_system_conf().map_err(|_| Rejection(RETRY))
            })
            .await?;
        let (spf_params, domain) = if c.sender.is_empty() {
            (SpfParameters::helo(c.ip, c.helo, c.hostname), c.helo)
        } else {
            (
                SpfParameters::mail_from(c.ip, c.helo, c.hostname, c.sender),
                directory::host(c.sender),
            )
        };
        let (dkim, spf, arc) = tokio::join!(
            auth.verify_dkim(msg),
            auth.verify_spf(spf_params),
            auth.verify_arc(msg)
        );
        let dm = auth
            .verify_dmarc(DmarcParameters::new(msg, &dkim, domain, &spf))
            .await;
        v.aligned = matches!(dm.result(), DmarcResult::Pass) && msg.from_addresses().len() == 1;
        if p.dmarc == "enforce" {
            match (dm.result(), dm.policy()) {
                (DmarcResult::TempError(_), _) => bail!(Rejection(RETRY)),
                (DmarcResult::Fail(_), Policy::Reject) => bail!(Rejection(
                    "550 5.7.26 DMARC policy rejected the message\r\n"
                )),
                (DmarcResult::Fail(_), Policy::Quarantine) => {
                    v.hold = Some("DMARC quarantine policy")
                }
                _ => (),
            }
        }
        let spf_fail = spf.result() == SpfResult::Fail;
        let dkim_fail = dkim
            .iter()
            .any(|d| matches!(d.result(), DkimResult::Fail(_) | DkimResult::Neutral(_)))
            && !dkim.iter().any(|d| matches!(d.result(), DkimResult::Pass));
        if !v.aligned {
            if p.reject_spf && spf_fail {
                bail!(Rejection("550 5.7.23 SPF check failed\r\n"))
            }
            if p.reject_dkim && dkim_fail {
                bail!(Rejection("550 5.7.20 DKIM check failed\r\n"))
            }
            if !p.rspamd {
                if spf_fail {
                    v.score += 3.0;
                }
                if dkim_fail {
                    v.score += 2.0;
                }
                if matches!(dm.result(), DmarcResult::Fail(_)) {
                    v.score += 2.0;
                }
            }
        }
        let results = AuthenticationResults::new(c.hostname)
            .with_spf_result(&spf, &spf_params)
            .with_dkim_results(&dkim, msg.first_from_address())
            .with_dmarc_result(&dm)
            .with_arc_result(&arc, c.ip);
        v.headers = results.to_header();
        if v.headers.len() > 5500 {
            bail!(Rejection("554 5.6.0 Excessive authentication headers\r\n"))
        }
        v.arc = self.forward_seal(c.recipients, msg, &results, &arc).await?;
        Ok(())
    }
    pub(crate) async fn forward_seal(
        &self,
        recipients: &[String],
        msg: &AuthenticatedMessage<'_>,
        results: &AuthenticationResults<'_>,
        arc: &mail_auth::ArcOutput<'_>,
    ) -> Result<String> {
        if arc.can_be_sealed() {
            let key:Option<(String,String,String)>=sqlx::query_as(
              "SELECT d.name,d.dkim_selector,d.dkim_private_key FROM domains d,settings s
               WHERE d.active AND EXISTS(SELECT 1 FROM forward_targets t JOIN forward_routes r ON t.address=r.address
                 WHERE t.verified AND t.local_id IS NULL AND r.owner_id IN
                 (SELECT account FROM unnest($1::text[]) a(address) CROSS JOIN LATERAL sm_recipient(lower(a.address))))
               ORDER BY (d.name=s.primary_domain) DESC,d.name LIMIT 1")
               .bind(recipients).fetch_optional(&self.pool).await?;
            if let Some((domain, selector, key)) = key {
                let key = RsaKey::<Sha256>::from_key_der(
                    rustls::pki_types::PrivateKeyDer::try_from(STANDARD.decode(key)?)
                        .map_err(anyhow::Error::msg)?,
                )?;
                let seal = ArcSealer::from_key(key)
                    .domain(domain)
                    .selector(selector)
                    .headers([
                        "From",
                        "To",
                        "Subject",
                        "Date",
                        "Message-ID",
                        "DKIM-Signature",
                        "Content-Type",
                    ])
                    .seal(msg, results, arc)?;
                return Ok(seal.to_header());
            }
        }
        Ok(String::new())
    }
}
#[derive(Deserialize)]
struct Scan {
    score: f32,
    action: String,
    #[serde(default)]
    symbols: serde_json::Map<String, Value>,
}
fn apply_score(_p: &Settings, scan: Scan, v: &mut Decision) -> Result<()> {
    if scan
        .symbols
        .keys()
        .any(|s| matches!(s.as_str(), "CLAM_VIRUS" | "VIRUS" | "SOPHOS_VIRUS"))
    {
        bail!(Rejection("550 5.7.1 Malware detected\r\n"))
    }
    ensure!(scan.score.is_finite(), Rejection(RETRY));
    v.score = scan.score;
    v.scanned = true;
    if matches!(scan.action.as_str(), "soft reject" | "greylist") {
        bail!(Rejection(
            "451 4.7.1 Temporarily deferred by spam policy\r\n"
        ))
    }
    if matches!(scan.action.as_str(), "reject" | "discard") {
        bail!(Rejection(SPAM))
    }
    if scan.action == "quarantine" {
        v.hold = Some("Rspamd quarantine")
    }
    v.junk = matches!(scan.action.as_str(), "add header" | "rewrite subject");
    Ok(())
}
impl Clients {
    pub(crate) fn counters(&self) -> [u64; 2] {
        [
            self.checked.load(Ordering::Relaxed),
            self.flagged.load(Ordering::Relaxed),
        ]
    }
    async fn rspamd(
        &self,
        p: &Settings,
        c: &Connection<'_>,
        raw: &[u8],
        user: Option<&str>,
    ) -> Result<Scan> {
        let client = self
            .scanner
            .get_or_try_init(|| async {
                reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(20))
                    .pool_max_idle_per_host(2)
                    .build()
            })
            .await?;
        let mut request = client
            .post(format!("http://127.0.0.1:{}/checkv2", p.rspamd_port))
            .header("Content-Type", "application/octet-stream")
            .header("IP", c.ip.to_string())
            .header("Helo", c.helo)
            .header("From", if c.sender.is_empty() { "<>" } else { c.sender })
            .header("Queue-Id", c.trace.to_string());
        if !p.disabled_groups.is_empty() {
            request = request.header(
                "Settings",
                json!({"groups_disabled":p.disabled_groups}).to_string(),
            );
        }
        if let Some(user) = user {
            request = request.header("User", user);
        }
        for r in c.recipients {
            request = request.header("Rcpt", r);
        }
        let mut response = request.body(raw.to_vec()).send().await?;
        ensure!(response.status().is_success(), "Unexpected scanner status");
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len() + chunk.len() <= 1024 * 1024,
                "Scanner response limit"
            );
            body.extend_from_slice(&chunk);
        }
        let scan: Scan = serde_json::from_slice(&body)?;
        ensure!(
            matches!(
                scan.action.as_str(),
                "no action"
                    | "soft reject"
                    | "greylist"
                    | "reject"
                    | "quarantine"
                    | "discard"
                    | "add header"
                    | "rewrite subject"
            ),
            "Invalid scanner action"
        );
        Ok(scan)
    }
}

impl App {
    pub(crate) async fn try_scanner(
        &self,
        actor: &User,
        engine: &str,
        raw: &[u8],
        name: &str,
        mime: &str,
        target: super::policies::Target,
    ) -> Result<Value> {
        self.require_admin(actor).await?;
        ensure!(
            !raw.is_empty()
                && raw.len() <= 2 * 1024 * 1024
                && name.len() <= 512
                && mime.len() <= 256,
            invalid("Use a nonempty sample up to 2 MiB")
        );
        let _slot = self
            .dns_check_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let selection = self.protection_rule(actor, target).await?;
        let effective = &selection["effective"];
        if engine == "clamav" {
            let av: crate::antivirus::Policy = serde_json::from_value(effective["av"].clone())?;
            let server = crate::antivirus::policy(&self.pool).await?;
            let global = if raw.len() > server.max_mib as usize * 1024 * 1024 {
                Some("Scan size limit")
            } else {
                self.simulate_av(&server, raw, name, mime).await?
            };
            let (reason, reject) = if global.is_some() {
                (global, !server.quarantine)
            } else {
                let reason = if raw.len() > av.max_mib as usize * 1024 * 1024 {
                    Some("Recipient scan size limit")
                } else {
                    self.simulate_av(&av, raw, name, mime).await?
                };
                (reason, effective["reject_files"] == true)
            };
            return Ok(
                json!({"action":if reason.is_none(){"clean"}else if reject{"reject"}else{"quarantine"},"reason":reason}),
            );
        }
        ensure!(engine == "rspamd", invalid("Unknown scanner"));
        let s = self.screening_policy().await?;
        let hostname = self.settings().await?.hostname;
        let email = mail_parser::MessageParser::default()
            .parse(raw)
            .and_then(|m| m.from()?.first()?.address().map(String::from))
            .and_then(|v| config::email(&v).ok())
            .ok_or_else(|| invalid("Select a message with a From address"))?;
        let c = Connection {
            ip: std::net::Ipv4Addr::LOCALHOST.into(),
            helo: &hostname,
            hostname: &hostname,
            sender: &email,
            recipients: &[],
            trace: Uuid::new_v4(),
        };
        let scan = self
            .screening
            .rspamd(&s, &c, raw, None)
            .await
            .map_err(|_| invalid("Rspamd unavailable"))?;
        let [junk, hold, reject]: [f32; 3] = serde_json::from_value(effective["scores"].clone())?;
        let mut symbols: Vec<_> = scan
            .symbols
            .iter()
            .map(|(key, value)| {
                (
                    key.chars().take(80).collect::<String>(),
                    value["score"].as_f64().unwrap_or_default(),
                )
            })
            .collect();
        symbols.sort_by(|a, b| b.1.abs().total_cmp(&a.1.abs()));
        symbols.truncate(12);
        let action = if scan
            .symbols
            .keys()
            .any(|s| matches!(s.as_str(), "CLAM_VIRUS" | "VIRUS" | "SOPHOS_VIRUS"))
        {
            "reject"
        } else if matches!(
            scan.action.as_str(),
            "reject" | "discard" | "soft reject" | "greylist" | "quarantine"
        ) {
            scan.action.as_str()
        } else if scan.score >= reject {
            "reject"
        } else if scan.score >= hold {
            "quarantine"
        } else if scan.score >= junk || scan.action != "no action" {
            "junk"
        } else {
            "inbox"
        };
        Ok(json!({"engine":scan.action,"action":action,"score":scan.score,"symbols":symbols}))
    }
}
