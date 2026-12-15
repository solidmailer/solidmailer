use super::*;
use chrono::NaiveDate;
use mail_builder::{MessageBuilder, headers::raw::Raw};
use sqlx::Row;
use uuid::Uuid;

impl App {
    pub(crate) async fn tls_outcome(&self, domain: &str, mx: &str, route: &Route, result: &str) {
        let res=sqlx::query("INSERT INTO tls_outcomes(domain,mx,policy_kind,policy_lines,result) VALUES($1,$2,$3,$4,$5)
           ON CONFLICT(day,domain,mx,policy_kind,result) DO UPDATE SET count=tls_outcomes.count+1")
           .bind(domain).bind(mx).bind(route.kind).bind(&route.lines).bind(result).execute(&self.pool).await;
        if res.is_err() {
            tracing::warn!("Failed to record transport outcome");
        }
    }
    pub(crate) async fn tls_maintenance(&self) -> Result<()> {
        sqlx::query("DELETE FROM sts_cache WHERE expires_at<now()")
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM tls_outcomes WHERE day<current_date-30")
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM tls_received WHERE received_at<now()-interval '90 days'")
            .execute(&self.pool)
            .await?;
        if !self.transport().await?.send_reports {
            return Ok(());
        }
        let due:Vec<(NaiveDate,String)>=sqlx::query_as("SELECT DISTINCT day,domain FROM tls_outcomes WHERE published_at IS NULL
          AND day < (now() AT TIME ZONE 'UTC')::date AND day >= current_date-3 ORDER BY day,domain LIMIT 20").fetch_all(&self.pool).await?;
        for (day, domain) in due {
            if self.publish_tls(&domain, day).await.is_err() {
                tracing::warn!("Will retry TLS report delivery");
            } else {
                sqlx::query(
                    "UPDATE tls_outcomes SET published_at=now() WHERE domain=$1 AND day=$2",
                )
                .bind(&domain)
                .bind(day)
                .execute(&self.pool)
                .await?;
            }
        }
        Ok(())
    }
    async fn publish_tls(&self, domain: &str, day: NaiveDate) -> Result<()> {
        let resolver = TokioResolver::builder_tokio()?.build()?;
        let records =
            dns::lookup(&resolver, &format!("_smtp._tls.{domain}"), RecordType::TXT).await?;
        let reports: Vec<_> = records
            .iter()
            .map(|s| dns::txt(s))
            .filter(|s| s.starts_with("v=TLSRPTv1;"))
            .collect();
        let [record] = reports.as_slice() else {
            return Ok(());
        };
        let Some(rua) = record
            .split(';')
            .find_map(|s| s.trim().strip_prefix("rua="))
        else {
            return Ok(());
        };
        let settings = self.settings().await?;
        let org = settings.hostname;
        let primary = settings.primary_domain;
        if primary.is_empty() {
            return Ok(());
        }
        let from = format!("postmaster@{primary}");
        let mut policies = vec![];
        let rows=sqlx::query("SELECT mx,policy_kind,policy_lines,result,count FROM tls_outcomes WHERE domain=$1 AND day=$2 ORDER BY mx,result LIMIT 200")
            .bind(domain).bind(day).fetch_all(&self.pool).await?;
        for r in rows {
            let mx: String = r.get("mx");
            let result: String = r.get("result");
            let kind: String = r.get("policy_kind");
            let n: i64 = r.get("count");
            let good = result == "success";
            let mut item = json!({"policy":{"policy-type":kind,"policy-domain":domain,"mx-host":[mx],"policy-string":r.get::<Vec<String>,_>("policy_lines")},
                 "summary":{"total-successful-session-count":if good{n}else{0},"total-failure-session-count":if good{0}else{n}}});
            if !good {
                item["failure-details"] = json!([{"result-type":result,"receiving-mx-hostname":mx,"failed-session-count":n}]);
            }
            policies.push(item);
        }
        let doc = json!({"organization-name":org,"contact-info":format!("mailto:{from}"),"report-id":format!("{day}-{domain}@{org}"),
            "date-range":{"start-datetime":format!("{day}T00:00:00Z"),"end-datetime":format!("{day}T23:59:59Z")},"policies":policies});
        let data = serde_json::to_vec(&doc)?;
        for dest in rua.split(',').map(str::trim).take(3) {
            if let Some(to) = dest.strip_prefix("mailto:")
                && let Ok(to) = config::transport_email(to)
            {
                if self.is_local_domain(&to).await? {
                    continue;
                }
                let epoch = day.and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp();
                let raw = MessageBuilder::new()
                    .from(from.as_str())
                    .to(to.as_str())
                    .header("TLS-Report-Domain", Raw::new(domain))
                    .header("TLS-Report-Submitter", Raw::new(&org))
                    .header("Auto-Submitted", Raw::new("auto-generated"))
                    .subject(format!(
                        "Report Domain: {domain} Submitter: {org} Report-ID: {day}"
                    ))
                    .text_body("Daily SMTP TLS report.")
                    .attachment(
                        "application/tlsrpt+json",
                        format!("{org}!{domain}!{epoch}!{}.json", epoch + 86399),
                        data.as_slice(),
                    )
                    .write_to_vec()?;
                let raw = self
                    .sign_message(&from, crate::mail::canonicalize(raw)?)
                    .await?;
                let mut tx = self.pool.begin().await?;
                sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
                    .execute(&mut *tx)
                    .await?;
                let id = self.write_blob(&mut tx, &raw).await?;
                ensure!(sqlx::query("INSERT INTO queue(id,blob_id,envelope_from,recipient,automation,tls_report)
                    SELECT $1,$2,'',$3,'server',true WHERE (SELECT count(*) FROM queue WHERE status='pending')<100000")
                    .bind(Uuid::new_v4()).bind(id).bind(to).execute(&mut *tx).await?.rows_affected()==1,CoreError::Quota);
                tx.commit().await?;
                return Ok(());
            } else if dest.starts_with("https://")
                && let Ok(url) = reqwest::Url::parse(dest)
            {
                ensure!(
                    url.port_or_known_default() == Some(443),
                    "Expected HTTPS report service"
                );
                let r = https(&url)
                    .await?
                    .post(url)
                    .header("content-type", "application/tlsrpt+json")
                    .body(data.clone())
                    .send()
                    .await?;
                ensure!(r.status().is_success(), "Report delivery failed");
                return Ok(());
            }
        }
        Ok(())
    }
    pub(crate) async fn receive_tls_report(&self, raw: &[u8], recipients: &[String]) -> Result<()> {
        if !recipients.iter().any(|r| r.starts_with("tlsrpt@")) {
            return Ok(());
        }
        let msg = crate::mail::parsed(raw)?;
        for part in msg.attachments().take(3) {
            if part.decoded_len() > 4 * 1024 * 1024 {
                continue;
            }
            let Ok(bytes) = crate::reputation::unpack(&part.decoded()) else {
                continue;
            };
            let Ok(doc) = serde_json::from_slice::<Value>(&bytes) else {
                continue;
            };
            let reporter = doc["organization-name"]
                .as_str()
                .context("Missing TLS report origin")?;
            let id = doc["report-id"].as_str().context("Missing TLS report id")?;
            ensure!(reporter.len() <= 256 && id.len() <= 512, "Invalid report");
            for target in recipients.iter().filter_map(|s| s.strip_prefix("tlsrpt@")) {
                let mut good = 0;
                let mut bad = 0;
                for item in doc["policies"]
                    .as_array()
                    .context("Missing policies")?
                    .iter()
                    .take(1000)
                {
                    if item["policy"]["policy-domain"] != target {
                        continue;
                    }
                    let n = |key: &str| {
                        item["summary"][key]
                            .as_u64()
                            .unwrap_or(0)
                            .min(1_000_000_000) as i64
                    };
                    good += n("total-successful-session-count");
                    bad += n("total-failure-session-count");
                }
                if good + bad > 0 {
                    sqlx::query("INSERT INTO tls_received(domain,reporter,report_id,successes,failures) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
                      .bind(target).bind(reporter).bind(id).bind(good).bind(bad).execute(&self.pool).await?;
                }
            }
        }
        Ok(())
    }
}
