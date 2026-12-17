//! Staged DKIM changes and bounded DMARC aggregate summaries.
use crate::{
    config,
    core::{self, App, CoreError, invalid},
    directory, dns,
    management::lock_admin,
    model::User,
    xml,
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use hickory_resolver::{TokioResolver, proto::rr::RecordType};
use serde_json::{Value, json};
use std::io::Read;
use uuid::Uuid;

impl App {
    pub async fn reputation(&self, actor: &User, domain: &str) -> Result<Value> {
        self.require_admin(actor).await?;
        let domain = config::domain(domain).map_err(invalid)?;
        let rotation:Value=sqlx::query_scalar("SELECT jsonb_build_object('active',d.dkim_selector,
        'selector',k.selector,'public_key',k.public_key,'created_at',k.created_at,'retire_at',k.retire_at)
        FROM domains d LEFT JOIN dkim_rotation k ON k.domain=d.name WHERE d.name=$1")
           .bind(&domain).fetch_optional(&self.pool).await?.ok_or(CoreError::NotFound)?;
        let reports:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(a) FROM aggregate_reports a WHERE domain=$1 ORDER BY period_end DESC LIMIT 50")
            .bind(&domain).fetch_all(&self.pool).await?;
        Ok(json!({"rotation":rotation,"reports":reports}))
    }
    pub async fn rotate_dkim(&self, actor: &User, domain: &str, action: &str) -> Result<Value> {
        self.require_admin(actor).await?;
        let domain = config::domain(domain).map_err(invalid)?;
        let (selector, public, private) = match action {
            "stage" => {
                let _permit = self.cpu_permit()?;
                let (private, public) = core::generate_dkim().await?;
                (
                    format!("sm{}", &Uuid::new_v4().simple().to_string()[..10]),
                    public,
                    private,
                )
            }
            "activate" => {
                let (selector,public):(String,String)=sqlx::query_as("SELECT selector,public_key FROM dkim_rotation WHERE domain=$1 AND retire_at IS NULL")
                    .bind(&domain).fetch_optional(&self.pool).await?.ok_or(CoreError::NotFound)?;
                let record = dns::Record {
                    kind: "TXT".into(),
                    name: format!("{selector}._domainkey.{domain}"),
                    content: format!("v=DKIM1; k=rsa; p={public}"),
                    priority: None,
                };
                let resolver = TokioResolver::builder_tokio()?.build()?;
                let found = dns::lookup(&resolver, &record.name, RecordType::TXT)
                    .await
                    .map_err(|_| invalid("Publish the new DKIM key before activating"))?;
                ensure!(
                    found.len() == 1 && dns::matches(&record, &dns::txt(&found[0]), None),
                    invalid("New DKIM key is not visible in DNS yet")
                );
                (selector, public, String::new())
            }
            "cancel" => Default::default(),
            _ => return Err(invalid("Choose stage, activate or cancel")),
        };
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let current: (String, String) = sqlx::query_as(
            "SELECT dkim_selector,dkim_public_key FROM domains WHERE name=$1 AND active FOR UPDATE",
        )
        .bind(&domain)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(CoreError::NotFound)?;
        let changed=match action {
            "stage"=>sqlx::query("INSERT INTO dkim_rotation(domain,selector,public_key,private_key) VALUES($1,$2,$3,$4)
              ON CONFLICT(domain) DO UPDATE SET selector=$2,public_key=$3,private_key=$4,created_at=now(),retire_at=NULL WHERE dkim_rotation.retire_at<now()")
              .bind(&domain).bind(selector).bind(public).bind(private).execute(&mut *tx).await?,
            "activate"=>{
                let key:String=sqlx::query_scalar("SELECT private_key FROM dkim_rotation WHERE domain=$1 AND selector=$2 AND public_key=$3 AND retire_at IS NULL FOR UPDATE")
                    .bind(&domain).bind(&selector).bind(&public).fetch_optional(&mut *tx).await?.ok_or(CoreError::Conflict)?;
                sqlx::query("UPDATE domains SET dkim_selector=$2,dkim_public_key=$3,dkim_private_key=$4 WHERE name=$1")
                    .bind(&domain).bind(selector).bind(public).bind(key).execute(&mut *tx).await?;
                sqlx::query("UPDATE dkim_rotation SET selector=$2,public_key=$3,private_key=NULL,retire_at=now()+interval '7 days' WHERE domain=$1")
                    .bind(&domain).bind(current.0).bind(current.1).execute(&mut *tx).await?
            }
            _=>sqlx::query("DELETE FROM dkim_rotation WHERE domain=$1 AND retire_at IS NULL").bind(&domain).execute(&mut *tx).await?
        };
        ensure!(changed.rows_affected() == 1, CoreError::Conflict);
        sqlx::query(
            "UPDATE domains SET dns_revision=gen_random_uuid(),dns_passed_at=NULL WHERE name=$1",
        )
        .bind(&domain)
        .execute(&mut *tx)
        .await?;
        if action == "activate" {
            sqlx::query("UPDATE domain_automation SET rotated_at=now() WHERE domain=$1")
                .bind(&domain)
                .execute(&mut *tx)
                .await?;
        }
        directory::audit(&mut tx, actor, &format!("dkim.{action}"), &domain).await?;
        tx.commit().await?;
        self.reputation(actor, &domain).await
    }
    pub async fn import_aggregate(&self, actor: &User, domain: &str, bytes: &[u8]) -> Result<()> {
        self.require_admin(actor).await?;
        let summary = summary(bytes).map_err(|_| invalid("Invalid DMARC aggregate report"))?;
        ensure!(
            summary.domain == domain,
            invalid("Report is for a different domain")
        );
        summary.save(self).await
    }

    pub(crate) async fn receive_aggregate(&self, raw: &[u8], recipients: &[String]) -> Result<()> {
        self.receive_tls_report(raw, recipients).await?;
        let targets: Vec<_> = recipients
            .iter()
            .filter_map(|v| v.strip_prefix("dmarc@"))
            .collect();
        if targets.is_empty() {
            return Ok(());
        }
        let message = crate::mail::parsed(raw)?;
        for part in message.attachments().take(3) {
            if part.decoded_len() > MAX as usize {
                continue;
            }
            if let Ok(summary) = summary(&part.decoded())
                && targets.contains(&summary.domain.as_str())
            {
                summary.save(self).await?;
                break;
            }
        }
        Ok(())
    }
}

struct Summary {
    domain: String,
    reporter: String,
    id: String,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    total: i64,
    passed: i64,
    sources: Vec<Value>,
}
impl Summary {
    async fn save(&self, app: &App) -> Result<()> {
        sqlx::query("INSERT INTO aggregate_reports(domain,reporter,report_id,period_start,period_end,total,passed,sources)
          SELECT $1,$2,$3,$4,$5,$6,$7,$8 WHERE EXISTS (SELECT 1 FROM domains WHERE name=$1 AND active) ON CONFLICT DO NOTHING")
          .bind(&self.domain).bind(&self.reporter).bind(&self.id).bind(self.start).bind(self.end)
          .bind(self.total).bind(self.passed).bind(json!(self.sources)).execute(&app.pool).await?;
        Ok(())
    }
}
const MAX: u64 = 4 * 1024 * 1024;
pub(crate) fn unpack(bytes: &[u8]) -> Result<Vec<u8>> {
    ensure!(bytes.len() <= MAX as usize, "Large report");
    let reader: Box<dyn Read + '_> = if bytes.starts_with(&[31, 139]) {
        Box::new(flate2::read::GzDecoder::new(bytes))
    } else if bytes.starts_with(b"PK\x03\x04") {
        // Read a single XML member directly in memory. Never extract paths.
        ensure!(bytes.len() >= 30 && bytes[6] & 1 == 0, "Invalid archive");
        let word = |i: usize| u16::from_le_bytes([bytes[i], bytes[i + 1]]) as usize;
        let body = bytes
            .get(30 + word(26) + word(28)..)
            .context("Invalid archive")?;
        match word(8) {
            8 => Box::new(flate2::read::DeflateDecoder::new(body)),
            0 => Box::new(
                body.get(..u32::from_le_bytes(bytes[18..22].try_into()?) as usize)
                    .context("Invalid member")?,
            ),
            _ => anyhow::bail!("Compression not supported"),
        }
    } else {
        Box::new(bytes)
    };
    let mut out = Vec::new();
    reader.take(MAX + 1).read_to_end(&mut out)?;
    ensure!(out.len() <= MAX as usize, "Large aggregate");
    Ok(out)
}
fn get<'a>(node: &'a xml::Node, name: &str) -> Result<&'a xml::Node> {
    node.children()
        .find(|c| c.name == name)
        .context("Missing report element")
}
fn summary(bytes: &[u8]) -> Result<Summary> {
    let doc = xml::parse(&unpack(bytes)?)?;
    ensure!(doc.name == "feedback", "Expected feedback");
    let domain = config::domain(&get(get(&doc, "policy_published")?, "domain")?.text())?;
    let meta = get(&doc, "report_metadata")?;
    let reporter = get(meta, "org_name")?.text();
    let id = get(meta, "report_id")?.text();
    ensure!(
        (1..=256).contains(&id.len()) && (1..=256).contains(&reporter.len()),
        "Invalid report metadata"
    );
    let range = get(meta, "date_range")?;
    let at = |name: &str| -> Result<DateTime<Utc>> {
        DateTime::from_timestamp(get(range, name)?.text().trim().parse()?, 0)
            .context("Invalid epoch")
    };
    let (start, end) = (at("begin")?, at("end")?);
    ensure!(
        start < end && start.timestamp() >= 0 && end <= Utc::now() + chrono::Duration::days(2),
        "Invalid dates"
    );
    let mut s = Summary {
        domain,
        reporter,
        id,
        start,
        end,
        total: 0,
        passed: 0,
        sources: vec![],
    };
    for record in doc.children().filter(|n| n.name == "record") {
        let row = get(record, "row")?;
        let ip: std::net::IpAddr = get(row, "source_ip")?.text().trim().parse()?;
        let count: i64 = get(row, "count")?.text().trim().parse()?;
        ensure!(
            (1..=1_000_000_000).contains(&count),
            "Invalid message count"
        );
        let result = get(row, "policy_evaluated")?;
        let pass = |name| -> Result<bool> { Ok(get(result, name)?.text().trim() == "pass") };
        let (spf, dkim) = (pass("spf")?, pass("dkim")?);
        s.total += count;
        if spf || dkim {
            s.passed += count;
        }
        if s.sources.len() < 100 {
            s.sources
                .push(json!({"ip":ip,"count":count,"spf":spf,"dkim":dkim}));
        }
    }
    ensure!(s.total > 0, "Empty aggregate");
    Ok(s)
}
