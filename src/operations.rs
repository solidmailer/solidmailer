//! Small, on-demand Linux and PostgreSQL measurements. No polling daemon.
use crate::{
    config,
    core::{App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use std::time::Duration;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Channels {
    pub email: bool,
    pub provider: String,
    #[serde(default)]
    pub endpoint: String,
    pub heartbeat: bool,
    #[serde(default)]
    pub heartbeat_url: String,
    pub categories: Vec<String>,
}
fn cpu() -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let times: Vec<u64> = stat
        .lines()
        .next()?
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|s| s.parse().ok())
        .collect();
    Some((times.iter().sum(), times.get(3)? + times.get(4)?))
}
fn memory() -> Option<(u64, u64)> {
    let mem = std::fs::read_to_string("/proc/meminfo").ok()?;
    let read = |field: &str| {
        mem.lines()
            .find(|line| line.starts_with(field))?
            .split_whitespace()
            .nth(1)?
            .parse::<u64>()
            .ok()
            .map(|n| n * 1024)
    };
    Some((read("MemTotal:")?, read("MemAvailable:")?))
}
fn field(v: &Value, key: &str) -> f64 {
    v[key].as_f64().unwrap_or(0.0)
}
async fn provider(url: &str) -> Result<(reqwest::Client, reqwest::Url)> {
    let url = reqwest::Url::parse(url).map_err(|_| invalid("Use a complete HTTPS URL"))?;
    let client = crate::transport::https(&url)
        .await
        .map_err(|_| invalid("Provider needs a public HTTPS URL"))?;
    Ok((client, url))
}
impl App {
    pub async fn monitor(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        self.sample().await
    }
    pub(crate) async fn sample(&self) -> Result<Value> {
        let start = cpu();
        let threshold = self.traffic_policy().await?.storage_warning_percent;
        let volumes = crate::volumes::status(&self.config, threshold);
        let data = rustix::fs::statvfs(&self.config.data_dir)?;
        let (ram, available) = memory().unwrap_or_default();
        let row:Value=sqlx::query_scalar("SELECT jsonb_build_object('cleanup',(SELECT jsonb_build_object('count',count(*),'bytes',COALESCE(sum(bytes),0)) FROM reclaimable_blobs),'database',pg_database_size(current_database()),'postgres',current_setting('server_version'),
          'connections',(SELECT numbackends FROM pg_stat_database WHERE datname=current_database()),
          'pending',(SELECT active FROM spool_total),'failed',(SELECT count(*) FROM queue WHERE status='failed' AND completed_at>now()-interval '24 hours'),
          'quarantine',(SELECT count(*) FROM quarantine),'analyzed',analyzed_at,'heartbeat',heartbeat_at,'heartbeat_ok',heartbeat_ok,
          'rspamd',rspamd,'port',rspamd_port,'antivirus',antivirus,'reserve',reserve_mib) FROM operations,screening,traffic_policy")
            .fetch_one(&self.pool).await?;
        let scanner = if row["rspamd"] == true {
            let url = format!("http://127.0.0.1:{}/ping", row["port"]);
            Some(
                reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_millis(800))
                    .build()?
                    .get(url)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success()),
            )
        } else {
            None
        };
        let clam = if row["antivirus"] == true {
            Some(matches!(
                tokio::time::timeout(
                    Duration::from_millis(800),
                    tokio::net::UnixStream::connect("/run/clamav/clamd.ctl")
                )
                .await,
                Ok(Ok(_))
            ))
        } else {
            None
        };
        tokio::time::sleep(Duration::from_millis(125)).await;
        let load = start.zip(cpu()).map(|((a, b), (c, d))| {
            100.0 * c.saturating_sub(a).saturating_sub(d.saturating_sub(b)) as f64
                / c.saturating_sub(a).max(1) as f64
        });
        let c = &self.config;
        let listeners = [
            ("SMTP", c.smtp_bind),
            ("Submission", c.submission_bind),
            ("SMTPS", c.smtps_bind),
            ("IMAP", c.imap_bind),
            ("IMAPS", c.imaps_bind),
            ("POP3", c.pop3_bind),
            ("POP3S", c.pop3s_bind),
            ("HTTPS", c.https_bind),
            ("Management", c.management_https_bind),
            ("HTTP", c.acme_bind),
        ];
        let services: Vec<_> = listeners
            .into_iter()
            .map(|(name, address)| json!({"service":name,"port":address.map(|a|a.port())}))
            .collect();
        Ok(
            json!({"volumes":volumes,"storage_warning_percent":threshold,"cpu":load,"memory":ram,"memory_used":ram.saturating_sub(available),"disk":data.f_blocks.saturating_mul(data.f_frsize),
            "disk_free":data.f_bavail.saturating_mul(data.f_frsize),"database":row["database"],"details":row,"rspamd":scanner,"clamav":clam,
            "services":services,"time":chrono::Utc::now()}),
        )
    }
    pub(crate) async fn metrics(&self) -> Result<String> {
        let s = self.sample().await?;
        let mut out = String::new();
        for (name, n) in [
            ("cpu_percent", field(&s, "cpu")),
            ("memory_used_bytes", field(&s, "memory_used")),
            ("disk_free_bytes", field(&s, "disk_free")),
            ("database_bytes", field(&s, "database")),
            ("cleanup_pending", field(&s["details"]["cleanup"], "count")),
            ("cleanup_bytes", field(&s["details"]["cleanup"], "bytes")),
            ("queue_pending", field(&s["details"], "pending")),
            ("failed_24h", field(&s["details"], "failed")),
            ("quarantine_messages", field(&s["details"], "quarantine")),
        ] {
            out.push_str(&format!(
                "# TYPE solidmailer_{name} gauge\nsolidmailer_{name} {n}\n"
            ));
        }
        for (status,count) in sqlx::query_as::<_,(String,i64)>("SELECT status,count(*) FROM mail_events WHERE happened_at>now()-interval '24 hours' GROUP BY status").fetch_all(&self.pool).await?{
            out.push_str(&format!("solidmailer_events_24h{{status=\"{status}\"}} {count}\n"));
        }
        Ok(out)
    }
    pub async fn maintain_database(&self, actor: &User) -> Result<()> {
        self.require_admin(actor).await?;
        let mut tx = self.pool.begin().await?;
        ensure!(
            sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_xact_lock(833742938)")
                .fetch_one(&mut *tx)
                .await?,
            CoreError::Conflict
        );
        sqlx::query("ANALYZE messages,mailbox_messages,queue,mail_events,users,mailboxes")
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE operations SET analyzed_at=now()")
            .execute(&mut *tx)
            .await?;
        directory::audit(&mut tx, actor, "database.analyzed", "").await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn notification_center(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let config:Value=sqlx::query_scalar("SELECT jsonb_build_object('email',email,'provider',provider,'heartbeat',heartbeat,'categories',categories) FROM operations").fetch_one(&self.pool).await?;
        let items: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(n) FROM notifications n ORDER BY id DESC LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(json!({"settings":config,"items":items}))
    }
    pub async fn mark_notifications(&self, actor: &User) -> Result<()> {
        self.require_admin(actor).await?;
        sqlx::query("UPDATE notifications SET seen_at=now() WHERE seen_at IS NULL")
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    pub async fn set_channels(&self, actor: &User, input: Channels) -> Result<()> {
        self.require_admin(actor).await?;
        ensure!(
            matches!(
                input.provider.as_str(),
                "off" | "webhook" | "slack" | "discord" | "ntfy"
            ) && input.categories.len() <= 6
                && input.categories.iter().all(|c| matches!(
                    c.as_str(),
                    "certificates" | "delivery" | "storage" | "services" | "backup" | "updates"
                )),
            invalid("Invalid notification options")
        );
        for value in [&input.endpoint, &input.heartbeat_url] {
            if !value.is_empty() {
                ensure!(value.len() <= 4096, invalid("URL too long"));
                provider(value).await?;
            }
        }
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let (old, heartbeat): (String, bool) =
            sqlx::query_as("SELECT provider,heartbeat FROM operations FOR UPDATE")
                .fetch_one(&mut *tx)
                .await?;
        for (purpose, enabled, same, url) in [
            (
                "webhook",
                input.provider != "off",
                old == input.provider,
                input.endpoint,
            ),
            ("heartbeat", input.heartbeat, heartbeat, input.heartbeat_url),
        ] {
            if !enabled {
                self.save_service_secret(&mut tx, purpose, None).await?;
            } else if !url.is_empty() {
                self.save_service_secret(&mut tx, purpose, Some(&url))
                    .await?;
            } else {
                ensure!(same, invalid("Enter a provider URL"));
            }
        }
        sqlx::query("UPDATE operations SET email=$1,provider=$2,heartbeat=$3,categories=$4,
            heartbeat_at=CASE WHEN $3 THEN heartbeat_at END,heartbeat_ok=CASE WHEN $3 THEN heartbeat_ok END")
            .bind(input.email)
            .bind(input.provider)
            .bind(input.heartbeat)
            .bind(input.categories)
            .execute(&mut *tx)
            .await?;
        directory::audit(&mut tx, actor, "notifications.updated", "").await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn test_delivery(&self, actor: &User, to: &str) -> Result<()> {
        let to = config::transport_email(to).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1)")
                .bind(directory::host(&to))
                .fetch_one(&mut *tx)
                .await?,
            invalid("Choose a mailbox outside this server")
        );
        self.notice(&mut tx,&to,"solidMailer delivery check","An administrator requested this delivery check. Review the message headers to confirm authentication.",false).await?;
        directory::audit(&mut tx, actor, "delivery.test", &to).await?;
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn release_notifications(&self) -> Result<()> {
        let due=sqlx::query("UPDATE operations SET checked_release_at=now() WHERE 'updates'=ANY(categories)
            AND (SELECT configured FROM settings) AND (checked_release_at IS NULL OR checked_release_at<now()-interval '24 hours')")
            .execute(&self.pool).await?.rows_affected()>0;
        if due {
            let latest = crate::update::available(None).await?.manifest;
            if semver::Version::parse(&latest.version)? > semver::Version::parse(crate::VERSION)? {
                self.alert(None,"Update available",&format!("solidMailer {} is available. Review compatibility and release notes in Updates.",latest.version)).await?;
            }
        }
        Ok(())
    }
    pub(crate) async fn notify_providers(&self) -> Result<()> {
        let (channel, heartbeat): (String, bool) =
            sqlx::query_as("SELECT provider,heartbeat FROM operations")
                .fetch_one(&self.pool)
                .await?;
        if heartbeat {
            let url = self.service_secret("heartbeat").await?;
            let ok = async {
                let (client, url) = provider(&url).await?;
                Ok::<_, anyhow::Error>(client.get(url).send().await?.status().is_success())
            }
            .await
            .unwrap_or(false);
            sqlx::query("UPDATE operations SET heartbeat_at=now(),heartbeat_ok=$1")
                .bind(ok)
                .execute(&self.pool)
                .await?;
        }
        sqlx::query("DELETE FROM notifications WHERE created_at<now()-interval '90 days'")
            .execute(&self.pool)
            .await?;
        if channel == "off" {
            return Ok(());
        }
        let Some(row)=sqlx::query("SELECT id,title,body,attempts FROM notifications WHERE external_status='pending' AND next_attempt<=now() ORDER BY id LIMIT 1").fetch_optional(&self.pool).await? else{return Ok(())};
        let title: String = row.get("title");
        let body: String = row.get("body");
        let endpoint = self.service_secret("webhook").await?;
        let ok = async {
            let (client, url) = provider(&endpoint).await?;
            let r = client.post(url);
            let text = format!("solidMailer • {title}\n{body}");
            let r = match channel.as_str() {
                "discord" => r.json(&json!({"content":text})),
                "slack" => r.json(&json!({"text":text})),
                "ntfy" => r.body(text),
                _ => r.json(&json!({"title":title,"message":body})),
            };
            Ok::<_, anyhow::Error>(r.send().await?.status().is_success())
        }
        .await
        .unwrap_or(false);
        let status = if ok {
            "sent"
        } else if row.get::<i16, _>("attempts") >= 4 {
            "failed"
        } else {
            "pending"
        };
        sqlx::query("UPDATE notifications SET attempts=attempts+1,next_attempt=now()+interval '5 minutes',external_status=$2 WHERE id=$1")
           .bind(row.get::<i64,_>("id")).bind(status).execute(&self.pool).await?;
        Ok(())
    }
}
