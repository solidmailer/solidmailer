//! Server notices are independent of mailbox credentials. Reset codes are
//! delivered only to verified, external addresses and never replace TOTP.
use crate::{
    auth,
    core::{App, CoreError, invalid},
    delivery_store, directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use sqlx::{Postgres, Transaction};
use std::net::IpAddr;
use uuid::Uuid;
type Tx<'a> = Transaction<'a, Postgres>;

impl App {
    pub(crate) async fn notice(
        &self,
        tx: &mut Tx<'_>,
        to: &str,
        subject: &str,
        body: &str,
        security: bool,
    ) -> Result<Vec<(Uuid, i64)>> {
        let (hostname, domain, zone): (String, String, String) =
            sqlx::query_as("SELECT hostname,primary_domain,timezone FROM settings WHERE singleton")
                .fetch_one(&mut **tx)
                .await?;
        let when = chrono::Utc::now().with_timezone(&zone.parse::<chrono_tz::Tz>()?);
        let text = format!(
            "{body}\n\nsolidMailer on {hostname}\n{}",
            when.format("%Y-%m-%d %H:%M %Z")
        );
        let sender = format!(
            "postmaster@{}",
            if domain.is_empty() {
                &hostname
            } else {
                &domain
            }
        );
        let raw = if domain.is_empty() {
            crate::mail::canonicalize(
                mail_builder::MessageBuilder::new()
                    .from(sender.as_str())
                    .to(to)
                    .subject(subject)
                    .header(
                        "Auto-Submitted",
                        mail_builder::headers::raw::Raw::new("auto-generated"),
                    )
                    .text_body(text)
                    .write_to_vec()?,
            )?
        } else {
            self.automatic_message(tx, &sender, to, subject, &text, false)
                .await?
        };
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1)")
            .bind(directory::host(to))
            .fetch_one(&mut **tx)
            .await?
        {
            ensure!(!security, invalid("Use an external recovery address"));
            let plan = delivery_store::resolve(tx, &[to.to_owned()], false, &sender).await?;
            delivery_store::lock(tx, &[&plan], None).await?;
            let metadata = crate::mail::metadata(&raw)?;
            return Ok(delivery_store::persist(
                self, tx, &plan, &sender, &raw, &metadata, None, false, None,
            )
            .await?
            .notices);
        }
        sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
            .execute(&mut **tx)
            .await?;
        let (pending,recent):(i64,i64)=sqlx::query_as("SELECT (SELECT active FROM spool_total),count(*) FROM queue WHERE automation='server' AND created_at>now()-interval '1 hour'").fetch_one(&mut **tx).await?;
        ensure!(pending < 100000 && recent < 100, CoreError::RateLimited);
        let blob = self.write_blob(tx, &raw).await?;
        sqlx::query("INSERT INTO queue(id,blob_id,envelope_from,recipient,automation) VALUES($1,$2,'',$3,'server')").bind(Uuid::new_v4()).bind(blob).bind(to).execute(&mut **tx).await?;
        Ok(vec![])
    }

    async fn send_code(&self, tx: &mut Tx<'_>, id: Uuid, email: &str, purpose: &str) -> Result<()> {
        let code = auth::token()[..32].to_string();
        let sent=sqlx::query("INSERT INTO console_recovery(administrator,purpose,code_hash,expires_at) VALUES($1,$2,$3,now()+interval '15 minutes')
            ON CONFLICT(administrator) DO UPDATE SET code_hash=$3,purpose=$2,expires_at=excluded.expires_at,sent_at=now() WHERE console_recovery.sent_at<now()-interval '1 minute'")
            .bind(id).bind(purpose).bind(auth::digest(&code)).execute(&mut **tx).await?.rows_affected();
        ensure!(sent == 1, CoreError::RateLimited);
        let title = if purpose == "verify" {
            "Verify your solidMailer recovery address"
        } else {
            "Reset your solidMailer administrator password"
        };
        self.notice(tx,email,title,&format!("{title}\n\n{code}\n\nEnter this code in the administration panel within 15 minutes. If you did not request it, ignore this message."),true).await?;
        Ok(())
    }
    pub async fn verify_recovery(&self, actor: &User, code: &str, peer: IpAddr) -> Result<()> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let email:String=sqlx::query_scalar("SELECT recovery_email FROM server_admins WHERE id=$1 AND NOT recovery_verified AND recovery_email<>''").bind(actor.id).fetch_optional(&mut *tx).await?.ok_or_else(||invalid("Save a new external recovery address first"))?;
        if code.is_empty() {
            self.send_code(&mut tx, actor.id, &email, "verify").await?;
        } else {
            let result=sqlx::query("DELETE FROM console_recovery WHERE administrator=$1 AND purpose='verify' AND code_hash=$2 AND expires_at>now()").bind(actor.id).bind(auth::digest(code.trim())).execute(&mut *tx).await?;
            if result.rows_affected() != 1 {
                self.auth_rate.failed(peer);
                return Err(invalid("Invalid or expired verification code"));
            }
            sqlx::query("UPDATE server_admins SET recovery_verified=true WHERE id=$1")
                .bind(actor.id)
                .execute(&mut *tx)
                .await?;
            directory::audit(
                &mut tx,
                actor,
                "administrator.recovery_verified",
                &actor.email,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn request_reset(&self, login: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        let row:Option<(Uuid,String)>=sqlx::query_as("SELECT id,recovery_email FROM server_admins WHERE username=$1 AND active AND recovery_verified AND recovery_email<>''").bind(login.trim().to_ascii_lowercase()).fetch_optional(&mut *tx).await?;
        if let Some((id, email)) = row {
            self.send_code(&mut tx, id, &email, "reset").await?;
        }
        tx.commit().await?;
        Ok(())
    }
    pub async fn reset_console_password(
        &self,
        login: &str,
        code: &str,
        password: String,
        peer: IpAddr,
    ) -> Result<()> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let name = login.trim().to_ascii_lowercase();
        let digest = auth::digest(code.trim());
        let Some(id)=sqlx::query_scalar::<_,Uuid>("SELECT a.id FROM server_admins a JOIN console_recovery r ON r.administrator=a.id WHERE a.username=$1 AND a.active AND a.recovery_verified AND r.code_hash=$2 AND r.purpose='reset' AND r.expires_at>now()").bind(&name).bind(&digest).fetch_optional(&self.pool).await? else{
            self.auth_rate.failed(peer);
            return Err(invalid("Invalid or expired recovery code"))
        };
        let hash = auth::hash_password(password).await.map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        ensure!(sqlx::query("UPDATE server_admins SET password_hash=$2 WHERE id=$1 AND active AND recovery_verified AND EXISTS(SELECT 1 FROM console_recovery WHERE administrator=$1 AND code_hash=$3 AND purpose='reset' AND expires_at>now())")
            .bind(id).bind(hash).bind(digest).execute(&mut *tx).await?.rows_affected()==1,invalid("Invalid or expired recovery code"));
        sqlx::query(
            "INSERT INTO audit_log(actor_id,action) VALUES($1,'administrator.password_reset')",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn alert(
        &self,
        actor: Option<&User>,
        category: &str,
        body: &str,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        if let Some(user) = actor {
            lock_admin(&mut tx, user).await?;
        }
        let address: String =
            sqlx::query_scalar("SELECT notification_email FROM settings WHERE singleton FOR SHARE")
                .fetch_one(&mut *tx)
                .await?;
        let event = match category {
            "Certificate error" => "certificates",
            "Storage warning" => "storage",
            title
                if title.starts_with("Sending paused for ")
                    || title.starts_with("Diagnostic warning") =>
            {
                "delivery"
            }
            "Delivery failures" | "Queue delayed" | "Queue stalled" => "delivery",
            "Backup error" | "Offsite backup warning" => "backup",
            "Update available"
            | "Component updates"
            | "Component support"
            | "Component maintenance" => "updates",
            _ => "services",
        };
        let (email, external, enabled): (bool, bool, bool) =
            sqlx::query_as("SELECT email,provider<>'off',$1=ANY(categories) FROM operations")
                .bind(event)
                .fetch_one(&mut *tx)
                .await?;
        if actor.is_none() && !enabled {
            return Ok(());
        }
        let interval = if actor.is_some() { 60 } else { 86400 };
        if sqlx::query("INSERT INTO server_alerts(category,sent_at) VALUES($1,now()) ON CONFLICT(category) DO UPDATE SET sent_at=now() WHERE server_alerts.sent_at<now()-make_interval(secs=>$2)").bind(category).bind(f64::from(interval)).execute(&mut *tx).await?.rows_affected()==0 {
            ensure!(actor.is_none(),CoreError::RateLimited);
            return Ok(())
        }
        sqlx::query(
            "INSERT INTO notifications(category,title,body,external_status) VALUES($1,$2,$3,$4)",
        )
        .bind(event)
        .bind(category)
        .bind(body)
        .bind(if external { "pending" } else { "off" })
        .execute(&mut *tx)
        .await?;
        let notices = if email && !address.is_empty() {
            self.notice(
                &mut tx,
                &address,
                &format!("solidMailer • {category}"),
                body,
                false,
            )
            .await?
        } else {
            vec![]
        };
        tx.commit().await?;
        for (id, seq) in notices {
            self.notify(id, seq, "Email");
        }
        Ok(())
    }
    pub async fn test_alert(&self, actor: &User) -> Result<()> {
        self.alert(
            Some(actor),
            "Test notification",
            "Your server can send notifications to this address.",
        )
        .await
    }
    pub async fn server_alerts(&self) -> Result<()> {
        let settings = self.settings().await?;
        if !settings.configured {
            return Ok(());
        }
        if settings.tls_status == "error" || sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM host_certificates WHERE status='error' OR expires_at<now()+interval '10 days')").fetch_one(&self.pool).await? {
            self.alert(None,"Certificate error","Automatic certificate issuance failed. Review the TLS status in the administration panel.").await?;
        }
        if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM antivirus_events WHERE created_at>now()-interval '1 hour' AND outcome IN ('blocked','flagged','held'))").fetch_one(&self.pool).await? {
            self.alert(None,"Antivirus detection","An item triggered antivirus policy. Review Security → Antivirus in the administration panel.").await?;
        }
        let probe: bool=sqlx::query_scalar("SELECT ('services'=ANY(categories)) AND (rspamd OR antivirus OR (SELECT outbound OR internal OR webdav FROM antivirus_policy) OR heartbeat) FROM operations,screening")
            .fetch_one(&self.pool).await?;
        if probe {
            let status = self.sample().await?;
            if status["rspamd"] == false
                || status["clamav"] == false
                || status["details"]["heartbeat_ok"] == false
            {
                self.alert(
                    None,
                    "Service unavailable",
                    "A scanner or heartbeat check failed. Review Monitoring.",
                )
                .await?;
            }
        }
        let (delayed, stalled):(bool,bool)=sqlx::query_as("SELECT
          EXISTS(SELECT FROM queue WHERE status IN ('pending','local') AND NOT recovery_hold AND created_at<now()-interval '1 hour'),
          EXISTS(SELECT FROM queue WHERE status IN ('pending','local') AND NOT recovery_hold AND next_attempt<now()-interval '10 minutes' AND (lease_until IS NULL OR lease_until<now()))
          AND NOT EXISTS(SELECT FROM delivery_turns WHERE started_at>now()-interval '10 minutes')").fetch_one(&self.pool).await?;
        if stalled {
            self.alert(None,"Queue stalled","Mail is overdue and no outbound job has started in ten minutes. Check the delivery service.").await?;
        } else if delayed {
            self.alert(
                None,
                "Queue delayed",
                "Outgoing mail has been waiting over an hour. Review the delivery queue.",
            )
            .await?;
        }
        let backup = self.backup_health().await?;
        if backup["offsite"] != "verified" {
            self.alert(None,"Offsite backup warning","No recent verified offsite backup. Review Backups and store a recovery key separately.").await?;
        }
        let policy = self.traffic_policy().await?;
        let low_disk = crate::volumes::status(&self.config, policy.storage_warning_percent)
            .iter()
            .any(|v| v.warning);
        let high_quota: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM account_storage WHERE used_bytes>=quota_bytes*0.9)",
        )
        .fetch_one(&self.pool)
        .await?;
        if low_disk || high_quota {
            let text = match (low_disk, high_quota) {
                (true, true) => {
                    "A storage volume needs attention and a mailbox has reached 90% usage."
                }
                (true, false) => {
                    "A storage volume has reached its warning threshold or is unavailable."
                }
                _ => "At least one mailbox has reached 90% of its storage quota.",
            };
            self.alert(None, "Storage warning", text).await?;
        }
        if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM queue WHERE status='failed' AND completed_at>now()-interval '1 hour' AND automation IS DISTINCT FROM 'server')").fetch_one(&self.pool).await?{
            self.alert(None,"Delivery failures","One or more messages failed in the last hour. Review the delivery queue in the administration panel.").await?;
        }
        Ok(())
    }
}
