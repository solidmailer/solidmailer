use super::{App, Policy, Source, clamd, invalid, policy};
use crate::{management::lock_admin, model::User};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Test,
    Update,
    Rescan,
    Stop,
}

impl App {
    pub async fn antivirus_status(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let p = policy(&self.pool).await?;
        let probe = clamd::probe(&self.config.clamav_socket).await;
        let version_hidden = matches!(probe, Ok(None));
        let version = probe.ok().flatten();
        let age = version.as_deref().and_then(clamd::age_hours);
        let stats:Value=sqlx::query_scalar("SELECT jsonb_build_object('blocked',count(*) FILTER(WHERE outcome='blocked'),'held',count(*) FILTER(WHERE outcome='held'),'deferred',count(*) FILTER(WHERE outcome='deferred'),'flagged',count(*) FILTER(WHERE outcome='flagged')) FROM antivirus_events WHERE created_at>now()-interval '24 hours'").fetch_one(&self.pool).await?;
        let events: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(e)||jsonb_build_object('recipients',ARRAY(SELECT DISTINCT recipient FROM mail_events m WHERE m.trace_id=e.reference LIMIT 100)) FROM antivirus_events e ORDER BY created_at DESC LIMIT 50",
        )
        .fetch_all(&self.pool)
        .await?;
        let job:Value=sqlx::query_scalar("SELECT jsonb_build_object('started',started,'finished',finished,'scanned',scanned,'findings',findings,'error',last_error,'update_requested',update_requested) FROM antivirus_policy").fetch_one(&self.pool).await?;
        Ok(
            json!({"policy":p,"version":version,"version_hidden":version_hidden,"age_hours":age,"stats":stats,"events":events,"job":job,
            "scans":self.antivirus.calls.load(Ordering::Relaxed),"cached":self.antivirus.hits.load(Ordering::Relaxed),
            "updates":self.av_updates_managed()}),
        )
    }

    fn av_updates_managed(&self) -> bool {
        std::path::Path::new("/etc/solidmailer/clamav-managed").is_file()
            && self.config.data_dir == std::path::Path::new("/var/lib/solidmailer")
    }

    pub async fn set_antivirus(&self, actor: &User, p: Policy) -> Result<()> {
        super::validate_types(&p.extensions, &p.mime_types)?;
        ensure!(
            (5..=90).contains(&p.scan_seconds)
                && (1..=6).contains(&p.concurrency)
                && (12..=168).contains(&p.warn_hours),
            invalid("Check timeout, concurrency and signature age")
        );
        ensure!(
            (1..=100).contains(&p.max_mib),
            invalid("Choose a scan limit from 1 to 100 MiB")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        sqlx::query("UPDATE screening SET antivirus=$1")
            .bind(p.inbound)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE antivirus_policy SET outbound=$1,internal=$2,webdav=$3,quarantine=$4,max_mib=$5,encrypted=$6,dangerous=$7,mismatch=$8,macros=$9,extensions=$10,mime_types=$11,active_pdf=$12,scan_seconds=$13,concurrency=$14,warn_hours=$15")
            .bind(p.outbound).bind(p.internal).bind(p.webdav).bind(p.quarantine).bind(p.max_mib).bind(p.encrypted).bind(p.dangerous).bind(p.mismatch).bind(p.macros).bind(p.extensions).bind(p.mime_types).bind(p.active_pdf).bind(p.scan_seconds).bind(p.concurrency).bind(p.warn_hours)
            .execute(&mut *tx).await?;
        crate::directory::audit(&mut tx, actor, "antivirus.policy", "server").await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn antivirus_action(&self, actor: &User, action: Action) -> Result<()> {
        self.require_admin(actor).await?;
        if matches!(action, Action::Test) {
            clamd::self_test(&self.config.clamav_socket)
                .await
                .map_err(|_| {
                    invalid(
                        "ClamAV test failed. Check the local socket, permissions and signatures.",
                    )
                })?;
        }
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let audit = match action {
            Action::Test => "antivirus.test",
            Action::Update => {
                ensure!(
                    self.av_updates_managed(),
                    invalid("Run FreshClam on the scanner host")
                );
                let n=sqlx::query("UPDATE antivirus_policy SET update_requested=now() WHERE update_requested IS NULL OR update_requested<now()-interval '15 minutes'").execute(&mut *tx).await?;
                ensure!(
                    n.rows_affected() == 1,
                    invalid("A signature check was requested recently")
                );
                let path = self.config.data_dir.join(".freshclam-request");
                tokio::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .await
                    .map_err(|_| {
                        invalid("A signature check is already pending or cannot be requested")
                    })?;
                "antivirus.update"
            }
            Action::Rescan => {
                let n=sqlx::query("UPDATE antivirus_policy SET started=clock_timestamp(),finished=NULL,last_blob=NULL,scanned=0,findings=0,last_error=NULL WHERE started IS NULL OR finished IS NOT NULL")
                    .execute(&mut *tx).await?;
                ensure!(
                    n.rows_affected() == 1,
                    invalid("A rescan is already running")
                );
                "antivirus.rescan"
            }
            Action::Stop => {
                sqlx::query("UPDATE antivirus_policy SET finished=now(),last_error='Stopped' WHERE started IS NOT NULL AND finished IS NULL").execute(&mut *tx).await?;
                "antivirus.stop"
            }
        };
        crate::directory::audit(&mut tx, actor, audit, "server").await?;
        tx.commit().await?;
        Ok(())
    }

    // One unique stored payload per pass, no movement, deletion or redelivery.
    // The generation check makes a concurrent stop/restart safe.
    async fn rescan_next(&self) -> Result<bool> {
        let job:Option<(chrono::DateTime<chrono::Utc>,Option<Uuid>)>=sqlx::query_as("SELECT started,last_blob FROM antivirus_policy WHERE started IS NOT NULL AND finished IS NULL").fetch_optional(&self.pool).await?;
        let Some((started, cursor)) = job else {
            return Ok(false);
        };
        let p = policy(&self.pool).await?;
        let _slot = self.transfer_slots.acquire().await?;
        let row:Option<(Uuid,Vec<u8>)>=sqlx::query_as("SELECT b.id,b.raw FROM blobs b WHERE b.id>$1 AND b.created_at<=$2 AND EXISTS(SELECT FROM messages m WHERE m.blob_id=b.id) ORDER BY b.id LIMIT 1")
            .bind(cursor.unwrap_or_default()).bind(started).fetch_optional(&self.pool).await?;
        let Some((id, raw)) = row else {
            sqlx::query("UPDATE antivirus_policy SET finished=now(),last_error=NULL WHERE started=$1 AND finished IS NULL").bind(started).execute(&self.pool).await?;
            return Ok(false);
        };
        let outcome = self
            .av_check(&p, Source::Rescan, Some(id), &raw, None)
            .await;
        if let Ok(flagged) = outcome {
            sqlx::query("UPDATE antivirus_policy SET last_blob=$1,scanned=scanned+1,findings=findings+$2,last_error=NULL WHERE started=$3 AND finished IS NULL AND last_blob IS NOT DISTINCT FROM $4")
                .bind(id).bind(i64::from(flagged)).bind(started).bind(cursor).execute(&self.pool).await?;
            Ok(true)
        } else {
            sqlx::query("UPDATE antivirus_policy SET last_error='Scanner unavailable, retrying' WHERE started=$1 AND finished IS NULL").bind(started).execute(&self.pool).await?;
            Ok(false)
        }
    }

    pub(crate) async fn rescan_worker(self: Arc<Self>) {
        loop {
            let delay = match self.rescan_next().await {
                Ok(true) => Duration::from_millis(300),
                Ok(false) => Duration::from_secs(10),
                Err(_) => {
                    tracing::warn!("Stored message rescan deferred");
                    Duration::from_secs(60)
                }
            };
            tokio::time::sleep(delay).await;
        }
    }
}
