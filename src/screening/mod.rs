//! Incoming SMTP checks operate on the original wire image. Only the local
//! verdict controls routing. Never use a sender's X-Spam or Authentication-Results.
mod checks;
pub(crate) mod learning;
pub(crate) mod policies;
mod quarantine;
use crate::{
    config,
    core::{App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
    traffic::Event,
};
use anyhow::{Result, ensure};
pub(crate) use checks::{Clients, Connection, Decision, Rejection};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub dmarc: String,
    pub reject_spf: bool,
    pub reject_dkim: bool,
    pub rspamd: bool,
    #[serde(default)]
    pub disabled_groups: Vec<String>,
    #[serde(default)]
    pub trusted_ips: Vec<String>,
    #[serde(default)]
    pub denied_ips: Vec<String>,
    #[serde(default)]
    pub lock_scores: bool,
    pub rspamd_port: i32,
    #[serde(default)]
    pub antivirus: bool,
    pub defer_on_error: bool,
    pub junk_score: f32,
    pub hold_score: f32,
    pub reject_score: f32,
    pub retention_days: i32,
    pub allow_list: Vec<String>,
    pub block_list: Vec<String>,
}

#[derive(Default, Serialize, Deserialize, sqlx::FromRow)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub allow_list: Vec<String>,
    pub block_list: Vec<String>,
    pub junk_score: Option<f32>,
}
fn normalize(allow: &mut Vec<String>, block: &mut Vec<String>) -> Result<()> {
    for values in [&mut *allow, &mut *block] {
        ensure!(
            values.len() <= 500,
            invalid("Use at most 500 entries per list")
        );
        for value in values.iter_mut() {
            *value = if value.contains('@') {
                config::email(value)
            } else {
                config::domain(value)
            }
            .map_err(invalid)?;
        }
        values.sort();
        values.dedup();
    }
    ensure!(
        !allow.iter().any(|a| block.contains(a)),
        invalid("Remove duplicate entries across lists")
    );
    Ok(())
}
fn listed(list: &[String], sender: &str) -> bool {
    list.iter().any(|item| {
        item.eq_ignore_ascii_case(sender) || item.eq_ignore_ascii_case(directory::host(sender))
    })
}
impl App {
    pub(crate) async fn screening_policy(&self) -> Result<Settings> {
        Ok(sqlx::query_as("SELECT * FROM screening WHERE singleton")
            .fetch_one(&self.pool)
            .await?)
    }
    pub async fn spam_settings(&self, actor: &User) -> Result<Settings> {
        self.require_admin(actor).await?;
        self.screening_policy().await
    }
    pub async fn set_spam_settings(&self, actor: &User, mut s: Settings) -> Result<()> {
        ensure!(
            matches!(s.dmarc.as_str(), "enforce" | "monitor")
                && (1024..=65535).contains(&s.rspamd_port)
                && (1..=90).contains(&s.retention_days)
                && s.junk_score > 0.
                && s.junk_score <= s.hold_score
                && s.hold_score <= s.reject_score
                && s.reject_score <= 1000.,
            invalid("Check thresholds, port and retention")
        );
        ensure!(
            s.disabled_groups.len() <= 4
                && s.disabled_groups
                    .iter()
                    .all(|g| matches!(g.as_str(), "bayes" | "fuzzy" | "rbl" | "surbl")),
            invalid("Invalid Rspamd group")
        );
        for ips in [&mut s.trusted_ips, &mut s.denied_ips] {
            ensure!(
                ips.len() <= 500,
                invalid("Use at most 500 IP addresses per list")
            );
            for ip in ips.iter_mut() {
                *ip = ip
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| invalid("Enter one IP address per line"))?
                    .to_string();
            }
            ips.sort();
            ips.dedup()
        }
        ensure!(
            !s.trusted_ips.iter().any(|i| s.denied_ips.contains(i)),
            invalid("Conflicting IP entries")
        );
        normalize(&mut s.allow_list, &mut s.block_list)?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        sqlx::query("UPDATE screening SET dmarc=$1,reject_spf=$2,reject_dkim=$3,rspamd=$4,rspamd_port=$5,
        defer_on_error=$6,junk_score=$7,hold_score=$8,reject_score=$9,retention_days=$10,allow_list=$11,block_list=$12,disabled_groups=$13,trusted_ips=$14,denied_ips=$15,lock_scores=$16")
        .bind(s.dmarc).bind(s.reject_spf).bind(s.reject_dkim).bind(s.rspamd).bind(s.rspamd_port)
        .bind(s.defer_on_error).bind(s.junk_score).bind(s.hold_score).bind(s.reject_score)
        .bind(s.retention_days).bind(s.allow_list).bind(s.block_list).bind(s.disabled_groups).bind(s.trusted_ips).bind(s.denied_ips).bind(s.lock_scores).execute(&mut *tx).await?;
        directory::audit(&mut tx, actor, "spam.updated", "").await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn spam_preferences(&self, actor: &User) -> Result<Preferences> {
        Ok(
            sqlx::query_as("SELECT * FROM spam_preferences WHERE owner_id=$1")
                .bind(actor.id)
                .fetch_optional(&self.pool)
                .await?
                .unwrap_or_default(),
        )
    }
    pub async fn set_spam_preferences(&self, actor: &User, mut p: Preferences) -> Result<()> {
        normalize(&mut p.allow_list, &mut p.block_list)?;
        ensure!(
            p.junk_score.is_none_or(|n| (1.0..=1000.0).contains(&n)),
            invalid("Choose a score between 1 and 1000")
        );
        sqlx::query("INSERT INTO spam_preferences(owner_id,allow_list,block_list,junk_score) VALUES($1,$2,$3,$4)
        ON CONFLICT(owner_id) DO UPDATE SET allow_list=$2,block_list=$3,junk_score=$4")
        .bind(actor.id).bind(p.allow_list).bind(p.block_list).bind(p.junk_score).execute(&self.pool).await?;
        Ok(())
    }

    /// Report from a message owned by this user. Keep feedback local to this
    /// mailbox so an individual user cannot train a server-wide classifier.
    pub async fn report_spam(&self, actor: &User, id: Uuid, spam: bool) -> Result<()> {
        let msg = self.message(actor.id, id).await?;
        let from = config::email(&msg.from_address).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        crate::core::lock_owner(&mut tx, actor.id).await?;
        learning::train(&mut tx, actor.id, id, spam).await?;
        Event {
            trace: Uuid::new_v4(),
            message_id: &msg.message_id,
            from: &from,
            recipients: std::slice::from_ref(&actor.email),
            outgoing: false,
            status: if spam { "reported" } else { "released" },
            detail: if spam {
                "Reported spam"
            } else {
                "Marked as legitimate"
            },
        }
        .record(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn spam_reports(&self, actor: &User) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_scalar(
            "SELECT jsonb_build_object('sender',sender,'spam',count(*) FILTER(WHERE spam),
          'legitimate',count(*) FILTER(WHERE NOT spam),'latest',max(created_at)) FROM spam_reports
          GROUP BY sender ORDER BY max(created_at) DESC LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await?)
    }
    pub(crate) async fn trim_spam(&self) -> Result<()> {
        sqlx::query("DELETE FROM antivirus_events WHERE created_at<now()-interval '30 days' OR created_at< (SELECT created_at FROM antivirus_events ORDER BY created_at DESC OFFSET 9999 LIMIT 1)").execute(&self.pool).await?;
        sqlx::query("DELETE FROM quarantine USING screening WHERE created_at<now()-retention_days*interval '1 day'").execute(&self.pool).await?;
        sqlx::query("DELETE FROM spam_reports WHERE created_at<now()-interval '90 days'")
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
pub(crate) async fn filing(
    tx: &mut Tx<'_>,
    id: Uuid,
    msg: &crate::mail::Metadata,
    decision: &Decision,
) -> Result<(bool, &'static str)> {
    let p: Preferences = sqlx::query_as("SELECT * FROM spam_preferences WHERE owner_id=$1")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or_default();
    if listed(&p.block_list, &msg.from) {
        return Ok((true, "Personal block list"));
    }
    if decision.junk {
        return Ok((true, "Rspamd junk verdict"));
    }
    if decision.locked && !decision.allowed && decision.score >= decision.threshold {
        return Ok((true, "Required spam threshold"));
    }
    if decision.aligned && listed(&p.allow_list, &msg.from) {
        return Ok((false, "Authenticated personal allow list"));
    }
    if let Some(reason) = learning::personal(tx, id, msg, decision).await? {
        return Ok(reason);
    }
    if decision.allowed {
        return Ok((false, "Authenticated server allow list"));
    }
    if decision.score
        >= p.junk_score.map_or(decision.threshold, |n| {
            if decision.locked {
                n.min(decision.threshold)
            } else {
                n
            }
        })
    {
        return Ok((true, "Spam score reached the mailbox threshold"));
    }
    Ok((false, "Below the spam threshold"))
}
