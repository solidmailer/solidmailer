//! Independent of the spam score, allow lists and outbound spam review.
pub(crate) mod attachments;
mod clamd;
mod management;
use crate::{
    core::{App, invalid},
    screening::Rejection,
};
use anyhow::Result;
pub(crate) use clamd::{Scanner, probe as scanner_probe};
pub use management::Action;
use serde::{Deserialize, Serialize};
use sqlx::PgExecutor;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub inbound: bool,
    pub outbound: bool,
    pub internal: bool,
    pub webdav: bool,
    pub quarantine: bool,
    pub max_mib: i32,
    pub encrypted: bool,
    pub dangerous: bool,
    pub mismatch: bool,
    pub macros: bool,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
    #[serde(default)]
    pub active_pdf: bool,
    #[serde(default = "seconds")]
    pub scan_seconds: i32,
    #[serde(default = "concurrency")]
    pub concurrency: i32,
    #[serde(default = "age")]
    pub warn_hours: i32,
}
fn seconds() -> i32 {
    25
}
fn concurrency() -> i32 {
    3
}
fn age() -> i32 {
    72
}
pub(crate) fn validate_types(ext: &[String], mime: &[String]) -> Result<()> {
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 96
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".+-_".contains(&c))
    };
    anyhow::ensure!(
        ext.len() <= 100
            && mime.len() <= 100
            && ext.iter().all(|s| valid(s) && !s.contains('.'))
            && mime
                .iter()
                .all(|s| s.split_once('/').is_some_and(|(a, b)| valid(a) && valid(b))),
        invalid("Use lowercase extensions and MIME types, up to 100 each")
    );
    Ok(())
}

pub(crate) async fn policy(db: impl PgExecutor<'_>) -> Result<Policy> {
    Ok(sqlx::query_as(
        "SELECT antivirus AS inbound,p.* FROM screening CROSS JOIN antivirus_policy p",
    )
    .fetch_one(db)
    .await?)
}

#[derive(Debug, thiserror::Error)]
#[error("Antivirus temporarily unavailable")]
pub(crate) struct Unavailable;

#[derive(Debug, thiserror::Error)]
#[error("Blocked by antivirus policy")]
pub(crate) struct Blocked;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Inbound,
    Outbound,
    Internal,
    Webdav,
    Review,
    Rescan,
}
impl Source {
    fn name(self) -> &'static str {
        match self {
            Self::Inbound => "inbound",
            Self::Outbound => "outbound",
            Self::Internal => "internal",
            Self::Webdav => "webdav",
            Self::Review => "review",
            Self::Rescan => "rescan",
        }
    }
}

pub(crate) fn applies(p: &Policy, reason: &str) -> bool {
    match reason {
        "Encrypted attachment" => p.encrypted,
        "Office macros" => p.macros,
        _ => true,
    }
}

impl App {
    pub(crate) async fn antivirus_healthy(&self, hours: i64) -> bool {
        match clamd::probe(&self.config.clamav_socket).await {
            Ok(Some(v)) => clamd::age_hours(&v).is_some_and(|age| age < hours),
            Ok(None) => true,
            Err(_) => false,
        }
    }
    // A denied submission rolls its delivery transaction back. Keep the event
    // independent and bounded, including with a one-connection database pool.
    fn antivirus_event(
        &self,
        source: Source,
        reference: Option<Uuid>,
        outcome: &'static str,
        reason: &'static str,
    ) {
        let Ok(permit) = self.antivirus.events.clone().try_acquire_owned() else {
            return;
        };
        let db = self.pool.clone();
        tokio::spawn(async move {
            let _guard = permit;
            if sqlx::query(
                "INSERT INTO antivirus_events(source,outcome,reason,reference) VALUES($1,$2,$3,$4)",
            )
            .bind(source.name())
            .bind(outcome)
            .bind(reason)
            .bind(reference)
            .execute(&db)
            .await
            .is_err()
            {
                tracing::warn!("Could not record antivirus event");
            }
        });
    }

    /// True means retain in inbound quarantine or flag during a report-only rescan.
    /// No other path may accept a detection.
    pub(crate) async fn simulate_av(
        &self,
        p: &Policy,
        bytes: &[u8],
        name: &str,
        mime: &str,
    ) -> Result<Option<&'static str>> {
        let local = if name.is_empty() {
            attachments::mail(bytes, p)
        } else {
            attachments::file(name, mime, bytes, p)
        };
        if local.is_some() {
            return Ok(local);
        }
        self.antivirus
            .inspect(&self.config.clamav_socket, bytes, p)
            .await
            .map(|r| r.filter(|v| applies(p, v)))
            .map_err(|_| invalid("ClamAV unavailable"))
    }
    pub(crate) async fn av_check(
        &self,
        p: &Policy,
        source: Source,
        reference: Option<Uuid>,
        bytes: &[u8],
        file: Option<(&str, &str)>,
    ) -> Result<bool> {
        Ok(self.av_inspect(p, source, reference, bytes, file).await?.0)
    }
    // Preserve optional ClamAV heuristics for stricter recipient rules without rescanning.
    pub(crate) async fn av_inspect(
        &self,
        p: &Policy,
        source: Source,
        reference: Option<Uuid>,
        bytes: &[u8],
        file: Option<(&str, &str)>,
    ) -> Result<(bool, Option<&'static str>)> {
        let local = if bytes.len() > p.max_mib as usize * 1024 * 1024 {
            Some("Scan size limit")
        } else if let Some((name, mime)) = file {
            attachments::file(name, mime, bytes, p)
        } else {
            attachments::mail(bytes, p)
        };
        let reason = match local {
            Some(reason) => reason,
            None => match self
                .antivirus
                .inspect(&self.config.clamav_socket, bytes, p)
                .await
            {
                Ok(None) => return Ok((false, None)),
                Ok(Some(reason)) if !applies(p, reason) => return Ok((false, Some(reason))),
                Ok(Some(reason)) => reason,
                Err(_) => {
                    self.antivirus_event(source, reference, "deferred", "Scanner unavailable");
                    return Err(anyhow::Error::new(Unavailable).context(Rejection(
                        "451 4.7.1 Antivirus unavailable, try again later\r\n",
                    )));
                }
            },
        };
        let hold = source == Source::Inbound && p.quarantine;
        let outcome = if hold {
            "held"
        } else if source == Source::Rescan {
            "flagged"
        } else {
            "blocked"
        };
        self.antivirus_event(source, reference, outcome, reason);
        if hold || source == Source::Rescan {
            return Ok((true, None));
        }
        Err(invalid(format!("Antivirus policy: {reason}"))
            .context(Blocked)
            .context(Rejection("550 5.7.1 Blocked by antivirus policy\r\n")))
    }
}

// Apply a user's file restrictions to authenticated writes, too. The global
// direction switches and hard resource limits are always retained.
pub(crate) async fn scoped(db: impl PgExecutor<'_>, owner: Option<Uuid>) -> Result<Policy> {
    use sqlx::Row;
    let row=sqlx::query("SELECT antivirus AS inbound,p.*, ARRAY(SELECT r.rules FROM protection_rules r JOIN users u ON u.id=$1 WHERE r.domain=u.domain OR r.owner_id=u.id) AS extra FROM screening CROSS JOIN antivirus_policy p").bind(owner).fetch_one(db).await?;
    let mut policy = <Policy as sqlx::FromRow<sqlx::postgres::PgRow>>::from_row(&row)?;
    for v in row.try_get::<Vec<serde_json::Value>, _>("extra")? {
        serde_json::from_value::<crate::screening::policies::Rule>(v)?.extend_av(&mut policy)
    }
    Ok(policy)
}
