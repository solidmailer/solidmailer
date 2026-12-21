//! Independent of the spam score, allow lists and outbound spam review.
mod attachments;
mod clamd;
mod management;
use crate::{
    core::{App, invalid},
    screening::Rejection,
};
use anyhow::Result;
pub(crate) use clamd::{Scanner, version as scanner_version};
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

impl App {
    pub(crate) async fn antivirus_healthy(&self) -> bool {
        clamd::version(&self.config.clamav_socket)
            .await
            .is_ok_and(|v| clamd::age_hours(&v).is_some_and(|age| age < 72))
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
    pub(crate) async fn av_check(
        &self,
        p: &Policy,
        source: Source,
        reference: Option<Uuid>,
        bytes: &[u8],
        file: Option<(&str, &str)>,
    ) -> Result<bool> {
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
                Ok(None) => return Ok(false),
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
            return Ok(true);
        }
        Err(invalid(format!("Antivirus policy: {reason}"))
            .context(Blocked)
            .context(Rejection("550 5.7.1 Blocked by antivirus policy\r\n")))
    }
}
