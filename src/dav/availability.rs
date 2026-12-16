//! Busy intervals contain no event details. Cross-account lookup is opt-in.
use super::{
    content::{self, Component},
    filters::{self, Window},
};
use crate::core::{App, CoreError};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Duration, Utc};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

type Span = (DateTime<Utc>, DateTime<Utc>);
fn occurrences(root: &Component, window: Window, email: &str, busy: &mut Vec<Span>) -> Result<()> {
    let mut exceptions = BTreeSet::new();
    for c in &root.children {
        if let Some(id) = c.property("RECURRENCE-ID") {
            ensure!(!id.parameters.contains_key("RANGE"), filters::Limit);
            exceptions.insert(content::datetime(id)?.0);
        }
    }
    for c in &root.children {
        if c.name != "VEVENT"
            || c.value("STATUS") == Some("CANCELLED")
            || c.value("TRANSP") == Some("TRANSPARENT")
            || c.values("ATTENDEE").any(|p| {
                super::scheduling::address(p).as_deref() == Some(email)
                    && p.parameters
                        .get("PARTSTAT")
                        .is_some_and(|v| v.iter().any(|a| a.eq_ignore_ascii_case("DECLINED")))
            })
        {
            continue;
        }
        let (start, end) = filters::start_end(c)?;
        let start = start.context("Missing DTSTART")?;
        let length = end.unwrap_or(start) - start;
        if length <= Duration::zero() {
            continue;
        }
        let master = c.property("RECURRENCE-ID").is_none();
        let dates = if master && (c.property("RRULE").is_some() || c.property("RDATE").is_some()) {
            filters::recurrences(c, window.end)?
        } else {
            vec![start]
        };
        for time in dates {
            if master && exceptions.contains(&time) {
                continue;
            }
            let end = time
                .checked_add_signed(length)
                .context("Calendar overflow")?;
            if time < window.end && end > window.start {
                ensure!(busy.len() < 65536, filters::Limit);
                busy.push((time.max(window.start), end.min(window.end)));
            }
        }
    }
    Ok(())
}
pub(super) async fn intervals(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    path: Option<&str>,
    email: &str,
    window: Window,
) -> Result<Vec<Span>> {
    ensure!(
        window.end > window.start && window.end - window.start <= Duration::days(366),
        CoreError::Invalid("Select a range of up to one year".into())
    );
    let mut intervals = Vec::new();
    let mut cursor = String::new();
    let mut total = 0usize;
    loop {
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT path,content FROM dav_nodes WHERE owner_id=$1 AND resource_type='VEVENT'
         AND ($2::text IS NULL OR parent_path=$2) AND path>$3 ORDER BY path LIMIT 16",
        )
        .bind(owner)
        .bind(path)
        .bind(&cursor)
        .fetch_all(&mut **tx)
        .await?;
        if rows.is_empty() {
            break;
        }
        for (next, bytes) in rows {
            total += bytes.len();
            ensure!(total <= 32 * 1024 * 1024, filters::Limit);
            occurrences(&content::parse(&bytes)?, window, email, &mut intervals)?;
            cursor = next;
        }
    }
    intervals.sort_unstable();
    let mut merged: Vec<Span> = Vec::new();
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && last.1 >= start
        {
            last.1 = last.1.max(end)
        } else {
            merged.push((start, end))
        }
    }
    Ok(merged)
}
pub(super) fn report(window: Window, spans: Vec<Span>) -> String {
    let stamp = |t: DateTime<Utc>| t.format("%Y%m%dT%H%M%SZ").to_string();
    let mut s = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//solidMailer//Scheduling//EN\r\nBEGIN:VFREEBUSY\r\nUID:{}\r\nDTSTAMP:{}\r\nDTSTART:{}\r\nDTEND:{}\r\n",
        Uuid::new_v4(),
        stamp(Utc::now()),
        stamp(window.start),
        stamp(window.end)
    );
    for (a, b) in spans {
        s.push_str(&format!("FREEBUSY:{}/{}\r\n", stamp(a), stamp(b)));
    }
    s.push_str("END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    s
}
impl App {
    pub async fn availability(
        &self,
        actor: Uuid,
        email: Option<&str>,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
    ) -> Result<serde_json::Value> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let (owner, target, shared): (Uuid, String, bool) = sqlx::query_as(
            "SELECT id,email,share_busy FROM users WHERE active AND
        (CASE WHEN $2::text IS NULL THEN id=$1 ELSE email=lower($2) AND (share_busy OR id=$1) END)",
        )
        .bind(actor)
        .bind(email)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(CoreError::NotFound)?;
        let busy = intervals(&mut tx, owner, None, &target, Window { start, end }).await?;
        tx.commit().await?;
        Ok(serde_json::json!({"busy":busy,"shared":shared}))
    }
}
