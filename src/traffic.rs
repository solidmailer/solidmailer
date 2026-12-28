//! Server-wide delivery controls and privacy-limited, recipient-level tracking.
//! Time buckets use UTC so server timezone changes cannot reset an allowance.
use crate::{
    config,
    core::{App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub retry_minutes: i32,
    pub max_retry_minutes: i32,
    pub expire_hours: i32,
    #[serde(default = "recovery_days")]
    pub recovery_days: i32,
    pub tracking_days: i32,
    pub reserve_mib: i32,
    #[serde(default = "warning_percent")]
    pub storage_warning_percent: i32,
}

fn recovery_days() -> i32 {
    14
}
fn warning_percent() -> i32 {
    90
}
impl Policy {
    fn validate(&self) -> Result<()> {
        ensure!(
            (1..=1440).contains(&self.retry_minutes)
                && (self.retry_minutes..=1440).contains(&self.max_retry_minutes)
                && (1..=720).contains(&self.expire_hours)
                && self.expire_hours * 60 >= self.retry_minutes,
            invalid("Check the initial retry, maximum interval and queue lifetime")
        );
        ensure!(
            (1..=90).contains(&self.recovery_days) && (1..=365).contains(&self.tracking_days),
            invalid("Keep delivery history between 1 and 365 days")
        );
        ensure!(
            (0..=1_048_576).contains(&self.reserve_mib),
            invalid("Disk reserve must be between 0 and 1048576 MiB")
        );
        ensure!(
            (1..=100).contains(&self.storage_warning_percent),
            invalid("Choose a disk warning threshold of 1 to 100 percent")
        );
        Ok(())
    }
    pub(crate) fn delay(&self, attempts: i32) -> i64 {
        let factor = 1i64 << attempts.saturating_sub(1).clamp(0, 12);
        (i64::from(self.retry_minutes) * factor).min(i64::from(self.max_retry_minutes)) * 60
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Limit {
    /// A mailbox address or a mail domain. A mailbox limit follows renames.
    pub target: String,
    pub hourly: i32,
    pub daily: i32,
}

#[derive(Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Search {
    pub domain: String,
    pub sender: String,
    pub recipient: String,
    pub message_id: String,
    pub status: String,
    pub query: String,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub before: Option<i64>,
    pub trace: Option<Uuid>,
}
impl Search {
    fn validate(&self) -> Result<()> {
        for value in [
            &self.sender,
            &self.recipient,
            &self.message_id,
            &self.status,
            &self.query,
            &self.domain,
        ] {
            ensure!(
                value.len() <= 512 && !value.contains('\0'),
                invalid("Invalid search text")
            );
        }
        ensure!(
            self.start.zip(self.end).is_none_or(|(a, b)| a < b),
            invalid("Choose an end after the start")
        );
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("Sending allowance exceeded for this hour or day")]
pub struct SendingLimit;

/// The caller holds the account rows in delivery order. Reserve within the
/// very same transaction or JMAP item savepoint that creates local copies
/// and outbound jobs. Unconfigured targets have no extra limit.
pub(crate) async fn reserve(
    tx: &mut Tx<'_>,
    owner: Uuid,
    from: &str,
    visible: &str,
    count: usize,
) -> Result<()> {
    if count == 0 {
        return Ok(());
    }
    let domains = [
        directory::host(from).to_ascii_lowercase(),
        directory::host(visible).to_ascii_lowercase(),
    ];
    let exceeded: bool = sqlx::query_scalar(
        "WITH windows AS (SELECT date_trunc('hour',statement_timestamp(),'UTC') AS h,
                                 date_trunc('day',statement_timestamp(),'UTC') AS d),
         selected AS MATERIALIZED (
            SELECT id FROM send_limits WHERE owner_id=$1 OR domain=ANY($2)
              OR domain=(SELECT domain FROM users WHERE id=$1) ORDER BY id FOR UPDATE
         ), charged AS (
            UPDATE send_limits s SET
              hour_used=CASE WHEN hour_start=w.h THEN hour_used ELSE 0 END+$3,
              day_used=CASE WHEN day_start=w.d THEN day_used ELSE 0 END+$3,
              hour_start=w.h, day_start=w.d
            FROM windows w,selected a WHERE s.id=a.id
            RETURNING (hourly>0 AND hour_used>hourly) OR (daily>0 AND day_used>daily) AS over_limit
         ) SELECT EXISTS(SELECT 1 FROM charged WHERE over_limit)",
    )
    .bind(owner)
    .bind(&domains[..])
    .bind(count as i64)
    .fetch_one(&mut **tx)
    .await?;
    if exceeded {
        return Err(anyhow::Error::new(CoreError::RateLimited).context(SendingLimit));
    }
    Ok(())
}

pub(crate) struct Event<'a> {
    pub trace: Uuid,
    pub message_id: &'a str,
    pub from: &'a str,
    pub recipients: &'a [String],
    pub outgoing: bool,
    pub status: &'a str,
    pub detail: &'a str,
}
impl Event<'_> {
    pub async fn record(&self, tx: &mut Tx<'_>) -> Result<()> {
        if self.recipients.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "INSERT INTO mail_events(trace_id,message_ref,sender,recipient,direction,status,detail)
            SELECT $1,left($2,512),$3,rcpt,$4,$5,left($6,512) FROM unnest($7::text[]) rcpt",
        )
        .bind(self.trace)
        .bind(self.message_id)
        .bind(self.from)
        .bind(if self.outgoing {
            "outgoing"
        } else {
            "incoming"
        })
        .bind(self.status)
        .bind(self.detail)
        .bind(self.recipients)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Rejected SMTP DATA does not have a delivery transaction to attach to.
    pub async fn report(&self, app: &App) {
        let result = async {
            let mut tx = app.pool.begin().await?;
            self.record(&mut tx).await?;
            tx.commit().await?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(error=%error,"Could not record delivery decision");
        }
    }
}

impl App {
    pub(crate) async fn traffic_policy(&self) -> Result<Policy> {
        Ok(
            sqlx::query_as("SELECT * FROM traffic_policy WHERE singleton")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn traffic_settings(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let limits:Vec<Value>=sqlx::query_scalar(
            "SELECT jsonb_build_object('target',COALESCE(u.email,s.domain),'hourly',s.hourly,'daily',s.daily,
            'hour_used',CASE WHEN s.hour_start=date_trunc('hour',now(),'UTC') THEN s.hour_used ELSE 0 END,
            'day_used',CASE WHEN s.day_start=date_trunc('day',now(),'UTC') THEN s.day_used ELSE 0 END)
            FROM send_limits s LEFT JOIN users u ON u.id=s.owner_id ORDER BY COALESCE(u.email,s.domain) LIMIT 10000")
            .fetch_all(&self.pool).await?;
        Ok(json!({"policy":self.traffic_policy().await?,"limits":limits}))
    }

    pub async fn update_traffic_policy(&self, actor: &User, input: Policy) -> Result<()> {
        input.validate()?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        sqlx::query(
            "UPDATE traffic_policy SET retry_minutes=$1,max_retry_minutes=$2,expire_hours=$3,
            tracking_days=$4,reserve_mib=$5,storage_warning_percent=$6,recovery_days=$7 WHERE singleton",
        )
        .bind(input.retry_minutes)
        .bind(input.max_retry_minutes)
        .bind(input.expire_hours)
        .bind(input.tracking_days)
        .bind(input.reserve_mib)
        .bind(input.storage_warning_percent).bind(input.recovery_days)
        .execute(&mut *tx)
        .await?;
        directory::audit(&mut tx, actor, "traffic.updated", "").await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_send_limit(&self, actor: &User, input: Limit) -> Result<()> {
        ensure!(
            (0..=10_000_000).contains(&input.hourly) && (0..=100_000_000).contains(&input.daily),
            invalid("Use a nonnegative sending limit. Zero removes that limit.")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let mailbox = input.target.contains('@');
        let target = if mailbox {
            config::email(&input.target)
        } else {
            config::domain(&input.target)
        }
        .map_err(invalid)?;
        let remove = input.hourly == 0 && input.daily == 0;
        if remove {
            sqlx::query("DELETE FROM send_limits WHERE domain=$1 OR owner_id=(SELECT id FROM users WHERE email=$1)")
                .bind(&target).execute(&mut *tx).await?;
        } else {
            let query = if mailbox {
                "INSERT INTO send_limits(owner_id,hourly,daily) SELECT id,$2,$3 FROM users WHERE email=$1
                  ON CONFLICT(owner_id) DO UPDATE SET hourly=$2,daily=$3"
            } else {
                "INSERT INTO send_limits(domain,hourly,daily) SELECT name,$2,$3 FROM domains WHERE name=$1
                  ON CONFLICT(domain) DO UPDATE SET hourly=$2,daily=$3"
            };
            let result = sqlx::query(query)
                .bind(&target)
                .bind(input.hourly)
                .bind(input.daily)
                .execute(&mut *tx)
                .await?;
            ensure!(result.rows_affected() == 1, CoreError::NotFound);
        }
        directory::audit(
            &mut tx,
            actor,
            if remove {
                "sending.limit_removed"
            } else {
                "sending.limit_set"
            },
            &target,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn track_mail(&self, actor: &User, input: Search) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        input.validate()?;
        Ok(sqlx::query_scalar(
            "SELECT to_jsonb(e) FROM mail_events e
             WHERE ($1='' OR strpos(lower(sender),lower($1))>0)
             AND ($2='' OR strpos(lower(recipient),lower($2))>0)
             AND ($3='' OR strpos(lower(message_ref),lower($3))>0)
             AND ($4='' OR status=$4)
             AND ($5::timestamptz IS NULL OR happened_at>=$5)
             AND ($6::timestamptz IS NULL OR happened_at<$6)
             AND ($7::bigint IS NULL OR id<$7)
             AND ($8::uuid IS NULL OR trace_id=$8)
             AND ($9='' OR strpos(lower(concat_ws(' ',sender,recipient,message_ref,trace_id::text,job::text)),lower($9))>0)
             AND ($10='' OR lower(split_part(sender,'@',2))=$10 OR lower(split_part(recipient,'@',2))=$10)
             AND happened_at>=now()-make_interval(days=>(SELECT tracking_days FROM traffic_policy))
             ORDER BY id DESC LIMIT 100")
            .bind(input.sender.trim()).bind(input.recipient.trim()).bind(input.message_id.trim().trim_matches(['<','>']))
            .bind(&input.status).bind(input.start).bind(input.end).bind(input.before).bind(input.trace).bind(input.query.trim()).bind(&input.domain)
            .fetch_all(&self.pool).await?)
    }

    pub async fn audit_history(&self, actor: &User, input: Search) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        input.validate()?;
        Ok(sqlx::query_scalar(
            "SELECT to_jsonb(a) || jsonb_build_object('actor',COALESCE(s.username,u.email,a.actor_id::text,'System'))
              FROM audit_log a LEFT JOIN users u ON u.id=a.actor_id LEFT JOIN server_admins s ON s.id=a.actor_id
              WHERE ($1='' OR strpos(lower(concat_ws(' ',action,target,s.username,u.email,a.actor_id::text)),lower($1))>0)
              AND ($5='' OR lower(target)=$5 OR lower(split_part(target,'@',2))=$5 OR lower(split_part(u.email,'@',2))=$5)
              AND ($2::timestamptz IS NULL OR a.created_at>=$2)
              AND ($3::timestamptz IS NULL OR a.created_at<$3)
              AND ($4::bigint IS NULL OR a.id<$4) ORDER BY a.id DESC LIMIT 100")
            .bind(input.query.trim()).bind(input.start).bind(input.end).bind(input.before).bind(&input.domain)
            .fetch_all(&self.pool).await?)
    }

    /// Bucket by UTC hour, including quiet hours. Count recipients at admission
    /// once and report delivery failures separately from enqueue volume.
    pub async fn mail_stats(&self, actor: &User) -> Result<Value> {
        self.scoped_stats(actor, "").await
    }
    pub(crate) async fn scoped_stats(&self, actor: &User, domain: &str) -> Result<Value> {
        self.require_admin(actor).await?;
        let hours:Vec<Value>=sqlx::query_scalar(
            "WITH boundary AS (SELECT date_trunc('hour',now(),'UTC') AS last_hour),
            hours AS (SELECT generate_series(last_hour - interval '23 hours',last_hour,interval '1 hour') AS hour FROM boundary),
            counts AS (SELECT date_trunc('hour',happened_at,'UTC') AS hour,
                count(*) FILTER(WHERE direction='incoming' AND status IN ('accepted','junk','quarantined')) AS incoming,
                count(*) FILTER(WHERE direction='outgoing' AND status IN ('accepted','queued')) AS outgoing,
                count(*) FILTER(WHERE status='rejected') AS rejected,
                count(*) FILTER(WHERE status='deferred') AS deferred,
                count(*) FILTER(WHERE status IN ('junk','quarantined','reported')) AS spam,
                count(*) FILTER(WHERE status='failed') AS failed
              FROM mail_events WHERE happened_at>=(SELECT last_hour FROM boundary)-interval '23 hours' AND ($1='' OR lower(split_part(sender,'@',2))=$1 OR lower(split_part(recipient,'@',2))=$1) GROUP BY 1)
            SELECT jsonb_build_object('hour',h.hour,'incoming',COALESCE(c.incoming,0),'outgoing',COALESCE(c.outgoing,0),
                'rejected',COALESCE(c.rejected,0),'deferred',COALESCE(c.deferred,0),'spam',COALESCE(c.spam,0),'failed',COALESCE(c.failed,0))
              FROM hours h LEFT JOIN counts c USING(hour) ORDER BY h.hour").bind(domain)
            .fetch_all(&self.pool).await?;
        let destinations:Vec<Value>=sqlx::query_scalar(
            "SELECT to_jsonb(d) FROM (SELECT split_part(recipient,'@',2) AS domain,
               count(*) FILTER(WHERE status='delivered') AS delivered,
               count(*) FILTER(WHERE status='deferred') AS deferred,
               count(*) FILTER(WHERE status='failed') AS failed
              FROM mail_events WHERE direction='outgoing' AND status IN ('failed','delivered','deferred')
              AND happened_at>now()-interval '7 days' AND ($1='' OR lower(split_part(sender,'@',2))=$1) GROUP BY 1
              ORDER BY count(*) FILTER(WHERE status IN ('failed','deferred')) DESC,count(*) DESC LIMIT 50) d").bind(domain)
            .fetch_all(&self.pool).await?;
        let queue:Value=sqlx::query_scalar("SELECT jsonb_build_object('pending',count(*) FILTER(WHERE status IN ('pending','local')),
          'held',count(*) FILTER(WHERE recovery_hold),'oldest',min(created_at) FILTER(WHERE status IN ('pending','local')),
          'due',count(*) FILTER(WHERE status IN ('pending','local') AND next_attempt<=now() AND NOT recovery_hold)) FROM queue WHERE ($1='' OR lower(split_part(envelope_from,'@',2))=$1 OR lower(split_part(recipient,'@',2))=$1)").bind(domain)
            .fetch_one(&self.pool).await?;
        Ok(json!({"hours":hours,"destinations":destinations,"queue":queue}))
    }

    pub(crate) async fn trim_tracking(&self) -> Result<()> {
        sqlx::query("DELETE FROM mail_events WHERE happened_at<now()-make_interval(days=>(SELECT tracking_days FROM traffic_policy))
          OR id < (SELECT id FROM mail_events ORDER BY id DESC OFFSET 249999 LIMIT 1)")
            .execute(&self.pool).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_intervals_are_capped_and_validated() {
        let mut policy = Policy {
            retry_minutes: 2,
            max_retry_minutes: 13,
            expire_hours: 30,
            recovery_days: 14,
            tracking_days: 7,
            reserve_mib: 0,
            storage_warning_percent: 90,
        };
        assert_eq!(
            [1, 2, 3, 4, 50].map(|n| policy.delay(n)),
            [120, 240, 480, 780, 780]
        );
        assert!(policy.validate().is_ok());
        policy.max_retry_minutes = 1;
        assert!(policy.validate().is_err());
    }
}

impl App {
    /// Completed submission records use the delivery history policy. Emit
    /// tombstones under the same owner fence as EmailSubmission/set.
    pub(crate) async fn prune_submissions(&self) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let owners:Vec<Uuid>=sqlx::query_scalar("SELECT DISTINCT owner_id FROM (
            SELECT owner_id FROM submissions s WHERE created_at<now()-make_interval(days=>(SELECT tracking_days FROM traffic_policy))
            AND NOT EXISTS(SELECT FROM queue WHERE submission_id=s.id AND status IN ('pending','local'))
            ORDER BY created_at LIMIT 1024) expired ORDER BY owner_id LIMIT 32").fetch_all(&mut *tx).await?;
        let mut notices = Vec::new();
        for owner in owners {
            let exists = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM users WHERE id=$1 FOR UPDATE SKIP LOCKED",
            )
            .bind(owner)
            .fetch_optional(&mut *tx)
            .await?;
            if exists.is_none() {
                continue;
            }
            let ids:Vec<Uuid>=sqlx::query_scalar("DELETE FROM submissions WHERE id IN (SELECT id FROM submissions s
               WHERE owner_id=$1 AND created_at<now()-make_interval(days=>(SELECT tracking_days FROM traffic_policy))
               AND NOT EXISTS(SELECT FROM queue WHERE submission_id=s.id AND status IN ('pending','local'))
               ORDER BY created_at LIMIT 256) RETURNING id").bind(owner).fetch_all(&mut *tx).await?;
            if !ids.is_empty() {
                let seq:i64=sqlx::query_scalar("WITH deleted AS(INSERT INTO changes(owner_id,entity,object_id,operation)
                  SELECT $1,'EmailSubmission',id::text,'destroyed' FROM unnest($2::uuid[]) AS u(id) RETURNING seq)
                  UPDATE users SET change_seq=(SELECT max(seq) FROM deleted) WHERE id=$1 RETURNING change_seq")
                    .bind(owner).bind(ids).fetch_one(&mut *tx).await?;
                notices.push((owner, seq));
            }
        }
        tx.commit().await?;
        for (owner, seq) in notices {
            self.notify(owner, seq, "EmailSubmission");
        }
        Ok(())
    }
}
