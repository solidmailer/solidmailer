//! Recipient counters are committed with the submission. SMTP outcomes count
//! once per recipient, never once per retry. Inbound delivery remains independent.
use crate::{
    core::{App, CoreError, invalid},
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub scan: bool,
    pub score: f32,
    pub burst: i32,
    pub hourly: i32,
    pub failures: i32,
    pub minimum: i32,
    pub learning: bool,
}
impl App {
    pub(crate) async fn guard_policy(&self) -> Result<Policy> {
        Ok(sqlx::query_as("SELECT * FROM delivery_guard")
            .fetch_one(&self.pool)
            .await?)
    }
    pub async fn guard_status(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let rows: Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',g.owner_id,'email',u.email,'reason',g.reason,'since',g.paused_at,
            'burst',g.minute_used,'hourly',g.hour_used,'sent',g.sent,'rejected',g.rejected,
            'pending',(SELECT count(*) FROM queue WHERE owner_id=g.owner_id AND status='pending' AND automation IS NULL),
            'flagged',(SELECT count(*) FROM queue WHERE owner_id=g.owner_id AND status='pending' AND outbound_review='flagged'))
            FROM sender_guard g JOIN users u ON g.owner_id=u.id WHERE g.paused_at IS NOT NULL ORDER BY paused_at LIMIT 500")
            .fetch_all(&self.pool).await?;
        Ok(
            json!({"policy":self.guard_policy().await?,"paused":rows,"scanner":self.screening_policy().await?.rspamd}),
        )
    }
    pub async fn set_guard_policy(&self, actor: &User, p: Policy) -> Result<()> {
        ensure!(
            (1.0..=1000.).contains(&p.score)
                && (0..=1_000_000).contains(&p.burst)
                && (0..=10_000_000).contains(&p.hourly)
                && (0..=100).contains(&p.failures)
                && (2..=100_000).contains(&p.minimum),
            invalid("Invalid outbound or learning policy")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        sqlx::query("UPDATE delivery_guard SET scan=$1,score=$2,burst=$3,hourly=$4,failures=$5,minimum=$6,learning=$7")
            .bind(p.scan).bind(p.score).bind(p.burst).bind(p.hourly).bind(p.failures).bind(p.minimum).bind(p.learning).execute(&mut *tx).await?;
        crate::directory::audit(&mut tx, actor, "protection.policy", "server").await?;
        tx.commit().await?;
        Ok(())
    }
    /// An administrator must review and explicitly choose the disposition of
    /// existing jobs. In-flight SMTP transactions cannot be recalled.
    pub async fn resolve_guard(&self, actor: &User, id: Uuid, cancel: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        crate::core::lock_owner(&mut tx, id).await?;
        let n = sqlx::query("DELETE FROM sender_guard WHERE owner_id=$1 AND paused_at IS NOT NULL")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        ensure!(n.rows_affected() == 1, invalid("The mailbox is not paused"));
        sqlx::query("UPDATE queue SET outbound_review=CASE WHEN $2 THEN 'cancel' ELSE 'approved' END,next_attempt=now(),recovery_hold=CASE WHEN $2 THEN false ELSE recovery_hold END
          WHERE owner_id=$1 AND status='pending' AND automation IS NULL AND (outbound_review IS DISTINCT FROM 'cancel')
          AND ($2 OR outbound_review='flagged')").bind(id).bind(cancel).execute(&mut *tx).await?;
        // A later pause is a new incident even if it happens on the same day.
        sqlx::query("DELETE FROM server_alerts WHERE category=(SELECT 'Sending paused for '||email FROM users WHERE id=$1)").bind(id).execute(&mut *tx).await?;
        crate::directory::audit(
            &mut tx,
            actor,
            if cancel {
                "protection.cancel"
            } else {
                "protection.release"
            },
            &id.to_string(),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn guard_notices(&self) -> Result<()> {
        let row:Option<(Uuid,String,String,chrono::DateTime<chrono::Utc>)>=sqlx::query_as("SELECT g.owner_id,u.email,g.reason,g.paused_at FROM sender_guard g JOIN users u ON u.id=g.owner_id WHERE alert_pending ORDER BY paused_at LIMIT 1").fetch_optional(&self.pool).await?;
        if let Some((id, email, reason, since)) = row {
            self.alert(None,&format!("Sending paused for {email}"),&format!("{reason}. Review the mailbox and pending messages under Spam before resuming outgoing mail. Incoming mail remains available.")).await?;
            sqlx::query(
                "UPDATE sender_guard SET alert_pending=false WHERE owner_id=$1 AND paused_at=$2",
            )
            .bind(id)
            .bind(since)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }
}
async fn pause(tx: &mut Tx<'_>, owner: Uuid, reason: &str) -> Result<()> {
    sqlx::query("INSERT INTO sender_guard(owner_id,paused_at,reason,alert_pending) VALUES($1,clock_timestamp(),$2,true)
        ON CONFLICT(owner_id) DO UPDATE SET paused_at=excluded.paused_at,reason=excluded.reason,alert_pending=true
        WHERE sender_guard.paused_at IS NULL").bind(owner).bind(reason).execute(&mut **tx).await?;
    Ok(())
}
pub(crate) async fn admit(tx: &mut Tx<'_>, owner: Uuid, n: usize) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    let counts:Option<(i64,i64)>=sqlx::query_as("INSERT INTO sender_guard AS g(owner_id,minute_used,hour_used) VALUES($1,$2,$2)
      ON CONFLICT(owner_id) DO UPDATE SET
        minute_used=CASE WHEN g.minute_at<=now()-interval '1 minute' THEN 0 ELSE g.minute_used END+$2,
        minute_at=CASE WHEN g.minute_at<=now()-interval '1 minute' THEN now() ELSE g.minute_at END,
        hour_used=CASE WHEN g.hour_at<=now()-interval '1 hour' THEN 0 ELSE g.hour_used END+$2,
        hour_at=CASE WHEN g.hour_at<=now()-interval '1 hour' THEN now() ELSE g.hour_at END
      WHERE g.paused_at IS NULL RETURNING minute_used,hour_used").bind(owner).bind(n as i64).fetch_optional(&mut **tx).await?;
    let (burst, hourly) = counts.ok_or(CoreError::RateLimited)?;
    let p: Policy = sqlx::query_as("SELECT * FROM delivery_guard")
        .fetch_one(&mut **tx)
        .await?;
    if p.burst > 0 && burst > i64::from(p.burst) {
        pause(tx, owner, "Unusual one-minute recipient burst").await?;
    } else if p.hourly > 0 && hourly > i64::from(p.hourly) {
        pause(tx, owner, "Hourly external recipient threshold exceeded").await?;
    }
    Ok(())
}
pub(crate) async fn outcome(tx: &mut Tx<'_>, owner: Uuid, rejected: bool) -> Result<()> {
    let counts: Option<(i64, i64)> = sqlx::query_as(
        "UPDATE sender_guard SET
      sent=CASE WHEN results_at<=now()-interval '1 hour' THEN 0 ELSE sent END+1,
      rejected=CASE WHEN results_at<=now()-interval '1 hour' THEN 0 ELSE rejected END+$2,
      results_at=CASE WHEN results_at<=now()-interval '1 hour' THEN now() ELSE results_at END
      WHERE owner_id=$1 AND paused_at IS NULL RETURNING sent,rejected",
    )
    .bind(owner)
    .bind(i64::from(rejected))
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((total, bad)) = counts
        && rejected
    {
        let p: Policy = sqlx::query_as("SELECT * FROM delivery_guard")
            .fetch_one(&mut **tx)
            .await?;
        if p.failures > 0
            && total >= i64::from(p.minimum)
            && bad * 100 >= i64::from(p.failures) * total
        {
            pause(tx, owner, "High permanent SMTP rejection rate").await?;
        }
    }
    Ok(())
}
pub(crate) enum Check {
    Send,
    Deferred,
    Cancel,
}
/// Never hold a PostgreSQL connection or an account lock during a scanner request.
pub(crate) async fn inspect(app: &App, row: &sqlx::postgres::PgRow, raw: &[u8]) -> Result<Check> {
    use sqlx::Row;
    let Some(owner) = row.get::<Option<Uuid>, _>("owner_id") else {
        return Ok(Check::Send);
    };
    if row.get::<Option<&str>, _>("automation").is_some() {
        return Ok(Check::Send);
    }
    let id: Uuid = row.get("id");
    let lease: Uuid = row.get("lease_token");
    let policy = app.guard_policy().await?;
    let verdict = if policy.scan && row.get::<Option<&str>, _>("outbound_review").is_none() {
        app.scan_outbound(
            row.get("envelope_from"),
            row.get("recipient"),
            id,
            raw,
            policy.score,
        )
        .await
    } else {
        Ok(false)
    };
    let mut tx = app.pool.begin().await?;
    crate::core::lock_owner(&mut tx, owner).await?;
    let review:Option<Option<String>>=sqlx::query_scalar("SELECT outbound_review FROM queue WHERE id=$1 AND lease_token=$2 AND owner_id=$3 AND status='pending' FOR UPDATE").bind(id).bind(lease).bind(owner).fetch_optional(&mut *tx).await?;
    let Some(review) = review else {
        return Ok(Check::Deferred);
    };
    if review.as_deref() == Some("cancel") {
        return Ok(Check::Cancel);
    }
    let flagged = review.as_deref() != Some("approved") && matches!(verdict, Ok(true));
    if flagged {
        pause(&mut tx, owner, "Outbound Rspamd verdict requires review").await?;
    }
    let paused: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM sender_guard WHERE owner_id=$1 AND paused_at IS NOT NULL)",
    )
    .bind(owner)
    .fetch_one(&mut *tx)
    .await?;
    if paused || verdict.is_err() {
        let reason = if paused {
            "Sending paused for administrative review"
        } else {
            "Outbound scanner unavailable"
        };
        sqlx::query("UPDATE queue SET outbound_review=CASE WHEN $3 THEN 'flagged' ELSE outbound_review END,
            last_error=$4,attempts=greatest(0,attempts-1),lease_token=NULL,lease_until=NULL,
            next_attempt=CASE WHEN $5 THEN now() ELSE now()+interval '2 minutes' END WHERE id=$1 AND lease_token=$2")
            .bind(id).bind(lease).bind(flagged).bind(reason).bind(paused).execute(&mut *tx).await?;
        tx.commit().await?;
        return Ok(Check::Deferred);
    }
    tx.commit().await?;
    Ok(Check::Send)
}
