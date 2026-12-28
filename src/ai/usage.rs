use super::*;
use chrono::NaiveDate;

// One unit of cost is one millionth of a US cent. Never use floating point
// to enforce limits. Retain the reservation if a request is interrupted.
pub(super) struct Charge {
    month: NaiveDate,
    tokens: i64,
    cost: i64,
    task: &'static str,
}

impl Charge {
    pub(super) async fn reserve(
        app: &App,
        revision: Uuid,
        owner: Option<Uuid>,
        task: Task,
        r: &Route,
        p: &provider::Prompt,
        automatic: bool,
    ) -> Result<Self> {
        let mut tx = app.pool.begin().await?;
        // Serialize admission only. Never hold a database lock during inference.
        let (current, s) = settings::load(&mut tx, true).await?;
        ensure!(current == revision, CoreError::Conflict);
        if let Some(id) = owner {
            permitted(&mut tx, &s, id).await?;
            // Recheck the latest privacy setting immediately before reserving
            // a call, even when the delivery was admitted before a policy change.
            if automatic {
                let denied:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM protection_rules r JOIN users u ON u.domain=r.domain OR u.id=r.owner_id WHERE u.id=$1 AND r.rules @> '{\"no_ai\":true}')").bind(id).fetch_one(&mut *tx).await?;
                ensure!(s.automatic && !denied, CoreError::Forbidden)
            }
        }
        let (today,month):(NaiveDate,NaiveDate)=sqlx::query_as("SELECT (now() AT TIME ZONE 'UTC')::date,date_trunc('month',now() AT TIME ZONE 'UTC')::date")
            .fetch_one(&mut *tx).await?;
        let (requests,tokens,cost):(i64,i64,i64)=sqlx::query_as("SELECT COALESCE(sum(requests),0)::bigint,COALESCE(sum(tokens),0)::bigint,COALESCE(sum(cost),0)::bigint FROM ai_usage WHERE month=$1")
            .bind(month).fetch_one(&mut *tx).await?;
        // Count input bytes plus framing headroom and the full output allowance.
        // Provider tokenizers and billing rules differ, so these are estimates.
        let input = (p.system.len() + p.input.len()) as i64 + 256;
        let reserve = Self {
            month,
            tokens: input + p.output,
            cost: input * r.input_rate + p.output * r.output_rate,
            task: if owner.is_none() { "test" } else { task.name() },
        };
        ensure!(
            requests < s.monthly_requests,
            invalid("Monthly AI request limit reached")
        );
        ensure!(
            s.monthly_tokens == 0 || tokens + reserve.tokens <= s.monthly_tokens,
            invalid("Insufficient monthly AI token budget")
        );
        ensure!(
            s.budget_cents == 0 || cost + reserve.cost <= s.budget_cents * 1_000_000,
            invalid("Insufficient monthly AI spending budget")
        );
        if let Some(id) = owner {
            let admitted=sqlx::query("INSERT INTO ai_daily(owner_id,day,requests) VALUES($1,$2,1)
                ON CONFLICT(owner_id) DO UPDATE SET day=$2,requests=CASE WHEN ai_daily.day=$2 THEN ai_daily.requests+1 ELSE 1 END
                WHERE ai_daily.day<>$2 OR ai_daily.requests<$3")
                .bind(id).bind(today).bind(s.daily_per_mailbox).execute(&mut *tx).await?;
            ensure!(
                admitted.rows_affected() == 1,
                invalid("Daily AI mailbox limit reached")
            );
        }
        sqlx::query("INSERT INTO ai_usage(month,task,provider,requests,tokens,cost) VALUES($1,$2,$3,1,$4,$5)
            ON CONFLICT(month,task,provider) DO UPDATE SET requests=ai_usage.requests+1,tokens=ai_usage.tokens+$4,cost=ai_usage.cost+$5")
            .bind(month).bind(reserve.task).bind(r.provider.name()).bind(reserve.tokens).bind(reserve.cost).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(reserve)
    }

    pub(super) async fn settle(
        self,
        app: &App,
        r: &Route,
        usage: Option<(i64, i64)>,
        success: bool,
    ) -> Result<()> {
        let (tokens, cost) = usage
            .map(|(i, o)| (i + o, i * r.input_rate + o * r.output_rate))
            .unwrap_or((self.tokens, self.cost));
        sqlx::query("UPDATE ai_usage SET completed=completed+$4,tokens=tokens+$5,cost=cost+$6 WHERE month=$1 AND task=$2 AND provider=$3")
            .bind(self.month).bind(self.task).bind(r.provider.name()).bind(i64::from(success))
            .bind(tokens-self.tokens).bind(cost-self.cost).execute(&app.pool).await?;
        Ok(())
    }
}
