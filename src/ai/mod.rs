//! Optional, advisory AI. Inference runs outside SMTP, delivery and database transactions.
mod content;
mod provider;
mod settings;
mod usage;

use crate::{
    core::{App, CoreError, invalid},
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
pub use settings::Update;
use settings::{Provider, Route, Settings};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Task {
    Phishing,
    Summary,
    Translation,
    Reply,
}

impl Task {
    fn name(self) -> &'static str {
        match self {
            Self::Phishing => "phishing",
            Self::Summary => "summary",
            Self::Translation => "translation",
            Self::Reply => "reply",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Action {
    revision: Uuid,
    task: Task,
    #[serde(default)]
    thread: bool,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    language: String,
}

async fn permitted(db: &mut sqlx::PgConnection, s: &Settings, id: Uuid) -> Result<()> {
    let email:Option<String>=sqlx::query_scalar("SELECT email FROM users u JOIN domains d ON d.name=u.domain
        WHERE u.id=$1 AND u.active AND d.active AND NOT EXISTS(SELECT 1 FROM teams WHERE owner_id=$1)
        AND NOT EXISTS(SELECT 1 FROM ai_opt_out WHERE owner_id=$1)")
        .bind(id).fetch_optional(db).await?;
    ensure!(email.is_some_and(|e| s.allows(&e)), CoreError::Forbidden);
    Ok(())
}

impl App {
    pub(crate) async fn ai_options(&self, user: &User, id: Option<Uuid>) -> Result<Value> {
        let mut db = self.pool.acquire().await?;
        let (revision, s) = settings::load(&mut db, false).await?;
        if !s.allows(&user.email) {
            return Ok(json!({"available":false}));
        }
        let opted_out: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ai_opt_out WHERE owner_id=$1)")
                .bind(user.id)
                .fetch_one(&mut *db)
                .await?;
        if opted_out {
            return Ok(json!({"available":true,"opted_out":true}));
        }
        if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM teams WHERE owner_id=$1)")
            .bind(user.id)
            .fetch_one(&mut *db)
            .await?
        {
            return Ok(json!({"available":false}));
        }
        permitted(&mut db, &s, user.id).await?;
        let (risk, pending) = if let Some(id) = id {
            sqlx::query_as::<_,(Option<Value>,bool)>("SELECT r.assessment,COALESCE((j.ai_revision=$3 AND j.ai_queued>now()-interval '24 hours') OR j.ai_running>now(),false)
                FROM messages m LEFT JOIN ai_risk r ON m.id=r.message LEFT JOIN junk_verdicts j ON m.id=j.message
                WHERE m.id=$1 AND m.owner_id=$2").bind(id).bind(user.id).bind(revision).fetch_optional(&mut *db).await?.ok_or(CoreError::NotFound)?
        } else {
            (None, false)
        };
        let routes = s
            .routes
            .iter()
            .map(|(task, r)| {
                (
                    task.name().to_owned(),
                    json!({"provider":r.provider,"model":r.model}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        Ok(
            json!({"available":true,"opted_out":false,"revision":revision,"redact":s.redact,
            "automatic":s.automatic,"max_chars":s.max_chars,"routes":routes,"risk":risk,"pending":pending}),
        )
    }

    pub(crate) async fn ai_privacy(&self, user: &User, off: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        settings::load(&mut tx, true).await?;
        if off {
            sqlx::query("INSERT INTO ai_opt_out(owner_id) VALUES($1) ON CONFLICT DO NOTHING")
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE junk_verdicts j SET ai_revision=NULL FROM messages m WHERE j.ai_revision IS NOT NULL AND m.id=j.message AND m.owner_id=$1")
                .bind(user.id).execute(&mut *tx).await?;
            sqlx::query(
                "DELETE FROM ai_risk r USING messages m WHERE m.id=r.message AND m.owner_id=$1",
            )
            .bind(user.id)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query("DELETE FROM ai_opt_out WHERE owner_id=$1")
                .bind(user.id)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub(crate) async fn ai_test(&self, user: &User, task: Task, revision: Uuid) -> Result<()> {
        self.require_admin(user).await?;
        let _slot = self
            .ai_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let (current, s) = settings::load(&mut *self.pool.acquire().await?, false).await?;
        ensure!(current == revision, CoreError::Conflict);
        let route = s.routes.get(&task).ok_or(CoreError::Forbidden)?;
        let key = self.ai_key(route.provider).await?;
        let prompt = provider::Prompt {
            risk: false,
            system: "Reply with OK only.".into(),
            input: "Connection test".into(),
            output: 256,
        };
        let client = provider::connect(route).await?;
        let charge =
            usage::Charge::reserve(self, revision, None, task, route, &prompt, false).await?;
        let response = provider::call(&client, route, &key, &prompt).await?;
        charge.settle(self, route, response.usage, true).await
    }

    pub(crate) async fn ai_run(&self, owner: Uuid, id: Uuid, action: Action) -> Result<Value> {
        self.run_inference(owner, id, action, false).await
    }
    async fn run_inference(
        &self,
        owner: Uuid,
        id: Uuid,
        action: Action,
        automatic: bool,
    ) -> Result<Value> {
        let _slot = self
            .ai_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let (current, s) = {
            let mut db = self.pool.acquire().await?;
            let config = settings::load(&mut db, false).await?;
            permitted(&mut db, &config.1, owner).await?;
            config
        };
        ensure!(current == action.revision, CoreError::Conflict);
        let route = s.routes.get(&action.task).ok_or(CoreError::Forbidden)?;
        let input = content::build(self, owner, id, &s, &action).await?;
        let key = self.ai_key(route.provider).await?;
        let client = provider::connect(route).await?;
        let charge = usage::Charge::reserve(
            self,
            current,
            Some(owner),
            action.task,
            route,
            &input.prompt,
            automatic,
        )
        .await?;
        let response = provider::call(&client, route, &key, &input.prompt).await?;
        let result = if action.task == Task::Phishing {
            input.assessment(&response.text).map(|a| json!({"risk":a}))
        } else {
            Ok(json!({"text":response.text}))
        };
        charge
            .settle(self, route, response.usage, result.is_ok())
            .await?;
        let mut output = result?;
        let mut tx = self.pool.begin().await?;
        let (revision, policy) = settings::load(&mut tx, true).await?;
        ensure!(revision == current, CoreError::Conflict);
        permitted(&mut tx, &policy, owner).await?;
        if let Some(risk) = output.get_mut("risk") {
            risk["provider"] = json!(route.provider);
            risk["truncated"] = json!(input.truncated);
            sqlx::query("INSERT INTO ai_risk(message,assessment) SELECT id,$3 FROM messages WHERE id=$1 AND owner_id=$2
                ON CONFLICT(message) DO UPDATE SET assessment=$3,checked_at=now()")
                .bind(id).bind(owner).bind(&*risk).execute(&mut *tx).await?;
            sqlx::query(
                "UPDATE junk_verdicts SET ai_revision=NULL WHERE message=$1 AND ai_revision=$2",
            )
            .bind(id)
            .bind(current)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        output["truncated"] = json!(input.truncated);
        output["messages"] = json!(input.count);
        Ok(output)
    }

    // Claim before calling. A crashed worker or ambiguous network failure must
    // never trigger an automatic retry that could send or bill the same text twice.
    async fn ai_next(&self) -> Result<bool> {
        let job:Option<(Uuid,Uuid,Uuid,bool)>=sqlx::query_as("WITH candidate AS (
            SELECT j.message,j.ai_revision,j.ai_queued>now()-interval '24 hours' AND j.ai_revision=p.revision AS fresh,m.owner_id
            FROM junk_verdicts j JOIN messages m ON m.id=j.message CROSS JOIN ai_policy p
            WHERE j.ai_revision IS NOT NULL ORDER BY j.ai_queued LIMIT 1 FOR UPDATE OF j SKIP LOCKED)
            UPDATE junk_verdicts j SET ai_revision=NULL,ai_running=CASE WHEN c.fresh THEN now()+interval '210 seconds' END FROM candidate c WHERE j.message=c.message
            RETURNING j.message,c.owner_id,c.ai_revision,c.fresh")
            .fetch_optional(&self.pool).await?;
        let Some((id, owner, revision, fresh)) = job else {
            return Ok(false);
        };
        if fresh {
            let action = Action {
                task: Task::Phishing,
                revision,
                thread: false,
                notes: String::new(),
                language: String::new(),
            };
            let result = self.run_inference(owner, id, action, true).await;
            sqlx::query("UPDATE junk_verdicts SET ai_running=NULL WHERE message=$1")
                .bind(id)
                .execute(&self.pool)
                .await?;
            result?;
        }
        Ok(true)
    }
}

pub async fn worker(app: Arc<App>) {
    loop {
        let wait = match app.ai_next().await {
            Ok(true) => 1,
            Ok(false) => 10,
            Err(_) => 5,
        };
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
}
