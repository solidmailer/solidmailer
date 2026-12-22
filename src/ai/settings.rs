use super::*;
use std::collections::BTreeMap;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Provider {
    Openai,
    Anthropic,
    Gemini,
    Ollama,
    Venice,
}

impl Provider {
    fn purpose(self) -> &'static str {
        match self {
            Self::Openai => "ai.openai",
            Self::Anthropic => "ai.anthropic",
            Self::Gemini => "ai.gemini",
            Self::Venice => "ai.venice",
            Self::Ollama => "ai.ollama",
        }
    }
    pub(super) fn name(self) -> &'static str {
        &self.purpose()[3..]
    }
}
const HOSTED: [Provider; 4] = [
    Provider::Openai,
    Provider::Anthropic,
    Provider::Gemini,
    Provider::Venice,
];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Route {
    pub provider: Provider,
    pub model: String,
    // Operator-supplied USD cents per million tokens.
    #[serde(default)]
    pub input_rate: i64,
    #[serde(default)]
    pub output_rate: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Settings {
    pub enabled: bool,
    pub local_only: bool,
    pub redact: bool,
    pub automatic: bool,
    pub min_score: i32,
    pub max_chars: usize,
    pub monthly_requests: i64,
    pub daily_per_mailbox: i64,
    pub monthly_tokens: i64,
    pub budget_cents: i64,
    pub allow: Vec<String>,
    pub exclude: Vec<String>,
    pub routes: BTreeMap<Task, Route>,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: false,
            local_only: true,
            redact: true,
            automatic: false,
            min_score: 1,
            max_chars: 6000,
            monthly_requests: 500,
            daily_per_mailbox: 25,
            monthly_tokens: 0,
            budget_cents: 0,
            allow: vec![],
            exclude: vec![],
            routes: BTreeMap::new(),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Update {
    revision: Uuid,
    settings: Settings,
    // Omit to keep, null to erase. Never serialize this type.
    #[serde(default)]
    keys: BTreeMap<Provider, Option<String>>,
}

impl Settings {
    pub(super) fn allows(&self, email: &str) -> bool {
        let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
        let matches = |s: &String| s == email || s == domain;
        self.enabled
            && (self.allow.is_empty() || self.allow.iter().any(matches))
            && !self.exclude.iter().any(matches)
    }
    fn validate(&mut self, keys: &[Provider]) -> Result<()> {
        ensure!(
            (256..=24000).contains(&self.max_chars)
                && (0..=100).contains(&self.min_score)
                && (1..=1_000_000).contains(&self.monthly_requests)
                && (1..=10_000).contains(&self.daily_per_mailbox)
                && (0..=10_000_000_000).contains(&self.monthly_tokens)
                && (0..=100_000_000).contains(&self.budget_cents),
            invalid("Invalid AI usage limits")
        );
        ensure!(
            !self.enabled || !self.routes.is_empty(),
            invalid("Select at least one AI task")
        );
        ensure!(
            !self.automatic || self.routes.contains_key(&Task::Phishing),
            invalid("Choose a phishing model to run automatic checks")
        );
        for list in [&mut self.allow, &mut self.exclude] {
            for entry in list {
                *entry = if entry.contains('@') {
                    crate::config::email(entry)
                } else {
                    crate::config::domain(entry)
                }
                .map_err(|_| invalid("Enter exact domains or mailbox addresses"))?;
            }
        }
        for r in self.routes.values() {
            ensure!(
                !r.model.is_empty()
                    && r.model.len() <= 128
                    && r.model
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"._-:/".contains(&c))
                    && !r.model.contains("..")
                    && !r.model.starts_with('/')
                    && (r.provider != Provider::Gemini || !r.model.contains(['/', ':'])),
                invalid("Invalid model ID")
            );
            ensure!(
                (0..=1_000_000).contains(&r.input_rate) && (0..=1_000_000).contains(&r.output_rate),
                invalid("Invalid model prices")
            );
            if r.provider == Provider::Ollama {
                ensure!(
                    !r.model.to_ascii_lowercase().contains("cloud"),
                    invalid("Use a local Ollama model")
                );
            } else {
                ensure!(
                    !self.local_only,
                    invalid("Local-only mode requires Ollama for each task")
                );
                ensure!(
                    keys.contains(&r.provider),
                    invalid("Add an API key for each selected provider")
                );
                ensure!(
                    self.budget_cents == 0 || (r.input_rate > 0 && r.output_rate > 0),
                    invalid("Enter both prices for every hosted model to use a spending limit")
                );
            }
        }
        Ok(())
    }
}

async fn connected(db: &mut sqlx::PgConnection) -> Result<Vec<Provider>> {
    let saved: Vec<String> =
        sqlx::query_scalar("SELECT purpose FROM service_secrets WHERE purpose LIKE 'ai.%'")
            .fetch_all(db)
            .await?;
    Ok(HOSTED
        .into_iter()
        .filter(|p| saved.iter().any(|k| k == p.purpose()))
        .collect())
}

pub(super) async fn load(db: &mut sqlx::PgConnection, lock: bool) -> Result<(Uuid, Settings)> {
    let sql = if lock {
        "SELECT revision,settings FROM ai_policy FOR UPDATE"
    } else {
        "SELECT revision,settings FROM ai_policy"
    };
    let (version, sqlx::types::Json(policy)) = sqlx::query_as(sql).fetch_one(db).await?;
    Ok((version, policy))
}

impl App {
    pub async fn ai_admin(&self, user: &User) -> Result<Value> {
        self.require_admin(user).await?;
        let mut db = self.pool.acquire().await?;
        let (revision, settings) = load(&mut db, false).await?;
        let keys = connected(&mut db).await?;
        let usage:Vec<Value>=sqlx::query_scalar("SELECT to_jsonb(u) FROM ai_usage u WHERE month=date_trunc('month',now() AT TIME ZONE 'UTC')::date ORDER BY task,provider")
            .fetch_all(&mut *db).await?;
        Ok(json!({"revision":revision,"settings":settings,"connected":keys,"usage":usage}))
    }

    pub async fn ai_update(&self, user: &User, mut input: Update) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, user).await?;
        let (revision, _) = load(&mut tx, true).await?;
        ensure!(revision == input.revision, CoreError::Conflict);
        for (provider, key) in input.keys {
            ensure!(
                provider != Provider::Ollama,
                invalid("Local Ollama requires no API key")
            );
            let key = key.map(Zeroizing::new);
            if let Some(k) = &key {
                ensure!(
                    (1..=4096).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic()),
                    invalid("Invalid provider key")
                );
            }
            self.save_service_secret(
                &mut tx,
                provider.purpose(),
                key.as_ref().map(|k| k.as_str()),
            )
            .await?;
        }
        input.settings.validate(&connected(&mut tx).await?)?;
        sqlx::query("UPDATE ai_policy SET revision=gen_random_uuid(),settings=$1")
            .bind(sqlx::types::Json(&input.settings))
            .execute(&mut *tx)
            .await?;
        crate::directory::audit(
            &mut tx,
            user,
            "ai.updated",
            if input.settings.enabled {
                "enabled"
            } else {
                "disabled"
            },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub(super) async fn ai_key(&self, provider: Provider) -> Result<Zeroizing<String>> {
        if provider == Provider::Ollama {
            return Ok(Zeroizing::new(String::new()));
        }
        self.service_secret(provider.purpose()).await
    }
}
