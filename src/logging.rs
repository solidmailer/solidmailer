//! Bounded operational log capture; secrets and raw error fields are excluded.
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use tokio::sync::mpsc;
use tracing_subscriber::{Layer, layer::Context};

pub const CATEGORIES: &[&str] = &[
    "system",
    "authentication",
    "administration",
    "delivery",
    "tls",
    "smtp",
    "imap",
    "pop3",
    "http",
    "dns",
];
#[derive(Clone, Serialize, Deserialize, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub category: String,
    pub enabled: bool,
    pub min_level: i16,
    pub retention_days: i32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub max_rows: i32,
    pub max_bytes: i64,
    pub categories: Vec<Policy>,
}
#[derive(Serialize, sqlx::FromRow)]
pub struct Entry {
    pub id: i64,
    pub category: String,
    pub level: i16,
    pub message: String,
    pub fields: Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}
pub(crate) struct Event {
    category: String,
    level: i16,
    message: String,
    fields: Value,
}

pub struct Capture {
    dropped: AtomicU64,
    sender: mpsc::Sender<Event>,
    receiver: Mutex<Option<mpsc::Receiver<Event>>>,
    policies: RwLock<Vec<Policy>>,
}
impl Capture {
    pub async fn load(pool: &sqlx::PgPool) -> Result<Arc<Self>> {
        let policies = sqlx::query_as(
            "SELECT category,enabled,min_level,retention_days FROM log_policy ORDER BY category",
        )
        .fetch_all(pool)
        .await?;
        let (sender, receiver) = mpsc::channel(512);
        Ok(Arc::new(Self {
            dropped: AtomicU64::new(0),
            sender,
            receiver: Mutex::new(Some(receiver)),
            policies: RwLock::new(policies),
        }))
    }
    pub fn record(&self, category: &str, level: i16, message: &str, fields: Value) {
        if !self.policies.read().is_ok_and(|policies| {
            policies
                .iter()
                .any(|p| p.category == category && p.enabled && level >= p.min_level)
        }) {
            return;
        }
        if message.len() > 1024 || fields.to_string().len() > 2048 {
            return;
        }
        if self
            .sender
            .try_send(Event {
                category: category.into(),
                level,
                message: message.into(),
                fields,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}
static CAPTURE: OnceLock<Mutex<Option<Weak<Capture>>>> = OnceLock::new();
pub struct CaptureLayer;
pub struct Guard(pub tokio::task::JoinHandle<()>);
impl Drop for Guard {
    fn drop(&mut self) {
        self.0.abort();
    }
}
impl<S: tracing::Subscriber> Layer<S> for CaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let target = event.metadata().target();
        if !target.starts_with("solidmailer::") || target.starts_with("solidmailer::logging") {
            return;
        }
        let Some(capture) = CAPTURE
            .get()
            .and_then(|slot| slot.lock().ok()?.as_ref()?.upgrade())
        else {
            return;
        };
        let mut visitor = Visitor {
            message: String::new(),
            fields: serde_json::Map::new(),
        };
        event.record(&mut visitor);
        let category = category(
            target,
            visitor.fields.get("protocol").and_then(Value::as_str),
        );
        let level = match *event.metadata().level() {
            tracing::Level::ERROR => 40,
            tracing::Level::WARN => 30,
            tracing::Level::INFO => 20,
            _ => 10,
        };
        capture.record(
            category,
            level,
            &visitor.message,
            Value::Object(visitor.fields),
        );
    }
}
fn category(target: &str, protocol: Option<&str>) -> &'static str {
    if target.contains("::smtp")
        || protocol.is_some_and(|p| p.contains("Smtp") || p.contains("Submission"))
    {
        "smtp"
    } else if target.contains("::imap") || protocol.is_some_and(|p| p.contains("Imap")) {
        "imap"
    } else if target.contains("::pop3") || protocol.is_some_and(|p| p.contains("Pop3")) {
        "pop3"
    } else if target.contains("::delivery") {
        "delivery"
    } else if target.contains("::tls") {
        "tls"
    } else if target.contains("::http") || target.contains("::dav") || target.contains("::jmap") {
        "http"
    } else {
        "system"
    }
}
struct Visitor {
    message: String,
    fields: serde_json::Map<String, Value>,
}
fn bounded(value: &dyn std::fmt::Debug) -> String {
    struct Limited(String);
    impl std::fmt::Write for Limited {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            let mut end = s.len().min(512usize.saturating_sub(self.0.len()));
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            self.0.push_str(&s[..end]);
            Ok(())
        }
    }
    use std::fmt::Write;
    let mut buffer = Limited(String::new());
    let _ = write!(buffer, "{value:?}");
    buffer.0
}
impl tracing::field::Visit for Visitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = bounded(value),
            "domain" | "protocol" | "address" | "peer" | "queue_id" => {
                self.fields
                    .insert(field.name().into(), json!(bounded(value)));
            }
            _ => {}
        }
    }
}
pub async fn start(app: Arc<App>) -> tokio::task::JoinHandle<()> {
    *CAPTURE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .expect("log capture lock") = Some(Arc::downgrade(&app.logging));
    let mut receiver = app
        .logging
        .receiver
        .lock()
        .expect("log receiver lock")
        .take()
        .expect("one server logger");
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
        loop {
            interval.tick().await;
            let mut events = Vec::new();
            while events.len() < 256 {
                match receiver.try_recv() {
                    Ok(event) => events.push(event),
                    Err(_) => break,
                }
            }
            let count = events.len() as u64;
            let dropped = app.logging.dropped.swap(0, Ordering::Relaxed);
            if dropped > 0 {
                events.push(Event {
                    category: "system".into(),
                    level: 30,
                    message: "Log events dropped while capture was busy".into(),
                    fields: json!({"count":dropped}),
                });
            }
            // A failed log write must not recursively generate more log writes.
            if app.persist_logs(events).await.is_err() {
                app.logging
                    .dropped
                    .fetch_add(dropped.saturating_add(count), Ordering::Relaxed);
            }
            if let Ok(policies)=sqlx::query_as("SELECT category,enabled,min_level,retention_days FROM log_policy ORDER BY category").fetch_all(&app.pool).await
                && let Ok(mut current)=app.logging.policies.write() { *current=policies; }
        }
    })
}

impl App {
    pub async fn log_settings(&self, actor: &User) -> Result<Settings> {
        self.require_admin(actor).await?;
        let (max_rows, max_bytes) =
            sqlx::query_as("SELECT max_rows,max_bytes FROM log_settings WHERE singleton")
                .fetch_one(&self.pool)
                .await?;
        let categories = sqlx::query_as(
            "SELECT category,enabled,min_level,retention_days FROM log_policy ORDER BY category",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(Settings {
            max_rows,
            max_bytes,
            categories,
        })
    }
    pub async fn set_log_settings(&self, actor: &User, input: Settings) -> Result<Settings> {
        ensure!(
            (100..=100000).contains(&input.max_rows)
                && (1048576..=268435456).contains(&input.max_bytes),
            CoreError::Invalid("Choose 100 to 100000 entries and 1 to 256 MiB".into())
        );
        let mut names = std::collections::HashSet::new();
        ensure!(
            input.categories.len() == CATEGORIES.len()
                && input
                    .categories
                    .iter()
                    .all(|p| CATEGORIES.contains(&p.category.as_str())
                        && names.insert(&p.category)
                        && (1..=365).contains(&p.retention_days)
                        && [10, 20, 30, 40].contains(&p.min_level)),
            CoreError::Invalid(
                "Provide each log category once, valid severity and 1 to 365 retention days".into()
            )
        );
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        sqlx::query("UPDATE log_settings SET max_rows=$1,max_bytes=$2 WHERE singleton")
            .bind(input.max_rows)
            .bind(input.max_bytes)
            .execute(&mut *tx)
            .await?;
        for policy in &input.categories {
            sqlx::query(
                "UPDATE log_policy SET enabled=$2,min_level=$3,retention_days=$4 WHERE category=$1",
            )
            .bind(&policy.category)
            .bind(policy.enabled)
            .bind(policy.min_level)
            .bind(policy.retention_days)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        if let Ok(mut policies) = self.logging.policies.write() {
            *policies = input.categories;
        }
        self.persist_logs(vec![]).await?;
        self.log_settings(actor).await
    }
    pub async fn logs(
        &self,
        actor: &User,
        category: Option<&str>,
        before: Option<i64>,
    ) -> Result<Vec<Entry>> {
        self.logs_scoped(actor, category, before, "").await
    }
    pub(crate) async fn logs_scoped(
        &self,
        actor: &User,
        category: Option<&str>,
        before: Option<i64>,
        domain: &str,
    ) -> Result<Vec<Entry>> {
        self.require_admin(actor).await?;
        ensure!(
            category.is_none_or(|v| CATEGORIES.contains(&v)),
            CoreError::Invalid("Unknown log category".into())
        );
        Ok(sqlx::query_as("SELECT e.id,e.category,e.level,e.message,e.fields,e.created_at FROM server_events e JOIN log_policy p ON e.category=p.category WHERE ($1::text IS NULL OR e.category=$1) AND ($2::bigint IS NULL OR e.id<$2) AND ($3='' OR lower(e.fields->>'domain')=$3 OR EXISTS (SELECT FROM jsonb_each_text(e.fields) f WHERE lower(split_part(f.value,'@',2))=$3)) AND e.created_at>now()-make_interval(days=>p.retention_days) ORDER BY e.id DESC LIMIT 200")
            .bind(category).bind(before).bind(domain).fetch_all(&self.pool).await?)
    }
    pub(crate) async fn persist_logs(&self, events: Vec<Event>) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM log_settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        for e in events {
            sqlx::query("INSERT INTO server_events(category,level,message,fields) SELECT $1,$2,$3,$4 WHERE EXISTS(SELECT 1 FROM log_policy WHERE category=$1 AND enabled AND min_level<=$2)")
                .bind(e.category).bind(e.level).bind(e.message).bind(e.fields).execute(&mut *tx).await?;
        }
        sqlx::query("DELETE FROM server_events e USING log_policy p WHERE e.category=p.category AND e.created_at<now()-make_interval(days=>p.retention_days)").execute(&mut *tx).await?;
        sqlx::query("DELETE FROM server_events WHERE id IN (SELECT id FROM (SELECT id,row_number() OVER(ORDER BY id DESC) n,sum(size_bytes) OVER(ORDER BY id DESC) bytes FROM server_events) ranked,log_settings s WHERE ranked.n>s.max_rows OR ranked.bytes>s.max_bytes)").execute(&mut *tx).await?;
        sqlx::query("DELETE FROM audit_log WHERE created_at<now()-make_interval(days=>(SELECT retention_days FROM log_policy WHERE category='administration')) OR id IN(SELECT id FROM audit_log ORDER BY id DESC OFFSET (SELECT max_rows FROM log_settings WHERE singleton))").execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;
    #[test]
    fn tracing_capture_obeys_levels_and_excludes_sensitive_fields() {
        let (sender, receiver) = mpsc::channel(10);
        let capture = Arc::new(Capture {
            sender,
            receiver: Mutex::new(Some(receiver)),
            dropped: AtomicU64::new(0),
            policies: RwLock::new(vec![Policy {
                category: "system".into(),
                enabled: true,
                min_level: 20,
                retention_days: 7,
            }]),
        });
        *CAPTURE.get_or_init(|| Mutex::new(None)).lock().unwrap() = Some(Arc::downgrade(&capture));
        let subscriber = tracing_subscriber::registry().with(CaptureLayer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target:"solidmailer::server",error="secret-error-text",password="never-store-this",peer="192.0.2.1","Server event");
            tracing::debug!(target:"solidmailer::server","Below configured level");
        });
        let mut receiver = capture.receiver.lock().unwrap().take().unwrap();
        let entry = receiver.try_recv().unwrap();
        assert!(entry.message.contains("Server event"));
        assert!(entry.fields.to_string().contains("192.0.2.1"));
        assert!(
            !entry.fields.to_string().contains("secret")
                && !entry.fields.to_string().contains("password")
        );
        assert!(receiver.try_recv().is_err());
        for _ in 0..11 {
            capture.record("system", 20, "Bounded capture event", json!({}));
        }
        assert_eq!(capture.dropped.load(Ordering::Relaxed), 1);
    }
}
