//! Domain automation is opt-in. Scheduled DKIM changes only publish the staged selector.
use crate::{
    config,
    core::{App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub certificate: String,
    #[serde(default)]
    pub accept_acme_terms: bool,
    pub monitor: bool,
    pub rotation_days: i32,
}
impl App {
    pub async fn automation(&self, actor: &User, domain: &str) -> Result<Value> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('certificate',coalesce(a.certificate,'off'),'monitor',coalesce(a.monitor,false),
            'rotation_days',coalesce(a.rotation_days,0),'checked_at',checked_at,'problem',problem,
            'next_rotation',CASE WHEN rotation_days>0 THEN rotated_at+make_interval(days=>rotation_days) END)
            FROM domains d LEFT JOIN domain_automation a ON a.domain=d.name WHERE d.name=$1")
            .bind(domain).fetch_optional(&self.pool).await?.ok_or(CoreError::NotFound)?)
    }
    pub async fn set_automation(&self, actor: &User, domain: &str, p: Settings) -> Result<()> {
        let domain = config::domain(domain).map_err(invalid)?;
        ensure!(
            matches!(p.certificate.as_str(), "off" | "services" | "wildcard")
                && (p.rotation_days == 0 || (30..=730).contains(&p.rotation_days)),
            invalid("Choose a valid certificate mode and rotation interval")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT FROM domains WHERE name=$1 AND active)"
            )
            .bind(&domain)
            .fetch_one(&mut *tx)
            .await?,
            CoreError::NotFound
        );
        ensure!(
            p.certificate == "off" || p.accept_acme_terms,
            invalid("Accept the Let's Encrypt subscriber agreement")
        );
        if p.certificate != "off" || p.rotation_days > 0 {
            ensure!(
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT FROM external_integrations WHERE provider='cloudflare')"
                )
                .fetch_one(&mut *tx)
                .await?,
                invalid("Connect Cloudflare first")
            );
        }
        sqlx::query("INSERT INTO domain_automation(domain,certificate,rotation_days,monitor,operator_id) VALUES($1,$2,$3,$4,$5)
            ON CONFLICT(domain) DO UPDATE SET certificate=$2,rotation_days=$3,monitor=$4,operator_id=$5,revision=gen_random_uuid(),next_run=now(),problem=NULL")
            .bind(&domain).bind(&p.certificate).bind(p.rotation_days).bind(p.monitor).bind(actor.id).execute(&mut *tx).await?;
        directory::audit(&mut tx, actor, "domain.automation", &domain).await?;
        tx.commit().await?;
        self.sync_certificates().await?;
        self.configured.notify_one();
        Ok(())
    }
    pub(crate) async fn sync_certificates(&self) -> Result<()> {
        sqlx::query(
            "INSERT INTO host_certificates(hostname,mode,automated)
            SELECT hostname,'automatic',true FROM automated_names ON CONFLICT(hostname) DO NOTHING",
        )
        .execute(&self.pool)
        .await?;
        sqlx::query("DELETE FROM host_certificates WHERE automated AND hostname NOT IN (SELECT hostname FROM automated_names)").execute(&self.pool).await?;
        Ok(())
    }
    async fn rollover(&self, actor: &User, domain: &str, revision: Uuid) -> Result<()> {
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM dkim_rotation WHERE domain=$1 AND retire_at IS NULL)",
        )
        .bind(domain)
        .fetch_one(&self.pool)
        .await?
        {
            self.rotate_dkim(actor, domain, "stage").await?;
        }
        let (selector,key):(String,String)=sqlx::query_as("SELECT selector,public_key FROM dkim_rotation r JOIN domain_automation a USING(domain) WHERE domain=$1 AND retire_at IS NULL AND revision=$2 AND rotation_days>0").bind(domain).bind(revision).fetch_one(&self.pool).await?;
        let record = crate::dns::Record {
            kind: "TXT".into(),
            name: format!("{selector}._domainkey.{domain}"),
            content: format!("v=DKIM1; k=rsa; p={key}"),
            priority: None,
        };
        self.publish_selector(&record).await?;
        // The same verifier as manual activation requires a unique matching public DNS answer.
        self.rotate_dkim(actor, domain, "activate").await?;
        Ok(())
    }

    pub async fn run_automation(&self) -> Result<()> {
        let Some(row)=sqlx::query("WITH due AS (SELECT a.domain FROM domain_automation a JOIN domains d ON a.domain=d.name WHERE d.active AND next_run<=now() AND (monitor OR rotation_days>0) ORDER BY next_run LIMIT 1 FOR UPDATE OF a SKIP LOCKED)
            UPDATE domain_automation a SET next_run=now()+interval '1 hour' FROM due WHERE a.domain=due.domain
            RETURNING a.domain,a.operator_id,revision,monitor,snapshot,rotation_days>0 AND rotated_at+make_interval(days=>rotation_days)<=now() AS rotate").fetch_optional(&self.pool).await? else{return Ok(())};
        let domain: String = row.get("domain");
        let revision: Uuid = row.get("revision");
        let mut problem = None;
        let mut changed = false;
        let mut snapshot = None;
        let actor = if let Some(id) = row.get::<Option<Uuid>, _>("operator_id") {
            self.server_admin(id).await.ok()
        } else {
            None
        };
        if let Some(actor) = actor {
            if row.get::<bool, _>("rotate")
                && self.rollover(&actor, &domain, revision).await.is_err()
            {
                problem = Some(
                    "DKIM rotation pending. Check the Cloudflare connection and public selector.",
                );
            }
            if row.get::<bool, _>("monitor") {
                match self.check_dns(&actor, &domain).await {
                    Ok(report) => {
                        let mut observed = std::collections::BTreeMap::new();
                        for mut check in report.checks {
                            check.observed.sort();
                            observed.insert(
                                format!("{} {}", check.kind, check.name),
                                json!([check.status, check.observed]),
                            );
                        }
                        let value = json!(observed);
                        changed = row
                            .get::<Option<Value>, _>("snapshot")
                            .is_some_and(|old| old != value);
                        snapshot = Some(value);
                        if !report.passed {
                            problem
                                .get_or_insert("DNS checks failed. Review the domain's records.");
                        }
                    }
                    Err(_) => {
                        problem.get_or_insert("DNS lookup unavailable. The server will retry.");
                    }
                }
            }
        } else {
            problem = Some("Save the automation settings with an active administrator.");
        }
        let current=sqlx::query("UPDATE domain_automation SET snapshot=coalesce($3,snapshot),checked_at=now(),problem=$4,next_run=now()+CASE WHEN $4::text IS NULL THEN interval '6 hours' ELSE interval '1 hour' END WHERE domain=$1 AND revision=$2")
            .bind(&domain).bind(revision).bind(snapshot).bind(problem).execute(&self.pool).await?;
        if current.rows_affected() == 1 && (changed || problem.is_some()) {
            let reason =
                problem.unwrap_or("The observed DNS records changed. All current checks pass.");
            self.logging.record(
                "dns",
                if problem.is_some() { 30 } else { 20 },
                reason,
                json!({"domain":domain,"changed":changed}),
            );
            self.alert(
                None,
                &format!(
                    "DNS {} · {domain}",
                    if problem.is_some() {
                        "warning"
                    } else {
                        "change"
                    }
                ),
                reason,
            )
            .await?;
        }
        Ok(())
    }
}

// DNS resolution can wait for remote servers. Keep delivery cleanup and alerts independent.
pub(crate) async fn worker(app: std::sync::Arc<App>) {
    loop {
        if let Err(e) = app.clear_challenges(&[]).await {
            tracing::warn!(error=%e,"DNS cleanup pending");
        }
        if let Err(e) = app.run_automation().await {
            tracing::warn!(error=%e,"Domain automation pending");
        }
        if let Err(e) = app.scheduled_diagnostics().await {
            tracing::warn!(error=%e,"Scheduled diagnostics failed");
        }
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
    }
}
