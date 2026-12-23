//! Browser routing is independent from SMTP identity and native discovery.
use crate::{
    config,
    core::{App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebHost {
    pub hostname: String,
    pub domain: Option<String>,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub logo: String,
    #[serde(default)]
    pub background: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleHost {
    pub hostname: String,
    pub public_https: bool,
}
fn image(uri: &str, max: usize) -> Result<()> {
    if uri.is_empty() {
        return Ok(());
    }
    ensure!(
        uri.len() <= max * 4 / 3 + 64,
        invalid("Use a smaller image")
    );
    let Some((kind, encoded)) = uri.split_once(',') else {
        return Err(invalid("Expected an image"));
    };
    let data = STANDARD
        .decode(encoded)
        .map_err(|_| invalid("Invalid image"))?;
    ensure!(
        data.len() <= max
            && match kind {
                "data:image/png;base64" => data.starts_with(b"\x89PNG\r\n\x1a\n"),
                "data:image/jpeg;base64" => data.starts_with(&[255, 216, 255]),
                "data:image/webp;base64" =>
                    data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP"),
                _ => false,
            },
        invalid("Choose a PNG, JPEG or WebP image")
    );
    Ok(())
}
impl App {
    pub async fn browser_hosts(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let console:Value=sqlx::query_scalar("SELECT jsonb_build_object('hostname',admin_hostname,'public_https',admin_on_https) FROM settings").fetch_one(&self.pool).await?;
        let sites:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('hostname',hostname,'domain',domain,'title',title,'logo',logo<>'','background',background<>'') FROM webmail_hosts ORDER BY hostname").fetch_all(&self.pool).await?;
        Ok(json!({"console":console,"webmail":sites}))
    }
    pub async fn branding(&self, host: &str) -> Result<Value> {
        Ok(sqlx::query_scalar("SELECT to_jsonb(w) FROM webmail_hosts w LEFT JOIN domains d ON w.domain=d.name WHERE hostname=$1 AND (w.domain IS NULL OR d.active)")
           .bind(host).fetch_optional(&self.pool).await?.unwrap_or_else(||json!({})))
    }
    pub async fn set_console_host(&self, actor: &User, input: ConsoleHost) -> Result<()> {
        let name = if input.hostname.trim().is_empty() {
            String::new()
        } else {
            config::domain(&input.hostname).map_err(invalid)?
        };
        ensure!(
            input.public_https
                || self
                    .config
                    .management_https_bind
                    .is_some_and(|a| Some(a) != self.config.https_bind),
            invalid("Keep a separate management listener enabled")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        console_hostname(&mut tx, actor, &name).await?;
        sqlx::query("UPDATE settings SET admin_on_https=$1,panel_management=true,panel_local_only=false,interface_revision=gen_random_uuid() WHERE singleton")
            .bind(input.public_https).execute(&mut *tx).await?;
        crate::web_interfaces::revoke(&mut tx, true).await?;
        tx.commit().await?;
        self.configured.notify_one();
        Ok(())
    }
    pub async fn save_web_host(&self, actor: &User, input: WebHost) -> Result<()> {
        let name = config::domain(&input.hostname).map_err(invalid)?;
        let domain = input
            .domain
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(config::domain)
            .transpose()
            .map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            input.title.len() <= 100 && !input.title.chars().any(char::is_control),
            invalid("Use a shorter site name")
        );
        image(&input.logo, 128 * 1024)?;
        image(&input.background, 1024 * 1024)?;
        let valid:bool=sqlx::query_scalar("SELECT $1<>hostname AND $1<>admin_hostname AND ($2::text IS NULL OR EXISTS(SELECT 1 FROM domains WHERE name=$2 AND active))
           AND NOT EXISTS(SELECT 1 FROM sts_domains WHERE 'mta-sts.'||domain=$1)
           AND (SELECT count(*) FROM webmail_hosts WHERE hostname<>$1)<100 FROM settings")
           .bind(&name).bind(&domain).fetch_one(&mut *tx).await?;
        ensure!(
            valid,
            invalid("Choose a unique webmail hostname and an active domain")
        );
        sqlx::query("INSERT INTO webmail_hosts(hostname,domain,title,logo,background) VALUES($1,$2,$3,$4,$5)
          ON CONFLICT(hostname) DO UPDATE SET domain=$2,title=$3,logo=$4,background=$5")
          .bind(&name).bind(&domain).bind(input.title).bind(input.logo).bind(input.background).execute(&mut *tx).await?;
        directory::audit(&mut tx, actor, "webmail.site", &name).await?;
        cleanup(&mut tx).await?;
        tx.commit().await?;
        self.configured.notify_one();
        Ok(())
    }
    pub async fn remove_web_host(&self, actor: &User, name: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(
            sqlx::query("DELETE FROM webmail_hosts WHERE hostname=$1")
                .bind(name)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1,
            CoreError::NotFound
        );
        directory::audit(&mut tx, actor, "webmail.site.removed", name).await?;
        cleanup(&mut tx).await?;
        tx.commit().await?;
        self.configured.notify_one();
        Ok(())
    }
}
pub(crate) async fn cleanup(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>) -> Result<()> {
    sqlx::query(
        "DELETE FROM host_certificates WHERE hostname NOT IN (SELECT hostname FROM browser_names)",
    )
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE domains SET dns_revision=gen_random_uuid(),dns_passed_at=NULL")
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn console_hostname(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    actor: &User,
    name: &str,
) -> Result<()> {
    let ok=sqlx::query("UPDATE settings SET admin_hostname=$1 WHERE singleton AND ($1='' OR (
        $1<>hostname AND $1<>webmail_hostname AND NOT EXISTS(SELECT 1 FROM webmail_hosts WHERE hostname=$1)
        AND NOT EXISTS(SELECT 1 FROM sts_domains WHERE 'mta-sts.'||domain=$1)))").bind(name).execute(&mut **tx).await?;
    ensure!(
        ok.rows_affected() == 1,
        invalid("Choose a separate admin hostname")
    );
    directory::audit(tx, actor, "admin.hostname", name).await?;
    cleanup(tx).await
}
