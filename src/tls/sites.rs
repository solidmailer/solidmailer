use super::*;
use crate::{
    core::{CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub(super) type Sites = HashMap<String, Arc<CertifiedKey>>;
#[derive(Debug)]
pub(super) struct Resolver {
    pub sites: Arc<Sites>,
    pub default: Arc<dyn ResolvesServerCert>,
}
impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if let Some(name) = hello.server_name()
            && let Some(key) = self.sites.get(&name.to_ascii_lowercase())
        {
            return Some(key.clone());
        }
        if let Some((_, suffix)) = hello.server_name().and_then(|n| n.split_once('.'))
            && let Some(key) = self
                .sites
                .get(&format!("*.{}", suffix.to_ascii_lowercase()))
        {
            return Some(key.clone());
        }
        self.default.resolve(hello)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub action: String,
    #[serde(default)]
    pub accept_acme_terms: bool,
    #[serde(default)]
    pub certificate: String,
    #[serde(default)]
    pub private_key: String,
}
fn purpose(host: &str) -> String {
    format!("tls.host.{host}")
}
pub(crate) async fn validate_key(
    connection: &mut sqlx::PgConnection,
    key: Option<&crate::credentials::Key>,
) -> Result<()> {
    if sqlx::query_scalar::<_, bool>("SELECT to_regclass('host_certificates') IS NOT NULL")
        .fetch_one(&mut *connection)
        .await?
    {
        for (host, encrypted) in sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT hostname,encrypted_key FROM host_certificates WHERE encrypted_key IS NOT NULL",
        )
        .fetch_all(&mut *connection)
        .await?
        {
            let _ = key
                .context("Restore the TLS credential key")?
                .unprotect(&purpose(&host), &encrypted)?;
        }
    }
    Ok(())
}
fn certified(chain: &[u8], key: &[u8]) -> Result<CertifiedKey> {
    let certs =
        CertificateDer::pem_slice_iter(chain).collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key)?;
    Ok(CertifiedKey::from_der(
        certs,
        key,
        &rustls::crypto::aws_lc_rs::default_provider(),
    )?)
}
impl TlsManager {
    pub async fn load_sites(&self, app: &App) -> Result<()> {
        let keys: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
            "SELECT hostname,certificate,encrypted_key FROM host_certificates
              WHERE certificate IS NOT NULL AND hostname IN (SELECT hostname FROM browser_names)",
        )
        .fetch_all(&app.pool)
        .await?;
        let mut sites = HashMap::new();
        for (host, cert, encrypted) in keys {
            let key = app.credential_key.unprotect(&purpose(&host), &encrypted)?;
            sites.insert(host, Arc::new(certified(cert.as_bytes(), &key)?));
        }
        *self.sites.write().await = Arc::new(sites);
        Ok(())
    }
    pub async fn certificates(&self, app: &App, actor: &User) -> Result<Value> {
        app.require_admin(actor).await?;
        let entries:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('hostname',n.hostname,'mode',COALESCE(c.mode,'default'),
            'automated',coalesce(c.automated,false),'status',COALESCE(c.status,'default'),'expires',c.expires_at,'next',c.next_order)
            FROM browser_names n LEFT JOIN host_certificates c ON n.hostname=c.hostname ORDER BY n.hostname").fetch_all(&app.pool).await?;
        let history: Vec<Value> = sqlx::query_scalar(
            "SELECT to_jsonb(h) FROM certificate_history h ORDER BY id DESC LIMIT 100",
        )
        .fetch_all(&app.pool)
        .await?;
        let info = self.info()?;
        let setting = app.settings().await?;
        let der = CertificateDer::pem_slice_iter(&fs::read(app.config.tls_certificate())?)
            .next()
            .context("No active certificate")??;
        use sha2::{Digest, Sha256};
        let cert = X509Certificate::from_der(der.as_ref())
            .map_err(|_| invalid("Invalid certificate"))?
            .1;
        let tlsa = format!(
            "_25._tcp.{} IN TLSA 3 1 1 {}",
            setting.hostname,
            hex::encode(Sha256::digest(cert.public_key().raw))
        );
        Ok(
            json!({"primary":info,"hostname":setting.hostname,"tlsa":tlsa,"mode":setting.tls_mode,"status":setting.tls_status,"sites":entries,"history":history}),
        )
    }
    pub async fn certificate_action(
        &self,
        app: &App,
        actor: &User,
        name: &str,
        input: Action,
    ) -> Result<()> {
        let name = if let Some(domain) = name.strip_prefix("*.") {
            ensure!(
                input.action == "renew",
                invalid("Manage wildcard certificates in domain automation")
            );
            format!("*.{}", crate::config::domain(domain).map_err(invalid)?)
        } else {
            crate::config::domain(name).map_err(invalid)?
        };
        let mut tx = app.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let (primary, automatic): (String, bool) =
            sqlx::query_as("SELECT hostname,tls_mode='automatic' FROM settings")
                .fetch_one(&mut *tx)
                .await?;
        if primary == name {
            ensure!(
                input.action == "renew" && automatic,
                invalid("Enable automatic TLS in server settings first")
            );
            sqlx::query("UPDATE settings SET tls_status='pending',tls_error=NULL")
                .execute(&mut *tx)
                .await?;
        } else {
            ensure!(
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM browser_names WHERE hostname=$1)"
                )
                .bind(&name)
                .fetch_one(&mut *tx)
                .await?,
                CoreError::NotFound
            );
            match input.action.as_str() {
                "automatic" => {
                    ensure!(
                        input.accept_acme_terms && self.config.acme_bind.is_some(),
                        invalid("Accept the Let's Encrypt terms and enable HTTP validation")
                    );
                    sqlx::query("INSERT INTO host_certificates(hostname,mode) VALUES($1,'automatic') ON CONFLICT(hostname)
                        DO UPDATE SET mode='automatic',revision=gen_random_uuid(),next_order=now(),status='pending'").bind(&name).execute(&mut *tx).await?;
                }
                "renew" => {
                    ensure!(sqlx::query("UPDATE host_certificates SET next_order=now(),status='pending',revision=gen_random_uuid() WHERE hostname=$1 AND mode='automatic'").bind(&name).execute(&mut *tx).await?.rows_affected()==1,invalid("Enable automatic TLS first"));
                }
                "import" => {
                    store(
                        app,
                        &mut tx,
                        &name,
                        "manual",
                        &input.certificate,
                        &input.private_key,
                    )
                    .await?
                }
                "default" => {
                    sqlx::query("DELETE FROM host_certificates WHERE hostname=$1")
                        .bind(&name)
                        .execute(&mut *tx)
                        .await?;
                }
                _ => return Err(invalid("Invalid certificate operation")),
            }
            sqlx::query("INSERT INTO certificate_history(hostname,result) VALUES($1,$2)")
                .bind(&name)
                .bind(&input.action)
                .execute(&mut *tx)
                .await?;
        }
        directory::audit(&mut tx, actor, &format!("tls.{}", input.action), &name).await?;
        tx.commit().await?;
        self.load_sites(app).await?;
        app.configured.notify_one();
        Ok(())
    }
    pub(super) async fn renew_site(&self, app: &App) -> Result<()> {
        app.sync_certificates().await?;
        self.load_sites(app).await?;
        let due:Option<(String,Uuid)>=sqlx::query_as("SELECT hostname,revision FROM host_certificates WHERE mode='automatic' AND next_order<=now()
            AND hostname IN (SELECT hostname FROM browser_names) ORDER BY next_order LIMIT 1").fetch_optional(&app.pool).await?;
        let Some((name, revision)) = due else {
            return Ok(());
        };
        let Some(mut lock) = try_order_lock(app).await? else {
            return Ok(());
        };
        let issued = self.obtain(app, &name, "").await;
        self.challenges.write().await.clear();
        lock.ping().await?;
        let mut tx = app.pool.begin().await?;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM host_certificates WHERE hostname=$1 AND revision=$2
          AND hostname IN (SELECT hostname FROM browser_names) FOR UPDATE)",
        )
        .bind(&name)
        .bind(revision)
        .fetch_one(&mut *tx)
        .await?
        {
            return Ok(());
        }
        let result = match issued {
            Ok((chain, key)) => store(app, &mut tx, &name, "automatic", &chain, &key).await,
            _ => Err(anyhow::anyhow!(
                "Check public DNS and certificate validation"
            )),
        };
        if result.is_err() {
            sqlx::query("UPDATE host_certificates SET status='error',next_order=now()+interval '1 hour' WHERE hostname=$1").bind(&name).execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO certificate_history(hostname,result) VALUES($1,$2)")
            .bind(&name)
            .bind(if result.is_ok() { "ready" } else { "error" })
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        lock.close().await?;
        self.load_sites(app).await?;
        result
    }
}
async fn store(
    app: &App,
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    host: &str,
    mode: &str,
    chain: &str,
    key: &str,
) -> Result<()> {
    let info =
        certificate_info(chain.as_bytes()).map_err(|_| invalid("Check certificate chain"))?;
    let now = chrono::Utc::now().timestamp();
    ensure!(
        info.not_before <= now + 300
            && info.not_after > now + 86400
            && info.names.iter().any(|n| name_matches(n, host)),
        invalid("Check certificate hostname and expiration")
    );
    certified(chain.as_bytes(), key.as_bytes())
        .map_err(|_| invalid("Check certificate and private key"))?;
    let encrypted = app.credential_key.protect(&purpose(host), key.as_bytes())?;
    sqlx::query("INSERT INTO host_certificates(hostname,mode,certificate,encrypted_key,expires_at,status,next_order)
       VALUES($1,$2,$3,$4,to_timestamp($5),'ready',greatest(now()+interval '1 hour',to_timestamp($5)-interval '30 days'))
       ON CONFLICT(hostname) DO UPDATE SET automated=host_certificates.automated AND $2='automatic',mode=$2,revision=gen_random_uuid(),certificate=$3,encrypted_key=$4,expires_at=excluded.expires_at,status='ready',next_order=excluded.next_order")
       .bind(host).bind(mode).bind(chain).bind(encrypted).bind(info.not_after as f64).execute(&mut **tx).await?;
    Ok(())
}
