use crate::{config::Config, core::App};
use anyhow::{Context, Result, bail, ensure};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use serde::Serialize;
use sqlx::Connection;
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

mod sites;
pub use sites::Action;
pub(crate) use sites::validate_key;
pub struct TlsManager {
    sites: RwLock<Arc<sites::Sites>>,
    config: Config,
    server: RwLock<ActiveConfig>,
    loaded_path: RwLock<PathBuf>,
    writing: Mutex<()>,
    pub challenges: RwLock<HashMap<String, String>>,
}
struct ActiveConfig {
    configuration: Arc<rustls::ServerConfig>,
    channel_binding: Option<[u8; 16]>,
}
fn active_config(certificate: &[u8], key: &[u8]) -> Result<ActiveConfig> {
    Ok(ActiveConfig {
        configuration: Arc::new(make_config(certificate, key)?),
        #[cfg(feature = "exchange")]
        channel_binding: certificate_binding(certificate)?,
        #[cfg(not(feature = "exchange"))]
        channel_binding: None,
    })
}

#[derive(Clone, Serialize)]
pub struct CertificateInfo {
    pub names: Vec<String>,
    pub not_after: i64,
    pub not_before: i64,
    pub issuer: String,
}

// Standalone outbound delivery and CLI work may run before any TLS listener.
pub(crate) fn ensure_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

impl TlsManager {
    pub async fn open(config: &Config) -> Result<Arc<Self>> {
        ensure_crypto_provider();
        let directory = config.data_dir.join("tls");
        fs::create_dir_all(directory.join("versions"))?;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
        if !directory.join("current").exists() {
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
            install_pair(&directory, &cert.pem(), &signing_key.serialize_pem())?;
        }
        let actual = fs::canonicalize(directory.join("current"))?;
        let certificate = fs::read(actual.join("certificate.pem"))?;
        let key = fs::read(actual.join("private-key.pem"))?;
        let server = active_config(&certificate, &key)?;
        Ok(Arc::new(Self {
            config: config.clone(),
            server: RwLock::new(server),
            sites: RwLock::new(Arc::new(HashMap::new())),
            loaded_path: RwLock::new(actual),
            writing: Mutex::new(()),
            challenges: RwLock::new(HashMap::new()),
        }))
    }

    pub async fn server_config(&self, http: bool) -> Arc<rustls::ServerConfig> {
        self.server_parameters(http).await.0
    }
    pub async fn server_parameters(
        &self,
        http: bool,
    ) -> (Arc<rustls::ServerConfig>, Option<[u8; 16]>) {
        if let Err(error) = self.refresh().await {
            tracing::error!(error=%error,"Cannot load replacement certificate");
        }
        let active = self.server.read().await;
        let mut config = (*active.configuration).clone();
        if http {
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            let sites = self.sites.read().await.clone();
            if !sites.is_empty() {
                config.cert_resolver = Arc::new(sites::Resolver {
                    sites,
                    default: config.cert_resolver.clone(),
                });
            }
        }
        (Arc::new(config), active.channel_binding)
    }

    async fn refresh(&self) -> Result<()> {
        let actual = fs::canonicalize(self.config.data_dir.join("tls/current"))?;
        if *self.loaded_path.read().await == actual {
            return Ok(());
        }
        let _lock = self.writing.lock().await;
        let actual = fs::canonicalize(self.config.data_dir.join("tls/current"))?;
        if *self.loaded_path.read().await != actual {
            let server = active_config(
                &fs::read(actual.join("certificate.pem"))?,
                &fs::read(actual.join("private-key.pem"))?,
            )?;
            *self.server.write().await = server;
            *self.loaded_path.write().await = actual;
        }
        Ok(())
    }

    pub fn info(&self) -> Result<CertificateInfo> {
        let actual = fs::canonicalize(self.config.data_dir.join("tls/current"))?;
        certificate_info(&fs::read(actual.join("certificate.pem"))?)
    }

    pub async fn install(&self, certificate: &str, key: &str, hostname: &str) -> Result<()> {
        self.install_for_hosts(certificate, key, hostname, "").await
    }
    pub async fn install_for_hosts(
        &self,
        certificate: &str,
        key: &str,
        hostname: &str,
        webmail: &str,
    ) -> Result<()> {
        let _lock = self.writing.lock().await;
        let server = active_config(certificate.as_bytes(), key.as_bytes())?;
        let information = certificate_info(certificate.as_bytes())?;
        let now = chrono::Utc::now().timestamp();
        ensure!(
            information.not_before <= now + 300 && information.not_after > now + 86400,
            "certificate is not currently valid for at least one day"
        );
        ensure!(
            information
                .names
                .iter()
                .any(|name| name_matches(name, hostname)),
            "certificate does not cover the configured server hostname"
        );
        ensure!(
            webmail.is_empty()
                || information
                    .names
                    .iter()
                    .any(|name| name_matches(name, webmail)),
            "certificate must also cover the webmail hostname {webmail}"
        );
        install_pair(&self.config.data_dir.join("tls"), certificate, key)?;
        *self.server.write().await = server;
        *self.loaded_path.write().await =
            fs::canonicalize(self.config.data_dir.join("tls/current"))?;
        Ok(())
    }

    async fn obtain(&self, app: &App, hostname: &str, webmail: &str) -> Result<(String, String)> {
        let mut cleanup = Vec::new();
        let issued = tokio::time::timeout(
            Duration::from_secs(300),
            self.order(app, hostname, webmail, &mut cleanup),
        )
        .await;
        self.challenges.write().await.clear();
        if let Err(e) = app.clear_challenges(&cleanup).await {
            tracing::warn!(error=%e,"DNS challenge cleanup pending");
        }
        issued.context("certificate order timed out")?
    }
    async fn order(
        &self,
        app: &App,
        hostname: &str,
        webmail: &str,
        cleanup: &mut Vec<String>,
    ) -> Result<(String, String)> {
        let path = self.config.data_dir.join("tls/acme-account.json");
        let account = if path.exists() {
            let credentials: AccountCredentials = serde_json::from_slice(&fs::read(&path)?)?;
            Account::builder()?.from_credentials(credentials).await?
        } else {
            let (account, credentials) = Account::builder()?
                .create(
                    &NewAccount {
                        contact: &[],
                        terms_of_service_agreed: true,
                        only_return_existing: false,
                    },
                    LetsEncrypt::Production.url().to_owned(),
                    None,
                )
                .await?;
            write_private(&path, &serde_json::to_vec(&credentials)?)?;
            account
        };
        let names = order_names(hostname, webmail);
        let mut order = account.new_order(&NewOrder::new(&names)).await?;
        let mut tokens = Vec::new();
        let result = async {
            let mut authorizations = order.authorizations();
            while let Some(authorization) = authorizations.next().await {
                let mut authorization = authorization?;
                match authorization.status {
                    AuthorizationStatus::Valid => continue,
                    AuthorizationStatus::Pending => {}
                    _ => bail!("certificate authorization is not pending or valid"),
                }
                let identifier=authorization.identifier().to_string();
                let subject=identifier.trim_start_matches("*.");
                ensure!([hostname,webmail].iter().any(|h|h.trim_start_matches("*.")==subject),"Unexpected ACME name");
                let dns:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM domain_automation a JOIN domains d ON a.domain=d.name AND d.active WHERE a.certificate<>'off' AND ($1=a.domain OR right($1,length(a.domain)+1)='.'||a.domain))").bind(subject).fetch_one(&app.pool).await?;
                if dns{
                    let mut challenge=authorization.challenge(ChallengeType::Dns01).context("DNS-01 unavailable")?;
                    let name=format!("_acme-challenge.{subject}");
                    let value=challenge.key_authorization().dns_value();
                    cleanup.push(app.create_challenge(&name,&value).await?);
                    loop{
                        let resolver=hickory_resolver::TokioResolver::builder_tokio()?.build()?;
                        if crate::dns::lookup(&resolver,&name,hickory_resolver::proto::rr::RecordType::TXT).await.is_ok_and(|values|values.iter().any(|item|crate::dns::txt(item)==value)){break}
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                    challenge.set_ready().await?;
                    continue;
                }
                ensure!(self.config.acme_bind.is_some() && !identifier.starts_with("*."),"HTTP validation unavailable");
                let mut challenge = authorization
                    .challenge(ChallengeType::Http01)
                    .context("certificate authority did not offer HTTP-01")?;
                let token = challenge.token.clone();
                let value = challenge.key_authorization().as_str().to_string();
                self.challenges.write().await.insert(token.clone(), value);
                tokens.push(token);
                challenge.set_ready().await?;
            }
            drop(authorizations);
            let state = order.poll_ready(&RetryPolicy::default()).await?;
            ensure!(
                state == OrderStatus::Ready,
                "certificate validation did not complete successfully"
            );
            let private = order.finalize().await?;
            let certificate = order.poll_certificate(&RetryPolicy::default()).await?;
            Ok((certificate, private))
        }
        .await;
        let mut challenges = self.challenges.write().await;
        for token in tokens {
            challenges.remove(&token);
        }
        result
    }
}

fn order_names(hostname: &str, webmail: &str) -> Vec<Identifier> {
    [hostname, webmail]
        .into_iter()
        .filter(|name| !name.is_empty())
        .map(|name| Identifier::Dns(name.to_owned()))
        .collect()
}

/// A session lock on a dedicated connection survives an ACME network wait
/// without holding a runtime pool slot or an idle transaction open.
pub async fn try_order_lock(app: &App) -> Result<Option<sqlx::PgConnection>> {
    let mut connection = crate::db::maintenance(&app.config).await?;
    let locked: bool = tokio::time::timeout(
        Duration::from_secs(10),
        sqlx::query_scalar("SELECT pg_try_advisory_lock(833742913)").fetch_one(&mut connection),
    )
    .await
    .context("certificate coordination timed out")??;
    if locked {
        Ok(Some(connection))
    } else {
        connection.close().await?;
        Ok(None)
    }
}

pub async fn maintain(app: Arc<App>, tls: Arc<TlsManager>) {
    let mut failures = 0u32;
    let mut retry_at = tokio::time::Instant::now();
    loop {
        let work = async {
            let mut settings = app.settings().await?;
            if !settings.webmail_hostname.is_empty()
                && sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM host_certificates WHERE hostname=$1)",
                )
                .bind(&settings.webmail_hostname)
                .fetch_one(&app.pool)
                .await?
            {
                settings.webmail_hostname.clear();
            }
            if !settings.configured || settings.tls_mode != "automatic" {
                return Ok::<_, anyhow::Error>(false);
            }
            let due = settings.tls_status == "pending"
                || tls
                    .info()
                    .map(|info| {
                        info.not_after < chrono::Utc::now().timestamp() + 30 * 86400
                            || (!settings.webmail_hostname.is_empty()
                                && !info
                                    .names
                                    .iter()
                                    .any(|name| name_matches(name, &settings.webmail_hostname)))
                            || !info
                                .names
                                .iter()
                                .any(|name| name_matches(name, &settings.hostname))
                    })
                    .unwrap_or(true);
            if !due {
                return Ok(false);
            }
            if settings.tls_status != "pending" && tokio::time::Instant::now() < retry_at {
                return Ok(false);
            }
            let Some(mut coordination) = try_order_lock(&app).await? else {
                return Ok(false);
            };
            let issued = tls
                .obtain(&app, &settings.hostname, &settings.webmail_hostname)
                .await;
            tokio::time::timeout(Duration::from_secs(10), coordination.ping())
                .await
                .context("certificate coordination check timed out")??;
            let mut transaction = app.pool.begin().await?;
            let result = finalize_order(&mut transaction, &tls, &settings, issued).await;
            // Persist an error status too; rolling back would hide it from the panel.
            transaction.commit().await?;
            coordination.close().await?;
            result
        }
        .await;
        match work {
            Ok(true) => {
                failures = 0;
                retry_at = tokio::time::Instant::now();
            }
            Ok(false) => {}
            Err(error) => {
                failures = failures.saturating_add(1);
                let description = error.to_string().chars().take(1000).collect::<String>();
                tracing::warn!(error=%description,"automatic TLS is pending; check hostname DNS and validation settings");
                retry_at = tokio::time::Instant::now()
                    + Duration::from_secs(
                        (60u64.saturating_mul(2u64.pow(failures.min(6)))).min(3600),
                    );
            }
        }
        if let Err(e) = tls.renew_site(&app).await {
            tracing::warn!(error=%e,"Additional HTTPS certificate renewal pending");
        }
        tokio::select! { _=tokio::time::sleep(Duration::from_secs(60))=>{}, _=app.configured.notified()=>{} }
    }
}

/// Only fence the final local installation, never a network ACME order. A
/// hostname/mode change makes the old result obsolete, including its errors.
pub async fn finalize_order(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tls: &TlsManager,
    expected: &crate::model::Settings,
    issued: Result<(String, String)>,
) -> Result<bool> {
    let current: (String, String, String) = sqlx::query_as(
        "SELECT hostname,tls_mode,CASE WHEN EXISTS(SELECT 1 FROM host_certificates WHERE hostname=webmail_hostname) THEN '' ELSE webmail_hostname END FROM settings WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut **transaction)
    .await?;
    if current
        != (
            expected.hostname.clone(),
            "automatic".to_string(),
            expected.webmail_hostname.clone(),
        )
    {
        return Ok(false);
    }
    let result = match issued {
        Ok((certificate, key)) => {
            tls.install_for_hosts(
                &certificate,
                &key,
                &expected.hostname,
                &expected.webmail_hostname,
            )
            .await
        }
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => {
            sqlx::query("UPDATE settings SET tls_status='ready',tls_error=NULL WHERE singleton")
                .execute(&mut **transaction)
                .await?;
            Ok(true)
        }
        Err(error) => {
            let description = error.to_string().chars().take(1000).collect::<String>();
            sqlx::query("UPDATE settings SET tls_status='error',tls_error=$1 WHERE singleton")
                .bind(description)
                .execute(&mut **transaction)
                .await?;
            Err(error)
        }
    }
}

fn name_matches(pattern: &str, hostname: &str) -> bool {
    if pattern.eq_ignore_ascii_case(hostname) {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        return hostname
            .split_once('.')
            .is_some_and(|(first, rest)| !first.is_empty() && rest.eq_ignore_ascii_case(suffix));
    }
    false
}

fn make_config(certificate: &[u8], key: &[u8]) -> Result<rustls::ServerConfig> {
    let certs =
        CertificateDer::pem_slice_iter(certificate).collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(!certs.is_empty(), "certificate chain is empty");
    let key = PrivateKeyDer::from_pem_slice(key).context("private key is missing or invalid")?;
    Ok(rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?)
}

#[cfg(feature = "exchange")]
fn certificate_binding(pem: &[u8]) -> Result<Option<[u8; 16]>> {
    use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
    use x509_parser::signature_algorithm::SignatureAlgorithm;
    let der = CertificateDer::pem_slice_iter(pem)
        .next()
        .context("certificate chain is empty")??;
    let (_, certificate) = X509Certificate::from_der(&der)
        .map_err(|_| anyhow::anyhow!("certificate cannot be parsed"))?;
    let mut oid = certificate.signature_algorithm.algorithm.to_id_string();
    if let Ok(SignatureAlgorithm::RSASSA_PSS(parameters)) =
        SignatureAlgorithm::try_from(&certificate.signature_algorithm)
    {
        oid = parameters.hash_algorithm_oid().to_id_string();
    }
    let digest = match oid.as_str() {
        // RFC 5929 substitutes SHA-256 for MD5 and SHA-1 signatures.
        "1.2.840.113549.1.1.4"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.10045.4.1"
        | "1.3.14.3.2.26"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.10045.4.3.2"
        | "2.16.840.1.101.3.4.2.1" => Sha256::digest(der.as_ref()).to_vec(),
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" | "2.16.840.1.101.3.4.2.2" => {
            Sha384::digest(der.as_ref()).to_vec()
        }
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" | "2.16.840.1.101.3.4.2.3" => {
            Sha512::digest(der.as_ref()).to_vec()
        }
        "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" | "2.16.840.1.101.3.4.2.4" => {
            Sha224::digest(der.as_ref()).to_vec()
        }
        _ => return Ok(None),
    };
    Ok(Some(crate::exchange::channel_binding(&digest)))
}

fn certificate_info(pem: &[u8]) -> Result<CertificateInfo> {
    let der = CertificateDer::pem_slice_iter(pem)
        .next()
        .context("certificate is empty")??;
    let (_, cert) =
        X509Certificate::from_der(&der).map_err(|_| anyhow::anyhow!("invalid certificate"))?;
    let names = cert
        .subject_alternative_name()?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    x509_parser::extensions::GeneralName::DNSName(value) => {
                        Some((*value).to_string())
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(CertificateInfo {
        names,
        not_after: cert.validity().not_after.timestamp(),
        not_before: cert.validity().not_before.timestamp(),
        issuer: cert.issuer().to_string(),
    })
}

pub(crate) fn install_pair(directory: &Path, certificate: &str, key: &str) -> Result<()> {
    make_config(certificate.as_bytes(), key.as_bytes())?;
    let name = Uuid::new_v4().to_string();
    let version = directory.join("versions").join(&name);
    fs::create_dir_all(&version)?;
    fs::set_permissions(&version, fs::Permissions::from_mode(0o700))?;
    write_private(&version.join("certificate.pem"), certificate.as_bytes())?;
    write_private(&version.join("private-key.pem"), key.as_bytes())?;
    let pointer = directory.join(format!(".current-{name}"));
    symlink(PathBuf::from("versions").join(&name), &pointer)?;
    fs::rename(pointer, directory.join("current"))?;
    OpenOptions::new().read(true).open(directory)?.sync_all()?;
    Ok(())
}

fn write_private(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().context("invalid private file path")?;
    let temporary = parent.join(format!(".private-{}", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::rename(temporary, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn automatic_orders_include_only_configured_names() {
        let mail = "mx.example.net";
        let client = "webmail.example.org";
        assert_eq!(order_names(mail, ""), vec![Identifier::Dns(mail.into())]);
        assert_eq!(
            order_names(mail, client),
            vec![Identifier::Dns(mail.into()), Identifier::Dns(client.into())]
        );
    }
    #[test]
    fn wildcard_covers_exactly_one_label() {
        assert!(name_matches("*.example.com", "mail.example.com"));
        assert!(!name_matches("*.example.com", "a.mail.example.com"));
        assert!(!name_matches("*.example.com", "example.com"));
        assert!(!name_matches("*.example.com", "mailexample.com"));
    }
    #[tokio::test]
    async fn private_certificate_installation_checks_the_hostname() {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: directory.path().to_path_buf(),
            ..Config::default()
        };
        let tls = TlsManager::open(&config).await.unwrap();
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["mail.example.com".into()]).unwrap();
        assert!(
            tls.install(
                &cert.pem(),
                &signing_key.serialize_pem(),
                "wrong.example.com"
            )
            .await
            .is_err()
        );
        tls.install(
            &cert.pem(),
            &signing_key.serialize_pem(),
            "mail.example.com",
        )
        .await
        .unwrap();
        assert_eq!(tls.info().unwrap().names, vec!["mail.example.com"]);
    }
}
