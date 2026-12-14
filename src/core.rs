use crate::{
    auth,
    config::{self, Config},
    db, mail,
    model::{DavNode, Mailbox, Message, Settings, Setup, User},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use mail_auth::{
    crypto::{RsaKey, Sha256},
    dkim::DkimSigner,
    headers::HeaderWriter,
};
use sha2::{Digest, Sha256 as Digest256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    sync::{Arc, Mutex},
};
use tokio::sync::{Notify, Semaphore, broadcast};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("Authentication required")]
    Unauthorized,
    #[error("Permission denied")]
    Forbidden,
    #[error("Object not found")]
    NotFound,
    #[error("Object already exists or state has changed")]
    Conflict,
    #[error("Mailbox quota exceeded")]
    Quota,
    #[error("{0}")]
    Invalid(String),
    #[error("Too many authentication attempts; retry later")]
    RateLimited,
}

#[derive(Clone, Debug)]
pub struct ChangeNotice {
    pub owner: Uuid,
    pub seq: i64,
    pub entity: String,
}

pub struct App {
    pub config: Config,
    pub pool: PgPool,
    // Pool reaping must never make an idle, live server appear offline to the
    // recovery CLI. A raw session has no pool lifetime/idle eviction policy.
    _database_lease: Mutex<sqlx::PgConnection>,
    pub changes: broadcast::Sender<ChangeNotice>,
    pub configured: Notify,
    pub auth_slots: Semaphore,
    pub transfer_slots: Arc<Semaphore>,
    pub transfer_capacity: usize,
    pub cpu_slots: Arc<Semaphore>,
    pub request_bytes: Arc<Semaphore>,
    pub jmap_json_bytes: Arc<Semaphore>,
    pub memory_capacity: usize,
    pub connections: Arc<Semaphore>,
    #[cfg(feature = "exchange")]
    pub(crate) long_polls: Arc<Semaphore>,
    #[cfg(feature = "exchange")]
    pub(crate) exchange_ping_devices: Mutex<HashSet<(Uuid, String)>>,
    #[cfg(feature = "exchange")]
    pub(crate) mapi_sessions: crate::exchange::MapiSessions,
    pub snapshot_budget: Arc<Semaphore>,
    pub maildrop_locks: Mutex<HashSet<Uuid>>,
    pub(crate) auth_rate: crate::limits::Authentication,
    pub peer_connections: crate::limits::Connections,
    pub response_bytes: Arc<Semaphore>,
    dummy_password: String,
    pub(crate) credential_key: crate::credentials::Key,
    pub(crate) external_api_slots: Semaphore,
    pub(crate) dns_check_slots: Semaphore,
    pub(crate) logging: Arc<crate::logging::Capture>,
}

impl App {
    pub async fn open(config: Config) -> Result<Arc<Self>> {
        config.validate()?;
        ensure!(
            config.max_message_bytes <= crate::limits::message_size_limit(),
            CoreError::Invalid("max_message_bytes exceeds the server memory budget".into())
        );
        let (transfers, memory) = crate::limits::capacities(config.max_message_bytes);
        #[cfg(feature = "exchange")]
        let long_polls = (config.max_connections / 4).clamp(1, 128);
        std::fs::create_dir_all(&config.data_dir).context("Cannot create data directory")?;
        let mut database_lease = db::maintenance(&config).await?;
        sqlx::query("SET idle_session_timeout=0")
            .execute(&mut database_lease)
            .await?;
        let pool = db::connect_on(&config, &mut database_lease).await?;
        crate::mail_index::initialize(&pool).await?;
        let verifier: Option<(Uuid, Uuid, Vec<u8>)> = sqlx::query_as(
            "SELECT owner_id,id,ntlm_verifier FROM app_passwords WHERE ntlm_verifier IS NOT NULL ORDER BY id LIMIT 1",
        )
        .fetch_optional(&pool)
        .await?;
        let integration_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM external_integrations)")
                .fetch_one(&pool)
                .await?;
        let credential_key = if let Some((owner, credential, encrypted)) = verifier {
            let key = crate::credentials::Key::existing(&config.data_dir)?;
            let mut secret = key.open_secret(owner, credential, &encrypted)
                .context("Application credential key does not match the database; restore the matching key and database backup")?;
            secret.fill(0);
            key
        } else if integration_exists {
            crate::credentials::Key::existing(&config.data_dir)?
        } else {
            crate::credentials::Key::open(&config.data_dir)?
        };
        let (changes, _) = broadcast::channel(1024);
        crate::integrations::validate_key(&mut database_lease, Some(&credential_key)).await?;
        let logging = crate::logging::Capture::load(&pool).await?;
        let app = Arc::new(Self {
            connections: Arc::new(Semaphore::new(config.max_connections)),
            #[cfg(feature = "exchange")]
            long_polls: Arc::new(Semaphore::new(long_polls)),
            #[cfg(feature = "exchange")]
            exchange_ping_devices: Mutex::new(HashSet::new()),
            #[cfg(feature = "exchange")]
            mapi_sessions: crate::exchange::MapiSessions::default(),
            snapshot_budget: Arc::new(Semaphore::new(300_000)),
            config,
            pool,
            _database_lease: Mutex::new(database_lease),
            changes,
            configured: Notify::new(),
            auth_slots: Semaphore::new(4),
            transfer_slots: Arc::new(Semaphore::new(transfers)),
            transfer_capacity: transfers,
            cpu_slots: Arc::new(Semaphore::new(transfers)),
            request_bytes: Arc::new(Semaphore::new(memory)),
            jmap_json_bytes: Arc::new(Semaphore::new(memory)),
            memory_capacity: memory,
            auth_rate: crate::limits::Authentication::default(),
            peer_connections: crate::limits::Connections::default(),
            response_bytes: Arc::new(Semaphore::new(128 * 1024 * 1024)),
            dummy_password: auth::hash_password(auth::token()).await?,
            credential_key,
            external_api_slots: Semaphore::new(1),
            dns_check_slots: Semaphore::new(2),
            logging,
            maildrop_locks: Mutex::new(HashSet::new()),
        });
        app.ensure_bootstrap().await?;
        Ok(app)
    }

    pub async fn settings(&self) -> Result<Settings> {
        db::settings(&self.pool).await
    }
    pub fn cpu_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        self.cpu_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited.into())
    }
    pub fn max_json_request(&self) -> usize {
        ((self.memory_capacity - self.memory_capacity / 8 * 3) / 5)
            .saturating_sub(64 * 1024)
            .min(self.config.max_message_bytes + 1024 * 1024)
    }

    pub async fn ensure_bootstrap(&self) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT configured, bootstrap_hash FROM settings WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await?;
        if !row.get::<bool, _>("configured") {
            let path = self.config.data_dir.join("bootstrap-token");
            let previous_hash = row.get::<Option<String>, _>("bootstrap_hash");
            let secret = match std::fs::read_to_string(&path) {
                Ok(secret)
                    if secret.trim().len() == 64
                        && secret.trim().bytes().all(|b| b.is_ascii_hexdigit())
                        && previous_hash
                            .as_ref()
                            .is_none_or(|hash| auth::verify_token(secret.trim(), hash)) =>
                {
                    secret.trim().to_string()
                }
                _ => {
                    let secret = auth::token();
                    let temporary = self
                        .config
                        .data_dir
                        .join(format!(".bootstrap-{}", Uuid::new_v4()));
                    let mut file = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(&temporary)?;
                    writeln!(file, "{secret}")?;
                    file.sync_all()?;
                    std::fs::rename(temporary, path)?;
                    secret
                }
            };
            sqlx::query("UPDATE settings SET bootstrap_hash = $1 WHERE singleton")
                .bind(auth::digest(&secret))
                .execute(&mut *tx)
                .await?;
        } else {
            let _ = std::fs::remove_file(self.config.data_dir.join("bootstrap-token"));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn complete_setup(&self, secret: &str, request: Setup) -> Result<User> {
        let row = sqlx::query("SELECT configured, bootstrap_hash FROM settings WHERE singleton")
            .fetch_one(&self.pool)
            .await?;
        ensure!(!row.get::<bool, _>("configured"), CoreError::Conflict);
        ensure!(
            row.get::<Option<String>, _>("bootstrap_hash")
                .is_some_and(|hash| auth::verify_token(secret, &hash)),
            CoreError::Unauthorized
        );
        let hostname = config::domain(&request.hostname).map_err(invalid)?;
        let domain = config::domain(&request.domain).map_err(invalid)?;
        let email = config::email(&request.admin_email).map_err(invalid)?;
        ensure!(
            email.ends_with(&format!("@{domain}")),
            CoreError::Invalid("administrator address must belong to the default domain".into())
        );
        ensure!(
            matches!(request.tls_mode.as_str(), "automatic" | "manual"),
            CoreError::Invalid("invalid TLS mode".into())
        );
        ensure!(
            request.tls_mode != "automatic" || request.accept_acme_terms,
            CoreError::Invalid(
                "accept the certificate authority terms to enable automatic TLS".into()
            )
        );
        let acme_email = config::email(&request.acme_email).map_err(invalid)?;
        ensure!(
            request.admin_name.len() <= 256,
            CoreError::Invalid("display name is too long".into())
        );
        let _slot = self.auth_slots.acquire().await?;
        let password = auth::hash_password(request.password)
            .await
            .map_err(invalid)?;
        let (private, public) = generate_dkim().await?;
        let mut tx = self.pool.begin().await?;
        let locked = sqlx::query(
            "SELECT configured, bootstrap_hash FROM settings WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await?;
        ensure!(
            !locked.get::<bool, _>("configured")
                && locked
                    .get::<Option<String>, _>("bootstrap_hash")
                    .is_some_and(|hash| auth::verify_token(secret, &hash)),
            CoreError::Conflict
        );
        sqlx::query("INSERT INTO domains (name, dkim_selector, dkim_private_key, dkim_public_key) VALUES ($1,'sm1',$2,$3)")
            .bind(&domain).bind(private).bind(public).execute(&mut *tx).await?;
        let id = Uuid::new_v4();
        create_user_tx(
            &mut tx,
            id,
            &email,
            &request.admin_name,
            &domain,
            &password,
            "admin",
            1024 * 1024 * 1024,
        )
        .await?;
        for alias in [format!("postmaster@{domain}"), format!("abuse@{domain}")] {
            if alias != email {
                sqlx::query("INSERT INTO aliases (address,owner_id) VALUES ($1,$2)")
                    .bind(&alias)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                change(
                    &mut tx,
                    id,
                    "Identity",
                    &crate::model::identity_id(id, &alias),
                    "created",
                )
                .await?;
            }
        }
        sqlx::query("UPDATE settings SET configured=true,hostname=$1,primary_domain=$2,acme_email=$3,tls_mode=$4,tls_status=$5,bootstrap_hash=NULL,updated_at=now() WHERE singleton")
            .bind(hostname).bind(domain).bind(acme_email).bind(&request.tls_mode)
            .bind(if request.tls_mode == "automatic" { "pending" } else { "manual" }).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action) VALUES ($1,'setup.completed')")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let _ = std::fs::remove_file(self.config.data_dir.join("bootstrap-token"));
        self.configured.notify_one();
        db::user(&self.pool, id)
            .await?
            .context("New administrator is unavailable")
    }

    pub async fn authenticate(&self, address: &str, password: &str) -> Result<Option<User>> {
        self.authenticate_from(address, password, std::net::Ipv4Addr::LOCALHOST.into())
            .await
    }
    pub async fn authenticate_from(
        &self,
        address: &str,
        password: &str,
        peer: std::net::IpAddr,
    ) -> Result<Option<User>> {
        Ok(self
            .authenticate_session_from(address, password, peer)
            .await?
            .map(|principal| principal.user))
    }
    pub(crate) async fn authenticate_session_from(
        &self,
        address: &str,
        password: &str,
        peer: std::net::IpAddr,
    ) -> Result<Option<auth::Principal>> {
        ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
        let result = match self.authenticate_inner(address, password).await? {
            Some(principal) if principal.valid(&self.pool).await? => Some(principal),
            _ => None,
        };
        if result.is_none() {
            self.auth_rate.failed(peer);
        }
        self.logging.record(
            "authentication",
            if result.is_some() { 20 } else { 30 },
            if result.is_some() {
                "Credential accepted"
            } else {
                "Credential rejected"
            },
            serde_json::json!({"peer":peer.to_string()}),
        );
        Ok(result)
    }
    async fn authenticate_inner(
        &self,
        address: &str,
        password: &str,
    ) -> Result<Option<auth::Principal>> {
        if address.len() > 254 || password.len() > 1024 {
            return Ok(None);
        }
        let normalized = address.trim().to_ascii_lowercase();
        let row = sqlx::query("SELECT id, password_hash, active FROM users WHERE email = $1")
            .bind(&normalized)
            .fetch_optional(&self.pool)
            .await?;
        if password.starts_with("smapp_") {
            let credential = password
                .strip_prefix("smapp_")
                .and_then(|value| value.split_once('_'))
                .and_then(|(id, secret)| {
                    if secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit()) {
                        Uuid::parse_str(id).ok()
                    } else {
                        None
                    }
                });
            let owner = row
                .as_ref()
                .filter(|row| row.get::<bool, _>("active"))
                .map(|row| row.get::<Uuid, _>("id"));
            let hash = if let (Some(credential), Some(owner)) = (credential, owner) {
                sqlx::query_scalar::<_, String>(
                    "SELECT secret_hash FROM app_passwords WHERE id=$1 AND owner_id=$2",
                )
                .bind(credential)
                .bind(owner)
                .fetch_optional(&self.pool)
                .await?
            } else {
                None
            };
            let verified = auth::verify_token(
                password,
                hash.as_deref()
                    .unwrap_or(&auth::digest(&self.dummy_password)),
            );
            if verified {
                if let (Some(owner), Some(credential), Some(hash)) = (owner, credential, hash) {
                    return Ok(db::user(&self.pool, owner)
                        .await?
                        .map(|user| auth::Principal::application(user, credential, &hash)));
                }
            }
            return Ok(None);
        }
        let _slot = self
            .auth_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let stored = row
            .as_ref()
            .map(|r| r.get::<String, _>("password_hash"))
            .unwrap_or_else(|| self.dummy_password.clone());
        let verified = auth::verify_password(password.to_string(), stored.clone()).await;
        let Some(row) = row else {
            return Ok(None);
        };
        let id = row.get::<Uuid, _>("id");
        if !row.get::<bool, _>("active") {
            return Ok(None);
        }
        if verified {
            return Ok(db::user(&self.pool, id)
                .await?
                .map(|user| auth::Principal::password(user, &stored)));
        }
        Ok(None)
    }

    pub async fn authenticate_password(
        &self,
        address: &str,
        password: &str,
    ) -> Result<Option<User>> {
        self.authenticate_password_from(address, password, std::net::Ipv4Addr::LOCALHOST.into())
            .await
    }
    pub async fn authenticate_password_from(
        &self,
        address: &str,
        password: &str,
        peer: std::net::IpAddr,
    ) -> Result<Option<User>> {
        if password.starts_with("smapp_") {
            ensure!(self.auth_rate.allowed(peer), CoreError::RateLimited);
            self.auth_rate.failed(peer);
            return Ok(None);
        }
        self.authenticate_from(address, password, peer).await
    }

    pub async fn create_session(&self, owner: Uuid) -> Result<String> {
        let secret = auth::token();
        sqlx::query("INSERT INTO sessions(token_hash,owner_id,expires_at) VALUES ($1,$2,now()+interval '12 hours')")
            .bind(auth::digest(&secret)).bind(owner).execute(&self.pool).await?;
        Ok(secret)
    }

    pub async fn session(&self, secret: &str) -> Result<Option<User>> {
        if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        let owner = sqlx::query_scalar::<_, Uuid>(
            "SELECT owner_id FROM sessions WHERE token_hash=$1 AND expires_at>now()",
        )
        .bind(auth::digest(secret))
        .fetch_optional(&self.pool)
        .await?;
        match owner {
            Some(id) => db::user(&self.pool, id).await,
            None => Ok(None),
        }
    }

    pub async fn logout(&self, secret: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE token_hash=$1")
            .bind(auth::digest(secret))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn create_user(
        &self,
        actor: &User,
        address: &str,
        name: &str,
        password: String,
        role: &str,
        quota: i64,
    ) -> Result<User> {
        self.require_admin(actor).await?;
        let address = config::email(address).map_err(invalid)?;
        let domain = address
            .rsplit_once('@')
            .context("invalid address")?
            .1
            .to_string();
        ensure!(
            matches!(role, "admin" | "user") && quota > 0 && name.len() <= 256,
            CoreError::Invalid("invalid account options".into())
        );
        let _slot = self.auth_slots.acquire().await?;
        let hash = auth::hash_password(password).await.map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1 AND active)"
            )
            .bind(&domain)
            .fetch_one(&mut *tx)
            .await?,
            CoreError::NotFound
        );
        ensure!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM users WHERE email=$1 UNION ALL SELECT 1 FROM aliases WHERE address=$1)").bind(&address).fetch_one(&mut *tx).await?,CoreError::Conflict);
        let id = Uuid::new_v4();
        create_user_tx(&mut tx, id, &address, name, &domain, &hash, role, quota).await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES ($1,'user.created',$2)")
            .bind(actor.id)
            .bind(&address)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        db::user(&self.pool, id)
            .await?
            .context("New account is unavailable")
    }

    pub async fn set_password(&self, actor: &User, owner: Uuid, password: String) -> Result<()> {
        ensure!(
            db::user(&self.pool, actor.id)
                .await?
                .is_some_and(|user| user.is_admin() || user.id == owner),
            CoreError::Forbidden
        );
        let _slot = self.auth_slots.acquire().await?;
        let hash = auth::hash_password(password).await.map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR UPDATE")
            .execute(&mut *tx)
            .await?;
        ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND active AND (role='admin' OR id=$2))").bind(actor.id).bind(owner).fetch_one(&mut *tx).await?,CoreError::Forbidden);
        let result = sqlx::query("UPDATE users SET password_hash=$1 WHERE id=$2")
            .bind(hash)
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        ensure!(result.rows_affected() == 1, CoreError::NotFound);
        sqlx::query("DELETE FROM sessions WHERE owner_id=$1")
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM app_passwords WHERE owner_id=$1")
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO audit_log(actor_id,action,target) VALUES ($1,'password.changed',$2)",
        )
        .bind(actor.id)
        .bind(owner.to_string())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn add_domain(&self, actor: &User, name: &str) -> Result<()> {
        self.require_admin(actor).await?;
        let _slot = self.auth_slots.acquire().await?;
        let name = config::domain(name).map_err(invalid)?;
        let (private, public) = generate_dkim().await?;
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        let result=sqlx::query("INSERT INTO domains(name,dkim_selector,dkim_private_key,dkim_public_key) VALUES ($1,'sm1',$2,$3) ON CONFLICT DO NOTHING")
            .bind(&name).bind(private).bind(public).execute(&mut *tx).await?;
        ensure!(result.rows_affected() == 1, CoreError::Conflict);
        ensure!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM aliases WHERE owner_id=$1")
                .bind(actor.id)
                .fetch_one(&mut *tx)
                .await?
                <= 253,
            CoreError::Quota
        );
        let mut seq = 0;
        for local in ["postmaster", "abuse"] {
            let address = format!("{local}@{name}");
            sqlx::query("INSERT INTO aliases(address,owner_id) VALUES($1,$2)")
                .bind(&address)
                .bind(actor.id)
                .execute(&mut *tx)
                .await?;
            seq = change(
                &mut tx,
                actor.id,
                "Identity",
                &crate::model::identity_id(actor.id, &address),
                "created",
            )
            .await?;
        }
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'domain.created',$2)")
            .bind(actor.id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.notify(actor.id, seq, "Identity");
        Ok(())
    }

    pub async fn resolve_recipient(&self, address: &str) -> Result<Option<Uuid>> {
        let normalized = config::email(address).map_err(invalid)?;
        Ok(sqlx::query_scalar::<_,Uuid>("SELECT u.id FROM users u JOIN domains d ON d.name=split_part($1,'@',2) WHERE u.active AND d.active AND (u.email=$1 OR u.id IN(SELECT owner_id FROM aliases WHERE address=$1)) LIMIT 1")
            .bind(normalized).fetch_optional(&self.pool).await?)
    }

    pub async fn is_local_domain(&self, address: &str) -> Result<bool> {
        let Some((_, domain)) = address.rsplit_once('@') else {
            return Ok(false);
        };
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1)")
                .bind(domain.to_ascii_lowercase())
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn can_send_as(&self, user: &User, address: &str) -> Result<bool> {
        let normalized = config::email(address).map_err(invalid)?;
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users u JOIN domains d ON d.name=split_part($2,'@',2) WHERE u.id=$1 AND u.active AND d.active AND (u.email=$2 OR EXISTS(SELECT 1 FROM aliases a WHERE a.owner_id=u.id AND a.address=$2)))",
        )
        .bind(user.id)
        .bind(normalized)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn mailboxes(&self, owner: Uuid) -> Result<Vec<Mailbox>> {
        Ok(sqlx::query_as("SELECT m.*,count(mm.uid)::bigint total,count(mm.uid) FILTER(WHERE NOT ($2=ANY(mm.flags)))::bigint unread FROM mailboxes m LEFT JOIN mailbox_messages mm ON mm.mailbox_id=m.id WHERE m.owner_id=$1 GROUP BY m.id ORDER BY CASE WHEN m.role='inbox' THEN 0 ELSE 1 END,m.name")
            .bind(owner).bind("\\Seen").fetch_all(&self.pool).await?)
    }

    pub async fn mailbox(&self, owner: Uuid, id: Uuid) -> Result<Mailbox> {
        self.mailboxes(owner)
            .await?
            .into_iter()
            .find(|m| m.id == id)
            .ok_or_else(|| CoreError::NotFound.into())
    }

    pub async fn mailbox_named(&self, owner: Uuid, name: &str) -> Result<Mailbox> {
        let name = config::mailbox_path(name).map_err(invalid)?;
        self.mailboxes(owner)
            .await?
            .into_iter()
            .find(|m| m.name == name)
            .ok_or_else(|| CoreError::NotFound.into())
    }

    pub async fn create_mailbox(&self, owner: Uuid, name: &str) -> Result<Uuid> {
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let (id, seq) = crate::mailbox_store::create(&mut tx, owner, name).await?;
        tx.commit().await?;
        self.notify(owner, seq, "Mailbox");
        Ok(id)
    }

    pub async fn rename_mailbox(&self, owner: Uuid, id: Uuid, name: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let seq = crate::mailbox_store::rename(&mut tx, owner, id, name).await?;
        tx.commit().await?;
        if seq > 0 {
            self.notify(owner, seq, "Mailbox");
        }
        Ok(())
    }

    pub async fn delete_mailbox(&self, owner: Uuid, id: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let seq = delete_mailbox_tx(&mut tx, owner, id).await?;
        tx.commit().await?;
        self.notify(owner, seq, "Mailbox");
        Ok(())
    }

    pub async fn rename_imap_mailbox(&self, owner: Uuid, id: Uuid, name: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let role: Option<Option<String>> =
            sqlx::query_scalar("SELECT role FROM mailboxes WHERE id=$1 AND owner_id=$2")
                .bind(id)
                .bind(owner)
                .fetch_optional(&mut *tx)
                .await?;
        let role = role.ok_or(CoreError::NotFound)?;
        let seq = if role.as_deref() == Some("inbox") {
            crate::mailbox_store::rename_inbox(&mut tx, owner, id, name).await?
        } else {
            crate::mailbox_store::rename(&mut tx, owner, id, name).await?
        };
        tx.commit().await?;
        if seq > 0 {
            self.notify(owner, seq, "Mailbox");
        }
        Ok(())
    }

    pub async fn messages(
        &self,
        owner: Uuid,
        mailbox: Option<Uuid>,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<Message>> {
        let limit = limit.clamp(1, 1000);
        let offset = offset.max(0);
        Ok(sqlx::query_as("SELECT m.* FROM messages m WHERE m.owner_id=$1 AND ($2::uuid IS NULL OR EXISTS(SELECT 1 FROM mailbox_messages mm JOIN mailboxes mb ON mb.id=mm.mailbox_id WHERE mm.message_id=m.id AND mm.mailbox_id=$2 AND mb.owner_id=$1)) ORDER BY m.received_at DESC,m.id LIMIT $3 OFFSET $4")
            .bind(owner).bind(mailbox).bind(limit).bind(offset).fetch_all(&self.pool).await?)
    }

    pub async fn message(&self, owner: Uuid, id: Uuid) -> Result<Message> {
        sqlx::query_as("SELECT * FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(owner)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| CoreError::NotFound.into())
    }

    pub async fn raw_message(&self, owner: Uuid, id: Uuid) -> Result<Vec<u8>> {
        sqlx::query_scalar("SELECT b.raw FROM blobs b JOIN messages m ON m.blob_id=b.id WHERE m.owner_id=$1 AND m.id=$2")
            .bind(owner).bind(id).fetch_optional(&self.pool).await?.ok_or_else(||CoreError::NotFound.into())
    }

    pub async fn append(
        &self,
        owner: Uuid,
        mailbox: Uuid,
        raw: Vec<u8>,
        flags: Vec<String>,
        received: Option<DateTime<Utc>>,
    ) -> Result<(Uuid, i64)> {
        self.append_with_date(
            owner,
            mailbox,
            raw,
            flags,
            received.map(|value| value.fixed_offset()),
        )
        .await
    }
    pub async fn append_with_date(
        &self,
        owner: Uuid,
        mailbox: Uuid,
        raw: Vec<u8>,
        flags: Vec<String>,
        received: Option<DateTime<chrono::FixedOffset>>,
    ) -> Result<(Uuid, i64)> {
        let received_offset = received
            .map(|value| value.offset().local_minus_utc())
            .unwrap_or(0);
        let raw = mail::canonicalize(raw).map_err(invalid)?;
        ensure!(
            raw.len() <= self.config.max_message_bytes,
            CoreError::Invalid("message size limit exceeded".into())
        );
        let flags = mail::normalize_flags(&flags).map_err(invalid)?;
        let parsed = mail::metadata(&raw).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let blob = store_blob(&mut tx, &raw).await?;
        let (id, uid, seq) = append_tx(
            &mut tx,
            owner,
            mailbox,
            blob,
            &parsed,
            raw.len() as i64,
            &flags,
            received.map(|value| value.with_timezone(&Utc)),
        )
        .await?;
        sqlx::query("UPDATE messages SET received_offset=$1 WHERE id=$2 AND owner_id=$3")
            .bind(received_offset)
            .bind(id)
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.notify(owner, seq, "Email");
        Ok((id, uid))
    }

    pub async fn deliver(
        &self,
        envelope_from: &str,
        recipients: &[String],
        raw: Vec<u8>,
        sender: Option<&User>,
    ) -> Result<Vec<Uuid>> {
        self.deliver_with_sent(envelope_from, recipients, raw, sender, false)
            .await
    }
    pub async fn deliver_with_sent(
        &self,
        envelope_from: &str,
        recipients: &[String],
        raw: Vec<u8>,
        sender: Option<&User>,
        save_sent: bool,
    ) -> Result<Vec<Uuid>> {
        let raw = mail::canonicalize(raw).map_err(invalid)?;
        let normalized_from = if envelope_from.is_empty() && sender.is_none() {
            String::new()
        } else {
            config::transport_email(envelope_from).map_err(invalid)?
        };
        let envelope_from = normalized_from.as_str();
        ensure!(
            !recipients.is_empty() && recipients.len() <= 100,
            CoreError::Invalid("between 1 and 100 recipients are required".into())
        );
        ensure!(
            raw.len() <= self.config.max_message_bytes + 8192,
            CoreError::Invalid("message size limit exceeded".into())
        );
        if let Some(user) = sender {
            ensure!(
                self.can_send_as(user, envelope_from).await?,
                CoreError::Forbidden
            );
            for address in mail::sender_addresses(&raw).map_err(invalid)? {
                ensure!(
                    self.can_send_as(user, &address).await?,
                    CoreError::Forbidden
                );
            }
        }
        let raw = if sender.is_some() {
            let from = mail::sender_addresses(&raw)
                .map_err(invalid)?
                .into_iter()
                .next()
                .context("missing From address")?;
            // DMARC aligns DKIM with the visible From domain. The envelope may
            // use another address owned by the same account.
            self.sign_message(&from, mail::without_bcc(&raw)).await?
        } else {
            raw
        };
        let parsed = mail::metadata(&raw).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
            .execute(&mut *tx)
            .await?;
        if let Some(user) = sender {
            for address in std::iter::once(envelope_from.to_string())
                .chain(mail::sender_addresses(&raw).map_err(invalid)?)
            {
                let address = config::email(&address).map_err(invalid)?;
                let permitted:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN domains d ON d.name=split_part($2,'@',2) WHERE u.id=$1 AND u.active AND d.active AND (u.email=$2 OR EXISTS(SELECT 1 FROM aliases a WHERE a.owner_id=u.id AND a.address=$2)))").bind(user.id).bind(address).fetch_one(&mut *tx).await?;
                ensure!(permitted, CoreError::Forbidden);
            }
        }
        let plan = crate::delivery_store::resolve(&mut tx, recipients, sender.is_some()).await?;
        crate::delivery_store::lock(&mut tx, &[&plan], sender.map(|user| user.id)).await?;
        let outcome = crate::delivery_store::persist(
            &mut tx,
            &plan,
            envelope_from,
            &raw,
            &parsed,
            sender.map(|user| user.id),
            save_sent,
            None,
        )
        .await?;
        tx.commit().await?;
        for (owner, seq) in outcome.notices {
            self.notify(owner, seq, "Email");
        }
        Ok(outcome.jobs)
    }

    pub async fn sign_message(&self, address: &str, raw: Vec<u8>) -> Result<Vec<u8>> {
        let mut tx = self.pool.begin().await?;
        let signed = self.sign_message_tx(&mut tx, address, raw).await?;
        tx.commit().await?;
        Ok(signed)
    }

    pub(crate) async fn sign_message_material(
        &self,
        domain: String,
        selector: String,
        key: String,
        raw: Vec<u8>,
        hold: Option<Arc<dyn Send + Sync>>,
    ) -> Result<Vec<u8>> {
        let key = STANDARD.decode(key)?;
        let permit = self.cpu_permit()?;
        tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let _permit = permit;
            let _hold = hold;
            // Existing installations store PKCS#1; current native key
            // generation emits PKCS#8. Keep both formats readable.
            let key = RsaKey::<Sha256>::from_key_der(
                rustls::pki_types::PrivateKeyDer::try_from(key).map_err(anyhow::Error::msg)?,
            )?;
            let signature = DkimSigner::from_key(key)
                .domain(domain)
                .selector(selector)
                .headers([
                    "From",
                    "Sender",
                    "Reply-To",
                    "To",
                    "Cc",
                    "Subject",
                    "Date",
                    "Message-ID",
                    "In-Reply-To",
                    "References",
                    "MIME-Version",
                    "Content-Type",
                    "Content-Transfer-Encoding",
                ])
                .sign(&raw)?
                .to_header();
            let mut signed = signature.into_bytes();
            signed.extend_from_slice(&raw);
            Ok(signed)
        })
        .await?
    }

    pub async fn memberships(
        &self,
        owner: Uuid,
        id: Uuid,
    ) -> Result<Vec<(Uuid, i64, Vec<String>)>> {
        self.message(owner, id).await?;
        Ok(sqlx::query_as("SELECT mm.mailbox_id,mm.uid,mm.flags FROM mailbox_messages mm JOIN mailboxes m ON m.id=mm.mailbox_id WHERE mm.message_id=$1 AND m.owner_id=$2")
            .bind(id).bind(owner).fetch_all(&self.pool).await?)
    }

    pub async fn flags(
        &self,
        owner: Uuid,
        mailbox: Uuid,
        id: Uuid,
        flags: Vec<String>,
    ) -> Result<()> {
        self.store_flags(owner, mailbox, id, "replace", &flags)
            .await?;
        Ok(())
    }

    pub async fn store_flags(
        &self,
        owner: Uuid,
        mailbox: Uuid,
        id: Uuid,
        operation: &str,
        flags: &[String],
    ) -> Result<Vec<String>> {
        let flags = mail::normalize_flags(flags).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let rows:Vec<(Uuid,Vec<String>)>=sqlx::query_as("SELECT mm.mailbox_id,mm.flags FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE m.owner_id=$1 AND mm.message_id=$2")
            .bind(owner).bind(id).fetch_all(&mut *tx).await?;
        let mut updated = mail::normalize_flags(
            &rows
                .iter()
                .find(|row| row.0 == mailbox)
                .map(|row| row.1.clone())
                .ok_or(CoreError::NotFound)?,
        )
        .map_err(invalid)?;
        let previous = updated.clone();
        match operation {
            "replace" => updated = flags,
            "add" => {
                for flag in flags {
                    if !updated.contains(&flag) {
                        updated.push(flag);
                    }
                }
            }
            "remove" => updated.retain(|flag| !flags.contains(flag)),
            _ => return Err(CoreError::Invalid("invalid flag operation".into()).into()),
        }
        updated = mail::normalize_flags(&updated).map_err(invalid)?;
        if updated == previous {
            tx.commit().await?;
            return Ok(updated);
        }
        let without_read = |flags: &[String]| {
            flags
                .iter()
                .filter(|flag| flag.as_str() != "\\Seen")
                .cloned()
                .collect::<Vec<_>>()
        };
        let mut seq = if without_read(&updated) == without_read(&previous) {
            read_state_change(&mut tx, owner, id).await?
        } else {
            change(&mut tx, owner, "Email", &id.to_string(), "updated").await?
        };
        for (box_id, old) in rows {
            let mut shared: Vec<_> = updated
                .iter()
                .filter(|flag| flag.as_str() != "\\Deleted")
                .cloned()
                .collect();
            if (if box_id == mailbox { &updated } else { &old })
                .iter()
                .any(|flag| flag == "\\Deleted")
            {
                shared.push("\\Deleted".into());
            }
            sqlx::query("UPDATE mailbox_messages SET flags=$1,modseq=$2 WHERE mailbox_id=$3 AND message_id=$4")
                .bind(shared).bind(seq).bind(box_id).bind(id).execute(&mut *tx).await?;
            seq = change(&mut tx, owner, "Mailbox", &box_id.to_string(), "updated").await?;
        }
        tx.commit().await?;
        self.notify(owner, seq, "Email");
        Ok(updated)
    }

    pub async fn copy_or_move(
        &self,
        owner: Uuid,
        source: Uuid,
        target: Uuid,
        ids: &[Uuid],
        move_messages: bool,
    ) -> Result<Vec<(i64, i64)>> {
        self.mailbox(owner, source).await?;
        self.mailbox(owner, target).await?;
        ensure!(
            ids.len() <= 10000,
            CoreError::Invalid("message operation limit exceeded".into())
        );
        if source == target && move_messages {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let mut mapped = Vec::new();
        let mut latest = 0;
        for id in ids {
            let source_row = sqlx::query(
                "SELECT uid,flags FROM mailbox_messages WHERE mailbox_id=$1 AND message_id=$2",
            )
            .bind(source)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let Some(row) = source_row else { continue };
            let old_uid: i64 = row.get("uid");
            let flags: Vec<String> = row.get("flags");
            let target_id = if move_messages {
                *id
            } else {
                let size: i64 =
                    sqlx::query_scalar("SELECT size FROM messages WHERE id=$1 AND owner_id=$2")
                        .bind(id)
                        .bind(owner)
                        .fetch_one(&mut *tx)
                        .await?;
                crate::storage::check(&mut tx, owner, size).await?;
                let copy = Uuid::new_v4();
                sqlx::query("INSERT INTO messages(id,owner_id,blob_id,thread_id,subject,from_address,to_addresses,headers,preview,size,message_id,received_at,received_offset) SELECT $1,owner_id,blob_id,thread_id,subject,from_address,to_addresses,headers,preview,size,message_id,received_at,received_offset FROM messages WHERE id=$2 AND owner_id=$3")
                    .bind(copy).bind(id).bind(owner).execute(&mut *tx).await?;
                let thread: Uuid = sqlx::query_scalar("SELECT thread_id FROM messages WHERE id=$1")
                    .bind(copy)
                    .fetch_one(&mut *tx)
                    .await?;
                change(&mut tx, owner, "Thread", &thread.to_string(), "updated").await?;
                copy
            };
            let existing: Option<i64> = sqlx::query_scalar(
                "SELECT uid FROM mailbox_messages WHERE mailbox_id=$1 AND message_id=$2",
            )
            .bind(target)
            .bind(target_id)
            .fetch_optional(&mut *tx)
            .await?;
            let uid = if let Some(uid) = existing {
                uid
            } else {
                let uid:i64=sqlx::query_scalar("UPDATE mailboxes SET uid_next=uid_next+1 WHERE id=$1 AND owner_id=$2 RETURNING uid_next-1").bind(target).bind(owner).fetch_one(&mut *tx).await?;
                ensure!(
                    uid <= u32::MAX as i64,
                    CoreError::Invalid("mailbox UID capacity reached".into())
                );
                latest = change(
                    &mut tx,
                    owner,
                    "Email",
                    &target_id.to_string(),
                    if move_messages { "updated" } else { "created" },
                )
                .await?;
                sqlx::query("INSERT INTO mailbox_messages(mailbox_id,message_id,uid,flags,modseq) VALUES($1,$2,$3,$4,$5)")
                    .bind(target).bind(target_id).bind(uid).bind(flags).bind(latest).execute(&mut *tx).await?;
                uid
            };
            if !move_messages {
                copy_exchange_metadata(&mut tx, owner, *id, target_id).await?;
            }
            if move_messages {
                sqlx::query("DELETE FROM mailbox_messages WHERE mailbox_id=$1 AND message_id=$2")
                    .bind(source)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            }
            mapped.push((old_uid, uid));
        }
        if !mapped.is_empty() {
            if move_messages {
                change(&mut tx, owner, "Mailbox", &source.to_string(), "updated").await?;
            }
            latest = change(&mut tx, owner, "Mailbox", &target.to_string(), "updated").await?;
        }
        tx.commit().await?;
        if latest > 0 {
            self.notify(owner, latest, "Email");
        }
        Ok(mapped)
    }

    pub async fn destroy_message(&self, owner: Uuid, id: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let thread: Uuid =
            sqlx::query_scalar("SELECT thread_id FROM messages WHERE id=$1 AND owner_id=$2")
                .bind(id)
                .bind(owner)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(CoreError::NotFound)?;
        let boxes:Vec<Uuid>=sqlx::query_scalar("SELECT mm.mailbox_id FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE m.id=$1 AND m.owner_id=$2").bind(id).bind(owner).fetch_all(&mut *tx).await?;
        let result = sqlx::query("DELETE FROM messages WHERE id=$1 AND owner_id=$2")
            .bind(id)
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        ensure!(result.rows_affected() == 1, CoreError::NotFound);
        thread_changed(&mut tx, owner, thread).await?;
        let mut seq = change(&mut tx, owner, "Email", &id.to_string(), "destroyed").await?;
        for mailbox in boxes {
            seq = change(&mut tx, owner, "Mailbox", &mailbox.to_string(), "updated").await?;
        }
        tx.commit().await?;
        self.notify(owner, seq, "Email");
        Ok(())
    }

    pub async fn unlink(&self, owner: Uuid, mailbox: Uuid, ids: &[Uuid]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_owner(&mut tx, owner).await?;
        let latest = unlink_tx(&mut tx, owner, mailbox, ids).await?;
        tx.commit().await?;
        if latest > 0 {
            self.notify(owner, latest, "Email");
        }
        Ok(())
    }

    pub async fn state(&self, owner: Uuid) -> Result<i64> {
        Ok(
            sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1 AND active")
                .bind(owner)
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub fn notify(&self, owner: Uuid, seq: i64, entity: &str) {
        let _ = self.changes.send(ChangeNotice {
            owner,
            seq,
            entity: entity.into(),
        });
    }

    pub async fn dav_node(&self, owner: Uuid, path: &str) -> Result<Option<DavNode>> {
        let path = config::dav_path(path).map_err(invalid)?;
        Ok(
            sqlx::query_as("SELECT * FROM dav_nodes WHERE owner_id=$1 AND path=$2")
                .bind(owner)
                .bind(path)
                .fetch_optional(&self.pool)
                .await?,
        )
    }
}

pub fn invalid(error: impl std::fmt::Display) -> anyhow::Error {
    CoreError::Invalid(error.to_string()).into()
}
/// Resource caps are enforced in PostgreSQL for bulk operations as well as
/// ordinary writes. Translate only our named constraints into quota responses.
pub fn is_quota(error: &anyhow::Error) -> bool {
    matches!(error.downcast_ref::<CoreError>(), Some(CoreError::Quota))
        || error
            .downcast_ref::<sqlx::Error>()
            .and_then(sqlx::Error::as_database_error)
            .and_then(|error| error.constraint())
            .is_some_and(|constraint| {
                matches!(
                    constraint,
                    "sm_limit_messages"
                        | "sm_limit_memberships"
                        | "sm_limit_dav"
                        | "sm_limit_dav_properties"
                        | "sm_limit_exchange"
                        | "sm_limit_exchange_properties"
                        | "sm_limit_exchange_property_size"
                        | "sm_limit_embedded"
                )
            })
}
pub fn classify_error(error: &anyhow::Error) -> Option<&CoreError> {
    static QUOTA: CoreError = CoreError::Quota;
    static BUSY: CoreError = CoreError::RateLimited;
    if is_quota(error) {
        Some(&QUOTA)
    } else if error.downcast_ref::<sqlx::Error>().is_some_and(|error| {
        matches!(error, sqlx::Error::PoolTimedOut)
            || error
                .as_database_error()
                .and_then(|error| error.code())
                .is_some_and(|code| matches!(code.as_ref(), "57014" | "55P03"))
    }) {
        Some(&BUSY)
    } else {
        error.downcast_ref::<CoreError>()
    }
}

pub async fn lock_owner(tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<()> {
    ensure!(
        sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE id=$1 AND active FOR UPDATE")
            .bind(owner)
            .fetch_optional(&mut **tx)
            .await?
            .is_some(),
        CoreError::NotFound
    );
    Ok(())
}

pub async fn change(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    entity: &str,
    id: &str,
    operation: &str,
) -> Result<i64> {
    record_change(tx, owner, entity, id, operation, false).await
}
pub(crate) async fn read_state_change(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
) -> Result<i64> {
    record_change(tx, owner, "Email", &id.to_string(), "updated", true).await
}
async fn record_change(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    entity: &str,
    id: &str,
    operation: &str,
    read_state_only: bool,
) -> Result<i64> {
    let seq:i64=sqlx::query_scalar("INSERT INTO changes(owner_id,entity,object_id,operation,read_state_only) VALUES($1,$2,$3,$4,$5) RETURNING seq")
        .bind(owner).bind(entity).bind(id).bind(operation).bind(read_state_only).fetch_one(&mut **tx).await?;
    sqlx::query("UPDATE users SET change_seq=$1 WHERE id=$2")
        .bind(seq)
        .bind(owner)
        .execute(&mut **tx)
        .await?;
    Ok(seq)
}

/// A copied message receives a new public identity but retains collaboration
/// fields belonging to the same account, including native recipient rows.
pub(crate) async fn copy_exchange_metadata(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    source: Uuid,
    target: Uuid,
) -> Result<()> {
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT n.owner_id,'message',n.id,n.id,n.change_seq,x.properties-'mapiSubmission' FROM messages n JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='message' AND x.source_id=$2 AND NOT x.deleted WHERE n.owner_id=$1 AND n.id=$3 AND x.properties<>'{}'::jsonb ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=EXCLUDED.properties")
        .bind(owner).bind(source).bind(target).execute(&mut **tx).await?;
    // Copies are distinct attachment objects. Keep their rendering metadata
    // while assigning fresh protected record keys within this transaction.
    sqlx::query("UPDATE exchange_objects x SET properties=jsonb_set(x.properties,'{mapiAttachments,items}',(SELECT jsonb_agg(CASE WHEN jsonb_typeof(item)='object' THEN item||jsonb_build_object('record',replace(gen_random_uuid()::text,'-','')) ELSE item END ORDER BY ordinal) FROM jsonb_array_elements(x.properties#>'{mapiAttachments,items}') WITH ORDINALITY AS rows(item,ordinal))) WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted AND CASE WHEN jsonb_typeof(properties#>'{mapiAttachments,items}')='array' THEN jsonb_array_length(properties#>'{mapiAttachments,items}')>0 ELSE false END")
        .bind(owner).bind(target).execute(&mut **tx).await?;
    Ok(())
}
pub(crate) async fn thread_changed(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    thread: Uuid,
) -> Result<i64> {
    let remains: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM messages WHERE owner_id=$1 AND thread_id=$2)",
    )
    .bind(owner)
    .bind(thread)
    .fetch_one(&mut **tx)
    .await?;
    change(
        tx,
        owner,
        "Thread",
        &thread.to_string(),
        if remains { "updated" } else { "destroyed" },
    )
    .await
}

/// Delete one leaf inside an existing owner-fenced transaction. Batch callers
/// preflight their complete graph and call this in descendant-first order.
pub(crate) async fn delete_mailbox_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
) -> Result<i64> {
    let mailbox: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT name,role FROM mailboxes WHERE id=$1 AND owner_id=$2")
            .bind(id)
            .bind(owner)
            .fetch_optional(&mut **tx)
            .await?;
    let (name, role) = mailbox.ok_or(CoreError::NotFound)?;
    ensure!(role.as_deref() != Some("inbox"), CoreError::Forbidden);
    ensure!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM mailboxes WHERE owner_id=$1 AND starts_with(name,$2))"
        )
        .bind(owner)
        .bind(format!("{name}/"))
        .fetch_one(&mut **tx)
        .await?,
        CoreError::Invalid("mailbox has children".into())
    );
    let messages: Vec<Uuid> = sqlx::query_scalar(
        "SELECT message_id FROM mailbox_messages WHERE mailbox_id=$1 LIMIT 100001",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await?;
    unlink_tx(tx, owner, id, &messages).await?;
    sqlx::query("DELETE FROM mailboxes WHERE id=$1 AND owner_id=$2")
        .bind(id)
        .bind(owner)
        .execute(&mut **tx)
        .await?;
    change(tx, owner, "Mailbox", &id.to_string(), "destroyed").await
}

pub(crate) async fn unlink_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    mailbox: Uuid,
    ids: &[Uuid],
) -> Result<i64> {
    ensure!(
        ids.len() <= 100000,
        CoreError::Invalid("message operation limit exceeded".into())
    );
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailboxes WHERE id=$1 AND owner_id=$2)")
            .bind(mailbox)
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(exists, CoreError::NotFound);
    let removed:Vec<Uuid>=sqlx::query_scalar("DELETE FROM mailbox_messages mm USING messages m WHERE mm.mailbox_id=$1 AND mm.message_id=m.id AND m.owner_id=$2 AND mm.message_id=ANY($3) RETURNING mm.message_id").bind(mailbox).bind(owner).bind(ids).fetch_all(&mut **tx).await?;
    if removed.is_empty() {
        return Ok(0);
    }
    let destroyed:Vec<(Uuid,Uuid)>=sqlx::query_as("DELETE FROM messages m WHERE m.owner_id=$1 AND m.id=ANY($2) AND NOT EXISTS(SELECT 1 FROM mailbox_messages mm WHERE mm.message_id=m.id) RETURNING m.id,m.thread_id").bind(owner).bind(&removed).fetch_all(&mut **tx).await?;
    let destroyed_ids: Vec<Uuid> = destroyed.iter().map(|row| row.0).collect();
    sqlx::query("INSERT INTO changes(owner_id,entity,object_id,operation) SELECT $1,'Email',id::text,CASE WHEN id=ANY($3) THEN 'destroyed' ELSE 'updated' END FROM unnest($2::uuid[]) AS records(id)").bind(owner).bind(&removed).bind(&destroyed_ids).execute(&mut **tx).await?;
    let threads: Vec<Uuid> = destroyed.iter().map(|row| row.1).collect();
    sqlx::query("INSERT INTO changes(owner_id,entity,object_id,operation) SELECT $1,'Thread',id::text,CASE WHEN EXISTS(SELECT 1 FROM messages m WHERE m.owner_id=$1 AND m.thread_id=records.id) THEN 'updated' ELSE 'destroyed' END FROM (SELECT DISTINCT unnest($2::uuid[]) AS id) AS records").bind(owner).bind(threads).execute(&mut **tx).await?;
    change(tx, owner, "Mailbox", &mailbox.to_string(), "updated").await
}

pub(crate) async fn store_blob(tx: &mut Transaction<'_, Postgres>, raw: &[u8]) -> Result<Uuid> {
    let hash = hex::encode(Digest256::digest(raw));
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO blobs(id,sha256,raw) VALUES($1,$2,$3) ON CONFLICT(sha256) DO NOTHING")
        .bind(id)
        .bind(&hash)
        .bind(raw)
        .execute(&mut **tx)
        .await?;
    Ok(
        sqlx::query_scalar("SELECT id FROM blobs WHERE sha256=$1 FOR KEY SHARE")
            .bind(hash)
            .fetch_one(&mut **tx)
            .await?,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn append_tx(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    mailbox: Uuid,
    blob: Uuid,
    parsed: &mail::Metadata,
    size: i64,
    flags: &[String],
    received: Option<DateTime<Utc>>,
) -> Result<(Uuid, i64, i64)> {
    crate::mail_index::store(tx, blob, parsed).await?;
    let delta = crate::storage::message_delta(tx, owner, blob, size).await?;
    crate::storage::check(tx, owner, delta).await?;
    let uid: Option<i64> = sqlx::query_scalar(
        "UPDATE mailboxes SET uid_next=uid_next+1 WHERE id=$1 AND owner_id=$2 RETURNING uid_next-1",
    )
    .bind(mailbox)
    .bind(owner)
    .fetch_optional(&mut **tx)
    .await?;
    let uid = uid.ok_or(CoreError::NotFound)?;
    ensure!(
        uid <= u32::MAX as i64,
        CoreError::Invalid("mailbox UID capacity reached".into())
    );
    let id = Uuid::new_v4();
    let mut thread = if !parsed.message_id.is_empty() {
        sqlx::query_scalar(
            "SELECT thread_id FROM messages WHERE owner_id=$1 AND message_id=$2 LIMIT 1",
        )
        .bind(owner)
        .bind(&parsed.message_id)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(id)
    } else {
        id
    };
    for reference in parsed.references.iter().rev().take(100) {
        if let Some(existing) = sqlx::query_scalar::<_, Uuid>(
            "SELECT thread_id FROM messages WHERE owner_id=$1 AND message_id=$2 LIMIT 1",
        )
        .bind(owner)
        .bind(reference)
        .fetch_optional(&mut **tx)
        .await?
        {
            thread = existing;
            break;
        }
    }
    sqlx::query("INSERT INTO messages(id,owner_id,blob_id,thread_id,subject,from_address,to_addresses,headers,preview,size,message_id,received_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,COALESCE($12,now()))")
        .bind(id).bind(owner).bind(blob).bind(thread).bind(&parsed.subject).bind(&parsed.from).bind(&parsed.recipients).bind(&parsed.headers).bind(&parsed.preview).bind(size).bind(&parsed.message_id).bind(received).execute(&mut **tx).await?;
    change(
        tx,
        owner,
        "Thread",
        &thread.to_string(),
        if thread == id { "created" } else { "updated" },
    )
    .await?;
    let seq = change(tx, owner, "Email", &id.to_string(), "created").await?;
    sqlx::query("INSERT INTO mailbox_messages(mailbox_id,message_id,uid,flags,modseq) VALUES($1,$2,$3,$4,$5)").bind(mailbox).bind(id).bind(uid).bind(flags).bind(seq).execute(&mut **tx).await?;
    change(tx, owner, "Mailbox", &mailbox.to_string(), "updated").await?;
    Ok((id, uid, seq))
}

#[allow(clippy::too_many_arguments)]
async fn create_user_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    email: &str,
    name: &str,
    domain: &str,
    hash: &str,
    role: &str,
    quota: i64,
) -> Result<()> {
    sqlx::query("INSERT INTO users(id,email,display_name,domain,password_hash,role,quota_bytes) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(id).bind(email).bind(name).bind(domain).bind(hash).bind(role).bind(quota).execute(&mut **tx).await?;
    for (name, role) in [
        ("INBOX", "inbox"),
        ("Drafts", "drafts"),
        ("Sent", "sent"),
        ("Trash", "trash"),
        ("Junk", "junk"),
        ("Archive", "archive"),
    ] {
        sqlx::query("INSERT INTO mailboxes(id,owner_id,name,role) VALUES($1,$2,$3,$4)")
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(name)
            .bind(role)
            .execute(&mut **tx)
            .await?;
    }
    for (path, content_type) in [
        ("files", "httpd/unix-directory"),
        ("calendars", "httpd/unix-directory"),
        ("calendars/default", "text/calendar"),
        ("addressbooks", "httpd/unix-directory"),
        ("addressbooks/default", "text/vcard"),
    ] {
        sqlx::query("INSERT INTO dav_nodes(id,owner_id,path,collection,content_type,etag) VALUES($1,$2,$3,true,$4,$5)").bind(Uuid::new_v4()).bind(id).bind(path).bind(content_type).bind(auth::token()).execute(&mut **tx).await?;
    }
    change(
        tx,
        id,
        "Identity",
        &crate::model::identity_id(id, email),
        "created",
    )
    .await?;
    Ok(())
}

async fn generate_dkim() -> Result<(String, String)> {
    tokio::task::spawn_blocking(|| -> Result<_> {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)?;
        Ok((
            STANDARD.encode(pair.serialized_der()),
            STANDARD.encode(pair.public_key_raw()),
        ))
    })
    .await?
}
