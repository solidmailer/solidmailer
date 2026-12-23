//! Server identity and administration do not depend on a hosted domain.
use crate::{
    auth, config, console,
    core::{self, App, CoreError, invalid},
    directory::{self, host},
    management::lock_admin,
    model::{Setup, User, identity_id},
};
use anyhow::{Result, ensure};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(crate) fn validate_settings(
    zone: &str,
    alerts: &str,
    mode: &str,
    terms: bool,
) -> Result<String> {
    ensure!(
        zone.parse::<chrono_tz::Tz>().is_ok(),
        invalid("Choose a valid IANA time zone")
    );
    ensure!(
        matches!(mode, "automatic" | "manual" | "later"),
        invalid("Invalid TLS mode")
    );
    ensure!(
        mode != "automatic" || terms,
        invalid("Accept the certificate authority terms to enable automatic TLS")
    );
    console::optional_email(alerts)
}

async fn insert_domain(
    tx: &mut Transaction<'_, Postgres>,
    name: &str,
    keys: (String, String),
    defer: bool,
) -> Result<()> {
    ensure!(
        !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM server_admins WHERE split_part(recovery_email,'@',2)=$1)"
        )
        .bind(name)
        .fetch_one(&mut **tx)
        .await?,
        invalid("Change the external administrator recovery address before hosting this domain")
    );
    let result=sqlx::query("INSERT INTO domains(name,dkim_selector,dkim_private_key,dkim_public_key,assign_service_addresses) VALUES($1,'sm1',$2,$3,$4) ON CONFLICT DO NOTHING")
        .bind(name).bind(keys.0).bind(keys.1).bind(defer).execute(&mut **tx).await?;
    ensure!(result.rows_affected() == 1, CoreError::Conflict);
    Ok(())
}

pub(crate) async fn service_addresses(
    tx: &mut Transaction<'_, Postgres>,
    domain: &str,
    owner: Uuid,
) -> Result<i64> {
    core::lock_owner(tx, owner).await?;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id=$1 AND active")
        .bind(owner)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(CoreError::NotFound)?;
    let mut seq = 0;
    for local in ["postmaster", "abuse"] {
        let address = format!("{local}@{domain}");
        if address == email {
            continue;
        }
        // Keep any routing explicitly configured before the first mailbox.
        if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM aliases WHERE address=$1 UNION ALL SELECT 1 FROM forward_routes WHERE address=$1)").bind(&address).fetch_one(&mut **tx).await? { continue; }
        directory::alias_capacity(tx, owner).await?;
        sqlx::query("INSERT INTO aliases(address,owner_id) VALUES($1,$2)")
            .bind(&address)
            .bind(owner)
            .execute(&mut **tx)
            .await?;
        seq = core::change(
            tx,
            owner,
            "Identity",
            &identity_id(owner, &address),
            "created",
        )
        .await?;
    }
    Ok(seq)
}

impl App {
    pub async fn complete_setup(&self, secret: &str, request: Setup) -> Result<User> {
        let (actor, _) = self.setup_console(secret, request, false).await?;
        Ok(actor)
    }
    pub(crate) async fn setup_console(
        &self,
        secret: &str,
        request: Setup,
        sign_in: bool,
    ) -> Result<(User, String)> {
        let (configured, hash): (bool, Option<String>) =
            sqlx::query_as("SELECT configured,bootstrap_hash FROM settings WHERE singleton")
                .fetch_one(&self.pool)
                .await?;
        ensure!(!configured, CoreError::Conflict);
        ensure!(
            hash.is_some_and(|h| auth::verify_token(secret, &h)),
            CoreError::Unauthorized
        );
        let hostname = config::domain(&request.hostname).map_err(invalid)?;
        let alerts = validate_settings(
            &request.timezone,
            &request.notification_email,
            &request.tls_mode,
            request.accept_acme_terms,
        )?;
        let username = console::username(&request.admin_username)?;
        let recovery = console::optional_email(&request.recovery_email)?;
        ensure!(
            request.admin_name.len() <= 256 && request.mailbox_name.len() <= 256,
            invalid("Display name is too long")
        );
        let domain = if request.domain.trim().is_empty() {
            String::new()
        } else {
            config::domain(&request.domain).map_err(invalid)?
        };
        let mailbox = if request.mailbox_email.trim().is_empty() {
            ensure!(
                request.mailbox_password.is_empty() && request.mailbox_name.is_empty(),
                invalid("Enter a mailbox address")
            );
            None
        } else {
            let email = config::email(&request.mailbox_email).map_err(invalid)?;
            ensure!(
                host(&email) == domain,
                invalid("The first mailbox must belong to the first mail domain")
            );
            Some(email)
        };
        let _slot = self.auth_slots.acquire().await?;
        let api = match request.api {
            Some(input) => Some(input.prepare().await?),
            None => None,
        };
        let webmail = match request.webmail {
            Some(input) => Some(input.prepare().await?),
            None => None,
        };
        let password = auth::hash_password(request.password)
            .await
            .map_err(invalid)?;
        let mailbox = if let Some(email) = mailbox {
            Some((
                email,
                auth::hash_password(request.mailbox_password)
                    .await
                    .map_err(invalid)?,
            ))
        } else {
            None
        };
        let keys = if domain.is_empty() {
            None
        } else {
            Some(core::generate_dkim().await?)
        };
        let mut tx = self.pool.begin().await?;
        let (configured, hash): (bool, Option<String>) = sqlx::query_as(
            "SELECT configured,bootstrap_hash FROM settings WHERE singleton FOR UPDATE",
        )
        .fetch_one(&mut *tx)
        .await?;
        ensure!(
            !configured && hash.is_some_and(|h| auth::verify_token(secret, &h)),
            CoreError::Conflict
        );
        let id = console::insert_admin(
            &mut tx,
            &username,
            &request.admin_name,
            &password,
            &recovery,
        )
        .await?;
        if let Some(keys) = keys {
            insert_domain(&mut tx, &domain, keys, mailbox.is_none()).await?;
        }
        if let Some((email, hash)) = mailbox {
            directory::vacant(&mut tx, &email).await?;
            let mid = Uuid::new_v4();
            core::create_user_tx(
                &mut tx,
                mid,
                &email,
                &request.mailbox_name,
                &domain,
                &hash,
                "user",
                1024 * 1024 * 1024,
            )
            .await?;
            service_addresses(&mut tx, &domain, mid).await?;
        }
        if let Some(api) = api {
            api.save(&mut tx, id).await?;
        }
        if let Some(webmail) = webmail {
            webmail.save(&mut tx, &hostname).await?;
        }
        let status = match request.tls_mode.as_str() {
            "automatic" => "pending",
            "manual" => "manual",
            _ => "deferred",
        };
        sqlx::query("UPDATE screening SET rspamd=$1,antivirus=$2")
            .bind(self.config.setup_rspamd)
            .bind(self.config.setup_clamav)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE antivirus_policy SET outbound=$1,internal=$1,webdav=$1")
            .bind(self.config.setup_clamav)
            .execute(&mut *tx)
            .await?;
        let backups = request.backups.unwrap_or(crate::snapshots::Schedule {
            schedule: "daily".into(),
            hour_utc: 2,
            retention: 7,
            storage: None,
        });
        self.set_backup_policy(&mut tx, backups).await?;
        sqlx::query("UPDATE settings SET configured=true,hostname=$1,primary_domain=$2,timezone=$3,notification_email=$4,tls_mode=$5,tls_status=$6,bootstrap_hash=NULL,updated_at=now() WHERE singleton")
            .bind(hostname).bind(domain).bind(request.timezone).bind(alerts).bind(request.tls_mode).bind(status).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action) VALUES ($1,'setup.completed')")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let token = if sign_in {
            console::issue(&mut tx, id, None).await?
        } else {
            String::new()
        };
        tx.commit().await?;
        let _ = std::fs::remove_file(self.config.data_dir.join("bootstrap-token"));
        self.configured.notify_one();
        Ok((self.server_admin(id).await?, token))
    }

    pub async fn add_domain(&self, actor: &User, name: &str) -> Result<()> {
        self.add_domain_with_target(actor, name, None).await
    }

    pub async fn add_domain_with_target(
        &self,
        actor: &User,
        name: &str,
        target: Option<Uuid>,
    ) -> Result<()> {
        self.require_admin(actor).await?;
        let _slot = self.auth_slots.acquire().await?;
        let name = config::domain(name).map_err(invalid)?;
        let keys = core::generate_dkim().await?;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        insert_domain(&mut tx, &name, keys, target.is_none()).await?;
        sqlx::query("UPDATE settings SET primary_domain=$1 WHERE singleton AND primary_domain=''")
            .bind(&name)
            .execute(&mut *tx)
            .await?;
        let mut notice = None;
        if let Some(id) = target {
            notice = Some((id, service_addresses(&mut tx, &name, id).await?));
        }
        directory::audit(&mut tx, actor, "domain.created", &name).await?;
        tx.commit().await?;
        if let Some((id, seq)) = notice {
            self.notify(id, seq, "Identity");
        }
        Ok(())
    }

    pub async fn remove_domain(&self, actor: &User, name: &str, confirmation: &str) -> Result<()> {
        let name = config::domain(name).map_err(invalid)?;
        ensure!(
            confirmation == name,
            invalid("Confirm the exact mail domain")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        ensure!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(
            SELECT 1 FROM users WHERE domain=$1 UNION ALL SELECT 1 FROM aliases WHERE split_part(address,'@',2)=$1
            UNION ALL SELECT 1 FROM forward_routes WHERE split_part(address,'@',2)=$1
            UNION ALL SELECT 1 FROM queue WHERE (status IN ('pending','local') OR notification_pending) AND (split_part(envelope_from,'@',2)=$1 OR split_part(recipient,'@',2)=$1))")
            .bind(&name).fetch_one(&mut *tx).await?,invalid("Remove mailboxes, aliases and forwarders and finish queued deliveries first"));
        sqlx::query("DELETE FROM sender_routes WHERE domain=$1")
            .bind(&name)
            .execute(&mut *tx)
            .await?;
        ensure!(
            sqlx::query("DELETE FROM domains WHERE name=$1")
                .bind(&name)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 1,
            CoreError::NotFound
        );
        sqlx::query("UPDATE settings SET primary_domain=COALESCE((SELECT name FROM domains WHERE active ORDER BY created_at,name LIMIT 1),'') WHERE singleton AND primary_domain=$1").bind(&name).execute(&mut *tx).await?;
        directory::audit(&mut tx, actor, "domain.removed", &name).await?;
        tx.commit().await?;
        Ok(())
    }
}
