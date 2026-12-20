//! Small, restartable import jobs. The source stays with the operator.
//! No passwords, message data or source paths are persisted in the job log.
mod dav;
mod imap;
mod mbox;
pub mod wizard;
use crate::{
    config,
    core::{self, App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
pub use imap::ImapSource;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use std::{fs, path::Path};
use uuid::Uuid;

struct Job<'a> {
    app: &'a App,
    id: Uuid,
    owner: Option<Uuid>,
    checkpoint: i64,
    _lease: sqlx::PgConnection,
}
#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Format {
    Eml,
    Mbox,
    Contacts,
    Calendar,
    Accounts,
}

impl<'a> Job<'a> {
    async fn start(
        app: &'a App,
        actor: &User,
        owner: Option<Uuid>,
        kind: &str,
        label: &str,
        fingerprint: &str,
        resume: Option<Uuid>,
    ) -> Result<Self> {
        let id = resume.unwrap_or_else(Uuid::new_v4);
        let mut lease = crate::db::maintenance(&app.config).await?;
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT pg_try_advisory_lock(hashtextextended($1,41082))"
            )
            .bind(id.to_string())
            .fetch_one(&mut lease)
            .await?,
            invalid("Job is already running")
        );
        let mut tx = app.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let checkpoint = if resume.is_some() {
            sqlx::query_scalar("UPDATE imports SET status='running',updated_at=now() WHERE id=$1 AND owner_id IS NOT DISTINCT FROM $2
               AND kind=$3 AND label=$4 AND fingerprint=$5 AND status<>'complete' RETURNING checkpoint")
               .bind(id).bind(owner).bind(kind).bind(label).bind(fingerprint).fetch_optional(&mut *tx).await?
               .context("Check the job id, mailbox, source and folder. Completed jobs cannot be resumed.")?
        } else {
            sqlx::query(
                "INSERT INTO imports(id,owner_id,kind,label,fingerprint) VALUES($1,$2,$3,$4,$5)",
            )
            .bind(id)
            .bind(owner)
            .bind(kind)
            .bind(label)
            .bind(fingerprint)
            .execute(&mut *tx)
            .await?;
            0
        };
        directory::audit(&mut tx, actor, "import.started", &id.to_string()).await?;
        tx.commit().await?;
        eprintln!("Migration {id}, checkpoint {checkpoint}");
        Ok(Self {
            app,
            id,
            owner,
            checkpoint,
            _lease: lease,
        })
    }
    async fn finish(&self, result: Result<()>) -> Result<Uuid> {
        sqlx::query("UPDATE imports SET status=$2,updated_at=now() WHERE id=$1")
            .bind(self.id)
            .bind(if result.is_ok() { "complete" } else { "failed" })
            .execute(&self.app.pool)
            .await?;
        result.with_context(|| {
            format!(
                "Migration {} interrupted. Repeat with --resume {}",
                self.id, self.id
            )
        })?;
        Ok(self.id)
    }
    async fn advance(&self, tx: &mut Transaction<'_, Postgres>, checkpoint: i64) -> Result<()> {
        ensure!(
            sqlx::query(
                "UPDATE imports SET checkpoint=$2,processed=processed+1,updated_at=now()
           WHERE id=$1 AND checkpoint<$2 AND status='running'"
            )
            .bind(self.id)
            .bind(checkpoint)
            .execute(&mut **tx)
            .await?
            .rows_affected()
                == 1,
            CoreError::Conflict
        );
        Ok(())
    }
    async fn mark(&mut self, checkpoint: i64) -> Result<()> {
        let mut tx = self.app.pool.begin().await?;
        self.advance(&mut tx, checkpoint).await?;
        tx.commit().await?;
        self.checkpoint = checkpoint;
        Ok(())
    }
    async fn append(
        &mut self,
        folder: &str,
        raw: Vec<u8>,
        flags: Vec<String>,
        date: Option<DateTime<Utc>>,
        number: i64,
    ) -> Result<()> {
        if number <= self.checkpoint {
            return Ok(());
        }
        let owner = self.owner.context("Choose a destination mailbox")?;
        let raw = crate::mail::canonicalize(raw)?;
        ensure!(
            raw.len() <= self.app.config.max_message_bytes,
            "Message is too large"
        );
        let meta = crate::mail::metadata(&raw)?;
        let mut tx = self.app.pool.begin().await?;
        core::lock_owner(&mut tx, owner).await?;
        let mailbox: Uuid =
            match sqlx::query_scalar("SELECT id FROM mailboxes WHERE name=$1 AND owner_id=$2")
                .bind(folder)
                .bind(owner)
                .fetch_optional(&mut *tx)
                .await?
            {
                Some(m) => m,
                None => {
                    crate::mailbox_store::create(&mut tx, owner, folder)
                        .await?
                        .0
                }
            };
        let blob = self.app.write_blob(&mut tx, &raw).await?;
        let (_, _, seq) = core::append_tx(
            &mut tx,
            owner,
            mailbox,
            blob,
            &meta,
            raw.len() as i64,
            &flags,
            date.or(meta.sent_at),
        )
        .await?;
        self.advance(&mut tx, number).await?;
        tx.commit().await?;
        self.checkpoint = number;
        self.app.notify(owner, seq, "Email");
        Ok(())
    }
    async fn accounts(&mut self, actor: &User, file: &Path) -> Result<()> {
        use serde::Deserialize;
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Account {
            email: String,
            name: String,
            password: String,
            quota_bytes: i64,
        }
        let mut reader = csv::ReaderBuilder::new().from_path(file)?;
        for (i, row) in reader.deserialize::<Account>().enumerate() {
            let n = (i + 1) as i64;
            if n <= self.checkpoint {
                continue;
            }
            let row = row.map_err(|_| invalid(format!("Check account at record {n}")))?;
            self.app
                .create_user(
                    actor,
                    &row.email,
                    &row.name,
                    row.password,
                    "user",
                    row.quota_bytes,
                )
                .await
                .with_context(|| format!("Account at record {n}"))?;
            self.mark(n).await?;
        }
        Ok(())
    }
}
impl App {
    pub async fn migrations(&self, actor: &User) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_scalar(
            "SELECT (to_jsonb(i)-'fingerprint')||jsonb_build_object('mailbox',u.email)
            FROM imports i LEFT JOIN users u ON u.id=i.owner_id ORDER BY updated_at DESC LIMIT 100",
        )
        .fetch_all(&self.pool)
        .await?)
    }
    pub async fn migrate_file(
        &self,
        actor: &User,
        mailbox: Option<Uuid>,
        kind: Format,
        file: &Path,
        folder: &str,
        resume: Option<Uuid>,
    ) -> Result<Uuid> {
        self.require_admin(actor).await?;
        ensure!(
            matches!(kind, Format::Accounts) == mailbox.is_none(),
            "Use --mailbox for email, calendar and contacts only"
        );
        let folder = config::mailbox_path(folder)?;
        let name = format!("{kind:?}").to_ascii_lowercase();
        let fingerprint = if matches!(kind, Format::Accounts) {
            // Allow corrections to unprocessed rows. Never hash passwords.
            hex::encode(Sha256::digest(
                file.canonicalize()?.as_os_str().as_encoded_bytes(),
            ))
        } else {
            let path = file.to_owned();
            tokio::task::spawn_blocking(move || -> Result<String> {
                let mut h = Sha256::new();
                std::io::copy(&mut fs::File::open(path)?, &mut h)?;
                Ok(hex::encode(h.finalize()))
            })
            .await??
        };
        let mut job =
            Job::start(self, actor, mailbox, &name, &folder, &fingerprint, resume).await?;
        let result = async {
            match kind {
                Format::Accounts => job.accounts(actor, file).await,
                Format::Mbox => job.mbox(file, &folder).await,
                _ => {
                    ensure!(
                        fs::metadata(file)?.len() <= self.config.max_message_bytes as u64,
                        "File too large"
                    );
                    let data = tokio::fs::read(file).await?;
                    if matches!(kind, Format::Eml) {
                        job.append(&folder, data, Vec::new(), None, 1).await
                    } else {
                        job.dav(data, matches!(kind, Format::Calendar)).await
                    }
                }
            }
        }
        .await;
        job.finish(result).await
    }
}
