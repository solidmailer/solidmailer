//! One bounded, resumable step per request. A browser can drive multiple
//! accounts sequentially without leaving source passwords on the server.
use super::*;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::time::{Duration, timeout};
use zeroize::Zeroizing;

#[path = "remote_dav.rs"]
mod remote_dav;
#[cfg(test)]
#[path = "wizard_tests.rs"]
mod tests;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub kind: String,
    pub server: String,
    pub username: String,
    #[serde(deserialize_with = "secret")]
    pub password: Zeroizing<String>,
    pub mailbox: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub destination: String,
}
fn secret<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(d).map(Zeroizing::new)
}
#[derive(Serialize, Debug)]
pub struct Folder {
    pub folder: String,
    pub destination: String,
}
pub(super) const BATCH: usize = 48;
pub(super) struct Run<'a> {
    pub app: &'a App,
    pub actor: &'a User,
    pub id: Uuid,
    pub owner: Uuid,
    pub destination: String,
}
impl Run<'_> {
    pub async fn check(&self, tx: &mut Transaction<'_, Postgres>) -> Result<()> {
        lock_admin(tx, self.actor).await?;
        core::lock_owner(tx, self.owner).await?;
        ensure!(
            sqlx::query_scalar::<_, bool>("SELECT active FROM users WHERE id=$1")
                .bind(self.owner)
                .fetch_one(&mut **tx)
                .await?,
            CoreError::Forbidden
        );
        Ok(())
    }
    pub async fn progress(&self, verified: i64, expected: i64, more: bool) -> Result<Value> {
        let status = if more {
            "copying"
        } else if verified == expected {
            "verified"
        } else {
            "mismatch"
        };
        let problem = if status == "mismatch" {
            "Some source items are missing or changed at the destination. Review local edits and moved messages."
        } else {
            ""
        };
        sqlx::query("UPDATE migration_sources SET status=$2,verified=$3,expected=$4,problem=$5,updated_at=now() WHERE id=$1")
            .bind(self.id).bind(status).bind(verified).bind(expected).bind(problem).execute(&self.app.pool).await?;
        Ok(
            json!({"id":self.id,"status":status,"more":more,"verified":verified,"expected":expected,"problem":problem}),
        )
    }
}
impl App {
    pub async fn migration_sources(&self, actor: &User) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_scalar("SELECT (to_jsonb(s)-'source_key'-'owner_id')||jsonb_build_object('mailbox',u.email)
            FROM migration_sources s JOIN users u ON u.id=s.owner_id ORDER BY updated_at DESC LIMIT 200").fetch_all(&self.pool).await?)
    }
    pub async fn wizard(&self, actor: &User, mut input: Request, discover: bool) -> Result<Value> {
        self.require_admin(actor).await?;
        let _slot = self
            .transfer_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        ensure!(
            [input.username.as_str(), input.password.as_str()]
                .iter()
                .all(|v| !v.is_empty() && v.len() <= 2048 && !v.chars().any(char::is_control))
                && !input.username.contains(':')
                && input.server.len() <= 2048,
            invalid("Check the source login and server")
        );
        let owner: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email=$1 AND active")
            .bind(config::email(&input.mailbox).map_err(invalid)?)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| invalid("Create or enable the destination mailbox first"))?;
        let imap = input.kind == "imap";
        if imap {
            input.server = config::domain(&input.server).map_err(invalid)?;
        } else {
            ensure!(
                matches!(input.kind.as_str(), "calendar" | "contacts"),
                invalid("Choose IMAP, CalDAV or CardDAV")
            );
            input.server = remote_dav::collection(&input.server)?.to_string();
        }
        if discover {
            let result = timeout(Duration::from_secs(90), async {
                if imap {
                    imap::discover(&input).await
                } else {
                    remote_dav::discover(&input).await
                }
            })
            .await
            .map_err(|_| invalid("Source discovery timed out"))??;
            return Ok(json!(result));
        }
        let destination = if imap {
            ensure!(
                !input.folder.is_empty()
                    && input.folder.len() <= 2048
                    && !input.folder.chars().any(char::is_control),
                invalid("Invalid source folder")
            );
            config::mailbox_path(&input.destination).map_err(invalid)?
        } else {
            input.folder.clear();
            if input.kind == "contacts" {
                "addressbooks/default".to_string()
            } else {
                "calendars/default".to_string()
            }
        };
        let key = hex::encode(Sha256::digest(serde_json::to_vec(&(
            &input.kind,
            &input.server,
            &input.username,
            &input.folder,
        ))?));
        let mut lease = crate::db::maintenance(&self.config).await?;
        ensure!(
            sqlx::query_scalar::<_, bool>(
                "SELECT pg_try_advisory_lock(hashtextextended($1,41085))"
            )
            .bind(owner.to_string())
            .fetch_one(&mut lease)
            .await?,
            invalid("A migration is already active for this mailbox")
        );
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let id:Uuid=sqlx::query_scalar("INSERT INTO migration_sources(owner_id,source_key,kind,destination) VALUES($1,$2,$3,$4)
           ON CONFLICT(owner_id,source_key) DO UPDATE SET status='running',problem='',updated_at=now()
           WHERE migration_sources.destination=$4 RETURNING id")
            .bind(owner).bind(key).bind(&input.kind).bind(&destination).fetch_optional(&mut *tx).await?.ok_or_else(||invalid("A previous copy used a different destination folder"))?;
        directory::audit(&mut tx, actor, "migration.sync", &id.to_string()).await?;
        tx.commit().await?;
        let run = Run {
            app: self,
            actor,
            owner,
            id,
            destination,
        };
        let result = timeout(Duration::from_secs(210), async {
            if imap {
                imap::sync(&run, &input).await
            } else {
                remote_dav::sync(&run, &input).await
            }
        })
        .await
        .unwrap_or_else(|_| Err(invalid("Source timed out. Resume with the same account.")));
        match result {
            Ok(r) => Ok(r),
            Err(e) => {
                // Do not persist provider replies, credentials or message content.
                let problem=match core::classify_error(&e) {
                    Some(CoreError::Invalid(detail))=>detail.chars().take(240).collect::<String>(),
                    Some(CoreError::Quota)=>"Not enough destination space. Check quota and disk reserve.".into(),
                    Some(CoreError::Conflict)=>"Local changes conflict with the source. Review the existing item.".into(),
                    Some(CoreError::Forbidden)=>"The account is no longer available.".into(),
                    _=>"Copy interrupted. Check source TLS, credentials, item format and limits. Resume with the same settings.".into(),
                };
                sqlx::query("UPDATE migration_sources SET status='failed',problem=$2,updated_at=now() WHERE id=$1").bind(id).bind(&problem).execute(&self.pool).await?;
                Err(invalid(problem))
            }
        }
    }
}
