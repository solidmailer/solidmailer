//! Team grants are inherited by every folder, including Sent. Never create a login for a delegate.
use crate::{
    config,
    core::{self, App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub const FULL: &str = "lrswipkxtea";

#[derive(Clone, Serialize, sqlx::FromRow)]
pub struct Grant {
    pub owner: Uuid,
    pub email: String,
    pub member: Uuid,
    pub rights: String,
}
impl Grant {
    pub fn has(&self, right: char) -> bool {
        self.rights.contains(right)
    }
    pub fn require(&self, right: char) -> Result<()> {
        ensure!(self.has(right), CoreError::Forbidden);
        Ok(())
    }
    pub fn personal(user: &User) -> Self {
        Self {
            owner: user.id,
            email: user.email.clone(),
            member: user.id,
            rights: FULL.into(),
        }
    }
    pub fn delegated(&self) -> bool {
        self.member != self.owner
    }
}
tokio::task_local! {pub(crate) static ACCESS:Grant;}
pub(crate) fn current(owner: Uuid) -> Option<Grant> {
    ACCESS
        .try_with(Clone::clone)
        .ok()
        .filter(|g| g.delegated() && g.owner == owner)
}
pub(crate) async fn check_locked(tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<()> {
    if let Some(g) = current(owner) {
        let now=sqlx::query_scalar::<_,String>("SELECT t.rights FROM team_members t JOIN users u ON u.id=t.member_id AND u.active JOIN users o ON o.id=t.owner_id AND o.active AND o.email=$3 JOIN domains d ON d.name=o.domain AND d.active WHERE t.owner_id=$1 AND t.member_id=$2 FOR SHARE OF t")
            .bind(owner).bind(g.member).bind(&g.email).fetch_optional(&mut **tx).await?;
        ensure!(
            now.as_deref() == Some(g.rights.as_str()),
            CoreError::Forbidden
        );
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Change {
    pub mailbox: String,
    pub member: Option<String>,
    #[serde(default)]
    pub rights: String,
    pub enabled: Option<bool>,
}
fn normalize(input: &str, old: &str) -> Result<String> {
    ensure!(input.len() <= 32, invalid("Invalid permissions"));
    let chars = input.trim_start_matches(['+', '-']);
    ensure!(
        chars.chars().all(|c| FULL.contains(c)),
        invalid("Unknown mailbox permission")
    );
    let rights: String = FULL
        .chars()
        .filter(|c| match input.as_bytes().first() {
            Some(b'+') => old.contains(*c) || chars.contains(*c),
            Some(b'-') => old.contains(*c) && !chars.contains(*c),
            _ => chars.contains(*c),
        })
        .collect();
    ensure!(
        rights.is_empty()
            || (rights.contains("lr")
                && ["sw", "kx", "te"]
                    .iter()
                    .all(|pair| pair.chars().all(|c| rights.contains(c))
                        || pair.chars().all(|c| !rights.contains(c)))),
        invalid("Read access is required and paired permissions must stay together")
    );
    Ok(rights)
}
impl App {
    pub async fn memberships_for(&self, actor: &User) -> Result<Vec<Grant>> {
        Ok(sqlx::query_as("SELECT o.id AS owner,o.email,t.member_id AS member,t.rights FROM team_members t JOIN users o ON o.id=t.owner_id AND o.active JOIN domains d ON d.name=o.domain AND d.active JOIN users u ON u.id=t.member_id AND u.active WHERE t.member_id=$1 ORDER BY o.email")
            .bind(actor.id).fetch_all(&self.pool).await?)
    }
    pub async fn grant(&self, actor: &User, owner: Uuid) -> Result<Grant> {
        if actor.id == owner {
            return Ok(Grant::personal(actor));
        }
        sqlx::query_as("SELECT o.id AS owner,o.email,t.member_id AS member,t.rights FROM team_members t JOIN users o ON o.id=t.owner_id AND o.active JOIN domains d ON d.name=o.domain AND d.active JOIN users u ON u.id=t.member_id AND u.active WHERE t.member_id=$1 AND t.owner_id=$2").bind(actor.id).bind(owner).fetch_optional(&self.pool).await?.ok_or_else(||CoreError::Forbidden.into())
    }
    pub(crate) async fn team_sender(&self, user: &User, email: &str) -> Result<Option<Grant>> {
        if email == user.email {
            return Ok(None);
        }
        Ok(self
            .memberships_for(user)
            .await?
            .into_iter()
            .find(|g| g.email == email && g.has('p')))
    }
    pub async fn teams(&self, actor: &User, admin: bool) -> Result<Vec<Value>> {
        if admin {
            self.require_admin(actor).await?;
        }
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('owner',o.id,'email',o.email,'rights',CASE WHEN o.id=$1 OR $2 THEN $3 ELSE t.rights END,
          'members',CASE WHEN o.id=$1 OR $2 OR strpos(t.rights,'a')>0 THEN coalesce((SELECT jsonb_agg(jsonb_build_object('email',u.email,'id',u.id,'rights',m.rights) ORDER BY u.email) FROM team_members m JOIN users u ON u.id=m.member_id WHERE m.owner_id=o.id),'[]'::jsonb) END)
          FROM teams g JOIN users o ON o.id=g.owner_id JOIN domains d ON d.name=o.domain LEFT JOIN team_members t ON t.owner_id=o.id AND t.member_id=$1
          WHERE $2 OR (o.active AND d.active AND (o.id=$1 OR t.member_id IS NOT NULL)) ORDER BY o.email")
          .bind(actor.id).bind(admin).bind(FULL).fetch_all(&self.pool).await?)
    }

    pub async fn change_team(&self, actor: &User, admin: bool, input: Change) -> Result<()> {
        let email = config::email(&input.mailbox).map_err(invalid)?;
        let mut tx = self.pool.begin().await?;
        if admin {
            lock_admin(&mut tx, actor).await?;
        }
        let owner: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email=$1 FOR UPDATE")
            .bind(&email)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(CoreError::NotFound)?;
        let (action, target) = if let Some(on) = input.enabled {
            ensure!(admin && input.member.is_none(), CoreError::Forbidden);
            if on {
                sqlx::query("INSERT INTO teams VALUES($1) ON CONFLICT DO NOTHING")
                    .bind(owner)
                    .execute(&mut *tx)
                    .await?;
            } else {
                sqlx::query("DELETE FROM teams WHERE owner_id=$1")
                    .bind(owner)
                    .execute(&mut *tx)
                    .await?;
            }
            (if on { "team.enabled" } else { "team.disabled" }, email)
        } else {
            ensure!(
                sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM teams WHERE owner_id=$1)")
                    .bind(owner)
                    .fetch_one(&mut *tx)
                    .await?,
                CoreError::Forbidden
            );
            if !admin && actor.id != owner {
                ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM team_members t JOIN users u ON t.member_id=u.id AND u.active WHERE owner_id=$1 AND member_id=$2 AND strpos(rights,'a')>0)").bind(owner).bind(actor.id).fetch_one(&mut *tx).await?,CoreError::Forbidden);
            }
            let member =
                config::email(input.member.as_deref().unwrap_or_default()).map_err(invalid)?;
            ensure!(
                member != email && directory::host(&member) == directory::host(&email),
                invalid("Choose a different mailbox on this domain")
            );
            let id: Uuid =
                sqlx::query_scalar("SELECT id FROM users WHERE email=$1 AND (active OR $2='')")
                    .bind(&member)
                    .bind(&input.rights)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or(CoreError::NotFound)?;
            let previous: Option<String> = sqlx::query_scalar(
                "SELECT rights FROM team_members WHERE owner_id=$1 AND member_id=$2",
            )
            .bind(owner)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            let rights = normalize(&input.rights, previous.as_deref().unwrap_or_default())?;
            if rights.is_empty() {
                sqlx::query("DELETE FROM team_members WHERE owner_id=$1 AND member_id=$2")
                    .bind(owner)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
            } else {
                ensure!(previous.is_some()||sqlx::query_scalar::<_,bool>("SELECT (SELECT count(*) FROM team_members WHERE member_id=$1)<64 AND (SELECT count(*) FROM team_members WHERE owner_id=$2)<256").bind(id).bind(owner).fetch_one(&mut *tx).await?,CoreError::RateLimited);
                sqlx::query("INSERT INTO team_members VALUES($1,$2,$3) ON CONFLICT(owner_id,member_id) DO UPDATE SET rights=$3")
                  .bind(owner).bind(id).bind(&rights).execute(&mut *tx).await?;
            }
            ("team.permissions", format!("{email} {member} {rights}"))
        };
        directory::audit(&mut tx, actor, action, &target).await?;
        let inbox = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM mailboxes WHERE owner_id=$1 AND role='inbox'",
        )
        .bind(owner)
        .fetch_one(&mut *tx)
        .await?
        .to_string();
        let seq = core::change(&mut tx, owner, "Mailbox", &inbox, "updated").await?;
        tx.commit().await?;
        self.notify(owner, seq, "Mailbox");
        Ok(())
    }
}
