//! Transactional delivery shared by SMTP, JMAP and the management API.
//! Lock order is settings, queue admission, then all account rows in UUID order.
use crate::{
    config,
    core::{self, App, CoreError},
    mail,
};
use anyhow::{Context, Result, ensure};
use sqlx::{Postgres, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Default)]
pub(crate) struct Plan {
    pub local: BTreeMap<Uuid, Vec<String>>,
    pub remote: BTreeSet<String>,
}
#[derive(Debug, thiserror::Error)]
#[error("one or more hosted recipients do not exist")]
pub(crate) struct InvalidRecipients(pub Vec<String>);
pub(crate) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    recipients: &[String],
    authenticated: bool,
) -> Result<Plan> {
    let mut plan = Plan::default();
    let mut invalid = Vec::new();
    for recipient in recipients {
        let address = config::transport_email(recipient).map_err(core::invalid)?;
        let hosted = config::email(&address).map_err(core::invalid)?;
        let owner:Option<Uuid>=sqlx::query_scalar("SELECT u.id FROM users u JOIN domains d ON d.name=split_part($1,'@',2) WHERE u.active AND d.active AND (u.email=$1 OR EXISTS(SELECT 1 FROM aliases a WHERE a.address=$1 AND a.owner_id=u.id)) LIMIT 1").bind(&hosted).fetch_optional(&mut **tx).await?;
        if let Some(owner) = owner {
            let addresses = plan.local.entry(owner).or_default();
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        } else {
            let hosted: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM domains WHERE name=split_part($1,'@',2))",
            )
            .bind(&address)
            .fetch_one(&mut **tx)
            .await?;
            if hosted {
                invalid.push(address);
                continue;
            }
            ensure!(authenticated, CoreError::Forbidden);
            plan.remote.insert(address);
        }
    }
    if !invalid.is_empty() {
        return Err(anyhow::Error::new(CoreError::NotFound).context(InvalidRecipients(invalid)));
    }
    Ok(plan)
}
pub(crate) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    plans: &[&Plan],
    sender: Option<Uuid>,
) -> Result<()> {
    if plans.iter().any(|plan| !plan.remote.is_empty()) {
        sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
            .execute(&mut **tx)
            .await?;
    }
    let owners = plans
        .iter()
        .flat_map(|plan| plan.local.keys().copied())
        .chain(sender)
        .collect::<BTreeSet<_>>();
    for owner in owners {
        core::lock_owner(tx, owner).await?;
    }
    Ok(())
}
pub(crate) struct Outcome {
    pub jobs: Vec<Uuid>,
    pub notices: Vec<(Uuid, i64)>,
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist(
    tx: &mut Transaction<'_, Postgres>,
    plan: &Plan,
    envelope_from: &str,
    raw: &[u8],
    parsed: &mail::Metadata,
    sender: Option<Uuid>,
    save_sent: bool,
    submission: Option<Uuid>,
) -> Result<Outcome> {
    if !plan.remote.is_empty() {
        let owner = sender.context("authenticated sender required")?;
        let (pending, retained): (i64, i64) = sqlx::query_as(
            "SELECT count(*) FILTER(WHERE status='pending'),count(*) FROM queue WHERE owner_id=$1",
        )
        .bind(owner)
        .fetch_one(&mut **tx)
        .await?;
        let global: i64 = sqlx::query_scalar("SELECT count(*) FROM queue WHERE status='pending'")
            .fetch_one(&mut **tx)
            .await?;
        ensure!(
            pending + plan.remote.len() as i64 <= 10000
                && retained + plan.remote.len() as i64 <= 100000
                && global + plan.remote.len() as i64 <= 100000,
            CoreError::Quota
        );
    }
    let blob = core::store_blob(tx, raw).await?;
    let mut outcome = Outcome {
        jobs: Vec::new(),
        notices: Vec::new(),
    };
    for owner in plan.local.keys() {
        let inbox: Uuid =
            sqlx::query_scalar("SELECT id FROM mailboxes WHERE owner_id=$1 AND role='inbox'")
                .bind(owner)
                .fetch_one(&mut **tx)
                .await?;
        let (message, _, seq) =
            core::append_tx(tx, *owner, inbox, blob, parsed, raw.len() as i64, &[], None).await?;
        // Transport delivery is distinguishable from imports and ordinary
        // mailbox copies. Keep that fact in the same committed journal entry.
        sqlx::query("UPDATE exchange_events SET mapi_new_mail=true,mapi_flags=$4 WHERE owner_id=$1 AND collection_id=$2 AND source_id=$3 AND kind='message' AND operation='created'")
            .bind(owner).bind(inbox).bind(message).bind(if parsed.has_attachment { 16i32 } else { 0 }).execute(&mut **tx).await?;
        outcome.notices.push((*owner, seq));
    }
    if save_sent {
        let owner = sender.context("saving Sent requires an authenticated sender")?;
        let sent: Uuid =
            sqlx::query_scalar("SELECT id FROM mailboxes WHERE owner_id=$1 AND role='sent'")
                .bind(owner)
                .fetch_one(&mut **tx)
                .await?;
        let (_, _, seq) = core::append_tx(
            tx,
            owner,
            sent,
            blob,
            parsed,
            raw.len() as i64,
            &["\\Seen".into()],
            None,
        )
        .await?;
        outcome.notices.push((owner, seq));
    }
    if !plan.remote.is_empty() {
        let owner = sender.context("authenticated sender required")?;
        let delta = if crate::storage::holds(tx, owner, blob).await? {
            0
        } else {
            raw.len() as i64
        };
        crate::storage::check(tx, owner, delta).await?;
    }
    for address in &plan.remote {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO queue(id,owner_id,blob_id,envelope_from,recipient,submission_id) VALUES($1,$2,$3,$4,$5,$6)").bind(id).bind(sender).bind(blob).bind(envelope_from).bind(address).bind(submission).execute(&mut **tx).await?;
        outcome.jobs.push(id);
    }
    Ok(outcome)
}
pub(crate) async fn allowed_sender(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    address: &str,
) -> Result<bool> {
    let address = config::email(address).map_err(core::invalid)?;
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN domains d ON d.name=split_part($2,'@',2) WHERE u.id=$1 AND u.active AND d.active AND (u.email=$2 OR EXISTS(SELECT 1 FROM aliases a WHERE a.owner_id=u.id AND a.address=$2)))").bind(owner).bind(address).fetch_one(&mut **tx).await?)
}

impl App {
    pub(crate) async fn sign_message_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        address: &str,
        raw: Vec<u8>,
    ) -> Result<Vec<u8>> {
        self.sign_message_tx_held(tx, address, raw, None).await
    }
    pub(crate) async fn sign_message_tx_held(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        address: &str,
        raw: Vec<u8>,
        hold: Option<std::sync::Arc<dyn Send + Sync>>,
    ) -> Result<Vec<u8>> {
        use sqlx::Row;
        let address = config::email(address).map_err(core::invalid)?;
        let domain = address
            .rsplit_once('@')
            .context("sender address is invalid")?
            .1
            .to_string();
        let row = sqlx::query(
            "SELECT dkim_private_key,dkim_selector FROM domains WHERE name=$1 AND active",
        )
        .bind(&domain)
        .fetch_one(&mut **tx)
        .await?;
        self.sign_message_material(
            domain,
            row.get("dkim_selector"),
            row.get("dkim_private_key"),
            raw,
            hold,
        )
        .await
    }
}
