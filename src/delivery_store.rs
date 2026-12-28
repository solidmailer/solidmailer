//! Transactional delivery shared by SMTP, JMAP and the management API.
//! Lock order is settings, queue admission, then all account rows in UUID order.
use crate::{
    config,
    core::{self, App, CoreError},
    mail,
};
use anyhow::{Context, Result, ensure};
use sqlx::{Acquire, Postgres, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

#[derive(Clone)]
struct Forward {
    owner: Uuid,
    domain: String,
    standalone: bool,
}

#[derive(Clone, Default)]
pub(crate) struct Plan {
    pub trace: Uuid,
    pub independent: bool,
    pub aligned: bool,
    pub local: BTreeMap<Uuid, Vec<String>>,
    pub remote: BTreeSet<String>,
    // Keep the original envelope separate from private delivery targets.
    inboxes: BTreeMap<Uuid, Vec<String>>,
    direct: BTreeMap<Uuid, Vec<String>>,
    fallback: BTreeMap<Uuid, Vec<String>>,
    // Track provenance until each source mailbox has passed its own policy.
    local_routes: Vec<(Uuid, Uuid, String)>,
    direct_inboxes: BTreeMap<Uuid, Vec<String>>,
    // The same target may have several consenting sources. Keep each until
    // personal spam rules have run, then enqueue once per destination.
    forwards: BTreeMap<String, Vec<Forward>>,
    reply_to: Option<Uuid>,
    reply_external: bool,
    vacations: bool,
    junk: BTreeSet<Uuid>,
    released: bool,
    arc: String,
    verdicts: BTreeMap<Uuid, serde_json::Value>,
}
impl Plan {
    pub(crate) fn multiple(&self) -> bool {
        self.inboxes.len() + self.forwards.len() + self.remote.len() > 1
    }
    pub(crate) fn release_locally(&mut self) {
        self.inboxes = self.local.clone();
        self.vacations = false;
        self.forwards.clear();
        self.released = true;
    }
    pub(crate) async fn filter(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        parsed: &mail::Metadata,
        v: crate::screening::Decision,
        raw: &[u8],
        from: &str,
    ) -> Result<Vec<(Plan, crate::screening::Decision)>> {
        use crate::screening::{Decision, Rejection, policies::Policies};
        let owners = self
            .local
            .keys()
            .chain(self.inboxes.keys())
            .copied()
            .collect::<Vec<_>>();
        let addresses = self
            .local
            .values()
            .chain(self.inboxes.values())
            .flatten()
            .cloned()
            .collect::<Vec<_>>();
        let rules = Policies::read(
            tx,
            &owners,
            &addresses,
            v.policy.as_ref().context("missing spam policy")?,
            raw,
        )
        .await?;
        let mut holds: BTreeMap<&'static str, (Plan, Decision)> = BTreeMap::new();
        let mut rejected = BTreeSet::new();
        let mut blocked = BTreeSet::new();
        let original = self.local.len();
        self.inboxes = std::mem::take(&mut self.direct_inboxes);
        for pass in 0..2 {
            let targets = if pass == 0 {
                self.local.clone()
            } else {
                for (source, owner, address) in &self.local_routes {
                    if !blocked.contains(source)
                        && !blocked.contains(owner)
                        && !self.junk.contains(source)
                    {
                        self.inboxes
                            .entry(*owner)
                            .or_default()
                            .push(address.clone());
                    }
                }
                self.inboxes
                    .iter()
                    .filter(|(id, _)| !self.local.contains_key(id))
                    .map(|(id, a)| (*id, a.clone()))
                    .collect()
            };
            for (owner, addresses) in targets {
                let (d, reject, no_ai) =
                    rules.classify(owner, &addresses, parsed, from, &v, raw)?;
                if let Some(reason) = d.hold {
                    blocked.insert(owner);
                    if pass == 0 && reject {
                        rejected.insert(owner);
                    }
                    holds
                        .entry(reason)
                        .or_insert_with(|| {
                            (
                                Plan {
                                    trace: Uuid::new_v4(),
                                    ..Default::default()
                                },
                                d,
                            )
                        })
                        .0
                        .local
                        .insert(owner, addresses);
                    self.local.remove(&owner);
                    self.inboxes.remove(&owner);
                    self.direct.remove(&owner);
                    self.fallback.remove(&owner);
                    continue;
                }
                if v.internal {
                    continue;
                }
                let (junk, reason) = crate::screening::filing(tx, owner, parsed, &d).await?;
                self.verdicts.insert(
                    owner,
                    serde_json::json!({"reason":reason,"score":v.score,"junk":junk,"no_ai":no_ai}),
                );
                if junk {
                    self.junk.insert(owner);
                    self.direct.remove(&owner);
                    if let Some(addresses) = self.local.get(&owner) {
                        self.inboxes.insert(owner, addresses.clone());
                    }
                }
            }
        }
        if original > 0 && rejected.len() == original && self.remote.is_empty() {
            if v.internal {
                return Err(core::invalid("Blocked by recipient attachment policy")
                    .context(crate::antivirus::Blocked)
                    .context(Rejection("550 5.7.1 Blocked by antivirus policy\r\n")));
            }
            return Err(Rejection(if holds.values().any(|(_, d)| d.antivirus_hold) {
                "550 5.7.1 Blocked by antivirus policy\r\n"
            } else {
                "550 5.7.1 Rejected by spam policy\r\n"
            })
            .into());
        }
        self.forwards.retain(|_, routes| {
            routes.retain(|r| !self.junk.contains(&r.owner) && !blocked.contains(&r.owner));
            !routes.is_empty()
        });
        if holds.len() == 1 && self.local.is_empty() && self.remote.is_empty() {
            holds.values_mut().next().unwrap().0.trace = self.trace
        }
        self.arc = v.arc;
        Ok(holds.into_values().collect())
    }
}
#[derive(Debug, thiserror::Error)]
#[error("one or more hosted recipients do not exist")]
pub(crate) struct InvalidRecipients(pub Vec<String>);
pub(crate) async fn resolve(
    tx: &mut Transaction<'_, Postgres>,
    recipients: &[String],
    authenticated: bool,
    from: &str,
) -> Result<Plan> {
    let mut plan = Plan {
        trace: Uuid::new_v4(),
        ..Default::default()
    };
    let mut invalid = Vec::new();
    for recipient in recipients {
        let address = config::transport_email(recipient).map_err(core::invalid)?;
        let hosted = config::email(&address).map_err(core::invalid)?;
        let hit: Option<(Uuid, String, String)> =
            sqlx::query_as("SELECT account,kind,matched FROM sm_recipient($1)")
                .bind(&hosted)
                .fetch_optional(&mut **tx)
                .await?;
        if let Some((owner, kind, matched)) = hit {
            plan.local.entry(owner).or_default().push(address.clone());
            if kind == "receipt" {
                plan.direct_inboxes
                    .entry(owner)
                    .or_default()
                    .push(address.clone());
                plan.inboxes.entry(owner).or_default().push(address);
                continue;
            }
            let standalone = kind == "forwarder";
            if matches!(kind.as_str(), "mailbox" | "alias") {
                plan.direct.entry(owner).or_default().push(address.clone());
            }
            let targets:Vec<(bool,String,Option<Uuid>,String)>=sqlx::query_as(
                "SELECT r.keep_copy,t.destination,t.local_id,r.address FROM forward_routes r JOIN forward_targets t ON t.address=r.address LEFT JOIN users u ON t.local_id=u.id
                 WHERE r.owner_id=$1 AND r.standalone=$2 AND (NOT $2 OR r.address=$3) AND t.verified
                 AND (u.active OR (t.local_id IS NULL AND NOT EXISTS(SELECT 1 FROM domains WHERE name=split_part(t.destination,'@',2))))"
            ).bind(owner).bind(standalone).bind(&matched).fetch_all(&mut **tx).await?;
            if !standalone && targets.first().is_none_or(|t| t.0) {
                plan.direct_inboxes
                    .entry(owner)
                    .or_default()
                    .push(address.clone());
                plan.inboxes.entry(owner).or_default().push(address.clone());
            }
            for (_, to, local, source) in targets {
                if let Some(id) = local {
                    plan.local_routes.push((owner, id, to.clone()));
                    plan.inboxes.entry(id).or_default().push(to);
                } else {
                    if !standalone {
                        plan.fallback
                            .entry(owner)
                            .or_default()
                            .push(address.clone());
                    }
                    plan.forwards.entry(to).or_default().push(Forward {
                        owner,
                        domain: crate::directory::host(&source).to_owned(),
                        standalone,
                    });
                }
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
    ensure!(
        plan.inboxes.len() + plan.forwards.len() + plan.remote.len() <= 200,
        CoreError::Quota
    );
    if !plan.direct.is_empty() && !from.is_empty() {
        plan.vacations = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mail_rules WHERE owner_id=ANY($1) AND vacation<>'')",
        )
        .bind(plan.direct.keys().copied().collect::<Vec<_>>())
        .fetch_one(&mut **tx)
        .await?;
        if plan.vacations {
            plan.reply_to = sqlx::query_scalar(
                "SELECT account FROM sm_recipient($1) WHERE kind IN ('mailbox','alias')",
            )
            .bind(from.to_ascii_lowercase())
            .fetch_optional(&mut **tx)
            .await?;
            plan.reply_external = !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1)",
            )
            .bind(crate::directory::host(from))
            .fetch_one(&mut **tx)
            .await?;
        }
    }
    Ok(plan)
}
pub(crate) async fn recipient_room(app: &App, address: &str, bytes: i64) -> Result<bool> {
    let mut tx = app.pool.begin().await?;
    let plan = resolve(&mut tx, &[address.to_owned()], false, "").await?;
    let owners: Vec<_> = plan
        .inboxes
        .keys()
        .copied()
        .chain(plan.forwards.values().flatten().map(|r| r.owner))
        .collect();
    let full: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM account_storage WHERE id=ANY($1) AND quota_bytes-used_bytes<$2)",
    )
    .bind(owners)
    .bind(bytes)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(!full)
}
pub(crate) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    plans: &[&Plan],
    sender: Option<Uuid>,
) -> Result<()> {
    if plans.iter().any(|plan| {
        plan.independent
            || !plan.remote.is_empty()
            || !plan.forwards.is_empty()
            || plan.reply_external
    }) {
        sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
            .execute(&mut **tx)
            .await?;
    }
    let owners = plans
        .iter()
        .flat_map(|plan| {
            plan.local
                .keys()
                .chain(plan.inboxes.keys())
                .copied()
                .chain(plan.reply_to)
        })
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
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    plan: &Plan,
    envelope_from: &str,
    raw: &[u8],
    parsed: &mail::Metadata,
    sender: Option<Uuid>,
    save_sent: bool,
    submission: Option<Uuid>,
) -> Result<Outcome> {
    let local: Vec<_> = plan.local.values().flatten().cloned().collect();
    let mut filtered = None;
    if let Some(owner) = sender {
        let av = crate::antivirus::scoped(&mut **tx, Some(owner)).await?;
        let source = if av.outbound && (!plan.remote.is_empty() || !plan.forwards.is_empty()) {
            Some(crate::antivirus::Source::Outbound)
        } else if av.internal && (!plan.local.is_empty() || !plan.inboxes.is_empty()) {
            Some(crate::antivirus::Source::Internal)
        } else {
            None
        };
        if let Some(source) = source {
            let (_, heuristic) = app
                .av_inspect(&av, source, Some(plan.trace), raw, None)
                .await?;
            // Authenticated mail still observes each local destination's file
            // policy. Keep sender checks atomic and skip inbound spam learning.
            if av.internal
                && !plan.local.is_empty()
                && sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM protection_rules)")
                    .fetch_one(&mut **tx)
                    .await?
            {
                let mut policy: crate::screening::Settings =
                    sqlx::query_as("SELECT * FROM screening")
                        .fetch_one(&mut **tx)
                        .await?;
                policy.antivirus = true;
                let verdict = crate::screening::Decision {
                    policy: Some(policy),
                    internal: true,
                    heuristic,
                    ..Default::default()
                };
                let copy = filtered.insert(plan.clone());
                for (held, decision) in copy.filter(tx, parsed, verdict, raw, envelope_from).await?
                {
                    app.quarantine_message(tx, &held, envelope_from, raw, parsed, &decision)
                        .await?;
                }
            }
        }
        crate::guard::admit(tx, owner, plan.remote.len()).await?;
        crate::traffic::reserve(
            tx,
            owner,
            envelope_from,
            &parsed.from,
            local.len() + plan.remote.len(),
        )
        .await?;
    }
    let plan = filtered.as_ref().unwrap_or(plan);
    if !plan.released {
        for (junk, status) in [(false, "accepted"), (true, "junk")] {
            let addresses: Vec<_> = plan
                .local
                .iter()
                .filter(|(id, _)| plan.junk.contains(id) == junk)
                .flat_map(|(_, a)| a.iter().cloned())
                .collect();
            crate::traffic::Event {
                trace: plan.trace,
                message_id: &parsed.message_id,
                from: envelope_from,
                recipients: &addresses,
                outgoing: sender.is_some(),
                status,
                detail: if junk {
                    "Spam filter"
                } else {
                    "Hosted address"
                },
            }
            .record(tx)
            .await?;
        }
    }
    let blob = app.write_blob(tx, raw).await?;
    let mut outcome = Outcome {
        jobs: Vec::new(),
        notices: Vec::new(),
    };
    deliver_local(
        app,
        tx,
        plan,
        envelope_from,
        blob,
        raw,
        parsed,
        &mut outcome,
        sender.is_some() || plan.aligned,
    )
    .await?;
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
        // Local delivery may have queued forwards and deferred recipients
        // earlier in this same transaction. Include them in admission.
        capacity(tx, owner, plan.remote.len() as i64).await?;
        let delta = if crate::storage::holds(tx, owner, blob).await? {
            0
        } else {
            raw.len() as i64
        };
        crate::storage::check(tx, owner, delta).await?;
    }
    for address in &plan.remote {
        let id = Uuid::new_v4();
        sqlx::query("INSERT INTO queue(id,owner_id,blob_id,envelope_from,recipient,submission_id,trace_id,message_ref) VALUES($1,$2,$3,$4,$5,$6,$7,left($8,512))").bind(id).bind(sender).bind(blob).bind(envelope_from).bind(address).bind(submission).bind(plan.trace).bind(&parsed.message_id).execute(&mut **tx).await?;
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
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users u JOIN domains d ON d.name=split_part($2,'@',2) WHERE u.id=$1 AND u.active AND d.active AND (u.email=$2 OR EXISTS(SELECT 1 FROM sending_aliases a WHERE a.owner_id=u.id AND a.address=$2)))").bind(owner).bind(address).fetch_one(&mut **tx).await?)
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

#[allow(clippy::too_many_arguments)]
async fn deliver_local(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    plan: &Plan,
    from: &str,
    blob: Uuid,
    raw: &[u8],
    parsed: &mail::Metadata,
    out: &mut Outcome,
    trusted: bool,
) -> Result<()> {
    use crate::{filters, forwarding};
    let mut inboxes = plan.inboxes.clone();
    if !plan.forwards.is_empty() {
        let hostname: String = sqlx::query_scalar("SELECT hostname FROM settings WHERE singleton")
            .fetch_one(&mut **tx)
            .await?;
        let headers = &parsed.search_fields["headers"];
        let looped = headers["x-solidmailer-forwarded"]
            .as_array()
            .is_some_and(|h| {
                h.len() >= 8
                    || h.iter().any(|v| {
                        v.as_str()
                            .is_some_and(|name| name.trim().eq_ignore_ascii_case(&hostname))
                    })
            });
        if looped {
            ensure!(
                !plan
                    .forwards
                    .values()
                    .flatten()
                    .any(|route| route.standalone),
                CoreError::Invalid("Forwarding loop".into())
            );
            for (id, addresses) in &plan.fallback {
                inboxes.entry(*id).or_default().extend(addresses.clone());
            }
        } else {
            // Prepend a loop marker. Keep the original DKIM headers and body intact.
            let mut forwarded =
                format!("{}X-solidMailer-Forwarded: {hostname}\r\n", plan.arc).into_bytes();
            forwarded.extend_from_slice(raw);
            let fblob = app.write_blob(tx, &forwarded).await?;
            for (to, routes) in &plan.forwards {
                let Forward { owner, domain, .. } =
                    routes.first().context("missing forwarding source")?;
                if plan.remote.contains(to) {
                    continue;
                }
                // Opaque local return paths accept asynchronous DSNs for the
                // responsible mailbox. Never relay a bounce to an untrusted sender.
                let mut reverse = String::new();
                if !from.is_empty() {
                    reverse = forwarding::rewrite(from, domain)?;
                    config::email(&reverse).map_err(core::invalid)?;
                    sqlx::query("INSERT INTO forward_receipts(address,owner_id,original_sender) VALUES($1,$2,$3)")
                        .bind(&reverse)
                        .bind(owner).bind(from)
                        .execute(&mut **tx)
                        .await?;
                }
                let mut part = tx.begin().await?;
                let job = match forwarding::enqueue(
                    &mut part,
                    *owner,
                    &reverse,
                    to,
                    fblob,
                    forwarded.len() as i64,
                    "forward",
                    Some((plan.trace, &parsed.message_id)),
                )
                .await
                {
                    Ok(job) => {
                        part.commit().await?;
                        job
                    }
                    Err(e) if plan.independent && temporary(&e) => {
                        part.rollback().await?;
                        capacity(tx, *owner, 1).await?;
                        let job = Uuid::new_v4();
                        sqlx::query("INSERT INTO queue(id,owner_id,recovery_blob,envelope_from,recipient,status,automation,trace_id,message_ref,last_error)
                           VALUES($1,$2,$3,$4,$5,'local','forward',$6,left($7,512),'Waiting for forwarding allowance')")
                         .bind(job).bind(owner).bind(fblob).bind(&reverse).bind(to).bind(plan.trace).bind(&parsed.message_id).execute(&mut **tx).await?;
                        job
                    }
                    Err(e) => return Err(e),
                };
                sqlx::query("UPDATE queue SET original_id=$2 WHERE id=$1")
                    .bind(job)
                    .bind(blob)
                    .execute(&mut **tx)
                    .await?;
                out.jobs.push(job);
            }
        }
    }
    for (owner, addresses) in &inboxes {
        let mut part = tx.begin().await?;
        let junk = plan.junk.contains(owner);
        match file_local(
            &mut part,
            owner,
            addresses,
            junk,
            plan.released,
            plan.verdicts.get(owner),
            raw,
            from,
            blob,
            parsed,
        )
        .await
        {
            Ok(notices) => {
                if trusted && !junk && !notices.is_empty() {
                    crate::dav::scheduling::incoming(app, &mut part, *owner, raw, &parsed.from)
                        .await?;
                }
                part.commit().await?;
                out.notices.extend(notices);
            }
            Err(e) if plan.independent && temporary(&e) => {
                part.rollback().await?;
                capacity(tx, *owner, 1).await?;
                let job = Uuid::new_v4();
                sqlx::query("INSERT INTO queue(id,owner_id,recovery_blob,envelope_from,recipient,status,automation,trace_id,message_ref,local_addresses,junk,schedule_trusted,last_error,local_verdict)
                VALUES($1,$2,$3,$4,$5,'local','local',$6,left($7,512),$8,$9,$10,'Waiting for mailbox space',$11)")
                .bind(job).bind(owner).bind(blob).bind(from).bind(&addresses[0]).bind(plan.trace).bind(&parsed.message_id).bind(addresses).bind(junk).bind(trusted).bind(plan.verdicts.get(owner)).execute(&mut **tx).await?;
                out.jobs.push(job);
            }
            Err(e) => return Err(e),
        }
    }
    if plan.vacations && (plan.reply_to.is_some() || plan.reply_external) {
        for (owner, addresses) in &plan.direct {
            if Some(*owner) == plan.reply_to || !out.notices.iter().any(|(id, _)| id == owner) {
                continue;
            }
            let Some(rules) = filters::load(tx, *owner).await? else {
                continue;
            };
            // Match a visible direct recipient. Do not expose a primary address
            // behind a receive-only alias or an unrelated blind copy.
            let Some(recipient) = addresses
                .iter()
                .find(|addr| filters::eligible(&rules, parsed, from, std::slice::from_ref(*addr)))
            else {
                continue;
            };
            let email:Option<String>=sqlx::query_scalar("SELECT matched FROM sm_recipient($1) WHERE account=$2 AND (kind='mailbox' OR matched IN(SELECT address FROM sending_aliases WHERE owner_id=$2))")
                .bind(recipient.to_ascii_lowercase()).bind(owner).fetch_optional(&mut **tx).await?;
            let Some(email) = email else {
                continue;
            };
            // A full reply destination or failed signature must not lose inbound mail.
            let mut attempt = tx.begin().await?;
            let result = async {
                if !filters::reserve(&mut attempt, *owner, from, rules.days).await? {
                    return Ok(None);
                }
                let reply = app
                    .automatic_message(
                        &mut attempt,
                        &email,
                        from,
                        &rules.subject,
                        &rules.vacation,
                        true,
                    )
                    .await?;
                let blob = app.write_blob(&mut attempt, &reply).await?;
                if let Some(id) = plan.reply_to {
                    let inbox = sqlx::query_scalar(
                        "SELECT id FROM mailboxes WHERE owner_id=$1 AND role='inbox'",
                    )
                    .bind(id)
                    .fetch_one(&mut *attempt)
                    .await?;
                    let (_, _, seq) = core::append_tx(
                        &mut attempt,
                        id,
                        inbox,
                        blob,
                        &mail::metadata(&reply)?,
                        reply.len() as i64,
                        &[],
                        None,
                    )
                    .await?;
                    return Ok(Some((id, seq)));
                }
                forwarding::enqueue(
                    &mut attempt,
                    *owner,
                    "",
                    from,
                    blob,
                    reply.len() as i64,
                    "vacation",
                    None,
                )
                .await?;
                Ok::<_, anyhow::Error>(None)
            }
            .await;
            match result {
                Ok(notice) => {
                    attempt.commit().await?;
                    out.notices.extend(notice);
                }
                Err(_) => {
                    attempt.rollback().await?;
                    tracing::warn!("Could not send automatic reply");
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn capacity(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    n: i64,
) -> Result<()> {
    let (active,global):(i64,i64)=sqlx::query_as("SELECT COALESCE((SELECT active FROM spool_counts WHERE owner_id=$1),0),active FROM spool_total")
    .bind(owner).fetch_one(&mut **tx).await?;
    ensure!(
        active + n <= 10_000 && global + n <= 100_000,
        CoreError::Quota
    );
    Ok(())
}

fn temporary(error: &anyhow::Error) -> bool {
    matches!(
        core::classify_error(error),
        Some(CoreError::Quota | CoreError::RateLimited)
    ) && !error.is::<crate::storage::DiskReserve>()
}

#[allow(clippy::too_many_arguments)]
async fn file_local(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Uuid,
    addresses: &[String],
    junk: bool,
    released: bool,
    verdict: Option<&serde_json::Value>,
    raw: &[u8],
    from: &str,
    blob: Uuid,
    parsed: &mail::Metadata,
) -> Result<Vec<(Uuid, i64)>> {
    use crate::filters;
    let mut notices = Vec::new();
    let rules = filters::load(tx, *owner).await?;
    let fallback = || BTreeMap::from([("INBOX".to_owned(), Vec::new())]);
    let folders = if junk {
        let junk: String =
            sqlx::query_scalar("SELECT name FROM mailboxes WHERE owner_id=$1 AND role='junk'")
                .bind(owner)
                .fetch_one(&mut **tx)
                .await?;
        BTreeMap::from([(junk, Vec::new())])
    } else if released {
        fallback()
    } else if let Some(r) = rules.filter(|r| !r.sieve.is_empty()) {
        filters::filing(&r.sieve, raw, from, addresses).unwrap_or_else(|_| {
            tracing::warn!("Sieve evaluation failed, delivering to INBOX");
            fallback()
        })
    } else {
        fallback()
    };
    let mut delivered = BTreeSet::new();
    for (folder, flags) in folders {
        let mailbox:Uuid=sqlx::query_scalar("SELECT id FROM mailboxes WHERE owner_id=$1 AND (name=$2 OR role='inbox') ORDER BY (name=$2) DESC LIMIT 1").bind(owner).bind(&folder).fetch_one(&mut **tx).await?;
        if !delivered.insert(mailbox) {
            continue;
        }
        let (message, _, seq) = core::append_tx(
            tx,
            *owner,
            mailbox,
            blob,
            parsed,
            raw.len() as i64,
            &flags,
            None,
        )
        .await?;
        if let Some(verdict) = verdict {
            sqlx::query("INSERT INTO junk_verdicts(message,reason,score,junk,ai_revision,ai_queued)
              VALUES($1,$2::jsonb->>'reason',($2::jsonb->>'score')::real,$3,
                (SELECT revision FROM ai_policy WHERE NOT $3 AND NOT coalesce(($2::jsonb->>'no_ai')::boolean,false) AND settings @> '{\"enabled\":true,\"automatic\":true}'
                 AND ($2::jsonb->>'score')::real >= (settings->>'min_score')::real
                 AND NOT EXISTS(SELECT 1 FROM ai_opt_out WHERE owner_id=$4)
                 AND NOT EXISTS(SELECT 1 FROM teams WHERE owner_id=$4)),now())")
              .bind(message).bind(verdict).bind(junk).bind(owner).execute(&mut **tx).await?;
        }
        sqlx::query("UPDATE exchange_events SET mapi_new_mail=true,mapi_flags=$4 WHERE owner_id=$1 AND collection_id=$2 AND source_id=$3 AND kind='message' AND operation='created'")
                .bind(owner).bind(mailbox).bind(message).bind(if parsed.has_attachment { 16i32 } else { 0 }).execute(&mut **tx).await?;
        notices.push((*owner, seq));
    }

    Ok(notices)
}

pub(crate) async fn retry_local(app: &App, id: Uuid, lease: Uuid, owner: Uuid) -> Result<()> {
    use sqlx::Row;
    let mut tx = app.pool.begin().await?;
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
        .execute(&mut *tx)
        .await?;
    core::lock_owner(&mut tx, owner).await?;
    let row=sqlx::query("SELECT q.*,b.raw FROM queue q JOIN blobs b ON q.recovery_blob=b.id WHERE q.id=$1 AND q.owner_id=$2 AND q.lease_token=$3 AND q.status='local' FOR UPDATE OF q")
       .bind(id).bind(owner).bind(lease).fetch_one(&mut *tx).await?;
    let raw: Vec<u8> = row.get("raw");
    let blob: Uuid = row.get("recovery_blob");
    let from: String = row.get("envelope_from");
    let notices = if let Some(addresses) = row.get::<Option<Vec<String>>, _>("local_addresses") {
        let parsed = mail::metadata(&raw)?;
        let result = file_local(
            &mut tx,
            &owner,
            &addresses,
            row.get("junk"),
            false,
            row.get::<Option<serde_json::Value>, _>("local_verdict")
                .as_ref(),
            &raw,
            &from,
            blob,
            &parsed,
        )
        .await?;
        if row.get::<bool, _>("schedule_trusted")
            && !row.get::<bool, _>("junk")
            && !result.is_empty()
        {
            crate::dav::scheduling::incoming(app, &mut tx, owner, &raw, &parsed.from).await?;
        }
        sqlx::query("UPDATE queue SET status='delivered',completed_at=now(),lease_token=NULL,lease_until=NULL,last_error=NULL WHERE id=$1").bind(id).execute(&mut *tx).await?;
        result
    } else {
        crate::forwarding::admit(&mut tx, owner, &from, blob, raw.len() as i64, "forward").await?;
        sqlx::query("UPDATE queue SET status='pending',blob_id=recovery_blob,recovery_blob=NULL,lease_token=NULL,lease_until=NULL,next_attempt=now(),last_error=NULL WHERE id=$1").bind(id).execute(&mut *tx).await?;
        vec![]
    };
    tx.commit().await?;
    for (owner, seq) in notices {
        app.notify(owner, seq, "Email");
    }
    Ok(())
}
