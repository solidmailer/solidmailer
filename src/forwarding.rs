//! Verified external destinations and single-hop mailbox delivery.
use crate::{
    auth, config,
    core::{self, App, CoreError},
    directory::{self, Scope, host},
    model::User,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use std::collections::BTreeSet;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub address: String,
    #[serde(default)]
    pub standalone: bool,
    #[serde(default)]
    pub keep_copy: bool,
    pub destinations: Vec<String>,
}
#[derive(Deserialize)]
pub struct Verification {
    pub address: String,
    pub destination: String,
    pub code: String,
}

type Tx<'a> = Transaction<'a, Postgres>;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn enqueue(
    tx: &mut Tx<'_>,
    owner: Uuid,
    from: &str,
    to: &str,
    blob: Uuid,
    size: i64,
    kind: &str,
    trace: Option<(Uuid, &str)>,
) -> Result<Uuid> {
    crate::traffic::reserve(tx, owner, from, "", 1).await?;
    let (trace, reference) = trace.unwrap_or_else(|| (Uuid::new_v4(), ""));
    let (pending,total,automatic):(i64,i64,i64)=sqlx::query_as("SELECT count(*) FILTER(WHERE status='pending'),count(*),count(*) FILTER(WHERE automation=$2 AND created_at>now()-interval '1 hour') FROM queue WHERE owner_id=$1").bind(owner).bind(kind).fetch_one(&mut **tx).await?;
    ensure!(
        pending < 10000
            && total < 100000
            && automatic
                < match kind {
                    "verify" => 30,
                    "vacation" => 100,
                    _ => 2000,
                }
            && sqlx::query_scalar::<_, i64>("SELECT count(*) FROM queue WHERE status='pending'")
                .fetch_one(&mut **tx)
                .await?
                < 100000,
        CoreError::Quota
    );
    if !crate::storage::holds(tx, owner, blob).await? {
        crate::storage::check(tx, owner, size).await?;
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO queue(id,owner_id,blob_id,envelope_from,recipient,automation,trace_id,message_ref) VALUES($1,$2,$3,$4,$5,$6,$7,left($8,512))").bind(id).bind(owner).bind(blob).bind(from).bind(to).bind(kind).bind(trace).bind(reference).execute(&mut **tx).await?;
    Ok(id)
}

impl App {
    pub(crate) async fn automatic_message(
        &self,
        tx: &mut Tx<'_>,
        from: &str,
        to: &str,
        subject: &str,
        text: &str,
        vacation: bool,
    ) -> Result<Vec<u8>> {
        let raw = mail_builder::MessageBuilder::new()
            .from(from)
            .to(to)
            .subject(subject)
            .header(
                "Auto-Submitted",
                mail_builder::headers::raw::Raw::new(if vacation {
                    "auto-replied"
                } else {
                    "auto-generated"
                }),
            )
            .header(
                "X-Auto-Response-Suppress",
                mail_builder::headers::raw::Raw::new("All"),
            )
            .text_body(text)
            .write_to_vec()?;
        self.sign_message_tx(tx, from, crate::mail::canonicalize(raw)?)
            .await
    }
    pub async fn forwarders(&self, actor: &User) -> Result<Vec<Value>> {
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, false).await?;
        let data=sqlx::query_scalar("SELECT to_jsonb(r)||jsonb_build_object('targets',ARRAY(SELECT jsonb_build_object('destination',t.destination,'internal',t.local_id IS NOT NULL,'verified',t.verified,'expired',NOT verified AND issued_at<now()-interval '1 day') FROM forward_targets t WHERE t.address=r.address ORDER BY t.destination)) FROM forward_routes r WHERE $1 OR (split_part(r.address,'@',2)=ANY($2) AND (r.standalone OR sm_delegable(r.owner_id,$2))) ORDER BY address LIMIT 10000")
            .bind(s.global).bind(s.domains).fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok(data)
    }
    pub async fn set_forwarder(&self, actor: &User, input: Route) -> Result<()> {
        let address = config::email(&input.address).map_err(core::invalid)?;
        let domain = host(&address);
        ensure!(
            input.destinations.len() <= 10,
            CoreError::Invalid("Use up to ten destinations".into())
        );
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, true).await?;
        s.domain(domain)?;
        let existing: Option<(Uuid, bool)> =
            sqlx::query_as("SELECT owner_id,standalone FROM forward_routes WHERE address=$1")
                .bind(&address)
                .fetch_optional(&mut *tx)
                .await?;
        let owner = if let Some((id, standalone)) = existing {
            ensure!(standalone == input.standalone, CoreError::Conflict);
            id
        } else if input.standalone {
            directory::vacant(&mut tx, &address).await?;
            if s.global {
                sqlx::query_scalar("SELECT id FROM users WHERE active AND (domain=$1 OR id IN
                    (SELECT account FROM sm_recipient('postmaster@'||$1) WHERE kind IN ('mailbox','alias')))
                    ORDER BY (id IN (SELECT account FROM sm_recipient('postmaster@'||$1))) DESC,created_at,id LIMIT 1")
                    .bind(domain).fetch_optional(&mut *tx).await?.ok_or_else(||core::invalid("Create the first mailbox or assign postmaster before adding a forwarder"))?
            } else {
                actor.id
            }
        } else {
            sqlx::query_scalar("SELECT id FROM users WHERE email=$1")
                .bind(&address)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(CoreError::NotFound)?
        };
        if !input.standalone {
            s.account(&mut tx, owner).await?;
        }
        if input.destinations.is_empty() {
            sqlx::query("DELETE FROM forward_routes WHERE address=$1")
                .bind(&address)
                .execute(&mut *tx)
                .await?;
            directory::audit(&mut tx, actor, "forwarding.removed", &address).await?;
            tx.commit().await?;
            return Ok(());
        }
        sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
            .execute(&mut *tx)
            .await?;
        core::lock_owner(&mut tx, owner).await?;
        sqlx::query("INSERT INTO forward_routes(address,owner_id,standalone,keep_copy) VALUES($1,$2,$3,$4) ON CONFLICT(address) DO UPDATE SET keep_copy=$4").bind(&address).bind(owner).bind(input.standalone).bind(!input.standalone && input.keep_copy).execute(&mut *tx).await?;
        let mut destinations = BTreeSet::new();
        for destination in &input.destinations {
            let mut to = config::transport_email(destination).map_err(core::invalid)?;
            let local =
                sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM domains WHERE name=$1)")
                    .bind(host(&to))
                    .fetch_one(&mut *tx)
                    .await?;
            if local {
                to.make_ascii_lowercase();
            }
            ensure!(
                destinations.insert(to.clone()) && to != address,
                CoreError::Invalid("Use unique destinations other than the source".into())
            );
            if local {
                s.domain(host(&to))?;
                let id: Uuid = sqlx::query_scalar("SELECT id FROM users WHERE email=$1 AND active")
                    .bind(&to)
                    .fetch_optional(&mut *tx)
                    .await?
                    .ok_or_else(|| {
                        CoreError::Invalid(
                            "Internal destinations must be active primary mailbox addresses".into(),
                        )
                    })?;
                ensure!(input.standalone || id != owner, CoreError::Conflict);
                sqlx::query("INSERT INTO forward_targets(address,destination,local_id,verified) VALUES($1,$2,$3,true) ON CONFLICT(address,destination) DO UPDATE SET local_id=$3,verified=true,challenge=NULL").bind(&address).bind(&to).bind(id).execute(&mut *tx).await?;
            } else {
                let code = Uuid::new_v4().simple().to_string();
                let issued=sqlx::query("INSERT INTO forward_targets(address,destination,verified,challenge) VALUES($1,$2,false,$3) ON CONFLICT(address,destination) DO UPDATE SET challenge=$3,issued_at=now() WHERE NOT forward_targets.verified AND forward_targets.issued_at<now()-interval '1 day'").bind(&address).bind(&to).bind(auth::digest(&code)).execute(&mut *tx).await?.rows_affected();
                if issued > 0 {
                    let from = format!("postmaster@{domain}");
                    let text = format!(
                        "Someone requested forwarding from {address} to this address. If you agree, provide this code to the administrator who set it up. It expires in 24 hours.\r\n\r\n{code}\r\n\r\nOtherwise ignore this message. No forwarding will start without verification."
                    );
                    let raw = self
                        .automatic_message(
                            &mut tx,
                            &from,
                            &to,
                            "Confirm email forwarding",
                            &text,
                            false,
                        )
                        .await?;
                    let blob = self.write_blob(&mut tx, &raw).await?;
                    enqueue(
                        &mut tx,
                        owner,
                        "",
                        &to,
                        blob,
                        raw.len() as i64,
                        "verify",
                        None,
                    )
                    .await?;
                }
            }
        }
        sqlx::query("DELETE FROM forward_targets WHERE address=$1 AND NOT (destination=ANY($2))")
            .bind(&address)
            .bind(destinations.into_iter().collect::<Vec<_>>())
            .execute(&mut *tx)
            .await?;
        if !input.standalone {
            let cycle:bool=sqlx::query_scalar("WITH RECURSIVE reach(id) AS (SELECT local_id FROM forward_targets WHERE address=$1 AND local_id IS NOT NULL UNION SELECT t.local_id FROM reach JOIN forward_routes r ON r.owner_id=reach.id AND NOT r.standalone JOIN forward_targets t ON t.address=r.address WHERE t.local_id IS NOT NULL) SELECT EXISTS(SELECT 1 FROM reach WHERE id=$2)").bind(&address).bind(owner).fetch_one(&mut *tx).await?;
            ensure!(
                !cycle,
                CoreError::Invalid("This would create a forwarding loop".into())
            );
        }
        directory::audit(&mut tx, actor, "forwarding.updated", &address).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn verify_forwarder(&self, actor: &User, input: Verification) -> Result<()> {
        let address = config::email(&input.address).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        let s = Scope::load(&mut tx, actor, true).await?;
        s.domain(host(&address))?;
        let (owner, standalone): (Uuid, bool) =
            sqlx::query_as("SELECT owner_id,standalone FROM forward_routes WHERE address=$1")
                .bind(&address)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(CoreError::NotFound)?;
        if !standalone {
            s.account(&mut tx, owner).await?;
        }
        ensure!(sqlx::query("UPDATE forward_targets SET verified=true,challenge=NULL WHERE address=$1 AND destination=$2 AND NOT verified AND challenge=$3 AND issued_at>=now()-interval '1 day'").bind(&address).bind(&input.destination).bind(auth::digest(input.code.trim())).execute(&mut *tx).await?.rows_affected()==1,CoreError::Invalid("Incorrect or expired verification code".into()));
        directory::audit(&mut tx, actor, "forwarding.verified", &address).await?;
        tx.commit().await?;
        Ok(())
    }
}

impl App {
    /// Deliver through the same address plan as SMTP, including local filing.
    pub async fn test_forwarder(&self, actor: &User, source: &str) -> Result<()> {
        let address = config::email(source).map_err(core::invalid)?;
        let mut tx = self.pool.begin().await?;
        let scope = Scope::load(&mut tx, actor, true).await?;
        scope.domain(host(&address))?;
        let (owner, standalone): (Uuid, bool) =
            sqlx::query_as("SELECT owner_id,standalone FROM forward_routes WHERE address=$1")
                .bind(&address)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(CoreError::NotFound)?;
        if !standalone {
            scope.account(&mut tx, owner).await?;
        }
        let approved=sqlx::query("UPDATE forward_routes SET last_test=now() WHERE address=$1 AND (last_test IS NULL OR last_test<now()-interval '1 minute') AND EXISTS(SELECT 1 FROM forward_targets WHERE address=$1 AND verified)")
            .bind(&address).execute(&mut *tx).await?.rows_affected();
        ensure!(
            approved == 1,
            CoreError::Invalid("Verify a destination and allow one minute between tests".into())
        );
        let sender = format!("postmaster@{}", host(&address));
        let raw = self
            .automatic_message(
                &mut tx,
                &sender,
                &address,
                "Forwarding test",
                &format!("This is a test of the forwarding settings for {address}."),
                false,
            )
            .await?;
        let metadata = crate::mail::metadata(&raw)?;
        let plan =
            crate::delivery_store::resolve(&mut tx, std::slice::from_ref(&address), false, &sender)
                .await?;
        crate::delivery_store::lock(&mut tx, &[&plan], None).await?;
        let out = crate::delivery_store::persist(
            self, &mut tx, &plan, &sender, &raw, &metadata, None, false, None,
        )
        .await?;
        directory::audit(&mut tx, actor, "forwarding.test", &address).await?;
        tx.commit().await?;
        for (id, seq) in out.notices {
            self.notify(id, seq, "Email");
        }
        Ok(())
    }
}

/// Stateful SRS. The random tag and exact match of the entire, expiring
/// address authenticate a bounce. Extended addresses use a database short form.
pub(crate) fn rewrite(from: &str, domain: &str) -> Result<String> {
    let address = config::email(from).map_err(core::invalid)?;
    let (local, source) = address.split_once('@').unwrap();
    let token = Uuid::new_v4().simple().to_string();
    let tag = &token[..20];
    let days = (chrono::Utc::now().timestamp() / 86400) as usize;
    let base = b"abcdefghijklmnopqrstuvwxyz234567";
    let stamp = format!(
        "{}{}",
        base[(days >> 5) & 31] as char,
        base[days & 31] as char
    );
    let result = if let Some(inner) = local.strip_prefix("srs0=") {
        format!("srs1={tag}={source}=={inner}@{domain}")
    } else if let Some((_, inner)) = local.strip_prefix("srs1=").and_then(|v| v.split_once('=')) {
        format!("srs1={tag}={inner}@{domain}")
    } else {
        format!("srs0={tag}={stamp}={source}={local}@{domain}")
    };
    Ok(config::email(&result)
        .unwrap_or_else(|_| format!("srs0={tag}={stamp}=db={}@{domain}", &token[20..])))
}
#[test]
fn srs_return_paths_are_unique_and_bounded() {
    let a = rewrite("me@one.test", "two.test").unwrap();
    assert!(a.starts_with("srs0=") && a.ends_with("=one.test=me@two.test"));
    assert_ne!(a, rewrite("me@one.test", "two.test").unwrap());
    assert!(
        rewrite("SRS0=abcd=tt=a.t=x@b.t", "two.test")
            .unwrap()
            .starts_with("srs1=")
    );
    assert!(
        rewrite(&format!("{}@one.test", "x".repeat(64)), "two.test")
            .unwrap()
            .contains("=db=")
    );
}
