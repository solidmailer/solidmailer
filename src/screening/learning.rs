//! A bounded, mailbox-local nearest-neighbour classifier. Rspamd remains the
//! network scanner. Local votes can change filing, never a reject or hold.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

fn features(owner: Uuid, subject: &str, preview: &str) -> Vec<i64> {
    subject
        .split(|c: char| !c.is_alphabetic())
        .chain(preview.split(|c: char| !c.is_alphabetic()))
        .filter(|s| (4..=48).contains(&s.len()))
        .take(80)
        .map(|w| {
            let h = Sha256::new()
                .chain_update(owner.as_bytes())
                .chain_update(w.to_lowercase().as_bytes())
                .finalize();
            i64::from_be_bytes(h[..8].try_into().unwrap())
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .take(48)
        .collect()
}
fn vote(tokens: &[i64], samples: &[(bool, Vec<i64>)]) -> i32 {
    if tokens.len() < 3 {
        return 0;
    }
    samples
        .iter()
        .filter(|(_, sample)| {
            let same = sample
                .iter()
                .filter(|v| tokens.binary_search(v).is_ok())
                .count();
            same >= 3 && 3 * same >= tokens.len().max(sample.len())
        })
        .map(|(junk, _)| if *junk { 1 } else { -1 })
        .sum()
}
pub(crate) async fn train(tx: &mut Tx<'_>, owner: Uuid, id: Uuid, junk: bool) -> Result<()> {
    let Some((sender, subject, preview)) = sqlx::query_as::<_, (String, String, String)>(
        "SELECT from_address,subject,preview FROM messages WHERE id=$1 AND owner_id=$2
      AND (SELECT learning FROM delivery_guard)",
    )
    .bind(id)
    .bind(owner)
    .fetch_optional(&mut **tx)
    .await?
    else {
        return Ok(());
    };
    let Ok(sender) = config::email(&sender) else {
        return Ok(());
    };
    let tokens = features(owner, &subject, &preview);
    sqlx::query(
        "INSERT INTO spam_reports(owner_id,message,sender,spam,features) VALUES($1,$2,$3,$4,$5)
        ON CONFLICT(owner_id,message) DO UPDATE SET spam=$4,features=$5,created_at=now()",
    )
    .bind(owner)
    .bind(id)
    .bind(sender)
    .bind(junk)
    .bind(tokens)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
pub(crate) async fn movement(
    tx: &mut Tx<'_>,
    owner: Uuid,
    id: Uuid,
    before: &[Uuid],
    after: &[Uuid],
) -> Result<()> {
    let (junk, trash): (Option<Uuid>, Option<Uuid>) = sqlx::query_as(
        "SELECT
        (SELECT id FROM mailboxes WHERE owner_id=$1 AND role='junk'),
        (SELECT id FROM mailboxes WHERE owner_id=$1 AND role='trash')",
    )
    .bind(owner)
    .fetch_one(&mut **tx)
    .await?;
    if let Some(junk) = junk {
        let added = after.contains(&junk);
        if added != before.contains(&junk) && (added || !trash.is_some_and(|t| after.contains(&t)))
        {
            train(tx, owner, id, added).await?;
        }
    }
    Ok(())
}
pub(super) async fn personal(
    tx: &mut Tx<'_>,
    owner: Uuid,
    msg: &crate::mail::Metadata,
    v: &Decision,
) -> Result<Option<(bool, &'static str)>> {
    if !sqlx::query_scalar::<_, bool>("SELECT learning FROM delivery_guard")
        .fetch_one(&mut **tx)
        .await?
    {
        return Ok(None);
    }
    let prior: Option<bool> = sqlx::query_scalar(
        "SELECT spam FROM spam_reports WHERE owner_id=$1 AND sender=lower($2)
      AND created_at>=now()-interval '90 days' ORDER BY created_at DESC,id DESC LIMIT 1",
    )
    .bind(owner)
    .bind(&msg.from)
    .fetch_optional(&mut **tx)
    .await?;
    if prior == Some(true) || (v.aligned && prior == Some(false)) {
        return Ok(Some((prior == Some(true), "Previous sender feedback")));
    }
    let tokens = features(owner, &msg.subject, &msg.preview);
    if tokens.len() < 3 {
        return Ok(None);
    }
    let samples:Vec<(bool,Vec<i64>)>=sqlx::query_as("SELECT spam,features FROM spam_reports WHERE owner_id=$1 AND created_at>=now()-interval '90 days'
        ORDER BY created_at DESC,id DESC LIMIT 256").bind(owner).fetch_all(&mut **tx).await?;
    let votes = vote(&tokens, &samples);
    Ok(if votes >= 2 && !v.allowed {
        Some((true, "Similar to messages marked as junk"))
    } else if votes <= -2 && v.aligned && v.score < v.threshold + 2.0 && !v.junk {
        Some((false, "Similar to trusted messages"))
    } else {
        None
    })
}

impl App {
    pub async fn learning_stats(&self, actor: &User) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',r.owner_id,'email',u.email,
            'spam',count(*) FILTER(WHERE spam),'safe',count(*) FILTER(WHERE NOT spam),'last',max(r.created_at))
            FROM spam_reports r JOIN users u ON u.id=r.owner_id WHERE r.created_at>now()-interval '90 days'
            GROUP BY r.owner_id,u.email ORDER BY max(r.created_at) DESC LIMIT 500").fetch_all(&self.pool).await?)
    }
    pub async fn reset_learning(&self, actor: &User, owner: Uuid) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        crate::core::lock_owner(&mut tx, owner).await?;
        sqlx::query("DELETE FROM spam_reports WHERE owner_id=$1")
            .bind(owner)
            .execute(&mut *tx)
            .await?;
        crate::directory::audit(&mut tx, actor, "learning.reset", &owner.to_string()).await?;
        tx.commit().await?;
        Ok(())
    }
    pub async fn explain_filing(&self, actor: &User, id: Uuid) -> Result<Value> {
        Ok(sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_object('reason',v.reason,'score',v.score,'junk',v.junk)
            FROM junk_verdicts v JOIN messages m ON m.id=v.message WHERE m.owner_id=$1 AND m.id=$2",
        )
        .bind(actor.id)
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .unwrap_or(Value::Null))
    }
}
#[test]
fn feedback_requires_multiple_similar_samples() {
    let owner = Uuid::new_v4();
    let t = features(owner, "Limited offer today", "payment deadline today");
    let other = features(
        Uuid::new_v4(),
        "Limited offer today",
        "payment deadline today",
    );
    assert_eq!(
        vote(&t, &[(true, t.clone()), (true, t.clone()), (false, other)]),
        2
    );
    assert_eq!(vote(&t, &[(true, t.clone()), (false, t.clone())]), 0);
}
