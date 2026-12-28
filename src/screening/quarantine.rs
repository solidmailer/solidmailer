use super::*;
use crate::{
    delivery_store::{self, Plan},
    mail,
};
use sqlx::Row;

impl App {
    pub(crate) async fn quarantine_message(
        &self,
        tx: &mut Tx<'_>,
        plan: &Plan,
        from: &str,
        raw: &[u8],
        parsed: &mail::Metadata,
        v: &Decision,
    ) -> Result<()> {
        self.check_space(tx, raw.len() as u64).await?;
        sqlx::query("SELECT pg_advisory_xact_lock(833742917)")
            .execute(&mut **tx)
            .await?;
        let fits:bool=sqlx::query_scalar("SELECT count(*)<25000 AND COALESCE(sum(size),0)+$1::bigint<=2147483648 FROM quarantine")
            .bind(raw.len() as i64).fetch_one(&mut **tx).await?;
        ensure!(fits, Rejection("452 4.3.1 Quarantine storage full\r\n"));
        let recipients: Vec<String> = plan.local.values().flatten().cloned().collect();
        let reason = v.hold.unwrap_or("Spam policy");
        sqlx::query("INSERT INTO quarantine(id,recipients,routing,sender,subject,message_ref,reason,score,size,raw,antivirus_hold)
         VALUES($1,$2,$3,$4,left($5,512),left($6,512),$7,$8,$9,$10,$11)")
        .bind(plan.trace).bind(&recipients).bind(json!(plan.local)).bind(from).bind(&parsed.subject)
        .bind(&parsed.message_id).bind(reason).bind(v.score).bind(raw.len() as i64).bind(raw).bind(v.antivirus_hold).execute(&mut **tx).await?;
        Event {
            trace: plan.trace,
            message_id: &parsed.message_id,
            from,
            recipients: &recipients,
            outgoing: false,
            status: "quarantined",
            detail: reason,
        }
        .record(tx)
        .await?;
        Ok(())
    }

    pub async fn quarantine(&self, actor: &User, query: &str) -> Result<Vec<Value>> {
        self.quarantine_scoped(actor, query, "").await
    }
    pub(crate) async fn quarantine_scoped(
        &self,
        actor: &User,
        query: &str,
        domain: &str,
    ) -> Result<Vec<Value>> {
        self.require_admin(actor).await?;
        ensure!(
            query.len() <= 512 && !query.contains('\0'),
            invalid("Invalid search text")
        );
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',id,'created_at',created_at,'recipients',recipients,'sender',sender,
            'subject',subject,'message_id',message_ref,'size',size,'score',score,'reason',reason,'antivirus_hold',antivirus_hold)
            FROM quarantine WHERE ($2='' OR EXISTS(SELECT FROM unnest(recipients) r WHERE lower(split_part(r,'@',2))=$2)) AND ($1='' OR strpos(lower(concat_ws(' ',sender,array_to_string(recipients,' '),subject,message_ref,id)),lower($1))>0)
            ORDER BY created_at DESC LIMIT 200").bind(query.trim()).bind(domain).fetch_all(&self.pool).await?)
    }

    pub async fn review_spam(&self, actor: &User, id: Uuid, release: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let row = sqlx::query("DELETE FROM quarantine WHERE id=$1 RETURNING *")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(CoreError::NotFound)?;
        let from: String = row.get("sender");
        let recipients: Vec<String> = row.get("recipients");
        let message_id: String = row.get("message_ref");
        let mut notices = Vec::new();
        if release {
            let raw: Vec<u8> = row.get("raw");
            let mut av = crate::antivirus::policy(&mut *tx).await?;
            let parsed = mail::metadata(&raw).map_err(invalid)?;
            let mut plan = delivery_store::resolve(&mut tx, &recipients, false, &from).await?;
            ensure!(
                json!(plan.local) == row.get::<Value, _>("routing"),
                invalid("Recipient ownership changed")
            );
            let mut policy: Settings = sqlx::query_as("SELECT * FROM screening")
                .fetch_one(&mut *tx)
                .await?;
            policy.antivirus |= row.get::<bool, _>("antivirus_hold");
            if policy.antivirus {
                let checks = policies::Policies::read(
                    &mut tx,
                    &plan.local.keys().copied().collect::<Vec<_>>(),
                    &recipients,
                    &policy,
                    &raw,
                )
                .await?;
                for (owner, addresses) in &plan.local {
                    let p = checks.effective(*owner, addresses)?;
                    av.encrypted |= p.av.encrypted;
                    av.macros |= p.av.macros;
                    ensure!(
                        checks.file_reason(&p, &raw).is_none(),
                        invalid("Recipient attachment policy still blocks this message")
                    );
                }
                self.av_check(&av, crate::antivirus::Source::Review, Some(id), &raw, None)
                    .await?;
            }
            plan.trace = id;
            plan.release_locally();
            delivery_store::lock(&mut tx, &[&plan], None).await?;
            notices = delivery_store::persist(
                self, &mut tx, &plan, &from, &raw, &parsed, None, false, None,
            )
            .await?
            .notices;
        }
        let status = if release { "released" } else { "discarded" };
        Event {
            trace: id,
            message_id: &message_id,
            from: &from,
            recipients: &recipients,
            outgoing: false,
            status,
            detail: "Quarantine review",
        }
        .record(&mut tx)
        .await?;
        directory::audit(
            &mut tx,
            actor,
            &format!("quarantine.{status}"),
            &id.to_string(),
        )
        .await?;
        tx.commit().await?;
        for (owner, seq) in notices {
            self.notify(owner, seq, "Email");
        }
        Ok(())
    }
}
