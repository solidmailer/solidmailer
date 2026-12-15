//! Delay the entire submission, including local recipients and Sent filing.
//! The immutable draft remains quota charged until submission or cancellation.
use super::*;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub email_id: Uuid,
    pub identity_id: String,
    #[serde(default)]
    pub send_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub delay_seconds: Option<i64>,
}

async fn draft(tx: &mut Transaction<'_, Postgres>, owner: Uuid, p: &Prepared) -> Result<()> {
    ensure!(sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id
        JOIN mailboxes b ON b.id=mm.mailbox_id WHERE m.owner_id=$1 AND m.id=$2 AND m.blob_id=$3 AND b.role='drafts'
        AND $4=ANY(mm.flags) AND NOT $5=ANY(mm.flags))")
        .bind(owner).bind(p.email).bind(p.blob).bind("\\Draft").bind("\\Deleted").fetch_one(&mut **tx).await?,core::invalid("Choose a saved draft"));
    Ok(())
}
impl App {
    pub async fn schedule_email(&self, user: &User, input: Schedule) -> Result<Value> {
        let now = Utc::now();
        let delay = input.delay_seconds.unwrap_or(10);
        ensure!(
            (1..=120).contains(&delay),
            core::invalid("Choose a delay between 1 and 120 seconds")
        );
        let due = input
            .send_at
            .unwrap_or(now + chrono::Duration::seconds(delay));
        ensure!(
            due > now && due <= now + chrono::Duration::days(366),
            core::invalid("Choose a future time within one year")
        );
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
            .execute(&mut *tx)
            .await?;
        let p = prepare(
            self,
            &mut tx,
            user,
            &json!({"emailId":input.email_id,"identityId":input.identity_id}),
            &crate::jmap::interop::context(self),
        )
        .await
        .map_err(|_| core::invalid("Check the draft, sender and recipients"))?;
        core::lock_owner(&mut tx, user.id).await?;
        draft(&mut tx, user.id, &p).await?;
        let id = Uuid::new_v4();
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM scheduled_mail WHERE owner_id=$1")
                .bind(user.id)
                .fetch_one(&mut *tx)
                .await?;
        ensure!(count < 1000, CoreError::Quota);
        ensure!(sqlx::query("INSERT INTO scheduled_mail(id,owner_id,message_id,blob,identity_id,due,retry_at) VALUES($1,$2,$3,$4,$5,$6,$6) ON CONFLICT DO NOTHING")
          .bind(id).bind(user.id).bind(p.email).bind(p.blob).bind(&input.identity_id).bind(due).execute(&mut *tx).await?.rows_affected()==1,CoreError::Conflict);
        tx.commit().await?;
        Ok(json!({"id":id,"email_id":p.email,"due":due}))
    }
    pub async fn scheduled_emails(&self, user: &User) -> Result<Vec<Value>> {
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',s.id,'email_id',s.message_id,'subject',m.subject,'due',s.due,'failure',s.failure,'next',s.retry_at)
           FROM scheduled_mail s JOIN messages m ON m.id=s.message_id WHERE s.owner_id=$1 ORDER BY s.due LIMIT 1000").bind(user.id).fetch_all(&self.pool).await?)
    }
    pub async fn cancel_email(&self, user: &User, id: Uuid) -> Result<()> {
        ensure!(
            sqlx::query("DELETE FROM scheduled_mail WHERE id=$1 AND owner_id=$2")
                .bind(id)
                .bind(user.id)
                .execute(&self.pool)
                .await?
                .rows_affected()
                == 1,
            CoreError::NotFound
        );
        Ok(())
    }
    pub async fn deliver_due(&self) -> Result<bool> {
        let Some(row)=sqlx::query("SELECT * FROM scheduled_mail WHERE retry_at<=now() AND failure IS NULL ORDER BY retry_at LIMIT 1").fetch_optional(&self.pool).await? else{return Ok(false)};
        let id: Uuid = row.get("id");
        let owner: Uuid = row.get("owner_id");
        let attempt=async{
            let _slot=self.transfer_slots.acquire().await?;
            let user=crate::db::user(&self.pool,owner).await?.ok_or(CoreError::NotFound)?;
            let mut tx=self.pool.begin().await?;
            sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE").execute(&mut *tx).await?;
            let context=crate::jmap::interop::context(self);
            let p=prepare(self,&mut tx,&user,&json!({"emailId":row.get::<Uuid,_>("message_id"),"identityId":row.get::<String,_>("identity_id")}),&context).await?;
            delivery_store::lock(&mut tx,&[&p.plan],Some(owner)).await?;
            // A cancellation that committed before this lock always wins.
            let claimed=sqlx::query("DELETE FROM scheduled_mail WHERE id=$1 AND owner_id=$2 AND blob=$3 AND retry_at<=now() AND failure IS NULL")
                .bind(id).bind(owner).bind(p.blob).execute(&mut *tx).await?;
            if claimed.rows_affected()==0{return Ok::<_,anyhow::Error>(())}
            draft(&mut tx,owner,&p).await?;
            let count:i64=sqlx::query_scalar("SELECT count(*) FROM submissions WHERE owner_id=$1").bind(owner).fetch_one(&mut *tx).await?;
            ensure!(count<100000,CoreError::Quota);
            let (_,_,outcome)=commit_submission(self,&mut tx,&user,&p,true).await?;
            let sent:Uuid=sqlx::query_scalar("SELECT id FROM mailboxes WHERE owner_id=$1 AND role='sent'").bind(owner).fetch_one(&mut *tx).await?;
            crate::jmap::email_store::update(self,&mut tx,owner,p.email,&json!({"mailboxIds":{sent.to_string():true},"keywords/$draft":null,"keywords/$seen":true}),&context).await?;
            let seq:i64=sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1").bind(owner).fetch_one(&mut *tx).await?;
            tx.commit().await?;
            self.notify(owner,seq,"EmailSubmission");self.notify(owner,seq,"Email");
            for (id,seq) in outcome.notices{self.notify(id,seq,"Email");}
            Ok(())
        }.await;
        if let Err(e) = attempt {
            let limit = e.is::<crate::traffic::SendingLimit>();
            let retry = limit
                || e.is::<sqlx::Error>()
                || matches!(
                    core::classify_error(&e),
                    Some(CoreError::RateLimited | CoreError::Quota)
                );
            sqlx::query("UPDATE scheduled_mail SET attempts=attempts+1,retry_at=now()+interval '10 minutes',
               failure=CASE WHEN $2 AND attempts<143 THEN NULL ELSE 'Check recipients, sending limits or available storage' END WHERE id=$1")
                .bind(id).bind(retry).execute(&self.pool).await?;
            tracing::warn!(%id,"Scheduled submission deferred or failed");
        }
        Ok(true)
    }
}
pub(crate) async fn worker(app: std::sync::Arc<App>) {
    loop {
        if !matches!(app.deliver_due().await, Ok(true)) {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    }
}
