//! Durable API acknowledgements and optional server-wide mail event delivery.
use crate::{
    core::{App, CoreError, invalid},
    directory,
    management::lock_admin,
    model::User,
};
use anyhow::{Result, ensure};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

pub(crate) struct Receipt {
    pub id: Uuid,
    pub transactional: bool,
    pub owner: Uuid,
    pub key_id: Uuid,
    pub key: Option<Vec<u8>>,
    pub payload: Vec<u8>,
    pub result: Value,
}
impl Receipt {
    pub async fn replay(&mut self, tx: &mut Transaction<'_, Postgres>) -> Result<bool> {
        // The unique constraint waits for any simultaneous first sender.
        // On rollback the waiting request may claim the key instead.
        let inserted = sqlx::query(
            "INSERT INTO api_sends(id,owner_id,key_id,request_key,payload_hash,result)
             VALUES($1,$2,$3,$4,$5,'{}') ON CONFLICT(owner_id,key_id,request_key) DO NOTHING",
        )
        .bind(self.id)
        .bind(self.owner)
        .bind(self.key_id)
        .bind(&self.key)
        .bind(&self.payload)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if inserted == 1 {
            return Ok(false);
        }
        let (payload,result):(Vec<u8>,Value)=sqlx::query_as("SELECT payload_hash,result FROM api_sends WHERE owner_id=$1 AND key_id=$2 AND request_key=$3")
            .bind(self.owner).bind(self.key_id).bind(&self.key).fetch_one(&mut **tx).await?;
        ensure!(payload == self.payload, CoreError::Conflict);
        self.result = result;
        Ok(true)
    }
    pub async fn finish(
        &mut self,
        tx: &mut Transaction<'_, Postgres>,
        recipients: &[String],
        queued: usize,
    ) -> Result<()> {
        self.result["delivery_id"] = json!(self.id);
        self.result["queued"] = json!(queued);
        sqlx::query("UPDATE api_sends SET result=$2 WHERE id=$1")
            .bind(self.id)
            .bind(&self.result)
            .execute(&mut **tx)
            .await?;
        if self.transactional {
            sqlx::query(
                "UPDATE queue SET transactional=true WHERE trace_id=$1 AND automation IS NULL",
            )
            .bind(self.id)
            .execute(&mut **tx)
            .await?;
        }
        // Never expose internal expansion of aliases, lists or private forwarding rules.
        sqlx::query("INSERT INTO api_send_recipients(send_id,recipient,job,state)
            SELECT $1,d,q.id,CASE WHEN q.id IS NULL THEN 'delivered' ELSE 'queued' END
            FROM unnest($2::text[]) d LEFT JOIN queue q ON q.trace_id=$1 AND q.recipient=d AND q.automation IS NULL")
            .bind(self.id).bind(recipients).execute(&mut **tx).await?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Hook {
    pub revision: Uuid,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub signing_key: String,
    pub events: Vec<String>,
}

fn signature(key: &[u8], body: &[u8]) -> Result<String> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key)?;
    mac.update(body);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

async fn post_event(
    client: reqwest::Client,
    url: reqwest::Url,
    secret: &[u8],
    body: Vec<u8>,
) -> Result<bool> {
    let signed = signature(secret, &body)?;
    let response = client
        .post(url)
        .header("Content-Type", "application/json")
        .header("X-Solidmailer-Signature", signed)
        .body(body)
        .send()
        .await?;
    Ok(response.status().is_success())
}

impl App {
    pub(crate) async fn configure_hook(&self, actor: &User, hook: Hook) -> Result<()> {
        self.require_admin(actor).await?;
        ensure!(
            hook.events.len() <= 4
                && hook.events.iter().all(|e| matches!(
                    e.as_str(),
                    "incoming" | "delivered" | "deferred" | "bounced"
                )),
            invalid("Invalid mail events")
        );
        let enabled = !hook.events.is_empty();
        if enabled {
            ensure!(
                hook.url.len() <= 2048
                    && (32..=256).contains(&hook.signing_key.len())
                    && hook.signing_key.bytes().all(|b| b.is_ascii_graphic()),
                invalid("Enter a signing key of 32 to 256 visible ASCII characters")
            );
            let url =
                reqwest::Url::parse(&hook.url).map_err(|_| invalid("Enter an HTTPS endpoint"))?;
            crate::transport::https(&url)
                .await
                .map_err(|_| invalid("Choose a public HTTPS endpoint"))?;
        }
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let on: bool =
            sqlx::query_scalar("SELECT enabled FROM api_access WHERE singleton FOR SHARE")
                .fetch_one(&mut *tx)
                .await?;
        ensure!(on || !enabled, invalid("Enable API access first"));
        let changed = sqlx::query(
            "UPDATE mail_webhook SET events=$1,revision=gen_random_uuid() WHERE revision=$2",
        )
        .bind(&hook.events)
        .bind(hook.revision)
        .execute(&mut *tx)
        .await?;
        ensure!(changed.rows_affected() == 1, CoreError::Conflict);
        self.save_service_secret(
            &mut tx,
            "mail-hook-url",
            enabled.then_some(hook.url.as_str()),
        )
        .await?;
        self.save_service_secret(
            &mut tx,
            "mail-hook-key",
            enabled.then_some(hook.signing_key.as_str()),
        )
        .await?;
        sqlx::query("DELETE FROM mail_webhook_jobs")
            .execute(&mut *tx)
            .await?;
        directory::audit(
            &mut tx,
            actor,
            "api.webhook",
            if enabled { "enabled" } else { "disabled" },
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
    pub(crate) async fn hook_status(&self) -> Result<Value> {
        Ok(sqlx::query_scalar("SELECT jsonb_build_object('events',events,'revision',revision,
          'pending',(SELECT count(*) FROM mail_webhook_jobs j WHERE j.revision=w.revision AND due IS NOT NULL),
          'failed',(SELECT count(*) FROM mail_webhook_jobs j WHERE j.revision=w.revision AND due IS NULL))
          FROM mail_webhook w").fetch_one(&self.pool).await?)
    }
    async fn dispatch_event(&self) -> Result<bool> {
        let row:Option<(Uuid,String,Value,i32,Vec<u8>,Vec<u8>)>=sqlx::query_as("WITH candidate AS (
            SELECT j.id,u.value url,k.value secret FROM mail_webhook_jobs j
            JOIN mail_webhook w USING(revision) CROSS JOIN api_access a
            JOIN service_secrets u ON u.purpose='mail-hook-url'
            JOIN service_secrets k ON k.purpose='mail-hook-key'
            WHERE a.enabled AND j.due<=now() ORDER BY j.due,j.id LIMIT 1 FOR UPDATE OF j SKIP LOCKED)
            UPDATE mail_webhook_jobs j SET due=now()+interval '2 minutes',attempts=j.attempts+1 FROM candidate c WHERE j.id=c.id
            RETURNING j.id,j.event,j.payload,j.attempts,c.url,c.secret")
            .fetch_optional(&self.pool).await?;
        let Some((id, event, data, attempt, url, secret)) = row else {
            return Ok(false);
        };
        // Claim and credentials came from the same revision. Never send an old
        // destination's queued events to a replacement endpoint.
        let post = async {
            let url = self.credential_key.unprotect("mail-hook-url", &url)?;
            let secret = self.credential_key.unprotect("mail-hook-key", &secret)?;
            let url = reqwest::Url::parse(std::str::from_utf8(&url)?)?;
            let body = serde_json::to_vec(&json!({"id":id,"event":event,"data":data}))?;
            let client = crate::transport::https(&url).await?;
            post_event(client, url, &secret, body).await
        };
        let success = matches!(
            tokio::time::timeout(std::time::Duration::from_secs(30), post).await,
            Ok(Ok(true))
        );
        if success {
            sqlx::query("DELETE FROM mail_webhook_jobs WHERE id=$1 AND attempts=$2")
                .bind(id)
                .bind(attempt)
                .execute(&self.pool)
                .await?;
        } else {
            sqlx::query("UPDATE mail_webhook_jobs SET due=CASE WHEN attempts<10 THEN now()+make_interval(secs=>least(3600,30*power(2,attempts-1))) END WHERE id=$1 AND attempts=$2")
                .bind(id).bind(attempt).execute(&self.pool).await?;
            if attempt >= 10 {
                self.alert(
                    None,
                    "Webhook delivery failed",
                    "Check the mail webhook under API access.",
                )
                .await?;
            }
        }
        Ok(true)
    }
}

pub(crate) async fn worker(app: std::sync::Arc<App>) {
    loop {
        match app.dispatch_event().await {
            Ok(true) => continue,
            Ok(false) => {}
            Err(_) => tracing::warn!("Mail webhook queue unavailable"),
        }
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn webhook_retries_identical_signed_payload_after_unavailable_response() {
        use axum::{
            Router,
            http::{HeaderMap, StatusCode},
            routing::post,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let handler = Router::new().route(
            "/event",
            post(move |headers: HeaderMap, body: String| {
                let counter = counter.clone();
                async move {
                    assert_eq!(headers["content-type"], "application/json");
                    assert_eq!(body, r#"{"id":"7","event":"delivered"}"#);
                    assert_eq!(
                        headers["x-solidmailer-signature"],
                        super::signature(b"fixture", body.as_bytes()).unwrap()
                    );
                    if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = reqwest::Url::parse(&format!("http://{}/event", listener.local_addr().unwrap()))
            .unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, handler).await.unwrap() });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for success in [false, true] {
            let result = super::post_event(
                client.clone(),
                url.clone(),
                b"fixture",
                br#"{"id":"7","event":"delivered"}"#.to_vec(),
            )
            .await
            .unwrap();
            assert_eq!(result, success);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        server.abort();
    }
    #[test]
    fn signs_exact_webhook_bytes() {
        assert_eq!(
            super::signature(b"key", b"The quick brown fox jumps over the lazy dog").unwrap(),
            "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }
}
