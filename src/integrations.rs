//! Provider credentials never leave the server; DNS writes use a fresh reviewed plan.
use crate::{
    core::{App, CoreError},
    dns::{self, Record},
    model::User,
};
use anyhow::{Result, ensure};
use reqwest::{Client, Method};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::time::Duration;
use uuid::Uuid;

const API: &str = "https://api.cloudflare.com/client/v4";
#[cfg(test)]
#[path = "integrations_tests.rs"]
mod tests;
#[derive(Serialize)]
pub struct Status {
    pub connected: bool,
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Connect {
    pub token: String,
}
#[derive(Clone, Deserialize, Serialize)]
struct Zone {
    id: String,
    name: String,
    status: String,
}
#[derive(Clone, Deserialize, Serialize)]
struct Existing {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    data: Value,
    #[serde(default)]
    priority: Option<u16>,
    #[serde(default)]
    proxied: bool,
}
#[derive(Serialize)]
pub struct Item {
    pub record: Record,
    pub zone: String,
    pub status: String,
    pub detail: String,
    pub existing: Vec<Value>,
}
#[derive(Serialize)]
pub struct Plan {
    pub domain: String,
    pub revision: String,
    pub records: Vec<Item>,
    pub missing: usize,
    pub conflicts: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Apply {
    pub revision: String,
}
#[derive(Serialize)]
pub struct Applied {
    pub created: usize,
    pub plan: Plan,
}

struct Cloudflare {
    client: Client,
    token: zeroize::Zeroizing<Vec<u8>>,
    base: String,
}
impl Cloudflare {
    fn new(token: zeroize::Zeroizing<Vec<u8>>) -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(15))
                .build()?,
            token,
            base: API.into(),
        })
    }
    async fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<T> {
        #[derive(Deserialize)]
        struct Envelope<T> {
            success: bool,
            result: T,
        }
        let token = std::str::from_utf8(&self.token)
            .map_err(|_| CoreError::Invalid("Invalid stored Cloudflare token".into()))?;
        let mut request = self
            .client
            .request(method, format!("{}{path}", self.base))
            .bearer_auth(token)
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let mut response = request.send().await.map_err(|_| {
            CoreError::Invalid(
                "Cloudflare is unreachable. Check network access and try again.".into(),
            )
        })?;
        ensure!(
            response.status().is_success(),
            CoreError::Invalid(format!(
                "Cloudflare returned HTTP {}. Check the token's Zone Read and DNS Edit permissions and selected zones.",
                response.status().as_u16()
            ))
        );
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| CoreError::Invalid("Cannot read the Cloudflare response".into()))?
        {
            ensure!(
                bytes.len() + chunk.len() <= 1024 * 1024,
                CoreError::Invalid("Cloudflare response exceeds the size limit".into())
            );
            bytes.extend_from_slice(&chunk);
        }
        let envelope: Envelope<T> = serde_json::from_slice(&bytes)
            .map_err(|_| CoreError::Invalid("Cloudflare returned an invalid response".into()))?;
        ensure!(
            envelope.success,
            CoreError::Invalid(
                "Cloudflare rejected the operation. Check token permissions and DNS conflicts."
                    .into()
            )
        );
        Ok(envelope.result)
    }
    async fn zone(&self, name: &str) -> Result<Zone> {
        let labels: Vec<_> = name.trim_end_matches('.').split('.').collect();
        for i in 0..labels.len().saturating_sub(1) {
            if labels[i].starts_with('_') {
                continue;
            }
            let candidate = labels[i..].join(".");
            let zones: Vec<Zone> = self
                .request(
                    Method::GET,
                    "/zones",
                    &[
                        ("name", &candidate),
                        ("status", "active"),
                        ("per_page", "50"),
                    ],
                    None,
                )
                .await?;
            if let Some(zone) = zones
                .into_iter()
                .find(|z| z.name.eq_ignore_ascii_case(&candidate) && z.status == "active")
            {
                ensure!(
                    zone.id.len() == 32 && zone.id.bytes().all(|c| c.is_ascii_hexdigit()),
                    CoreError::Invalid("Cloudflare returned an invalid zone identifier".into())
                );
                return Ok(zone);
            }
        }
        Err(CoreError::Invalid(format!("No active Cloudflare zone accessible for {name}. Grant the token access to the mail domain and hostname zones.")).into())
    }
    async fn inspect(&self, record: &Record) -> Result<(Item, String)> {
        let zone = self.zone(&record.name).await?;
        let path = format!("/zones/{}/dns_records", zone.id);
        // A single owner name can contain unrelated TXT values; retain them.
        let mut entries: Vec<Existing> = self
            .request(
                Method::GET,
                &path,
                &[("name", &record.name), ("per_page", "500")],
                None,
            )
            .await?;
        for entry in &mut entries {
            if entry.kind == "SRV"
                && let Some(target) = entry.data["target"].as_str()
            {
                entry.content = format!(
                    "{} {} {} {target}",
                    entry.data["priority"], entry.data["weight"], entry.data["port"]
                );
            }
        }
        entries.sort_by(|a, b| a.id.cmp(&b.id));
        ensure!(
            entries.len() < 500,
            CoreError::Invalid("Too many records at this DNS name to make a safe plan".into())
        );
        let incompatible = entries.iter().any(|e| {
            e.name.eq_ignore_ascii_case(&record.name)
                && ((e.kind == "CNAME") != (record.kind == "CNAME"))
        });
        let relevant: Vec<_> = entries
            .iter()
            .filter(|e| {
                e.name.eq_ignore_ascii_case(&record.name)
                    && e.kind == record.kind
                    && dns::relevant(record, &dns::txt(&e.content))
            })
            .collect();
        let comparison = match relevant.as_slice() {
            [e] if !incompatible && !e.proxied => {
                dns::compare(record, &dns::txt(&e.content), e.priority)
            }
            _ => dns::RecordMatch::Different,
        };
        let (status, detail) = match comparison {
            dns::RecordMatch::Correct => ("correct", "Already configured."),
            dns::RecordMatch::LegacyDkim => ("conflict", dns::LEGACY_DKIM),
            dns::RecordMatch::Different if relevant.is_empty() && !incompatible => (
                "missing",
                "Will create this missing record in DNS-only mode.",
            ),
            dns::RecordMatch::Different => (
                "conflict",
                "Review this conflict in Cloudflare. Automatic addition preserves existing records.",
            ),
        };
        let existing=relevant.iter().map(|e|json!({"type":e.kind,"content":e.content,"priority":e.priority,"proxied":e.proxied})).chain(entries.iter().filter(|e|(e.kind=="CNAME")!=(record.kind=="CNAME")).map(|e|json!({"type":e.kind,"content":e.content}))).collect();
        let fingerprint = serde_json::to_string(&entries)?;
        Ok((
            Item {
                record: record.clone(),
                zone: zone.name,
                status: status.into(),
                existing,
                detail: detail.into(),
            },
            format!("{}:{fingerprint}", zone.id),
        ))
    }
}

impl App {
    pub async fn cloudflare_status(&self, actor: &User) -> Result<Status> {
        self.require_admin(actor).await?;
        let updated_at = sqlx::query_scalar(
            "SELECT updated_at FROM external_integrations WHERE provider='cloudflare'",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(Status {
            connected: updated_at.is_some(),
            updated_at,
        })
    }
    pub async fn connect_cloudflare(&self, actor: &User, input: Connect) -> Result<Status> {
        self.require_admin(actor).await?;
        let _slot = self
            .external_api_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        ensure!(
            (20..=4096).contains(&input.token.len())
                && input.token.bytes().all(|c| c.is_ascii_graphic()),
            CoreError::Invalid("Enter a Cloudflare API token without whitespace".into())
        );
        let client = Cloudflare::new(zeroize::Zeroizing::new(input.token.into_bytes()))?;
        let zones: Vec<Zone> = client
            .request(
                Method::GET,
                "/zones",
                &[("status", "active"), ("per_page", "1")],
                None,
            )
            .await?;
        ensure!(
            !zones.is_empty(),
            CoreError::Invalid(
                "The token needs Zone Read access to at least one active zone".into()
            )
        );
        let encrypted = self.credential_key.seal_integration(&client.token)?;
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        sqlx::query("INSERT INTO external_integrations(provider,encrypted_token) VALUES('cloudflare',$1) ON CONFLICT(provider) DO UPDATE SET encrypted_token=$1,version=gen_random_uuid(),updated_at=now()")
            .bind(encrypted).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'integration.connected','cloudflare')").bind(actor.id).execute(&mut *tx).await?;
        tx.commit().await?;
        self.cloudflare_status(actor).await
    }
    pub async fn disconnect_cloudflare(&self, actor: &User) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        crate::management::lock_admin(&mut tx, actor).await?;
        sqlx::query("DELETE FROM external_integrations WHERE provider='cloudflare'")
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'integration.disconnected','cloudflare')").bind(actor.id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
    async fn cloudflare(&self) -> Result<(Cloudflare, Uuid)> {
        let (encrypted, version): (Vec<u8>, Uuid) = sqlx::query_as(
            "SELECT encrypted_token,version FROM external_integrations WHERE provider='cloudflare'",
        )
        .fetch_optional(&self.pool)
        .await?
        .ok_or_else(|| CoreError::Invalid("Connect Cloudflare from the overview first".into()))?;
        Ok((
            Cloudflare::new(self.credential_key.open_integration(&encrypted)?)?,
            version,
        ))
    }
    async fn provider_plan(
        &self,
        actor: &User,
        domain: &str,
        client: &Cloudflare,
        version: Uuid,
    ) -> Result<Plan> {
        let records = self.desired_dns(actor, domain).await?;
        let mut items = Vec::new();
        let mut revisions = Vec::new();
        for record in records {
            let (item, revision) = client.inspect(&record).await?;
            items.push(item);
            revisions.push(revision);
        }
        let missing = items.iter().filter(|i| i.status == "missing").count();
        let conflicts = items.iter().filter(|i| i.status == "conflict").count();
        let revision = crate::auth::digest(&serde_json::to_string(&(version, &items, revisions))?);
        Ok(Plan {
            domain: domain.into(),
            revision,
            records: items,
            missing,
            conflicts,
        })
    }
    pub async fn cloudflare_plan(&self, actor: &User, domain: &str) -> Result<Plan> {
        self.require_admin(actor).await?;
        let _slot = self
            .external_api_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let (client, version) = self.cloudflare().await?;
        self.provider_plan(actor, domain, &client, version).await
    }
    pub async fn apply_cloudflare(
        &self,
        actor: &User,
        domain: &str,
        input: Apply,
    ) -> Result<Applied> {
        self.require_admin(actor).await?;
        let _slot = self
            .external_api_slots
            .try_acquire()
            .map_err(|_| CoreError::RateLimited)?;
        let (client, version) = self.cloudflare().await?;
        let plan = self.provider_plan(actor, domain, &client, version).await?;
        ensure!(plan.revision == input.revision, CoreError::Conflict);
        let mut created = 0;
        for item in plan.records.iter().filter(|i| i.status == "missing") {
            self.require_admin(actor).await?;
            let current: Option<Uuid> = sqlx::query_scalar(
                "SELECT version FROM external_integrations WHERE provider='cloudflare'",
            )
            .fetch_optional(&self.pool)
            .await?;
            ensure!(current == Some(version), CoreError::Conflict);
            // Recheck each owner immediately before creating to make retries safe
            // after a partial provider/network failure.
            let (fresh, _) = client.inspect(&item.record).await?;
            if fresh.status != "missing" {
                continue;
            }
            let zone = client.zone(&item.record.name).await?;
            let body = dns_payload(&item.record)?;
            let _: Value = client
                .request(
                    Method::POST,
                    &format!("/zones/{}/dns_records", zone.id),
                    &[],
                    Some(body),
                )
                .await?;
            created += 1;
            sqlx::query("INSERT INTO audit_log(actor_id,action,target) VALUES($1,'cloudflare.record.created',$2)").bind(actor.id).bind(&item.record.name).execute(&self.pool).await?;
            self.logging.record(
                "dns",
                20,
                "Cloudflare DNS record created",
                json!({"type":item.record.kind,"name":item.record.name}),
            );
        }
        Ok(Applied {
            created,
            plan: self.provider_plan(actor, domain, &client, version).await?,
        })
    }
}

fn quoted_txt(content: &str) -> String {
    let mut remaining = content;
    let mut parts = Vec::new();
    while !remaining.is_empty() {
        let mut end = remaining.len().min(255);
        while !remaining.is_char_boundary(end) {
            end -= 1;
        }
        parts.push(format!(
            "\"{}\"",
            remaining[..end].replace('\\', "\\\\").replace('"', "\\\"")
        ));
        remaining = &remaining[end..];
    }
    parts.join(" ")
}

/// Backups/recovery must validate the key even when there are no mail app passwords.
pub(crate) async fn validate_key(
    connection: &mut sqlx::PgConnection,
    key: Option<&crate::credentials::Key>,
) -> Result<()> {
    crate::routing::validate_key(connection, key).await?;
    crate::two_factor::validate_key(connection, key).await?;
    crate::tls::validate_key(connection, key).await?;
    if sqlx::query_scalar::<_, bool>("SELECT to_regclass('service_secrets') IS NOT NULL")
        .fetch_one(&mut *connection)
        .await?
    {
        for (purpose, secret) in
            sqlx::query_as::<_, (String, Vec<u8>)>("SELECT purpose,value FROM service_secrets")
                .fetch_all(&mut *connection)
                .await?
        {
            let _ = key
                .ok_or_else(|| anyhow::anyhow!("Restore the matching service key"))?
                .unprotect(&purpose, &secret)?;
        }
    }
    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('external_integrations') IS NOT NULL")
            .fetch_one(&mut *connection)
            .await?;
    if exists {
        let stored: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT encrypted_token FROM external_integrations WHERE provider='cloudflare'",
        )
        .fetch_optional(&mut *connection)
        .await?;
        if let Some(stored) = stored {
            let _ = key
                .ok_or_else(|| anyhow::anyhow!("Restore the matching integration credential key"))?
                .open_integration(&stored)?;
        }
    }
    Ok(())
}

impl App {
    pub(crate) async fn publish_selector(&self, record: &Record) -> Result<()> {
        let (client, _) = self.cloudflare().await?;
        let (plan, _) = client.inspect(record).await?;
        match plan.status.as_str() {
            "correct" => return Ok(()),
            "missing" => {}
            _ => return Err(CoreError::Conflict.into()),
        }
        client
            .create_txt(&record.name, &record.content, "solidMailer DKIM")
            .await?;
        Ok(())
    }

    pub(crate) async fn create_challenge(&self, name: &str, value: &str) -> Result<String> {
        let (client, _) = self.cloudflare().await?;
        let (zone, id) = client
            .create_txt(name, value, "solidMailer ACME validation")
            .await?;
        if let Err(e) = sqlx::query("INSERT INTO acme_txt(zone_id,record_id) VALUES($1,$2)")
            .bind(&zone)
            .bind(&id)
            .execute(&self.pool)
            .await
        {
            let _ = client.delete_txt(&zone, &id).await;
            return Err(e.into());
        }
        Ok(id)
    }

    pub(crate) async fn clear_challenges(&self, issued: &[String]) -> Result<()> {
        let stale:Vec<(String,String)>=sqlx::query_as("SELECT zone_id,record_id FROM acme_txt WHERE expires_at<=now() OR record_id=ANY($1) ORDER BY expires_at LIMIT 20").bind(issued).fetch_all(&self.pool).await?;
        if stale.is_empty() {
            return Ok(());
        }
        let (client, _) = self.cloudflare().await?;
        for (zone, id) in stale {
            if client.delete_txt(&zone, &id).await.is_err() {
                sqlx::query(
                    "UPDATE acme_txt SET expires_at=now()+interval '1 hour' WHERE record_id=$1",
                )
                .bind(&id)
                .execute(&self.pool)
                .await?;
                tracing::warn!("Could not remove a DNS challenge record. Cleanup will retry.");
                continue;
            }
            sqlx::query("DELETE FROM acme_txt WHERE record_id=$1")
                .bind(&id)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }
}
impl Cloudflare {
    async fn delete_txt(&self, zone: &str, id: &str) -> Result<()> {
        ensure!(
            [zone, id]
                .iter()
                .all(|v| v.len() == 32 && v.bytes().all(|c| c.is_ascii_hexdigit())),
            CoreError::Conflict
        );
        let _: Value = self
            .request(
                Method::DELETE,
                &format!("/zones/{zone}/dns_records/{id}"),
                &[],
                None,
            )
            .await?;
        Ok(())
    }
    async fn create_txt(&self, name: &str, value: &str, comment: &str) -> Result<(String, String)> {
        let zone = self.zone(name).await?;
        let response:Value=self.request(Method::POST,&format!("/zones/{}/dns_records",zone.id),&[],
            Some(json!({"type":"TXT","name":name,"content":quoted_txt(value),"ttl":60,"comment":comment}))).await?;
        let id = response["id"]
            .as_str()
            .filter(|v| v.len() == 32 && v.bytes().all(|c| c.is_ascii_hexdigit()))
            .ok_or(CoreError::Conflict)?;
        Ok((zone.id, id.into()))
    }
}

fn dns_payload(record: &Record) -> Result<Value> {
    let mut body = json!({"type":record.kind,"name":record.name,"content":record.content,"ttl":1,"comment":"solidMailer mail configuration"});
    if record.kind == "SRV" {
        let parts: Vec<_> = record.content.split_whitespace().collect();
        ensure!(parts.len() == 4, CoreError::Conflict);
        body = json!({"name":record.name,"type":"SRV","ttl":1,"data":{"priority":parts[0].parse::<u16>()?,"weight":parts[1].parse::<u16>()?,"port":parts[2].parse::<u16>()?,"target":parts[3]}});
    }
    if record.kind == "TXT" {
        body["content"] = json!(quoted_txt(&record.content));
    }
    if let Some(priority) = record.priority {
        body["priority"] = json!(priority);
    }
    if matches!(record.kind.as_str(), "A" | "AAAA" | "CNAME") {
        body["proxied"] = json!(false);
    }
    Ok(body)
}
