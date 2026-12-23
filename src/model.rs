use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub fn identity_id(owner: Uuid, address: &str) -> String {
    format!(
        "i_{}",
        crate::auth::digest(&format!("solidmailer.identity.v1:{owner}:{address}"))
    )
}

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct User {
    pub id: Uuid,
    #[serde(skip_serializing)]
    pub sync_id: Uuid,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub active: bool,
    pub quota_bytes: i64,
    pub change_seq: i64,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct Settings {
    pub configured: bool,
    pub webmail_hostname: String,
    pub webmail_enabled: bool,
    pub hostname: String,
    pub primary_domain: String,
    pub timezone: String,
    pub notification_email: String,
    pub tls_mode: String,
    pub tls_status: String,
    pub tls_error: Option<String>,
}

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct Mailbox {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub name: String,
    pub role: Option<String>,
    pub uid_validity: i64,
    pub uid_next: i64,
    pub subscribed: bool,
    pub total: i64,
    pub unread: i64,
}

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct Message {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub blob_id: Uuid,
    pub thread_id: Uuid,
    pub subject: String,
    pub from_address: String,
    pub to_addresses: serde_json::Value,
    pub headers: serde_json::Value,
    pub preview: String,
    pub size: i64,
    pub received_at: DateTime<Utc>,
    pub message_id: String,
}

#[derive(Clone, Debug, Serialize, sqlx::FromRow)]
pub struct DavNode {
    pub id: Uuid,
    pub owner_id: Uuid,
    pub path: String,
    pub collection: bool,
    pub content: Vec<u8>,
    pub content_type: String,
    pub etag: String,
    pub modified_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub change_seq: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub backups: Option<crate::snapshots::Schedule>,
    pub api: Option<crate::api_access::Setup>,
    pub hostname: String,
    pub webmail: Option<crate::management_access::WebmailUpdate>,
    #[serde(default = "utc")]
    pub timezone: String,
    pub admin_username: String,
    #[serde(default)]
    pub admin_name: String,
    pub password: String,
    #[serde(default)]
    pub recovery_email: String,
    #[serde(default)]
    pub notification_email: String,
    pub tls_mode: String,
    #[serde(default)]
    pub accept_acme_terms: bool,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub mailbox_email: String,
    #[serde(default)]
    pub mailbox_name: String,
    #[serde(default)]
    pub mailbox_password: String,
}

pub fn utc() -> String {
    "UTC".into()
}
