//! Mail keys are bound to an active mailbox. Neither the URL nor the request
//! body chooses the account. The same delivery path handles SMTP and API mail.
use super::{ApiError, Client, Done, HttpState, Output};
use crate::{
    config,
    core::{CoreError, invalid},
    mail,
};
use anyhow::{Result, ensure};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/api/v1/folders", get(folders).post(create_folder))
        .route(
            "/api/v1/folders/{id}",
            put(rename_folder).delete(remove_folder),
        )
        .route("/api/v1/messages", get(messages))
        .route("/api/v1/messages/send", post(send))
        .route("/api/v1/deliveries/{id}", get(delivery))
        .route("/api/v1/messages/{id}", get(message))
        .route("/api/v1/messages/{id}/raw", get(raw))
        .route("/api/v1/messages/{id}/attachments/{index}", get(attachment))
        .route("/api/v1/messages/{id}/flags", put(flags))
        .route("/api/v1/messages/{id}/move", post(move_message))
}

async fn folders(State(s): State<HttpState>, Extension(c): Extension<Client>) -> Output {
    let folders = s.app.mailboxes(c.actor.id).await?;
    Ok(Json(json!({"items":folders})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Folder {
    name: String,
}
async fn create_folder(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Json(input): Json<Folder>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let id = s.app.create_mailbox(c.actor.id, &input.name).await?;
    Ok((StatusCode::CREATED, Json(json!({"id":id}))))
}
async fn rename_folder(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
    Json(input): Json<Folder>,
) -> Done {
    s.app.rename_mailbox(c.actor.id, id, &input.name).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn remove_folder(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
) -> Done {
    s.app.delete_mailbox(c.actor.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inbox {
    folder: Option<String>,
    #[serde(default)]
    after_uid: i64,
    uid_validity: Option<i64>,
    limit: Option<i64>,
}

// UIDs increase within a folder. An offset into an inbox can skip deliveries
// when another client moves or expunges messages between polls.
async fn messages(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Query(q): Query<Inbox>,
) -> Output {
    let limit = q.limit.unwrap_or(50);
    if !(1..=100).contains(&limit) || q.after_uid < 0 {
        return Err(invalid("Use a limit of 1 to 100 and a nonnegative after_uid").into());
    }
    let folder = config::mailbox_path(q.folder.as_deref().unwrap_or("INBOX")).map_err(invalid)?;
    let owner = c.actor.id;
    let (id, validity): (Uuid, i64) =
        sqlx::query_as("SELECT id,uid_validity FROM mailboxes WHERE owner_id=$1 AND name=$2")
            .bind(owner)
            .bind(&folder)
            .fetch_optional(&s.app.pool)
            .await?
            .ok_or(CoreError::NotFound)?;
    if q.uid_validity.is_some_and(|expected| expected != validity) {
        return Err(CoreError::Conflict.into());
    }
    let mut items: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',m.id,'uid',mm.uid,'flags',mm.flags,
            'message_id',left(m.message_id,1024),'subject',left(m.subject,1024),
            'from',left(m.from_address,320),'received_at',m.received_at,'preview',m.preview,
            'size',m.size,'has_attachments',i.has_attachment)
           FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id
           JOIN blob_mail_index i ON i.blob_id=m.blob_id
          WHERE m.owner_id=$1 AND mm.mailbox_id=$2 AND mm.uid>$3 ORDER BY mm.uid LIMIT $4",
    )
    .bind(owner)
    .bind(id)
    .bind(q.after_uid)
    .bind(limit + 1)
    .fetch_all(&s.app.pool)
    .await?;
    let more = items.len() > limit as usize;
    items.truncate(limit as usize);
    let next = items
        .last()
        .and_then(|v| v["uid"].as_i64())
        .unwrap_or(q.after_uid);
    Ok(Json(
        json!({"folder":folder,"folder_id":id,"uid_validity":validity,
                    "next_uid":next,"more":more,"items":items}),
    ))
}

fn detail(raw: &[u8]) -> Result<Value> {
    let parsed = mail::parsed(raw).map_err(invalid)?;
    let mut truncated = false;
    let mut body = |mut value: String| {
        let end = value.floor_char_boundary(1024 * 1024);
        truncated |= end < value.len();
        value.truncate(end);
        value
    };
    let text = parsed.body_text(0).map(|v| body(v.into_owned()));
    let html = parsed
        .html_body()
        .find(|p| matches!(p.kind(), mail_parser::PartKind::Html))
        .and_then(|part| part.text())
        .map(|v| body(v.into_owned()));
    let attachments: Vec<Value> = parsed
        .attachments()
        .enumerate()
        .map(|(index, part)| {
            let mime = part
                .content_type()
                .map(|t| format!("{}/{}", t.ctype(), t.subtype().unwrap_or("octet-stream")));
            json!({
                "index":index, "name":part.attachment_name(),
                "content_type":mime, "size":part.decoded_len()
            })
        })
        .collect();
    Ok(
        json!({"message_id":parsed.message_id(),"subject":parsed.subject(),"from":mail::addresses(parsed.from()),
        "to":mail::addresses(parsed.to()),"cc":mail::addresses(parsed.cc()),"reply_to":mail::addresses(parsed.reply_to()),
        "text":text,"html":html,"truncated":truncated,"attachments":attachments}),
    )
}

async fn message(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
) -> Output {
    let slot = s
        .app
        .transfer_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let raw = s.app.raw_message(c.actor.id, id).await?;
    let mut body = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        detail(&raw)
    })
    .await??;
    body["id"] = json!(id);
    Ok(Json(body))
}

fn download(data: Vec<u8>, mime: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, mime),
            (header::CONTENT_DISPOSITION, "attachment"),
            (
                header::CONTENT_SECURITY_POLICY,
                "sandbox; default-src 'none'; frame-ancestors 'none'",
            ),
        ],
        data,
    )
        .into_response()
}
async fn raw(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let _slot = s
        .app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    Ok(download(
        s.app.raw_message(c.actor.id, id).await?,
        "message/rfc822",
    ))
}
async fn attachment(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path((id, index)): Path<(Uuid, usize)>,
) -> Result<Response, ApiError> {
    let slot = s
        .app
        .transfer_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let raw = s.app.raw_message(c.actor.id, id).await?;
    let data = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
        let _slot = slot;
        let parsed = mail::parsed(&raw).map_err(invalid)?;
        let part = parsed.attachments().nth(index).ok_or(CoreError::NotFound)?;
        Ok(part.decoded().into_owned())
    })
    .await??;
    Ok(download(data, "application/octet-stream"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Flags {
    folder_id: Uuid,
    operation: String,
    flags: Vec<String>,
}
async fn flags(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
    Json(input): Json<Flags>,
) -> Output {
    let flags = s
        .app
        .store_flags(
            c.actor.id,
            input.folder_id,
            id,
            &input.operation,
            &input.flags,
        )
        .await?;
    Ok(Json(json!({"flags":flags})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Move {
    from_folder: Uuid,
    to_folder: Uuid,
}
async fn move_message(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
    Json(input): Json<Move>,
) -> Done {
    if s.app
        .copy_or_move(c.actor.id, input.from_folder, input.to_folder, &[id], true)
        .await?
        .is_empty()
    {
        return Err(CoreError::NotFound.into());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    name: String,
    content_type: String,
    content_base64: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Outgoing {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    transactional: bool,
    from: Option<String>,
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    reply_to: Option<String>,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    #[serde(default)]
    attachments: Vec<Attachment>,
}
struct Prepared {
    from: String,
    recipients: Vec<String>,
    message_id: String,
    raw: Vec<u8>,
}
impl Outgoing {
    fn build(self, primary: String, max: usize) -> Result<Prepared> {
        ensure!(
            !self.to.is_empty() && self.to.len() + self.cc.len() + self.bcc.len() <= 100,
            invalid("Use at least one To address and at most 100 recipients")
        );
        ensure!(
            self.subject.len() <= 998 && !self.subject.chars().any(char::is_control),
            invalid("Invalid message subject")
        );
        ensure!(
            self.text.as_ref().is_some_and(|v| !v.is_empty())
                || self.html.as_ref().is_some_and(|v| !v.is_empty()),
            invalid("Add a text or HTML body")
        );
        ensure!(
            self.attachments.len() <= 32,
            invalid("Use at most 32 attachments")
        );
        let from = config::email(self.from.as_deref().unwrap_or(&primary)).map_err(invalid)?;
        let message_id = format!("{}@{}", Uuid::new_v4(), crate::directory::host(&from));
        let addresses = |list: Vec<String>| {
            list.into_iter()
                .map(|v| config::transport_email(&v).map_err(invalid))
                .collect::<Result<Vec<_>>>()
        };
        let to = addresses(self.to)?;
        let cc = addresses(self.cc)?;
        let bcc = addresses(self.bcc)?;
        let mut recipients = Vec::new();
        for address in to.iter().chain(&cc).chain(&bcc) {
            if !recipients.contains(address) {
                recipients.push(address.clone())
            }
        }
        let mut builder = mail_builder::MessageBuilder::new()
            .message_id(message_id.clone())
            .from(from.clone())
            .to(to)
            .subject(self.subject);
        if !cc.is_empty() {
            builder = builder.cc(cc);
        }
        // Bcc recipients belong only in the SMTP envelope.
        if let Some(reply) = self.reply_to {
            builder = builder.reply_to(config::transport_email(&reply).map_err(invalid)?);
        }
        if let Some(text) = self.text {
            builder = builder.text_body(text);
        }
        if let Some(html) = self.html {
            builder = builder.html_body(html);
        }
        for part in self.attachments {
            ensure!(
                (1..=255).contains(&part.name.len())
                    && !part.name.chars().any(char::is_control)
                    && !part.name.contains(['\\', '/', '"']),
                invalid("Invalid attachment name")
            );
            let valid = |v: &str| {
                !v.is_empty()
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
            };
            ensure!(
                part.content_type.len() <= 128
                    && part
                        .content_type
                        .split_once('/')
                        .is_some_and(|(a, b)| valid(a) && valid(b)),
                invalid("Invalid attachment content type")
            );
            let bytes = STANDARD
                .decode(part.content_base64)
                .map_err(|_| invalid("Invalid base64 attachment"))?;
            builder = builder.attachment(part.content_type, part.name, bytes);
        }
        let raw = mail::canonicalize(builder.write_to_vec()?).map_err(invalid)?;
        ensure!(
            raw.len() <= max,
            invalid("Message exceeds the server size limit")
        );
        Ok(Prepared {
            from,
            recipients,
            message_id,
            raw,
        })
    }
}
async fn send(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    headers: axum::http::HeaderMap,
    Json(input): Json<Outgoing>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let slot = s
        .app
        .transfer_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let primary = c.actor.email.clone();
    let max = s.app.config.max_message_bytes;
    ensure_key(&headers)?;
    let key = headers
        .get("idempotency-key")
        .map(|v| Sha256::digest(v.as_bytes()).to_vec());
    let transactional = input.transactional;
    let (prepared, payload) = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let mut digest = Sha256::new();
        serde_json::to_writer(&mut digest, &input)?;
        Ok::<_, anyhow::Error>((input.build(primary, max)?, digest.finalize().to_vec()))
    })
    .await??;
    let mut receipt = crate::mail_events::Receipt {
        id: Uuid::new_v4(),
        owner: c.actor.id,
        key_id: c.key_id,
        transactional,
        key,
        payload,
        result: json!({"message_id":prepared.message_id,"accepted":prepared.recipients.len()}),
    };
    s.app
        .deliver_transaction(
            &prepared.from,
            &prepared.recipients,
            prepared.raw,
            Some(&c.actor),
            true,
            receipt.id,
            None,
            Some(&mut receipt),
            false,
        )
        .await?;
    Ok((StatusCode::ACCEPTED, Json(receipt.result)))
}

fn ensure_key(headers: &axum::http::HeaderMap) -> Result<()> {
    ensure!(
        headers.get_all("idempotency-key").iter().count() <= 1
            && headers
                .get("idempotency-key")
                .is_none_or(|v| (1..=128).contains(&v.len())
                    && v.as_bytes().iter().all(u8::is_ascii_graphic)),
        invalid("Use one Idempotency-Key with 1 to 128 visible ASCII characters")
    );
    Ok(())
}

async fn delivery(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
) -> Output {
    let v:Value=sqlx::query_scalar("SELECT a.result || jsonb_build_object('created_at',a.created_at,
      'recipients',(SELECT jsonb_agg(jsonb_build_object('recipient',r.recipient,'status',r.state,'attempts',r.attempts,'updated_at',r.updated_at) ORDER BY r.recipient) FROM api_send_recipients r WHERE r.send_id=a.id))
      FROM api_sends a WHERE a.id=$1 AND a.owner_id=$2 AND a.key_id=$3")
        .bind(id).bind(c.actor.id).bind(c.key_id).fetch_optional(&s.app.pool).await?.ok_or(CoreError::NotFound)?;
    Ok(Json(v))
}
