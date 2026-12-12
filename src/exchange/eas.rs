//! ActiveSync HTTPS dispatch. Only completed commands are advertised; all
//! storage and delivery operations run through the shared account/owner fences.
use super::{
    auth::Actor,
    eas_keys,
    eas_tags::{compose, folder},
    folders,
    ids::Kind,
    journal::{self, Scope},
    send,
    wbxml::{self, Node, Tag, Writer},
};
use crate::{
    core::{self, App, CoreError},
    http::{ApiError, HttpState},
    model::User,
};
use anyhow::{Result, ensure};
use axum::{
    body::Bytes,
    extract::{Extension, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use std::collections::BTreeMap;
use uuid::Uuid;

const COMMANDS: &str = "Provision,FolderSync,FolderCreate,FolderUpdate,FolderDelete,SendMail,Sync,ItemOperations,Ping,MoveItems,GetItemEstimate";
const VERSIONS: &str = "14.1";
#[derive(Deserialize)]
pub(super) struct Parameters {
    #[serde(rename = "Cmd")]
    command: Option<String>,
    #[serde(rename = "User")]
    user: Option<String>,
    #[serde(rename = "DeviceId")]
    device: Option<String>,
    #[serde(rename = "DeviceType")]
    device_type: Option<String>,
}
pub(super) fn response(bytes: Bytes) -> Response {
    let mut response = (
        [(header::CONTENT_TYPE, "application/vnd.ms-sync.wbxml")],
        bytes,
    )
        .into_response();
    response.headers_mut().insert(
        "MS-ASProtocolVersions",
        http::HeaderValue::from_static(VERSIONS),
    );
    response.headers_mut().insert(
        "MS-ASProtocolCommands",
        http::HeaderValue::from_static(COMMANDS),
    );
    response
}
pub(super) async fn options(_actor: Actor) -> Response {
    let mut response = response(Bytes::new());
    response.headers_mut().insert(
        header::ALLOW,
        http::HeaderValue::from_static("OPTIONS, POST"),
    );
    response
}
pub(super) async fn handle(
    State(state): State<HttpState>,
    actor: Actor,
    Query(parameters): Query<Parameters>,
    headers: HeaderMap,
    Extension(transport): Extension<crate::http::Transport>,
    body: Bytes,
) -> Result<Response, ApiError> {
    let version = headers
        .get("MS-ASProtocolVersion")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("14.1");
    if version != "14.1" {
        return Ok(StatusCode::BAD_REQUEST.into_response());
    }
    let command = parameters
        .command
        .as_deref()
        .ok_or_else(|| core::invalid("ActiveSync command is missing"))?;
    if !COMMANDS.split(',').any(|value| value == command) {
        return Ok(StatusCode::NOT_IMPLEMENTED.into_response());
    }
    let device = parameters
        .device
        .as_deref()
        .ok_or_else(|| core::invalid("ActiveSync DeviceId is missing"))?;
    let device_type = parameters
        .device_type
        .as_deref()
        .ok_or_else(|| core::invalid("ActiveSync DeviceType is missing"))?;
    if !identifier(device, 64) || !identifier(device_type, 64) {
        return Err(CoreError::Invalid("invalid ActiveSync device identifier".into()).into());
    }
    if let Some(user) = parameters.user {
        if !state.app.can_send_as(&actor.user, &user).await? {
            return Err(CoreError::Forbidden.into());
        }
    }
    let small_ping = command == "Ping";
    if small_ping && body.len() > 16384 {
        return Err(CoreError::Invalid("Ping document is too large".into()).into());
    }
    let _transfer = if small_ping {
        None
    } else {
        Some(
            state
                .app
                .transfer_slots
                .try_acquire()
                .map_err(|_| CoreError::RateLimited)?,
        )
    };
    if body.len() > state.app.config.max_message_bytes + 1024 * 1024 {
        return Err(CoreError::Invalid("ActiveSync request is too large".into()).into());
    }
    let digest = hex::encode(Sha256::digest(&body));
    let permit = if small_ping {
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            state.app.cpu_slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| CoreError::RateLimited)?
        .map_err(|_| CoreError::RateLimited)?
    } else {
        state.app.cpu_permit()?
    };
    let maximum = state.app.config.max_message_bytes + 1024 * 1024;
    let empty_ping = command == "Ping" && body.is_empty();
    let root = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        if empty_ping {
            Ok(Node {
                tag: Tag(13, 5),
                content: Vec::new(),
            })
        } else {
            wbxml::decode(body, maximum)
        }
    })
    .await?
    .map_err(|_| core::invalid("invalid ActiveSync WBXML"))?;
    register(&state.app, &actor, device, device_type).await?;
    if command == "Ping" {
        return super::eas_ping::begin(state.clone(), actor, device, headers, transport, &root)
            .await
            .map_err(ApiError);
    }
    let result = match command {
        "Provision" => provision(&state.app, actor.user.id, device, &root).await,
        "FolderSync" => folder_sync(&state.app, &actor.user, device, &root).await,
        "SendMail" => send_mail(&state.app, &actor.user, device, &digest, &root).await,
        "Sync" => super::eas_sync::execute(&state.app, &actor.user, device, &root).await,
        "ItemOperations" => super::eas_fetch::execute(&state.app, &actor.user, &root).await,
        "FolderCreate" | "FolderUpdate" | "FolderDelete" => {
            super::eas_mutations::folder(&state.app, &actor.user, device, command, &root).await
        }
        "MoveItems" => super::eas_mutations::moves(&state.app, &actor.user, &root).await,
        "GetItemEstimate" => {
            super::eas_mutations::estimate(&state.app, &actor.user, device, &root).await
        }
        _ => unreachable!("advertised ActiveSync command has a handler"),
    };
    match result {
        Ok(bytes) => Ok(response(bytes)),
        Err(error) => {
            if command == "SendMail" {
                let mut out = Writer::new(1024);
                out.start(compose::SEND)?;
                out.number(
                    compose::STATUS,
                    if core::is_quota(&error) { 115 } else { 120 },
                )?;
                out.end()?;
                return Ok(response(out.finish()?));
            }
            if command == "FolderSync"
                && error
                    .downcast_ref::<super::soap::Fault>()
                    .is_some_and(|fault| fault.0 == "ErrorInvalidSyncStateData")
            {
                let mut out = Writer::new(1024);
                out.start(folder::SYNC)?;
                out.number(folder::STATUS, 9)?;
                out.end()?;
                return Ok(response(out.finish()?));
            }
            Err(ApiError(error))
        }
    }
}
fn identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
async fn register(app: &App, actor: &Actor, device: &str, device_type: &str) -> Result<()> {
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, actor.user.id).await?;
    if let Some(credential) = actor.credential {
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM app_passwords WHERE owner_id=$1 AND id=$2)",
        )
        .bind(actor.user.id)
        .bind(credential)
        .fetch_one(&mut *tx)
        .await?;
        ensure!(live, CoreError::Unauthorized);
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM exchange_devices WHERE owner_id=$1 AND device_id=$2)",
    )
    .bind(actor.user.id)
    .bind(device)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM exchange_devices WHERE owner_id=$1")
                .bind(actor.user.id)
                .fetch_one(&mut *tx)
                .await?;
        ensure!(count < 32, CoreError::Quota);
    }
    sqlx::query("INSERT INTO exchange_devices(owner_id,device_id,device_type,credential_id) VALUES($1,$2,$3,$4) ON CONFLICT(owner_id,device_id) DO UPDATE SET seen_at=now(),device_type=EXCLUDED.device_type,credential_id=EXCLUDED.credential_id").bind(actor.user.id).bind(device).bind(device_type).bind(actor.credential).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(())
}
async fn provision(app: &App, owner: Uuid, device: &str, node: &Node) -> Result<Bytes> {
    ensure!(
        node.tag == Tag(14, 5),
        core::invalid("unexpected ActiveSync root")
    );
    let policy = node.required(Tag(14, 6))?.required(Tag(14, 7))?;
    ensure!(
        policy.required(Tag(14, 8))?.text()? == "MS-EAS-Provisioning-WBXML",
        core::invalid("unsupported ActiveSync policy type")
    );
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, owner).await?;
    let key: i64 = sqlx::query_scalar(
        "SELECT policy_key FROM exchange_devices WHERE owner_id=$1 AND device_id=$2",
    )
    .bind(owner)
    .bind(device)
    .fetch_one(&mut *tx)
    .await?;
    let acknowledge = policy.child(Tag(14, 9)).is_some();
    if acknowledge {
        ensure!(
            i64::from(policy.required(Tag(14, 9))?.number()?) == key
                && policy.required(Tag(14, 11))?.number()? == 1,
            core::invalid("invalid ActiveSync policy acknowledgment")
        );
        sqlx::query(
            "UPDATE exchange_devices SET provisioned=true WHERE owner_id=$1 AND device_id=$2",
        )
        .bind(owner)
        .bind(device)
        .execute(&mut *tx)
        .await?;
    }
    let mut out = Writer::new(4096);
    out.start(Tag(14, 5))?;
    out.number(Tag(14, 11), 1)?;
    out.start(Tag(14, 6))?;
    out.start(Tag(14, 7))?;
    out.text(Tag(14, 8), "MS-EAS-Provisioning-WBXML")?;
    out.number(Tag(14, 11), 1)?;
    out.number(Tag(14, 9), key)?;
    if !acknowledge {
        out.start(Tag(14, 10))?;
        out.start(Tag(14, 13))?;
        out.number(Tag(14, 14), 0)?;
        out.number(Tag(14, 19), 1)?;
        out.number(Tag(14, 23), app.config.max_message_bytes)?;
        out.end()?;
        out.end()?;
    }
    out.end()?;
    out.end()?;
    out.end()?;
    let bytes = out.finish()?;
    tx.commit().await?;
    Ok(bytes)
}
fn parent(folder: &folders::Folder, all: &[folders::Folder], owner: Uuid) -> String {
    if folder.id.kind == Kind::DavFolder {
        return "0".into();
    }
    folder
        .path
        .rsplit_once('/')
        .and_then(|(path, _)| {
            all.iter()
                .find(|folder| folder.id.kind == Kind::Folder && folder.path == path)
        })
        .map(|folder| folder.id.encode(owner))
        .unwrap_or_else(|| "0".into())
}
fn folder_type(folder: &folders::Folder) -> u8 {
    match folder.role.as_deref() {
        Some("inbox") => 2,
        Some("drafts") => 3,
        Some("trash") => 4,
        Some("sent") => 5,
        Some("calendar") => {
            if folder.path == "calendars/default" {
                8
            } else {
                13
            }
        }
        Some("contacts") => {
            if folder.path == "addressbooks/default" {
                9
            } else {
                14
            }
        }
        _ => 12,
    }
}
fn folder_entry(
    out: &mut Writer,
    folder: &folders::Folder,
    all: &[folders::Folder],
    owner: Uuid,
    tag: Tag,
) -> Result<()> {
    out.start(tag)?;
    out.text(super::eas_tags::folder::ID, &folder.id.encode(owner))?;
    out.text(super::eas_tags::folder::PARENT, &parent(folder, all, owner))?;
    let name = match folder.path.as_str() {
        "calendars/default" => "Calendar",
        "addressbooks/default" => "Contacts",
        _ => folder.path.rsplit('/').next().unwrap_or(&folder.path),
    };
    out.text(super::eas_tags::folder::NAME, name)?;
    out.number(super::eas_tags::folder::TYPE, folder_type(folder))?;
    out.end()
}
async fn folder_sync(app: &App, user: &User, device: &str, node: &Node) -> Result<Bytes> {
    ensure!(
        node.tag == folder::SYNC,
        core::invalid("unexpected ActiveSync root")
    );
    let key = node.required(folder::KEY)?.text()?;
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, user.id).await?;
    let all = folders::list(&mut tx, user.id).await?;
    let context = eas_keys::Context {
        owner: user.id,
        namespace: user.sync_id,
        collection: Uuid::nil(),
        scope: Scope::Hierarchy,
        device,
        filter: 0,
    };
    let mut out = Writer::new(32 * 1024 * 1024);
    out.start(folder::SYNC)?;
    out.number(folder::STATUS, 1)?;
    let issued_sequence;
    if key == "0" {
        let cursor = journal::begin(&mut tx, user.id, Uuid::nil(), Scope::Hierarchy)
            .await?
            .incremental();
        issued_sequence = cursor.sequence();
        out.text(folder::KEY, &context.encode(&app.credential_key, &cursor)?)?;
        out.start(folder::CHANGES)?;
        out.number(folder::COUNT, all.len())?;
        for folder in &all {
            folder_entry(
                &mut out,
                folder,
                &all,
                user.id,
                super::eas_tags::folder::ADD,
            )?;
        }
    } else {
        let mut cursor = context.decode(&app.credential_key, &key)?;
        let mut changes = BTreeMap::new();
        loop {
            let page = journal::page(
                &mut tx,
                user.id,
                Uuid::nil(),
                Scope::Hierarchy,
                Some(&cursor.encode()),
                512,
            )
            .await?;
            cursor = page.cursor;
            for change in page.changes {
                changes
                    .entry((change.kind as u8, change.public))
                    .and_modify(|entry: &mut (String, journal::Delta)| {
                        entry.1 = journal::Delta {
                            kind: change.kind,
                            source: change.source,
                            public: change.public,
                            operation: change.operation,
                        }
                    })
                    .or_insert((change.operation.to_string(), change));
            }
            if !page.more {
                break;
            }
        }
        let changes = changes
            .into_values()
            .filter(|(first, last)| !(first == "Create" && last.operation == "Delete"))
            .collect::<Vec<_>>();
        issued_sequence = cursor.sequence();
        out.text(folder::KEY, &context.encode(&app.credential_key, &cursor)?)?;
        out.start(folder::CHANGES)?;
        out.number(folder::COUNT, changes.len())?;
        for (first, change) in changes {
            if let Some(folder) = all
                .iter()
                .find(|folder| folder.id.kind == change.kind && folder.id.public == change.public)
            {
                folder_entry(
                    &mut out,
                    folder,
                    &all,
                    user.id,
                    if first == "Create" {
                        super::eas_tags::folder::ADD
                    } else {
                        super::eas_tags::folder::UPDATE
                    },
                )?;
            } else {
                out.start(folder::DELETE)?;
                out.text(
                    folder::ID,
                    &super::ids::Id {
                        kind: change.kind,
                        public: change.public,
                    }
                    .encode(user.id),
                )?;
                out.end()?;
            }
        }
    }
    out.end()?;
    out.end()?;
    let bytes = out.finish()?;
    sqlx::query("UPDATE exchange_devices SET folder_seq=$1 WHERE owner_id=$2 AND device_id=$3")
        .bind(issued_sequence)
        .bind(user.id)
        .bind(device)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(bytes)
}
async fn send_mail(
    app: &App,
    user: &User,
    device: &str,
    digest: &str,
    node: &Node,
) -> Result<Bytes> {
    ensure!(
        node.tag == compose::SEND,
        core::invalid("unexpected ActiveSync root")
    );
    ensure!(
        node.children().all(|node| matches!(
            node.tag,
            compose::CLIENT_ID | compose::SAVE_SENT | compose::MIME
        )),
        core::invalid("unsupported ActiveSync send option")
    );
    let client = node.required(compose::CLIENT_ID)?.text()?;
    ensure!(
        !client.is_empty() && client.chars().count() <= 40,
        core::invalid("invalid ActiveSync ClientId")
    );
    let raw = node.required(compose::MIME)?.data()?;
    ensure!(raw.len() <= app.config.max_message_bytes, CoreError::Quota);
    let raw = crate::mail::canonicalize(raw.into_owned()).map_err(core::invalid)?;
    let raw = crate::mail::with_primary_sender(&raw, &user.email).map_err(core::invalid)?;
    ensure!(raw.len() <= app.config.max_message_bytes, CoreError::Quota);
    let mut tx = app.pool.begin().await?;
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .execute(&mut *tx)
        .await?;
    let lock = hex::encode(Sha256::digest(format!(
        "{}:{device}:SendMail:{client}",
        user.id
    )));
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,193731))")
        .bind(lock)
        .execute(&mut *tx)
        .await?;
    if let Some((old,response))=sqlx::query_as::<_,(String,Vec<u8>)>("SELECT digest,response FROM exchange_client_requests WHERE owner_id=$1 AND device_id=$2 AND command='SendMail' AND request_id=$3").bind(user.id).bind(device).bind(client.as_ref()).fetch_optional(&mut *tx).await? {ensure!(old==digest,CoreError::Conflict);tx.commit().await?;return Ok(response.into());}
    let save = node.child(compose::SAVE_SENT).is_some();
    let notices = send::message(app, &mut tx, user, raw, None, save.then_some(None)).await?;
    retain_request(&mut tx, user.id, device, "SendMail", &client, digest, &[]).await?;
    tx.commit().await?;
    for (owner, seq) in notices {
        app.notify(owner, seq, "Email");
    }
    Ok(Bytes::new())
}
async fn retain_request(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    device: &str,
    command: &str,
    id: &str,
    digest: &str,
    response: &[u8],
) -> Result<()> {
    sqlx::query("DELETE FROM exchange_client_requests WHERE owner_id=$1 AND created_at<now()-interval '7 days'").bind(owner).execute(&mut **tx).await?;
    let (count,bytes): (i64,i64) =
        sqlx::query_as("SELECT count(*),COALESCE(sum(octet_length(response)),0)::bigint FROM exchange_client_requests WHERE owner_id=$1")
            .bind(owner)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(
        count < 10000 && bytes + response.len() as i64 <= 16 * 1024 * 1024,
        CoreError::Quota
    );
    sqlx::query("INSERT INTO exchange_client_requests(owner_id,device_id,command,request_id,digest,response) VALUES($1,$2,$3,$4,$5,$6)").bind(owner).bind(device).bind(command).bind(id).bind(digest).bind(response).execute(&mut **tx).await?;
    Ok(())
}
