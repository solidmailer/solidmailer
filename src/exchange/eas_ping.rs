use super::{
    auth::Actor,
    eas_sync,
    ids::Kind,
    wbxml::{Node, Tag, Writer},
};
use crate::{
    core::{self, App, CoreError},
    http::{self, HttpState, Transport},
};
use anyhow::{Result, ensure};
use axum::{
    body::{Body, Bytes},
    http::HeaderMap,
    response::Response,
};
use serde_json::{Value, json};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

const ROOT: Tag = Tag(13, 5);
const STATUS: Tag = Tag(13, 7);
const HEARTBEAT: Tag = Tag(13, 8);
const FOLDERS: Tag = Tag(13, 9);
const FOLDER: Tag = Tag(13, 10);
const ID: Tag = Tag(13, 11);
const CLASS: Tag = Tag(13, 12);
struct Guard {
    app: Arc<App>,
    key: (Uuid, String),
    _slot: OwnedSemaphorePermit,
}
impl Drop for Guard {
    fn drop(&mut self) {
        if let Ok(mut devices) = self.app.exchange_ping_devices.lock() {
            devices.remove(&self.key);
        }
    }
}
fn document(status: u8, folders: &[String], interval: Option<u32>) -> Result<Bytes> {
    let mut out = Writer::new(32768);
    out.start(ROOT)?;
    out.number(STATUS, status)?;
    if let Some(interval) = interval {
        out.number(HEARTBEAT, interval)?;
    }
    if !folders.is_empty() {
        out.start(FOLDERS)?;
        for folder in folders {
            out.text(FOLDER, folder)?;
        }
        out.end()?;
    }
    out.end()?;
    out.finish()
}
pub(super) async fn begin(
    state: HttpState,
    actor: Actor,
    device: &str,
    headers: HeaderMap,
    transport: Transport,
    node: &Node,
) -> Result<Response> {
    ensure!(
        node.tag == ROOT,
        core::invalid("unexpected ActiveSync root")
    );
    let owner = actor.user.id;
    let mut tx = state.app.pool.begin().await?;
    core::lock_owner(&mut tx, owner).await?;
    let (old_interval,old_folders):(i32,Value)=sqlx::query_as("SELECT ping_interval,ping_folders FROM exchange_devices WHERE owner_id=$1 AND device_id=$2").bind(owner).bind(device).fetch_one(&mut *tx).await?;
    let interval = node
        .child(HEARTBEAT)
        .map(Node::number)
        .transpose()?
        .unwrap_or(old_interval as u32);
    if !(1..=300).contains(&interval) {
        return Ok(super::eas::response(document(
            5,
            &[],
            Some(interval.clamp(1, 300)),
        )?));
    }
    let requested = if let Some(folders) = node.child(FOLDERS) {
        let nodes = folders.children().collect::<Vec<_>>();
        if nodes.len() > 64 {
            return Ok(super::eas::response(document(6, &[], None)?));
        }
        let mut requested = Vec::new();
        let mut unique = HashSet::new();
        for node in nodes {
            ensure!(node.tag == FOLDER, core::invalid("invalid Ping folder"));
            let id = node.required(ID)?.text()?.into_owned();
            ensure!(
                node.required(CLASS)?.text()? == "Email",
                core::invalid("unsupported Ping class")
            );
            let folder = eas_sync::resolve(&mut tx, owner, &id).await?;
            ensure!(folder.id.kind == Kind::Folder, CoreError::NotFound);
            if unique.insert(folder.source) {
                requested.push((folder.source, id));
            }
        }
        requested
    } else {
        serde_json::from_value::<Vec<(Uuid, String)>>(old_folders)?
    };
    if requested.is_empty() {
        return Ok(super::eas::response(document(3, &[], None)?));
    }
    sqlx::query("UPDATE exchange_devices SET ping_interval=$1,ping_folders=$2 WHERE owner_id=$3 AND device_id=$4").bind(interval as i32).bind(json!(requested)).bind(owner).bind(device).execute(&mut *tx).await?;
    tx.commit().await?;
    let slot = state
        .app
        .long_polls
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let key = (owner, device.to_string());
    ensure!(
        state
            .app
            .exchange_ping_devices
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .insert(key.clone()),
        CoreError::Conflict
    );
    let guard = Guard {
        app: state.app.clone(),
        key,
        _slot: slot,
    };
    let mut notices = state.app.changes.subscribe();
    let device = device.to_string();
    let future = async move {
        let _guard = guard;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(interval.into());
        let mut authorize_at = tokio::time::Instant::now();
        loop {
            if tokio::time::Instant::now() >= authorize_at {
                let live = if let Some(credential) = actor.credential {
                    sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM app_passwords p JOIN users u ON u.id=p.owner_id WHERE u.id=$1 AND u.active AND p.id=$2)").bind(owner).bind(credential).fetch_one(&state.app.pool).await?
                } else {
                    http::authenticate(&state, &headers, transport.peer.ip())
                        .await
                        .is_ok_and(|actor| actor.user.id == owner)
                };
                ensure!(live, CoreError::Unauthorized);
                authorize_at = tokio::time::Instant::now() + Duration::from_secs(15);
            }
            let (hierarchy, changed) = snapshot(&state.app, owner, &device, &requested).await?;
            if hierarchy {
                return document(7, &[], None);
            }
            if !changed.is_empty() {
                return document(2, &changed, None);
            }
            if tokio::time::Instant::now() >= deadline {
                return document(1, &[], None);
            }
            let wake = deadline.min(tokio::time::Instant::now() + Duration::from_secs(5));
            tokio::select! {_=async{loop{match notices.recv().await{Ok(notice) if notice.owner!=owner=>continue,_=>break}}}=>{},_=tokio::time::sleep_until(wake)=>{}}
        }
    };
    let stream = futures::stream::once(async move {
        future.await.map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "ActiveSync wait ended",
            )
        })
    });
    let mut response = super::eas::response(Bytes::new());
    *response.body_mut() = Body::from_stream(stream);
    response
        .headers_mut()
        .remove(axum::http::header::CONTENT_LENGTH);
    Ok(response)
}
async fn snapshot(
    app: &App,
    owner: Uuid,
    device: &str,
    requested: &[(Uuid, String)],
) -> Result<(bool, Vec<String>)> {
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let folder_seq:Option<i64>=sqlx::query_scalar("SELECT d.folder_seq FROM exchange_devices d JOIN users u ON u.id=d.owner_id WHERE d.owner_id=$1 AND d.device_id=$2 AND u.active").bind(owner).bind(device).fetch_optional(&mut *tx).await?;
    let folder_seq = folder_seq.ok_or(CoreError::Unauthorized)?;
    let hierarchy:bool=sqlx::query_scalar("SELECT $2<COALESCE((SELECT floor_seq FROM exchange_event_states WHERE owner_id=$1),0) OR EXISTS(SELECT 1 FROM exchange_events WHERE owner_id=$1 AND collection_id='00000000-0000-0000-0000-000000000000' AND seq>$2)").bind(owner).bind(folder_seq).fetch_one(&mut *tx).await?;
    let ids = requested.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mailboxes WHERE owner_id=$1 AND id=ANY($2)")
            .bind(owner)
            .bind(&ids)
            .fetch_one(&mut *tx)
            .await?;
    if hierarchy || count != ids.len() as i64 {
        return Ok((true, Vec::new()));
    }
    let changed:Vec<Uuid>=sqlx::query_scalar("SELECT m.id FROM mailboxes m LEFT JOIN exchange_device_collections c ON c.owner_id=m.owner_id AND c.collection_id=m.id AND c.device_id=$2 WHERE m.owner_id=$1 AND m.id=ANY($3) AND (c.collection_id IS NULL OR c.initial OR c.change_seq<COALESCE((SELECT floor_seq FROM exchange_event_states WHERE owner_id=$1),0) OR EXISTS(SELECT 1 FROM exchange_events e WHERE e.owner_id=$1 AND e.collection_id=m.id AND e.seq>c.change_seq))").bind(owner).bind(device).bind(ids).fetch_all(&mut *tx).await?;
    let changed = changed.into_iter().collect::<HashSet<_>>();
    let result = requested
        .iter()
        .filter(|(id, _)| changed.contains(id))
        .map(|(_, value)| value.clone())
        .collect();
    tx.commit().await?;
    Ok((false, result))
}
