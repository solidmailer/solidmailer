//! RFC 8620 request handling, authenticated blob transfer and change streams.
mod changes;
mod compose;
mod email_store;
mod emails;
mod events;
mod identity;
pub(crate) mod interop;
mod json_budget;
mod mailbox_query;
mod mailbox_set;
mod mailboxes;
mod mime;
mod mutation;
mod query;
mod sharing;
mod snippets;
mod submission_query;
mod submissions;
pub use submissions::scheduled::Schedule;
pub(crate) use submissions::scheduled::worker as scheduled_worker;
mod threads;
pub mod types;
use crate::{
    auth,
    core::{App, CoreError},
    http::{Actor, ApiError, HttpState},
    model::User,
};
use anyhow::{Result, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{OriginalUri, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use types::*;

pub fn routes() -> Router<HttpState> {
    Router::new()
        .route("/.well-known/jmap", get(session))
        .route("/jmap/session", get(session))
        .route("/jmap/events", get(events::events))
        .merge(mail_routes())
}

/// Stateless JMAP requests can also use a mailbox's full webmail API key.
pub(crate) fn mail_routes() -> Router<HttpState> {
    Router::new()
        .route("/jmap", post(api))
        .route("/jmap/", post(api))
        .route("/jmap/upload/{account}", post(upload))
        .route("/jmap/download/{account}/{blob}/{name}", get(download))
}
pub(super) fn session_state(
    app: &App,
    user: &User,
    hostname: &str,
    grants: &[crate::teams::Grant],
) -> String {
    auth::digest(&json!({"sharing":grants,"sync":user.sync_id,"version":crate::VERSION,"hostname":hostname,"user":user.email,"name":user.display_name,"upload":app.config.max_message_bytes,"json":app.max_json_request(),"transfers":app.transfer_capacity,"role":user.role}).to_string())
}
async fn session(State(state): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    let settings = state.app.settings().await?;
    let base = format!(
        "https://{}{}",
        settings.hostname,
        state
            .app
            .config
            .https_bind
            .filter(|address| address.port() != 443)
            .map(|address| format!(":{}", address.port()))
            .unwrap_or_default()
    );
    let user = &actor.user;
    let grants = state.app.memberships_for(user).await?;
    let mut result = json!({
        "capabilities":{CORE:{"maxSizeUpload":state.app.config.max_message_bytes.min(state.app.memory_capacity),"maxConcurrentUpload":state.app.transfer_capacity,"maxSizeRequest":state.app.max_json_request(),"maxConcurrentRequests":8,"maxCallsInRequest":MAX_CALLS,"maxObjectsInGet":MAX_GET,"maxObjectsInSet":MAX_SET,"collationAlgorithms":["i;unicode-casemap","i;ascii-casemap","i;octet"]},MAIL:{},SUBMISSION:{}},
        "accounts":{user.id.to_string():{"name":user.email,"isPersonal":true,"isReadOnly":false,"accountCapabilities":{MAIL:{"maxMailboxesPerEmail":1000,"maxMailboxDepth":32,"maxSizeMailboxName":255,"maxSizeAttachmentsPerEmail":state.app.config.max_message_bytes*3/4,"emailQuerySortOptions":query::SORTS,"mayCreateTopLevelMailbox":true},SUBMISSION:{"maxDelayedSend":0,"submissionExtensions":{"SIZE":[state.app.config.max_message_bytes.to_string()],"8BITMIME":[]}}}}},
        "primaryAccounts":{MAIL:user.id.to_string(),SUBMISSION:user.id.to_string()},"username":user.email,"apiUrl":format!("{base}/jmap"),
        "downloadUrl":format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
        "uploadUrl":format!("{base}/jmap/upload/{{accountId}}"),
        "eventSourceUrl":format!("{base}/jmap/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        "state":session_state(&state.app,user,&settings.hostname,&grants)
    });
    for grant in grants {
        let mut caps = result["accounts"][user.id.to_string()]["accountCapabilities"].clone();
        caps[MAIL]["mayCreateTopLevelMailbox"] = json!(grant.has('k'));
        if !grant.has('p') {
            caps.as_object_mut().unwrap().remove(SUBMISSION);
        }
        result["accounts"][grant.owner.to_string()] = json!({"name":grant.email,"isPersonal":false,"isReadOnly":grant.rights=="lr","accountCapabilities":caps});
    }
    Ok(Json(result))
}

pub(super) fn problem(status: StatusCode, kind: &str) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(json!({"type":format!("urn:ietf:params:jmap:error:{kind}"),"status":status.as_u16()})),
    )
        .into_response()
}
pub struct Context {
    pub created: Map<String, Value>,
    pub responses: Vec<Value>,
    pub budget: usize,
    pub memory: usize,
    pub projection: usize,
    pub mail: bool,
    pub submission: bool,
    pub pending_email: Option<Value>,
}
impl Context {
    pub fn resolve(&self, value: &str) -> Result<String> {
        if let Some(key) = value.strip_prefix('#') {
            self.created
                .get(key)
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| fail("invalidArguments"))
        } else {
            ensure!(id(value), fail("invalidArguments"));
            Ok(value.to_string())
        }
    }
}
async fn api(
    State(state): State<HttpState>,
    actor: Actor,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Response {
    let api_key = uri.path().starts_with("/api/v1/");
    if body.len() > state.app.max_json_request() {
        return problem(StatusCode::PAYLOAD_TOO_LARGE, "limit");
    }
    let context_memory = state.app.memory_capacity / 8;
    let Some(estimate) =
        json_budget::estimate(&body, (state.app.memory_capacity - context_memory * 3) / 5)
    else {
        return problem(StatusCode::BAD_REQUEST, "limit");
    };
    let Ok(_json_memory) = state
        .app
        .jmap_json_bytes
        .clone()
        .try_acquire_many_owned((estimate * 5 + context_memory * 3) as u32)
    else {
        return problem(StatusCode::SERVICE_UNAVAILABLE, "serverUnavailable");
    };
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return problem(StatusCode::BAD_REQUEST, "notJSON"),
    };
    let Some(request) = request.as_object() else {
        return problem(StatusCode::BAD_REQUEST, "notRequest");
    };
    let Some(using) = request.get("using").and_then(Value::as_array) else {
        return problem(StatusCode::BAD_REQUEST, "notRequest");
    };
    if using.iter().any(|value| !value.is_string()) {
        return problem(StatusCode::BAD_REQUEST, "notRequest");
    }
    if using
        .iter()
        .any(|value| !matches!(value.as_str(), Some(CORE | MAIL | SUBMISSION)))
    {
        return problem(StatusCode::BAD_REQUEST, "unknownCapability");
    }
    let Some(calls) = request.get("methodCalls").and_then(Value::as_array) else {
        return problem(StatusCode::BAD_REQUEST, "notRequest");
    };
    if calls.len() > MAX_CALLS {
        return problem(StatusCode::BAD_REQUEST, "limit");
    }
    if calls.iter().any(|call| {
        call.as_array().is_none_or(|call| {
            call.len() != 3
                || call[0].as_str().is_none_or(|name| name.len() > 255)
                || !call[1].is_object()
                || call[2].as_str().is_none_or(|tag| tag.len() > 255)
        })
    }) {
        return problem(StatusCode::BAD_REQUEST, "notRequest");
    }
    let include_created = request.contains_key("createdIds");
    let created = match request.get("createdIds") {
        None => Map::new(),
        Some(Value::Object(map))
            if map.len() <= 2048
                && map
                    .iter()
                    .all(|(key, value)| id(key) && value.as_str().is_some_and(id)) =>
        {
            map.clone()
        }
        _ => return problem(StatusCode::BAD_REQUEST, "notRequest"),
    };
    let created_bytes = encoded_size(&created, MAX_RESPONSE).unwrap_or(MAX_RESPONSE);
    let mut context = Context {
        created,
        responses: Vec::new(),
        budget: (MAX_RESPONSE - 64 * 1024).saturating_sub(created_bytes),
        memory: context_memory.saturating_sub(created_bytes * 2 + 4096),
        projection: context_memory,
        mail: using.iter().any(|value| value.as_str() == Some(MAIL)),
        submission: using.iter().any(|value| value.as_str() == Some(SUBMISSION)),
        pending_email: None,
    };
    for call in calls {
        let name = call[0].as_str().unwrap_or_default();
        let has_references = call[1]
            .as_object()
            .is_some_and(|map| map.keys().any(|key| key.starts_with('#')));
        let reference_memory = if has_references {
            state
                .app
                .jmap_json_bytes
                .clone()
                .try_acquire_many_owned((context.projection * 2) as u32)
                .ok()
        } else {
            None
        };
        let arguments = if has_references && reference_memory.is_none() {
            Err(fail("serverUnavailable"))
        } else {
            references_bounded(&call[1], &context.responses, context.projection)
        };
        let result = match arguments {
            Ok(arguments) => {
                sharing::run(
                    &state.app,
                    &actor.user,
                    api_key,
                    name,
                    &arguments,
                    &mut context,
                )
                .await
            }
            Err(error) => Err(error),
        };
        record_response(&mut context, name, result, &call[2]);
        if let Some(arguments) = context.pending_email.take() {
            let result = sharing::run(
                &state.app,
                &actor.user,
                api_key,
                "Email/set",
                &arguments,
                &mut context,
            )
            .await;
            record_response(&mut context, "Email/set", result, &call[2]);
        }
    }
    let settings = match state.app.settings().await {
        Ok(settings) => settings,
        Err(_) => return problem(StatusCode::SERVICE_UNAVAILABLE, "serverUnavailable"),
    };
    let grants = if api_key {
        vec![]
    } else {
        match state.app.memberships_for(&actor.user).await {
            Ok(v) => v,
            Err(_) => return problem(StatusCode::SERVICE_UNAVAILABLE, "serverUnavailable"),
        }
    };
    let mut response = json!({"methodResponses":context.responses,"sessionState":session_state(&state.app,&actor.user,&settings.hostname,&grants)});
    if include_created {
        response["createdIds"] = Value::Object(context.created);
    }
    Json(response).into_response()
}
fn record_response(context: &mut Context, name: &str, result: Result<Value>, tag: &Value) {
    let (response_name, mut value) = match result {
        Ok(value) => (name, value),
        Err(failure) => ("error", error(failure)),
    };
    let mut response_name = response_name;
    if take_memory(&value, &mut context.memory).is_err() {
        response_name = "error";
        value = json!({"type":"requestTooLarge"});
    }
    match encoded_size(&value, context.budget) {
        Ok(size) => context.budget -= size,
        Err(_) => {
            response_name = "error";
            value = json!({"type":"requestTooLarge"});
        }
    }
    context.responses.push(json!([response_name, value, tag]));
}
async fn dispatch(
    app: &App,
    user: &User,
    name: &str,
    arguments: &Value,
    context: &mut Context,
) -> Result<Value> {
    let submission = name.starts_with("Identity/") || name.starts_with("EmailSubmission/");
    if (submission && !context.submission)
        || (!submission && !context.mail && !matches!(name, "Core/echo" | "Blob/copy"))
    {
        return Err(fail("unknownMethod"));
    }
    match name {
        "Core/echo" => Ok(arguments.clone()),
        "Mailbox/get" => mailboxes::get(app, user, arguments, context).await,
        "Mailbox/query" => mailbox_query::query(app, user, arguments, context).await,
        "Mailbox/set" => mailbox_set::set(app, user, arguments, context).await,
        "Mailbox/changes" => changes::changes(app, user, "Mailbox", arguments).await,
        "Email/get" => emails::get(app, user, arguments, context).await,
        "Email/changes" => changes::changes(app, user, "Email", arguments).await,
        "Email/parse" => emails::parse(app, user, arguments, context).await,
        "Email/import" => email_store::import(app, user, arguments, context).await,
        "Email/set" => email_store::set(app, user, arguments, context).await,
        "Email/query" => query::query(app, user, arguments, context).await,
        "Email/queryChanges" | "Mailbox/queryChanges" | "EmailSubmission/queryChanges" => {
            account(arguments, user.id)?;
            string(arguments, "sinceQueryState")?;
            Err(fail("cannotCalculateChanges"))
        }
        "Thread/get" => threads::get(app, user, arguments, context).await,
        "Identity/get" => identity::get(app, user, arguments, context).await,
        "Identity/set" => identity::set(app, user, arguments, context).await,
        "Identity/changes" => changes::changes(app, user, "Identity", arguments).await,
        "EmailSubmission/get" => submissions::get(app, user, arguments, context).await,
        "EmailSubmission/query" => submission_query::query(app, user, arguments, context).await,
        "EmailSubmission/changes" => {
            changes::changes(app, user, "EmailSubmission", arguments).await
        }
        "EmailSubmission/set" => {
            let (response, followup) = submissions::set(app, user, arguments, context).await?;
            context.pending_email = followup;
            Ok(response)
        }
        "SearchSnippet/get" => snippets::get(app, user, arguments, context).await,
        "Email/copy" => {
            account(arguments, user.id)?;
            let from = string(arguments, "fromAccountId")?;
            ensure!(from != user.id.to_string(), fail("invalidArguments"));
            // Grants are for a whole shared account, not cross-account copies.
            Err(fail("accountNotFound"))
        }
        "Thread/changes" => changes::changes(app, user, "Thread", arguments).await,
        "Blob/copy" => {
            ensure!(
                string(arguments, "accountId")? == user.id.to_string()
                    && string(arguments, "fromAccountId")? == user.id.to_string(),
                fail("accountNotFound")
            );
            let blobs = arguments
                .get("blobIds")
                .and_then(Value::as_array)
                .ok_or_else(|| fail("invalidArguments"))?;
            ensure!(blobs.len() <= MAX_SET, fail("requestTooLarge"));
            ensure!(
                context.memory >= blobs.len() * 1024 + 4096
                    && context.budget >= blobs.len() * 1024 + 4096,
                fail("requestTooLarge")
            );
            let mut copied = Map::new();
            let mut not_copied = Map::new();
            for value in blobs {
                let value = value.as_str().ok_or_else(|| fail("invalidArguments"))?;
                let result = async {
                    let transfer = app
                        .transfer_slots
                        .try_acquire()
                        .map_err(|_| CoreError::RateLimited)?;
                    let bytes = mime::load_blob(app, user.id, value).await?;
                    drop(transfer);
                    let blob = app
                        .upload_blob(user.id, bytes, "application/octet-stream", "")
                        .await?;
                    Ok::<_, anyhow::Error>(blob)
                }
                .await;
                match result {
                    Ok(blob) => {
                        copied.insert(value.into(), blob.to_string().into());
                    }
                    Err(failure) => {
                        let mut failure = error(failure);
                        if failure["type"] == "notFound" {
                            failure["type"] = "blobNotFound".into();
                        }
                        not_copied.insert(value.into(), failure);
                    }
                }
            }
            Ok(
                json!({"fromAccountId":user.id.to_string(),"accountId":user.id.to_string(),"copied":copied,"notCopied":not_copied}),
            )
        }
        _ => {
            let _ = context;
            Err(fail("unknownMethod"))
        }
    }
}
async fn upload(
    State(state): State<HttpState>,
    actor: Actor,
    OriginalUri(uri): OriginalUri,
    Path(account): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, ApiError> {
    let Ok(grant) = sharing::account_access(
        &state.app,
        &actor.user,
        &account,
        uri.path().starts_with("/api/v1/"),
    )
    .await
    else {
        return Ok(problem(StatusCode::NOT_FOUND, "accountNotFound"));
    };
    if body.len() > state.app.config.max_message_bytes {
        return Ok(problem(StatusCode::PAYLOAD_TOO_LARGE, "limit"));
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .map(|value| value.to_str())
        .transpose()
        .map_err(|_| CoreError::Invalid("invalid content type".into()))?
        .unwrap_or("application/octet-stream");
    let size = body.len();
    if !grant.has('i') && !grant.has('p') {
        return Err(CoreError::Forbidden.into());
    }
    let blob = crate::teams::ACCESS
        .scope(
            grant.clone(),
            state
                .app
                .upload_blob(grant.owner, body.to_vec(), content_type, ""),
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(
            json!({"accountId":account,"blobId":blob.to_string(),"type":content_type,"size":size}),
        ),
    )
        .into_response())
}
#[derive(Deserialize)]
struct Download {
    #[serde(rename = "type")]
    content_type: Option<String>,
}
async fn download(
    State(state): State<HttpState>,
    actor: Actor,
    OriginalUri(uri): OriginalUri,
    Path((account, blob, name)): Path<(String, String, String)>,
    Query(query): Query<Download>,
) -> Result<Response, ApiError> {
    let Ok(grant) = sharing::account_access(
        &state.app,
        &actor.user,
        &account,
        uri.path().starts_with("/api/v1/"),
    )
    .await
    else {
        return Ok(problem(StatusCode::NOT_FOUND, "accountNotFound"));
    };
    let _transfer = state
        .app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    if name.len() > 255 || name.chars().any(char::is_control) {
        return Err(CoreError::Invalid("invalid download name".into()).into());
    }
    let content_type = query
        .content_type
        .unwrap_or("application/octet-stream".into());
    if content_type.len() > 256
        || !content_type.is_ascii()
        || content_type.chars().any(char::is_control)
    {
        return Err(CoreError::Invalid("invalid download type".into()).into());
    }
    let mut response = mime::load_blob(&state.app, grant.owner, &blob)
        .await?
        .into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(&content_type)
            .map_err(|_| CoreError::Invalid("invalid download type".into()))?,
    );
    let encoded = percent_encoding::utf8_percent_encode(&name, percent_encoding::NON_ALPHANUMERIC)
        .to_string();
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!(
            "attachment; filename=\"download\"; filename*=UTF-8''{encoded}"
        ))
        .map_err(|_| CoreError::Invalid("invalid download name".into()))?,
    );
    response.headers_mut().insert(
        "content-security-policy",
        HeaderValue::from_static("sandbox; default-src 'none'; frame-ancestors 'none'"),
    );
    Ok(response)
}
