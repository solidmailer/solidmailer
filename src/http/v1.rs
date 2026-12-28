//! Explicit automation routes. No forwarding to unversioned browser endpoints.
use super::{Actor, ApiError, HttpState, Transport};
use crate::{
    api_access::{NewKey, Scope, Update},
    auth,
    core::{CoreError, invalid},
    directory::AliasOptions,
    model::User,
};
use axum::{
    Extension, Json, Router,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, delete, get, post, put},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

#[path = "v1_mail.rs"]
mod mail;

type Output = Result<Json<Value>, ApiError>;
type Done = Result<StatusCode, ApiError>;

pub(super) fn matches_path(path: &str) -> bool {
    path == "/api/v1" || path.starts_with("/api/v1/")
}

pub(super) fn body_limit(path: &str, app: &crate::core::App) -> usize {
    match path {
        "/api/v1/admin/diagnostics/analyze" | "/api/v1/admin/protection/test" => 3 * 1024 * 1024,
        "/api/v1/messages/send" => app.max_json_request().min(8 * 1024 * 1024),
        "/api/v1/mail/jmap" | "/api/v1/mail/jmap/" => app.max_json_request(),
        "/api/v1/mail/resources" => app.config.max_message_bytes,
        p if p.starts_with("/api/v1/mail/jmap/upload/") => {
            app.config.max_message_bytes.min(app.memory_capacity)
        }
        p if p.starts_with("/api/v1/mail/import/") => 16 * 1024 * 1024,
        "/api/v1/admin/hosts/webmail" => 2 * 1024 * 1024,
        p if p.starts_with("/api/v1/admin/reputation/") && p.ends_with("/report") => {
            4 * 1024 * 1024
        }
        p if p.starts_with("/api/v1/admin/") || p.starts_with("/api/v1/mail/") => 300 * 1024,
        _ => 16 * 1024,
    }
}

pub(super) fn routes(state: HttpState) -> Router<HttpState> {
    let v1 = Router::new()
        .route("/api/v1", get(index))
        .route("/api/v1/", get(index))
        .route("/api/v1/status", get(status))
        .nest(
            "/api/v1",
            super::panel_actions(state.app.config.max_message_bytes),
        )
        .route("/api/v1/admin/me", get(super::console::profile))
        .route("/api/v1/admin/administrators", get(super::console::list))
        .route("/api/v1/mail/me", get(super::me))
        .route("/api/v1/mail/sender", put(super::directory::sender))
        .nest("/api/v1/mail", crate::jmap::mail_routes())
        .merge(mail::routes())
        .route("/api/v1/domains", get(domains).post(add_domain))
        .route("/api/v1/mailboxes", get(mailboxes).post(create_mailbox))
        .route("/api/v1/aliases", get(aliases).post(add_alias))
        .route(
            "/api/v1/aliases/{address}",
            delete(remove_alias).put(update_alias),
        )
        .route("/api/v1/queue", get(queue))
        .route("/api/v1/queue/{id}/retry", post(retry))
        .route("/api/v1/queue/{id}/restore", post(restore))
        .route(
            "/api/v1/{*path}",
            any(|| async { ApiError(CoreError::NotFound.into()) }),
        )
        .layer(middleware::from_fn_with_state(state, access));
    Router::new()
        .route("/api/admin/api-access", get(settings).put(update))
        .route("/api/admin/api-access/webhook", put(webhook))
        .route("/api/admin/api-access/keys", post(issue))
        .route("/api/admin/api-access/keys/{id}", delete(revoke))
        .merge(v1)
}

async fn settings(State(s): State<HttpState>, actor: Actor) -> Output {
    Ok(Json(s.app.api_status(&actor.user).await?))
}
async fn update(State(s): State<HttpState>, actor: Actor, Json(input): Json<Update>) -> Done {
    s.app.update_api(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn webhook(
    State(s): State<HttpState>,
    actor: Actor,
    Json(config): Json<crate::mail_events::Hook>,
) -> Done {
    s.app.configure_hook(&actor.user, config).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn issue(State(s): State<HttpState>, actor: Actor, Json(input): Json<NewKey>) -> Output {
    Ok(Json(s.app.issue_api_key(&actor.user, input).await?))
}

async fn revoke(State(s): State<HttpState>, actor: Actor, Path(id): Path<Uuid>) -> Done {
    s.app.revoke_api_key(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Clone, sqlx::FromRow)]
pub(super) struct Client {
    #[sqlx(flatten)]
    pub(super) actor: User,
    scope: Scope,
    key_id: Uuid,
}

impl Client {
    fn permits(&self, method: &Method, path: &str) -> bool {
        let read = matches!(*method, Method::GET | Method::HEAD);
        match path {
            "/api/v1" | "/api/v1/" => read,
            "/api/v1/messages/send" => method == Method::POST && self.scope.send_mail(),
            p if p.starts_with("/api/v1/deliveries/") => read && self.scope.send_mail(),
            p if p == "/api/v1/messages"
                || p == "/api/v1/folders"
                || p.starts_with("/api/v1/messages/")
                || p.starts_with("/api/v1/folders/") =>
            {
                if read {
                    self.scope.read_mail()
                } else {
                    self.scope == Scope::Webmail
                }
            }
            p if p.starts_with("/api/v1/mail/") => self.scope == Scope::Webmail,
            _ => self.scope.admin() && (read || self.scope == Scope::AdminWrite),
        }
    }
}

#[derive(Clone)]
pub(super) struct KeyId(pub Uuid);

fn authorization<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
    let (kind, value) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    kind.eq_ignore_ascii_case(scheme).then_some(value)
}

fn api_key(headers: &HeaderMap) -> Option<&str> {
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1
        || headers.get_all("x-api-key").iter().count() > 1
    {
        return None;
    }
    let key = match (headers.get("x-api-key"), authorization(headers, "Bearer")) {
        (Some(key), None) => key.to_str().ok()?,
        (None, Some(key)) => key,
        _ => return None,
    };
    (key.len() == 70 && key.starts_with("smapi_")).then_some(key)
}

fn challenge(basic: bool) -> Response {
    let (realm, message) = if basic {
        (
            "Basic realm=\"solidMailer API\", charset=\"UTF-8\"",
            "Supply X-API-Key and API Basic Auth",
        )
    } else {
        ("Bearer realm=\"solidMailer API\"", "Supply an API key")
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, realm)],
        Json(json!({"error":"unauthorized","message":message})),
    )
        .into_response()
}

async fn access(
    State(s): State<HttpState>,
    mut req: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let policy = s.app.api_policy().await?;
    if !policy.enabled {
        return Err(CoreError::NotFound.into());
    }
    let peer = req
        .extensions()
        .get::<Transport>()
        .filter(|t| t.secure)
        .ok_or(CoreError::Forbidden)?
        .peer
        .ip()
        .to_canonical();
    if !policy.allows(peer) {
        return Err(CoreError::Forbidden.into());
    }
    if let Err(delay) = s.app.api_rate.admit(peer, &policy) {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, delay.to_string())],
            Json(json!({"error":"rate_limited","message":"Retry later"})),
        )
            .into_response());
    }
    let basic = policy.password_hash.is_some();
    let Some(key) = api_key(req.headers()) else {
        return Ok(challenge(basic));
    };
    let hash = auth::digest(key);
    if let Some(password_hash) = policy.password_hash {
        let credentials = authorization(req.headers(), "Basic")
            .filter(|value| value.len() <= 4096)
            .and_then(|value| STANDARD.decode(value).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok());
        let Some((name, password)) = credentials
            .as_deref()
            .and_then(|creds| creds.split_once(':'))
        else {
            return Ok(challenge(true));
        };
        // Only spend a password worker on a known key.
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM api_keys WHERE secret_hash=$1)",
        )
        .bind(&hash)
        .fetch_one(&s.app.pool)
        .await?
        {
            return Ok(challenge(true));
        }
        let _slot = s.app.auth_slots.acquire().await?;
        if name != policy.basic_username
            || !auth::verify_password(password.to_owned(), password_hash).await
        {
            return Ok(challenge(true));
        }
    }
    // A settings change or key revocation during password verification wins.
    let Some(client) = sqlx::query_as::<_, Client>(
        "SELECT COALESCE(u.id,a.id) AS id,COALESCE(u.sync_identity,u.id,a.id) AS sync_id,
                COALESCE(u.email,a.username) AS email,COALESCE(u.display_name,a.display_name) AS display_name,
                COALESCE(u.role,'admin') AS role,a.active,COALESCE(u.quota_bytes,0)::bigint AS quota_bytes,
                COALESCE(u.change_seq,0)::bigint AS change_seq,k.scope,k.id AS key_id
           FROM api_keys k JOIN server_admins a ON a.id=k.admin_id CROSS JOIN api_access p
           LEFT JOIN users u ON u.id=k.mailbox_id LEFT JOIN domains d ON d.name=u.domain
          WHERE k.secret_hash=$1 AND a.active AND p.enabled AND p.revision=$2
            AND (k.mailbox_id IS NULL OR (u.active AND d.active))",
    )
    .bind(hash)
    .bind(policy.revision)
    .fetch_optional(&s.app.pool)
    .await?
    else {
        return Ok(challenge(basic));
    };
    let path = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or_else(|| req.uri().path(), |uri| uri.0.path());
    if !client.permits(req.method(), path) {
        return Err(CoreError::Forbidden.into());
    }
    let id = KeyId(client.key_id);
    req.extensions_mut().insert(client);
    let mut response = next.run(req).await;
    response.extensions_mut().insert(id);
    // Keep malformed payloads and private field values out of extractor errors.
    if response.status().is_client_error()
        && response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_none_or(|v| v != "application/json" && v != "application/problem+json")
    {
        let status = response.status();
        let message = status.canonical_reason().unwrap_or("Invalid request");
        let body = json!({"error":"invalid_request","message":message});
        *response.body_mut() = axum::body::Body::from(body.to_string());
        response.headers_mut().remove(header::CONTENT_LENGTH);
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("application/json"),
        );
    }
    Ok(response)
}

async fn index(Extension(client): Extension<Client>) -> Json<Value> {
    let scope = client.scope;
    let mut resources = Vec::new();
    if scope.admin() {
        resources.extend([
            "status",
            "domains",
            "mailboxes",
            "aliases",
            "queue",
            "admin",
        ]);
    }
    if scope.read_mail() {
        resources.extend(["folders", "messages"]);
    }
    if scope.send_mail() {
        resources.extend(["messages/send", "deliveries"]);
    }
    if scope == Scope::Webmail {
        resources.extend(["mail", "mail/jmap"]);
    }
    Json(json!({"version":"v1","scope":scope,"resources":resources,
        "mailbox":(!scope.admin()).then_some(client.actor.email)}))
}

async fn status(State(s): State<HttpState>) -> Output {
    let row: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(
        'hostname',hostname,'version',$1::text,'tls_status',tls_status,
        'domains',(SELECT count(*) FROM domains),'mailboxes',(SELECT count(*) FROM users),
        'queued',(SELECT active FROM spool_total)) FROM settings WHERE singleton",
    )
    .bind(crate::VERSION)
    .fetch_one(&s.app.pool)
    .await?;
    Ok(Json(row))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    limit: Option<i64>,
    offset: Option<i64>,
}
impl Page {
    async fn list(&self, s: &HttpState, query: &'static str) -> Output {
        let limit = self.limit.unwrap_or(100);
        let offset = self.offset.unwrap_or(0);
        if !(1..=500).contains(&limit) || !(0..=i64::MAX - 500).contains(&offset) {
            return Err(invalid("Use a limit of 1 to 500 and a nonnegative offset").into());
        }
        let mut rows: Vec<Value> = sqlx::query_scalar(query)
            .bind(limit + 1)
            .bind(offset)
            .fetch_all(&s.app.pool)
            .await?;
        let next = (rows.len() > limit as usize).then_some(offset + limit);
        rows.truncate(limit as usize);
        Ok(Json(json!({"items":rows,"next_offset":next})))
    }
}
async fn domains(State(s): State<HttpState>, Query(page): Query<Page>) -> Output {
    let mut result = page.list(
        &s,
        "SELECT jsonb_build_object('name',name,'active',active,'plus_addressing',plus_addressing,
        'dkim_selector',dkim_selector,'dkim_public_key',dkim_public_key)
        FROM domains ORDER BY name LIMIT $1 OFFSET $2",
    )
    .await?;
    if let Some(items) = result.0["items"].as_array_mut() {
        for item in items {
            crate::dkim::export_field(&mut item["dkim_public_key"]);
        }
    }
    Ok(result)
}
async fn mailboxes(State(s): State<HttpState>, Query(page): Query<Page>) -> Output {
    page.list(&s,"SELECT jsonb_build_object('id',u.id,'email',u.email,'display_name',u.display_name,'active',u.active,
        'quota_bytes',u.quota_bytes,'used_bytes',a.used_bytes)
        FROM users u JOIN account_storage a ON a.id=u.id ORDER BY u.email LIMIT $1 OFFSET $2").await
}
async fn aliases(State(s): State<HttpState>, Query(page): Query<Page>) -> Output {
    page.list(
        &s,
        "SELECT jsonb_build_object('address',address,'owner_id',owner_id,
        'receive',receive,'send_as',send_as,'expires_at',expires_at)
        FROM aliases ORDER BY address LIMIT $1 OFFSET $2",
    )
    .await
}
async fn queue(State(s): State<HttpState>, Query(page): Query<Page>) -> Output {
    page.list(&s,"SELECT jsonb_build_object('id',id,'from',envelope_from,'recipient',recipient,'status',CASE WHEN expired THEN 'expired' WHEN status='local' THEN 'pending' ELSE status END,'recover_until',recover_until,'restored',restored,'retried',retried,
        'held',recovery_hold,'attempts',attempts,'next_attempt',next_attempt,'created_at',created_at)
        FROM queue ORDER BY created_at DESC,id LIMIT $1 OFFSET $2").await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Domain {
    name: String,
    deliver_to: Option<Uuid>,
}
async fn add_domain(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Json(input): Json<Domain>,
) -> Done {
    s.app
        .add_domain_with_target(&c.actor, &input.name, input.deliver_to)
        .await?;
    Ok(StatusCode::CREATED)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mailbox {
    email: String,
    #[serde(default)]
    display_name: String,
    password: String,
    quota_bytes: i64,
}
async fn create_mailbox(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Json(input): Json<Mailbox>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let user = s
        .app
        .create_user(
            &c.actor,
            &input.email,
            &input.display_name,
            input.password,
            "user",
            input.quota_bytes,
        )
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({"id":user.id,"email":user.email})),
    ))
}
async fn add_alias(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Json(input): Json<super::Alias>,
) -> Done {
    s.app
        .write_alias(&c.actor, &input.address, Some(input.options), true)
        .await?;
    Ok(StatusCode::CREATED)
}
async fn update_alias(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(address): Path<String>,
    Json(input): Json<AliasOptions>,
) -> Done {
    s.app
        .write_alias(&c.actor, &address, Some(input), false)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn remove_alias(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(address): Path<String>,
) -> Done {
    s.app.remove_alias(&c.actor, &address).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn restore(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
) -> Done {
    s.app.restore_queue(&c.actor, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn retry(
    State(s): State<HttpState>,
    Extension(c): Extension<Client>,
    Path(id): Path<Uuid>,
) -> Done {
    s.app.retry_queue(&c.actor, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
