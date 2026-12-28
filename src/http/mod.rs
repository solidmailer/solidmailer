use crate::{
    core::{App, CoreError},
    management::{IdentityUpdate, UserUpdate},
    model::{Setup, User},
    tls::TlsManager,
};
use axum::{
    Json, Router,
    body::{Body, Bytes, HttpBody},
    extract::{DefaultBodyLimit, FromRequestParts, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::SocketAddr, sync::Arc};
use uuid::Uuid;

mod administration;
mod ai;
mod console;
pub(crate) mod devices;
mod directory;
mod mail_security;
pub(crate) mod management_access;
pub use management_access::ManagementListener;
mod operations;
mod organizer;
mod v1;

#[derive(Clone)]
pub struct HttpState {
    pub app: Arc<App>,
    pub tls: Arc<TlsManager>,
}

#[derive(Clone, Copy)]
pub struct Transport {
    pub peer: SocketAddr,
    pub secure: bool,
    pub channel_binding: Option<[u8; 16]>,
}

pub struct ApiError(pub anyhow::Error);
impl<E: Into<anyhow::Error>> From<E> for ApiError {
    fn from(error: E) -> Self {
        Self(error.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match crate::core::classify_error(&self.0) {
            Some(CoreError::Unauthorized) => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authentication required".to_string(),
            ),
            Some(CoreError::Forbidden) => (
                StatusCode::FORBIDDEN,
                "forbidden",
                "Permission denied".into(),
            ),
            Some(CoreError::NotFound) => (
                StatusCode::NOT_FOUND,
                "not_found",
                "Object not found".into(),
            ),
            Some(CoreError::Conflict) => (
                StatusCode::CONFLICT,
                "conflict",
                "Object exists or changed".into(),
            ),
            Some(CoreError::Quota) => (
                StatusCode::INSUFFICIENT_STORAGE,
                "over_quota",
                "Account quota exceeded".into(),
            ),
            Some(CoreError::RateLimited) => (
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "Retry later".into(),
            ),
            Some(CoreError::Invalid(message)) => {
                (StatusCode::BAD_REQUEST, "invalid", message.clone())
            }
            None if self.0.is::<crate::antivirus::Unavailable>() => (
                StatusCode::SERVICE_UNAVAILABLE,
                "scanner_unavailable",
                "Antivirus temporarily unavailable".into(),
            ),
            None => {
                tracing::error!(error=%self.0,"HTTP operation failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Temporary server failure".into(),
                )
            }
        };
        let mut response = (status, Json(json!({"error":code,"message":message}))).into_response();
        if status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Basic realm=\"solidMailer\", charset=\"UTF-8\""),
            );
        }
        response
    }
}

pub struct Actor {
    pub user: User,
    pub session: Option<String>,
    pub app_password: bool,
    pub(crate) principal: Option<crate::auth::Principal>,
}

impl FromRequestParts<HttpState> for Actor {
    type Rejection = ApiError;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &HttpState,
    ) -> Result<Self, Self::Rejection> {
        require_secure(&parts.extensions, state)?;
        let peer = parts
            .extensions
            .get::<Transport>()
            .ok_or(CoreError::Forbidden)?
            .peer
            .ip();
        let path = parts
            .extensions
            .get::<axum::extract::OriginalUri>()
            .map_or_else(|| parts.uri.path(), |uri| uri.0.path());
        if v1::matches_path(path) {
            let client = parts
                .extensions
                .get::<v1::Client>()
                .ok_or(CoreError::Forbidden)?;
            return Ok(Self {
                user: client.actor.clone(),
                session: None,
                app_password: false,
                principal: None,
            });
        }
        if path.starts_with("/api/admin/") {
            return console::actor(state, &parts.headers, path == "/api/admin/me").await;
        }
        let protocol =
            if path == "/.well-known/jmap" || path == "/jmap" || path.starts_with("/jmap/") {
                "jmap"
            } else if path == "/dav" || path.starts_with("/dav/") {
                "dav"
            } else {
                ""
            };
        if (matches!(path, "/jmap/events" | "/api/mail/device/apple.mobileconfig")
            || path.starts_with("/jmap/download/"))
            && let Some(value) = parts
                .uri
                .query()
                .unwrap_or("")
                .split('&')
                .find_map(|s| s.strip_prefix("profile="))
        {
            parts.headers.insert(
                "x-solidmailer-profile",
                HeaderValue::from_str(value).map_err(|_| CoreError::Unauthorized)?,
            );
        }
        let actor = authenticate_protocol(state, &parts.headers, peer, protocol).await?;
        if actor.app_password && path.starts_with("/api/") {
            return Err(CoreError::Forbidden.into());
        }
        Ok(actor)
    }
}

fn require_secure(extensions: &axum::http::Extensions, state: &HttpState) -> Result<(), ApiError> {
    let transport = extensions.get::<Transport>().ok_or(CoreError::Forbidden)?;
    if transport.secure
        || (state.app.config.allow_insecure_auth_on_loopback && transport.peer.ip().is_loopback())
    {
        Ok(())
    } else {
        Err(CoreError::Forbidden.into())
    }
}

pub async fn authenticate(
    state: &HttpState,
    headers: &HeaderMap,
    peer: std::net::IpAddr,
) -> Result<Actor, ApiError> {
    authenticate_protocol(state, headers, peer, "").await
}
async fn authenticate_protocol(
    state: &HttpState,
    headers: &HeaderMap,
    peer: std::net::IpAddr,
    protocol: &'static str,
) -> Result<Actor, ApiError> {
    if let Some(value) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    {
        if let Some(token) = value.strip_prefix("Bearer ") {
            let user = state
                .app
                .session(token)
                .await?
                .ok_or(CoreError::Unauthorized)?;
            return Ok(Actor {
                user,
                session: Some(token.to_string()),
                app_password: false,
                principal: None,
            });
        }
        if let Some(encoded) = value.strip_prefix("Basic ") {
            if encoded.len() > 4096 {
                return Err(CoreError::Unauthorized.into());
            }
            let decoded = STANDARD
                .decode(encoded)
                .map_err(|_| CoreError::Unauthorized)?;
            let decoded = std::str::from_utf8(&decoded).map_err(|_| CoreError::Unauthorized)?;
            let (email, password) = decoded.split_once(':').ok_or(CoreError::Unauthorized)?;
            let principal = state
                .app
                .authenticate_session_from(email, password, peer, protocol)
                .await?
                .ok_or(CoreError::Unauthorized)?;
            return Ok(Actor {
                user: principal.user.clone(),
                principal: Some(principal),
                session: None,
                app_password: password.starts_with("smapp_"),
            });
        }
        return Err(CoreError::Unauthorized.into());
    }
    let selected = headers
        .get("x-solidmailer-profile")
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| Uuid::parse_str(s).ok())
                .ok_or(CoreError::Unauthorized)
        })
        .transpose()?;
    let token = selected
        .and_then(|id| {
            mail_security::saved(headers)
                .into_iter()
                .find(|(owner, _)| *owner == id)
                .map(|(_, token)| token)
        })
        .or_else(|| cookie_token(headers))
        .ok_or(CoreError::Unauthorized)?;
    let user = state
        .app
        .session(&token)
        .await?
        .filter(|u| selected.is_none_or(|id| id == u.id))
        .ok_or(CoreError::Unauthorized)?;
    Ok(Actor {
        user,
        session: Some(token),
        app_password: false,
        principal: None,
    })
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|value| {
            value
                .trim()
                .strip_prefix("solidmailer_session=")
                .map(str::to_string)
        })
}

/// Shared product operations. Sign-in, browser gates, factors, credentials
/// and API access management stay on their original browser-only routes.
fn panel_actions(max: usize) -> Router<HttpState> {
    Router::new()
        .merge(operations::panel_actions())
        .merge(ai::routes())
        .merge(devices::panel())
        .route(
            "/admin/protocols/access",
            get(administration::client_access).put(administration::set_access),
        )
        .route(
            "/admin/protocols/credentials/{id}/{credential}",
            delete(administration::revoke_clients),
        )
        .merge(organizer::routes(max))
        .route("/admin/domains/{domain}", delete(console::remove_domain))
        .route("/admin/alerts/test", post(console::test))
        .route("/admin/overview", get(overview))
        .route(
            "/admin/dns-identity",
            get(administration::dns_identity).put(administration::set_dns_identity),
        )
        .route(
            "/admin/domains/{domain}/dns-check",
            post(administration::check_dns),
        )
        .route(
            "/admin/integrations/cloudflare",
            get(administration::cloudflare)
                .put(administration::connect_cloudflare)
                .delete(administration::disconnect_cloudflare),
        )
        .route(
            "/admin/domains/{domain}/cloudflare",
            get(administration::cloudflare_plan).post(administration::apply_cloudflare),
        )
        .route("/admin/logs", get(administration::logs))
        .route(
            "/admin/logs/settings",
            get(administration::log_settings).put(administration::set_log_settings),
        )
        .route("/admin/protocols", get(administration::protocols))
        .route(
            "/admin/webmail",
            get(management_access::webmail_status)
                .put(management_access::update_webmail)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/admin/identity", put(identity))
        .route("/admin/tls", post(install_tls))
        .route("/admin/users", get(users).post(create_user))
        .route(
            "/admin/users/{id}",
            put(update_user).delete(directory::remove),
        )
        .route("/admin/users/{id}/rename", put(directory::rename))
        .route(
            "/admin/users/{id}/rules",
            get(directory::rules).put(directory::update_rules),
        )
        .route(
            "/admin/domains/{domain}/administrators",
            put(directory::delegate),
        )
        .route("/admin/domains/{domain}/routing", put(directory::options))
        .route(
            "/admin/forwarders",
            get(directory::forwarders).put(directory::route),
        )
        .route("/admin/forwarders/verify", post(directory::verify))
        .route("/admin/forwarders/test", post(directory::test_route))
        .route("/admin/users/{id}/password", put(reset_password))
        .route("/admin/domains", get(domains).post(add_domain))
        .route("/admin/aliases", get(aliases).post(add_alias))
        .route(
            "/admin/aliases/{address}",
            delete(remove_alias).put(directory::edit_alias),
        )
        .route("/admin/queue", get(queue))
        .route("/admin/queue/{id}/retry", post(retry_queue))
        .route("/admin/queue/{id}/restore", post(restore_queue))
}

pub fn router(state: HttpState) -> Router {
    let limit = state.app.config.max_message_bytes.div_ceil(3) * 4 + 1024 * 1024;
    let router = crate::web::routes();
    #[cfg(feature = "exchange")]
    let router = router.merge(crate::exchange::routes(state.clone()));
    router
        .merge(console::routes())
        .merge(v1::routes(state.clone()))
        .merge(operations::routes())
        .merge(devices::public())
        .nest("/api", panel_actions(state.app.config.max_message_bytes))
        .merge(mail_security::routes())
        .merge(crate::dav::http::routes())
        .merge(crate::jmap::routes())
        .route("/healthz", get(health))
        .route("/api/status", get(status))
        .route(
            "/api/setup",
            post(setup).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/login",
            post(login).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route("/api/logout", post(mail_security::logout))
        .route("/api/me", get(me))
        .route("/api/sender", put(directory::sender))
        .route("/api/password", put(password))
        .route("/api/credentials", get(credentials).post(create_credential))
        .route("/api/credentials/{id}", delete(delete_credential))
        .route(
            "/api/admin/web-interfaces",
            get(management_access::interfaces)
                .put(management_access::change_interfaces)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/api/admin/management-access",
            get(management_access::status)
                .put(management_access::update)
                .layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .layer(DefaultBodyLimit::max(limit))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            management_access::browser_access,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            administration::record_request,
        ))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(300),
        ))
        .layer(tower::limit::GlobalConcurrencyLimitLayer::new(8))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_budget,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            response_budget,
        ))
        .layer(middleware::from_fn(security))
        .with_state(state)
}

/// Keep the memory reservation attached to each byte allocation, including
/// chunks retained in Hyper's output buffer for a slow or disconnected reader.
struct ReservedChunk {
    bytes: Bytes,
    _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}
impl AsRef<[u8]> for ReservedChunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}
async fn response_budget(State(state): State<HttpState>, request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    let hint = response.body().size_hint();
    let amount = hint.upper().unwrap_or(128 * 1024).min(u32::MAX as u64) as u32;
    // At most max_connections small responses can be held by socket writers.
    // Keep login, metadata and health responses available during large downloads.
    if amount <= 64 * 1024 {
        return response;
    }
    let Ok(permit) = state
        .app
        .response_bytes
        .clone()
        .try_acquire_many_owned(amount)
    else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "5")],
            "Response capacity is busy; retry shortly.",
        )
            .into_response();
    };
    let permit = Arc::new(permit);
    let (mut parts, body) = response.into_parts();
    if let Some(size) = hint.exact() {
        if !parts.headers.contains_key(header::CONTENT_LENGTH)
            && !matches!(
                parts.status,
                StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
            )
        {
            if let Ok(value) = HeaderValue::from_str(&size.to_string()) {
                parts.headers.insert(header::CONTENT_LENGTH, value);
            }
        }
    }
    let stream = body.into_data_stream().map(move |chunk| {
        chunk.map(|bytes| {
            Bytes::from_owner(ReservedChunk {
                bytes,
                _permit: permit.clone(),
            })
        })
    });
    Response::from_parts(parts, Body::from_stream(stream))
}

async fn request_budget(State(state): State<HttpState>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let maximum = if v1::matches_path(path) {
        v1::body_limit(path, &state.app)
    } else if matches!(
        path,
        "/api/admin/diagnostics/analyze" | "/api/admin/protection/test"
    ) {
        3 * 1024 * 1024
    } else if path.starts_with("/api/admin/api-access")
        || path.starts_with("/api/admin/integrations/")
        || matches!(
            path,
            "/api/login"
                | "/api/setup"
                | "/api/admin/management-access"
                | "/api/admin/web-interfaces"
                | "/api/admin/webmail"
                | "/api/admin/logs/settings"
                | "/api/admin/dns-identity"
        )
    {
        16 * 1024
    } else if path.starts_with("/api/admin/") && path != "/api/admin/tls" {
        128 * 1024
    } else if path.starts_with("/mapi/") {
        256 * 1024
    } else if path.eq_ignore_ascii_case("/autodiscover/autodiscover.xml") {
        64 * 1024
    } else if path == "/EWS/Exchange.asmx" {
        state.app.config.max_message_bytes.div_ceil(3) * 4 + 1024 * 1024
    } else if request.uri().path().starts_with("/jmap/upload/") {
        state
            .app
            .config
            .max_message_bytes
            .min(state.app.memory_capacity)
    } else {
        state.app.config.max_message_bytes + 1024 * 1024
    };
    let size = request.body().size_hint().upper().unwrap_or(maximum as u64);
    if size > maximum as u64 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    if size == 0 {
        return next.run(request).await;
    }
    let Ok(_permit) = state
        .app
        .request_bytes
        .clone()
        .try_acquire_many_owned(size.min(u32::MAX as u64) as u32)
    else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "1")],
        )
            .into_response();
    };
    // Collect with a bounded lifetime before acquiring the handler concurrency
    // slot. A peer withholding body bytes must not occupy every handler and
    // prevent unrelated health, management and authenticated requests.
    let (parts, body) = request.into_parts();
    let seconds = (30 + size.div_ceil(1024 * 1024) * 3).min(180);
    let body = match tokio::time::timeout(
        std::time::Duration::from_secs(seconds),
        axum::body::to_bytes(body, maximum),
    )
    .await
    {
        Ok(Ok(bytes)) => bytes,
        result => {
            let mut response = if result.is_err() {
                StatusCode::REQUEST_TIMEOUT
            } else {
                StatusCode::PAYLOAD_TOO_LARGE
            }
            .into_response();
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
            return response;
        }
    };
    next.run(Request::from_parts(parts, Body::from(body))).await
}

async fn security(request: Request, next: Next) -> Response {
    if !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        if let Some(origin) = request.headers().get(header::ORIGIN) {
            let origin = origin
                .to_str()
                .ok()
                .and_then(|value| url::Url::parse(value).ok());
            let host = request
                .headers()
                .get(header::HOST)
                .and_then(|value| value.to_str().ok());
            let secure = request
                .extensions()
                .get::<Transport>()
                .is_some_and(|t| t.secure);
            let valid = origin.as_ref().is_some_and(|origin| {
                origin.scheme() == if secure { "https" } else { "http" }
                    && origin.path() == "/"
                    && origin.query().is_none()
                    && origin.fragment().is_none()
                    && origin.username().is_empty()
                    && origin.password().is_none()
                    && Some(&origin[url::Position::BeforeHost..url::Position::AfterPort]) == host
            });
            if !valid {
                return ApiError(CoreError::Forbidden.into()).into_response();
            }
        }
        if request
            .headers()
            .get("sec-fetch-site")
            .is_some_and(|value| value == "cross-site")
        {
            return ApiError(CoreError::Forbidden.into()).into_response();
        }
    }
    let secure = request
        .extensions()
        .get::<Transport>()
        .is_some_and(|t| t.secure);
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    if !headers.contains_key("content-security-policy") {
        headers.insert("content-security-policy",HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https:; connect-src 'self'; frame-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"));
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if secure {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    response
}

async fn health(State(state): State<HttpState>) -> Result<StatusCode, ApiError> {
    sqlx::query("SELECT 1").execute(&state.app.pool).await?;
    Ok(StatusCode::OK)
}
async fn status(State(state): State<HttpState>) -> Result<Json<Value>, ApiError> {
    let settings = state.app.settings().await?;
    Ok(Json(
        json!({"configured":settings.configured,"hostname":settings.hostname,"webmail_hostname":settings.webmail_hostname,"webmail_url":state.app.config.webmail_url(if settings.webmail_hostname.is_empty(){&settings.hostname}else{&settings.webmail_hostname}),"webmail_enabled":settings.webmail_enabled,"version":crate::VERSION,"source":crate::SOURCE_URL}),
    ))
}

#[derive(Deserialize)]
struct SetupRequest {
    claim_token: String,
    #[serde(flatten)]
    setup: Setup,
}
async fn setup(State(state): State<HttpState>, request: Request) -> Result<Response, ApiError> {
    require_secure(request.extensions(), &state)?;
    let Json(input) = Json::<SetupRequest>::from_request(request, &state)
        .await
        .map_err(|_| CoreError::Invalid("invalid setup request".into()))?;
    let (user, token) = state
        .app
        .setup_console(&input.claim_token, input.setup, true)
        .await?;
    console::signed_in(&state, user, token).await
}

#[derive(Deserialize)]
struct Login {
    email: String,
    password: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    add: bool,
}
async fn login(State(state): State<HttpState>, request: Request) -> Result<Response, ApiError> {
    require_secure(request.extensions(), &state)?;
    let peer = request
        .extensions()
        .get::<Transport>()
        .ok_or(CoreError::Forbidden)?
        .peer
        .ip();
    let headers = request.headers().clone();
    let grant = *request
        .extensions()
        .get::<crate::web_interfaces::Grant>()
        .ok_or(CoreError::Forbidden)?;
    let Json(input) = Json::<Login>::from_request(request, &state)
        .await
        .map_err(|_| CoreError::Invalid("Invalid login request".into()))?;
    mail_security::login(&state, &headers, input, peer, grant.revision).await
}

async fn me(State(state): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(state.app.profile(&actor.user).await?))
}

#[derive(Deserialize)]
struct Password {
    password: String,
    current_password: Option<String>,
}
async fn password(
    State(state): State<HttpState>,
    actor: Actor,
    axum::Extension(t): axum::Extension<Transport>,
    Json(input): Json<Password>,
) -> Result<StatusCode, ApiError> {
    let current = input.current_password.ok_or(CoreError::Unauthorized)?;
    state
        .app
        .confirm_mail_password(&actor.user, &current, t.peer.ip())
        .await?;
    state
        .app
        .set_password(&actor.user, actor.user.id, input.password)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn reset_password(
    State(state): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<Password>,
) -> Result<StatusCode, ApiError> {
    state.app.require_operator(&actor.user).await?;
    if id == actor.user.id {
        state.app.require_admin(&actor.user).await?;
    }
    state
        .app
        .set_password(&actor.user, id, input.password)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Label {
    label: String,
    #[serde(default = "crate::client_access::all")]
    protocols: Vec<String>,
    days: Option<i32>,
}
async fn credentials(
    State(state): State<HttpState>,
    actor: Actor,
) -> Result<Json<Value>, ApiError> {
    actor.session.as_ref().ok_or(CoreError::Unauthorized)?;
    Ok(Json(json!(state.app.app_passwords(actor.user.id).await?)))
}
async fn create_credential(
    State(state): State<HttpState>,
    actor: Actor,
    Json(input): Json<Label>,
) -> Result<Json<Value>, ApiError> {
    actor.session.as_ref().ok_or(CoreError::Unauthorized)?;
    let (id, password) = state
        .app
        .issue_app_password(actor.user.id, &input.label, input.protocols, input.days)
        .await?;
    Ok(Json(json!({"id":id,"password":password})))
}
async fn delete_credential(
    State(state): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    actor.session.as_ref().ok_or(CoreError::Unauthorized)?;
    state.app.remove_app_password(actor.user.id, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn overview(State(state): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    state.app.require_admin(&actor.user).await?;
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&state.app.pool)
        .await?;
    let messages: i64 = sqlx::query_scalar("SELECT count(*) FROM messages")
        .fetch_one(&state.app.pool)
        .await?;
    let pending: i64 = sqlx::query_scalar("SELECT active FROM spool_total")
        .fetch_one(&state.app.pool)
        .await?;
    let bytes: i64 = sqlx::query_scalar("SELECT COALESCE(sum(size),0)::bigint FROM messages")
        .fetch_one(&state.app.pool)
        .await?;
    let domains = state.app.domains(&actor.user).await?;
    let checklist = json!({"domains":domains.len(),"mailboxes":users,"service_addresses":!domains.is_empty()&&domains.iter().all(|d|d.service_addresses),
        "dns":!domains.is_empty()&&domains.iter().all(|d|d.dns_verified),"first_domain":domains.first().map(|d|&d.name)});
    Ok(Json(
        json!({"checklist":checklist,"settings":state.app.settings().await?,"certificate":state.tls.info()?,"users":users,"messages":messages,"queued":pending,"mail_bytes":bytes,"version":crate::VERSION}),
    ))
}
async fn identity(
    State(state): State<HttpState>,
    actor: Actor,
    Json(input): Json<IdentityUpdate>,
) -> Result<StatusCode, ApiError> {
    state.app.update_identity(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Certificate {
    certificate: String,
    private_key: String,
}
async fn install_tls(
    State(state): State<HttpState>,
    actor: Actor,
    Json(input): Json<Certificate>,
) -> Result<StatusCode, ApiError> {
    state.app.require_admin(&actor.user).await?;
    if input.certificate.len() > 128 * 1024 || input.private_key.len() > 64 * 1024 {
        return Err(CoreError::Invalid("certificate size limit exceeded".into()).into());
    }
    let mut tx = state.app.pool.begin().await?;
    crate::management::lock_admin(&mut tx, &actor.user).await?;
    let (hostname, webmail): (String, String) =
        sqlx::query_as("SELECT hostname,webmail_hostname FROM settings WHERE singleton FOR UPDATE")
            .fetch_one(&mut *tx)
            .await?;
    state
        .tls
        .install_for_hosts(&input.certificate, &input.private_key, &hostname, &webmail)
        .await
        .map_err(crate::core::invalid)?;
    sqlx::query(
        "UPDATE settings SET tls_mode='manual',tls_status='ready',tls_error=NULL WHERE singleton",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn users(State(state): State<HttpState>, actor: Actor) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(state.app.directory(&actor.user).await?))
}
#[derive(Deserialize)]
struct NewUser {
    email: String,
    display_name: String,
    password: String,
    role: String,
    quota_bytes: i64,
}
async fn create_user(
    State(state): State<HttpState>,
    actor: Actor,
    Json(input): Json<NewUser>,
) -> Result<Json<User>, ApiError> {
    Ok(Json(
        state
            .app
            .create_user(
                &actor.user,
                &input.email,
                &input.display_name,
                input.password,
                &input.role,
                input.quota_bytes,
            )
            .await?,
    ))
}
async fn update_user(
    State(state): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<UserUpdate>,
) -> Result<StatusCode, ApiError> {
    state.app.update_user(&actor.user, id, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn domains(State(state): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!(state.app.domains(&actor.user).await?)))
}
#[derive(Deserialize)]
struct Name {
    name: String,
    deliver_to: Option<Uuid>,
}
async fn add_domain(
    State(state): State<HttpState>,
    actor: Actor,
    Json(input): Json<Name>,
) -> Result<StatusCode, ApiError> {
    state
        .app
        .add_domain_with_target(&actor.user, &input.name, input.deliver_to)
        .await?;
    Ok(StatusCode::CREATED)
}
async fn aliases(State(state): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!(state.app.aliases(&actor.user).await?)))
}
#[derive(Deserialize)]
struct Alias {
    address: String,
    #[serde(flatten)]
    options: crate::directory::AliasOptions,
}
async fn add_alias(
    State(state): State<HttpState>,
    actor: Actor,
    Json(input): Json<Alias>,
) -> Result<StatusCode, ApiError> {
    state
        .app
        .write_alias(&actor.user, &input.address, Some(input.options), true)
        .await?;
    Ok(StatusCode::CREATED)
}
async fn remove_alias(
    State(state): State<HttpState>,
    actor: Actor,
    Path(address): Path<String>,
) -> Result<StatusCode, ApiError> {
    state.app.remove_alias(&actor.user, &address).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct QueueView {
    domain: Option<String>,
    view: Option<String>,
    offset: Option<u32>,
}
async fn restore_queue(
    State(state): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state.app.restore_queue(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn queue(
    State(state): State<HttpState>,
    actor: Actor,
    axum::extract::Query(page): axum::extract::Query<QueueView>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(json!(
        state
            .app
            .queue_scoped(
                &actor.user,
                page.domain.as_deref().unwrap_or_default(),
                page.view.as_deref().unwrap_or("all"),
                page.offset.unwrap_or_default()
            )
            .await?
    )))
}
async fn retry_queue(
    State(state): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    state.app.retry_queue(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

use axum::extract::FromRequest;
