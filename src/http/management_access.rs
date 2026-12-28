use super::{Actor, ApiError, HttpState, Transport};
use crate::{
    core::CoreError,
    management_access::{Portal, SESSION_SECONDS, Update, WebmailStatus, WebmailUpdate},
};
use axum::{
    Extension, Json,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;

fn token(headers: &HeaderMap, portal: Portal) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|value| value.trim().split_once('='))
        .find_map(|(name, value)| (name == portal.cookie()).then_some(value))
}

fn cookie(portal: Portal, value: Option<&str>) -> HeaderValue {
    let name = portal.cookie();
    HeaderValue::from_str(&format!(
        "{name}={}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
        value.unwrap_or(""),
        if value.is_some() { SESSION_SECONDS } else { 0 },
    ))
    .expect("browser tokens contain only hex digits")
}

fn challenge(portal: Portal) -> Response {
    let (realm, message) = match portal {
        Portal::Management => (
            "Basic realm=\"solidMailer Management\", charset=\"UTF-8\"",
            "Management access requires its separate username and password.",
        ),
        Portal::Webmail => (
            "Basic realm=\"solidMailer Webmail\", charset=\"UTF-8\"",
            "Webmail requires the shared browser username and password before account sign-in.",
        ),
    };
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, realm)],
        message,
    )
        .into_response()
}

/// The only browser UI and data paths on the standalone origin. Native
/// discovery, DAV, setup and administration belong on the mail server.
fn mail_api(path: &str) -> bool {
    matches!(
        path,
        "/api/login"
            | "/api/logout"
            | "/api/me"
            | "/api/sender"
            | "/api/password"
            | "/api/credentials"
    ) || path.starts_with("/api/credentials/")
        || path.starts_with("/api/mail/")
}
fn mail_path(path: &str) -> bool {
    mail_api(path)
        || matches!(
            path,
            "/" | "/app.js"
                | "/app.css"
                | "/assets/mark.svg"
                | "/assets/admin.svg"
                | "/assets/icon192.png"
                | "/assets/icon512.png"
                | "/api/status"
                | "/api/branding"
                | "/manifest.webmanifest"
                | "/sw.js"
                | "/jmap"
                | "/jmap/"
                | "/jmap/events"
        )
        || path.starts_with("/jmap/upload/")
        || path.starts_with("/jmap/download/")
}

pub(crate) fn matches_host(headers: &HeaderMap, hostname: &str) -> bool {
    !hostname.is_empty()
        && headers
            .get(header::HOST)
            .and_then(|host| host.to_str().ok())
            .and_then(|host| host.parse::<axum::http::uri::Authority>().ok())
            .is_some_and(|host| {
                host.host()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(hostname)
            })
}

#[derive(Clone, Copy)]
pub(crate) struct WebmailOnly;

#[derive(Clone, Copy)]
pub struct ManagementListener;
pub fn hostname(headers: &HeaderMap) -> String {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<axum::http::uri::Authority>().ok())
        .map(|s| s.host().trim_end_matches('.').to_ascii_lowercase())
        .unwrap_or_default()
}

#[derive(sqlx::FromRow)]
struct Routes {
    configured: bool,
    admin_hostname: String,
    admin_on_https: bool,
    api_public: bool,
    panel_management: bool,
    panel_local_only: bool,
    panel_available: bool,
    panel_until: Option<chrono::DateTime<chrono::Utc>>,
    rescue: Option<chrono::DateTime<chrono::Utc>>,
    revision: uuid::Uuid,
    webmail_hostname: String,
    webmail_enabled: bool,
    alias: Option<bool>,
}

// Only the actual management listener can admit SSH-forwarded traffic.
// Never infer either the listener or the peer address from a forwarded header.
fn local_request(request: &Request, host: &str) -> bool {
    matches!(host, "127.0.0.1" | "[::1]" | "localhost")
        && request
            .extensions()
            .get::<Transport>()
            .is_some_and(|t| t.secure && t.peer.ip().to_canonical().is_loopback())
        && !request.headers().keys().any(|k| {
            matches!(k.as_str(), "forwarded" | "x-real-ip" | "cf-connecting-ip")
                || k.as_str().starts_with("x-forwarded-")
        })
}

pub(super) async fn browser_access(
    State(state): State<HttpState>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let api = path.starts_with("/api/");
    let automation = super::v1::matches_path(path);
    let admin_page = path.starts_with("/admin/");
    let admin_api = path == "/api/admin" || path.starts_with("/api/admin/");
    if request.headers().get_all(header::HOST).iter().count() > 1 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let host = hostname(request.headers());
    let management = request.extensions().get::<ManagementListener>().is_some();
    let routes:Routes=match sqlx::query_as(
        "SELECT configured,admin_hostname,admin_on_https,panel_management,panel_local_only,
         panel_enabled AND (panel_until IS NULL OR panel_until>clock_timestamp()) AS panel_available,
         panel_until,CASE WHEN panel_recovery_until>clock_timestamp() THEN panel_recovery_until END AS rescue,
         interface_revision AS revision,webmail_hostname,webmail_enabled,
         (SELECT public_https FROM api_access WHERE singleton) AS api_public,
         (SELECT w.domain IS NULL OR d.active FROM webmail_hosts w LEFT JOIN domains d ON d.name=w.domain WHERE w.hostname=$1) AS alias
         FROM settings WHERE singleton"
    ).bind(&host).fetch_one(&state.app.pool).await{Ok(v)=>v,Err(e)=>return ApiError::from(e).into_response()};
    let webmail = routes.webmail_hostname;
    let console = routes.admin_hostname;
    let is_console = !console.is_empty() && host == console;
    let standalone = matches_host(request.headers(), &webmail) || routes.alias == Some(true);
    let public_host = console.is_empty() || is_console;
    if routes.alias == Some(false) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if automation {
        if !routes.configured || standalone || (!management && (!routes.api_public || !public_host))
        {
            return StatusCode::NOT_FOUND.into_response();
        }
        return next.run(request).await;
    }
    let local = management && local_request(&request, &host);
    let normal = routes.panel_available
        && if management {
            routes.panel_management && (!routes.panel_local_only || local)
        } else {
            routes.admin_on_https && public_host
        };
    let rescue = local && routes.rescue.is_some();
    let panel = !routes.configured || normal || rescue;
    let mail = !routes.configured || routes.webmail_enabled;
    if !panel && (admin_page || admin_api || matches!(path, "/admin" | "/setup" | "/api/setup")) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if is_console && !management {
        if !panel {
            return StatusCode::NOT_FOUND.into_response();
        }
        if path == "/" {
            return Redirect::temporary("/admin/").into_response();
        }
        if mail_api(path) || path.starts_with("/jmap") || path.starts_with("/dav/") {
            return StatusCode::NOT_FOUND.into_response();
        }
    }
    if !mail
        && (standalone
            || path == "/"
            || mail_api(path)
            || path == "/api/branding"
            || (!panel
                && matches!(
                    path,
                    "/app.js"
                        | "/app.css"
                        | "/api/status"
                        | "/assets/mark.svg"
                        | "/assets/admin.svg"
                        | "/assets/icon192.png"
                        | "/assets/icon512.png"
                        | "/manifest.webmanifest"
                        | "/sw.js"
                )))
    {
        return StatusCode::NOT_FOUND.into_response();
    }
    let login = matches!(path, "/api/admin/login" | "/api/login");
    let gate = if standalone {
        if !mail_path(path) {
            return StatusCode::NOT_FOUND.into_response();
        }
        if !request
            .extensions()
            .get::<Transport>()
            .is_some_and(|transport| transport.secure)
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        Some((Portal::Webmail, path == "/"))
    } else {
        if !webmail.is_empty() {
            if path == "/"
                && matches!(
                    *request.method(),
                    axum::http::Method::GET | axum::http::Method::HEAD
                )
            {
                return Redirect::temporary(&state.app.config.webmail_url(&webmail))
                    .into_response();
            }
            if mail_api(path) {
                return StatusCode::NOT_FOUND.into_response();
            }
        }
        (admin_page || admin_api).then_some((Portal::Management, admin_page))
    };
    let mut issued = None;
    if let Some((portal, entry)) = gate {
        match authorize(
            &state,
            request.headers(),
            request.extensions().get::<Transport>().copied(),
            portal,
            entry,
            if standalone { &host } else { &webmail },
        )
        .await
        {
            Ok(Access::Allowed) => {}
            Ok(Access::Issued(value)) => issued = Some(cookie(portal, Some(&value))),
            Ok(Access::Challenge) => return challenge(portal),
            Ok(Access::Required) => {
                let (code, message) = match portal {
                    Portal::Management => (
                        "management_access_required",
                        "Open /admin/ and unlock management access before continuing.",
                    ),
                    Portal::Webmail => (
                        "webmail_access_required",
                        "Open webmail again to unlock browser access.",
                    ),
                };
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error":code,"message":message})),
                )
                    .into_response();
            }
            Err(error) => return error.into_response(),
        }
        // Browsers resend a root Basic credential to subpaths. It must never
        // be treated as mailbox credentials by JMAP, uploads or event streams.
        if entry
            || (standalone
                && request
                    .headers()
                    .get(header::AUTHORIZATION)
                    .is_some_and(|value| !value.as_bytes().starts_with(b"Bearer ")))
        {
            request.headers_mut().remove(header::AUTHORIZATION);
        }
    }
    if login {
        request
            .extensions_mut()
            .insert(crate::web_interfaces::Grant {
                revision: routes.revision,
                until: if normal {
                    routes.panel_until
                } else {
                    routes.rescue
                },
            });
    }
    if standalone || !panel {
        request.extensions_mut().insert(WebmailOnly);
    }
    let mut response = next.run(request).await;
    if (api || standalone) && response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"solidMailer\""),
        );
    }
    if let Some(value) = issued {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

enum Access {
    Allowed,
    Issued(String),
    Challenge,
    Required,
}

async fn authorize(
    state: &HttpState,
    headers: &HeaderMap,
    transport: Option<Transport>,
    portal: Portal,
    entry: bool,
    routed_hostname: &str,
) -> Result<Access, ApiError> {
    let policy = state
        .app
        .browser_policy_for_host(portal, routed_hostname)
        .await?;
    if !policy.enabled {
        return Ok(Access::Allowed);
    }
    let transport = transport.ok_or(CoreError::Forbidden)?;
    if !transport.secure {
        return Err(CoreError::Forbidden.into());
    }
    if let Some(token) = token(headers, portal)
        && state.app.browser_session(&policy, token).await?
    {
        return Ok(Access::Allowed);
    }
    if !entry {
        return Ok(Access::Required);
    }
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(Access::Challenge);
    };
    let credentials = value
        .to_str()
        .ok()
        .and_then(|value| value.strip_prefix("Basic "))
        .filter(|encoded| encoded.len() <= 4096)
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .and_then(|decoded| String::from_utf8(decoded).ok());
    if let Some((username, password)) = credentials
        .as_deref()
        .and_then(|value| value.split_once(':'))
    {
        return Ok(
            match state
                .app
                .unlock_browser(&policy, username, password.to_owned(), transport.peer.ip())
                .await?
            {
                Some(value) => Access::Issued(value),
                None => Access::Challenge,
            },
        );
    }
    if !state.app.auth_rate.allowed(transport.peer.ip()) {
        return Err(CoreError::RateLimited.into());
    }
    state.app.auth_rate.failed(transport.peer.ip());
    Ok(Access::Challenge)
}

pub(super) async fn status(
    State(state): State<HttpState>,
    actor: Actor,
) -> Result<Json<crate::management_access::Status>, ApiError> {
    state.app.require_admin(&actor.user).await?;
    Ok(Json(state.app.management_access().await?))
}

pub(super) async fn update(
    State(state): State<HttpState>,
    Extension(transport): Extension<Transport>,
    actor: Actor,
    Json(input): Json<Update>,
) -> Result<Response, ApiError> {
    if !transport.secure {
        return Err(CoreError::Forbidden.into());
    }
    state.app.require_admin(&actor.user).await?;
    let change = state
        .app
        .set_management_access(Some(&actor.user), input)
        .await?;
    let mut response = Json(change.status).into_response();
    response.headers_mut().append(
        header::SET_COOKIE,
        cookie(Portal::Management, change.session.as_deref()),
    );
    Ok(response)
}

pub(super) async fn webmail_status(
    State(state): State<HttpState>,
    actor: Actor,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.app.require_admin(&actor.user).await?;
    let status = state.app.webmail_access().await?;
    let url = if status.hostname.is_empty() {
        state
            .app
            .config
            .webmail_url(&state.app.settings().await?.hostname)
    } else {
        state.app.config.webmail_url(&status.hostname)
    };
    Ok(Json(
        json!({"hostname":status.hostname,"url":url,"webmail_enabled":state.app.settings().await?.webmail_enabled,"enabled":status.enabled,"username":status.username}),
    ))
}
pub(super) async fn update_webmail(
    State(state): State<HttpState>,
    Extension(transport): Extension<Transport>,
    actor: Actor,
    Json(input): Json<WebmailUpdate>,
) -> Result<Json<WebmailStatus>, ApiError> {
    if !transport.secure {
        return Err(CoreError::Forbidden.into());
    }
    state.app.require_admin(&actor.user).await?;
    Ok(Json(
        state
            .app
            .set_webmail_access(Some(&actor.user), input)
            .await?,
    ))
}

pub(super) async fn interfaces(
    State(state): State<HttpState>,
    actor: Actor,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.app.require_admin(&actor.user).await?;
    let mut result = state.app.web_interfaces().await?;
    result["two_factor"] = state.app.console_profile(&actor.user).await?["two_factor"].clone();
    Ok(Json(result))
}

pub(super) async fn change_interfaces(
    State(state): State<HttpState>,
    Extension(t): Extension<Transport>,
    actor: Actor,
    Json(input): Json<crate::web_interfaces::Update>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !t.secure {
        return Err(CoreError::Forbidden.into());
    }
    let signed_out = state
        .app
        .change_interfaces(
            &actor.user,
            actor.session.as_deref().ok_or(CoreError::Unauthorized)?,
            t.peer.ip(),
            input,
        )
        .await?;
    Ok(Json(json!({"signed_out":signed_out})))
}
