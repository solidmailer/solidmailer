use super::{Actor, ApiError, HttpState};
use crate::{dns, integrations, logging};
use axum::{
    Json,
    extract::{MatchedPath, Path, Query, Request, State},
    http::StatusCode,
    middleware::Next,
    response::Response,
};
use serde::Deserialize;
use serde_json::{Value, json};

pub(super) async fn dns_identity(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<dns::Identity>, ApiError> {
    s.app.require_admin(&actor.user).await?;
    Ok(Json(s.app.dns_identity().await?))
}
pub(super) async fn set_dns_identity(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<dns::Identity>,
) -> Result<Json<dns::Identity>, ApiError> {
    Ok(Json(s.app.set_dns_identity(&actor.user, input).await?))
}
pub(super) async fn check_dns(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
) -> Result<Json<dns::Report>, ApiError> {
    Ok(Json(s.app.check_dns(&actor.user, &domain).await?))
}
pub(super) async fn cloudflare(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<integrations::Status>, ApiError> {
    Ok(Json(s.app.cloudflare_status(&actor.user).await?))
}
pub(super) async fn connect_cloudflare(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<integrations::Connect>,
) -> Result<Json<integrations::Status>, ApiError> {
    Ok(Json(s.app.connect_cloudflare(&actor.user, input).await?))
}
pub(super) async fn disconnect_cloudflare(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<StatusCode, ApiError> {
    s.app.disconnect_cloudflare(&actor.user).await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn cloudflare_plan(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
) -> Result<Json<integrations::Plan>, ApiError> {
    Ok(Json(s.app.cloudflare_plan(&actor.user, &domain).await?))
}
pub(super) async fn apply_cloudflare(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
    Json(input): Json<integrations::Apply>,
) -> Result<Json<integrations::Applied>, ApiError> {
    Ok(Json(
        s.app.apply_cloudflare(&actor.user, &domain, input).await?,
    ))
}
#[derive(Deserialize)]
pub(super) struct LogQuery {
    domain: Option<String>,
    category: Option<String>,
    before: Option<i64>,
}
pub(super) async fn logs(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<LogQuery>,
) -> Result<Json<Vec<logging::Entry>>, ApiError> {
    Ok(Json(
        s.app
            .logs_scoped(
                &actor.user,
                input.category.as_deref(),
                input.before,
                input.domain.as_deref().unwrap_or_default(),
            )
            .await?,
    ))
}
pub(super) async fn log_settings(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<logging::Settings>, ApiError> {
    Ok(Json(s.app.log_settings(&actor.user).await?))
}
pub(super) async fn set_log_settings(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<logging::Settings>,
) -> Result<Json<logging::Settings>, ApiError> {
    Ok(Json(s.app.set_log_settings(&actor.user, input).await?))
}

pub(super) async fn record_request(
    State(s): State<HttpState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request
        .extensions()
        .get::<MatchedPath>()
        .map(|v| v.as_str())
        .unwrap_or("unmatched")
        .to_owned();
    let method = request.method().to_string();
    let authentication = matches!(
        request.uri().path(),
        "/api/login"
            | "/api/logout"
            | "/api/setup"
            | "/api/admin/login"
            | "/api/admin/logout"
            | "/api/admin/factor"
            | "/api/admin/recovery"
    );
    let skip = request.uri().path().starts_with("/api/admin/logs")
        || request.uri().path().starts_with("/api/v1/admin/logs")
        || request.uri().path() == "/healthz"
        || matches!(
            request.uri().path(),
            "/app.js" | "/app.css" | "/assets/mark.svg"
        );
    let response = next.run(request).await;
    if !skip {
        let status = response.status().as_u16();
        let mut fields = json!({"method":method,"path":path,"status":status});
        if let Some(id) = response.extensions().get::<super::v1::KeyId>() {
            fields["api_key_id"] = json!(id.0);
        }
        s.app.logging.record(
            if authentication {
                "authentication"
            } else {
                "http"
            },
            if status >= 500 {
                40
            } else if status >= 400 {
                30
            } else {
                20
            },
            "HTTP request completed",
            fields,
        );
    }
    response
}
pub(super) async fn protocols(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<Value>, ApiError> {
    s.app.require_admin(&actor.user).await?;
    let settings = s.app.settings().await?;
    let hostname = &settings.hostname;
    let c = &s.app.config;
    let mut protocols = Vec::new();
    for (name, address, security, purpose) in [
        (
            "SMTP reception",
            c.smtp_bind,
            "STARTTLS",
            "Incoming mail from other mail servers; authenticated clients should use submission.",
        ),
        (
            "SMTP submission",
            c.submission_bind,
            "STARTTLS required",
            "Send mail from an email client.",
        ),
        (
            "SMTP submission (TLS)",
            c.smtps_bind,
            "Implicit TLS",
            "Recommended secure outgoing mail setting.",
        ),
        (
            "IMAP",
            c.imap_bind,
            "STARTTLS required",
            "Read and synchronize mailboxes.",
        ),
        (
            "IMAP (TLS)",
            c.imaps_bind,
            "Implicit TLS",
            "Recommended secure incoming mail setting.",
        ),
        (
            "POP3",
            c.pop3_bind,
            "STLS required",
            "Download messages with a POP3 client.",
        ),
        (
            "POP3 (TLS)",
            c.pop3s_bind,
            "Implicit TLS",
            "Secure POP3 access.",
        ),
    ] {
        protocols.push(json!({"name":name,"enabled":address.is_some(),"port":address.map(|a|a.port()),"bind":address.map(|a|a.to_string()),"security":security,"purpose":purpose}));
    }
    let mut https = Vec::new();
    for address in [c.https_bind, c.management_https_bind]
        .into_iter()
        .flatten()
    {
        if !https.contains(&address.port()) {
            https.push(address.port());
        }
    }
    for (name, path, purpose) in [
        (
            "JMAP",
            "/.well-known/jmap",
            "Modern mail clients and webmail.",
        ),
        (
            "CalDAV",
            "/.well-known/caldav",
            "Calendar discovery; add this server to a CalDAV client.",
        ),
        (
            "CardDAV",
            "/.well-known/carddav",
            "Contact discovery; add this server to a CardDAV client.",
        ),
        (
            "WebDAV",
            "/dav/",
            "Files and collaboration collections; authenticate with your full email address.",
        ),
    ] {
        protocols.push(json!({"name":name,"enabled":!https.is_empty(),"ports":https,"path":path,"security":"HTTPS","purpose":purpose}));
    }
    let webmail = s
        .app
        .config
        .webmail_url(if settings.webmail_hostname.is_empty() {
            &settings.hostname
        } else {
            &settings.webmail_hostname
        });
    Ok(Json(
        json!({"hostname":hostname,"protocols":protocols,"webmail":webmail,"username":"Your full email address","password":"Create an app password in webmail account settings.","exchange_enabled":cfg!(feature="exchange")}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientQuery {
    mailbox: Option<uuid::Uuid>,
}
pub(super) async fn client_access(
    State(s): State<HttpState>,
    actor: Actor,
    Query(q): Query<ClientQuery>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.client_access(&actor.user, q.mailbox).await?))
}
pub(super) async fn set_access(
    State(s): State<HttpState>,
    actor: Actor,
    Query(q): Query<ClientQuery>,
    Json(p): Json<crate::client_access::Policy>,
) -> Result<StatusCode, ApiError> {
    s.app.set_client_access(&actor.user, q.mailbox, p).await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn revoke_clients(
    State(s): State<HttpState>,
    actor: Actor,
    Path((id, target)): Path<(uuid::Uuid, String)>,
) -> Result<StatusCode, ApiError> {
    let credential = if target == "all" {
        None
    } else {
        Some(uuid::Uuid::parse_str(&target).map_err(|_| crate::core::CoreError::NotFound)?)
    };
    s.app
        .revoke_client_credentials(&actor.user, id, credential)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
