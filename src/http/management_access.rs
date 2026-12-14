use super::{Actor, ApiError, HttpState, Transport};
use crate::{
    core::CoreError,
    management_access::{COOKIE_NAME, SESSION_SECONDS, Update},
};
use axum::{
    Extension, Json,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;

fn token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|value| value.trim().split_once('='))
        .find_map(|(name, value)| (name == COOKIE_NAME).then_some(value))
}

fn cookie(value: Option<&str>) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Strict",
        value.unwrap_or(""),
        if value.is_some() { SESSION_SECONDS } else { 0 },
    ))
    .expect("management tokens contain only hex digits")
}

fn challenge() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"solidMailer Management\", charset=\"UTF-8\"",
        )],
        "Management access requires its separate username and password.",
    )
        .into_response()
}

pub(super) async fn browser_access(
    State(state): State<HttpState>,
    mut request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    let api = path.starts_with("/api/");
    let portal = path.starts_with("/admin/");
    let protected_api = path == "/api/admin" || path.starts_with("/api/admin/");
    let mut issued = None;
    if portal || protected_api {
        match authorize(
            &state,
            request.headers(),
            request.extensions().get::<Transport>().copied(),
            portal,
        )
        .await
        {
            Ok(Access::Allowed) => {}
            Ok(Access::Issued(value)) => issued = Some(value),
            Ok(Access::Challenge) => return challenge(),
            Ok(Access::Required) => {
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "management_access_required",
                        "message": "Open /admin/ and unlock management access before continuing.",
                    })),
                )
                    .into_response();
            }
            Err(error) => return error.into_response(),
        }
        // The portal's Basic credentials belong to the outer gate. API calls
        // retain their independent account Authorization header.
        if portal {
            request.headers_mut().remove(header::AUTHORIZATION);
        }
    }
    let mut response = next.run(request).await;
    if api && response.status() == StatusCode::UNAUTHORIZED {
        // Browser APIs also support Bearer sessions. A Basic challenge here
        // opens a browser dialog before the application's login can appear.
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"solidMailer\""),
        );
    }
    if let Some(value) = issued {
        response
            .headers_mut()
            .append(header::SET_COOKIE, cookie(Some(&value)));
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
    portal: bool,
) -> Result<Access, ApiError> {
    let policy = state.app.management_access_policy().await?;
    if !policy.enabled {
        return Ok(Access::Allowed);
    }
    let transport = transport.ok_or(CoreError::Forbidden)?;
    if !transport.secure {
        return Err(CoreError::Forbidden.into());
    }
    if let Some(token) = token(headers)
        && state.app.management_session(token).await?
    {
        return Ok(Access::Allowed);
    }
    if !portal {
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
                .unlock_management(&policy, username, password.to_owned(), transport.peer.ip())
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
    response
        .headers_mut()
        .append(header::SET_COOKIE, cookie(change.session.as_deref()));
    Ok(response)
}
