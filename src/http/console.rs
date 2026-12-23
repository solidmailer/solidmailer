use super::*;
use crate::console::{NewAdmin, UpdateProfile};
use axum::Extension;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/api/admin/login", post(login))
        .route("/api/admin/logout", post(logout))
        .route("/api/admin/me", get(profile).put(update))
        .route("/api/admin/recovery", post(recovery))
        .route("/api/admin/recovery/verify", post(verify))
        .route("/api/admin/factor", post(start).put(finish).delete(disable))
        .route("/api/admin/administrators", get(list).post(add))
        .route("/api/admin/administrators/{id}", put(active))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

pub(super) async fn actor(
    state: &HttpState,
    headers: &HeaderMap,
    me: bool,
) -> Result<Actor, ApiError> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok());
    let bearer = auth.and_then(|v| v.strip_prefix("Bearer "));
    let token = bearer.or_else(|| {
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .find_map(|v| v.trim().strip_prefix("solidmailer_admin="))
    });
    if let Some(token) = token
        && let Some(user) = state.app.console_session(token).await?
    {
        return Ok(Actor {
            user,
            session: Some(token.to_string()),
            app_password: false,
            principal: None,
        });
    }
    if !me && (auth.is_some() || (token.is_none() && cookie_token(headers).is_some())) {
        return Err(CoreError::Forbidden.into());
    }
    Err(CoreError::Unauthorized.into())
}

pub(super) async fn signed_in(
    state: &HttpState,
    user: User,
    token: String,
) -> Result<Response, ApiError> {
    let mut response = Json(state.app.console_profile(&user).await?).into_response();
    response.headers_mut().insert(header::SET_COOKIE,HeaderValue::from_str(&format!("solidmailer_admin={token}; Path=/api/admin; Max-Age=43200; HttpOnly; Secure; SameSite=Strict"))?);
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
    #[serde(default)]
    code: String,
}

fn secure(transport: Transport, state: &HttpState) -> Result<(), ApiError> {
    if transport.secure
        || (state.app.config.allow_insecure_auth_on_loopback && transport.peer.ip().is_loopback())
    {
        Ok(())
    } else {
        Err(CoreError::Forbidden.into())
    }
}
async fn login(
    State(state): State<HttpState>,
    Extension(t): Extension<Transport>,
    Extension(grant): Extension<crate::web_interfaces::Grant>,
    Json(data): Json<Login>,
) -> Result<Response, ApiError> {
    secure(t, &state)?;
    match state
        .app
        .routed_login(
            &data.username,
            data.password,
            &data.code,
            t.peer.ip(),
            Some(grant),
        )
        .await?
    {
        Some((user, token)) => signed_in(&state, user, token).await,
        None => Ok(Json(json!({"second_factor":true})).into_response()),
    }
}
async fn logout(State(state): State<HttpState>, actor: Actor) -> Result<Response, ApiError> {
    sqlx::query("DELETE FROM console_sessions WHERE token_hash=$1")
        .bind(crate::auth::digest(
            &actor.session.ok_or(CoreError::Unauthorized)?,
        ))
        .execute(&state.app.pool)
        .await?;
    Ok(signed_out())
}
fn signed_out() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_static(
            "solidmailer_admin=; Path=/api/admin; Max-Age=0; HttpOnly; Secure; SameSite=Strict",
        ),
    );
    response
}
pub(super) async fn profile(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.console_profile(&actor.user).await?))
}
async fn update(
    State(s): State<HttpState>,
    actor: Actor,
    Extension(t): Extension<Transport>,
    Json(input): Json<UpdateProfile>,
) -> Result<Response, ApiError> {
    let password_changed = !input.password.is_empty();
    s.app
        .update_admin_profile(
            &actor.user,
            actor.session.as_deref().ok_or(CoreError::Unauthorized)?,
            input,
            t.peer.ip(),
        )
        .await?;
    Ok(if password_changed {
        signed_out()
    } else {
        StatusCode::NO_CONTENT.into_response()
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reset {
    username: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    password: String,
}
async fn recovery(
    State(s): State<HttpState>,
    Extension(t): Extension<Transport>,
    Json(input): Json<Reset>,
) -> Result<StatusCode, ApiError> {
    secure(t, &s)?;
    if input.code.is_empty() && input.password.is_empty() {
        if !s.app.auth_rate.allowed(t.peer.ip()) {
            return Err(CoreError::RateLimited.into());
        }
        s.app.auth_rate.failed(t.peer.ip());
        // Return the same response before doing any account lookup. Bound
        // detached work even if many different peers make requests.
        tokio::spawn(async move {
            let Ok(_permit) = s.app.auth_slots.try_acquire() else {
                return;
            };
            if let Err(error) = s.app.request_reset(&input.username).await
                && !matches!(
                    crate::core::classify_error(&error),
                    Some(CoreError::RateLimited)
                )
            {
                tracing::warn!("Administrator recovery message could not be queued");
            }
        });
    } else {
        s.app
            .reset_console_password(&input.username, &input.code, input.password, t.peer.ip())
            .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Factor {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}
async fn verify(
    State(s): State<HttpState>,
    actor: Actor,
    Extension(t): Extension<Transport>,
    Json(input): Json<Factor>,
) -> Result<StatusCode, ApiError> {
    s.app
        .verify_recovery(&actor.user, &input.code, t.peer.ip())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn start(
    State(s): State<HttpState>,
    actor: Actor,
    Extension(t): Extension<Transport>,
    Json(input): Json<Factor>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app
            .start_factor(
                &actor.user,
                actor.session.as_deref().ok_or(CoreError::Unauthorized)?,
                input.password,
                t.peer.ip(),
            )
            .await?,
    ))
}
async fn finish(
    State(s): State<HttpState>,
    actor: Actor,
    Extension(t): Extension<Transport>,
    Json(input): Json<Factor>,
) -> Result<StatusCode, ApiError> {
    s.app
        .finish_factor(
            &actor.user,
            actor.session.as_deref().ok_or(CoreError::Unauthorized)?,
            &input.code,
            t.peer.ip(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn disable(
    State(s): State<HttpState>,
    actor: Actor,
    Extension(t): Extension<Transport>,
    Json(input): Json<Factor>,
) -> Result<StatusCode, ApiError> {
    s.app
        .disable_factor(
            &actor.user,
            actor.session.as_deref().ok_or(CoreError::Unauthorized)?,
            input.password,
            &input.code,
            t.peer.ip(),
        )
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn list(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.administrators(&actor.user).await?))
}
async fn add(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<NewAdmin>,
) -> Result<StatusCode, ApiError> {
    s.app.add_admin(&actor.user, input).await?;
    Ok(StatusCode::CREATED)
}
#[derive(Deserialize)]
struct Change {
    active: bool,
}
async fn active(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
    Json(input): Json<Change>,
) -> Result<StatusCode, ApiError> {
    s.app
        .set_admin_active(&actor.user, id, input.active)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(super) async fn test(State(s): State<HttpState>, actor: Actor) -> Result<StatusCode, ApiError> {
    s.app.test_alert(&actor.user).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
pub(super) struct Confirmation {
    confirm: String,
}
pub(super) async fn remove_domain(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
    Json(input): Json<Confirmation>,
) -> Result<StatusCode, ApiError> {
    s.app
        .remove_domain(&actor.user, &domain, &input.confirm)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
