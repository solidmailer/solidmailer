use super::*;
use axum::http::header;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/api/mail/client-access", get(client_access))
        .route("/api/mail/devices", get(devices))
        .route("/api/mail/devices/{device}", delete(revoke))
        .route("/api/mail/factor/{action}", post(factor))
        .route("/api/mail/accounts", get(accounts))
        .route("/api/mail/accounts/{id}", post(switch))
        .layer(DefaultBodyLimit::max(16 * 1024))
}
fn session(actor: &Actor) -> Result<&str, CoreError> {
    actor.session.as_deref().ok_or(CoreError::Unauthorized)
}
async fn client_access(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    session(&actor)?;
    Ok(Json(json!(s.app.effective_policy(actor.user.id).await?)))
}
async fn devices(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.devices(&actor.user, session(&actor)?).await?))
}
async fn revoke(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    session(&actor)?;
    s.app.revoke_device(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct Factor {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: String,
}
async fn factor(
    State(s): State<HttpState>,
    actor: Actor,
    Path(action): Path<String>,
    axum::Extension(t): axum::Extension<Transport>,
    Json(input): Json<Factor>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(
        s.app
            .mail_factor(
                &actor.user,
                session(&actor)?,
                &action,
                &input.password,
                &input.code,
                t.peer.ip(),
            )
            .await?,
    ))
}
const PREFIX: &str = "__Host-solidmailer-profile-";
fn saved(headers: &HeaderMap) -> Vec<(Uuid, String)> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| {
            let (id, secret) = c.trim().strip_prefix(PREFIX)?.split_once('=')?;
            if secret.len() != 64 || !secret.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            Some((Uuid::parse_str(id).ok()?, secret.to_owned()))
        })
        .take(8)
        .collect()
}
fn set(response: &mut Response, id: Option<Uuid>, token: &str) -> Result<(), ApiError> {
    let name = id
        .map(|id| format!("{PREFIX}{id}"))
        .unwrap_or_else(|| "solidmailer_session".into());
    let age = if token.is_empty() { 0 } else { 43200 };
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!(
            "{name}={token}; Path=/; Max-Age={age}; Secure; HttpOnly; SameSite=Strict"
        ))?,
    );
    Ok(())
}
async fn accounts(
    State(s): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    session(&actor)?;
    let mut list = Vec::new();
    for (id, token) in saved(&headers) {
        if id != actor.user.id
            && let Some(u) = s.app.session(&token).await?
            && id == u.id
        {
            list.push(json!({"id":id,"email":u.email,"name":u.display_name}));
        }
    }
    Ok(Json(json!(list)))
}
async fn switch(
    State(s): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let previous = session(&actor)?;
    let token = saved(&headers)
        .into_iter()
        .find(|(owner, _)| *owner == id)
        .ok_or(CoreError::Unauthorized)?
        .1;
    let user = s
        .app
        .session(&token)
        .await?
        .filter(|u| u.id == id)
        .ok_or(CoreError::Unauthorized)?;
    let mut response = Json(json!({"user":s.app.profile(&user).await?})).into_response();
    set(&mut response, None, &token)?;
    set(&mut response, Some(id), "")?;
    set(&mut response, Some(actor.user.id), previous)?;
    Ok(response)
}
pub(super) async fn login(
    state: &HttpState,
    headers: &HeaderMap,
    input: Login,
    peer: std::net::IpAddr,
    revision: Uuid,
) -> Result<Response, ApiError> {
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("Webmail");
    let previous = if input.add {
        let token = cookie_token(headers).ok_or(CoreError::Unauthorized)?;
        let prior = state
            .app
            .session(&token)
            .await?
            .ok_or(CoreError::Unauthorized)?;
        if saved(headers).len() >= 7 {
            return Err(
                CoreError::Invalid("Use up to eight accounts in this browser".into()).into(),
            );
        }
        Some((prior.id, token))
    } else {
        None
    };
    let Some((user, token)) = state
        .app
        .web_login(
            &input.email,
            &input.password,
            &input.code,
            peer,
            agent,
            revision,
        )
        .await?
    else {
        return Ok(Json(json!({"challenge":"totp"})).into_response());
    };
    let mut response = Json(json!({"user":state.app.profile(&user).await?})).into_response();
    set(&mut response, None, &token)?;
    if let Some((id, old)) = previous
        && id != user.id
    {
        set(&mut response, Some(id), &old)?;
    }
    for (id, old) in saved(headers) {
        if !input.add || id == user.id {
            state.app.logout(&old).await?;
            set(&mut response, Some(id), "")?;
        }
    }
    Ok(response)
}
pub(super) async fn logout(
    State(s): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(token) = actor.session {
        s.app.logout(&token).await?;
    }
    let mut response = StatusCode::NO_CONTENT.into_response();
    set(&mut response, None, "")?;
    for (id, old) in saved(&headers) {
        s.app.logout(&old).await?;
        set(&mut response, Some(id), "")?;
    }
    Ok(response)
}
