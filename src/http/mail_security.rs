use super::*;
use axum::http::header;

pub(super) fn routes() -> Router<HttpState> {
    Router::new()
        .route("/api/mail/client-access", get(client_access))
        .route("/api/mail/devices", get(devices))
        .route("/api/mail/devices/{device}", delete(revoke))
        .route("/api/mail/factor/{action}", post(factor))
        .route("/api/mail/accounts", get(accounts))
        .route("/api/mail/inboxes", get(inboxes))
        .route("/api/mail/signout", post(signout))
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
pub(super) fn saved(headers: &HeaderMap) -> Vec<(Uuid, String)> {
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
// The primary cookie is the default for new tabs. A tab may select a
// different, independently authenticated session without rotating any cookies.
pub(super) async fn profiles(
    s: &HttpState,
    headers: &HeaderMap,
) -> Result<Vec<(User, String)>, ApiError> {
    let mut list = Vec::new();
    if let Some(token) = cookie_token(headers)
        && let Some(u) = s.app.session(&token).await?
    {
        list.push((u, token));
    }
    for (id, token) in saved(headers) {
        if list.len() < 8
            && !list.iter().any(|(u, _)| u.id == id)
            && let Some(u) = s.app.session(&token).await?
            && id == u.id
        {
            list.push((u, token));
        }
    }
    Ok(list)
}
async fn browser_profiles(
    s: &HttpState,
    actor: &Actor,
    headers: &HeaderMap,
) -> Result<Vec<(User, String)>, ApiError> {
    let token = session(actor)?;
    let list = profiles(s, headers).await?;
    if !list
        .iter()
        .any(|(u, t)| u.id == actor.user.id && t == token)
    {
        return Err(CoreError::Forbidden.into());
    }
    Ok(list)
}
async fn accounts(
    State(s): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(Value::Array(
        browser_profiles(&s, &actor, &headers)
            .await?
            .into_iter()
            .filter(|(u, _)| u.id != actor.user.id)
            .map(|(u, _)| json!({"id":u.id,"email":u.email,"name":u.display_name}))
            .collect(),
    )))
}
async fn inboxes(
    State(s): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
) -> Result<Json<Vec<Value>>, ApiError> {
    let ids = browser_profiles(&s, &actor, &headers)
        .await?
        .into_iter()
        .map(|(u, _)| u.id)
        .collect::<Vec<_>>();
    // Prefer direct access, then a grant belonging to this tab. The JMAP
    // request rechecks the grant, including when a result has gone stale.
    Ok(Json(sqlx::query_scalar("WITH choices AS (
      SELECT id AS owner,id AS principal,NULL::text AS rights FROM users WHERE id=ANY($1)
      UNION ALL SELECT t.owner_id,t.member_id,t.rights FROM team_members t JOIN teams g USING(owner_id)
      WHERE t.member_id=ANY($1) AND strpos(t.rights,'r')>0),
      selected AS (SELECT DISTINCT ON(owner) * FROM choices ORDER BY owner,(principal=owner) DESC,(principal=$2) DESC,principal)
      SELECT jsonb_build_object('owner',s.owner,'principal',s.principal,'rights',s.rights,'email',u.email,'inbox',m.id,
      'unread',(SELECT count(*) FROM mailbox_messages mm WHERE mm.mailbox_id=m.id AND NOT mm.flags && $3::text[]))
      FROM selected s JOIN users u ON u.id=s.owner JOIN domains d ON d.name=u.domain JOIN mailboxes m ON m.owner_id=u.id AND m.role='inbox'
      WHERE u.active AND d.active ORDER BY (s.owner=$2) DESC, s.rights IS NOT NULL,u.email")
      .bind(ids).bind(actor.user.id).bind(vec!["\\Seen","\\Draft"]).fetch_all(&s.app.pool).await?))
}
async fn switch(
    State(s): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Response, ApiError> {
    let (u, _) = browser_profiles(&s, &actor, &headers)
        .await?
        .into_iter()
        .find(|(u, _)| u.id == id)
        .ok_or(CoreError::Forbidden)?;
    Ok(Json(json!({"user":s.app.profile(&u).await?})).into_response())
}
async fn signout(
    State(s): State<HttpState>,
    actor: Actor,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let token = session(&actor)?;
    let next = browser_profiles(&s, &actor, &headers)
        .await?
        .into_iter()
        .find(|(u, _)| u.id != actor.user.id);
    let mut response =
        Json(json!({"user":match &next{Some((u,_))=>s.app.profile(u).await?,None=>Value::Null}}))
            .into_response();
    s.app.logout(token).await?;
    set(&mut response, Some(actor.user.id), "")?;
    if cookie_token(&headers).as_deref() == Some(token) {
        if let Some((u, other)) = next {
            set(&mut response, None, &other)?;
            set(&mut response, Some(u.id), "")?;
        } else {
            set(&mut response, None, "")?;
        }
    }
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
    let existing = profiles(state, headers).await?;
    if input.add {
        if existing.is_empty() {
            return Err(CoreError::Unauthorized.into());
        }
        if existing.len() >= 8 {
            return Err(
                CoreError::Invalid("Use up to eight accounts in this browser".into()).into(),
            );
        }
    }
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
    for (id, _) in saved(headers) {
        if !input.add || id == user.id || !existing.iter().any(|(u, _)| u.id == id) {
            set(&mut response, Some(id), "")?;
        }
    }
    for (u, old) in existing {
        if input.add && u.id != user.id {
            if cookie_token(headers).as_ref() == Some(&old) {
                set(&mut response, Some(u.id), &old)?;
            }
        } else {
            state.app.logout(&old).await?;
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
    if let Some(token) = cookie_token(&headers) {
        s.app.logout(&token).await?;
    }
    set(&mut response, None, "")?;
    for (id, old) in saved(&headers) {
        s.app.logout(&old).await?;
        set(&mut response, Some(id), "")?;
    }
    Ok(response)
}
