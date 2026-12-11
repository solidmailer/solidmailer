use super::ntlm;
use crate::{
    config,
    core::{App, CoreError},
    db,
    http::{self, HttpState, Transport},
    model::User,
};
use axum::{
    body::{Body, Bytes, HttpBody},
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use futures::StreamExt;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use uuid::Uuid;

// Keep Hyper's original request body alive when an extractor returns an NTLM
// challenge before the handler reads the body. Dropping an unread Incoming body
// can close HTTP/1, losing the connection-scoped authentication challenge.
struct SharedBody(Arc<std::sync::Mutex<Body>>);
impl HttpBody for SharedBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut *self.0.lock().expect("request body lock poisoned")).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.0
            .lock()
            .expect("request body lock poisoned")
            .is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.0
            .lock()
            .expect("request body lock poisoned")
            .size_hint()
    }
}

pub(super) async fn preserve_connection(
    State(state): State<HttpState>,
    request: Request,
    next: Next,
) -> Response {
    let limit = if request
        .uri()
        .path()
        .to_ascii_lowercase()
        .starts_with("/autodiscover/")
    {
        64 * 1024
    } else {
        state.app.config.max_message_bytes.saturating_mul(4) / 3 + 1024 * 1024
    };
    let (parts, body) = request.into_parts();
    let retained = Arc::new(std::sync::Mutex::new(body));
    let request = Request::from_parts(parts, Body::new(SharedBody(retained.clone())));
    let mut response = next.run(request).await;
    if response.status() == StatusCode::UNAUTHORIZED {
        let drained = tokio::time::timeout(Duration::from_secs(10), async {
            let mut stream = Body::new(SharedBody(retained)).into_data_stream();
            let mut remaining = limit;
            while let Some(frame) = stream.next().await {
                let bytes = frame.map_err(|_| ())?;
                remaining = remaining.checked_sub(bytes.len()).ok_or(())?;
            }
            Ok::<_, ()>(())
        })
        .await;
        if !matches!(drained, Ok(Ok(()))) {
            response
                .headers_mut()
                .insert(header::CONNECTION, HeaderValue::from_static("close"));
        }
    }
    response
}

#[derive(Default)]
pub(crate) struct Connection(Mutex<Option<Stage>>);
enum Stage {
    Challenge(ntlm::Challenge),
    Authenticated {
        owner: Uuid,
        credential: Uuid,
        until: Instant,
    },
}
pub(super) struct Actor {
    pub user: User,
    pub credential: Option<Uuid>,
}
fn challenge(token: Option<&[u8]>) -> Response {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    if let Some(token) = token {
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_str(&format!("NTLM {}", STANDARD.encode(token)))
                .expect("base64 is a valid header"),
        );
    } else {
        response
            .headers_mut()
            .append(header::WWW_AUTHENTICATE, HeaderValue::from_static("NTLM"));
        response.headers_mut().append(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"solidMailer Exchange\", charset=\"UTF-8\""),
        );
    }
    response
}
impl FromRequestParts<HttpState> for Actor {
    type Rejection = Response;
    async fn from_request_parts(parts: &mut Parts, state: &HttpState) -> Result<Self, Response> {
        let transport = parts
            .extensions
            .get::<Transport>()
            .copied()
            .ok_or_else(|| StatusCode::FORBIDDEN.into_response())?;
        if !transport.secure {
            return Err(StatusCode::FORBIDDEN.into_response());
        }
        let connection = parts
            .extensions
            .get::<Arc<Connection>>()
            .cloned()
            .ok_or_else(|| challenge(None))?;
        if !state.app.auth_rate.allowed(transport.peer.ip()) {
            return Err(StatusCode::TOO_MANY_REQUESTS.into_response());
        }
        let header = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let mut stage = connection.0.lock().await;
        if header.is_none() {
            if let Some(Stage::Authenticated {
                owner,
                credential,
                until,
            }) = &*stage
            {
                if *until > Instant::now() {
                    match live(&state.app, *owner, *credential).await {
                        Ok(Some(user)) => {
                            return Ok(Self {
                                user,
                                credential: Some(*credential),
                            });
                        }
                        Err(error) => return Err(http::ApiError(error).into_response()),
                        _ => {}
                    }
                }
            }
            *stage = None;
            return Err(challenge(None));
        }
        let previous = stage.take();
        let Some((scheme, value)) = header.and_then(|value| value.split_once(' ')) else {
            return Err(challenge(None));
        };
        if scheme.eq_ignore_ascii_case("Basic") {
            let mut headers = HeaderMap::new();
            let Ok(header_value) = HeaderValue::from_str(&format!("Basic {value}")) else {
                return Err(challenge(None));
            };
            headers.insert(header::AUTHORIZATION, header_value);
            return match http::authenticate(state, &headers, transport.peer.ip()).await {
                Ok(actor) => Ok(Self {
                    user: actor.user,
                    credential: if actor.app_password {
                        STANDARD
                            .decode(value)
                            .ok()
                            .and_then(|bytes| String::from_utf8(bytes).ok())
                            .and_then(|value| {
                                value
                                    .split_once(':')
                                    .and_then(|(_, password)| password.strip_prefix("smapp_"))
                                    .and_then(|password| password.split_once('_'))
                                    .and_then(|(id, _)| Uuid::parse_str(id).ok())
                            })
                    } else {
                        None
                    },
                }),
                Err(error)
                    if matches!(
                        error.0.downcast_ref::<CoreError>(),
                        Some(CoreError::Unauthorized)
                    ) =>
                {
                    Err(challenge(None))
                }
                Err(error) => Err(error.into_response()),
            };
        }
        if !scheme.eq_ignore_ascii_case("NTLM") || value.len() > 16384 {
            state.app.auth_rate.failed(transport.peer.ip());
            return Err(challenge(None));
        }
        let result = async {
            let binding = transport.channel_binding.ok_or(CoreError::Unauthorized)?;
            let bytes = STANDARD
                .decode(value)
                .map_err(|_| CoreError::Unauthorized)?;
            let kind = bytes
                .get(8..12)
                .and_then(|value| <[u8; 4]>::try_from(value).ok())
                .map(u32::from_le_bytes)
                .ok_or(CoreError::Unauthorized)?;
            match kind {
                1 => {
                    let settings = state.app.settings().await?;
                    let issued = ntlm::Challenge::new(
                        &bytes,
                        &settings.hostname,
                        &settings.primary_domain,
                        binding,
                    )?;
                    let response = challenge(Some(&issued.message));
                    *stage = Some(Stage::Challenge(issued));
                    Ok::<_, anyhow::Error>(Err(response))
                }
                3 => {
                    let Some(Stage::Challenge(issued)) = previous else {
                        return Err(anyhow::Error::new(CoreError::Unauthorized)
                            .context("NTLM connection has no pending challenge"));
                    };
                    let auth = ntlm::Authenticate::parse(&bytes)?;
                    let (owner, mut candidates) =
                        credentials(&state.app, &auth.username, &auth.domain).await?;
                    let found = issued.verify(&auth, &candidates);
                    for (_, secret) in &mut candidates {
                        secret.fill(0);
                    }
                    let credential = found?.ok_or_else(|| {
                        anyhow::Error::new(CoreError::Unauthorized)
                            .context("NTLMv2 proof or MIC did not verify")
                    })?;
                    let user = live(&state.app, owner, credential)
                        .await?
                        .ok_or(CoreError::Unauthorized)?;
                    *stage = Some(Stage::Authenticated {
                        owner,
                        credential,
                        until: Instant::now() + Duration::from_secs(12 * 3600),
                    });
                    Ok(Ok(Self {
                        user,
                        credential: Some(credential),
                    }))
                }
                _ => Err(CoreError::Unauthorized.into()),
            }
        }
        .await;
        match result {
            Ok(result) => result,
            Err(error)
                if matches!(
                    error.downcast_ref::<CoreError>(),
                    Some(CoreError::Unauthorized | CoreError::NotFound | CoreError::Invalid(_))
                ) =>
            {
                tracing::debug!(error=%error,"NTLM authentication rejected");
                state.app.auth_rate.failed(transport.peer.ip());
                Err(challenge(None))
            }
            Err(error) => Err(http::ApiError(error).into_response()),
        }
    }
}
async fn live(app: &App, owner: Uuid, credential: Uuid) -> anyhow::Result<Option<User>> {
    let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM app_passwords WHERE owner_id=$1 AND id=$2 AND ntlm_verifier IS NOT NULL)").bind(owner).bind(credential).fetch_one(&app.pool).await?;
    if exists {
        db::user(&app.pool, owner).await
    } else {
        Ok(None)
    }
}
async fn credentials(
    app: &App,
    username: &str,
    domain: &str,
) -> anyhow::Result<(Uuid, Vec<(Uuid, [u8; 16])>)> {
    let settings = app.settings().await?;
    let address = if username.contains('@') {
        config::email(username)
    } else {
        let domain = if domain.is_empty()
            || domain.eq_ignore_ascii_case(
                settings
                    .primary_domain
                    .split('.')
                    .next()
                    .unwrap_or_default(),
            ) {
            &settings.primary_domain
        } else {
            domain
        };
        config::email(&format!("{username}@{domain}"))
    }
    .map_err(|_| CoreError::Unauthorized)?;
    let owner: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE email=$1 AND active")
        .bind(address)
        .fetch_optional(&app.pool)
        .await?;
    let owner = owner.ok_or(CoreError::Unauthorized)?;
    let rows:Vec<(Uuid,Vec<u8>)>=sqlx::query_as("SELECT id,ntlm_verifier FROM app_passwords WHERE owner_id=$1 AND ntlm_verifier IS NOT NULL ORDER BY id LIMIT 100").bind(owner).fetch_all(&app.pool).await?;
    let mut result = Vec::new();
    for (id, encrypted) in rows {
        if let Ok(secret) = app.credential_key.open_secret(owner, id, &encrypted) {
            result.push((id, secret));
        }
    }
    Ok((owner, result))
}
