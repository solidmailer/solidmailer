//! MS-OXCMAPIHTTP common HTTP framing and context lifecycle.
use super::{
    rpc,
    session::{Endpoint, Fault},
    wire::{Reader, Writer},
};
use crate::{
    core::{self, CoreError},
    exchange::{auth::Actor, discovery},
    http::{ApiError, HttpState},
};
use anyhow::{Result, ensure};
use axum::{
    body::{Body, Bytes, HttpBody},
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::{
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use uuid::Uuid;

#[derive(Deserialize)]
pub(super) struct Parameters {
    #[serde(rename = "MailboxId")]
    mailbox: Option<String>,
}
pub(super) async fn mail(
    State(state): State<HttpState>,
    actor: Actor,
    Query(parameters): Query<Parameters>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle(state, actor, parameters, headers, body, Endpoint::Mail).await
}
pub(super) async fn address_book(
    State(state): State<HttpState>,
    actor: Actor,
    Query(parameters): Query<Parameters>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle(
        state,
        actor,
        parameters,
        headers,
        body,
        Endpoint::AddressBook,
    )
    .await
}
fn value<'a>(headers: &'a HeaderMap, name: &str, maximum: usize) -> Result<&'a str> {
    let value = headers
        .get(name)
        .ok_or(Fault(7))?
        .to_str()
        .map_err(|_| Fault(4))?;
    ensure!(
        value.len() <= maximum && !value.chars().any(char::is_control),
        Fault(4)
    );
    Ok(value)
}
fn client(headers: &HeaderMap) -> Result<Uuid> {
    let value = value(headers, "X-RequestId", 96)?;
    let (id, counter) = value.rsplit_once(':').ok_or(Fault(4))?;
    ensure!(
        !counter.is_empty()
            && counter.len() <= 20
            && counter.bytes().all(|byte| byte.is_ascii_digit())
            && counter.parse::<u64>().is_ok(),
        Fault(4)
    );
    Uuid::parse_str(id).map_err(|_| Fault(4).into())
}
fn cookie(headers: &HeaderMap) -> Result<Option<&str>> {
    let mut found = None;
    for header in headers.get_all(header::COOKIE) {
        let value = header.to_str().map_err(|_| Fault(6))?;
        for field in value.split(';') {
            if let Some((name, value)) = field.trim().split_once('=') {
                if name == "MapiContext" {
                    ensure!(found.is_none() && value.len() <= 128, Fault(6));
                    found = Some(value);
                }
            }
        }
    }
    Ok(found)
}
pub(super) fn auxiliary(input: &mut Reader<'_>) -> Result<()> {
    let bytes = input.binary32(0x1008)?;
    if bytes.is_empty() {
        return Ok(());
    }
    for block in rpc::unpack(bytes, 65536)? {
        let mut input = Reader::new(&block);
        while input.remaining() != 0 {
            let size = input.u16()? as usize;
            ensure!(size >= 4, Fault(12));
            // AUX_HEADER includes Size, Version and Type. Unknown optional
            // extension types are skipped by their declared size.
            input.take(size - 2)?;
        }
    }
    Ok(())
}
fn framing(
    headers: &HeaderMap,
    code: u8,
    body: &[u8],
    token: Option<&str>,
    endpoint: Endpoint,
) -> Response {
    let prefix = format!(
        "PROCESSING\r\nDONE\r\nX-ResponseCode: {code}\r\nX-ElapsedTime: 0\r\nX-StartTime: {}\r\n\r\n",
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
    );
    let mut bytes = prefix.into_bytes();
    bytes.extend_from_slice(body);
    let mut response = Bytes::from(bytes).into_response();
    response_headers(&mut response, headers, code, token, endpoint);
    response
}
fn response_headers(
    response: &mut Response,
    headers: &HeaderMap,
    code: u8,
    token: Option<&str>,
    endpoint: Endpoint,
) {
    let out = response.headers_mut();
    out.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(if code == 0 {
            "application/mapi-http"
        } else {
            "text/html; charset=utf-8"
        }),
    );
    out.insert(
        "X-ResponseCode",
        HeaderValue::from_str(&code.to_string()).expect("integer header"),
    );
    out.insert(
        "X-ServerApplication",
        HeaderValue::from_static(concat!("solidMailer/", env!("CARGO_PKG_VERSION"))),
    );
    out.insert("X-PendingPeriod", HeaderValue::from_static("15000"));
    out.insert("X-ExpirationInfo", HeaderValue::from_static("900000"));
    for (name, maximum) in [
        ("X-RequestType", 64),
        ("X-RequestId", 96),
        ("X-ClientInfo", 256),
    ] {
        if value(headers, name, maximum).is_ok() {
            out.insert(name, headers[name].clone());
        }
    }
    if let Some(token) = token {
        let path = if endpoint == Endpoint::Mail {
            "/mapi/emsmdb"
        } else {
            "/mapi/nspi"
        };
        out.insert(
            header::SET_COOKIE,
            HeaderValue::from_str(&format!(
                "MapiContext={token}; Path={path}; Secure; HttpOnly; SameSite=Strict"
            ))
            .expect("generated cookie"),
        );
    }
}
async fn handle(
    state: HttpState,
    actor: Actor,
    parameters: Parameters,
    headers: HeaderMap,
    body: Bytes,
    endpoint: Endpoint,
) -> Response {
    let result = async {
        let (kind, client) = validate(&actor, &parameters, &headers, &body)?;
        if super::referrals::supports(kind) {
            ensure!(endpoint == Endpoint::AddressBook, Fault(5));
            return referral(state, actor, &headers, &body, kind);
        }
        if endpoint == Endpoint::Mail && kind == "NotificationWait" {
            return notification_wait(state, actor, &headers, &body, client);
        }
        if (endpoint == Endpoint::Mail && kind == "Execute")
            || (endpoint == Endpoint::AddressBook && super::nspi::supports(kind))
        {
            streamed(state, actor, &headers, body, client, endpoint, kind)
        } else {
            let (body, token) =
                execute(&state, &actor, &headers, &body, endpoint, kind, client).await?;
            Ok(framing(&headers, 0, &body, token.as_deref(), endpoint))
        }
    }
    .await;
    match result {
        Ok(response) => response,
        Err(error) => {
            if let Some(error) = error.downcast_ref::<Fault>() {
                framing(
                    &headers,
                    error.0,
                    b"MAPI request could not be completed.",
                    None,
                    endpoint,
                )
            } else if matches!(core::classify_error(&error), Some(CoreError::RateLimited)) {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::RETRY_AFTER, "1")],
                )
                    .into_response()
            } else {
                ApiError(error).into_response()
            }
        }
    }
}
// The body lease closes immediately on disconnect, independently of when Tokio
// next polls the canceled worker. A replacement wait cannot overlap its lease.
struct NotificationBody {
    body: Body,
    _wait: super::session::WaitGuard,
}
impl HttpBody for NotificationBody {
    type Data = Bytes;
    type Error = axum::Error;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}
fn notification_wait(
    state: HttpState,
    actor: Actor,
    headers: &HeaderMap,
    body: &[u8],
    client: Uuid,
) -> Result<Response> {
    let mut input = Reader::new(body);
    input.u32().map_err(|_| Fault(12))?; // Flags are ignored by MS-OXCMAPIHTTP.
    auxiliary(&mut input).map_err(|_| Fault(12))?;
    input.finish().map_err(|_| Fault(12))?;
    let token = cookie(headers)?.ok_or(Fault(13))?;
    let session = state.app.mapi_sessions.get(
        token,
        (&actor.user).into(),
        actor.credential,
        Endpoint::Mail,
    )?;
    let admission = state
        .app
        .long_polls
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let body_wait = session.begin_wait(client)?;
    let execution_wait = body_wait.clone();
    let execution = async move {
        let _wait = execution_wait;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        let mut changes = state.app.changes.subscribe();
        let pending = loop {
            _wait.valid()?;
            let changed = session.notifications.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let result = tokio::time::timeout_at(
                deadline.min(tokio::time::Instant::now() + Duration::from_secs(3)),
                super::notifications::pending(
                    &state.app,
                    (&actor.user).into(),
                    &session.notifications,
                    actor.credential,
                ),
            )
            .await;
            match result {
                Ok(Ok(true)) => break true,
                Ok(Ok(false)) => {}
                Ok(Err(error)) => {
                    if error
                        .downcast_ref::<Fault>()
                        .is_some_and(|fault| matches!(fault.0, 11 | 15))
                    {
                        session.invalidate();
                    }
                    return Err(error);
                }
                Err(_) if tokio::time::Instant::now() >= deadline => break false,
                Err(_) => return Err(Fault(1).into()),
            }
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => break false,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {},
                _ = &mut changed => {},
                _ = async {
                    // This is only an optimization: another process can write
                    // the journal, so the one-second database poll is required.
                    loop {
                        match changes.recv().await {
                            Ok(notice) if notice.owner == actor.user.id => break,
                            Ok(_) => {},
                            Err(_) => break,
                        }
                    }
                } => {},
            }
        };
        _wait.valid()?;
        let mut out = Writer::new(16);
        out.u32(0)?;
        out.u32(0)?;
        out.u32(u32::from(pending))?;
        out.u32(0)?;
        Ok(out.finish())
    };
    let mut response = super::progress::response(execution, None, admission);
    let body = std::mem::replace(response.body_mut(), Body::empty());
    *response.body_mut() = Body::new(NotificationBody {
        body,
        _wait: body_wait,
    });
    response_headers(&mut response, headers, 0, None, Endpoint::Mail);
    Ok(response)
}
fn validate<'a>(
    actor: &Actor,
    parameters: &Parameters,
    headers: &'a HeaderMap,
    body: &[u8],
) -> Result<(&'a str, Uuid)> {
    ensure!(
        value(headers, "Content-Type", 128)?
            .split(';')
            .next()
            .is_some_and(|value| value.eq_ignore_ascii_case("application/mapi-http")),
        Fault(4)
    );
    let kind = value(headers, "X-RequestType", 64)?;
    let client = client(headers)?;
    ensure!(body.len() <= 256 * 1024, Fault(9));
    if let Some(mailbox) = &parameters.mailbox {
        let (id, domain) = mailbox.split_once('@').ok_or(Fault(11))?;
        ensure!(
            Uuid::parse_str(id).ok() == Some(actor.user.id)
                && actor
                    .user
                    .email
                    .rsplit_once('@')
                    .is_some_and(|(_, owned)| owned.eq_ignore_ascii_case(domain)),
            Fault(11)
        );
    }
    Ok((kind, client))
}
fn streamed(
    state: HttpState,
    actor: Actor,
    headers: &HeaderMap,
    body: Bytes,
    client: Uuid,
    endpoint: Endpoint,
    kind: &str,
) -> Result<Response> {
    let token = cookie(headers)?.ok_or(Fault(13))?.to_owned();
    let session =
        state
            .app
            .mapi_sessions
            .get(&token, (&actor.user).into(), actor.credential, endpoint)?;
    let mut context = session.enter()?;
    ensure!(context.client == client, Fault(4));
    let admission = state
        .app
        .mapi_sessions
        .executions
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let operation = session.operation();
    enum Prepared {
        Mail(super::rop::Prepared),
        Directory(super::nspi::Request),
    }
    let prepared = if endpoint == Endpoint::Mail {
        Prepared::Mail(super::rop::prepare(&body)?)
    } else {
        Prepared::Directory(super::nspi::prepare(kind, &body)?)
    };
    let execution = async move {
        let result = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            match prepared {
                Prepared::Mail(prepared) => {
                    prepared
                        .execute(&state.app, &actor.user, &mut context)
                        .await
                }
                Prepared::Directory(prepared) => {
                    prepared.execute(&state.app, context.codepage).await
                }
            }
        })
        .await;
        match result {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(error)) => {
                session.invalidate();
                Err(error)
            }
            Err(_) => {
                state.app.mapi_sessions.remove(
                    &token,
                    actor.user.id,
                    actor.credential,
                    endpoint,
                )?;
                Err(Fault(1).into())
            }
        }
    };
    let mut response = super::progress::response(execution, Some(operation), admission);
    response_headers(&mut response, headers, 0, None, endpoint);
    Ok(response)
}
fn referral(
    state: HttpState,
    actor: Actor,
    headers: &HeaderMap,
    body: &[u8],
    kind: &str,
) -> Result<Response> {
    let request = super::referrals::prepare(kind, body)?;
    let admission = state
        .app
        .mapi_sessions
        .executions
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let execution = async move {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            request.execute(&state.app, &actor.user),
        )
        .await
        .map_err(|_| Fault(1))?
    };
    let mut response = super::progress::response(execution, None, admission);
    response_headers(&mut response, headers, 0, None, Endpoint::AddressBook);
    Ok(response)
}
async fn execute(
    state: &HttpState,
    actor: &Actor,
    headers: &HeaderMap,
    body: &[u8],
    endpoint: Endpoint,
    kind: &str,
    client: Uuid,
) -> Result<(Vec<u8>, Option<String>)> {
    let connect = (endpoint == Endpoint::Mail && kind == "Connect")
        || (endpoint == Endpoint::AddressBook && kind == "Bind");
    if connect {
        let mut input = Reader::new(body);
        let mut out = Writer::new(32768);
        let codepage = if endpoint == Endpoint::Mail {
            let dn = input.ascii(4096).map_err(|_| Fault(12))?;
            ensure!(
                dn.eq_ignore_ascii_case(&discovery::legacy_dn(actor.user.id)),
                Fault(11)
            );
            let flags = input.u32().map_err(|_| Fault(12))?;
            ensure!(flags & 1 == 0 || actor.user.role == "admin", Fault(11));
            let codepage = input.u32().map_err(|_| Fault(12))?;
            input.u32().map_err(|_| Fault(12))?;
            input.u32().map_err(|_| Fault(12))?;
            out.u32(0)?;
            out.u32(0)?;
            out.u32(300000)?;
            out.u32(3)?;
            out.u32(1000)?;
            out.ascii("/o=solidMailer/ou=Servers/cn=Recipients/cn=")?;
            out.unicode(&actor.user.display_name)?;
            out.u32(0)?;
            codepage
        } else {
            let flags = input.u32().map_err(|_| Fault(12))?;
            ensure!(flags & 0x20 == 0, Fault(8));
            let has_state = input.byte().map_err(|_| Fault(12))? != 0;
            let codepage = if has_state {
                let bytes = input.take(36).map_err(|_| Fault(12))?;
                u32::from_le_bytes(bytes[24..28].try_into()?)
            } else {
                1252
            };
            out.u32(0)?;
            out.u32(0)?;
            let guid: Uuid = sqlx::query_scalar("SELECT nspi_guid FROM settings WHERE singleton")
                .fetch_one(&state.app.pool)
                .await?;
            out.guid(guid)?;
            out.u32(0)?;
            codepage
        };
        ensure!(matches!(codepage, 0 | 1252 | 65001), Fault(12));
        auxiliary(&mut input).map_err(|_| Fault(12))?;
        input.finish().map_err(|_| Fault(12))?;
        if let Some(old) = cookie(headers)? {
            state
                .app
                .mapi_sessions
                .remove(old, actor.user.id, actor.credential, endpoint)?;
        }
        let token = state.app.mapi_sessions.create(
            (&actor.user).into(),
            actor.credential,
            endpoint,
            if codepage == 0 { 1252 } else { codepage },
            client,
        )?;
        return Ok((out.finish(), Some(token)));
    }
    let token = cookie(headers)?.ok_or(Fault(13))?;
    let session =
        state
            .app
            .mapi_sessions
            .get(token, (&actor.user).into(), actor.credential, endpoint)?;
    let context = session.enter()?;
    ensure!(context.client == client, Fault(4));
    if kind == "PING" {
        ensure!(body.is_empty(), Fault(12));
        return Ok((Vec::new(), None));
    }
    if (endpoint == Endpoint::Mail && kind == "Disconnect")
        || (endpoint == Endpoint::AddressBook && kind == "Unbind")
    {
        let mut input = Reader::new(body);
        if endpoint == Endpoint::AddressBook {
            input.u32().map_err(|_| Fault(12))?;
        }
        auxiliary(&mut input).map_err(|_| Fault(12))?;
        input.finish().map_err(|_| Fault(12))?;
        state
            .app
            .mapi_sessions
            .remove(token, actor.user.id, actor.credential, endpoint)?;
        let mut out = Writer::new(12);
        out.u32(0)?;
        out.u32(0)?;
        out.u32(0)?;
        return Ok((out.finish(), None));
    }
    // Transport lifecycle alone is not mailbox or address-book support.
    Err(Fault(5).into())
}
