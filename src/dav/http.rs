use super::{
    props::{self, CAL, CARD, DAV, Requested, Target},
    store::{CollectionKind, Conditions, DavError},
};
use crate::{
    config,
    core::{App, CoreError},
    http::{Actor, HttpState},
    model::User,
    xml,
};
use anyhow::{Context, Result, ensure};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use serde_json::{Value, json};
use uuid::Uuid;

pub(super) const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const METHODS: &str = "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MKCALENDAR, COPY, MOVE, PROPFIND, PROPPATCH, REPORT, LOCK, UNLOCK";

#[derive(Debug, thiserror::Error)]
#[error("DAV request failed: {0}")]
pub struct Status(pub StatusCode);

pub fn routes() -> Router<HttpState> {
    Router::new()
        .route("/.well-known/caldav", get(discovery))
        .route("/.well-known/carddav", get(discovery))
        .route("/dav", any(handler))
        .route("/dav/", any(handler))
        .route("/dav/{*tail}", any(handler))
}
async fn discovery() -> Response {
    (
        StatusCode::TEMPORARY_REDIRECT,
        [(header::LOCATION, "/dav/")],
    )
        .into_response()
}

async fn handler(
    State(state): State<HttpState>,
    actor: Actor,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let result = execute(&state.app, &actor, &method, &uri, &headers, &body).await;
    let mut response = match result {
        Ok(response) => response,
        Err(error) => failure(error),
    };
    response.headers_mut().insert(
        "dav",
        HeaderValue::from_static(
            "1, 2, calendar-access, addressbook, extended-mkcol, sync-collection",
        ),
    );
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(METHODS));
    response
}
pub fn xml_response(status: StatusCode, body: String) -> Response {
    (
        status,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        body,
    )
        .into_response()
}

fn failure(error: anyhow::Error) -> Response {
    let status = if error.downcast_ref::<super::locking::Locked>().is_some() {
        StatusCode::LOCKED
    } else if error
        .downcast_ref::<super::reports::Precondition>()
        .is_some()
    {
        StatusCode::FORBIDDEN
    } else if error.downcast_ref::<super::filters::Limit>().is_some() {
        StatusCode::INSUFFICIENT_STORAGE
    } else if let Some(status) = error.downcast_ref::<Status>() {
        status.0
    } else if let Some(error) = error.downcast_ref::<DavError>() {
        match error {
            DavError::Precondition => StatusCode::PRECONDITION_FAILED,
            DavError::UidConflict(_) => StatusCode::FORBIDDEN,
        }
    } else {
        match crate::core::classify_error(&error) {
            Some(CoreError::Unauthorized) => StatusCode::UNAUTHORIZED,
            Some(CoreError::Forbidden) => StatusCode::FORBIDDEN,
            Some(CoreError::NotFound) => StatusCode::NOT_FOUND,
            Some(CoreError::Conflict) => StatusCode::CONFLICT,
            Some(CoreError::Quota) => StatusCode::INSUFFICIENT_STORAGE,
            Some(CoreError::Invalid(_)) => StatusCode::BAD_REQUEST,
            Some(CoreError::RateLimited) => StatusCode::TOO_MANY_REQUESTS,
            None if error.is::<crate::antivirus::Unavailable>() => StatusCode::SERVICE_UNAVAILABLE,
            None => {
                tracing::debug!(error=%error,"DAV request failed");
                if error.downcast_ref::<sqlx::Error>().is_some() {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_REQUEST
                }
            }
        }
    };
    let detail = if error.downcast_ref::<super::locking::Locked>().is_some() {
        "<d:lock-token-submitted/>".to_string()
    } else if let Some(value) = error.downcast_ref::<super::reports::Precondition>() {
        format!(
            "<p:{} xmlns:p=\"{}\"/>",
            value.name,
            xml::escape(value.namespace)
        )
    } else if error.downcast_ref::<super::filters::Limit>().is_some() {
        format!("<c:number-of-matches-within-limits xmlns:c=\"{CAL}\"/>")
    } else if let Some(DavError::UidConflict(namespace)) = error.downcast_ref::<DavError>() {
        format!(
            "<p:no-uid-conflict xmlns:p=\"{}\"/>",
            xml::escape(namespace)
        )
    } else if status == StatusCode::INSUFFICIENT_STORAGE {
        "<d:quota-not-exceeded/>".to_string()
    } else {
        String::new()
    };
    xml_response(
        status,
        format!("<?xml version=\"1.0\"?><d:error xmlns:d=\"DAV:\">{detail}</d:error>"),
    )
}

enum Location {
    Root,
    Principals,
    Principal,
    Resource(String),
}
fn location(user: &User, path: &str) -> Result<Location> {
    let path = percent_encoding::percent_decode_str(path).decode_utf8()?;
    let path = path.trim_end_matches('/');
    if path == "/dav" {
        return Ok(Location::Root);
    }
    if path == "/dav/principals" {
        return Ok(Location::Principals);
    }
    if let Some(id) = path.strip_prefix("/dav/principals/") {
        ensure!(
            Uuid::parse_str(id).ok() == Some(user.id),
            CoreError::NotFound
        );
        return Ok(Location::Principal);
    }
    let value = path.strip_prefix("/dav/").ok_or(CoreError::NotFound)?;
    let (id, relative) = value.split_once('/').unwrap_or((value, ""));
    ensure!(
        Uuid::parse_str(id).ok() == Some(user.id),
        CoreError::NotFound
    );
    if relative.is_empty() {
        return Ok(Location::Root);
    }
    Ok(Location::Resource(
        config::dav_path(relative).map_err(crate::core::invalid)?,
    ))
}
pub(super) fn conditions(user: &User, path: &str, headers: &HeaderMap) -> Result<Conditions> {
    Ok(Conditions {
        if_match: headers
            .get(header::IF_MATCH)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        if_none_match: headers
            .get(header::IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        if_unmodified_since: headers
            .get(header::IF_UNMODIFIED_SINCE)
            .and_then(|value| value.to_str().ok())
            .and_then(http_date),
        dav_if: headers
            .get("if")
            .map(|value| -> Result<_> {
                super::locking::IfHeader::parse(value.to_str()?, path, |href| {
                    resource_path(user, headers, href)
                })
            })
            .transpose()?,
    })
}
fn http_date(value: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    chrono::DateTime::parse_from_rfc2822(value)
        .ok()
        .map(|value| value.with_timezone(&chrono::Utc))
}
pub(super) fn resource_path(user: &User, headers: &HeaderMap, href: &str) -> Result<String> {
    let path = if href.starts_with('/') {
        ensure!(!href.contains(['?', '#']), "invalid resource URI");
        href.to_string()
    } else {
        let destination = url::Url::parse(href)?;
        ensure!(
            destination.scheme() == "https"
                && destination.username().is_empty()
                && destination.password().is_none()
                && destination.query().is_none()
                && destination.fragment().is_none(),
            Status(StatusCode::BAD_GATEWAY)
        );
        let authority = &destination[url::Position::BeforeHost..url::Position::AfterPort];
        ensure!(
            headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                == Some(authority),
            Status(StatusCode::BAD_GATEWAY)
        );
        destination.path().to_string()
    };
    if let Location::Resource(path) = location(user, &path)? {
        Ok(path)
    } else {
        Err(CoreError::Forbidden.into())
    }
}

fn depth(headers: &HeaderMap, default: &str) -> Result<String> {
    Ok(headers
        .get("depth")
        .map(|value| value.to_str())
        .transpose()?
        .unwrap_or(default)
        .to_ascii_lowercase())
}

fn allowed(actor: &Actor, path: &str) -> bool {
    let scope = match path.split('/').next().unwrap_or("") {
        "calendars" => "caldav",
        "addressbooks" => "carddav",
        _ => "webdav",
    };
    actor
        .principal
        .as_ref()
        .is_none_or(|p| p.permissions.iter().any(|s| s == scope))
}
async fn execute(
    app: &App,
    actor: &Actor,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response> {
    let user = &actor.user;
    let location = location(user, uri.path())?;
    if let Location::Resource(ref path) = location {
        ensure!(allowed(actor, path), CoreError::Forbidden);
    }
    if method == Method::OPTIONS {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    if headers.contains_key("if") && !matches!(location, Location::Resource(_)) {
        return Err(Status(StatusCode::PRECONDITION_FAILED).into());
    }
    if method.as_str() == "PROPFIND" {
        let requested = Requested::parse(body)?;
        let depth = depth(headers, "infinity")?;
        ensure!(
            matches!(depth.as_str(), "0" | "1"),
            Status(StatusCode::FORBIDDEN)
        );
        let mut responses = String::new();
        let state;
        match location {
            Location::Root => {
                let (nodes, snapshot) = app.dav_snapshot(user.id, "", depth == "1").await?;
                state = snapshot;
                responses.push_str(&props::response(
                    user,
                    Target::Root,
                    state,
                    &requested,
                    None,
                ));
                for node in nodes {
                    if !allowed(actor, &node.path) {
                        continue;
                    }
                    responses.push_str(&props::response(
                        user,
                        Target::Resource(&node),
                        state,
                        &requested,
                        None,
                    ));
                    ensure!(
                        responses.len() <= MAX_RESPONSE,
                        Status(StatusCode::INSUFFICIENT_STORAGE)
                    );
                }
            }
            Location::Principals | Location::Principal => {
                state = app.state(user.id).await?;
                responses.push_str(&props::response(
                    user,
                    if matches!(location, Location::Principal) {
                        Target::Principal
                    } else {
                        Target::Principals
                    },
                    state,
                    &requested,
                    None,
                ));
                if matches!(location, Location::Principals) && depth == "1" {
                    responses.push_str(&props::response(
                        user,
                        Target::Principal,
                        state,
                        &requested,
                        None,
                    ));
                }
            }
            Location::Resource(path) => {
                let (nodes, snapshot) = app
                    .dav_snapshot_conditional(
                        user.id,
                        &path,
                        depth == "1",
                        &conditions(user, &path, headers)?,
                    )
                    .await?;
                state = snapshot;
                ensure!(
                    nodes.iter().any(|node| node.path == path),
                    CoreError::NotFound
                );
                for node in nodes {
                    responses.push_str(&props::response(
                        user,
                        Target::Resource(&node),
                        state,
                        &requested,
                        None,
                    ));
                    ensure!(
                        responses.len() <= MAX_RESPONSE,
                        Status(StatusCode::INSUFFICIENT_STORAGE)
                    );
                }
            }
        }
        return Ok(xml_response(
            StatusCode::MULTI_STATUS,
            props::multistatus(&responses, None),
        ));
    }
    let Location::Resource(path) = location else {
        return Err(Status(StatusCode::METHOD_NOT_ALLOWED).into());
    };
    match method.as_str() {
        "REPORT" => {
            let response = super::reports::execute(app, user, &path, headers, body).await?;
            if response.starts_with("BEGIN:VCALENDAR") {
                return Ok((
                    [(header::CONTENT_TYPE, "text/calendar; charset=utf-8")],
                    response,
                )
                    .into_response());
            }
            Ok(xml_response(StatusCode::MULTI_STATUS, response))
        }
        "GET" | "HEAD" => {
            let conditions = conditions(user, &path, headers)?;
            let node = app
                .dav_node_with_if(user.id, &path, conditions.dav_if.as_ref())
                .await?
                .ok_or(CoreError::NotFound)?;
            ensure!(!node.collection, Status(StatusCode::METHOD_NOT_ALLOWED));
            if conditions.if_match.is_none() {
                if let Some(since) = conditions.if_unmodified_since {
                    ensure!(
                        node.modified_at.timestamp() <= since.timestamp(),
                        DavError::Precondition
                    );
                }
            }
            if conditions.if_match.is_some() {
                (Conditions {
                    if_match: conditions.if_match.clone(),
                    if_none_match: None,
                    ..Conditions::default()
                })
                .check(Some(&node.etag))?;
            }
            if (Conditions {
                if_match: None,
                if_none_match: conditions.if_none_match.clone(),
                ..Conditions::default()
            })
            .check(Some(&node.etag))
            .is_err()
            {
                return Ok((
                    StatusCode::NOT_MODIFIED,
                    [(header::ETAG, format!("\"{}\"", node.etag))],
                )
                    .into_response());
            }
            if conditions.if_none_match.is_none()
                && headers
                    .get(header::IF_MODIFIED_SINCE)
                    .and_then(|value| value.to_str().ok())
                    .and_then(http_date)
                    .is_some_and(|date| node.modified_at.timestamp() <= date.timestamp())
            {
                return Ok((
                    StatusCode::NOT_MODIFIED,
                    [(header::ETAG, format!("\"{}\"", node.etag))],
                )
                    .into_response());
            }
            let size = node.content.len();
            let mut response = if method == Method::HEAD {
                StatusCode::OK.into_response()
            } else {
                node.content.into_response()
            };
            let output = response.headers_mut();
            output.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_str(&node.content_type)?,
            );
            output.insert(
                header::ETAG,
                HeaderValue::from_str(&format!("\"{}\"", node.etag))?,
            );
            output.insert(
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&size.to_string())?,
            );
            output.insert(
                header::LAST_MODIFIED,
                HeaderValue::from_str(
                    &node
                        .modified_at
                        .format("%a, %d %b %Y %H:%M:%S GMT")
                        .to_string(),
                )?,
            );
            output.insert(
                "content-security-policy",
                HeaderValue::from_static("sandbox; default-src 'none'; frame-ancestors 'none'"),
            );
            output.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment"),
            );
            Ok(response)
        }
        "LOCK" => {
            ensure!(body.len() <= 16384, Status(StatusCode::PAYLOAD_TOO_LARGE));
            let depth = depth(headers, "infinity")?;
            ensure!(
                matches!(depth.as_str(), "0" | "infinity"),
                "invalid lock depth"
            );
            let seconds = headers
                .get("timeout")
                .map(|value| value.to_str())
                .transpose()?
                .map(|value| {
                    value.split(',').find_map(|value| {
                        value
                            .trim()
                            .strip_prefix("Second-")
                            .and_then(|value| value.parse::<i64>().ok())
                    })
                })
                .flatten()
                .unwrap_or(3600);
            ensure!(seconds > 0, "invalid lock timeout");
            let parsed = if body.is_empty() {
                None
            } else {
                Some(xml::parse(body)?)
            };
            let (lock, created) = app
                .dav_lock(
                    user.id,
                    &path,
                    depth == "infinity",
                    seconds,
                    parsed.as_ref(),
                    &conditions(user, &path, headers)?,
                )
                .await?;
            let mut response = xml_response(
                if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                },
                format!(
                    "<?xml version=\"1.0\"?><d:prop xmlns:d=\"DAV:\"><d:lockdiscovery>{}</d:lockdiscovery></d:prop>",
                    lock.render(user)
                ),
            );
            if parsed.is_some() {
                response.headers_mut().insert(
                    "lock-token",
                    HeaderValue::from_str(&format!("<{}>", lock.uri()))?,
                );
            }
            Ok(response)
        }
        "UNLOCK" => {
            let token = headers
                .get("lock-token")
                .context("Lock-Token is required")?
                .to_str()?;
            app.dav_unlock(user.id, &path, token, &conditions(user, &path, headers)?)
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        "PUT" => {
            ensure!(!uri.path().ends_with('/'), Status(StatusCode::CONFLICT));
            let content_type = headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("application/octet-stream")
                .split(';')
                .next()
                .unwrap_or("application/octet-stream")
                .trim();
            let result = app
                .dav_put(
                    user.id,
                    &path,
                    body.to_vec(),
                    content_type,
                    &conditions(user, &path, headers)?,
                )
                .await?;
            Ok((
                if result.created {
                    StatusCode::CREATED
                } else {
                    StatusCode::NO_CONTENT
                },
                [
                    (header::ETAG, format!("\"{}\"", result.etag)),
                    (header::LOCATION, props::href(user, &path, false)),
                ],
            )
                .into_response())
        }
        "DELETE" => {
            app.dav_delete(user.id, &path, &conditions(user, &path, headers)?)
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        "MKCOL" | "MKCALENDAR" => {
            let (kind, properties) = collection_request(method.as_str(), body)?;
            app.dav_create_collection_conditional(
                user.id,
                &path,
                kind,
                properties,
                &conditions(user, &path, headers)?,
            )
            .await?;
            Ok(StatusCode::CREATED.into_response())
        }
        "PROPPATCH" => {
            let root = xml::parse(body)?;
            ensure!(
                root.is(DAV, "propertyupdate"),
                "expected DAV propertyupdate"
            );
            let mut patch = Vec::new();
            let mut props = String::new();
            for operation in root.children() {
                ensure!(
                    operation.namespace == DAV
                        && matches!(operation.name.as_str(), "set" | "remove"),
                    "invalid property operation"
                );
                for property in operation
                    .child(DAV, "prop")
                    .context("missing property list")?
                    .children()
                {
                    ensure!(writable(property), Status(StatusCode::FORBIDDEN));
                    patch.push((
                        format!("{}|{}", property.namespace, property.name),
                        if operation.name == "remove" {
                            None
                        } else {
                            Some(serde_json::to_value(property)?)
                        },
                    ));
                    props.push_str(&format!(
                        "<p:{} xmlns:p=\"{}\"/>",
                        property.name,
                        xml::escape(&property.namespace)
                    ));
                }
            }
            ensure!(
                !patch.is_empty() && patch.len() <= 256,
                "property update limit exceeded"
            );
            app.dav_patch_properties(user.id, &path, &patch, &conditions(user, &path, headers)?)
                .await?;
            let response = format!(
                "<d:response><d:href>{}</d:href><d:propstat><d:prop>{props}</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
                xml::escape(&props::href(user, &path, uri.path().ends_with('/')))
            );
            Ok(xml_response(
                StatusCode::MULTI_STATUS,
                props::multistatus(&response, None),
            ))
        }
        "COPY" | "MOVE" => {
            let destination = headers
                .get("destination")
                .context("Destination is required")?
                .to_str()?;
            let target = resource_path(user, headers, destination)?;
            ensure!(allowed(actor, &target), CoreError::Forbidden);
            let depth = depth(headers, "infinity")?;
            ensure!(
                matches!(depth.as_str(), "0" | "infinity")
                    && (method.as_str() != "MOVE" || depth == "infinity"),
                "invalid transfer depth"
            );
            let overwrite = headers
                .get("overwrite")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("T");
            ensure!(matches!(overwrite, "T" | "F"), "invalid Overwrite header");
            let created = app
                .dav_copy_or_move(
                    user.id,
                    &path,
                    &target,
                    method.as_str() == "MOVE",
                    depth == "infinity",
                    overwrite == "T",
                    &conditions(user, &path, headers)?,
                )
                .await?;
            Ok(if created {
                StatusCode::CREATED
            } else {
                StatusCode::NO_CONTENT
            }
            .into_response())
        }
        _ => Err(Status(StatusCode::METHOD_NOT_ALLOWED).into()),
    }
}

fn writable(node: &xml::Node) -> bool {
    match node.namespace.as_str() {
        DAV => node.name == "displayname",
        CAL => matches!(
            node.name.as_str(),
            "calendar-description" | "calendar-timezone"
        ),
        CARD => node.name == "addressbook-description",
        _ => true,
    }
}
fn collection_request(method: &str, body: &[u8]) -> Result<(CollectionKind, Value)> {
    let mut kind = if method == "MKCALENDAR" {
        CollectionKind::Calendar
    } else {
        CollectionKind::Directory
    };
    if body.is_empty() {
        return Ok((kind, json!({})));
    }
    let root = xml::parse(body)?;
    ensure!(
        root.is(
            if method == "MKCALENDAR" { CAL } else { DAV },
            if method == "MKCALENDAR" {
                "mkcalendar"
            } else {
                "mkcol"
            }
        ),
        "invalid collection request"
    );
    let mut properties = serde_json::Map::new();
    for property in root
        .child(DAV, "set")
        .and_then(|set| set.child(DAV, "prop"))
        .context("missing collection properties")?
        .children()
    {
        if property.is(DAV, "resourcetype") {
            ensure!(
                property.child(DAV, "collection").is_some(),
                "collection resource type is required"
            );
            if property.child(CAL, "calendar").is_some() {
                kind = CollectionKind::Calendar;
            }
            if property.child(CARD, "addressbook").is_some() {
                ensure!(
                    kind != CollectionKind::Calendar,
                    "conflicting collection types"
                );
                kind = CollectionKind::Addressbook;
            }
        } else {
            ensure!(writable(property), Status(StatusCode::FORBIDDEN));
            properties.insert(
                format!("{}|{}", property.namespace, property.name),
                serde_json::to_value(property)?,
            );
        }
    }
    Ok((kind, Value::Object(properties)))
}
