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

const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const METHODS: &str =
    "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, MKCALENDAR, COPY, MOVE, PROPFIND, PROPPATCH, REPORT";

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
    let result = execute(&state.app, &actor.user, &method, &uri, &headers, &body).await;
    let mut response = match result {
        Ok(response) => response,
        Err(error) => failure(error),
    };
    response.headers_mut().insert(
        "dav",
        HeaderValue::from_static(
            "1, calendar-access, addressbook, extended-mkcol, sync-collection",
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
    let status = if let Some(status) = error.downcast_ref::<Status>() {
        status.0
    } else if let Some(error) = error.downcast_ref::<DavError>() {
        match error {
            DavError::Precondition => StatusCode::PRECONDITION_FAILED,
            DavError::UidConflict(_) => StatusCode::FORBIDDEN,
        }
    } else {
        match error.downcast_ref::<CoreError>() {
            Some(CoreError::Unauthorized) => StatusCode::UNAUTHORIZED,
            Some(CoreError::Forbidden) => StatusCode::FORBIDDEN,
            Some(CoreError::NotFound) => StatusCode::NOT_FOUND,
            Some(CoreError::Conflict) => StatusCode::CONFLICT,
            Some(CoreError::Quota) => StatusCode::INSUFFICIENT_STORAGE,
            Some(CoreError::Invalid(_)) => StatusCode::BAD_REQUEST,
            Some(CoreError::RateLimited) => StatusCode::TOO_MANY_REQUESTS,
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
    let detail = if let Some(DavError::UidConflict(namespace)) = error.downcast_ref::<DavError>() {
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
fn conditions(headers: &HeaderMap) -> Conditions {
    Conditions {
        if_match: headers
            .get(header::IF_MATCH)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
        if_none_match: headers
            .get(header::IF_NONE_MATCH)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string),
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

async fn execute(
    app: &App,
    user: &User,
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response> {
    let location = location(user, uri.path())?;
    if method == Method::OPTIONS {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    // Fail closed until RFC 4918 tagged If-list evaluation is implemented.
    ensure!(
        !headers.contains_key("if"),
        Status(StatusCode::PRECONDITION_FAILED)
    );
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
                let (nodes, snapshot) = app.dav_snapshot(user.id, &path, depth == "1").await?;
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
        "GET" | "HEAD" => {
            let node = app
                .dav_node(user.id, &path)
                .await?
                .ok_or(CoreError::NotFound)?;
            ensure!(!node.collection, Status(StatusCode::METHOD_NOT_ALLOWED));
            let conditions = conditions(headers);
            if conditions.if_match.is_some() {
                (Conditions {
                    if_match: conditions.if_match.clone(),
                    if_none_match: None,
                })
                .check(Some(&node.etag))?;
            }
            if (Conditions {
                if_match: None,
                if_none_match: conditions.if_none_match,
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
                "content-security-policy",
                HeaderValue::from_static("sandbox; default-src 'none'; frame-ancestors 'none'"),
            );
            output.insert(
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment"),
            );
            Ok(response)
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
                    &conditions(headers),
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
            app.dav_delete(user.id, &path, &conditions(headers)).await?;
            Ok(StatusCode::NO_CONTENT.into_response())
        }
        "MKCOL" | "MKCALENDAR" => {
            let (kind, properties) = collection_request(method.as_str(), body)?;
            app.dav_create_collection(user.id, &path, kind, properties)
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
            app.dav_patch_properties(user.id, &path, &patch, &conditions(headers))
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
            let path_destination = if destination.starts_with('/') {
                destination.to_string()
            } else {
                let destination = url::Url::parse(destination)?;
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
            let Location::Resource(target) = location_for_destination(user, &path_destination)?
            else {
                return Err(CoreError::Forbidden.into());
            };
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
                    &conditions(headers),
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

fn location_for_destination(user: &User, path: &str) -> Result<Location> {
    location(user, path)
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
