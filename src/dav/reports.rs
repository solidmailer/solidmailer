//! Snapshot-consistent collection synchronization and CalDAV/CardDAV reports.
use super::{
    content, filters,
    http::{MAX_RESPONSE, Status},
    props::{self, CAL, CARD, DAV, Requested, Target},
    store::Resource,
};
use crate::{
    core::{App, CoreError},
    model::User,
    xml::{self, Node},
};
use anyhow::{Context, Result, bail, ensure};
use axum::http::{HeaderMap, StatusCode, header};
use sqlx::{Postgres, Transaction};
use std::collections::{BTreeMap, HashSet};

#[derive(Debug, thiserror::Error)]
#[error("DAV report precondition failed: {name}")]
pub struct Precondition {
    pub namespace: &'static str,
    pub name: &'static str,
}
fn precondition(namespace: &'static str, name: &'static str) -> anyhow::Error {
    Precondition { namespace, name }.into()
}

pub async fn execute(
    app: &App,
    user: &User,
    path: &str,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<String> {
    ensure!(
        body.len() <= 1024 * 1024,
        Status(StatusCode::PAYLOAD_TOO_LARGE)
    );
    let request = xml::parse(body)?;
    let mut tx = app.pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let state: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1 AND active")
        .bind(user.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(CoreError::Unauthorized)?;
    let mut nodes: Vec<Resource> = sqlx::query_as("SELECT id,path,collection,content_type,octet_length(content)::bigint size,etag,properties,modified_at,created_at,change_seq,resource_uid,resource_type,start_at,end_at FROM dav_nodes WHERE owner_id=$1 AND (path=$2 OR parent_path=$2) ORDER BY path LIMIT 10001")
        .bind(user.id).bind(path).fetch_all(&mut *tx).await?;
    ensure!(
        nodes.len() <= 10000,
        precondition(DAV, "number-of-matches-within-limits")
    );
    let locks = super::locking::load(&mut tx, user.id).await?;
    let conditions = super::http::conditions(user, path, headers)?;
    if let Some(header) = conditions.dav_if {
        header.check(&mut tx, user.id, &locks).await?;
    }
    for node in &mut nodes {
        node.lock_discovery = super::locking::discovery(user, node, &locks);
    }
    let collection = nodes
        .iter()
        .find(|node| node.path == path)
        .ok_or(CoreError::NotFound)?;
    ensure!(
        collection.collection,
        Status(StatusCode::METHOD_NOT_ALLOWED)
    );
    if request.is(CAL, "free-busy-query") {
        ensure!(
            collection.content_type == "text/calendar",
            Status(StatusCode::FORBIDDEN)
        );
        let window = filters::Window::parse(
            request
                .child(CAL, "time-range")
                .context("Missing time range")?,
        )?;
        let spans =
            super::availability::intervals(&mut tx, user.id, Some(path), &user.email, window)
                .await?;
        tx.commit().await?;
        return Ok(super::availability::report(window, spans));
    }
    let mut children: BTreeMap<&str, &Resource> = nodes
        .iter()
        .filter(|node| node.path != path)
        .map(|node| (node.path.as_str(), node))
        .collect();
    let requested = request
        .child(DAV, "prop")
        .map(Requested::from_prop)
        .unwrap_or_else(Requested::all);
    ensure!(
        requested.properties.len() <= 64,
        "property selection limit exceeded"
    );
    validate_data_selection(&request)?;
    let output = if request.is(DAV, "sync-collection") {
        synchronize(
            &mut tx, user, collection, state, &request, &requested, &children,
        )
        .await?
    } else {
        let namespace = match collection.content_type.as_str() {
            "text/calendar" => CAL,
            "text/vcard" => CARD,
            _ => return Err(precondition(DAV, "supported-report")),
        };
        ensure!(
            request.namespace == namespace,
            precondition(DAV, "supported-report")
        );
        let mut responses = String::new();
        match request.name.as_str() {
            "calendar-multiget" | "addressbook-multiget" => {
                ensure!(
                    request.name
                        == if namespace == CAL {
                            "calendar-multiget"
                        } else {
                            "addressbook-multiget"
                        },
                    precondition(DAV, "supported-report")
                );
                let mut seen = HashSet::new();
                for href in request.children().filter(|node| node.is(DAV, "href")) {
                    ensure!(
                        seen.len() < 1000,
                        precondition(DAV, "number-of-matches-within-limits")
                    );
                    let original = href.text();
                    let path = resource_path(user, &original, path, headers)?;
                    if !seen.insert(path.clone()) {
                        continue;
                    }
                    if let Some(node) = children.remove(path.as_str()) {
                        append(
                            &mut responses,
                            render(&mut tx, user, node, state, &requested).await?,
                        )?;
                    } else {
                        append(&mut responses, missing(&original))?;
                    }
                }
                ensure!(!seen.is_empty(), "multiget requires resource hrefs");
            }
            "calendar-query" | "addressbook-query" => {
                ensure!(
                    request.name
                        == if namespace == CAL {
                            "calendar-query"
                        } else {
                            "addressbook-query"
                        },
                    precondition(DAV, "supported-report")
                );
                let filter = request
                    .child(namespace, "filter")
                    .context("query requires filter")?;
                let limit = limit(&request, namespace)?;
                let mut count = 0;
                for node in children.values().filter(|node| !node.collection) {
                    let bytes = data(&mut tx, user, node).await?;
                    // The request and each stored resource have separate bounds. Parsing
                    // and recurrence expansion cannot block the async executor.
                    let filter = filter.clone();
                    let matches = tokio::task::spawn_blocking(move || -> Result<bool> {
                        let component = content::parse(&bytes)?;
                        if namespace == CAL {
                            filters::calendar_matches(&component, &filter)
                        } else {
                            filters::card_matches(&component, &filter)
                        }
                    })
                    .await??;
                    if matches {
                        count += 1;
                        ensure!(
                            count <= limit,
                            precondition(namespace, "number-of-matches-within-limits")
                        );
                        append(
                            &mut responses,
                            render(&mut tx, user, node, state, &requested).await?,
                        )?;
                    }
                }
            }
            _ => bail!(precondition(DAV, "supported-report")),
        }
        props::multistatus(&responses, None)
    };
    tx.commit().await?;
    Ok(output)
}

fn validate_data_selection(request: &Node) -> Result<()> {
    if let Some(prop) = request.child(DAV, "prop") {
        for node in prop
            .children()
            .filter(|node| node.is(CAL, "calendar-data") || node.is(CARD, "address-data"))
        {
            let namespace = if node.namespace == CAL { CAL } else { CARD };
            ensure!(
                node.children().next().is_none(),
                precondition(namespace, "supported-filter")
            );
            ensure!(
                node.attributes.is_empty(),
                precondition(
                    namespace,
                    if namespace == CAL {
                        "supported-calendar-data"
                    } else {
                        "supported-address-data"
                    }
                )
            );
        }
    }
    Ok(())
}

fn resource_path(user: &User, href: &str, collection: &str, headers: &HeaderMap) -> Result<String> {
    let path = if href.starts_with('/') {
        href.to_string()
    } else {
        let url = url::Url::parse(href)?;
        ensure!(
            url.scheme() == "https"
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            CoreError::Forbidden
        );
        ensure!(
            headers
                .get(header::HOST)
                .and_then(|value| value.to_str().ok())
                == Some(&url[url::Position::BeforeHost..url::Position::AfterPort]),
            CoreError::Forbidden
        );
        url.path().to_string()
    };
    ensure!(!path.contains(['?', '#']), "invalid resource href");
    let decoded = percent_encoding::percent_decode_str(&path).decode_utf8()?;
    let prefix = format!("/dav/{}/", user.id);
    let relative = decoded.strip_prefix(&prefix).ok_or(CoreError::NotFound)?;
    let relative = crate::config::dav_path(relative)?;
    ensure!(
        relative.rsplit_once('/').map(|pair| pair.0) == Some(collection),
        CoreError::Forbidden
    );
    Ok(relative)
}

fn limit(request: &Node, namespace: &str) -> Result<usize> {
    let value = request
        .child(namespace, "limit")
        .or_else(|| request.child(DAV, "limit"));
    let Some(value) = value else { return Ok(10000) };
    let value: usize = value
        .child(namespace, "nresults")
        .or_else(|| value.child(DAV, "nresults"))
        .context("limit requires nresults")?
        .text()
        .trim()
        .parse()?;
    ensure!(value > 0, "result limit must be positive");
    Ok(value.min(10000))
}

async fn synchronize(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    collection: &Resource,
    state: i64,
    request: &Node,
    requested: &Requested,
    children: &BTreeMap<&str, &Resource>,
) -> Result<String> {
    let level = request
        .child(DAV, "sync-level")
        .context("sync-level is required")?
        .text();
    ensure!(level == "1", precondition(DAV, "sync-traversal-supported"));
    let token = request
        .child(DAV, "sync-token")
        .context("sync-token is required")?
        .text();
    let initial = token.is_empty();
    let since = if initial {
        0
    } else {
        let prefix = format!("urn:solidmailer:sync:{}:{}:", user.sync_id, collection.id);
        let seq: i64 = token
            .strip_prefix(&prefix)
            .ok_or_else(|| precondition(DAV, "valid-sync-token"))?
            .parse()
            .map_err(|_| precondition(DAV, "valid-sync-token"))?;
        ensure!(
            seq >= 0 && seq <= state,
            precondition(DAV, "valid-sync-token")
        );
        seq
    };
    let limit = limit(request, DAV)?;
    if !initial {
        let floor:i64=sqlx::query_scalar("SELECT COALESCE((SELECT floor_seq FROM entity_states WHERE owner_id=$1 AND entity='Dav'),0)").bind(user.id).fetch_one(&mut **tx).await?;
        ensure!(since >= floor, precondition(DAV, "valid-sync-token"));
    }
    let mut changes: Vec<(String, i64)> = if initial {
        children
            .values()
            .map(|node| (node.path.clone(), node.change_seq))
            .collect()
    } else {
        sqlx::query_as("SELECT object_id,max(seq) latest FROM changes WHERE owner_id=$1 AND entity='Dav' AND seq>$2 AND seq<=$3 AND left(object_id,length($4))=$4 AND position('/' IN substring(object_id FROM length($4)+1))=0 GROUP BY object_id ORDER BY latest LIMIT 10001")
            .bind(user.id).bind(since).bind(state).bind(format!("{}/", collection.path)).fetch_all(&mut **tx).await?
    };
    changes.sort_by_key(|(_, seq)| *seq);
    let truncated = changes.len() > limit;
    changes.truncate(limit);
    let end = if truncated {
        changes.last().context("empty sync page")?.1
    } else {
        state
    };
    let mut responses = String::new();
    for (path, _) in changes {
        if let Some(node) = children.get(path.as_str()) {
            append(
                &mut responses,
                render(tx, user, node, state, requested).await?,
            )?;
        } else {
            append(&mut responses, missing(&props::href(user, &path, false)))?;
        }
    }
    if truncated {
        append(
            &mut responses,
            format!(
                "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status><d:error><d:number-of-matches-within-limits/></d:error></d:response>",
                xml::escape(&props::href(user, &collection.path, true))
            ),
        )?;
    }
    Ok(props::multistatus(
        &responses,
        Some(&props::token(user, collection.id, end)),
    ))
}

async fn data(tx: &mut Transaction<'_, Postgres>, user: &User, node: &Resource) -> Result<Vec<u8>> {
    // XML entity escaping expands content by at most six bytes per source byte.
    ensure!(
        node.size >= 0 && node.size <= (MAX_RESPONSE / 6) as i64,
        precondition(DAV, "number-of-matches-within-limits")
    );
    Ok(
        sqlx::query_scalar("SELECT content FROM dav_nodes WHERE owner_id=$1 AND id=$2")
            .bind(user.id)
            .bind(node.id)
            .fetch_one(&mut **tx)
            .await?,
    )
}
async fn render(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    node: &Resource,
    state: i64,
    requested: &Requested,
) -> Result<String> {
    let needs_data = requested.properties.iter().any(|(namespace, name)| {
        (namespace == CAL && name == "calendar-data")
            || (namespace == CARD && name == "address-data")
    });
    let content = if needs_data && !node.collection {
        Some(data(tx, user, node).await?)
    } else {
        None
    };
    let text = content.as_deref().map(std::str::from_utf8).transpose()?;
    Ok(props::response(
        user,
        Target::Resource(node),
        state,
        requested,
        text,
    ))
}
fn append(output: &mut String, value: String) -> Result<()> {
    ensure!(
        output
            .len()
            .checked_add(value.len())
            .is_some_and(|size| size <= MAX_RESPONSE - 1024),
        precondition(DAV, "number-of-matches-within-limits")
    );
    output.push_str(&value);
    Ok(())
}
fn missing(href: &str) -> String {
    format!(
        "<d:response><d:href>{}</d:href><d:status>HTTP/1.1 404 Not Found</d:status></d:response>",
        xml::escape(href)
    )
}
