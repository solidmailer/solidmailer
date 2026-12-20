//! Import an explicit collection. Never forward credentials to redirects,
//! a different origin, a sibling collection, or a non-public address.
use super::*;
use crate::dav::{content, store::Conditions};
use reqwest::{Client, Response, Url};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn collection(raw: &str) -> Result<Url> {
    let mut url = Url::parse(raw).map_err(|_| invalid("Enter the HTTPS collection URL"))?;
    ensure!(
        url.scheme() == "https"
            && url.domain().is_some()
            && url.port_or_known_default() == Some(443)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        invalid("Use an HTTPS collection on port 443 without embedded login or query parameters")
    );
    if !url.path().ends_with('/') {
        url.path_segments_mut()
            .map_err(|_| invalid("Expected a collection"))?
            .push("");
    }
    Ok(url)
}
pub(super) struct Item {
    pub(super) url: Url,
    pub(super) key: String,
    pub(super) etag: String,
}
async fn limited(mut r: Response, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    while let Some(chunk) = r.chunk().await? {
        ensure!(
            data.len() + chunk.len() <= limit,
            invalid("DAV response exceeds the item or collection limit")
        );
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}
pub(super) fn parse(base: &Url, raw: &[u8], calendar: bool) -> Result<Vec<Item>> {
    let root = crate::xml::parse(raw)?;
    ensure!(
        root.is("DAV:", "multistatus"),
        "Expected a DAV collection listing"
    );
    let mut items = Vec::new();
    let mut keys = BTreeSet::new();
    let mut proper = false;
    for response in root.children().filter(|n| n.is("DAV:", "response")) {
        let href = response
            .child("DAV:", "href")
            .context("Missing href")?
            .text();
        let url = base.join(&href)?;
        ensure!(
            url.origin() == base.origin()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "Unsafe DAV resource"
        );
        let props = response
            .children()
            .filter(|n| {
                n.is("DAV:", "propstat")
                    && n.child("DAV:", "status")
                        .is_some_and(|s| s.text().split_whitespace().nth(1) == Some("200"))
            })
            .filter_map(|s| s.child("DAV:", "prop"))
            .collect::<Vec<_>>();
        let kind = props
            .iter()
            .find_map(|p| p.child("DAV:", "resourcetype"))
            .context("Missing resource type")?;
        if url.path().trim_end_matches('/') == base.path().trim_end_matches('/') {
            proper = if calendar {
                kind.child("urn:ietf:params:xml:ns:caldav", "calendar")
                    .is_some()
            } else {
                kind.child("urn:ietf:params:xml:ns:carddav", "addressbook")
                    .is_some()
            };
            continue;
        }
        if kind.child("DAV:", "collection").is_some() {
            continue;
        }
        let relative = url
            .path()
            .strip_prefix(base.path())
            .context("Outside collection")?;
        let decoded = percent_encoding::percent_decode_str(relative).decode_utf8()?;
        ensure!(
            !decoded.is_empty()
                && !decoded.contains(['/', '\\'])
                && !matches!(decoded.as_ref(), "." | "..")
                && !decoded.chars().any(char::is_control),
            "Invalid resource path"
        );
        let etag = props
            .iter()
            .find_map(|p| p.child("DAV:", "getetag"))
            .context("DAV item has no ETag")?
            .text();
        ensure!(!etag.is_empty() && etag.len() <= 512, "Invalid ETag");
        let key = hex::encode(Sha256::digest(url.as_str()));
        ensure!(keys.insert(key.clone()), "Duplicate DAV resource");
        items.push(Item { key, url, etag });
    }
    ensure!(proper, "Select a calendar or address book collection");
    Ok(items)
}
async fn listing(p: &Request) -> Result<(Client, Vec<Item>)> {
    let base = collection(&p.server)?;
    let http = crate::transport::https(&base)
        .await
        .map_err(|_| invalid("Check HTTPS and the public DAV hostname"))?;
    let res=http.request(reqwest::Method::from_bytes(b"PROPFIND")?,base.clone()).header("Depth","1")
        .basic_auth(&p.username,Some(p.password.as_str())).header("Content-Type","application/xml")
        .body(r#"<D:propfind xmlns:D="DAV:"><D:prop><D:resourcetype/><D:getetag/></D:prop></D:propfind>"#)
        .send().await.map_err(|_|invalid("DAV connection failed. Check TLS and the collection URL."))?;
    ensure!(
        res.status() == 207,
        invalid(format!(
            "DAV listing returned HTTP {}. Check the URL and login.",
            res.status().as_u16()
        ))
    );
    let items=parse(&base,&limited(res,8*1024*1024).await?,p.kind=="calendar")
        .map_err(|_|invalid("Check the collection type, DAV response, ETags and item paths. Use a single calendar or address book URL."))?;
    Ok((http, items))
}
pub(super) async fn discover(p: &Request) -> Result<Vec<Folder>> {
    let (_, items) = listing(p).await?;
    Ok(vec![Folder {
        folder: format!("{} items", items.len()),
        destination: if p.kind == "contacts" {
            "addressbooks/default".into()
        } else {
            "calendars/default".into()
        },
    }])
}
pub(super) async fn write(
    run: &Run<'_>,
    item: &Item,
    bytes: Vec<u8>,
    calendar: bool,
) -> Result<()> {
    let (meta, ext, mime) = if calendar {
        (content::calendar(&bytes), "ics", "text/calendar")
    } else {
        (content::card(&bytes), "vcf", "text/vcard")
    };
    let meta = meta.map_err(|_| {
        invalid("An item is missing required iCalendar or vCard data. Check its UID and format.")
    })?;
    let path = format!(
        "{}/{}.{ext}",
        run.destination,
        hex::encode(Sha256::digest(meta.uid.as_bytes()))
    );
    let mut tx = run.app.pool.begin().await?;
    run.check(&mut tx).await?;
    let prior: Option<(Uuid, String)> = sqlx::query_as(
        "SELECT local_id,digest FROM migration_items WHERE source_id=$1 AND remote_key=$2",
    )
    .bind(run.id)
    .bind(&item.key)
    .fetch_optional(&mut *tx)
    .await?;
    let local: Option<(Uuid, String)> =
        sqlx::query_as("SELECT id,etag FROM dav_nodes WHERE owner_id=$1 AND path=$2")
            .bind(run.owner)
            .bind(&path)
            .fetch_optional(&mut *tx)
            .await?;
    let digest = hex::encode(Sha256::digest(&bytes));
    let mut change = None;
    let id = if let Some((id, _)) = local.as_ref().filter(|(_, tag)| *tag == digest) {
        *id
    } else {
        ensure!(local == prior, CoreError::Conflict);
        let pre = match prior {
            None => Conditions {
                if_none_match: Some("*".into()),
                ..Default::default()
            },
            Some((_, etag)) => Conditions {
                if_match: Some(format!("\"{etag}\"")),
                ..Default::default()
            },
        };
        let (w, seq) = run
            .app
            .dav_put_tx(&mut tx, run.owner, &path, bytes, mime, &pre, false)
            .await?;
        change = Some(seq);
        w.id
    };
    sqlx::query("INSERT INTO migration_items(source_id,remote_key,remote_etag,local_id,digest) VALUES($1,$2,$3,$4,$5)
        ON CONFLICT(source_id,remote_key) DO UPDATE SET remote_etag=$3,local_id=$4,digest=$5")
        .bind(run.id).bind(&item.key).bind(&item.etag).bind(id).bind(digest).execute(&mut *tx).await?;
    tx.commit().await?;
    if let Some(seq) = change {
        run.app.notify(run.owner, seq, "Dav");
    }
    Ok(())
}
pub(super) async fn sync(run: &Run<'_>, p: &Request) -> Result<Value> {
    let (http, items) = listing(p).await?;
    let records:Vec<(String,String,bool)>=sqlx::query_as("SELECT i.remote_key,i.remote_etag,EXISTS(SELECT FROM dav_nodes d WHERE d.id=i.local_id AND d.owner_id=$2 AND d.etag=i.digest)
        FROM migration_items i WHERE i.source_id=$1 AND i.remote_key=ANY($3)")
        .bind(run.id).bind(run.owner).bind(items.iter().map(|i|i.key.as_str()).collect::<Vec<_>>()).fetch_all(&run.app.pool).await?;
    let known = records
        .into_iter()
        .map(|(key, tag, ok)| (key, (tag, ok)))
        .collect::<BTreeMap<_, _>>();
    let mut copied = 0;
    let mut verified = 0;
    let mut more = false;
    for (number, item) in items.iter().enumerate() {
        if let Some((tag, ok)) = known.get(&item.key)
            && tag == &item.etag
        {
            if *ok {
                verified += 1;
            }
            continue;
        }
        if copied == BATCH {
            more = true;
            continue;
        }
        let res = http
            .get(item.url.clone())
            .basic_auth(&p.username, Some(p.password.as_str()))
            .send()
            .await
            .map_err(|_| {
                invalid(format!(
                    "DAV download {} interrupted. Retry this collection.",
                    number + 1
                ))
            })?;
        ensure!(
            res.status() == 200
                && res
                    .headers()
                    .get("etag")
                    .is_some_and(|e| e.as_bytes() == item.etag.as_bytes()),
            invalid(format!(
                "DAV item {} is unavailable or changed. Run another sync.",
                number + 1
            ))
        );
        let data = limited(res, run.app.config.max_message_bytes).await?;
        write(run, item, data, p.kind == "calendar").await?;
        verified += 1;
        copied += 1;
    }
    run.progress(verified, items.len() as i64, more).await
}
#[test]
fn rejects_unrelated_or_nested_urls() {
    let base = collection("https://old.example.org/dav/people").unwrap();
    assert_eq!(base.path(), "/dav/people/");
    for url in [
        "http://old.example.org/",
        "https://user:pass@old.example.org/",
        "https://old.example.org:8443/",
    ] {
        assert!(collection(url).is_err());
    }
    let mut body=r#"<multistatus xmlns="DAV:"><response><href>/dav/people/</href><propstat><prop><resourcetype><collection/><addressbook xmlns="urn:ietf:params:xml:ns:carddav"/></resourcetype></prop><status>HTTP/1.1 200 OK</status></propstat></response><response><href>ITEM</href><propstat><prop><resourcetype/><getetag>"e1"</getetag></prop><status>HTTP/1.1 200 OK</status></propstat></response></multistatus>"#.to_string();
    assert_eq!(
        parse(&base, body.replace("ITEM", "person.vcf").as_bytes(), false)
            .unwrap()
            .len(),
        1
    );
    for url in ["https://other.example.org/b", "../a", "x%2Fy", "/outside/b"] {
        assert!(parse(&base, body.replace("ITEM", url).as_bytes(), false).is_err());
    }
    body.clear();
}
