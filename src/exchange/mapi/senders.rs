//! Sender properties share MIME addresses, with protected directory links for
//! native producers. EntryIDs describe an identity; they never grant send-as.
use super::{
    identifiers,
    properties::{Properties, Value},
    rop::Failure,
    wire::{Reader, Writer},
};
use crate::{exchange::discovery, model::User};
use anyhow::{Result, ensure};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use sqlx::{Acquire, Postgres, Transaction};
use std::collections::BTreeMap;
use uuid::Uuid;

const ONE_OFF: &[u8; 16] = &[
    0x81, 0x2b, 0x1f, 0xa4, 0xbe, 0xa3, 0x10, 0x19, 0x9d, 0x6e, 0, 0xdd, 1, 0x0f, 0x54, 2,
];
const DIRECTORY: &[u8; 16] = &[
    0xdc, 0xa7, 0x40, 0xc8, 0xc0, 0x42, 0x10, 0x1a, 0xb4, 0xb9, 8, 0, 0x2b, 0x2f, 0xe1, 0x82,
];
enum Entry {
    Directory(String),
    Ephemeral(Uuid, u32),
    Named(String, String, String),
}
fn entry(bytes: &[u8], codepage: u32) -> Result<Entry> {
    let mut input = Reader::new(bytes);
    let flags = input.u32()?;
    let provider = input.take(16)?;
    let value = if flags == 0x87 {
        ensure!(input.u32()? == 1, Failure(0x80070057));
        input.u32()?;
        let id = input.u32()?;
        ensure!(id >= 16, Failure(0x80070057));
        Entry::Ephemeral(Uuid::from_bytes_le(provider.try_into()?), id)
    } else {
        ensure!(flags == 0, Failure(0x80070057));
        if provider == DIRECTORY {
            ensure!(input.u32()? == 1, Failure(0x80070057));
            input.u32()?;
            Entry::Directory(input.ascii(1024)?.to_owned())
        } else {
            ensure!(
                provider == ONE_OFF && input.u16()? == 0,
                Failure(0x80040102)
            );
            // Microsoft MAPIStubLibrary/include/MAPIDefS.h defines
            // MAPI_ONE_OFF_UNICODE=0x8000 (16-bit Intel-order flags).
            let unicode = input.u16()? & 0x8000 != 0;
            let mut text = || -> Result<String> {
                if unicode {
                    input.unicode(1024)
                } else {
                    super::properties::string8(input.string8(4096)?, codepage)
                }
            };
            let name = text()?;
            let kind = text()?;
            let address = text()?;
            ensure!(
                !name.chars().any(char::is_control) && name.len() <= 1024,
                Failure(0x80070057)
            );
            ensure!(
                kind.eq_ignore_ascii_case("SMTP") || kind.eq_ignore_ascii_case("EX"),
                Failure(0x80040102)
            );
            Entry::Named(name, kind, address)
        }
    };
    input.finish()?;
    Ok(value)
}
pub(super) fn one_off(name: &str, email: &str) -> Result<Vec<u8>> {
    let mut out = Writer::new(65535);
    out.u32(0)?;
    out.raw(ONE_OFF)?;
    out.u16(0)?;
    out.u16(0x8001)?;
    out.unicode(name)?;
    out.unicode("SMTP")?;
    out.unicode(email)?;
    Ok(out.finish())
}
fn search(bytes: &[u8]) -> Result<(String, String)> {
    let mut input = Reader::new(bytes);
    let text = input.ascii(1024)?;
    let (kind, address) = text.split_once(':').ok_or(Failure(0x80070057))?;
    ensure!(
        kind.eq_ignore_ascii_case("SMTP") || kind.eq_ignore_ascii_case("EX"),
        Failure(0x80040102)
    );
    ensure!(
        !address.is_empty() && !address.chars().any(char::is_control),
        Failure(0x80070057)
    );
    let result = (kind.to_owned(), address.to_owned());
    input.finish()?;
    Ok(result)
}
pub(super) fn field(id: u16) -> bool {
    matches!(
        id,
        0x0041
            | 0x0042
            | 0x003b
            | 0x0064
            | 0x0065
            | 0x5d02
            | 0x0c19
            | 0x0c1a
            | 0x0c1d
            | 0x0c1e
            | 0x0c1f
            | 0x5d01
    )
}
pub(super) fn valid(id: u16, kind: u16, value: &Value, codepage: u32) -> bool {
    match (id, kind, value) {
        (0x0041 | 0x0c19, 0x102, Value::Binary(bytes)) => {
            bytes.len() <= 4096 && entry(bytes, codepage).is_ok()
        }
        (0x003b | 0x0c1d, 0x102, Value::Binary(bytes)) => search(bytes).is_ok(),
        (
            0x0042 | 0x0064 | 0x0065 | 0x5d02 | 0x0c1a | 0x0c1e | 0x0c1f | 0x5d01,
            0x1e | 0x1f,
            Value::Text(text),
        ) => {
            !text.chars().any(char::is_control)
                && text.len()
                    <= if matches!(id, 0x0042 | 0x0c1a) {
                        256
                    } else {
                        512
                    }
                && (!matches!(id, 0x0064 | 0x0c1e)
                    || text.eq_ignore_ascii_case("SMTP")
                    || text.eq_ignore_ascii_case("EX"))
                && (!matches!(id, 0x5d02 | 0x5d01) || crate::config::email(text).is_ok())
        }
        _ => false,
    }
}
#[derive(Clone, Copy)]
pub(super) struct Links {
    from: Option<Uuid>,
    actual: Option<Uuid>,
}
impl Links {
    pub fn stored(self, headers: &Json) -> Json {
        json!({"hash":fingerprint(headers),"from":self.from,"actual":self.actual})
    }
}
fn address<'a>(headers: &'a Json, key: &str) -> Option<&'a str> {
    headers[key].as_array()?.first()?["email"].as_str()
}
fn fingerprint(headers: &Json) -> String {
    let from = address(headers, "from")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let actual = address(headers, "sender")
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| from.clone());
    let bytes = serde_json::to_vec(&[from, actual]).expect("address array");
    format!("{:x}", Sha256::digest(bytes))
}
fn name(value: &Json) -> &str {
    value["name"]
        .as_str()
        .filter(|v| !v.is_empty())
        .or(value["email"].as_str())
        .unwrap_or_default()
}
fn role(props: &mut Properties, ids: [u16; 6], name: &str, email: &str, link: Option<Uuid>) {
    let [eid, key, display, kind, address, smtp] = ids;
    let (addr_type, addr, entry) = if let Some(owner) = link {
        (
            "EX",
            discovery::legacy_dn(owner),
            identifiers::address_entry(owner),
        )
    } else {
        ("SMTP", email.to_owned(), one_off(name, email))
    };
    props.put(display, Value::Text(name.into()));
    props.put(kind, Value::Text(addr_type.into()));
    props.put(address, Value::Text(addr.clone()));
    props.put(smtp, Value::Text(email.into()));
    props.put(
        eid,
        entry.map(Value::Binary).unwrap_or(Value::TooLarge(0x102)),
    );
    props.put(
        key,
        Value::Binary(format!("{addr_type}:{}\0", addr.to_ascii_uppercase()).into_bytes()),
    );
}
pub(super) fn project(props: &mut Properties, headers: &Json, stored: Option<&Json>) {
    let stored =
        stored.filter(|value| value["hash"].as_str() == Some(fingerprint(headers).as_str()));
    let link = |key: &str| {
        stored
            .and_then(|v| v[key].as_str())
            .and_then(|v| Uuid::parse_str(v).ok())
    };
    let from = headers["from"].as_array().and_then(|v| v.first());
    let actual = headers["sender"]
        .as_array()
        .and_then(|v| v.first())
        .or(from);
    if let Some(from) = from {
        role(
            props,
            [0x0041, 0x003b, 0x0042, 0x0064, 0x0065, 0x5d02],
            name(from),
            from["email"].as_str().unwrap_or_default(),
            link("from"),
        );
    }
    if let Some(actual) = actual {
        role(
            props,
            [0x0c19, 0x0c1d, 0x0c1a, 0x0c1e, 0x0c1f, 0x5d01],
            name(actual),
            actual["email"].as_str().unwrap_or_default(),
            link("actual"),
        );
    }
}
async fn directory(tx: &mut Transaction<'_, Postgres>, dn: &str) -> Result<(Uuid, String, String)> {
    let prefix = discovery::legacy_dn(Uuid::nil());
    let prefix = &prefix[..prefix.len() - 32];
    ensure!(
        dn.get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix)),
        Failure(0x8004010f)
    );
    let id = Uuid::parse_str(&dn[prefix.len()..]).map_err(|_| Failure(0x8004010f))?;
    sqlx::query_as("SELECT u.id,u.email,u.display_name FROM users u JOIN domains d ON d.name=u.domain WHERE u.id=$1 AND u.active AND d.active")
        .bind(id).fetch_optional(&mut **tx).await?.ok_or_else(||Failure(0x8004010f).into())
}
async fn target(
    tx: &mut Transaction<'_, Postgres>,
    kind: &str,
    value: &str,
) -> Result<(String, Option<Uuid>, Option<String>)> {
    if kind.eq_ignore_ascii_case("SMTP") {
        Ok((
            crate::config::email(value).map_err(|_| Failure(0x80070057))?,
            None,
            None,
        ))
    } else {
        let (id, email, name) = directory(tx, value).await?;
        Ok((email, Some(id), Some(name)))
    }
}
pub(super) async fn change(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    value: &mut Json,
    changes: &BTreeMap<u16, Value>,
    codepage: u32,
    new: bool,
) -> Result<Option<Links>> {
    if !new && !changes.keys().any(|id| field(*id)) {
        return Ok(None);
    }
    let text = |id| match changes.get(&id) {
        Some(Value::Text(s)) => Some(s.as_str()),
        _ => None,
    };
    let base = value["from"]
        .as_array()
        .and_then(|v| v.first())
        .cloned()
        .unwrap_or(json!({}));
    let mut hints = Vec::new();
    if let Some(email) = text(0x5d02) {
        hints.push(target(tx, "SMTP", email).await?);
    }
    if let Some(addr) = text(0x0065) {
        hints.push(target(tx, text(0x0064).unwrap_or("SMTP"), addr).await?);
    }
    if let Some(Value::Binary(bytes)) = changes.get(&0x0041) {
        let resolved = match entry(bytes, codepage)? {
            Entry::Directory(dn) => target(tx, "EX", &dn).await?,
            Entry::Named(name, kind, addr) => {
                let (email, link, dir_name) = target(tx, &kind, &addr).await?;
                let display = if name.is_empty() {
                    dir_name.unwrap_or_default()
                } else {
                    name
                };
                (email, link, Some(display))
            }
            Entry::Ephemeral(guid, id) => {
                let expected: Uuid =
                    sqlx::query_scalar("SELECT nspi_guid FROM settings WHERE singleton")
                        .fetch_one(&mut **tx)
                        .await?;
                ensure!(guid == expected, Failure(0x8004010f));
                let (owner, email, name): (Uuid, String, String) = sqlx::query_as("SELECT u.id,u.email,u.display_name FROM users u JOIN domains d ON d.name=u.domain WHERE u.nspi_id=$1 AND u.active AND d.active")
                    .bind(i64::from(id)).fetch_optional(&mut **tx).await?.ok_or(Failure(0x8004010f))?;
                (email, Some(owner), Some(name))
            }
        };
        hints.push(resolved);
    }
    if let Some(Value::Binary(bytes)) = changes.get(&0x003b) {
        let (kind, addr) = search(bytes)?;
        hints.push(target(tx, &kind, &addr).await?);
    }
    if hints.is_empty() {
        hints.push(target(tx, "SMTP", base["email"].as_str().unwrap_or(&user.email)).await?);
    }
    let email = hints[0].0.clone();
    ensure!(hints.iter().all(|h| h.0 == email), Failure(0x80070057));
    let link = hints
        .iter()
        .find_map(|h| h.1)
        .or_else(|| (email == user.email).then_some(user.id));
    let suggested = hints
        .iter()
        .find_map(|h| h.2.as_deref())
        .filter(|s| !s.is_empty());
    let display = text(0x0042)
        .or(suggested)
        .or_else(|| base["name"].as_str())
        .unwrap_or_default();
    value["from"] = json!([{"email":email,"name":display}]);
    // Actual-sender fields belong to the transport. Client-supplied fields
    // are advisory; the represented author and actual actor remain distinct,
    // including when their addresses match but their display names differ.
    value["sender"] = json!([{"email":user.email,"name":user.display_name}]);
    Ok(Some(Links {
        from: link,
        actual: Some(user.id),
    }))
}
pub(super) async fn persist(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    links: Links,
) -> Result<()> {
    let headers: Json =
        sqlx::query_scalar("SELECT headers FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(owner)
            .bind(id)
            .fetch_one(&mut **tx)
            .await?;
    let stored = links.stored(&headers);
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT owner_id,'message',id,id,change_seq,jsonb_build_object('mapiSenders',$3::jsonb) FROM messages WHERE owner_id=$1 AND id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=exchange_objects.properties||EXCLUDED.properties").bind(owner).bind(id).bind(stored).execute(&mut **tx).await?;
    Ok(())
}
pub(super) async fn preview(
    app: &crate::core::App,
    user: &User,
    props: &mut Properties,
    changes: &BTreeMap<u16, Value>,
    codepage: u32,
    new: bool,
) -> Result<()> {
    if !new && !changes.keys().any(|id| field(*id)) {
        return Ok(());
    }
    let text = |tag| match props.value(tag, true) {
        Some((_, Value::Text(s))) => Some(s.clone()),
        _ => None,
    };
    let mut value = json!({"from":[{"email":text(0x5d02001f).unwrap_or_else(||user.email.clone()),"name":text(0x0042001f).unwrap_or_else(||user.display_name.clone())}]});
    let mut connection = super::editors::SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("sender preview connection")
        .begin()
        .await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    let links = change(&mut tx, user, &mut value, changes, codepage, new)
        .await?
        .expect("sender changes");
    tx.commit().await?;
    connection.complete = true;
    let stored = json!({"hash":fingerprint(&value),"from":links.from,"actual":links.actual});
    project(props, &value, Some(&stored));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn directory_links_cannot_relabel_changed_mime_addresses() {
        let owner = Uuid::new_v4();
        let mut headers = json!({"from":[{"email":"alias@example.test","name":"Alias 📨"}],"sender":[{"email":"owner@example.test","name":"Submitting account"}]});
        let links = json!({"hash":fingerprint(&headers),"from":null,"actual":owner});
        let mut props = Properties::default();
        project(&mut props, &headers, Some(&links));
        assert!(matches!(props.value(0x0042001f,true),Some((_,Value::Text(s))) if s=="Alias 📨"));
        assert!(
            matches!(props.value(0x0c1a001f,true),Some((_,Value::Text(s))) if s=="Submitting account")
        );
        assert!(matches!(props.value(0x0064001f,true),Some((_,Value::Text(s))) if s=="SMTP"));
        assert!(matches!(props.value(0x0c1e001f,true),Some((_,Value::Text(s))) if s=="EX"));
        headers["sender"][0]["name"] = "New display name".into();
        project(&mut props, &headers, Some(&links));
        assert!(matches!(props.value(0x0c1e001f,true),Some((_,Value::Text(s))) if s=="EX"));
        assert!(
            matches!(props.value(0x0c1a001f,true),Some((_,Value::Text(s))) if s=="New display name")
        );
        headers["sender"][0]["email"] = "other@example.test".into();
        project(&mut props, &headers, Some(&links));
        assert!(matches!(props.value(0x0c1e001f,true),Some((_,Value::Text(s))) if s=="SMTP"));
        assert!(
            matches!(props.value(0x0c1f001f,true),Some((_,Value::Text(s))) if s=="other@example.test")
        );
        assert!(
            matches!(props.value(0x0c190102,true),Some((_,Value::Binary(bytes))) if bytes==&one_off("New display name","other@example.test").unwrap())
        );
    }
    #[test]
    fn sender_entryids_accept_sdk_unicode_and_directory_layouts_and_reject_trailing_data() {
        let bytes = one_off("Alias 📨", "alias@example.test").unwrap();
        assert_eq!(&bytes[20..24], &[0, 0, 1, 0x80]);
        assert!(
            matches!(entry(&bytes,1252).unwrap(),Entry::Named(name,kind,address) if name=="Alias 📨" && kind=="SMTP" && address=="alias@example.test")
        );
        let mut ansi = vec![0; 4];
        ansi.extend_from_slice(ONE_OFF);
        ansi.extend_from_slice(&[0, 0, 1, 0]);
        ansi.extend_from_slice(b"Alias caf\xe9\0SMTP\0alias@example.test\0");
        assert!(
            matches!(entry(&ansi,1252).unwrap(),Entry::Named(name,kind,address) if name=="Alias café" && kind=="SMTP" && address=="alias@example.test")
        );
        let owner = Uuid::new_v4();
        let bytes = identifiers::address_entry(owner).unwrap();
        assert!(
            matches!(entry(&bytes,1252).unwrap(),Entry::Directory(dn) if dn==discovery::legacy_dn(owner))
        );
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(entry(&extra, 1252).is_err());
        let mut wrong = bytes;
        wrong[4] ^= 1;
        assert!(entry(&wrong, 1252).is_err());
        assert!(search(b"SMTP:owner@example.test\0ignored").is_err());
        assert!(search(b"SMTP:owner@example.test\0").is_ok());
    }
}
