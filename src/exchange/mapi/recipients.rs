//! Recipient rows retain native row IDs and additional columns independently
//! of the MIME address lists. A header fingerprint rejects stale metadata.
use super::{
    properties::{self, Input, Properties, Value},
    rop::Failure,
    wire::{Reader, Writer, malformed},
};
use crate::{
    config,
    core::{App, CoreError},
    exchange::discovery,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

const MAX_ROWS: usize = 1000;
const MAX_COLUMNS: usize = 64;
#[derive(Clone)]
enum Text {
    Unicode(String),
    Ansi(Vec<u8>),
}
impl Text {
    fn read(input: &mut Reader<'_>, unicode: bool) -> Result<Self> {
        if unicode {
            Ok(Self::Unicode(input.unicode(32768)?))
        } else {
            Ok(Self::Ansi(input.string8(65535)?.to_vec()))
        }
    }
    fn decode(&self, codepage: u32) -> Result<String> {
        match self {
            Self::Unicode(text) => Ok(text.clone()),
            Self::Ansi(bytes) => properties::string8(bytes, codepage),
        }
    }
}
#[derive(Clone)]
struct Raw {
    flags: u16,
    prefix: u8,
    display_type: u8,
    dn: Option<String>,
    address_type: Option<String>,
    email: Option<Text>,
    name: Option<Text>,
    simple: Option<Text>,
    transmittable: Option<Text>,
    values: Vec<(u32, Input)>,
}
pub(super) struct Changes {
    columns: Vec<u32>,
    rows: Vec<(u32, u8, Option<Raw>)>,
}
impl Changes {
    pub fn parse(input: &mut Reader<'_>) -> Result<Self> {
        let count = input.u16()? as usize;
        ensure!(count <= MAX_COLUMNS, malformed());
        let mut columns = Vec::with_capacity(count);
        for _ in 0..count {
            columns.push(input.u32()?);
        }
        let count = input.u16()? as usize;
        ensure!(count <= MAX_ROWS, malformed());
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            let id = input.u32()?;
            let kind = input.byte()?;
            let bytes = input.binary16(65535)?;
            if bytes.is_empty() {
                rows.push((id, kind, None));
                continue;
            }
            let mut row = Reader::new(bytes);
            let flags = row.u16()?;
            let typ = flags & 7;
            let (prefix, display_type, dn) = if typ == 1 {
                (row.byte()?, row.byte()?, Some(row.ascii(4096)?.to_string()))
            } else {
                (0, 0, None)
            };
            if matches!(typ, 6 | 7) {
                row.binary16(65535)?;
                row.binary16(65535)?;
            }
            let address_type = if typ == 0 && flags & 0x8000 != 0 {
                Some(row.ascii(64)?.to_string())
            } else {
                None
            };
            let unicode = flags & 0x200 != 0;
            let email = if flags & 8 != 0 {
                Some(Text::read(&mut row, unicode)?)
            } else {
                None
            };
            let name = if flags & 0x10 != 0 {
                Some(Text::read(&mut row, unicode)?)
            } else {
                None
            };
            let simple = if flags & 0x400 != 0 {
                Some(Text::read(&mut row, unicode)?)
            } else {
                None
            };
            let transmittable = if flags & 0x20 != 0 {
                Some(Text::read(&mut row, unicode)?)
            } else {
                None
            };
            let count = row.u16()? as usize;
            ensure!(count <= columns.len(), malformed());
            let flagged = row.byte()?;
            ensure!(flagged <= 1, malformed());
            let mut values = Vec::with_capacity(count);
            for tag in columns.iter().take(count) {
                let mut typ = *tag as u16;
                if typ == 0 {
                    typ = row.u16()?;
                }
                let flag = if flagged == 1 { row.byte()? } else { 0 };
                match flag {
                    0 => values.push((
                        (*tag & 0xffff0000) | u32::from(typ),
                        properties::input(&mut row, typ)?,
                    )),
                    1 => (),
                    0xa => {
                        row.u32()?;
                    }
                    _ => return Err(malformed()),
                }
            }
            row.finish()?;
            rows.push((
                id,
                kind,
                Some(Raw {
                    flags,
                    prefix,
                    display_type,
                    dn,
                    address_type,
                    email,
                    name,
                    simple,
                    transmittable,
                    values,
                }),
            ));
        }
        Ok(Self { columns, rows })
    }
    pub async fn normalize(&self, app: &App, codepage: u32) -> Result<Vec<(u32, Option<Row>)>> {
        ensure!(
            self.columns.iter().all(|tag| !matches!(
                tag >> 16,
                0x3001 | 0x3002 | 0x3003 | 0x0fff | 0x0ff6 | 0x0c15 | 0x300b | 0x3a40 | 0x3a20
            )),
            Failure(0x80070057)
        );
        let mut ids = BTreeSet::new();
        for (_, _, row) in &self.rows {
            if let Some(raw) = row {
                if let Some(id) = raw.directory_id()? {
                    ids.insert(id);
                }
            }
        }
        let directory: BTreeMap<Uuid, String> = if ids.is_empty() {
            BTreeMap::new()
        } else {
            sqlx::query_as::<_, (Uuid, String)>(
                "SELECT id,email FROM users WHERE id=ANY($1) AND active",
            )
            .bind(ids.into_iter().collect::<Vec<_>>())
            .fetch_all(&app.pool)
            .await?
            .into_iter()
            .collect()
        };
        let mut normalized = Vec::with_capacity(self.rows.len());
        for (id, kind, raw) in &self.rows {
            let Some(raw) = raw else {
                normalized.push((*id, None));
                continue;
            };
            ensure!(
                matches!(kind & 0xf, 1..=3) && kind & !0x93 == 0,
                Failure(0x80070057)
            );
            ensure!(matches!(raw.flags & 7, 0 | 1 | 3), Failure(0x80040102));
            ensure!(
                raw.address_type
                    .as_ref()
                    .is_none_or(|value| value.eq_ignore_ascii_case("SMTP")),
                Failure(0x80040102)
            );
            let mut props = BTreeMap::new();
            for (tag, input) in &raw.values {
                if matches!(*tag as u16, 1 | 0xa) {
                    continue;
                }
                let value = match input {
                    Input::Value(value) => value.clone(),
                    Input::String8(bytes) => Value::Text(properties::string8(bytes, codepage)?),
                    Input::Other => return Err(Failure(0x80040102).into()),
                };
                props.insert((tag & 0xffff0000) | u32::from(value.kind()), value);
            }
            let email = if let Some(email) = raw.directory_id()?.and_then(|id| directory.get(&id)) {
                email.clone()
            } else if let Some(Value::Text(email)) = props.get(&0x39fe001f) {
                email.clone()
            } else if raw.flags & 7 != 1 {
                raw.email
                    .as_ref()
                    .ok_or(Failure(0x8004010f))?
                    .decode(codepage)?
            } else {
                return Err(Failure(0x8004010f).into());
            };
            let email = config::transport_email(&email).map_err(|_| Failure(0x80070057))?;
            let decode = |value: &Option<Text>| -> Result<Option<String>> {
                let value = value
                    .as_ref()
                    .map(|value| value.decode(codepage))
                    .transpose()?;
                ensure!(
                    value.as_ref().is_none_or(|value| value.len() <= 4096
                        && !value.chars().any(|c| c.is_control() && c != '\t')),
                    Failure(0x80070057)
                );
                Ok(value)
            };
            let name = decode(&raw.name)?
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| email.clone());
            if props.contains_key(&0x39fe001f) {
                props.insert(0x39fe001f, Value::Text(email.clone()));
            }
            let x500 = raw
                .dn
                .as_ref()
                .map(|_| raw.full_dn())
                .transpose()?
                .map(|dn| (dn, raw.display_type));
            normalized.push((
                *id,
                Some(Row {
                    id: *id,
                    kind: *kind,
                    email,
                    name,
                    x500,
                    simple: decode(&raw.simple)?,
                    transmittable: decode(&raw.transmittable)?,
                    different_transport: raw.flags & 0x80 != 0,
                    no_rich: raw.flags & 0x100 != 0,
                    props,
                }),
            ));
        }
        Ok(normalized)
    }
}
impl Raw {
    fn full_dn(&self) -> Result<String> {
        let prefix = "/o=solidMailer/ou=Servers/cn=Recipients/cn=";
        let used = self.prefix as usize;
        ensure!(used <= prefix.len(), Failure(0x80070057));
        Ok(format!(
            "{}{}",
            &prefix[..used],
            self.dn.as_deref().unwrap_or_default()
        ))
    }
    fn directory_id(&self) -> Result<Option<Uuid>> {
        if self.dn.is_none() {
            return Ok(None);
        }
        let dn = self.full_dn()?;
        let prefix = discovery::legacy_dn(Uuid::nil());
        let prefix = &prefix[..prefix.len() - 32];
        if dn
            .get(..prefix.len())
            .is_some_and(|value| value.eq_ignore_ascii_case(prefix))
        {
            Ok(Uuid::parse_str(&dn[prefix.len()..]).ok())
        } else {
            Ok(None)
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Row {
    pub id: u32,
    pub kind: u8,
    pub email: String,
    pub name: String,
    x500: Option<(String, u8)>,
    simple: Option<String>,
    transmittable: Option<String>,
    different_transport: bool,
    no_rich: bool,
    props: BTreeMap<u32, Value>,
}
impl Row {
    /// Full properties for FastTransfer, including stored custom columns and
    /// the directory identity represented by the compact RecipientRow fields.
    pub fn properties(&self) -> Result<Properties> {
        let mut props = Properties::default();
        for (tag, value) in &self.props {
            props.put((tag >> 16) as u16, value.clone());
        }
        props.put(0x3000, Value::Int(self.id));
        props.put(0x0c15, Value::Int(u32::from(self.kind)));
        props.put(0x3001, Value::Text(self.name.clone()));
        props.put(0x39fe, Value::Text(self.email.clone()));
        props.put(
            0x3a20,
            Value::Text(self.transmittable.as_ref().unwrap_or(&self.name).clone()),
        );
        props.put(0x3a40, Value::Bool(!self.no_rich));
        if let Some((dn, display)) = &self.x500 {
            props.put(0x3002, Value::Text("EX".into()));
            props.put(0x3003, Value::Text(dn.clone()));
            props.put(0x3900, Value::Int(u32::from(*display)));
            if props.value(0x0fff0102, true).is_none() {
                props.put(
                    0x0fff,
                    Value::Binary(super::identifiers::directory_entry(
                        dn,
                        u32::from(*display),
                    )?),
                );
            }
            props.put(
                0x300b,
                Value::Binary(format!("EX:{}\0", dn.to_ascii_uppercase()).into_bytes()),
            );
        } else {
            props.put(0x3002, Value::Text("SMTP".into()));
            props.put(0x3003, Value::Text(self.email.clone()));
            props.put(0x3900, Value::Int(0));
            if props.value(0x0fff0102, true).is_none() {
                props.put(
                    0x0fff,
                    Value::Binary(super::senders::one_off(&self.name, &self.email)?),
                );
            }
            props.put(
                0x300b,
                Value::Binary(format!("SMTP:{}\0", self.email.to_ascii_uppercase()).into_bytes()),
            );
        }
        if let Some(simple) = &self.simple {
            props.put(0x39ff, Value::Text(simple.clone()));
        }
        Ok(props)
    }
    fn smtp(id: u32, kind: u8, email: &str, name: &str) -> Self {
        Self {
            id,
            kind,
            email: email.into(),
            name: name.into(),
            x500: None,
            simple: None,
            transmittable: None,
            different_transport: false,
            no_rich: false,
            props: BTreeMap::new(),
        }
    }
    pub fn memory(&self) -> usize {
        512 + self.email.len()
            + self.name.len()
            + self.x500.as_ref().map_or(0, |(dn, _)| dn.len())
            + self.simple.as_ref().map_or(0, String::len)
            + self.transmittable.as_ref().map_or(0, String::len)
            + self
                .props
                .values()
                .map(|value| {
                    64 + match value {
                        Value::Text(text) => text.len(),
                        Value::Binary(bytes) | Value::ServerId(bytes) => bytes.len(),
                        _ => 0,
                    }
                })
                .sum::<usize>()
    }
    fn write(&self, columns: &[u32], codepage: u32, maximum: usize) -> Result<Vec<u8>> {
        let mut out = Writer::new(maximum.min(65535));
        let mut flags = if self.x500.is_some() { 1 } else { 3 } | 0x258;
        if self.simple.is_some() {
            flags |= 0x400;
        }
        if self.transmittable.is_some() {
            flags = (flags & !0x40) | 0x20;
        }
        if self.different_transport {
            flags |= 0x80;
        }
        if self.no_rich {
            flags |= 0x100;
        }
        out.u16(flags)?;
        if let Some((dn, display)) = &self.x500 {
            out.byte(0)?;
            out.byte(*display)?;
            out.ascii(dn)?;
        }
        out.unicode(&self.email)?;
        out.unicode(&self.name)?;
        if let Some(value) = &self.simple {
            out.unicode(value)?;
        }
        if let Some(value) = &self.transmittable {
            out.unicode(value)?;
        }
        out.u16(columns.len() as u16)?;
        let mut props = Properties::default();
        for (tag, value) in &self.props {
            props.put((tag >> 16) as u16, value.clone());
        }
        props.put(0x3000, Value::Int(self.id));
        out.raw(&props.row(columns, true, codepage, 0, out.remaining())?)?;
        Ok(out.finish())
    }
}
#[derive(Clone, Default)]
pub(super) struct Set(pub BTreeMap<u32, Row>);
#[derive(Serialize, Deserialize)]
struct Stored {
    version: u8,
    fingerprint: String,
    rows: Vec<Row>,
}
fn fingerprint(headers: &Json) -> String {
    crate::auth::digest(
        &json!({"to":headers["to"],"cc":headers["cc"],"bcc":headers["bcc"]}).to_string(),
    )
}
impl Set {
    pub fn load(headers: &Json, stored: Option<&Json>) -> Result<Self> {
        if let Some(stored) = stored {
            let stored: Stored = serde_json::from_value(stored.clone())?;
            if stored.version == 1 && stored.fingerprint == fingerprint(headers) {
                let mut rows = BTreeMap::new();
                for row in stored.rows {
                    ensure!(rows.insert(row.id, row).is_none(), CoreError::Quota);
                }
                return Ok(Self(rows));
            }
        }
        let mut rows = BTreeMap::new();
        for (kind, key) in [(1, "to"), (2, "cc"), (3, "bcc")] {
            for value in headers[key].as_array().into_iter().flatten() {
                let id = u32::try_from(rows.len()).map_err(|_| CoreError::Quota)?;
                let email = value["email"].as_str().unwrap_or_default();
                let name = value["name"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .unwrap_or(email);
                rows.insert(id, Row::smtp(id, kind, email, name));
                ensure!(rows.len() <= u16::MAX as usize, CoreError::Quota);
            }
        }
        Ok(Self(rows))
    }
    pub fn apply(&mut self, clear: bool, changes: &BTreeMap<u32, Option<Row>>) -> Result<()> {
        if clear {
            self.0.clear();
        }
        for (id, row) in changes {
            if let Some(row) = row {
                self.0.insert(*id, row.clone());
            } else {
                self.0.remove(id);
            }
        }
        ensure!(self.0.len() <= MAX_ROWS, CoreError::Quota);
        Ok(())
    }
    pub fn columns(&self) -> Result<Vec<u32>> {
        let mut tags: BTreeSet<_> = self
            .0
            .values()
            .flat_map(|row| row.props.keys().copied())
            .collect();
        if self
            .0
            .keys()
            .enumerate()
            .any(|(index, id)| index as u32 != *id)
        {
            tags.insert(0x30000003);
        }
        ensure!(tags.len() <= MAX_COLUMNS, CoreError::Quota);
        Ok(tags.into_iter().collect())
    }
    pub fn write(
        &self,
        start: u32,
        read: bool,
        columns: &[u32],
        codepage: u32,
        out: &mut Writer,
    ) -> Result<u8> {
        if read {
            ensure!(
                self.0.contains_key(&start) || start == 0 && !self.0.is_empty(),
                Failure(0x8004010f)
            );
        }
        let mut count = 0;
        for (id, row) in self.0.range(start..).take(255) {
            let overhead = if read { 11 } else { 7 };
            let maximum = out.remaining().saturating_sub(overhead);
            let Ok(bytes) = row.write(columns, codepage, maximum) else {
                break;
            };
            if read {
                out.u32(*id)?;
            }
            out.byte(row.kind)?;
            out.u16(codepage as u16)?;
            out.u16(0)?;
            out.u16(bytes.len() as u16)?;
            out.raw(&bytes)?;
            count += 1;
        }
        ensure!(!read || count > 0, Failure(0x47d));
        Ok(count)
    }
    pub fn composition(&self, value: &mut Json) {
        for (kind, key) in [(1, "to"), (2, "cc"), (3, "bcc")] {
            value[key] = Json::Array(
                self.0
                    .values()
                    .filter(|row| row.kind & 0xf == kind)
                    .map(|row| json!({"name":row.name,"email":row.email}))
                    .collect(),
            );
        }
    }
    pub fn display(&self, props: &mut Properties) {
        for (kind, id) in [(1, 0x0e04), (2, 0x0e03), (3, 0x0e02)] {
            props.put(
                id,
                Value::Text(
                    self.0
                        .values()
                        .filter(|row| row.kind & 0xf == kind)
                        .map(|row| row.name.as_str())
                        .collect::<Vec<_>>()
                        .join("; "),
                ),
            );
        }
    }
    pub fn stored(&self, headers: &Json) -> Result<Json> {
        Ok(serde_json::to_value(Stored {
            version: 1,
            fingerprint: fingerprint(headers),
            rows: self.0.values().cloned().collect(),
        })?)
    }
    pub async fn save(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        owner: Uuid,
        id: Uuid,
    ) -> Result<()> {
        let headers: Json =
            sqlx::query_scalar("SELECT headers FROM messages WHERE owner_id=$1 AND id=$2")
                .bind(owner)
                .bind(id)
                .fetch_one(&mut **tx)
                .await?;
        let stored = self.stored(&headers)?;
        sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT owner_id,'message',id,id,change_seq,jsonb_build_object('mapiRecipients',$3::jsonb) FROM messages WHERE owner_id=$1 AND id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=exchange_objects.properties||EXCLUDED.properties")
            .bind(owner).bind(id).bind(stored).execute(&mut **tx).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn row_identity_follows_address_content_and_not_unrelated_mime_headers() {
        let headers = json!({"to":[{"email":"MixedLocal@example.test","name":"Recipient"}],"cc":[],"bcc":[],"subject":"Before"});
        let mut rows = Set::load(&headers, None).unwrap();
        let mut row = rows.0.remove(&0).unwrap();
        row.id = 71;
        row.props.insert(0x5ff70102, Value::Binary(vec![0, 255, 1]));
        rows.0.insert(71, row);
        let stored = rows.stored(&headers).unwrap();
        let mut changed = headers.clone();
        changed["subject"] = "After".into();
        let restored = Set::load(&changed, Some(&stored)).unwrap();
        assert!(restored.0.contains_key(&71));
        assert!(
            matches!(&restored.0[&71].props[&0x5ff70102],Value::Binary(bytes) if bytes==&[0,255,1])
        );
        assert_eq!(restored.columns().unwrap(), [0x30000003, 0x5ff70102]);
        changed["to"][0]["email"] = "replacement@example.test".into();
        let replaced = Set::load(&changed, Some(&stored)).unwrap();
        assert_eq!(replaced.0.len(), 1);
        assert_eq!(replaced.0[&0].email, "replacement@example.test");
        assert!(replaced.0[&0].props.is_empty());
    }
}
