//! MS-OXCMAPIHTTP 2.2.5 / MS-OXNSPI: live directory reads and name resolution.
//! Directory identities are separate from mailbox object IDs and credentials.
use super::{
    editors::SavingConnection,
    identifiers,
    properties::{Input, Value},
    session::Fault,
    wire::{Reader, Writer, malformed},
};
use crate::{
    core::{self, App, CoreError},
    exchange::discovery,
};
use anyhow::{Result, ensure};
use sqlx::{Acquire, Postgres, Transaction};
use std::collections::BTreeMap;
use uuid::Uuid;
mod filter;
mod templates;

const MAX_REPLY: usize = 1024 * 1024;
const NOT_FOUND: u32 = 0x8004010f;
const UNSUPPORTED: u32 = 0x80040102;
const DEFAULT_COLUMNS: &[u32] = &[
    0xfffd0003, 0x0ffe0003, 0x39000003, 0x3001001e, 0x3a08001e, 0x3a18001e, 0x3a19001e,
];
const VISIBLE: &str = "FROM users u JOIN domains d ON d.name=u.domain WHERE u.active AND d.active";
const ORDER: &str =
    "lower(u.display_name) COLLATE sm_nspi_display_name,u.email COLLATE \"C\",u.nspi_id";
// $1 is always the caller's decision to request proxy addresses, not SQL text.
const PERSON: &str = "SELECT u.id,u.nspi_id,u.email,u.display_name,CASE WHEN $1::boolean THEN ARRAY(SELECT a.address FROM aliases a JOIN domains ad ON ad.name=split_part(a.address,'@',2) WHERE a.owner_id=u.id AND ad.active ORDER BY a.address) ELSE ARRAY[]::text[] END aliases FROM users u JOIN domains d ON d.name=u.domain WHERE u.active AND d.active";

#[derive(Debug, thiserror::Error)]
#[error("address book operation could not be completed")]
struct Error(u32);
#[derive(Clone, Copy)]
pub(super) struct Stat([u32; 9]);
impl Stat {
    fn default_for(codepage: u32) -> Self {
        Self([0, 0, 0, 0, 0, 0, codepage, 1033, 1033])
    }
    fn read(input: &mut Reader<'_>) -> Result<Option<Self>> {
        if input.byte()? == 0 {
            return Ok(None);
        }
        let mut fields = [0; 9];
        for field in &mut fields {
            *field = input.u32()?;
        }
        Ok(Some(Self(fields)))
    }
    fn write(self, out: &mut Writer) -> Result<()> {
        for field in self.0 {
            out.u32(field)?;
        }
        Ok(())
    }
    fn validate(self) -> Result<()> {
        ensure!(self.0[0] == 0, Error(UNSUPPORTED));
        ensure!(self.0[1] == 0, Error(0x80040405));
        ensure!(matches!(self.0[6], 0 | 1252 | 65001), Error(0x8004011e));
        ensure!(matches!(self.0[8], 0 | 1033), Error(0x8004011f));
        Ok(())
    }
    fn codepage(self) -> u32 {
        if self.0[6] == 0 { 1252 } else { self.0[6] }
    }
}
enum Op {
    Props(Option<Vec<u32>>),
    Rows {
        ids: Vec<u32>,
        count: u32,
        columns: Vec<u32>,
    },
    Special(Option<u32>),
    Template(templates::Request),
    Resolve {
        names: Vec<String>,
        columns: Vec<u32>,
    },
    Dns(Vec<String>),
    Columns,
    PropList(u32),
    Update(bool),
    Compare(u32, u32),
    Seek {
        target: Option<(u32, Input)>,
        ids: Option<Vec<u32>>,
        columns: Option<Vec<u32>>,
    },
    Resort(Option<Vec<u32>>),
    Matches {
        filter: Option<filter::Restriction>,
        _property: Option<(Uuid, u32)>,
        count: u32,
        columns: Option<Vec<u32>>,
    },
}
pub(super) struct Request {
    flags: u32,
    state: Option<Stat>,
    op: Op,
}
fn optional_columns(input: &mut Reader<'_>) -> Result<Option<Vec<u32>>> {
    if input.byte()? == 0 {
        return Ok(None);
    }
    let count = input.u32()? as usize;
    ensure!(count <= 128, malformed());
    Ok(Some(
        (0..count)
            .map(|_| input.u32())
            .collect::<Result<Vec<_>>>()?,
    ))
}
fn columns(input: &mut Reader<'_>) -> Result<Vec<u32>> {
    Ok(optional_columns(input)?.unwrap_or_else(|| DEFAULT_COLUMNS.to_vec()))
}
fn optional_ids(input: &mut Reader<'_>) -> Result<Option<Vec<u32>>> {
    if input.byte()? == 0 {
        return Ok(None);
    }
    let count = input.u32()? as usize;
    ensure!(count <= 4096, malformed());
    Ok(Some(
        (0..count).map(|_| input.u32()).collect::<Result<_>>()?,
    ))
}
// Address-book values have presence bytes and 32-bit binary lengths. They
// cannot be decoded by the mailbox ROP property decoder without adaptation.
fn input_value(input: &mut Reader<'_>, kind: u16) -> Result<Input> {
    if matches!(kind, 0x1e | 0x1f | 0x102) || kind & 0x1000 != 0 {
        match input.byte()? {
            0 => return Ok(Input::Other),
            0xff => {}
            _ => return Err(malformed()),
        }
    }
    if kind & 0x1000 != 0 {
        let scalar = kind & !0x1000;
        ensure!(
            matches!(
                scalar,
                2 | 3 | 4 | 5 | 6 | 7 | 0x14 | 0x1e | 0x1f | 0x40 | 0x48 | 0x102
            ),
            malformed()
        );
        let count = input.u32()? as usize;
        ensure!(count <= 4096, malformed());
        for _ in 0..count {
            input_value(input, scalar)?;
        }
        return Ok(Input::Other);
    }
    Ok(match kind {
        0x1f => Input::Value(Value::Text(input.unicode(1024)?)),
        0x1e => Input::String8(input.string8(4096)?.to_vec()),
        0x102 => {
            let len = input.u32()? as usize;
            ensure!(len <= 65536, malformed());
            Input::Value(Value::Binary(input.take(len)?.to_vec()))
        }
        _ => super::properties::input(input, kind)?,
    })
}
fn names(input: &mut Reader<'_>, unicode: bool) -> Result<Vec<String>> {
    if input.byte()? == 0 {
        return Ok(Vec::new());
    }
    let count = input.u32()? as usize;
    ensure!(count <= 256, malformed());
    (0..count)
        .map(|_| {
            if unicode {
                input.unicode(1024)
            } else {
                Ok(input.ascii(1024)?.to_owned())
            }
        })
        .collect()
}
pub(super) fn supports(kind: &str) -> bool {
    matches!(
        kind,
        "GetProps"
            | "QueryRows"
            | "ResolveNames"
            | "DNToMId"
            | "GetSpecialTable"
            | "QueryColumns"
            | "GetPropList"
            | "UpdateStat"
            | "CompareMIds"
            | "SeekEntries"
            | "ResortRestriction"
            | "GetMatches"
            | "GetTemplateInfo"
    )
}
pub(super) fn prepare(kind: &str, body: &[u8]) -> Result<Request> {
    let parse = || -> Result<Request> {
        let mut input = Reader::new(body);
        let mut flags = input.u32()?;
        let state = if matches!(
            kind,
            "GetProps"
                | "QueryRows"
                | "ResolveNames"
                | "GetSpecialTable"
                | "UpdateStat"
                | "CompareMIds"
                | "SeekEntries"
                | "ResortRestriction"
                | "GetMatches"
        ) {
            Stat::read(&mut input)?
        } else {
            None
        };
        let op = match kind {
            "GetProps" => Op::Props(optional_columns(&mut input)?),
            "QueryRows" => {
                let count = input.u32()? as usize;
                ensure!(count <= 4096, malformed());
                let ids = (0..count)
                    .map(|_| input.u32())
                    .collect::<Result<Vec<_>>>()?;
                Op::Rows {
                    ids,
                    count: input.u32()?,
                    columns: columns(&mut input)?,
                }
            }
            "GetSpecialTable" => Op::Special(if input.byte()? != 0 {
                Some(input.u32()?)
            } else {
                None
            }),
            "GetTemplateInfo" => {
                let display = input.u32()?;
                let dn = if input.byte()? != 0 {
                    Some(input.ascii(1024)?.to_owned())
                } else {
                    None
                };
                let codepage = input.u32()?;
                let locale = input.u32()?;
                super::transport::auxiliary(&mut input)?;
                input.finish()?;
                return Ok(Request {
                    flags,
                    state: Some(Stat::default_for(codepage)),
                    op: Op::Template(templates::Request {
                        display,
                        dn,
                        locale,
                    }),
                });
            }
            "ResolveNames" => {
                let columns = columns(&mut input)?;
                Op::Resolve {
                    names: names(&mut input, true)?,
                    columns,
                }
            }
            "DNToMId" => Op::Dns(names(&mut input, false)?),
            "QueryColumns" => {
                flags = input.u32()?;
                Op::Columns
            }
            "GetPropList" => {
                let id = input.u32()?;
                let codepage = input.u32()?;
                super::transport::auxiliary(&mut input)?;
                input.finish()?;
                return Ok(Request {
                    flags,
                    state: Some(Stat::default_for(codepage)),
                    op: Op::PropList(id),
                });
            }
            "UpdateStat" => Op::Update(input.byte()? != 0),
            "CompareMIds" => Op::Compare(input.u32()?, input.u32()?),
            "SeekEntries" => {
                let target = if input.byte()? == 0 {
                    None
                } else {
                    let tag = input.u32()?;
                    Some((tag, input_value(&mut input, tag as u16)?))
                };
                Op::Seek {
                    target,
                    ids: optional_ids(&mut input)?,
                    columns: optional_columns(&mut input)?,
                }
            }
            "ResortRestriction" => Op::Resort(optional_ids(&mut input)?),
            "GetMatches" => {
                // NSPI calls this pReserved; it does not restrict Filter's
                // container. Validate its framing without changing search scope.
                optional_ids(&mut input)?;
                input.u32()?;
                let filter = if input.byte()? == 0 {
                    None
                } else {
                    Some(filter::Restriction::read(&mut input)?)
                };
                let property = if input.byte()? == 0 {
                    None
                } else {
                    Some((
                        Uuid::from_bytes_le(input.take(16)?.try_into()?),
                        input.u32()?,
                    ))
                };
                Op::Matches {
                    filter,
                    _property: property,
                    count: input.u32()?,
                    columns: optional_columns(&mut input)?,
                }
            }
            _ => return Err(Fault(5).into()),
        };
        super::transport::auxiliary(&mut input)?;
        input.finish()?;
        Ok(Request { flags, state, op })
    };
    ensure!(supports(kind), Fault(5));
    parse().map_err(|_| Fault(12).into())
}

#[derive(Clone)]
enum Property {
    Scalar(Value),
    Strings(Vec<String>),
}
impl Property {
    fn kind(&self) -> u16 {
        match self {
            Self::Scalar(v) => v.kind(),
            Self::Strings(_) => 0x101f,
        }
    }
    fn write(&self, out: &mut Writer, kind: u16, codepage: u32) -> Result<()> {
        match self {
            Self::Scalar(Value::Binary(bytes)) => {
                out.byte(0xff)?;
                out.u32(bytes.len() as u32)?;
                out.raw(bytes)
            }
            Self::Scalar(value) => {
                if matches!(kind, 0x1e | 0x1f) {
                    out.byte(0xff)?;
                }
                value.write(out, kind, codepage)
            }
            Self::Strings(values) => {
                out.byte(0xff)?;
                out.u32(values.len() as u32)?;
                for value in values {
                    out.byte(0xff)?;
                    Value::Text(value.clone()).write(out, kind & !0x1000, codepage)?;
                }
                Ok(())
            }
        }
    }
}
type Props = BTreeMap<u16, Property>;
fn put(props: &mut Props, id: u16, value: Value) {
    props.insert(id, Property::Scalar(value));
}
fn cell(props: &Props, tag: u32, codepage: u32) -> (u16, Vec<u8>, bool) {
    let wanted = tag as u16;
    if let Some(value) = props.get(&((tag >> 16) as u16)) {
        let kind = if wanted == 0 { value.kind() } else { wanted };
        if kind == value.kind() || matches!((value.kind(), kind), (0x1f, 0x1e) | (0x101f, 0x101e)) {
            let mut out = Writer::new(262144);
            if value.write(&mut out, kind, codepage).is_ok() {
                return (kind, out.finish(), false);
            }
            return (0xa, 0x8007000eu32.to_le_bytes().to_vec(), true);
        }
    }
    (0xa, NOT_FOUND.to_le_bytes().to_vec(), true)
}
fn tagged(out: &mut Writer, props: &Props, tags: &[u32], codepage: u32) -> Result<bool> {
    out.u32(tags.len() as u32)?;
    let mut errors = false;
    for tag in tags {
        let (kind, bytes, error) = cell(props, *tag, codepage);
        errors |= error;
        out.u32((tag & 0xffff0000) | u32::from(kind))?;
        out.raw(&bytes)?;
    }
    Ok(errors)
}
fn row(props: &Props, tags: &[u32], codepage: u32) -> Result<Vec<u8>> {
    let mut out = Writer::new(MAX_REPLY);
    out.byte(1)?;
    for tag in tags {
        let (kind, bytes, error) = cell(props, *tag, codepage);
        if *tag as u16 == 0 {
            out.u16(kind)?;
        }
        out.byte(if error { 0xa } else { 0 })?;
        out.raw(&bytes)?;
    }
    Ok(out.finish())
}
fn tag_array(out: &mut Writer, tags: &[u32]) -> Result<()> {
    out.u32(tags.len() as u32)?;
    for tag in tags {
        out.u32(*tag)?;
    }
    Ok(())
}
fn all_tags(props: &Props, unicode: bool) -> Vec<u32> {
    props
        .iter()
        .map(|(id, value)| {
            let kind = match value.kind() {
                0x1f if !unicode => 0x1e,
                0x101f if !unicode => 0x101e,
                kind => kind,
            };
            (u32::from(*id) << 16) | u32::from(kind)
        })
        .collect()
}
#[derive(sqlx::FromRow)]
struct Person {
    id: Uuid,
    nspi_id: i64,
    email: String,
    display_name: String,
    aliases: Vec<String>,
}
impl Person {
    fn properties(self, guid: Uuid, ephemeral: bool) -> Result<Props> {
        let mut props = Props::new();
        let dn = discovery::legacy_dn(self.id);
        let entry = identifiers::address_entry(self.id)?;
        let id = self.nspi_id as u32;
        let eid = if ephemeral {
            let mut out = Writer::new(32);
            out.u32(0x87)?;
            out.guid(guid)?;
            out.u32(1)?;
            out.u32(0)?;
            out.u32(id)?;
            out.finish()
        } else {
            entry.clone()
        };
        for (tag, bytes) in [(0x0fff, eid), (0x0ff9, entry.clone()), (0x3902, entry)] {
            put(&mut props, tag, Value::Binary(bytes));
        }
        // MS-OXOABK 2.2.3.6: an instance key is the four-byte NSPI MID,
        // distinct from the permanent EntryID used by record/template keys.
        put(&mut props, 0x0ff6, Value::Binary(id.to_le_bytes().to_vec()));
        put(
            &mut props,
            0x300b,
            Value::Binary(format!("EX:{}\0", dn.to_ascii_uppercase()).into_bytes()),
        );
        for (tag, value) in [
            (0x3001, self.display_name.clone()),
            (0x3a20, self.display_name),
            (0x3002, "EX".into()),
            (0x3003, dn.clone()),
            (0x8c36, dn),
            (0x39fe, self.email.clone()),
            (
                0x3a00,
                self.email.split('@').next().unwrap_or_default().into(),
            ),
        ] {
            put(&mut props, tag, Value::Text(value));
        }
        for (tag, value) in [
            (0x0ffe, 6),
            (0x3900, 0),
            (0x3905, 0),
            (0x3f08, 0),
            (0xfffd, id),
        ] {
            put(&mut props, tag, Value::Int(value));
        }
        put(&mut props, 0x3a40, Value::Bool(false));
        put(&mut props, 0x3000, Value::Int(id));
        props.insert(
            0x800f,
            Property::Strings(
                std::iter::once(format!("SMTP:{}", self.email))
                    .chain(self.aliases.into_iter().map(|a| format!("smtp:{a}")))
                    .collect(),
            ),
        );
        Ok(props)
    }
}
fn gal() -> Result<Props> {
    let mut props = Props::new();
    let entry = identifiers::directory_entry("/", 0x100)?;
    put(&mut props, 0x0fff, Value::Binary(entry));
    put(&mut props, 0x3600, Value::Int(1 | 8));
    put(&mut props, 0x3005, Value::Int(0));
    put(&mut props, 0xfffd, Value::Int(0));
    put(
        &mut props,
        0x3001,
        Value::Text("Global Address List".into()),
    );
    put(&mut props, 0xfffb, Value::Bool(false));
    Ok(props)
}
fn proxy_columns(columns: &[u32]) -> bool {
    columns.iter().any(|tag| tag >> 16 == 0x800f)
}
async fn person(tx: &mut Transaction<'_, Postgres>, id: u32, aliases: bool) -> Result<Person> {
    let query = format!("{PERSON} AND u.nspi_id=$2");
    sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(aliases)
        .bind(i64::from(id))
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| Error(NOT_FOUND).into())
}
async fn position(
    tx: &mut Transaction<'_, Postgres>,
    stat: Stat,
    current: bool,
) -> Result<(u32, u32)> {
    stat.validate()?;
    let query = format!("SELECT count(*) {VISIBLE}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .fetch_one(&mut **tx)
        .await?;
    let total = u32::try_from(total).map_err(|_| Error(0x8007000e))?;
    let start = match stat.0[2] {
        0 => 0,
        2 => total,
        1 if current => {
            if stat.0[5] == 0 {
                0
            } else {
                (u64::from(stat.0[4]) * u64::from(total) / u64::from(stat.0[5]))
                    .min(u64::from(total)) as u32
            }
        }
        id => {
            let query = format!(
                "SELECT p FROM (SELECT u.nspi_id,(row_number() OVER(ORDER BY {ORDER})-1) p {VISIBLE}) ranked WHERE nspi_id=$1"
            );
            let pos: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
                .bind(i64::from(id))
                .fetch_optional(&mut **tx)
                .await?;
            pos.ok_or(Error(NOT_FOUND))? as u32
        }
    };
    Ok((
        (i64::from(start) + i64::from(stat.0[3] as i32)).clamp(0, i64::from(total)) as u32,
        total,
    ))
}
async fn stat_at(
    tx: &mut Transaction<'_, Postgres>,
    mut stat: Stat,
    pos: u32,
    total: u32,
) -> Result<Stat> {
    stat.0[3] = 0;
    stat.0[4] = pos;
    stat.0[5] = total;
    stat.0[2] = if pos >= total {
        2
    } else {
        let query = format!("SELECT u.nspi_id {VISIBLE} ORDER BY {ORDER} LIMIT 1 OFFSET $1");
        let id: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .bind(i64::from(pos))
            .fetch_one(&mut **tx)
            .await?;
        id as u32
    };
    Ok(stat)
}
async fn dn_id(tx: &mut Transaction<'_, Postgres>, name: &str) -> Result<Option<u32>> {
    let prefix = discovery::legacy_dn(Uuid::nil());
    let prefix = &prefix[..prefix.len() - 32];
    if !name
        .get(..prefix.len())
        .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
    {
        return Ok(None);
    }
    let Ok(owner) = Uuid::parse_str(&name[prefix.len()..]) else {
        return Ok(None);
    };
    let query = format!("SELECT u.nspi_id {VISIBLE} AND u.id=$1");
    let id: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(owner)
        .fetch_optional(&mut **tx)
        .await?;
    Ok(id.map(|id| id as u32))
}
async fn resolve(tx: &mut Transaction<'_, Postgres>, name: &str) -> Result<Vec<u32>> {
    if let Some(id) = dn_id(tx, name).await? {
        return Ok(vec![id]);
    }
    let name = name.trim();
    let name = if name
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case("=SMTP:"))
    {
        name[6..].trim()
    } else {
        name
    };
    if name.is_empty() {
        return Ok(Vec::new());
    }
    let query = format!(
        "SELECT u.nspi_id {VISIBLE} AND (u.email=lower($1) OR EXISTS(SELECT 1 FROM aliases a JOIN domains ad ON ad.name=split_part(a.address,'@',2) WHERE a.owner_id=u.id AND ad.active AND a.address=lower($1))) LIMIT 2"
    );
    let mut ids: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(name)
        .fetch_all(&mut **tx)
        .await?;
    if ids.is_empty() {
        let prefix = format!(
            "{}%",
            name.to_lowercase()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_")
        );
        let query = format!(
            "SELECT u.nspi_id {VISIBLE} AND (lower(u.display_name) LIKE $1 OR u.email LIKE $1 OR EXISTS(SELECT 1 FROM aliases a JOIN domains ad ON ad.name=split_part(a.address,'@',2) WHERE a.owner_id=u.id AND ad.active AND a.address LIKE $1)) ORDER BY {ORDER} LIMIT 2"
        );
        ids = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
            .bind(prefix)
            .fetch_all(&mut **tx)
            .await?;
    }
    Ok(ids.into_iter().map(|id| id as u32).collect())
}
// Restrict before sorting, without materializing unrelated directory entries
// or comparing UTF-8 bytes in Rust. Keep duplicate explicit rows in input order.
async fn ordered_ids(
    tx: &mut Transaction<'_, Postgres>,
    ids: &[u32],
    target: &str,
) -> Result<Vec<(u32, bool)>> {
    let query = format!(
        "SELECT u.nspi_id,lower(u.display_name) COLLATE sm_nspi_display_name >= lower($2::text) COLLATE sm_nspi_display_name fits FROM unnest($1::bigint[]) WITH ORDINALITY e(id,ordinality) JOIN users u ON u.nspi_id=e.id JOIN domains d ON d.name=u.domain WHERE u.active AND d.active ORDER BY {ORDER},e.ordinality"
    );
    let rows: Vec<(i64, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(ids.iter().map(|id| i64::from(*id)).collect::<Vec<_>>())
        .bind(target)
        .fetch_all(&mut **tx)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, fits)| (id as u32, fits))
        .collect())
}
async fn seek(
    tx: &mut Transaction<'_, Postgres>,
    mut stat: Stat,
    guid: Uuid,
    target: &Option<(u32, Input)>,
    ids: &Option<Vec<u32>>,
    columns: &Option<Vec<u32>>,
) -> Result<Data> {
    ensure!(stat.0[0] == 0, Error(0x80004005));
    stat.validate()?;
    let Some((tag, value)) = target else {
        return Err(Error(0x80004005).into());
    };
    ensure!(matches!(*tag, 0x3001001e | 0x3001001f), Error(0x80004005));
    let text = match value {
        Input::Value(Value::Text(s)) => s.clone(),
        Input::String8(bytes) => super::properties::string8(bytes, stat.codepage())?,
        _ => return Err(Error(0x80004005).into()),
    };
    let mut rows = None;
    if let Some(ids) = ids {
        let sorted = ordered_ids(tx, ids, &text).await?;
        ensure!(
            sorted.iter().map(|v| v.0).eq(ids.iter().copied()),
            Error(0x80004005)
        );
        let pos = sorted.iter().position(|v| v.1).ok_or(Error(NOT_FOUND))?;
        stat.0[2] = ids[pos];
        stat.0[4] = pos as u32;
        stat.0[5] = ids.len() as u32;
        if let Some(columns) = columns {
            // Explicit-table seeks must return the entire remaining table,
            // rather than silently truncating it to an ordinary page.
            ensure!(ids.len() - pos <= 128, Error(0x80040403));
            let mut props = Vec::new();
            for id in &ids[pos..] {
                props.push(
                    person(tx, *id, proxy_columns(columns))
                        .await?
                        .properties(guid, true)?,
                );
            }
            rows = Some(props);
        }
    } else {
        let query = format!(
            "SELECT count(*) FILTER(WHERE lower(u.display_name) COLLATE sm_nspi_display_name < lower($1::text) COLLATE sm_nspi_display_name),count(*) {VISIBLE}"
        );
        let (pos, total): (i64, i64) = sqlx::query_as(sqlx::AssertSqlSafe(query))
            .bind(&text)
            .fetch_one(&mut **tx)
            .await?;
        ensure!(pos < total, Error(NOT_FOUND));
        let total = u32::try_from(total).map_err(|_| Error(0x8007000e))?;
        let delta = stat.0[3];
        stat = stat_at(tx, stat, pos as u32, total).await?;
        stat.0[3] = delta;
        if let Some(columns) = columns {
            let query = format!("{PERSON} ORDER BY {ORDER} LIMIT 128 OFFSET $2");
            let people: Vec<Person> = sqlx::query_as(sqlx::AssertSqlSafe(query))
                .bind(proxy_columns(columns))
                .bind(pos)
                .fetch_all(&mut **tx)
                .await?;
            rows = Some(
                people
                    .into_iter()
                    .map(|p| p.properties(guid, true))
                    .collect::<Result<_>>()?,
            );
        }
    }
    Ok(Data::Seek(stat, rows))
}
enum Data {
    Props(Props),
    Rows(Stat, Vec<Props>),
    Special(Vec<Props>),
    Resolve(Vec<u32>, Vec<Props>),
    Ids(Vec<u32>),
    Columns(Vec<u32>),
    Update(Stat, i32),
    Comparison(i32),
    Seek(Stat, Option<Vec<Props>>),
    Resorted(Stat, Vec<u32>),
    Matches(Stat, Vec<u32>, Option<Vec<Props>>),
}
impl Request {
    async fn read(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        stat: Stat,
        guid: Uuid,
    ) -> Result<Data> {
        match &self.op {
            Op::Dns(names) => {
                let mut ids = Vec::new();
                for name in names {
                    ids.push(dn_id(tx, name).await?.unwrap_or(0));
                }
                Ok(Data::Ids(ids))
            }
            Op::Special(version) => {
                ensure!(
                    matches!(stat.0[6], 0 | 1252 | 65001)
                        || (self.flags & 6 == 4 && stat.0[6] == 1200),
                    Error(0x8004011e)
                );
                let rows = if self.flags & 2 != 0 {
                    if matches!(stat.0[7], 0 | 1033) {
                        vec![templates::creation()?]
                    } else {
                        Vec::new()
                    }
                } else if *version == Some(1) {
                    Vec::new()
                } else {
                    vec![gal()?]
                };
                Ok(Data::Special(rows))
            }
            Op::Template(request) => Ok(Data::Props(request.properties(self.flags, stat.0[6])?)),
            Op::Props(columns) => {
                stat.validate()?;
                Ok(Data::Props(
                    person(
                        tx,
                        stat.0[2],
                        columns.as_ref().is_none_or(|tags| proxy_columns(tags)),
                    )
                    .await?
                    .properties(guid, self.flags & 2 != 0)?,
                ))
            }
            Op::PropList(id) => {
                ensure!(
                    matches!(stat.0[6], 0 | 1200 | 1252 | 65001),
                    Error(0x8004011e)
                );
                let props = person(tx, *id, true).await?.properties(guid, false)?;
                Ok(Data::Columns(all_tags(&props, stat.0[6] == 1200)))
            }
            Op::Columns => {
                // Advertise the property schema, even when the directory is empty.
                let mut sample = Person {
                    id: Uuid::nil(),
                    nspi_id: 256,
                    email: "sample@example.test".into(),
                    display_name: String::new(),
                    aliases: Vec::new(),
                }
                .properties(guid, false)?;
                for (id, value) in gal()? {
                    sample.entry(id).or_insert(value);
                }
                Ok(Data::Columns(all_tags(
                    &sample,
                    self.flags & 0x80000000 != 0,
                )))
            }
            Op::Rows {
                ids,
                count,
                columns,
            } => {
                let mut checked = stat;
                if !ids.is_empty() {
                    checked.0[1] = 0;
                }
                checked.validate()?;
                let (start, total) = if ids.is_empty() {
                    position(tx, stat, false).await?
                } else {
                    (0, 0)
                };
                let mut rows = Vec::new();
                let limit = (*count as usize).min(128);
                if ids.is_empty() {
                    let query = format!("{PERSON} ORDER BY {ORDER} LIMIT $2 OFFSET $3");
                    let people: Vec<Person> = sqlx::query_as(sqlx::AssertSqlSafe(query))
                        .bind(proxy_columns(columns))
                        .bind(limit as i64)
                        .bind(i64::from(start))
                        .fetch_all(&mut **tx)
                        .await?;
                    for p in people {
                        rows.push(p.properties(guid, self.flags & 2 != 0)?);
                    }
                } else {
                    for id in ids.iter().take(limit) {
                        rows.push(
                            person(tx, *id, proxy_columns(columns))
                                .await?
                                .properties(guid, self.flags & 2 != 0)?,
                        );
                    }
                }
                let next = if ids.is_empty() {
                    stat_at(tx, stat, start + rows.len() as u32, total).await?
                } else {
                    stat
                };
                Ok(Data::Rows(next, rows))
            }
            Op::Resolve { names, columns } => {
                stat.validate()?;
                let mut status = Vec::new();
                let mut rows = Vec::new();
                for name in names {
                    let ids = resolve(tx, name).await?;
                    status.push(match ids.len() {
                        0 => 0,
                        1 => 2,
                        _ => 1,
                    });
                    if ids.len() == 1 {
                        rows.push(
                            person(tx, ids[0], proxy_columns(columns))
                                .await?
                                .properties(guid, false)?,
                        );
                    }
                }
                Ok(Data::Resolve(status, rows))
            }
            Op::Update(_) => {
                let mut base = stat;
                base.0[3] = 0;
                let (old, total) = position(tx, base, true).await?;
                let pos = (i64::from(old) + i64::from(stat.0[3] as i32)).clamp(0, i64::from(total))
                    as u32;
                Ok(Data::Update(
                    stat_at(tx, stat, pos, total).await?,
                    (i64::from(pos) - i64::from(old))
                        .clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32,
                ))
            }
            Op::Compare(first, second) => {
                stat.validate()?;
                let rows = ordered_ids(tx, &[*first, *second], "").await?;
                let a = rows
                    .iter()
                    .position(|v| v.0 == *first)
                    .ok_or(Error(0x80004005))?;
                let b = rows
                    .iter()
                    .position(|v| v.0 == *second)
                    .ok_or(Error(0x80004005))?;
                Ok(Data::Comparison(match a.cmp(&b) {
                    std::cmp::Ordering::Less => -1,
                    std::cmp::Ordering::Equal => 0,
                    std::cmp::Ordering::Greater => 1,
                }))
            }
            Op::Seek {
                target,
                ids,
                columns,
            } => seek(tx, stat, guid, target, ids, columns).await,
            Op::Resort(ids) => {
                ensure!(stat.0[0] == 0, Error(0x80004005));
                stat.validate()?;
                let ids = ids.as_ref().ok_or(Error(0x80070057))?;
                let ids: Vec<u32> = ordered_ids(tx, ids, "")
                    .await?
                    .into_iter()
                    .map(|v| v.0)
                    .collect();
                let mut next = stat;
                next.0[5] = ids.len() as u32;
                if !ids.contains(&stat.0[2]) {
                    next.0[2] = 0;
                    next.0[4] = 0;
                }
                Ok(Data::Resorted(next, ids))
            }
            Op::Matches {
                filter,
                count,
                columns,
                ..
            } => {
                let Some(filter) = filter else {
                    // This mode opens a reference-valued property of CurrentRec,
                    // not the GAL. The current directory models mail users, not
                    // distribution-list/delegate reference properties.
                    let mut check = stat;
                    check.0[1] = 0;
                    check.validate()?;
                    person(tx, stat.0[2], false).await.map_err(|e| {
                        if e.downcast_ref::<Error>().is_some_and(|e| e.0 == NOT_FOUND) {
                            Error(0x80004005).into()
                        } else {
                            e
                        }
                    })?;
                    return Err(Error(UNSUPPORTED).into());
                };
                stat.validate()?;
                let limit = (*count as usize).min(if columns.is_some() { 128 } else { 4096 });
                let mut query =
                    sqlx::QueryBuilder::<Postgres>::new(format!("SELECT u.nspi_id {VISIBLE} AND "));
                filter.condition(&mut query, stat.codepage())?;
                query
                    .push(format!(" ORDER BY {ORDER} LIMIT "))
                    .push_bind((limit + 1) as i64);
                let ids: Vec<i64> = query.build_query_scalar().fetch_all(&mut **tx).await?;
                ensure!(ids.len() <= limit, Error(0x80040403));
                let ids: Vec<u32> = ids.into_iter().map(|id| id as u32).collect();
                let mut rows = None;
                if let Some(columns) = columns {
                    let mut values = Vec::new();
                    for id in &ids {
                        values.push(
                            person(tx, *id, proxy_columns(columns))
                                .await?
                                .properties(guid, true)?,
                        );
                    }
                    rows = Some(values);
                }
                let mut next = stat;
                next.0[1] = stat.0[2];
                Ok(Data::Matches(next, ids, rows))
            }
        }
    }
    pub(super) async fn execute(self, app: &App, codepage: u32) -> Result<Vec<u8>> {
        let hold = app
            .transfer_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let stat = self.state.unwrap_or(Stat::default_for(codepage));
        let mut connection = SavingConnection {
            connection: Some(app.pool.acquire().await?),
            complete: false,
        };
        let mut tx = connection
            .connection
            .as_mut()
            .expect("directory connection")
            .begin()
            .await?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await?;
        let guid: Uuid = sqlx::query_scalar("SELECT nspi_guid FROM settings WHERE singleton")
            .fetch_one(&mut *tx)
            .await?;
        let data = self.read(&mut tx, stat, guid).await;
        tx.commit().await?;
        connection.complete = true;
        let cpu = app.cpu_permit()?;
        tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let _hold = hold;
            let data = data.map_err(|error| {
                error
                    .downcast_ref::<Error>()
                    .map(|e| e.0)
                    .unwrap_or_else(|| match core::classify_error(&error) {
                        Some(CoreError::RateLimited) => 0x8004010b,
                        _ => 0x80004005,
                    })
            });
            match self.encode(stat, data) {
                Ok(bytes) => Ok(bytes),
                Err(_) => self.encode(stat, Err(0x8007000e)),
            }
        })
        .await?
    }
    fn encode(&self, stat: Stat, data: std::result::Result<Data, u32>) -> Result<Vec<u8>> {
        let code = data.as_ref().err().copied().unwrap_or(0);
        let mut out = Writer::new(MAX_REPLY);
        out.u32(0)?;
        out.u32(code)?;
        match (&self.op, data) {
            (Op::Template(_), data) => {
                out.u32(stat.codepage())?;
                if let Ok(Data::Props(props)) = data {
                    out.byte(1)?;
                    tagged(&mut out, &props, &all_tags(&props, false), stat.codepage())?;
                } else {
                    out.byte(0)?;
                }
            }
            (Op::Props(columns), data) => {
                out.u32(stat.codepage())?;
                if let Ok(Data::Props(props)) = data {
                    let mut values = Writer::new(MAX_REPLY - 32);
                    let tags = columns.clone().unwrap_or_else(|| all_tags(&props, false));
                    let errors = tagged(&mut values, &props, &tags, stat.codepage())?;
                    if errors {
                        let mut header = Writer::new(MAX_REPLY);
                        header.u32(0)?;
                        header.u32(0x40380)?;
                        header.u32(stat.codepage())?;
                        out = header;
                    }
                    out.byte(1)?;
                    out.raw(&values.finish())?;
                } else {
                    out.byte(0)?;
                }
            }
            (Op::Rows { columns, .. }, data) => {
                if let Ok(Data::Rows(next, rows)) = data {
                    out.byte(1)?;
                    next.write(&mut out)?;
                    out.byte(1)?;
                    tag_array(&mut out, columns)?;
                    out.u32(rows.len() as u32)?;
                    for props in rows {
                        out.raw(&row(&props, columns, stat.codepage())?)?;
                    }
                } else {
                    out.byte(0)?;
                    out.byte(0)?;
                }
            }
            (Op::Special(_), data) => {
                out.u32(stat.codepage())?;
                out.byte(1)?;
                out.u32(1)?;
                if let Ok(Data::Special(rows)) = data {
                    out.byte(1)?;
                    out.u32(rows.len() as u32)?;
                    for props in rows {
                        if self.flags & 2 != 0 {
                            tagged(
                                &mut out,
                                &props,
                                &[
                                    0x3002001e, 0x3001001e, 0x39000003, 0x0fff0102, 0x30050003,
                                    0x3609000b, 0x0ff60102,
                                ],
                                stat.codepage(),
                            )?;
                            continue;
                        }
                        let text = if self.flags & 4 != 0 { 0x1f } else { 0x1e };
                        let columns = [
                            0x0fff0102,
                            0x36000003,
                            0x30050003,
                            0xfffd0003,
                            0x30010000 | text,
                            0xfffb000b,
                        ];
                        tagged(&mut out, &props, &columns, stat.codepage())?;
                    }
                } else {
                    out.byte(0)?;
                }
            }
            (Op::Resolve { columns, .. }, data) => {
                out.u32(stat.codepage())?;
                if let Ok(Data::Resolve(status, rows)) = data {
                    out.byte(1)?;
                    out.u32(status.len() as u32)?;
                    for status in status {
                        out.u32(status)?;
                    }
                    out.byte(1)?;
                    tag_array(&mut out, columns)?;
                    out.u32(rows.len() as u32)?;
                    for props in rows {
                        out.raw(&row(&props, columns, stat.codepage())?)?;
                    }
                } else {
                    out.byte(0)?;
                    out.byte(0)?;
                }
            }
            (Op::Dns(_), data) => {
                if let Ok(Data::Ids(ids)) = data {
                    out.byte(1)?;
                    out.u32(ids.len() as u32)?;
                    for id in ids {
                        out.u32(id)?;
                    }
                } else {
                    out.byte(0)?;
                }
            }
            (Op::Columns | Op::PropList(_), data) => {
                if let Ok(Data::Columns(tags)) = data {
                    out.byte(1)?;
                    tag_array(&mut out, &tags)?;
                } else {
                    out.byte(0)?;
                }
            }
            (Op::Update(requested), data) => {
                if let Ok(Data::Update(next, delta)) = data {
                    out.byte(1)?;
                    next.write(&mut out)?;
                    out.byte(u8::from(*requested))?;
                    if *requested {
                        out.u32(delta as u32)?;
                    }
                } else {
                    out.byte(0)?;
                    out.byte(0)?;
                }
            }
            (Op::Compare(..), data) => {
                out.u32(if let Ok(Data::Comparison(value)) = data {
                    value as u32
                } else {
                    0
                })?;
            }
            (Op::Seek { columns, .. }, data) => {
                let (next, rows) = if let Ok(Data::Seek(next, rows)) = data {
                    (next, rows)
                } else {
                    (stat, None)
                };
                out.byte(1)?;
                next.write(&mut out)?;
                if let Some(rows) = rows {
                    let columns = columns.as_ref().expect("requested seek columns");
                    out.byte(1)?;
                    tag_array(&mut out, columns)?;
                    out.u32(rows.len() as u32)?;
                    for props in rows {
                        out.raw(&row(&props, columns, stat.codepage())?)?;
                    }
                } else {
                    out.byte(0)?;
                }
            }
            (Op::Resort(_), data) => {
                if let Ok(Data::Resorted(next, ids)) = data {
                    out.byte(1)?;
                    next.write(&mut out)?;
                    out.byte(1)?;
                    tag_array(&mut out, &ids)?;
                } else {
                    out.byte(1)?;
                    stat.write(&mut out)?;
                    out.byte(0)?;
                }
            }
            (Op::Matches { columns, .. }, data) => {
                if let Ok(Data::Matches(next, ids, rows)) = data {
                    out.byte(1)?;
                    next.write(&mut out)?;
                    out.byte(1)?;
                    tag_array(&mut out, &ids)?;
                    if let Some(rows) = rows {
                        let columns = columns.as_ref().expect("requested match columns");
                        out.byte(1)?;
                        tag_array(&mut out, columns)?;
                        out.u32(rows.len() as u32)?;
                        for props in rows {
                            out.raw(&row(&props, columns, stat.codepage())?)?;
                        }
                    } else {
                        out.byte(0)?;
                    }
                } else {
                    out.byte(1)?;
                    stat.write(&mut out)?;
                    out.byte(0)?;
                    out.byte(0)?;
                }
            }
        }
        out.u32(0)?;
        Ok(out.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    proptest::proptest! {
        #[test]
        fn address_book_request_decoders_are_bounded(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096)) {
            for kind in ["GetProps", "QueryRows", "ResolveNames", "DNToMId",
                "GetSpecialTable", "QueryColumns", "GetPropList", "UpdateStat",
                "CompareMIds", "SeekEntries", "ResortRestriction", "GetMatches", "GetTemplateInfo"] {
                let _ = prepare(kind, &data);
            }
            for kind in ["GetAddressBookUrl", "GetMailboxUrl"] {
                let _ = super::super::referrals::prepare(kind, &data);
            }
        }
    }
}
