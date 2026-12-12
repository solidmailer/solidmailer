//! MS-OXCDATA restrictions in the MAPI/HTTP count context. The wire values
//! here are ordinary tagged values, not AddressBookTaggedPropertyValue rows.
use super::{Error, Input, Postgres, Reader, Value, identifiers, malformed};
use anyhow::{Result, ensure};
use sqlx::QueryBuilder;
use uuid::Uuid;

const COMPLEX: u32 = 0x80040117;
pub(super) enum Restriction {
    And(Vec<Self>),
    Or(Vec<Self>),
    Not(Box<Self>),
    Content(u32, u32, u32, Input),
    Property(u8, u32, u32, Input),
    Compare(u8, u32, u32),
    Bitmask(u8, u32, u32),
    Size(u8, u32, u32),
    Exists(u32),
    Comment(Option<Box<Self>>),
    Unsupported,
}
fn value(input: &mut Reader<'_>, kind: u16) -> Result<Input> {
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
        ensure!(count <= 512, malformed());
        for _ in 0..count {
            value(input, scalar)?;
        }
        return Ok(Input::Other);
    }
    Ok(match kind {
        0x1f => Input::Value(Value::Text(input.unicode(1024)?)),
        0x1e => Input::String8(input.string8(4096)?.to_vec()),
        0x102 => {
            let size = input.u32()? as usize;
            ensure!(size <= 65536, malformed());
            Input::Value(Value::Binary(input.take(size)?.to_vec()))
        }
        _ => super::super::properties::input(input, kind)?,
    })
}
fn tagged(input: &mut Reader<'_>) -> Result<(u32, Input)> {
    let tag = input.u32()?;
    Ok((tag, value(input, tag as u16)?))
}
impl Restriction {
    pub fn read(input: &mut Reader<'_>) -> Result<Self> {
        Self::parse(input, 0, &mut 0)
    }
    fn parse(input: &mut Reader<'_>, depth: usize, nodes: &mut usize) -> Result<Self> {
        *nodes += 1;
        ensure!(depth <= 32 && *nodes <= 512, malformed());
        Ok(match input.byte()? {
            kind @ (0 | 1) => {
                let count = input.u32()? as usize;
                ensure!(count <= 512 && count <= 512 - *nodes, malformed());
                let children = (0..count)
                    .map(|_| Self::parse(input, depth + 1, nodes))
                    .collect::<Result<_>>()?;
                if kind == 0 {
                    Self::And(children)
                } else {
                    Self::Or(children)
                }
            }
            2 => Self::Not(Box::new(Self::parse(input, depth + 1, nodes)?)),
            3 => {
                let flags = input.u32()?;
                let tag = input.u32()?;
                let (given, v) = tagged(input)?;
                Self::Content(flags, tag, given, v)
            }
            4 => {
                let op = input.byte()?;
                let tag = input.u32()?;
                let (given, v) = tagged(input)?;
                Self::Property(op, tag, given, v)
            }
            5 => Self::Compare(input.byte()?, input.u32()?, input.u32()?),
            6 => Self::Bitmask(input.byte()?, input.u32()?, input.u32()?),
            7 => Self::Size(input.byte()?, input.u32()?, input.u32()?),
            8 => Self::Exists(input.u32()?),
            9 => {
                input.u32()?;
                Self::parse(input, depth + 1, nodes)?;
                Self::Unsupported
            }
            10 => {
                let count = input.byte()?;
                for _ in 0..count {
                    let (tag, _) = tagged(input)?;
                    ensure!(tag as u16 & 0x1000 == 0, malformed());
                }
                Self::Comment(if input.boolean()? {
                    Some(Box::new(Self::parse(input, depth + 1, nodes)?))
                } else {
                    None
                })
            }
            11 => {
                input.u32()?;
                Self::parse(input, depth + 1, nodes)?;
                Self::Unsupported
            }
            _ => return Err(malformed()),
        })
    }
    pub fn condition(&self, q: &mut QueryBuilder<Postgres>, codepage: u32) -> Result<()> {
        self.emit(q, codepage, 0, &mut 0)
    }
    fn emit(
        &self,
        q: &mut QueryBuilder<Postgres>,
        cp: u32,
        depth: usize,
        nodes: &mut usize,
    ) -> Result<()> {
        *nodes += 1;
        ensure!(depth <= 16 && *nodes <= 128, Error(COMPLEX));
        q.push("(");
        match self {
            Self::And(children) | Self::Or(children) => {
                let and = matches!(self, Self::And(_));
                if children.is_empty() {
                    q.push(if and { "TRUE" } else { "FALSE" });
                }
                for (i, child) in children.iter().enumerate() {
                    if i > 0 {
                        q.push(if and { " AND " } else { " OR " });
                    }
                    child.emit(q, cp, depth + 1, nodes)?;
                }
            }
            Self::Not(child) => {
                q.push("NOT ");
                child.emit(q, cp, depth + 1, nodes)?;
            }
            Self::Comment(Some(child)) => child.emit(q, cp, depth + 1, nodes)?,
            Self::Comment(None) => {
                q.push("TRUE");
            }
            Self::Exists(tag) => {
                q.push(if column(*tag).is_some() {
                    "TRUE"
                } else {
                    "FALSE"
                });
            }
            Self::Content(flags, tag, given, v) => {
                ensure!(
                    *flags & !0x70003 == 0 && *flags & 0xffff <= 2,
                    Error(COMPLEX)
                );
                compatible(*tag, *given)?;
                let Some(col) = column(*tag) else {
                    q.push("FALSE)");
                    return Ok(());
                };
                col.begin(q, false);
                content(q, col, *flags, v, cp)?;
                col.end(q);
            }
            Self::Property(op, tag, given, v) => {
                operator(*op)?;
                compatible(*tag, *given)?;
                if *tag >> 16 == 0x360c && matches!(*tag as u16, 0x1e | 0x1f) {
                    ensure!(matches!(op, 4 | 5), Error(COMPLEX));
                    if *op == 5 {
                        q.push("NOT ");
                    }
                    anr(q, &text(v, cp)?)?;
                } else {
                    let Some(col) = column(*tag) else {
                        q.push("FALSE)");
                        return Ok(());
                    };
                    let inverted = col.multi && *op == 5;
                    col.begin(q, inverted);
                    comparison(q, col, if inverted { 4 } else { *op }, v, cp)?;
                    col.end(q);
                }
            }
            Self::Compare(op, first, second) => {
                operator(*op)?;
                ensure!(*first as u16 == *second as u16, Error(COMPLEX));
                if let (Some(a), Some(b)) = (column(*first), column(*second)) {
                    ensure!(!a.multi && !b.multi && a.kind == b.kind, Error(COMPLEX));
                    ensure!(a.kind != Kind::Bool || matches!(op, 4 | 5), Error(COMPLEX));
                    a.expression(q);
                    if a.kind == Kind::Text {
                        q.push(" COLLATE sm_nspi_search_case");
                    }
                    q.push(operator(*op)?);
                    b.expression(q);
                } else {
                    q.push("FALSE");
                }
            }
            Self::Bitmask(op, tag, mask) => {
                ensure!(matches!(op, 0 | 1) && *tag as u16 == 3, Error(COMPLEX));
                if let Some(col) = column(*tag) {
                    ensure!(col.kind == Kind::Number && !col.multi, Error(COMPLEX));
                    q.push("(");
                    col.expression(q);
                    q.push(" & ").push_bind(i64::from(*mask));
                    q.push(if *op == 0 { ")=0" } else { ")<>0" });
                } else {
                    q.push("FALSE");
                }
            }
            Self::Size(op, tag, size) => {
                operator(*op)?;
                if let Some(col) = column(*tag) {
                    ensure!(!col.multi && col.kind != Kind::Text, Error(COMPLEX));
                    match col.kind {
                        Kind::Number => {
                            q.push("4");
                        }
                        Kind::Bool => {
                            q.push("1");
                        }
                        Kind::Binary => {
                            q.push("octet_length(");
                            col.expression(q);
                            q.push(")");
                        }
                        Kind::Text => unreachable!(),
                    }
                    q.push(operator(*op)?).push_bind(i64::from(*size));
                } else {
                    q.push("FALSE");
                }
            }
            Self::Unsupported => return Err(Error(COMPLEX).into()),
        }
        q.push(")");
        Ok(())
    }
}
fn compatible(tag: u32, given: u32) -> Result<()> {
    ensure!(
        tag as u16 & 0x2000 == 0
            && tag as u16 & !0x1000 == given as u16
            && given as u16 & 0x1000 == 0,
        Error(COMPLEX)
    );
    Ok(())
}
fn operator(op: u8) -> Result<&'static str> {
    Ok(match op {
        0 => " < ",
        1 => " <= ",
        2 => " > ",
        3 => " >= ",
        4 => " = ",
        5 => " <> ",
        _ => return Err(Error(COMPLEX).into()),
    })
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Number,
    Bool,
    Binary,
}
#[derive(Clone, Copy)]
enum Expression {
    Sql(&'static str),
    Dn,
    Entry,
    Search,
}
#[derive(Clone, Copy)]
struct Column {
    expr: Expression,
    kind: Kind,
    multi: bool,
}
fn column(tag: u32) -> Option<Column> {
    let (expr, kind, multi) = match tag >> 16 {
        0x3001 | 0x3a20 => (Expression::Sql("u.display_name"), Kind::Text, false),
        0x39fe => (Expression::Sql("u.email"), Kind::Text, false),
        0x3a00 => (
            Expression::Sql("split_part(u.email,'@',1)"),
            Kind::Text,
            false,
        ),
        0x3002 => (Expression::Sql("'EX'::text"), Kind::Text, false),
        0x3003 | 0x8c36 => (Expression::Dn, Kind::Text, false),
        0x800f => (Expression::Sql("proxy.value"), Kind::Text, true),
        0x0ffe => (Expression::Sql("6::bigint"), Kind::Number, false),
        0x3900 | 0x3905 | 0x3f08 => (Expression::Sql("0::bigint"), Kind::Number, false),
        0xfffd | 0x3000 => (
            Expression::Sql(
                "CASE WHEN u.nspi_id>2147483647 THEN u.nspi_id-4294967296 ELSE u.nspi_id END",
            ),
            Kind::Number,
            false,
        ),
        0x3a40 => (Expression::Sql("false"), Kind::Bool, false),
        0x0fff | 0x0ff9 | 0x3902 => (Expression::Entry, Kind::Binary, false),
        0x0ff6 => (
            Expression::Sql(
                "reverse(int4send((CASE WHEN u.nspi_id>2147483647 THEN u.nspi_id-4294967296 ELSE u.nspi_id END)::integer))",
            ),
            Kind::Binary,
            false,
        ),
        0x300b => (Expression::Search, Kind::Binary, false),
        _ => return None,
    };
    let wanted = tag as u16;
    if match (kind, multi) {
        (Kind::Text, false) => !matches!(wanted, 0x1e | 0x1f),
        (Kind::Text, true) => !matches!(wanted, 0x101e | 0x101f),
        (Kind::Number, _) => wanted != 3,
        (Kind::Bool, _) => wanted != 0xb,
        (Kind::Binary, _) => wanted != 0x102,
    } {
        return None;
    }
    Some(Column { expr, kind, multi })
}
impl Column {
    fn expression(self, q: &mut QueryBuilder<Postgres>) {
        q.push("(");
        match self.expr {
            Expression::Sql(sql) => {
                q.push(sql);
            }
            Expression::Dn => dn(q),
            Expression::Entry => {
                let prefix = identifiers::address_entry(Uuid::nil())
                    .expect("fixed directory entry")[..28]
                    .to_vec();
                q.push_bind(prefix).push("::bytea || convert_to(");
                dn(q);
                q.push(",'UTF8') || decode('00','hex')");
            }
            Expression::Search => {
                q.push("convert_to('EX:' || upper(");
                dn(q);
                q.push("),'UTF8') || decode('00','hex')");
            }
        }
        q.push(")");
    }
    fn begin(self, q: &mut QueryBuilder<Postgres>, invert: bool) {
        if self.multi {
            q.push(if invert { "NOT EXISTS(" } else { "EXISTS(" });
            q.push("SELECT 1 FROM (SELECT 'SMTP:'||u.email AS value UNION ALL SELECT 'smtp:'||a.address FROM aliases a JOIN domains ad ON ad.name=split_part(a.address,'@',2) WHERE a.owner_id=u.id AND ad.active) proxy WHERE ");
        }
    }
    fn end(self, q: &mut QueryBuilder<Postgres>) {
        if self.multi {
            q.push(")");
        }
    }
}
fn dn(q: &mut QueryBuilder<Postgres>) {
    let value = crate::exchange::discovery::legacy_dn(Uuid::nil());
    q.push_bind(value[..value.len() - 32].to_owned())
        .push(" || replace(u.id::text,'-','')");
}
fn text(value: &Input, cp: u32) -> Result<String> {
    match value {
        Input::Value(Value::Text(s)) => Ok(s.clone()),
        Input::String8(bytes) => super::super::properties::string8(bytes, cp),
        _ => Err(Error(COMPLEX).into()),
    }
}
fn collation(flags: u32) -> &'static str {
    if flags & 0x40000 != 0 || flags & 0x30000 == 0x30000 {
        " COLLATE sm_nspi_search_loose"
    } else if flags & 0x20000 != 0 {
        " COLLATE sm_nspi_search_accents"
    } else if flags & 0x10000 != 0 {
        " COLLATE sm_nspi_search_case"
    } else {
        " COLLATE \"C\""
    }
}
fn escaped(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}
fn content(
    q: &mut QueryBuilder<Postgres>,
    col: Column,
    flags: u32,
    v: &Input,
    cp: u32,
) -> Result<()> {
    if col.kind == Kind::Text {
        let mut pattern = escaped(&text(v, cp)?);
        match flags & 0xffff {
            1 => pattern = format!("%{pattern}%"),
            2 => pattern.push('%'),
            _ => {}
        }
        col.expression(q);
        q.push(collation(flags))
            .push(" LIKE ")
            .push_bind(pattern)
            .push(" ESCAPE '\\'");
    } else if let Input::Value(Value::Binary(bytes)) = v {
        ensure!(col.kind == Kind::Binary, Error(COMPLEX));
        match flags & 0xffff {
            0 => {
                col.expression(q);
                q.push(" = ").push_bind(bytes.clone());
            }
            1 => {
                q.push("position(")
                    .push_bind(bytes.clone())
                    .push("::bytea IN ");
                col.expression(q);
                q.push(")>0");
            }
            2 => {
                q.push("substring(");
                col.expression(q);
                q.push(",1,")
                    .push_bind(bytes.len() as i32)
                    .push(") = ")
                    .push_bind(bytes.clone());
            }
            _ => unreachable!(),
        }
    } else {
        return Err(Error(COMPLEX).into());
    }
    Ok(())
}
fn comparison(
    q: &mut QueryBuilder<Postgres>,
    col: Column,
    op: u8,
    v: &Input,
    cp: u32,
) -> Result<()> {
    col.expression(q);
    if col.kind == Kind::Text {
        q.push(" COLLATE sm_nspi_search_case");
    }
    q.push(operator(op)?);
    match (col.kind, v) {
        (Kind::Text, _) => {
            q.push_bind(text(v, cp)?);
        }
        (Kind::Number, Input::Value(Value::Int(n))) => {
            q.push_bind(i64::from(*n as i32));
        }
        (Kind::Bool, Input::Value(Value::Bool(b))) => {
            ensure!(matches!(op, 4 | 5), Error(COMPLEX));
            q.push_bind(*b);
        }
        (Kind::Binary, Input::Value(Value::Binary(b))) => {
            q.push_bind(b.clone());
        }
        _ => return Err(Error(COMPLEX).into()),
    }
    Ok(())
}
fn anr(q: &mut QueryBuilder<Postgres>, value: &str) -> Result<()> {
    let value = value.trim();
    let exact = value
        .get(..6)
        .is_some_and(|s| s.eq_ignore_ascii_case("=SMTP:"));
    let value = if exact { value[6..].trim() } else { value };
    if value.is_empty() {
        q.push("FALSE");
        return Ok(());
    }
    let pattern = format!("{}{}", escaped(value), if exact { "" } else { "%" });
    q.push("(");
    for (i, column) in ["u.display_name", "u.email"].iter().enumerate() {
        if i > 0 {
            q.push(" OR ");
        }
        q.push(*column)
            .push(" COLLATE sm_nspi_search_loose LIKE ")
            .push_bind(pattern.clone())
            .push(" ESCAPE '\\'");
    }
    q.push(" OR EXISTS(SELECT 1 FROM aliases a JOIN domains ad ON ad.name=split_part(a.address,'@',2) WHERE a.owner_id=u.id AND ad.active AND a.address COLLATE sm_nspi_search_loose LIKE ").push_bind(pattern).push(" ESCAPE '\\') OR ");
    q.push("lower(");
    dn(q);
    q.push(")=lower(").push_bind(value.to_owned()).push("))");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn hostile_filter_bytes_never_panic(kind in 0u8..=11, rest in prop::collection::vec(any::<u8>(),0..4096)) {
            let mut bytes=vec![kind];
            bytes.extend(rest);
            let _=Restriction::read(&mut Reader::new(&bytes));
        }
    }
}
