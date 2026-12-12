//! MS-OXCDATA property rows, with bounded values and explicit per-property errors.
use super::wire::{Writer, malformed};
use anyhow::{Result, ensure};
use std::collections::BTreeMap;

pub(super) const ROW_LIMIT: usize = 32768;
pub(super) const NOT_FOUND: u32 = 0x8004010f;
const TOO_LARGE: u32 = 0x8007000e;
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub(super) enum Value {
    Int(u32),
    Long(u64),
    Bool(bool),
    Text(String),
    Binary(Vec<u8>),
    ServerId(Vec<u8>),
    Time(u64),
    /// The persisted value exceeds this projection's allocation limit. Keep
    /// its real type so callers receive NotEnoughMemory and can open a stream.
    TooLarge(u16),
    Error(u16, u32),
}
impl Value {
    pub fn kind(&self) -> u16 {
        match self {
            Self::Int(_) => 3,
            Self::Long(_) => 0x14,
            Self::Bool(_) => 0xb,
            Self::Text(_) => 0x1f,
            Self::Binary(_) => 0x102,
            Self::ServerId(_) => 0xfb,
            Self::Time(_) => 0x40,
            Self::TooLarge(kind) | Self::Error(kind, _) => *kind,
        }
    }
    pub(super) fn write(&self, out: &mut Writer, kind: u16, codepage: u32) -> Result<()> {
        match self {
            Self::TooLarge(_) | Self::Error(..) => Err(malformed()),
            Self::Int(value) => out.u32(*value),
            Self::Long(value) | Self::Time(value) => out.u64(*value),
            Self::Bool(value) => out.byte(u8::from(*value)),
            Self::Text(value) if kind == 0x1f => out.unicode(value),
            Self::Text(value) => {
                ensure!(!value.contains('\0'), malformed());
                if codepage == 65001 {
                    out.raw(value.as_bytes())?;
                } else {
                    ensure!(codepage == 1252, malformed());
                    for character in value.chars() {
                        out.byte(windows_1252(character))?;
                    }
                }
                out.byte(0)
            }
            Self::Binary(value) | Self::ServerId(value) => {
                out.u16(u16::try_from(value.len()).map_err(|_| malformed())?)?;
                out.raw(value)
            }
        }
    }
}
const CP1252: &[char; 32] = &[
    '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž', '\u{8f}',
    '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}', 'ž', 'Ÿ',
];
pub(super) fn string8(bytes: &[u8], codepage: u32) -> Result<String> {
    string8_limited(bytes, codepage, usize::MAX)
}
pub(super) fn string8_limited(bytes: &[u8], codepage: u32, maximum: usize) -> Result<String> {
    if codepage == 65001 {
        ensure!(bytes.len() <= maximum, crate::core::CoreError::Quota);
        return Ok(std::str::from_utf8(bytes)?.to_owned());
    }
    ensure!(codepage == 1252, malformed());
    let mut result = String::with_capacity(bytes.len().min(maximum));
    for byte in bytes {
        let character = match *byte {
            128..=159 => CP1252[usize::from(*byte - 128)],
            byte => char::from(byte),
        };
        ensure!(
            result.len().saturating_add(character.len_utf8()) <= maximum,
            crate::core::CoreError::Quota
        );
        result.push(character);
    }
    Ok(result)
}
#[derive(Clone)]
pub(super) enum Input {
    Value(Value),
    String8(Vec<u8>),
    Other,
}
pub(super) fn input(reader: &mut super::wire::Reader<'_>, kind: u16) -> Result<Input> {
    let value = match kind {
        3 | 0xa => Value::Int(reader.u32()?),
        0x14 => Value::Long(reader.u64()?),
        0x40 => Value::Time(reader.u64()?),
        0xb => Value::Bool(reader.boolean()?),
        0x1f => Value::Text(reader.unicode(32768)?),
        0x1e => return Ok(Input::String8(reader.string8(65535)?.to_vec())),
        0x102 => Value::Binary(reader.binary16(65535)?.to_vec()),
        0xfb => Value::ServerId(reader.binary16(65535)?.to_vec()),
        1 => return Ok(Input::Other),
        2 => {
            reader.u16()?;
            return Ok(Input::Other);
        }
        4 => {
            reader.u32()?;
            return Ok(Input::Other);
        }
        5 | 6 | 7 => {
            reader.u64()?;
            return Ok(Input::Other);
        }
        0x48 => {
            reader.take(16)?;
            return Ok(Input::Other);
        }
        multi if multi & 0x1000 != 0 => {
            ensure!(
                matches!(
                    multi & !0x1000,
                    2 | 3 | 4 | 5 | 6 | 7 | 0x14 | 0x1e | 0x1f | 0x40 | 0x48 | 0x102
                ),
                malformed()
            );
            let count = reader.u32()? as usize;
            ensure!(count <= 4096, malformed());
            for _ in 0..count {
                input(reader, multi & !0x1000)?;
            }
            return Ok(Input::Other);
        }
        _ => return Err(malformed()),
    };
    Ok(Input::Value(value))
}
pub(super) fn windows_1252(character: char) -> u8 {
    match character as u32 {
        value @ (0..=127 | 160..=255) => value as u8,
        _ => CP1252
            .iter()
            .position(|value| *value == character)
            .map(|index| 128 + index as u8)
            .unwrap_or(b'?'),
    }
}
#[derive(Clone, Default)]
pub(super) struct Properties(BTreeMap<u32, Value>);
impl Properties {
    pub fn memory(&self) -> usize {
        self.0
            .values()
            .map(|value| {
                64 + match value {
                    Value::Text(value) => value.len(),
                    Value::Binary(value) | Value::ServerId(value) => value.len(),
                    _ => 0,
                }
            })
            .sum()
    }
    pub fn remove(&mut self, id: u16) {
        self.0.retain(|tag, _| *tag >> 16 != u32::from(id));
    }
    pub fn put(&mut self, id: u16, value: Value) {
        self.0
            .insert(((id as u32) << 16) | value.kind() as u32, value);
    }
    pub fn value(&self, tag: u32, unicode: bool) -> Option<(u16, &Value)> {
        let kind = tag as u16;
        let id = tag & 0xffff0000;
        if kind == 0 {
            self.0.range(id..=id | 0xffff).next().map(|(_, value)| {
                (
                    if matches!(
                        value,
                        Value::Text(_) | Value::TooLarge(0x1f) | Value::Error(0x1f, _)
                    ) && !unicode
                    {
                        0x1e
                    } else {
                        value.kind()
                    },
                    value,
                )
            })
        } else if kind == 0x1e {
            self.0.get(&(id | 0x1f)).map(|value| (0x1e, value))
        } else {
            self.0.get(&tag).map(|value| (kind, value))
        }
    }
    pub fn tags(&self, unicode: bool) -> Vec<u32> {
        self.0
            .iter()
            .map(|(tag, value)| {
                if !unicode
                    && matches!(
                        value,
                        Value::Text(_) | Value::TooLarge(0x1f) | Value::Error(0x1f, _)
                    )
                {
                    tag & 0xffff0000 | 0x1e
                } else {
                    *tag
                }
            })
            .collect()
    }
    pub fn minimum(tags: &[u32]) -> usize {
        1 + tags
            .iter()
            .map(|tag| if *tag as u16 == 0 { 7 } else { 5 })
            .sum::<usize>()
    }
    /// Encode within the caller's remaining ROP budget. Oversized values become
    /// NotEnoughMemory, allowing a client to reopen that property as a stream.
    pub fn row(
        &self,
        tags: &[u32],
        unicode: bool,
        codepage: u32,
        size: u16,
        maximum: usize,
    ) -> Result<Vec<u8>> {
        let maximum = maximum.min(ROW_LIMIT);
        ensure!(
            tags.len() <= 256 && Self::minimum(tags) <= maximum,
            malformed()
        );
        let mut cells = Vec::new();
        let mut used = 1;
        let mut tail = Self::minimum(tags) - 1;
        let mut flagged = tags.iter().any(|tag| *tag as u16 == 0);
        for tag in tags {
            let unspecified = *tag as u16 == 0;
            let overhead = if unspecified { 3 } else { 1 };
            tail -= overhead + 4;
            let (kind, cell) = match self.value(*tag, unicode) {
                Some((kind, Value::Error(_, code))) => (kind, Err(*code)),
                Some((kind, value)) => {
                    let allowed = (maximum - used - tail - overhead).min(if size == 0 {
                        ROW_LIMIT
                    } else {
                        size as usize
                    });
                    let mut out = Writer::new(allowed);
                    (
                        kind,
                        value
                            .write(&mut out, kind, codepage)
                            .map(|()| out.finish())
                            .map_err(|_| TOO_LARGE),
                    )
                }
                None => (0xa, Err(NOT_FOUND)),
            };
            used += overhead + cell.as_ref().map(Vec::len).unwrap_or(4);
            flagged |= cell.is_err();
            cells.push((unspecified, kind, cell));
        }
        let mut out = Writer::new(maximum);
        out.byte(u8::from(flagged))?;
        for (unspecified, kind, cell) in cells {
            if unspecified {
                out.u16(kind)?;
            }
            match cell {
                Ok(bytes) => {
                    if flagged {
                        out.byte(0)?;
                    }
                    out.raw(&bytes)?;
                }
                Err(error) => {
                    out.byte(0xa)?;
                    out.u32(error)?;
                }
            }
        }
        Ok(out.finish())
    }
    pub fn all(&self, unicode: bool, codepage: u32, size: u16, maximum: usize) -> Result<Vec<u8>> {
        let tags = self.tags(unicode);
        let maximum = maximum.min(ROW_LIMIT);
        ensure!(2 + tags.len() * 8 <= maximum, malformed());
        let mut out = Writer::new(maximum);
        out.u16(tags.len() as u16)?;
        for (index, tag) in tags.iter().enumerate() {
            let (kind, value) = self.value(*tag, unicode).ok_or_else(malformed)?;
            let allowed = (out.remaining() - (tags.len() - index - 1) * 8 - 4).min(if size == 0 {
                ROW_LIMIT
            } else {
                size as usize
            });
            let mut field = Writer::new(allowed);
            if value.write(&mut field, kind, codepage).is_ok() {
                out.u32(*tag)?;
                out.raw(&field.finish())?;
            } else {
                out.u32(tag & 0xffff0000 | 0xa)?;
                out.u32(if let Value::Error(_, code) = value {
                    *code
                } else {
                    TOO_LARGE
                })?;
            }
        }
        Ok(out.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn property_errors_keep_the_real_type_and_original_failure_code() {
        let mut props = Properties::default();
        props.put(0x1000, Value::Error(0x1f, 0x8004011b));
        assert_eq!(props.tags(true), [0x1000001f]);
        assert_eq!(props.tags(false), [0x1000001e]);
        assert_eq!(
            props.row(&[0x1000001f], true, 1252, 0, 100).unwrap(),
            b"\x01\x0a\x1b\x01\x04\x80"
        );
        assert_eq!(
            props.all(true, 1252, 0, 100).unwrap(),
            b"\x01\0\x0a\0\0\x10\x1b\x01\x04\x80"
        );
    }
    #[test]
    fn rows_preserve_types_errors_unicode_and_limits() {
        let mut props = Properties::default();
        props.put(0x3001, Value::Text("Café €".into()));
        props.put(0x3602, Value::Int(7));
        assert_eq!(
            props.row(&[0x36020003], true, 1252, 0, 100).unwrap(),
            [0, 7, 0, 0, 0]
        );
        let mixed = props
            .row(&[0x30010000, 0x36020003, 0x12340003], false, 1252, 0, 100)
            .unwrap();
        assert_eq!(&mixed[..11], b"\x01\x1e\x00\x00Caf\xe9 \x80\0");
        assert_eq!(&mixed[11..], b"\0\x07\0\0\0\x0a\x0f\x01\x04\x80");
        let short = props
            .row(&[0x3001001f, 0x36020003], true, 1252, 5, 100)
            .unwrap();
        assert_eq!(&short[..6], b"\x01\x0a\x0e\0\x07\x80");
        assert_eq!(&short[6..], b"\0\x07\0\0\0");
        let bounded = props.row(&[0x3001001f; 256], true, 1252, 0, 1281).unwrap();
        assert!(bounded.len() <= 1281);
        assert!(props.row(&[0x3001001f; 256], true, 1252, 0, 1280).is_err());
        let all = props.all(false, 1252, 0, 100).unwrap();
        assert_eq!(&all[..6], b"\x02\0\x1e\0\x01\x30");
        assert!(
            props
                .row(&[0x3001000b], true, 1252, 0, 100)
                .unwrap()
                .ends_with(&NOT_FOUND.to_le_bytes())
        );
    }
}
