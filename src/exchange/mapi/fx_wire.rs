//! MS-OXCFXICS lexical elements. A second admitted file records indivisible
//! atoms, so even a one-byte GetBuffer request cannot split a tag or integer.
//! Variable values are written directly, without a whole-transfer allocation.
use super::{properties::Value, rop::Failure, streams::stream_error};
use anyhow::{Result, ensure};
use std::io::{Read, Write};

pub(super) struct Encoder<W, I> {
    data: W,
    index: I,
    pub position: u64,
    unicode: bool,
    cpid: bool,
    codepage: u32,
}
impl<W: Write, I: Write> Encoder<W, I> {
    pub fn new(data: W, index: I, options: u8, codepage: u32) -> Result<Self> {
        ensure!(options & 0x90 == 0, Failure(0x80070057));
        ensure!(options & 2 == 0 || options & 1 != 0, Failure(0x80070057));
        ensure!(options & 3 != 3 || options & 4 == 0, Failure(0x80070057));
        ensure!(matches!(codepage, 1252 | 65001), Failure(0x80040102));
        Ok(Self {
            data,
            index,
            position: 0,
            unicode: options & 0xb != 0,
            cpid: options & 2 != 0,
            codepage,
        })
    }
    fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.data.write_all(bytes).map_err(stream_error)?;
        self.position = self
            .position
            .checked_add(bytes.len() as u64)
            .ok_or(Failure(0x8004060c))?;
        Ok(())
    }
    pub fn atom(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(!bytes.is_empty() && bytes.len() <= 32, Failure(0x80070057));
        let start = self.position;
        self.raw(bytes)?;
        self.index
            .write_all(&start.to_le_bytes())
            .map_err(stream_error)?;
        self.index
            .write_all(&self.position.to_le_bytes())
            .map_err(stream_error)
    }
    pub fn marker(&mut self, tag: u32) -> Result<()> {
        self.atom(&tag.to_le_bytes())
    }
    fn definition(&mut self, tag: u32) -> Result<()> {
        // Named properties require an explicit GUID/name descriptor. Never
        // emit an ordinary property tag for an unknown named property.
        ensure!(tag >> 16 < 0x8000, Failure(0x80040102));
        self.marker(tag)
    }
    pub fn binary(&mut self, tag: u32, bytes: &[u8]) -> Result<()> {
        self.binary_parts(tag, std::iter::once(bytes))
    }
    pub fn binary_reader(&mut self, tag: u32, length: u64, mut reader: impl Read) -> Result<()> {
        self.definition(tag)?;
        self.atom(
            &u32::try_from(length)
                .map_err(|_| Failure(0x8004060c))?
                .to_le_bytes(),
        )?;
        let mut bytes = [0u8; 65536];
        let mut left = length;
        while left > 0 {
            let count = left.min(bytes.len() as u64) as usize;
            reader.read_exact(&mut bytes[..count])?;
            self.raw(&bytes[..count])?;
            left -= count as u64;
        }
        Ok(())
    }
    pub fn binary_parts<'a>(
        &mut self,
        tag: u32,
        parts: impl Clone + Iterator<Item = &'a [u8]>,
    ) -> Result<()> {
        let length = parts
            .clone()
            .try_fold(0usize, |size, bytes| size.checked_add(bytes.len()))
            .ok_or(Failure(0x8004060c))?;
        self.definition(tag)?;
        self.atom(
            &u32::try_from(length)
                .map_err(|_| Failure(0x8004060c))?
                .to_le_bytes(),
        )?;
        for bytes in parts {
            self.raw(bytes)?;
        }
        Ok(())
    }
    pub fn text(&mut self, id: u16, text: &str) -> Result<()> {
        self.text_parts(id, std::iter::once(text))
    }
    pub fn text_parts<'a>(
        &mut self,
        id: u16,
        parts: impl Clone + Iterator<Item = &'a str>,
    ) -> Result<()> {
        let kind = if self.cpid {
            0x84b0
        } else if self.unicode {
            0x1f
        } else {
            0x1e
        };
        let mut length: usize = if self.unicode { 2 } else { 1 };
        for value in parts.clone() {
            ensure!(!value.contains('\0'), Failure(0x80070057));
            let size = if self.unicode {
                value.encode_utf16().count().checked_mul(2)
            } else if self.codepage == 65001 {
                Some(value.len())
            } else {
                Some(value.chars().count())
            };
            length = length
                .checked_add(size.ok_or(Failure(0x8004060c))?)
                .ok_or(Failure(0x8004060c))?;
        }
        self.definition(u32::from(id) << 16 | kind)?;
        self.atom(
            &u32::try_from(length)
                .map_err(|_| Failure(0x8004060c))?
                .to_le_bytes(),
        )?;
        for value in parts {
            if self.unicode {
                let mut bytes = [0u8; 8192];
                let mut used = 0;
                for unit in value.encode_utf16() {
                    bytes[used..used + 2].copy_from_slice(&unit.to_le_bytes());
                    used += 2;
                    if used == bytes.len() {
                        self.raw(&bytes)?;
                        used = 0;
                    }
                }
                self.raw(&bytes[..used])?;
            } else if self.codepage == 65001 {
                self.raw(value.as_bytes())?;
            } else {
                let mut bytes = [0u8; 8192];
                let mut used = 0;
                for character in value.chars() {
                    bytes[used] = super::properties::windows_1252(character);
                    used += 1;
                    if used == bytes.len() {
                        self.raw(&bytes)?;
                        used = 0;
                    }
                }
                self.raw(&bytes[..used])?;
            }
        }
        self.raw(if self.unicode { &[0, 0] } else { &[0] })
    }
    pub fn property(&mut self, tag: u32, value: &Value) -> Result<()> {
        match value {
            Value::Error(..) => Ok(()), // Error-valued properties MUST be omitted.
            Value::TooLarge(_) => Err(Failure(0x8007000e).into()),
            Value::Text(value) => self.text((tag >> 16) as u16, value),
            Value::Binary(value) | Value::ServerId(value) => self.binary(tag, value),
            Value::Int(value) => {
                self.definition(tag)?;
                self.atom(&value.to_le_bytes())
            }
            Value::Long(value) | Value::Time(value) => {
                self.definition(tag)?;
                self.atom(&value.to_le_bytes())
            }
            Value::Bool(value) => {
                self.definition(tag)?;
                self.atom(&u16::from(*value).to_le_bytes())
            }
        }
    }
    pub fn finish(mut self) -> Result<(W, I)> {
        self.data.flush().map_err(stream_error)?;
        self.index.flush().map_err(stream_error)?;
        Ok((self.data, self.index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fx_uses_32_bit_lengths_two_byte_booleans_and_preserves_atoms() {
        let mut out = Encoder::new(Vec::new(), Vec::new(), 9, 1252).unwrap();
        out.marker(0x400c0003).unwrap();
        out.property(0x0e69000b, &Value::Bool(true)).unwrap();
        out.text(0x37, "A 📨").unwrap();
        let body = vec![0x42; 70_000];
        out.binary(0x37010102, &body).unwrap();
        out.property(0x1000001f, &Value::Error(0x1f, 0x8004010f))
            .unwrap();
        let (data, index) = out.finish().unwrap();
        assert_eq!(&data[..10], &[3, 0, 12, 64, 11, 0, 105, 14, 1, 0]);
        assert_eq!(&data[10..18], &[31, 0, 55, 0, 10, 0, 0, 0]);
        assert_eq!(
            &data[18..28],
            "A 📨\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        );
        assert_eq!(&data[28..36], &[2, 1, 1, 55, 0x70, 0x11, 1, 0]);
        assert_eq!(&data[36..], &body);
        let atoms: Vec<_> = index
            .chunks_exact(16)
            .map(|p| {
                (
                    u64::from_le_bytes(p[..8].try_into().unwrap()),
                    u64::from_le_bytes(p[8..].try_into().unwrap()),
                )
            })
            .collect();
        assert_eq!(
            atoms,
            [
                (0, 4),
                (4, 8),
                (8, 10),
                (10, 14),
                (14, 18),
                (28, 32),
                (32, 36)
            ]
        );
    }
    #[test]
    fn fx_ansi_and_upload_unicode_are_explicit_and_never_truncate() {
        for (options, codepage, kind, expected) in [
            (0, 1252, 0x1e, b"caf\xe9\0".to_vec()),
            (0, 65001, 0x1e, "café\0".as_bytes().to_vec()),
            (
                3,
                1252,
                0x84b0,
                "café\0".encode_utf16().flat_map(u16::to_le_bytes).collect(),
            ),
        ] {
            let mut out = Encoder::new(Vec::new(), Vec::new(), options, codepage).unwrap();
            out.text(0x37, "café").unwrap();
            let (bytes, _) = out.finish().unwrap();
            assert_eq!(u16::from_le_bytes(bytes[..2].try_into().unwrap()), kind);
            assert_eq!(
                u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize,
                expected.len()
            );
            assert_eq!(&bytes[8..], expected);
        }
        assert!(Encoder::new(Vec::new(), Vec::new(), 7, 1252).is_err());
        let mut out = Encoder::new(Vec::new(), Vec::new(), 1, 1252).unwrap();
        assert!(out.property(0x80000003, &Value::Int(1)).is_err());
        assert!(out.property(0x1000001f, &Value::TooLarge(0x1f)).is_err());
        assert!(out.text(0x37, "a\0b").is_err());
    }
}
