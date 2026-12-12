//! Bounds-checked little-endian fields used by MS-OXCMAPIHTTP and MS-OXCDATA.
use anyhow::{Result, ensure};

pub(super) fn malformed() -> anyhow::Error {
    anyhow::anyhow!("invalid MAPI buffer")
}
pub(super) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}
impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }
    pub fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.position.checked_add(length).ok_or_else(malformed)?;
        let value = self.bytes.get(self.position..end).ok_or_else(malformed)?;
        self.position = end;
        Ok(value)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }
    pub fn boolean(&mut self) -> Result<bool> {
        let value = self.byte()?;
        ensure!(value <= 1, malformed());
        Ok(value != 0)
    }
    pub fn string8(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let remaining = &self.bytes[self.position..];
        let length = remaining
            .iter()
            .take(maximum.saturating_add(1))
            .position(|byte| *byte == 0)
            .ok_or_else(malformed)?;
        let value = self.take(length)?;
        self.byte()?;
        Ok(value)
    }
    pub fn ascii(&mut self, maximum: usize) -> Result<&'a str> {
        let value = self.string8(maximum)?;
        ensure!(value.is_ascii(), malformed());
        Ok(std::str::from_utf8(value)?)
    }
    pub fn unicode(&mut self, maximum: usize) -> Result<String> {
        let mut units = Vec::new();
        loop {
            let unit = self.u16()?;
            if unit == 0 {
                return String::from_utf16(&units).map_err(|_| malformed());
            }
            ensure!(units.len() < maximum, malformed());
            units.push(unit);
        }
    }
    pub fn binary16(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let length = self.u16()? as usize;
        ensure!(length <= maximum, malformed());
        self.take(length)
    }
    pub fn binary32(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let length = self.u32()? as usize;
        ensure!(length <= maximum, malformed());
        self.take(length)
    }
    pub fn guid(&mut self) -> Result<uuid::Uuid> {
        Ok(uuid::Uuid::from_bytes_le(self.take(16)?.try_into()?))
    }
    pub fn finish(self) -> Result<()> {
        ensure!(self.remaining() == 0, malformed());
        Ok(())
    }
}
pub(super) struct Writer {
    bytes: Vec<u8>,
    maximum: usize,
}
impl Writer {
    pub fn new(maximum: usize) -> Self {
        Self {
            bytes: Vec::new(),
            maximum,
        }
    }
    pub fn remaining(&self) -> usize {
        self.maximum - self.bytes.len()
    }
    pub fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(bytes.len() <= self.remaining(), malformed());
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    pub fn byte(&mut self, value: u8) -> Result<()> {
        self.raw(&[value])
    }
    pub fn u16(&mut self, value: u16) -> Result<()> {
        self.raw(&value.to_le_bytes())
    }
    pub fn u32(&mut self, value: u32) -> Result<()> {
        self.raw(&value.to_le_bytes())
    }
    pub fn u64(&mut self, value: u64) -> Result<()> {
        self.raw(&value.to_le_bytes())
    }
    pub fn ascii(&mut self, value: &str) -> Result<()> {
        ensure!(
            value.is_ascii() && !value.as_bytes().contains(&0),
            malformed()
        );
        self.raw(value.as_bytes())?;
        self.byte(0)
    }
    pub fn unicode(&mut self, value: &str) -> Result<()> {
        // A value that cannot fit must not force a full UTF-16 traversal for
        // each repeated property tag in a bounded response row.
        ensure!(
            value.len() <= self.remaining().saturating_mul(2),
            malformed()
        );
        ensure!(!value.contains('\0'), malformed());
        let bytes = value
            .encode_utf16()
            .count()
            .checked_add(1)
            .and_then(|length| length.checked_mul(2))
            .ok_or_else(malformed)?;
        ensure!(bytes <= self.remaining(), malformed());
        for unit in value.encode_utf16() {
            self.u16(unit)?;
        }
        self.u16(0)
    }
    pub fn guid(&mut self, value: uuid::Uuid) -> Result<()> {
        self.raw(&value.to_bytes_le())
    }
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_bounds_and_guid_byte_order_match_windows_wire_format() {
        let id = uuid::Uuid::parse_str("00112233-4455-6677-8899-aabbccddeeff").unwrap();
        let mut writer = Writer::new(128);
        writer.guid(id).unwrap();
        writer.unicode("café 📨").unwrap();
        let bytes = writer.finish();
        assert_eq!(
            &bytes[..16],
            &[
                0x33, 0x22, 0x11, 0, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.guid().unwrap(), id);
        assert_eq!(reader.unicode(8).unwrap(), "café 📨");
        reader.finish().unwrap();
        assert!(Reader::new(&[0x00, 0xd8, 0, 0]).unicode(8).is_err());
        assert!(Reader::new(b"abc\0").ascii(2).is_err());
        assert!(Reader::new(b"abc").ascii(10).is_err());
        assert!(Reader::new(&u32::MAX.to_le_bytes()).binary32(1024).is_err());
        assert!(Writer::new(4).unicode("abc").is_err());
    }
}
