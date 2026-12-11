//! Bounded WBXML 1.3 framing for Exchange ActiveSync. Tag numbers are the
//! Microsoft MS-ASWBXML code-page identifiers; attributes and literal tags are
//! outside the ActiveSync vocabulary and are rejected.
use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Tag(pub u8, pub u8);
#[derive(Clone, Debug)]
pub(super) enum Content {
    Data(Bytes),
    Opaque(Bytes),
    Element(Node),
}
#[derive(Clone, Debug)]
pub(super) struct Node {
    pub tag: Tag,
    pub content: Vec<Content>,
}
impl Node {
    pub fn children(&self) -> impl Iterator<Item = &Node> {
        self.content.iter().filter_map(|content| match content {
            Content::Element(node) => Some(node),
            _ => None,
        })
    }
    pub fn child(&self, tag: Tag) -> Option<&Node> {
        self.children().find(|node| node.tag == tag)
    }
    pub fn required(&self, tag: Tag) -> Result<&Node> {
        let mut nodes = self.children().filter(|node| node.tag == tag);
        let node = nodes
            .next()
            .ok_or_else(|| anyhow::anyhow!("required ActiveSync element is missing"))?;
        ensure!(nodes.next().is_none(), "duplicate ActiveSync element");
        Ok(node)
    }
    pub fn data(&self) -> Result<Cow<'_, [u8]>> {
        ensure!(
            self.children().next().is_none(),
            "ActiveSync scalar contains elements"
        );
        if let [Content::Data(bytes) | Content::Opaque(bytes)] = self.content.as_slice() {
            return Ok(Cow::Borrowed(bytes));
        }
        let length = self
            .content
            .iter()
            .map(|content| match content {
                Content::Data(bytes) | Content::Opaque(bytes) => bytes.len(),
                _ => 0,
            })
            .sum();
        let mut bytes = Vec::with_capacity(length);
        for content in &self.content {
            if let Content::Data(value) | Content::Opaque(value) = content {
                bytes.extend_from_slice(value);
            }
        }
        Ok(Cow::Owned(bytes))
    }
    pub fn text(&self) -> Result<Cow<'_, str>> {
        match self.data()? {
            Cow::Borrowed(bytes) => Ok(Cow::Borrowed(std::str::from_utf8(bytes)?)),
            Cow::Owned(bytes) => Ok(Cow::Owned(String::from_utf8(bytes)?)),
        }
    }
    pub fn number(&self) -> Result<u32> {
        let value = self.text()?;
        ensure!(
            value.len() <= 10 && value.bytes().all(|byte| byte.is_ascii_digit()),
            "invalid ActiveSync number"
        );
        Ok(value.parse()?)
    }
}
fn legal(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r')
        || matches!(character as u32,0x20..=0xd7ff|0xe000..=0xfffd|0x10000..=0x10ffff)
}
struct Reader {
    bytes: Bytes,
    position: usize,
    page: u8,
    table: Bytes,
    nodes: usize,
    charged: usize,
    maximum: usize,
}
impl Reader {
    fn byte(&mut self) -> Result<u8> {
        let value = *self
            .bytes
            .get(self.position)
            .ok_or_else(|| anyhow::anyhow!("truncated WBXML"))?;
        self.position += 1;
        Ok(value)
    }
    fn integer(&mut self) -> Result<u32> {
        let mut value = 0u32;
        for index in 0..5 {
            let byte = self.byte()?;
            ensure!(index != 0 || byte != 0x80, "noncanonical WBXML integer");
            ensure!(value <= u32::MAX >> 7, "WBXML integer overflow");
            value = (value << 7) | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("oversized WBXML integer")
    }
    fn take(&mut self, length: usize) -> Result<Bytes> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| anyhow::anyhow!("WBXML length overflow"))?;
        ensure!(end <= self.bytes.len(), "truncated WBXML value");
        let value = self.bytes.slice(self.position..end);
        self.position = end;
        Ok(value)
    }
    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.charged = self
            .charged
            .checked_add(bytes)
            .ok_or_else(|| anyhow::anyhow!("WBXML allocation overflow"))?;
        ensure!(
            self.charged <= self.maximum,
            "WBXML allocation budget exceeded"
        );
        Ok(())
    }
    fn string(&mut self) -> Result<Bytes> {
        let rest = &self.bytes[self.position..];
        let length = rest
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| anyhow::anyhow!("unterminated WBXML string"))?;
        let value = self.take(length)?;
        self.byte()?;
        Self::validate_text(&value)?;
        Ok(value)
    }
    fn validate_text(value: &[u8]) -> Result<()> {
        ensure!(
            std::str::from_utf8(value)?.chars().all(legal),
            "illegal WBXML text character"
        );
        Ok(())
    }
    fn element(&mut self, token: u8, depth: usize) -> Result<Node> {
        ensure!(
            depth < 32 && self.nodes < 20000,
            "WBXML complexity limit exceeded"
        );
        ensure!(
            token & 0x80 == 0 && (5..=63).contains(&(token & 0x3f)),
            "unsupported WBXML tag or attributes"
        );
        self.nodes += 1;
        self.charge(192)?;
        let mut node = Node {
            tag: Tag(self.page, token & 0x3f),
            content: Vec::new(),
        };
        if token & 0x40 == 0 {
            return Ok(node);
        }
        loop {
            let token = self.byte()?;
            match token {
                0 => {
                    self.page = self.byte()?;
                    ensure!(self.page <= 25, "unknown WBXML code page");
                }
                1 => return Ok(node),
                2 => {
                    let character = char::from_u32(self.integer()?)
                        .ok_or_else(|| anyhow::anyhow!("invalid WBXML entity"))?;
                    ensure!(legal(character), "illegal WBXML entity");
                    let bytes = Bytes::from(character.to_string());
                    self.charge(bytes.len() + 32)?;
                    node.content.push(Content::Data(bytes));
                }
                3 => {
                    let bytes = self.string()?;
                    self.charge(bytes.len() + 32)?;
                    node.content.push(Content::Data(bytes));
                }
                0x83 => {
                    let position = self.integer()? as usize;
                    ensure!(
                        position < self.table.len(),
                        "WBXML string-table offset is invalid"
                    );
                    let rest = &self.table[position..];
                    let length = rest
                        .iter()
                        .position(|byte| *byte == 0)
                        .ok_or_else(|| anyhow::anyhow!("unterminated string-table value"))?;
                    let bytes = self.table.slice(position..position + length);
                    Self::validate_text(&bytes)?;
                    self.charge(bytes.len() + 32)?;
                    node.content.push(Content::Data(bytes));
                }
                0xc3 => {
                    let length = self.integer()? as usize;
                    self.charge(length + 32)?;
                    let bytes = self.take(length)?;
                    node.content.push(Content::Opaque(bytes));
                }
                token => {
                    let child = self.element(token, depth + 1)?;
                    node.content.push(Content::Element(child));
                }
            }
        }
    }
}
pub(super) fn decode(bytes: Bytes, maximum: usize) -> Result<Node> {
    ensure!(bytes.len() <= maximum, "WBXML document exceeds size limit");
    let mut reader = Reader {
        bytes,
        position: 0,
        page: 0,
        table: Bytes::new(),
        nodes: 0,
        charged: 0,
        maximum: maximum.saturating_add(4 * 1024 * 1024),
    };
    ensure!(reader.byte()? == 3, "WBXML version must be 1.3");
    ensure!(
        reader.integer()? == 1,
        "unsupported WBXML public identifier"
    );
    ensure!(reader.integer()? == 106, "WBXML must use UTF-8");
    let length = reader.integer()? as usize;
    ensure!(length <= 32768, "WBXML string table exceeds size limit");
    reader.table = reader.take(length)?;
    let token = loop {
        let token = reader.byte()?;
        if token != 0 {
            break token;
        }
        reader.page = reader.byte()?;
        ensure!(reader.page <= 25, "unknown WBXML code page");
    };
    let root = reader.element(token, 0)?;
    ensure!(
        reader.position == reader.bytes.len(),
        "trailing WBXML data or multiple roots"
    );
    Ok(root)
}
pub(super) struct Writer {
    bytes: Vec<u8>,
    page: u8,
    stack: Vec<Tag>,
    maximum: usize,
}
impl Writer {
    pub fn new(maximum: usize) -> Self {
        Self {
            bytes: vec![3, 1, 106, 0],
            page: 0,
            stack: Vec::new(),
            maximum,
        }
    }
    fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(
            self.bytes
                .len()
                .checked_add(bytes.len())
                .is_some_and(|length| length <= self.maximum),
            "WBXML response budget exceeded"
        );
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }
    fn integer(&mut self, mut value: usize) -> Result<()> {
        ensure!(value <= u32::MAX as usize, "WBXML integer overflow");
        let mut buffer = [0u8; 5];
        let mut position = 4;
        buffer[position] = (value & 0x7f) as u8;
        value >>= 7;
        while value > 0 {
            position -= 1;
            buffer[position] = (value & 0x7f) as u8 | 0x80;
            value >>= 7;
        }
        self.raw(&buffer[position..])
    }
    pub fn start(&mut self, tag: Tag) -> Result<()> {
        ensure!(
            tag.0 <= 25 && (5..=63).contains(&tag.1) && self.stack.len() < 32,
            "invalid WBXML output tag"
        );
        if self.page != tag.0 {
            self.raw(&[0, tag.0])?;
            self.page = tag.0;
        }
        self.raw(&[tag.1 | 0x40])?;
        self.stack.push(tag);
        Ok(())
    }
    pub fn end(&mut self) -> Result<()> {
        ensure!(self.stack.pop().is_some(), "WBXML output has unmatched end");
        self.raw(&[1])
    }
    pub fn text(&mut self, tag: Tag, value: &str) -> Result<()> {
        self.start(tag)?;
        if !value.is_empty() {
            self.raw(&[3])?;
            if value.chars().all(legal) {
                self.raw(value.as_bytes())?;
            } else {
                for character in value.chars() {
                    let mut buffer = [0; 4];
                    self.raw(
                        if legal(character) {
                            character.encode_utf8(&mut buffer)
                        } else {
                            "\u{fffd}"
                        }
                        .as_bytes(),
                    )?;
                }
            }
            self.raw(&[0])?;
        }
        self.end()
    }
    pub fn number(&mut self, tag: Tag, value: impl ToString) -> Result<()> {
        self.text(tag, &value.to_string())
    }
    pub fn opaque(&mut self, tag: Tag, value: &[u8]) -> Result<()> {
        self.start(tag)?;
        self.raw(&[0xc3])?;
        self.integer(value.len())?;
        self.raw(value)?;
        self.end()
    }
    pub fn finish(self) -> Result<Bytes> {
        ensure!(self.stack.is_empty(), "WBXML output is incomplete");
        Ok(self.bytes.into())
    }
    pub fn checkpoint(&self) -> (usize, u8, Vec<Tag>) {
        (self.bytes.len(), self.page, self.stack.clone())
    }
    pub fn rewind(&mut self, checkpoint: (usize, u8, Vec<Tag>)) {
        self.bytes.truncate(checkpoint.0);
        self.page = checkpoint.1;
        self.stack = checkpoint.2;
    }
    pub fn node(&mut self, node: &Node) -> Result<()> {
        self.start(node.tag)?;
        for content in &node.content {
            match content {
                Content::Element(node) => self.node(node)?,
                Content::Opaque(bytes) => {
                    self.raw(&[0xc3])?;
                    self.integer(bytes.len())?;
                    self.raw(bytes)?;
                }
                Content::Data(bytes) => {
                    self.raw(&[3])?;
                    self.raw(bytes)?;
                    self.raw(&[0])?;
                }
            }
        }
        self.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn code_page_switches_entities_and_binary_values_round_trip() {
        let mut writer = Writer::new(1024);
        writer.start(Tag(0, 5)).unwrap();
        writer.text(Tag(0, 11), "k").unwrap();
        writer.text(Tag(2, 20), "café & message").unwrap();
        writer.opaque(Tag(21, 16), b"x\0\xff").unwrap();
        writer.end().unwrap();
        let bytes = writer.finish().unwrap();
        let node = decode(bytes, 1024).unwrap();
        assert_eq!(node.tag, Tag(0, 5));
        assert_eq!(
            node.required(Tag(2, 20)).unwrap().text().unwrap(),
            "café & message"
        );
        assert_eq!(
            &*node.required(Tag(21, 16)).unwrap().data().unwrap(),
            b"x\0\xff"
        );
        let node = decode(Bytes::from_static(&[3, 1, 106, 0, 0x45, 2, 0x26, 1]), 1024).unwrap();
        assert_eq!(node.text().unwrap(), "&");
    }
    #[test]
    fn malformed_lengths_attributes_and_amplification_are_rejected() {
        for bytes in [
            vec![3, 1, 106, 0, 0xc5],
            vec![3, 1, 106, 0, 0x45, 0xc3, 0xff, 0xff, 0xff, 0xff, 0xff, 1],
            vec![3, 1, 106, 0, 0x45, 3, 0xff, 0, 1],
            vec![3, 1, 106, 0, 5, 5],
        ] {
            assert!(decode(bytes.into(), 1024).is_err());
        }
        let mut depth = vec![3, 1, 106, 0];
        depth.extend([0x45; 33]);
        depth.extend([1; 33]);
        assert!(decode(depth.into(), 1024).is_err());
        let mut writer = Writer::new(8);
        assert!(writer.text(Tag(0, 5), &"a".repeat(10000)).is_err());
    }
    proptest::proptest! {
        #[test]
        fn arbitrary_binary_documents_do_not_panic(bytes in proptest::collection::vec(proptest::num::u8::ANY,0..20000)) {
            let mut framed=vec![3,1,106,0,0x45];framed.extend_from_slice(&bytes);framed.push(1);let _=decode(framed.into(),20006);
            let _=decode(bytes.into(),20000);
        }
    }
}
