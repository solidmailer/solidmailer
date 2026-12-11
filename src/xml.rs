//! Bounded, namespace-aware XML for DAV and Exchange. External entities are rejected.
use anyhow::{Context, Result, bail, ensure};
use quick_xml::{events::Event, name::ResolveResult, reader::NsReader};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Content {
    Text(String),
    Element(Node),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Attribute {
    pub namespace: String,
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Node {
    pub namespace: String,
    pub name: String,
    pub attributes: Vec<Attribute>,
    pub content: Vec<Content>,
}

impl Node {
    pub fn children(&self) -> impl Iterator<Item = &Node> {
        self.content.iter().filter_map(|content| match content {
            Content::Element(node) => Some(node),
            _ => None,
        })
    }
    pub fn child(&self, namespace: &str, name: &str) -> Option<&Node> {
        self.children()
            .find(|node| node.namespace == namespace && node.name == name)
    }
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|attr| attr.namespace.is_empty() && attr.name == name)
            .map(|attr| attr.value.as_str())
    }
    pub fn text(&self) -> String {
        let mut result = String::new();
        for item in &self.content {
            match item {
                Content::Text(value) => result.push_str(value),
                Content::Element(node) => result.push_str(&node.text()),
            }
        }
        result
    }
    pub fn is(&self, namespace: &str, name: &str) -> bool {
        self.namespace == namespace && self.name == name
    }
    pub fn render(&self) -> String {
        let name = if self.namespace == XML_NS {
            format!("xml:{}", self.name)
        } else {
            self.name.clone()
        };
        let mut output = format!("<{name}");
        if self.namespace != XML_NS {
            output.push_str(&format!(" xmlns=\"{}\"", escape(&self.namespace)));
        }
        for (index, attribute) in self.attributes.iter().enumerate() {
            let name = if attribute.namespace.is_empty() {
                attribute.name.clone()
            } else if attribute.namespace == XML_NS {
                format!("xml:{}", attribute.name)
            } else {
                output.push_str(&format!(
                    " xmlns:a{index}=\"{}\"",
                    escape(&attribute.namespace)
                ));
                format!("a{index}:{}", attribute.name)
            };
            output.push_str(&format!(" {name}=\"{}\"", escape(&attribute.value)));
        }
        if self.content.is_empty() {
            output.push_str("/>");
            return output;
        }
        output.push('>');
        for item in &self.content {
            match item {
                Content::Text(text) => output.push_str(&escape(text)),
                Content::Element(node) => output.push_str(&node.render()),
            }
        }
        output.push_str(&format!("</{name}>"));
        output
    }
}

fn namespace(value: ResolveResult<'_>) -> Result<String> {
    match value {
        ResolveResult::Unbound => Ok(String::new()),
        ResolveResult::Bound(value) => {
            ensure!(
                value.as_ref().len() <= 4096,
                "XML namespace URI exceeds size limit"
            );
            Ok(value.as_ref().to_string())
        }
        ResolveResult::Unknown(_) => bail!("undeclared XML namespace prefix"),
    }
}
fn name_start(character: char) -> bool {
    matches!(character,'_'|'a'..='z'|'A'..='Z')
        || matches!(character as u32,0xc0..=0xd6|0xd8..=0xf6|0xf8..=0x2ff|0x370..=0x37d|0x37f..=0x1fff|0x200c..=0x200d|0x2070..=0x218f|0x2c00..=0x2fef|0x3001..=0xd7ff|0xf900..=0xfdcf|0xfdf0..=0xfffd|0x10000..=0xeffff)
}
fn valid_name(value: &str) -> bool {
    let mut chars = value.chars();
    value.len() <= 256
        && chars.next().is_some_and(name_start)
        && chars.all(|c| {
            name_start(c)
                || matches!(c, '-' | '.' | '0'..='9' | '\u{b7}')
                || matches!(c as u32,0x300..=0x36f|0x203f..=0x2040)
        })
}
fn legal(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r')
        || matches!(character as u32,0x20..=0xd7ff|0xe000..=0xfffd|0x10000..=0x10ffff)
}

pub fn parse(bytes: &[u8]) -> Result<Node> {
    parse_with_budget(bytes, 32 * 1024 * 1024)
}
pub(crate) fn parse_with_budget(bytes: &[u8], maximum: usize) -> Result<Node> {
    let input = std::str::from_utf8(bytes).context("XML must be UTF-8")?;
    ensure!(input.chars().all(legal), "illegal XML character");
    let mut reader = NsReader::from_str(input);
    reader.config_mut().expand_empty_elements = true;
    reader.config_mut().check_comments = true;
    let mut stack: Vec<Node> = Vec::new();
    let mut root = None;
    let mut nodes = 0;
    let mut allocation = (0usize, maximum);
    let mut declaration_seen = false;
    let mut content_seen = false;
    loop {
        let event = reader.read_event()?;
        if !matches!(&event, Event::Decl(_) | Event::Eof) {
            content_seen = true;
        }
        match event {
            Event::Start(event) => {
                nodes += 1;
                ensure!(
                    nodes <= 20000 && stack.len() < 64,
                    "XML complexity limit exceeded"
                );
                let ns = namespace(reader.resolver().resolve_element(event.name()).0)?;
                charge(
                    &mut allocation,
                    ns.len() + event.local_name().as_ref().len() + 256,
                )?;
                ensure!(
                    valid_name(event.local_name().as_ref()),
                    "invalid XML element name"
                );
                let mut attributes = Vec::new();
                let mut names = HashSet::new();
                let mut attribute_count = 0;
                for attribute in event.attributes() {
                    let attribute = attribute?;
                    attribute_count += 1;
                    ensure!(attribute_count <= 128, "too many XML attributes");
                    if attribute.key.as_ref() == "xmlns"
                        || attribute.key.as_ref().starts_with("xmlns:")
                    {
                        let uri = attribute.normalized_value(quick_xml::XmlVersion::Implicit1_0)?;
                        ensure!(uri.len() <= 4096, "XML namespace URI exceeds size limit");
                        if let Some(prefix) = attribute.key.as_ref().strip_prefix("xmlns:") {
                            ensure!(valid_name(prefix), "invalid XML namespace prefix");
                        }
                        charge(&mut allocation, uri.len() + 128)?;
                        continue;
                    }
                    let (ns, name) = reader.resolver().resolve_attribute(attribute.key);
                    let ns = namespace(ns)?;
                    let name = name.as_ref().to_string();
                    charge(&mut allocation, ns.len() * 2 + name.len() * 2 + 256)?;
                    ensure!(valid_name(&name), "invalid XML attribute name");
                    ensure!(
                        names.insert((ns.clone(), name.clone())),
                        "duplicate XML attribute"
                    );
                    let value = attribute
                        .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
                        .into_owned();
                    charge(&mut allocation, value.len())?;
                    ensure!(value.chars().all(legal), "illegal XML attribute character");
                    attributes.push(Attribute {
                        namespace: ns,
                        name,
                        value,
                    });
                }
                stack.push(Node {
                    namespace: ns,
                    name: event.local_name().as_ref().to_string(),
                    attributes,
                    content: Vec::new(),
                });
            }
            Event::End(_) => {
                let node = stack.pop().context("unmatched XML end element")?;
                if let Some(parent) = stack.last_mut() {
                    parent.content.push(Content::Element(node));
                } else {
                    ensure!(root.is_none(), "multiple XML document roots");
                    root = Some(node);
                }
            }
            Event::Text(text) => {
                let text = text.xml10_content();
                charge(&mut allocation, text.len() + 64)?;
                append_text(&mut stack, &text)?;
            }
            Event::CData(text) => {
                let text = text.xml10_content();
                charge(&mut allocation, text.len() + 64)?;
                append_text(&mut stack, &text)?;
            }
            Event::GeneralRef(reference) => {
                let character = if let Some(character) = reference.resolve_char_ref()? {
                    character
                } else {
                    match reference.as_ref() {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "quot" => '"',
                        "apos" => '\'',
                        _ => bail!("custom XML entities are forbidden"),
                    }
                };
                ensure!(legal(character), "illegal XML character reference");
                charge(&mut allocation, character.len_utf8() + 64)?;
                append_text(&mut stack, &character.to_string())?;
            }
            Event::DocType(_) => bail!("XML document types and external entities are forbidden"),
            Event::Decl(declaration) => {
                ensure!(
                    !declaration_seen && !content_seen && root.is_none() && stack.is_empty(),
                    "XML declaration must precede the document"
                );
                declaration_seen = true;
                ensure!(
                    declaration.version()?.as_ref() == "1.0",
                    "only XML 1.0 is supported"
                );
                if let Some(encoding) = declaration.encoding() {
                    ensure!(encoding?.eq_ignore_ascii_case("UTF-8"), "XML must be UTF-8");
                }
            }
            Event::PI(instruction) => {
                ensure!(
                    !instruction.target().eq_ignore_ascii_case("xml"),
                    "reserved XML processing instruction"
                );
            }
            Event::Comment(_) => {}
            Event::Eof => break,
            Event::Empty(_) => bail!("unexpected empty element event"),
        }
    }
    ensure!(stack.is_empty(), "unterminated XML element");
    root.context("XML document has no root element")
}

fn charge(allocated: &mut (usize, usize), bytes: usize) -> Result<()> {
    allocated.0 = allocated
        .0
        .checked_add(bytes)
        .context("XML allocation overflow")?;
    ensure!(allocated.0 <= allocated.1, "XML allocation budget exceeded");
    Ok(())
}

fn append_text(stack: &mut [Node], text: &str) -> Result<()> {
    if let Some(node) = stack.last_mut() {
        if let Some(Content::Text(value)) = node.content.last_mut() {
            value.push_str(text)
        } else {
            node.content.push(Content::Text(text.to_string()))
        }
    } else {
        ensure!(text.trim().is_empty(), "text outside XML document root")
    };
    Ok(())
}

pub fn escape(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\'' => output.push_str("&apos;"),
            character if legal(character) => output.push(character),
            _ => output.push('\u{fffd}'),
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn namespaces_entities_and_mixed_content_round_trip() {
        let parsed=parse(br#"<d:prop xmlns:d="DAV:" xmlns:x="urn:test" xml:lang="en"><x:name>one &amp; two <x:b>&lt;three&gt;</x:b> four</x:name></d:prop>"#).unwrap();
        assert!(parsed.is("DAV:", "prop"));
        assert_eq!(
            parsed.child("urn:test", "name").unwrap().text(),
            "one & two <three> four"
        );
        let round_trip = parse(parsed.render().as_bytes()).unwrap();
        assert_eq!(round_trip.text(), parsed.text());
        assert_eq!(round_trip.attributes[0].namespace, XML_NS);
    }
    #[test]
    fn rejects_external_entities_malformed_namespaces_and_depth_bombs() {
        for source in [
            "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>",
            "<x>&unknown;</x>",
            "<a:x/>",
            "<x/><y/>",
            "<x>&#1;</x>",
            "<x><y></x>",
            "<?xml version='1.0'?><?xml version='1.0'?><x/>",
        ] {
            assert!(parse(source.as_bytes()).is_err(), "{source}");
        }
        let bomb = format!("{}{}", "<x>".repeat(65), "</x>".repeat(65));
        assert!(parse(bomb.as_bytes()).is_err());
        let namespace_bomb = format!(
            "<p:r xmlns:p=\"{}\">{}</p:r>",
            "x".repeat(4096),
            "<p:c/>".repeat(10000)
        );
        assert!(parse(namespace_bomb.as_bytes()).is_err());
    }
}
