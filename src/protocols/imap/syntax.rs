use crate::{core::App, net::Wire};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use tokio::sync::SemaphorePermit;

#[derive(Clone, Debug)]
pub enum Arg {
    Text(String),
    Literal(Vec<u8>),
    Marker(usize, bool),
}

impl Arg {
    pub fn text(&self) -> Result<&str> {
        match self {
            Self::Text(value) => Ok(value),
            Self::Literal(bytes) => Ok(std::str::from_utf8(bytes)?),
            Self::Marker(..) => Err(unsupported()),
        }
    }
    pub fn is(&self, value: &str) -> bool {
        self.text()
            .is_ok_and(|text| text.eq_ignore_ascii_case(value))
    }
}

pub struct Command<'a> {
    pub arguments: Vec<Arg>,
    _transfer: Option<SemaphorePermit<'a>>,
}

pub async fn read<'a>(app: &'a App, wire: &mut Wire, authenticated: bool) -> Result<Command<'a>> {
    let first = wire.text_line(16 * 1024).await?;
    let mut arguments = tokenize(&first)?;
    ensure!(
        arguments.len() >= 2,
        "a command tag and command name are required"
    );
    let tag = arguments[0].text()?;
    ensure!(
        !tag.is_empty()
            && tag.len() <= 128
            && tag
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"()+*{}[]%\\\"".contains(&b)),
        "invalid command tag"
    );
    let append = arguments[1].is("APPEND");
    let mut transfer = None;
    let mut total = first.len();
    let mut literals = 0;
    loop {
        let literal = arguments.last().and_then(|argument| match argument {
            Arg::Marker(size, non_sync) => Some((*size, *non_sync)),
            _ => None,
        });
        let Some((size, non_sync)) = literal else {
            break;
        };
        arguments.pop();
        literals += 1;
        ensure!(literals <= 64, "too many command literals");
        let message = append && authenticated && arguments.len() >= 3;
        ensure!(
            size <= if message {
                app.config.max_message_bytes
            } else {
                4096
            },
            "literal size limit exceeded"
        );
        total = total.checked_add(size).context("command size overflow")?;
        ensure!(
            total <= app.config.max_message_bytes + 65536,
            "command size limit exceeded"
        );
        if message && transfer.is_none() {
            transfer = Some(
                app.transfer_slots
                    .try_acquire()
                    .context("server transfer capacity reached")?,
            );
        }
        if !non_sync {
            wire.write("+ Ready for literal data\r\n").await?;
        }
        arguments.push(Arg::Literal(wire.exact(size).await?));
        let continuation = wire.text_line(16 * 1024).await?;
        total += continuation.len();
        ensure!(
            total <= app.config.max_message_bytes + 65536,
            "command size limit exceeded"
        );
        arguments.extend(tokenize(&continuation)?);
        ensure!(arguments.len() <= 2048, "too many command arguments");
    }
    Ok(Command {
        arguments,
        _transfer: transfer,
    })
}

fn literal_size(value: &str) -> Option<(usize, bool)> {
    let value = value.strip_prefix('{')?.strip_suffix('}')?;
    let non_sync = value.ends_with('+');
    let value = value.strip_suffix('+').unwrap_or(value);
    value.parse().ok().map(|size| (size, non_sync))
}

pub fn tokenize(line: &str) -> Result<Vec<Arg>> {
    let bytes = line.as_bytes();
    let mut position = 0;
    let mut arguments = Vec::new();
    while position < bytes.len() {
        let byte = bytes[position];
        ensure!(
            !byte.is_ascii_control() || byte == b'\t',
            "control character in command"
        );
        if byte == b' ' || byte == b'\t' {
            position += 1;
            continue;
        }
        if matches!(byte, b'(' | b')') {
            arguments.push(Arg::Text((byte as char).to_string()));
            position += 1;
            continue;
        }
        if byte == b'"' {
            position += 1;
            let mut text = Vec::new();
            let mut closed = false;
            while position < bytes.len() {
                let byte = bytes[position];
                position += 1;
                if byte == b'"' {
                    closed = true;
                    break;
                }
                if byte == b'\\' {
                    ensure!(position < bytes.len(), "unterminated quoted escape");
                    let byte = bytes[position];
                    position += 1;
                    ensure!(matches!(byte, b'\\' | b'"'), "invalid quoted escape");
                    text.push(byte);
                } else {
                    ensure!(
                        !byte.is_ascii_control(),
                        "control character in quoted string"
                    );
                    text.push(byte);
                }
            }
            ensure!(closed, "unterminated quoted string");
            arguments.push(Arg::Text(String::from_utf8(text)?));
        } else {
            let start = position;
            let mut brackets = 0;
            while position < bytes.len() {
                let byte = bytes[position];
                ensure!(!byte.is_ascii_control(), "control character in atom");
                if byte == b'[' {
                    brackets += 1;
                    ensure!(brackets <= 1, "nested body section");
                }
                if byte == b']' {
                    ensure!(brackets == 1, "unmatched body section");
                    brackets -= 1;
                }
                if brackets == 0 && (byte == b' ' || byte == b'(' || byte == b')') {
                    break;
                }
                position += 1;
            }
            ensure!(
                position > start && brackets == 0,
                "invalid atom or unterminated body section"
            );
            let atom = String::from_utf8(bytes[start..position].to_vec())?;
            arguments.push(if let Some((size, non_sync)) = literal_size(&atom) {
                Arg::Marker(size, non_sync)
            } else {
                Arg::Text(atom)
            });
        }
        ensure!(arguments.len() <= 2048, "too many command arguments");
    }
    Ok(arguments)
}

pub fn quoted(value: &str) -> String {
    let mut output = String::from("\"");
    for character in value.chars() {
        match character {
            '\\' | '"' => {
                output.push('\\');
                output.push(character);
            }
            '\r' | '\n' | '\0' => output.push(' '),
            _ => output.push(character),
        }
    }
    output.push('"');
    output
}

pub fn nstring(value: Option<&str>) -> String {
    value.map(quoted).unwrap_or_else(|| "NIL".into())
}

pub fn utf7_encode(value: &str) -> String {
    let mut output = String::new();
    let mut pending = Vec::new();
    fn flush(output: &mut String, pending: &mut Vec<u8>) {
        if !pending.is_empty() {
            output.push('&');
            output.push_str(&STANDARD_NO_PAD.encode(&*pending).replace('/', ","));
            output.push('-');
            pending.clear();
        }
    }
    for character in value.chars() {
        if (' '..='~').contains(&character) {
            flush(&mut output, &mut pending);
            if character == '&' {
                output.push_str("&-")
            } else {
                output.push(character)
            }
        } else {
            let mut encoded = [0u16; 2];
            for value in character.encode_utf16(&mut encoded) {
                pending.extend_from_slice(&value.to_be_bytes());
            }
        }
    }
    flush(&mut output, &mut pending);
    output
}

pub fn utf7_decode(value: &str) -> Result<String> {
    let mut output = String::new();
    let mut remaining = value;
    while let Some(index) = remaining.find('&') {
        output.push_str(&remaining[..index]);
        let rest = &remaining[index + 1..];
        let (encoded, tail) = rest
            .split_once('-')
            .context("unterminated modified UTF-7 sequence")?;
        if encoded.is_empty() {
            output.push('&')
        } else {
            let bytes = STANDARD_NO_PAD.decode(encoded.replace(',', "/"))?;
            ensure!(bytes.len() % 2 == 0, "invalid modified UTF-7 code units");
            output.push_str(&String::from_utf16(
                &bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>(),
            )?);
        }
        remaining = tail;
    }
    output.push_str(remaining);
    Ok(output)
}

pub fn sequence_set(value: &str, maximum: u32) -> Result<Vec<(u32, u32)>> {
    let mut ranges = Vec::new();
    for part in value.split(',') {
        ensure!(ranges.len() < 1000, "too many message ranges");
        let parse = |value: &str| -> Result<u32> {
            if value == "*" {
                Ok(maximum)
            } else {
                let number = value.parse::<u32>()?;
                ensure!(number > 0, "message numbers begin at one");
                Ok(number)
            }
        };
        let (start, end) = if let Some((start, end)) = part.split_once(':') {
            (parse(start)?, parse(end)?)
        } else {
            let point = parse(part)?;
            (point, point)
        };
        ranges.push((start.min(end), start.max(end)));
    }
    Ok(ranges)
}

pub fn in_set(value: u32, ranges: &[(u32, u32)]) -> bool {
    ranges
        .iter()
        .any(|(start, end)| value >= *start && value <= *end)
}

pub fn list_match(pattern: &str, value: &str) -> bool {
    if pattern.eq_ignore_ascii_case("INBOX") {
        return value.eq_ignore_ascii_case("INBOX");
    }
    let mut previous = vec![false; value.len() + 1];
    previous[0] = true;
    for token in pattern.bytes() {
        let mut current = vec![false; value.len() + 1];
        if matches!(token, b'*' | b'%') {
            current[0] = previous[0];
        }
        for (index, character) in value.bytes().enumerate() {
            current[index + 1] = match token {
                b'*' => previous[index + 1] || current[index],
                b'%' => previous[index + 1] || (character != b'/' && current[index]),
                _ => previous[index] && token == character,
            };
        }
        previous = current;
    }
    previous[value.len()]
}

pub fn text(argument: Option<&Arg>) -> Result<&str> {
    argument.context("missing command argument")?.text()
}

pub fn flag_arguments(arguments: &[Arg]) -> Result<Vec<String>> {
    arguments
        .iter()
        .filter(|value| !value.is("(") && !value.is(")"))
        .map(|value| Ok(value.text()?.to_string()))
        .collect()
}

pub fn unsupported() -> anyhow::Error {
    anyhow::anyhow!("unsupported command arguments")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn imap_sections_and_quotes_remain_single_arguments() {
        let args = tokenize("a FETCH 1:* (BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)] FLAGS)").unwrap();
        assert_eq!(
            args[4].text().unwrap(),
            "BODY.PEEK[HEADER.FIELDS (SUBJECT FROM)]"
        );
        assert_eq!(
            tokenize("a LOGIN \"user\" \"a\\\"b\"").unwrap()[3]
                .text()
                .unwrap(),
            "a\"b"
        );
        assert!(tokenize("a LOGIN \"unterminated").is_err());
        assert!(tokenize("a FETCH 1 BODY[HEADER\rINJECT]").is_err());
    }
    #[test]
    fn mailbox_names_round_trip_and_wildcards_observe_hierarchy() {
        for value in ["INBOX", "R&D", "日本語/Archive", "旅行 ✈", "À bientôt"] {
            assert_eq!(utf7_decode(&utf7_encode(value)).unwrap(), value);
        }
        assert!(list_match("*", "one/two"));
        assert!(!list_match("%", "one/two"));
        assert!(list_match("one/%", "one/two"));
        assert_eq!(
            sequence_set("5:2,8,*", 10).unwrap(),
            vec![(2, 5), (8, 8), (10, 10)]
        );
        assert!(sequence_set("0", 10).is_err());
    }
}
