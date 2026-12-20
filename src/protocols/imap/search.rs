use super::{
    Record,
    syntax::{Arg, in_set, sequence_set, text},
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, NaiveDate};
use mail_parser::MessageParser;

#[derive(Debug)]
pub enum Search {
    All,
    ModSeq(u64),
    Flag(String, bool),
    Recent(bool),
    Header(String, String),
    Body(String),
    Text(String),
    Before(NaiveDate, bool),
    On(NaiveDate, bool),
    Since(NaiveDate, bool),
    Larger(i64),
    Smaller(i64),
    Set(String, bool),
    Not(Box<Self>),
    Or(Box<Self>, Box<Self>),
    And(Vec<Self>),
}

impl Search {
    pub fn parse(arguments: &[Arg]) -> Result<Self> {
        let mut offset = 0;
        if arguments.first().is_some_and(|arg| arg.is("CHARSET")) {
            let charset = text(arguments.get(1))?;
            ensure!(
                charset.eq_ignore_ascii_case("UTF-8") || charset.eq_ignore_ascii_case("US-ASCII"),
                "unsupported search charset"
            );
            offset = 2;
        }
        let mut result = Vec::new();
        while offset < arguments.len() {
            result.push(parse_key(arguments, &mut offset, 0)?);
        }
        ensure!(!result.is_empty(), "at least one search key is required");
        Ok(Self::And(result))
    }

    pub fn needs_body(&self) -> bool {
        match self {
            Self::Body(_)
            | Self::Text(_)
            | Self::Header(_, _)
            | Self::Before(_, true)
            | Self::On(_, true)
            | Self::Since(_, true) => true,
            Self::And(values) => values.iter().any(Self::needs_body),
            Self::Not(value) => value.needs_body(),
            Self::Or(a, b) => a.needs_body() || b.needs_body(),
            _ => false,
        }
    }

    pub fn matches(
        &self,
        record: &Record,
        sequence: u32,
        maximum: u32,
        uid_max: u32,
        raw: Option<&[u8]>,
    ) -> Result<bool> {
        let contains =
            |value: &str, needle: &str| value.to_lowercase().contains(&needle.to_lowercase());
        let date = |sent: bool| -> Option<NaiveDate> {
            if sent {
                raw.and_then(|raw| MessageParser::default().parse(raw))
                    .and_then(|message| message.date().map(|date| date.to_rfc3339()))
                    .and_then(|date| DateTime::parse_from_rfc3339(&date).ok())
                    .map(|date| date.date_naive())
            } else {
                Some(record.internal_date().date_naive())
            }
        };
        Ok(match self {
            Self::All => true,
            Self::ModSeq(n) => record.revision as u64 >= *n,
            Self::Flag(flag, present) => {
                record
                    .flags
                    .iter()
                    .any(|value| value.eq_ignore_ascii_case(flag))
                    == *present
            }
            Self::Recent(value) => record.recent == *value,
            Self::Header(name, needle) => {
                let raw = raw.unwrap_or_default();
                if needle.is_empty() {
                    return Ok(super::fetch::headers(raw).split(|byte| *byte == b'\n').any(
                        |line| {
                            line.split(|byte| *byte == b':')
                                .next()
                                .is_some_and(|field| field.eq_ignore_ascii_case(name.as_bytes()))
                        },
                    ));
                }
                let message = MessageParser::default().parse(raw);
                let known = message.as_ref().and_then(|message| match name.as_str() {
                    "SUBJECT" => message.subject().map(str::to_string),
                    "FROM" => Some(
                        message
                            .from()
                            .map(|list| {
                                list.mailboxes()
                                    .map(|m| {
                                        format!(
                                            "{} {}",
                                            m.name().unwrap_or_default(),
                                            m.address().unwrap_or_default()
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            })
                            .unwrap_or_default(),
                    ),
                    "TO" => Some(
                        message
                            .to()
                            .map(|list| {
                                list.mailboxes()
                                    .map(|m| {
                                        format!(
                                            "{} {}",
                                            m.name().unwrap_or_default(),
                                            m.address().unwrap_or_default()
                                        )
                                    })
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            })
                            .unwrap_or_default(),
                    ),
                    "CC" => Some(
                        message
                            .cc()
                            .map(|list| {
                                list.mailboxes()
                                    .filter_map(|m| m.address().map(str::to_string))
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            })
                            .unwrap_or_default(),
                    ),
                    "BCC" => Some(
                        message
                            .bcc()
                            .map(|list| {
                                list.mailboxes()
                                    .filter_map(|m| m.address().map(str::to_string))
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            })
                            .unwrap_or_default(),
                    ),
                    _ => None,
                });
                if let Some(value) = known {
                    (!needle.is_empty() || !value.is_empty()) && contains(&value, needle)
                } else {
                    let mut value = String::new();
                    let mut selected = false;
                    for line in super::fetch::headers(raw).split_inclusive(|&byte| byte == b'\n') {
                        if !matches!(line.first(), Some(b' ' | b'\t')) {
                            selected = line
                                .split(|&byte| byte == b':')
                                .next()
                                .is_some_and(|header| header.eq_ignore_ascii_case(name.as_bytes()));
                        }
                        if selected {
                            value.push_str(&String::from_utf8_lossy(line));
                        }
                    }
                    if needle.is_empty() {
                        !value.is_empty()
                    } else {
                        contains(&value, needle)
                    }
                }
            }
            Self::Body(needle) | Self::Text(needle) => {
                let raw = raw.unwrap_or_default();
                let value = MessageParser::default()
                    .parse(raw)
                    .map(|message| {
                        message
                            .parts()
                            .filter_map(|part| part.text().map(|text| text.into_owned()))
                            .collect::<Vec<_>>()
                            .join("\n")
                    })
                    .unwrap_or_default();
                contains(&value, needle)
                    || (matches!(self, Self::Text(_))
                        && contains(&String::from_utf8_lossy(super::fetch::headers(raw)), needle))
            }
            Self::Before(target, sent) => date(*sent).is_some_and(|date| date < *target),
            Self::On(target, sent) => date(*sent).is_some_and(|date| date == *target),
            Self::Since(target, sent) => date(*sent).is_some_and(|date| date >= *target),
            Self::Larger(value) => record.size > *value,
            Self::Smaller(value) => record.size < *value,
            Self::Set(value, uid) => in_set(
                if *uid { record.uid as u32 } else { sequence },
                &sequence_set(value, if *uid { uid_max } else { maximum })?,
            ),
            Self::Not(value) => !value.matches(record, sequence, maximum, uid_max, raw)?,
            Self::Or(a, b) => {
                a.matches(record, sequence, maximum, uid_max, raw)?
                    || b.matches(record, sequence, maximum, uid_max, raw)?
            }
            Self::And(values) => {
                let mut all = true;
                for value in values {
                    if !value.matches(record, sequence, maximum, uid_max, raw)? {
                        all = false;
                        break;
                    }
                }
                all
            }
        })
    }
}

fn parse_key(arguments: &[Arg], offset: &mut usize, depth: usize) -> Result<Search> {
    ensure!(depth <= 32, "search nesting is too deep");
    let token = text(arguments.get(*offset))?.to_ascii_uppercase();
    *offset += 1;
    let mut value = || -> Result<String> {
        let value = text(arguments.get(*offset))?.to_string();
        *offset += 1;
        Ok(value)
    };
    Ok(match token.as_str() {
        "ALL" => Search::All,
        "MODSEQ" => {
            let mut v = value()?;
            if v.starts_with('/') {
                ensure!(
                    matches!(
                        value()?.to_ascii_lowercase().as_str(),
                        "all" | "priv" | "shared"
                    ),
                    "Invalid modseq entry type"
                );
                v = value()?;
            }
            Search::ModSeq(v.parse()?)
        }
        "SEEN" => Search::Flag("\\Seen".into(), true),
        "UNSEEN" => Search::Flag("\\Seen".into(), false),
        "ANSWERED" => Search::Flag("\\Answered".into(), true),
        "UNANSWERED" => Search::Flag("\\Answered".into(), false),
        "FLAGGED" => Search::Flag("\\Flagged".into(), true),
        "UNFLAGGED" => Search::Flag("\\Flagged".into(), false),
        "DELETED" => Search::Flag("\\Deleted".into(), true),
        "UNDELETED" => Search::Flag("\\Deleted".into(), false),
        "DRAFT" => Search::Flag("\\Draft".into(), true),
        "UNDRAFT" => Search::Flag("\\Draft".into(), false),
        "RECENT" => Search::Recent(true),
        "NEW" => Search::And(vec![
            Search::Recent(true),
            Search::Flag("\\Seen".into(), false),
        ]),
        "OLD" => Search::Recent(false),
        "KEYWORD" => Search::Flag(value()?, true),
        "UNKEYWORD" => Search::Flag(value()?, false),
        "SUBJECT" | "FROM" | "TO" | "CC" | "BCC" => Search::Header(token, value()?),
        "HEADER" => {
            let name = value()?.to_ascii_uppercase();
            Search::Header(name, value()?)
        }
        "BODY" => Search::Body(value()?),
        "TEXT" => Search::Text(value()?),
        "BEFORE" | "SENTBEFORE" => {
            Search::Before(parse_date(&value()?)?, token.starts_with("SENT"))
        }
        "ON" | "SENTON" => Search::On(parse_date(&value()?)?, token.starts_with("SENT")),
        "SINCE" | "SENTSINCE" => Search::Since(parse_date(&value()?)?, token.starts_with("SENT")),
        "LARGER" => Search::Larger(value()?.parse()?),
        "SMALLER" => Search::Smaller(value()?.parse()?),
        "UID" => Search::Set(value()?, true),
        "NOT" => Search::Not(Box::new(parse_key(arguments, offset, depth + 1)?)),
        "OR" => {
            let a = parse_key(arguments, offset, depth + 1)?;
            let b = parse_key(arguments, offset, depth + 1)?;
            Search::Or(Box::new(a), Box::new(b))
        }
        "(" => {
            let mut values = Vec::new();
            while arguments.get(*offset).is_some_and(|arg| !arg.is(")")) {
                values.push(parse_key(arguments, offset, depth + 1)?);
            }
            ensure!(
                arguments.get(*offset).is_some_and(|arg| arg.is(")")),
                "unterminated search group"
            );
            *offset += 1;
            Search::And(values)
        }
        value
            if value
                .bytes()
                .all(|c| c.is_ascii_digit() || b"*:,.".contains(&c)) =>
        {
            Search::Set(value.to_string(), false)
        }
        _ => bail!("unsupported search key"),
    })
}

fn parse_date(value: &str) -> Result<NaiveDate> {
    NaiveDate::parse_from_str(value, "%d-%b-%Y").context("invalid search date")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::imap::syntax::tokenize;
    #[test]
    fn search_boolean_grammar_is_bounded_and_validated() {
        assert!(
            Search::parse(&tokenize("OR (SEEN FROM \"alice@example.com\") NOT DELETED").unwrap())
                .is_ok()
        );
        assert!(Search::parse(&tokenize("OR SEEN").unwrap()).is_err());
        assert!(Search::parse(&tokenize("(SEEN").unwrap()).is_err());
        assert!(Search::parse(&tokenize("CHARSET unsupported ALL").unwrap()).is_err());
    }
}

// RFC 4731. RETURN () requests ALL. A newline cannot appear in the
// correlator because the command reader validates tags before dispatch.
pub(super) fn results(args: &[Arg]) -> Result<(Option<Vec<String>>, &[Arg])> {
    if !args.first().is_some_and(|a| a.is("RETURN")) {
        return Ok((None, args));
    }
    ensure!(
        args.get(1).is_some_and(|a| a.is("(")),
        "expected search result options"
    );
    let end = args
        .iter()
        .position(|a| a.is(")"))
        .context("unterminated result options")?;
    let mut list = Vec::new();
    for arg in &args[2..end] {
        let item = arg.text()?.to_ascii_uppercase();
        ensure!(
            matches!(item.as_str(), "MIN" | "MAX" | "COUNT" | "ALL"),
            "unsupported result"
        );
        if !list.contains(&item) {
            list.push(item);
        }
    }
    if list.is_empty() {
        list.push("ALL".into());
    }
    Ok((Some(list), &args[end + 1..]))
}

pub(super) fn response(
    tag: &str,
    uid: bool,
    returns: Option<Vec<String>>,
    found: &[(i64, i64)],
    revision: Option<i64>,
) -> String {
    let Some(options) = returns else {
        let mut line = "* SEARCH".to_owned();
        for (number, _) in found {
            line.push(' ');
            line.push_str(&number.to_string());
        }
        if let Some(high) = revision.filter(|v| *v > 0) {
            line += &format!(" (MODSEQ {high})");
        }
        line += "\r\n";
        return line;
    };
    let mut line = format!(
        "* ESEARCH (TAG {}){}",
        super::syntax::quoted(tag),
        if uid { " UID" } else { "" }
    );
    let mut highest = 0;
    for item in options {
        let value = match item.as_str() {
            "COUNT" => {
                highest = revision.unwrap_or(0);
                found.len().to_string()
            }
            _ if found.is_empty() => continue,
            "ALL" => {
                highest = revision.unwrap_or(0);
                super::sync::numbers(found.iter().map(|(n, _)| *n))
            }
            _ => {
                let (n, v) = if item == "MIN" {
                    found[0]
                } else {
                    found[found.len() - 1]
                };
                highest = highest.max(v);
                n.to_string()
            }
        };
        line += &format!(" {item} {value}");
    }
    if highest > 0 && revision.is_some() {
        line += &format!(" MODSEQ {highest}");
    }
    line += "\r\n";
    line
}

#[cfg(test)]
mod extended_tests {
    use super::*;
    #[test]
    fn result_selection() {
        let ids = [(4, 3), (5, 30), (6, 2), (11, 5)];
        for (options, expected) in [
            ("MIN", "MIN 4 MODSEQ 3"),
            ("MAX MIN", "MAX 11 MIN 4 MODSEQ 5"),
            ("MIN COUNT", "MIN 4 COUNT 4 MODSEQ 30"),
            ("", "ALL 4:6,11 MODSEQ 30"),
        ] {
            let args = super::super::syntax::tokenize(&format!("RETURN ({options}) ALL")).unwrap();
            let (r, rest) = results(&args).unwrap();
            assert!(rest[0].is("ALL"));
            assert_eq!(
                response("a1", true, r, &ids, Some(30)),
                format!("* ESEARCH (TAG \"a1\") UID {expected}\r\n")
            );
        }
        assert_eq!(
            response(
                "s",
                false,
                Some(vec!["ALL".into(), "COUNT".into()]),
                &[],
                None
            ),
            "* ESEARCH (TAG \"s\") COUNT 0\r\n"
        );
    }
}
