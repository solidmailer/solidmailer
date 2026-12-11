//! iCalendar/vCard content lines, preserved as supplied for subsequent client reads.
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Property {
    pub name: String,
    pub parameters: BTreeMap<String, Vec<String>>,
    pub value: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Component {
    pub name: String,
    pub properties: Vec<Property>,
    pub children: Vec<Component>,
}
impl Component {
    pub fn property(&self, name: &str) -> Option<&Property> {
        self.properties
            .iter()
            .find(|property| property.name == name)
    }
    pub fn value(&self, name: &str) -> Option<&str> {
        self.property(name).map(|property| property.value.as_str())
    }
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Property> {
        self.properties
            .iter()
            .filter(move |property| property.name == name)
    }
}

pub struct Metadata {
    pub uid: String,
    pub kind: String,
    pub start: Option<DateTime<Utc>>,
    pub end: Option<DateTime<Utc>>,
    pub text: String,
}

pub fn parse(bytes: &[u8]) -> Result<Component> {
    let text = std::str::from_utf8(bytes).context("calendar and contact data must be UTF-8")?;
    ensure!(
        !text.contains('\0'),
        "NUL is forbidden in calendar and contact data"
    );
    let mut lines: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        ensure!(
            line.len() <= 1024 * 1024 && !line.contains('\r'),
            "invalid or oversized content line"
        );
        if line.starts_with([' ', '\t']) {
            let previous = lines.last_mut().context("orphaned folded content line")?;
            ensure!(
                previous.len() + line.len() <= 1024 * 1024,
                "oversized folded content line"
            );
            previous.push_str(&line[1..]);
        } else if !line.is_empty() {
            ensure!(lines.len() < 20000, "content line limit exceeded");
            lines.push(line.to_string());
        }
    }
    let mut stack: Vec<Component> = Vec::new();
    let mut root = None;
    for line in lines {
        let property = parse_line(&line)?;
        if property.name == "BEGIN" {
            ensure!(stack.len() < 16, "component nesting limit exceeded");
            let name = property.value.to_ascii_uppercase();
            ensure!(token(&name), "invalid component name");
            stack.push(Component {
                name,
                properties: Vec::new(),
                children: Vec::new(),
            });
        } else if property.name == "END" {
            let component = stack.pop().context("unmatched component end")?;
            ensure!(
                component.name.eq_ignore_ascii_case(&property.value),
                "mismatched component end"
            );
            if let Some(parent) = stack.last_mut() {
                parent.children.push(component);
            } else {
                ensure!(root.is_none(), "multiple top-level components");
                root = Some(component);
            }
        } else {
            stack
                .last_mut()
                .context("property outside component")?
                .properties
                .push(property);
        }
    }
    ensure!(stack.is_empty(), "unterminated component");
    root.context("missing component")
}

fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}
fn split_quoted(value: &str, separator: char) -> Result<Vec<&str>> {
    let mut quoted = false;
    let mut escape = false;
    let mut start = 0;
    let mut parts = Vec::new();
    for (index, character) in value.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if character == '\\' {
            escape = true;
            continue;
        }
        if character == '"' {
            quoted = !quoted;
        }
        if character == separator && !quoted {
            parts.push(&value[start..index]);
            start = index + character.len_utf8();
        }
    }
    ensure!(!quoted, "unterminated parameter quote");
    parts.push(&value[start..]);
    Ok(parts)
}
fn parse_line(line: &str) -> Result<Property> {
    let mut quoted = false;
    let mut escape = false;
    let mut separator = None;
    for (index, character) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if character == '\\' {
            escape = true;
            continue;
        }
        if character == '"' {
            quoted = !quoted;
        }
        if character == ':' && !quoted {
            separator = Some(index);
            break;
        }
    }
    let separator = separator.context("content property requires a colon")?;
    let prefix = &line[..separator];
    let value = line[separator + 1..].to_string();
    let parts = split_quoted(prefix, ';')?;
    let name = parts[0]
        .rsplit('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    ensure!(token(&name), "invalid content property name");
    let mut parameters = BTreeMap::new();
    for part in &parts[1..] {
        let (key, value) = part
            .split_once('=')
            .context("content parameter requires a value")?;
        let key = key.to_ascii_uppercase();
        ensure!(
            token(&key) && parameters.len() < 64,
            "invalid content parameter"
        );
        let values = split_quoted(value, ',')?
            .iter()
            .map(|value| parameter_unescape(value.trim_matches('"')))
            .collect();
        ensure!(
            parameters.insert(key, values).is_none(),
            "duplicate content parameter"
        );
    }
    Ok(Property {
        name,
        parameters,
        value,
    })
}

fn parameter_unescape(value: &str) -> String {
    let mut output = String::new();
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '^' {
            match chars.peek() {
                Some('n' | 'N') => {
                    chars.next();
                    output.push('\n');
                }
                Some('\'') => {
                    chars.next();
                    output.push('"');
                }
                Some('^') => {
                    chars.next();
                    output.push('^');
                }
                _ => output.push('^'),
            }
        } else {
            output.push(character);
        }
    }
    output
}

pub fn unescape(value: &str) -> String {
    let mut output = String::new();
    let mut characters = value.chars();
    while let Some(character) = characters.next() {
        if character == '\\' {
            match characters.next() {
                Some('n' | 'N') => output.push('\n'),
                Some(character) => output.push(character),
                None => output.push('\\'),
            }
        } else {
            output.push(character)
        }
    }
    output
}
pub fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\r', "")
        .replace('\n', "\\n")
        .replace(';', "\\;")
        .replace(',', "\\,")
}

pub fn datetime(property: &Property) -> Result<(DateTime<Utc>, bool)> {
    let value = &property.value;
    let all_day = property.parameters.get("VALUE").is_some_and(|values| {
        values
            .iter()
            .any(|value| value.eq_ignore_ascii_case("DATE"))
    }) || value.len() == 8;
    if all_day {
        return Ok((
            NaiveDate::parse_from_str(value, "%Y%m%d")?
                .and_hms_opt(0, 0, 0)
                .context("invalid calendar date")?
                .and_utc(),
            true,
        ));
    }
    let utc = value.ends_with('Z');
    let naive = NaiveDateTime::parse_from_str(value.trim_end_matches('Z'), "%Y%m%dT%H%M%S")?;
    if utc {
        return Ok((naive.and_utc(), false));
    }
    let timezone = property
        .parameters
        .get("TZID")
        .and_then(|values| values.first())
        .map(String::as_str)
        .unwrap_or("UTC");
    let timezone = timezone
        .strip_prefix("/freeassociation.sourceforge.net/Tzfile/")
        .unwrap_or(timezone);
    let zone: chrono_tz::Tz = timezone
        .parse()
        .map_err(|_| anyhow::anyhow!("unsupported calendar timezone"))?;
    // RFC 5545 selects the first occurrence of an ambiguous local time.
    let date = zone
        .from_local_datetime(&naive)
        .earliest()
        .or_else(|| {
            // A nonexistent local time uses the UTC offset before the DST gap.
            let before = naive - Duration::hours(3);
            zone.from_local_datetime(&before)
                .earliest()
                .map(|date| date + Duration::hours(3))
        })
        .context("invalid local calendar date")?;
    Ok((date.with_timezone(&Utc), false))
}

pub fn duration(value: &str) -> Result<Duration> {
    let (negative, value) = if let Some(value) = value.strip_prefix('-') {
        (true, value)
    } else {
        (false, value.strip_prefix('+').unwrap_or(value))
    };
    let value = value
        .strip_prefix('P')
        .context("invalid calendar duration")?;
    let mut seconds = 0i64;
    let mut number = String::new();
    let mut time = false;
    let mut units = 0;
    let mut last_unit = 0;
    let mut after_time = 0;
    for character in value.chars() {
        if character.is_ascii_digit() {
            ensure!(number.len() < 10, "calendar duration overflow");
            number.push(character);
            continue;
        }
        if character == 'T' {
            ensure!(
                !time && number.is_empty() && last_unit != 1,
                "invalid calendar duration"
            );
            time = true;
            continue;
        }
        let amount = number.parse::<i64>().context("invalid calendar duration")?;
        number.clear();
        units += 1;
        let (order, factor) = match character {
            'W' if !time && units == 1 => (1, 7 * 86400),
            'D' if !time && units == 1 => (2, 86400),
            'H' if time => (3, 3600),
            'M' if time => (4, 60),
            'S' if time => (5, 1),
            _ => bail!("invalid calendar duration unit"),
        };
        ensure!(
            order > last_unit,
            "duplicate or misordered calendar duration unit"
        );
        last_unit = order;
        if time {
            after_time += 1;
        }
        seconds = seconds
            .checked_add(
                amount
                    .checked_mul(factor)
                    .context("calendar duration overflow")?,
            )
            .context("calendar duration overflow")?;
    }
    ensure!(
        number.is_empty() && units > 0 && (!time || after_time > 0),
        "invalid calendar duration"
    );
    let duration = Duration::try_seconds(seconds).context("calendar duration overflow")?;
    Ok(if negative { -duration } else { duration })
}

pub fn calendar(bytes: &[u8]) -> Result<Metadata> {
    let root = parse(bytes)?;
    ensure!(
        root.name == "VCALENDAR" && root.value("VERSION") == Some("2.0"),
        "a VERSION:2.0 VCALENDAR is required"
    );
    ensure!(
        root.value("METHOD").is_none(),
        "calendar object resources must not contain METHOD"
    );
    let mut uid = None;
    let mut kind = None;
    let mut first_start = None;
    let mut last_end = None;
    let mut text = String::new();
    let mut components = 0;
    for component in &root.children {
        if component.name == "VTIMEZONE" {
            continue;
        }
        ensure!(
            matches!(component.name.as_str(), "VEVENT" | "VTODO"),
            "unsupported calendar component"
        );
        components += 1;
        ensure!(
            component.values("UID").count() == 1,
            "exactly one UID is required"
        );
        let value = unescape(component.value("UID").context("missing calendar UID")?);
        ensure!(
            !value.is_empty() && value.len() <= 1024,
            "invalid calendar UID"
        );
        if let Some(previous) = &uid {
            ensure!(
                previous == &value,
                "all recurrence instances must have the same UID"
            );
        } else {
            uid = Some(value);
        }
        if let Some(previous) = &kind {
            ensure!(
                previous == &component.name,
                "mixed calendar component types"
            );
        } else {
            kind = Some(component.name.clone());
        }
        let start = component.property("DTSTART").map(datetime).transpose()?;
        ensure!(
            component.name != "VEVENT" || start.is_some(),
            "VEVENT requires DTSTART"
        );
        if let Some(stamp) = component.property("DTSTAMP") {
            datetime(stamp)?;
        } else {
            bail!("calendar component requires DTSTAMP")
        }
        let end = component
            .property(if component.name == "VTODO" {
                "DUE"
            } else {
                "DTEND"
            })
            .map(datetime)
            .transpose()?
            .map(|value| value.0)
            .or_else(|| {
                start.map(|value| {
                    if value.1 {
                        value.0 + Duration::days(1)
                    } else {
                        value.0
                    }
                })
            });
        let end = if let (Some(start), Some(value)) = (start, component.value("DURATION")) {
            Some(
                start
                    .0
                    .checked_add_signed(duration(value)?)
                    .context("calendar duration overflow")?,
            )
        } else {
            end
        };
        if let Some(start) = start {
            if let Some(end) = end {
                ensure!(end >= start.0, "calendar end precedes start");
            }
            first_start =
                Some(first_start.map_or(start.0, |previous: DateTime<Utc>| previous.min(start.0)));
        }
        if let Some(end) = end {
            last_end = Some(last_end.map_or(end, |previous: DateTime<Utc>| previous.max(end)));
        }
        if let Some(rule) = component.value("RRULE") {
            ensure!(rule.len() <= 4096, "recurrence rule too long");
            let _: rrule::RRule<rrule::Unvalidated> =
                rule.parse().context("invalid recurrence rule")?;
        }
        for property in &component.properties {
            if matches!(
                property.name.as_str(),
                "SUMMARY" | "DESCRIPTION" | "LOCATION" | "ATTENDEE" | "ORGANIZER"
            ) {
                text.push_str(&unescape(&property.value));
                text.push('\n');
            }
        }
    }
    ensure!(
        (1..=1000).contains(&components),
        "calendar object must contain 1 to 1000 event/task instances"
    );
    Ok(Metadata {
        uid: uid.context("missing calendar UID")?,
        kind: kind.context("missing calendar component")?,
        start: first_start,
        end: last_end,
        text,
    })
}

pub fn card(bytes: &[u8]) -> Result<Metadata> {
    let root = parse(bytes)?;
    ensure!(
        root.name == "VCARD" && matches!(root.value("VERSION"), Some("3.0" | "4.0")),
        "a VERSION:3.0 or 4.0 VCARD is required"
    );
    ensure!(
        root.children.is_empty() && root.values("UID").count() == 1,
        "vCard requires one UID and no nested components"
    );
    ensure!(
        root.value("FN").is_some_and(|value| !value.is_empty()),
        "vCard requires FN"
    );
    let uid = unescape(root.value("UID").context("missing vCard UID")?);
    ensure!(!uid.is_empty() && uid.len() <= 1024, "invalid vCard UID");
    let text = root
        .properties
        .iter()
        .filter(|property| !matches!(property.name.as_str(), "PHOTO" | "LOGO" | "KEY"))
        .map(|property| unescape(&property.value))
        .collect::<Vec<_>>()
        .join("\n");
    Ok(Metadata {
        uid,
        kind: "VCARD".into(),
        start: None,
        end: None,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn calendar_content_handles_folding_timezones_and_recurrence_uids() {
        let data=b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:one\r\nDTSTAMP:20261211T120000Z\r\nDTSTART;TZID=Europe/Berlin:20261212T100000\r\nDURATION:PT1H\r\nSUMMARY:Hello\\,\r\n  world\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let metadata = calendar(data).unwrap();
        assert_eq!(metadata.uid, "one");
        assert_eq!(metadata.start.unwrap().format("%H:%M").to_string(), "09:00");
        assert!(metadata.text.contains("Hello, world"));
        assert_eq!(duration("P1DT2H30M").unwrap(), Duration::minutes(1590));
        assert!(duration("P99999999999W").is_err());
        for invalid in ["P1W1D", "P1DT", "P1D1D", "PT1M2H", "PT", "P1WT1S"] {
            assert!(duration(invalid).is_err(), "{invalid}");
        }
        assert_eq!(parameter_unescape("^^n ^n ^' ^x"), "^n \n \" ^x");
        assert!(
            calendar(
                b"BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:x\nEND:VTODO\nEND:VCALENDAR"
            )
            .is_err()
        );
    }
    #[test]
    fn cards_validate_structure_and_preserve_parameter_values() {
        let card=b"BEGIN:VCARD\r\nVERSION:4.0\r\nUID:contact-1\r\nFN:Alice\r\nitem1.EMAIL;TYPE=work,INTERNET;X-LABEL=\"Office: east\":alice@example.test\r\nEND:VCARD\r\n";
        assert_eq!(super::card(card).unwrap().uid, "contact-1");
        let parsed = parse(card).unwrap();
        assert_eq!(
            parsed.property("EMAIL").unwrap().parameters["X-LABEL"],
            vec!["Office: east"]
        );
        assert!(super::card(b"BEGIN:VCARD\nVERSION:4.0\nFN:Alice\nEND:VCARD").is_err());
    }
}
