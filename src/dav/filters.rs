use super::{
    collation::TextMatch,
    content::{self, Component, Property},
    props::{CAL, CARD},
};
use crate::xml::Node;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use rrule::{Frequency, RRule, RRuleSet, Unvalidated};

#[derive(Debug, thiserror::Error)]
#[error("Calendar query exceeds recurrence processing limits")]
pub struct Limit;

#[derive(Clone, Copy)]
pub struct Window {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
}
impl Window {
    pub fn parse(node: &Node) -> Result<Self> {
        let start = node
            .attr("start")
            .map(utc)
            .transpose()?
            .unwrap_or(DateTime::<Utc>::MIN_UTC);
        let end = node
            .attr("end")
            .map(utc)
            .transpose()?
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        ensure!(start < end, "invalid calendar time range");
        Ok(Self { start, end })
    }
    fn overlaps(&self, start: DateTime<Utc>, end: DateTime<Utc>) -> bool {
        start < self.end
            && if end > start {
                end > self.start
            } else {
                start >= self.start
            }
    }
}
pub fn utc(value: &str) -> Result<DateTime<Utc>> {
    ensure!(
        value.len() == 16 && value.ends_with('Z'),
        "calendar query dates must be UTC"
    );
    Ok(NaiveDateTime::parse_from_str(value, "%Y%m%dT%H%M%SZ")?.and_utc())
}

pub fn card_matches(card: &Component, filter: &Node) -> Result<bool> {
    ensure!(filter.is(CARD, "filter"), "expected addressbook filter");
    let all = test(filter, false)?;
    let mut matches = Vec::new();
    for property in filter.children() {
        ensure!(
            property.is(CARD, "prop-filter"),
            "unsupported addressbook filter"
        );
        matches.push(property_matches(card, property, false)?);
    }
    Ok(matches.is_empty()
        || if all {
            matches.into_iter().all(|value| value)
        } else {
            matches.into_iter().any(|value| value)
        })
}

fn test(node: &Node, default_all: bool) -> Result<bool> {
    match node.attr("test") {
        None => Ok(default_all),
        Some("allof") => Ok(true),
        Some("anyof") => Ok(false),
        _ => bail!("invalid filter test"),
    }
}

fn property_matches(component: &Component, filter: &Node, calendar: bool) -> Result<bool> {
    let name = filter
        .attr("name")
        .context("property filter requires name")?
        .to_ascii_uppercase();
    let properties: Vec<_> = component.values(&name).collect();
    let namespace = if calendar { CAL } else { CARD };
    if filter.child(namespace, "is-not-defined").is_some() {
        ensure!(
            filter.children().count() == 1,
            "is-not-defined must be exclusive"
        );
        return Ok(properties.is_empty());
    }
    let all = if calendar { true } else { test(filter, false)? };
    for property in properties {
        let mut results = Vec::new();
        for condition in filter.children() {
            ensure!(
                condition.namespace == namespace,
                "unsupported property filter namespace"
            );
            results.push(match condition.name.as_str() {
                "text-match" => {
                    TextMatch::parse(condition)?.matches(&content::unescape(&property.value))
                }
                "param-filter" => parameter_matches(property, condition, calendar)?,
                "time-range" if calendar => {
                    let window = Window::parse(condition)?;
                    let (value, _) = content::datetime(property)?;
                    value >= window.start && value < window.end
                }
                _ => bail!("unsupported property filter"),
            });
        }
        if results.is_empty()
            || if all {
                results.into_iter().all(|value| value)
            } else {
                results.into_iter().any(|value| value)
            }
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn parameter_matches(property: &Property, filter: &Node, calendar: bool) -> Result<bool> {
    let name = filter
        .attr("name")
        .context("parameter filter requires name")?
        .to_ascii_uppercase();
    let values = property.parameters.get(&name);
    let namespace = if calendar { CAL } else { CARD };
    if filter.child(namespace, "is-not-defined").is_some() {
        ensure!(
            filter.children().count() == 1,
            "is-not-defined must be exclusive"
        );
        return Ok(values.is_none());
    }
    let Some(values) = values else {
        return Ok(false);
    };
    for condition in filter.children() {
        ensure!(
            condition.is(namespace, "text-match"),
            "unsupported parameter filter"
        );
        let matcher = TextMatch::parse(condition)?;
        if !values.iter().any(|value| matcher.matches(value)) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn calendar_matches(calendar: &Component, filter: &Node) -> Result<bool> {
    ensure!(filter.is(CAL, "filter"), "expected calendar filter");
    let mut children = filter.children();
    let root = children
        .next()
        .context("calendar filter requires comp-filter")?;
    ensure!(
        children.next().is_none()
            && root.is(CAL, "comp-filter")
            && root.attr("name") == Some("VCALENDAR"),
        "calendar filter must begin with VCALENDAR"
    );
    component_matches(calendar, root, calendar, 0)
}

fn component_matches(
    component: &Component,
    filter: &Node,
    root: &Component,
    depth: usize,
) -> Result<bool> {
    ensure!(depth < 16, "calendar filter nesting limit exceeded");
    let name = filter
        .attr("name")
        .context("component filter requires name")?;
    if component.name != name {
        return Ok(false);
    }
    ensure!(
        filter.child(CAL, "is-not-defined").is_none(),
        "is-not-defined must be evaluated against the parent"
    );
    for condition in filter.children() {
        ensure!(
            condition.namespace == CAL,
            "unsupported calendar filter namespace"
        );
        let matched = match condition.name.as_str() {
            "comp-filter" => {
                let name = condition
                    .attr("name")
                    .context("component filter requires name")?;
                let candidates: Vec<_> = component
                    .children
                    .iter()
                    .filter(|component| component.name == name)
                    .collect();
                if condition.child(CAL, "is-not-defined").is_some() {
                    ensure!(
                        condition.children().count() == 1,
                        "is-not-defined must be exclusive"
                    );
                    candidates.is_empty()
                } else {
                    let mut any = false;
                    for candidate in candidates {
                        if component_matches(candidate, condition, root, depth + 1)? {
                            any = true;
                            break;
                        }
                    }
                    any
                }
            }
            "prop-filter" => property_matches(component, condition, true)?,
            "time-range" => component_in_window(component, root, Window::parse(condition)?)?,
            _ => bail!("unsupported calendar component filter"),
        };
        if !matched {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn start_end(
    component: &Component,
) -> Result<(Option<DateTime<Utc>>, Option<DateTime<Utc>>)> {
    let start = component
        .property("DTSTART")
        .map(content::datetime)
        .transpose()?;
    let mut end = component
        .property(if component.name == "VTODO" {
            "DUE"
        } else {
            "DTEND"
        })
        .map(content::datetime)
        .transpose()?
        .map(|value| value.0);
    if let Some((start, all_day)) = start {
        if let Some(duration) = component.value("DURATION") {
            end = Some(
                start
                    .checked_add_signed(content::duration(duration)?)
                    .context("calendar duration overflow")?,
            );
        } else if end.is_none() {
            end = Some(if all_day {
                start + Duration::days(1)
            } else {
                start
            });
        }
    }
    Ok((start.map(|value| value.0), end))
}

fn component_in_window(component: &Component, root: &Component, window: Window) -> Result<bool> {
    ensure!(
        matches!(component.name.as_str(), "VEVENT" | "VTODO"),
        "time range is unsupported for this component"
    );
    let (start, end) = start_end(component)?;
    let recurring = component.property("RECURRENCE-ID").is_none()
        && (component.values("RRULE").next().is_some()
            || component.values("RDATE").next().is_some());
    if !recurring {
        return if component.name == "VTODO" {
            todo_in_window(component, window, Duration::zero())
        } else {
            let start = start.context("event requires DTSTART")?;
            Ok(window.overlaps(start, end.unwrap_or(start)))
        };
    }
    let start = start.context("recurrence requires DTSTART")?;
    let end = end.unwrap_or(start);
    let duration = end - start;
    let mut dates = recurrences(component, window.end)?;
    let uid = component.value("UID");
    for exception in &root.children {
        if exception.name == component.name && exception.value("UID") == uid {
            if let Some(id) = exception.property("RECURRENCE-ID") {
                ensure!(!id.parameters.contains_key("RANGE"), Limit);
                let timestamp = content::datetime(id)?.0.timestamp();
                dates.retain(|date| date.timestamp() != timestamp);
            }
        }
    }
    for date in dates {
        if component.name == "VTODO" {
            if todo_in_window(component, window, date - start)? {
                return Ok(true);
            }
        } else if date
            .checked_add_signed(duration)
            .is_some_and(|end| window.overlaps(date, end))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The inclusive boundaries for VTODO differ from VEVENT (RFC 4791 9.9).
fn todo_in_window(component: &Component, window: Window, shift: Duration) -> Result<bool> {
    let shifted = |name| -> Result<Option<DateTime<Utc>>> {
        component
            .property(name)
            .map(|property| {
                content::datetime(property)?
                    .0
                    .checked_add_signed(shift)
                    .context("recurrence date overflow")
            })
            .transpose()
    };
    let start = shifted("DTSTART")?;
    let due = shifted("DUE")?;
    let (a, b) = (window.start, window.end);
    Ok(match (start, due, component.value("DURATION")) {
        (Some(start), None, Some(duration)) => {
            let end = start
                .checked_add_signed(content::duration(duration)?)
                .context("calendar duration overflow")?;
            a <= end && (b > start || b >= end)
        }
        (Some(start), Some(due), None) => (a < due || a <= start) && (b > start || b >= due),
        (Some(start), None, None) => a <= start && b > start,
        (None, Some(due), None) => a < due && b >= due,
        (None, None, None) => {
            let created = component
                .property("CREATED")
                .map(content::datetime)
                .transpose()?
                .map(|date| date.0);
            let completed = component
                .property("COMPLETED")
                .map(content::datetime)
                .transpose()?
                .map(|date| date.0);
            match (created, completed) {
                (Some(created), Some(completed)) => {
                    (a <= created || a <= completed) && (b >= created || b >= completed)
                }
                (None, Some(completed)) => a <= completed && b >= completed,
                (Some(created), None) => b > created,
                (None, None) => true,
            }
        }
        _ => bail!("invalid task start, duration and due combination"),
    })
}

/// Bound both historical iteration and per-period expansion; never use the
/// recurrence library's unchecked iterator on client-supplied data.
pub fn recurrences(component: &Component, before: DateTime<Utc>) -> Result<Vec<DateTime<Utc>>> {
    let property = component
        .property("DTSTART")
        .context("recurrence requires DTSTART")?;
    let (start, _) = content::datetime(property)?;
    let zone = property
        .parameters
        .get("TZID")
        .and_then(|values| values.first())
        .map(String::as_str)
        .unwrap_or("UTC");
    let zone = zone
        .strip_prefix("/freeassociation.sourceforge.net/Tzfile/")
        .unwrap_or(zone);
    let timezone = rrule::Tz::Tz(
        zone.parse::<chrono_tz::Tz>()
            .map_err(|_| anyhow::anyhow!("unsupported recurrence timezone"))?,
    );
    let dt_start = start.with_timezone(&timezone);
    let mut set = RRuleSet::new(dt_start);
    ensure!(
        component.values("RRULE").count() <= 8
            && !component
                .properties
                .iter()
                .any(|property| property.name == "EXRULE"),
        Limit
    );
    for property in component.values("RRULE") {
        let rule: RRule<Unvalidated> = property.value.parse()?;
        let rule = rule.validate(dt_start)?;
        let times = match rule.get_freq() {
            Frequency::Yearly | Frequency::Monthly | Frequency::Weekly | Frequency::Daily => {
                rule.get_by_hour().len().max(1)
                    * rule.get_by_minute().len().max(1)
                    * rule.get_by_second().len().max(1)
            }
            Frequency::Hourly => {
                rule.get_by_minute().len().max(1) * rule.get_by_second().len().max(1)
            }
            Frequency::Minutely => rule.get_by_second().len().max(1),
            Frequency::Secondly => 1,
        };
        let days = match rule.get_freq() {
            Frequency::Yearly => 366,
            Frequency::Monthly => 31,
            Frequency::Weekly => 7,
            _ => 1,
        };
        ensure!(times * days <= 10000, Limit);
        set = set.rrule(rule);
    }
    set = set.rdate(dt_start);
    for name in ["RDATE", "EXDATE"] {
        for property in component.values(name) {
            ensure!(
                !property
                    .parameters
                    .get("VALUE")
                    .is_some_and(|values| values.iter().any(|value| value == "PERIOD")),
                Limit
            );
            for value in property.value.split(',') {
                let property = Property {
                    name: "DTSTART".into(),
                    parameters: property.parameters.clone(),
                    value: value.into(),
                };
                let date = content::datetime(&property)?.0.with_timezone(&timezone);
                set = if name == "RDATE" {
                    set.rdate(date)
                } else {
                    set.exdate(date)
                };
            }
        }
    }
    let result = set.before(before.with_timezone(&timezone)).all(65535);
    ensure!(!result.limited, Limit);
    Ok(result
        .dates
        .into_iter()
        .map(|date| date.with_timezone(&Utc))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn card_queries_combine_property_parameter_and_unicode_filters() {
        let card=content::parse("BEGIN:VCARD\nVERSION:4.0\nUID:one\nFN:München Office\nEMAIL;TYPE=work:hello@example.test\nEND:VCARD".as_bytes()).unwrap();
        let filter=crate::xml::parse(format!("<a:filter xmlns:a=\"{CARD}\" test=\"allof\"><a:prop-filter name=\"FN\"><a:text-match>MÜNCHEN</a:text-match></a:prop-filter><a:prop-filter name=\"EMAIL\"><a:param-filter name=\"TYPE\"><a:text-match>WORK</a:text-match></a:param-filter></a:prop-filter></a:filter>").as_bytes()).unwrap();
        assert!(card_matches(&card, &filter).unwrap());
    }
    #[test]
    fn recurring_calendar_queries_respect_exdates_and_daylight_saving() {
        let calendar=content::parse(b"BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:one\nDTSTAMP:20260301T000000Z\nDTSTART;TZID=Europe/Berlin:20260328T100000\nDURATION:PT1H\nRRULE:FREQ=DAILY;COUNT=3\nEXDATE;TZID=Europe/Berlin:20260329T100000\nEND:VEVENT\nEND:VCALENDAR").unwrap();
        let query = |start: &str, end: &str| {
            crate::xml::parse(format!("<c:filter xmlns:c=\"{CAL}\"><c:comp-filter name=\"VCALENDAR\"><c:comp-filter name=\"VEVENT\"><c:time-range start=\"{start}\" end=\"{end}\"/></c:comp-filter></c:comp-filter></c:filter>").as_bytes()).unwrap()
        };
        assert!(
            calendar_matches(&calendar, &query("20260328T090000Z", "20260328T100000Z")).unwrap()
        );
        assert!(
            !calendar_matches(&calendar, &query("20260329T080000Z", "20260329T090000Z")).unwrap()
        );
        assert!(
            calendar_matches(&calendar, &query("20260330T080000Z", "20260330T090000Z")).unwrap()
        );
    }
}
