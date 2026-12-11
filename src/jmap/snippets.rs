use super::{Context, query, types::*};
use crate::{
    core::{App, CoreError},
    model::User,
};
use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashSet};
use unicode_normalization::UnicodeNormalization;

fn terms(value: &Value, output: &mut BTreeSet<String>) -> Result<()> {
    let Some(map) = value.as_object() else {
        return Ok(());
    };
    if let Some(operator) = map.get("operator") {
        if operator != "NOT" {
            if let Some(values) = map.get("conditions").and_then(Value::as_array) {
                for value in values {
                    terms(value, output)?;
                }
            }
        }
    } else {
        for (name, value) in map {
            let value = if name == "header" {
                value
                    .as_array()
                    .and_then(|values| values.get(1))
                    .and_then(Value::as_str)
            } else if ["text", "subject", "body", "from", "to", "cc", "bcc"]
                .contains(&name.as_str())
            {
                value.as_str()
            } else {
                None
            };
            if let Some(value) = value {
                output.extend(query::tokens(value)?);
                ensure!(output.len() <= 64, fail("unsupportedFilter"));
            }
        }
    }
    Ok(())
}
fn positions(source: &str) -> (String, Vec<(usize, usize, usize)>) {
    let mut lower = String::new();
    let mut map = Vec::new();
    for (offset, character) in source.char_indices() {
        map.push((lower.len(), offset, offset + character.len_utf8()));
        lower.extend(character.to_lowercase());
    }
    (lower, map)
}
fn source_start(source: &str, normalized: usize) -> usize {
    let mut offset = 0;
    for (index, character) in source.char_indices() {
        let next = offset + character.to_lowercase().map(char::len_utf8).sum::<usize>();
        if next > normalized {
            return index;
        }
        offset = next;
    }
    source.len()
}
fn highlight(
    source: &str,
    matcher: &AhoCorasick,
    maximum: Option<usize>,
    prefix: bool,
    suffix: bool,
) -> Option<String> {
    let source = source.nfc().collect::<String>();
    let (lower, map) = positions(&source);
    let mut ranges = Vec::<(usize, usize)>::new();
    for matched in matcher.find_iter(&lower) {
        let start = map[map
            .partition_point(|entry| entry.0 <= matched.start())
            .saturating_sub(1)]
        .1;
        let end = map[map
            .partition_point(|entry| entry.0 < matched.end())
            .saturating_sub(1)]
        .2;
        if let Some(previous) = ranges.last_mut().filter(|previous| previous.1 >= start) {
            previous.1 = previous.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }
    if ranges.is_empty() {
        return None;
    }
    let mut output = if prefix {
        "…".to_string()
    } else {
        String::new()
    };
    let mut active = false;
    let mut range = 0;
    let mut consumed = 0;
    for (index, character) in source.char_indices() {
        while range < ranges.len() && ranges[range].1 <= index {
            range += 1;
        }
        let marked = ranges
            .get(range)
            .is_some_and(|(start, end)| index >= *start && index < *end);
        let escaped = crate::xml::escape(&character.to_string());
        let tag = if marked != active {
            if marked { "<mark>" } else { "</mark>" }
        } else {
            ""
        };
        if maximum.is_some_and(|maximum| {
            output.len() + tag.len() + escaped.len() + if marked { 7 } else { 0 } + 3 > maximum
        }) {
            break;
        }
        output.push_str(tag);
        output.push_str(&escaped);
        active = marked;
        consumed = index + character.len_utf8();
    }
    if active {
        output.push_str("</mark>");
    }
    if suffix || consumed < source.len() {
        output.push('…');
    }
    Some(output)
}
fn preview(source: &str, normalized: &str, matcher: &AhoCorasick) -> Option<String> {
    let matched = matcher.find(normalized)?;
    let start = source_start(source, matched.start());
    let start = source[..start]
        .char_indices()
        .rev()
        .nth(20)
        .map(|(index, _)| index)
        .unwrap_or(0);
    let end = source[start..]
        .char_indices()
        .nth(256)
        .map(|(index, _)| start + index)
        .unwrap_or(source.len());
    highlight(
        &source[start..end],
        matcher,
        Some(255),
        start > 0,
        end < source.len(),
    )
}
pub async fn get(app: &App, user: &User, args: &Value, context: &Context) -> Result<Value> {
    account(args, user.id)?;
    let filter = args.get("filter").unwrap_or(&Value::Null);
    // Validate operators/fields even if the request contains no existing ids.
    query::filter(&mut sqlx::QueryBuilder::new(""), filter, context, 0, &mut 0)?;
    let ids = args
        .get("emailIds")
        .and_then(Value::as_array)
        .ok_or_else(|| fail("invalidArguments"))?;
    ensure!(ids.len() <= MAX_GET, fail("requestTooLarge"));
    let mut needles = BTreeSet::new();
    terms(filter, &mut needles)?;
    needles.remove("");
    let matcher = if needles.is_empty() {
        None
    } else {
        Some(
            AhoCorasick::builder()
                .match_kind(MatchKind::LeftmostLongest)
                .build(needles)
                .map_err(|_| fail("unsupportedFilter"))?,
        )
    };
    let _permit = app
        .transfer_slots
        .try_acquire()
        .map_err(|_| CoreError::RateLimited)?;
    let mut tx = snapshot(app, user.id).await?;
    let mut list = Vec::new();
    let mut missing = Vec::new();
    let mut seen = HashSet::new();
    let mut budget = context.budget.saturating_sub(1024);
    let mut memory = context.memory.saturating_sub(1024);
    let mut work = 0usize;
    for id in ids {
        let id = context.resolve(id.as_str().ok_or_else(|| fail("invalidArguments"))?)?;
        if !seen.insert(id.clone()) {
            continue;
        }
        let found: Option<(String, String, String)> = if let Ok(id) = uuid(&id) {
            sqlx::query_as("SELECT m.subject,COALESCE(bm.search_fields->>'snippetBody',''),COALESCE(bm.search_fields->>'body','') FROM messages m JOIN blob_mail_index bm ON bm.blob_id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2").bind(user.id).bind(id).fetch_optional(&mut *tx).await?
        } else {
            None
        };
        let Some((subject, body, normalized)) = found else {
            missing.push(id);
            continue;
        };
        work = work.saturating_add(subject.len() + body.len() + normalized.len());
        ensure!(work <= 128 * 1024 * 1024, fail("requestTooLarge"));
        let value = if let Some(matcher) = &matcher {
            json!({"emailId":id,"subject":highlight(&subject,matcher,None,false,false),"preview":preview(&body,&normalized,matcher)})
        } else {
            json!({"emailId":id,"subject":null,"preview":null})
        };
        take_memory(&value, &mut memory)?;
        budget -= encoded_size(&value, budget)?;
        list.push(value);
    }
    tx.commit().await?;
    Ok(json!({"accountId":user.id.to_string(),"list":list,"notFound":missing}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snippets_escape_markup_keep_unicode_and_close_highlights_within_the_byte_limit() {
        let matcher = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(["café", "<script>"])
            .unwrap();
        assert_eq!(
            highlight("A CAFÉ <script> & more", &matcher, None, false, false).unwrap(),
            "A <mark>CAFÉ</mark> <mark>&lt;script&gt;</mark> &amp; more"
        );
        let body = format!("{}Café {}", "prefix ".repeat(100), "&🦀 ".repeat(100));
        let snippet = preview(&body, &crate::mail::search_normalize(&body), &matcher).unwrap();
        assert!(snippet.len() <= 255 && snippet.contains("<mark>Café</mark>"));
        assert_eq!(
            snippet.matches("<mark>").count(),
            snippet.matches("</mark>").count()
        );
        assert!(highlight("No match", &matcher, None, false, false).is_none());
    }
}
