//! Conservative substring candidates. Hash collisions add candidates but
//! never decide a match. The exact predicate runs on the original MIME.
use super::{App, Record, fetch, search::Search};
use anyhow::Result;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

fn trigrams(text: &str) -> Vec<i16> {
    let mut keys: Vec<_> = text
        .to_lowercase()
        .as_bytes()
        .windows(3)
        .map(|w| ((w[0] as u32 * 257 + w[1] as u32) * 257 + w[2] as u32) as i16)
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}
pub(crate) fn grams(raw: &[u8]) -> Option<Vec<i16>> {
    if raw.len() > 64 * 1024 {
        return None;
    }
    let parsed = mail_parser::MessageParser::default().parse(raw)?;
    let mut keys = trigrams(&String::from_utf8_lossy(fetch::headers(raw)));
    keys.extend(trigrams(parsed.subject().unwrap_or_default()));
    let body = parsed
        .parts()
        .filter_map(|p| p.text().map(|t| t.into_owned()))
        .collect::<Vec<_>>()
        .join("\n");
    keys.extend(trigrams(&body));
    keys.sort_unstable();
    keys.dedup();
    (keys.len() <= 4096).then_some(keys)
}

fn required(query: &Search, keys: &mut Vec<i16>) {
    match query {
        Search::And(parts) => {
            for part in parts {
                required(part, keys)
            }
        }
        Search::Body(s) | Search::Text(s) => keys.extend(trigrams(s)),
        Search::Header(name, s) if name == "SUBJECT" => keys.extend(trigrams(s)),
        _ => {}
    }
}
pub(super) async fn candidates(
    app: &App,
    owner: Uuid,
    mailbox: Uuid,
    query: &Search,
) -> Result<Option<HashSet<Uuid>>> {
    let mut keys = Vec::new();
    required(query, &mut keys);
    if keys.is_empty() {
        return Ok(None);
    }
    keys.sort_unstable();
    keys.dedup();
    keys.truncate(128);
    let ids:Vec<Uuid>=sqlx::query_scalar("SELECT m.id FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id
        LEFT JOIN blob_mail_index bm ON bm.blob_id=m.blob_id
        WHERE mm.mailbox_id=$1 AND m.owner_id=$2 AND (bm.imap_grams IS NULL OR bm.imap_grams @> $3)")
        .bind(mailbox).bind(owner).bind(keys).fetch_all(&app.pool).await?;
    Ok(Some(ids.into_iter().collect()))
}

#[derive(Default)]
pub(super) struct Batch {
    end: usize,
    data: HashMap<Uuid, Vec<u8>>,
}
impl Batch {
    // At most one oversized item, or 128 items and 4 MiB. No database
    // transaction or connection stays checked out while writing to a client.
    pub(super) async fn take(
        &mut self,
        app: &App,
        owner: Uuid,
        entries: &[Record],
        i: usize,
        allowed: Option<&HashSet<Uuid>>,
    ) -> Result<Option<Vec<u8>>> {
        if i >= self.end {
            let mut ids = Vec::new();
            let mut bytes = 0;
            self.end = i;
            for entry in &entries[i..] {
                if entry.present && allowed.is_none_or(|set| set.contains(&entry.id)) {
                    if !ids.is_empty() && (ids.len() >= 128 || bytes + entry.size > 4 * 1024 * 1024)
                    {
                        break;
                    }
                    ids.push(entry.id);
                    bytes += entry.size;
                }
                self.end += 1;
            }
            let rows:Vec<(Uuid,Vec<u8>)>=sqlx::query_as("SELECT m.id,b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=ANY($2)")
                .bind(owner).bind(ids).fetch_all(&app.pool).await?;
            self.data = rows.into_iter().collect();
        }
        Ok(self.data.remove(&entries[i].id))
    }
}
