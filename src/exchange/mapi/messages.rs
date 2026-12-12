//! Account- and folder-bound message views over the shared immutable mail store.
use super::{
    identifiers,
    properties::{Properties, Value},
    recipients,
    wire::Writer,
};
use crate::core::CoreError;
use anyhow::{Result, ensure};
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value as Json;
use sqlx::{PgConnection, Postgres, Transaction};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
pub(super) struct Message {
    pub id: Uuid,
    pub blob_id: Uuid,
    pub counter: i64,
    pub folder: i64,
    pub subject: Option<String>,
    from_address: Option<String>,
    headers: Option<Json>,
    recipient_state: Option<Json>,
    native_state: Option<Json>,
    preview: Option<String>,
    size: i64,
    pub received_at: DateTime<Utc>,
    sent_at: Option<DateTime<Utc>>,
    pub modified_at: DateTime<Utc>,
    modified_ticks: Option<i64>,
    committed_at: DateTime<Utc>,
    message_id: Option<String>,
    has_attachment: bool,
    pub has_html: bool,
    flags: Vec<String>,
    pub change_number: i64,
    pub read_number: i64,
}
// Even a table with a huge requested row count cannot materialize an entire
// mailbox's MIME or multi-megabyte metadata. Large cells retain their type and
// return the protocol's stream-fallback error instead of truncated text.
const SELECT: &str = "SELECT m.id,m.blob_id,mm.mapi_id counter,$4::bigint folder,CASE WHEN octet_length(m.subject)<=$5 THEN m.subject END subject,CASE WHEN octet_length(m.from_address)<=2048 THEN m.from_address END from_address,CASE WHEN octet_length(m.headers::text)<=$6 THEN m.headers END headers,CASE WHEN $6>=1048576 THEN (SELECT x.properties->'mapiRecipients' FROM exchange_objects x WHERE x.owner_id=m.owner_id AND x.kind='message' AND x.source_id=m.id AND NOT x.deleted) END recipient_state,(SELECT jsonb_build_object('options',x.properties->'mapiTransport','senders',x.properties->'mapiSenders','sync',x.properties->'mapiSync','conflicts',CASE WHEN $6>=1048576 THEN x.properties->'mapiConflicts' ELSE jsonb_build_object('version',x.properties#>'{mapiConflicts,version}','counter',x.properties#>'{mapiConflicts,counter}') END,'submission',(x.properties->'mapiSubmission')||jsonb_build_object('pending',EXISTS(SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(x.properties#>'{mapiSubmission,jobs}')='array' THEN x.properties#>'{mapiSubmission,jobs}' ELSE '[]'::jsonb END) j(id) JOIN queue q ON q.id=CASE WHEN j.id ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$' THEN j.id::uuid ELSE NULL END WHERE q.owner_id=m.owner_id AND q.status='pending'))) FROM exchange_objects x WHERE x.owner_id=m.owner_id AND x.kind='message' AND x.source_id=m.id AND NOT x.deleted) native_state,CASE WHEN octet_length(m.preview)<=2048 THEN m.preview END preview,m.size,m.received_at,b.sent_at,m.mapi_modified_at modified_at,m.mapi_modified_ticks modified_ticks,m.mapi_committed_at committed_at,CASE WHEN octet_length(m.message_id)<=4096 THEN m.message_id END message_id,b.has_attachment,COALESCE(b.has_html,false) has_html,mm.flags,m.mapi_change_number change_number,mm.mapi_read_number read_number FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id AND m.owner_id=mm.owner_id JOIN blob_mail_index b ON b.blob_id=m.blob_id WHERE mm.owner_id=$1 AND mm.mailbox_id=$2";

pub(super) async fn mailbox(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: u64,
) -> Result<Option<Uuid>> {
    let counter = identifiers::counter(folder).map_err(|_| CoreError::NotFound)?;
    Ok(sqlx::query_scalar("SELECT x.source_id FROM exchange_objects x JOIN mailboxes m ON m.owner_id=x.owner_id AND m.id=x.source_id WHERE x.owner_id=$1 AND x.id=$2 AND x.kind='folder' AND NOT x.deleted")
        .bind(owner).bind(counter).fetch_optional(&mut **tx).await?)
}
pub(super) async fn exists(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: u64,
    mid: u64,
) -> Result<bool> {
    let (Ok(folder), Ok(mid)) = (identifiers::counter(folder), identifiers::counter(mid)) else {
        return Ok(false);
    };
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailbox_messages mm JOIN exchange_objects x ON x.owner_id=mm.owner_id AND x.source_id=mm.mailbox_id AND x.kind='folder' WHERE mm.owner_id=$1 AND x.id=$2 AND mm.mapi_id=$3 AND NOT x.deleted)")
        .bind(owner).bind(folder).bind(mid).fetch_one(&mut **tx).await?)
}
pub(super) async fn check(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: u64,
    mid: u64,
    blob: Option<Uuid>,
) -> Result<()> {
    if let Some(expected) = blob {
        let current:Option<Uuid>=sqlx::query_scalar("SELECT m.blob_id FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id AND m.owner_id=mm.owner_id JOIN exchange_objects x ON x.owner_id=mm.owner_id AND x.source_id=mm.mailbox_id AND x.kind='folder' WHERE mm.owner_id=$1 AND x.id=$2 AND mm.mapi_id=$3 AND NOT x.deleted")
            .bind(owner).bind(identifiers::counter(folder)?).bind(identifiers::counter(mid)?).fetch_optional(&mut **tx).await?;
        let current = current.ok_or(CoreError::NotFound)?;
        ensure!(current == expected, super::rop::Failure(0x80040109));
    } else {
        ensure!(exists(tx, owner, folder, mid).await?, CoreError::NotFound);
    }
    Ok(())
}
pub(super) async fn raw(
    app: &crate::core::App,
    owner: Uuid,
    id: Uuid,
    mid: u64,
    blob: Uuid,
) -> Result<Vec<u8>> {
    let mut connection = app.pool.acquire().await?;
    // Drop must close, not drain a canceled large DataRow after its caller's
    // transfer admission is released.
    connection.close_on_drop();
    raw_on(&mut connection, owner, id, mid, blob).await
}
/// A large DataRow requires a connection that hard-closes on cancellation.
/// The caller may use this inside the read-only capture transaction.
pub(super) async fn raw_on(
    connection: &mut PgConnection,
    owner: Uuid,
    id: Uuid,
    mid: u64,
    blob: Uuid,
) -> Result<Vec<u8>> {
    let value=sqlx::query_scalar("SELECT b.raw FROM messages m JOIN blobs b ON b.id=m.blob_id WHERE m.owner_id=$1 AND m.id=$2 AND m.blob_id=$4 AND EXISTS(SELECT 1 FROM mailbox_messages mm WHERE mm.owner_id=$1 AND mm.message_id=m.id AND mm.mapi_id=$3)")
        .bind(owner).bind(id).bind(identifiers::counter(mid)?).bind(blob).fetch_optional(connection).await?.ok_or(CoreError::NotFound)?;
    Ok(value)
}
pub(super) async fn batch(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: u64,
    mailbox: Uuid,
    ids: &[i64],
    full: bool,
) -> Result<Vec<Message>> {
    ensure!(ids.len() <= 128, CoreError::Quota);
    let query = format!("{SELECT} AND mm.mapi_id=ANY($3)");
    // Both fragments are fixed SQL; all mailbox, account and ID data are bound.
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(owner)
        .bind(mailbox)
        .bind(ids)
        .bind(folder as i64)
        .bind(if full { 262144i32 } else { 8192 })
        .bind(if full { 1048576i32 } else { 16384 })
        .fetch_all(&mut **tx)
        .await?)
}
/// Fetch the next live candidates directly, skipping arbitrarily many deleted
/// snapshot entries in one indexed lookup. Snapshot membership is checked by
/// the caller before a candidate becomes a returned row.
pub(super) async fn range(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: u64,
    mailbox: Uuid,
    lower: i64,
    upper: i64,
    forward: bool,
    count: u16,
) -> Result<Vec<Message>> {
    let direction = if forward { "ASC" } else { "DESC" };
    let query = format!(
        "{SELECT} AND mm.mapi_id BETWEEN $3 AND $7 ORDER BY mm.mapi_id {direction} LIMIT $8"
    );
    // Direction comes solely from the two literals above; values stay bound.
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(owner)
        .bind(mailbox)
        .bind(lower)
        .bind(folder as i64)
        .bind(8192i32)
        .bind(16384i32)
        .bind(upper)
        .bind(i64::from(count.min(128)))
        .fetch_all(&mut **tx)
        .await?)
}
pub(super) async fn open(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    folder: u64,
    message: u64,
) -> Result<Message> {
    let mailbox = mailbox(tx, owner, folder)
        .await?
        .ok_or(CoreError::NotFound)?;
    let counter = identifiers::counter(message).map_err(|_| CoreError::NotFound)?;
    batch(tx, owner, folder, mailbox, &[counter], true)
        .await?
        .pop()
        .ok_or_else(|| CoreError::NotFound.into())
}
pub(super) fn filetime(time: DateTime<Utc>) -> u64 {
    let seconds = i128::from(time.timestamp()) + 11_644_473_600;
    (seconds * 10_000_000 + i128::from(time.timestamp_subsec_nanos() / 100))
        .clamp(0, i128::from(u64::MAX)) as u64
}
fn text(props: &mut Properties, id: u16, value: &Option<String>) {
    props.put(
        id,
        value
            .as_ref()
            .map(|value| Value::Text(value.clone()))
            .unwrap_or(Value::TooLarge(0x1f)),
    );
}
impl Message {
    pub fn flags(&self) -> &[String] {
        &self.flags
    }
    pub fn conflict_manifest(&self) -> Result<Option<super::conflicts::Manifest>> {
        super::conflicts::Manifest::parse(
            self.native_state.as_ref().and_then(|v| v.get("conflicts")),
            self.change_number,
        )
    }
    pub fn conflict_attachment(&self, parent: u32, number: u32) -> Result<bool> {
        Ok(parent == 0
            && self
                .conflict_manifest()?
                .is_some_and(|m| m.versions.iter().any(|v| v.attachment == number)))
    }
    pub fn attachment_metadata(&self, message: u32) -> Result<Option<(Uuid, Json, u64)>> {
        let Some(manifest) = self.conflict_manifest()? else {
            return Ok(None);
        };
        let Some(version) = manifest.versions.into_iter().find(|v| v.message == message) else {
            return Ok(None);
        };
        let mut metadata = version.metadata["mapiAttachments"].clone();
        if metadata.is_object() {
            metadata["blob"] = self.blob_id.to_string().into();
        }
        Ok(Some((version.record, metadata, version.modified)))
    }
    pub fn is_conflict_version(&self) -> bool {
        self.native_state
            .as_ref()
            .is_some_and(|v| v["variant"] == true)
    }
    pub fn embedded(&self, message: mail_parser::MessageRef<'_>, counter: i64) -> Result<Self> {
        let mut item = Self {
            id: self.id,
            blob_id: self.blob_id,
            counter,
            folder: self.folder,
            subject: Some(message.subject().unwrap_or_default().replace('\0', "")),
            from_address: Some(
                message
                    .from()
                    .and_then(|list| list.first())
                    .and_then(|value| value.address())
                    .unwrap_or_default()
                    .replace('\0', ""),
            ),
            headers: Some(serde_json::json!({
                "from":crate::mail::addresses(message.from()),
                "sender":crate::mail::addresses(message.sender()),
                "to":crate::mail::addresses(message.to()),
                "cc":crate::mail::addresses(message.cc()),
                "bcc":crate::mail::addresses(message.bcc()),
            })),
            recipient_state: None,
            native_state: None,
            preview: Some(
                message
                    .body_preview(256)
                    .map(|value| value.into_owned())
                    .unwrap_or_default()
                    .replace('\0', ""),
            ),
            size: message.raw().len() as i64,
            received_at: self.received_at,
            sent_at: message
                .date()
                .and_then(|date| DateTime::from_timestamp(date.to_timestamp(), 0)),
            modified_at: self.received_at,
            modified_ticks: None,
            committed_at: self.received_at,
            message_id: Some(message.message_id().unwrap_or_default().replace('\0', "")),
            has_attachment: message.attachments().next().is_some(),
            has_html: message
                .html_body()
                .any(|part| matches!(part.kind(), mail_parser::PartKind::Html)),
            flags: Vec::new(),
            change_number: counter,
            read_number: self.read_number,
        };
        if let Some(version) = self
            .conflict_manifest()?
            .and_then(|m| m.versions.into_iter().find(|v| v.message == message.id()))
        {
            item.recipient_state = Some(version.metadata["mapiRecipients"].clone());
            item.native_state = Some(
                serde_json::json!({"variant":true,"options":version.metadata["mapiTransport"],"senders":version.metadata["mapiSenders"],"sync":version.origin(version.change)}),
            );
            item.change_number = version.change;
            item.modified_ticks = Some(i64::try_from(version.modified)?);
            item.modified_at = Utc
                .timestamp_opt(
                    (version.modified / 10000000) as i64 - 11644473600,
                    ((version.modified % 10000000) * 100) as u32,
                )
                .single()
                .ok_or(CoreError::Invalid("invalid conflict timestamp".into()))?;
            item.flags = version.flags;
            item.flags.retain(|flag| flag != "\\Seen");
            if self.flags.iter().any(|flag| flag == "\\Seen") {
                item.flags.push("\\Seen".into());
            }
        }
        Ok(item)
    }
    pub fn embedded_properties(
        &self,
        identity: identifiers::Identity,
        writable: bool,
    ) -> Result<Properties> {
        let mut props = self.properties(identity)?;
        // An embedded message has its own MID but no standalone store EntryID
        // or folder membership. Its access follows the containing attachment.
        for id in [0x6748, 0x0fff, 0x0e09, 0x65e1] {
            props.remove(id);
        }
        props.put(0x0ff4, Value::Int(if writable { 7 } else { 2 }));
        props.put(0x0ff7, Value::Int(u32::from(writable)));
        Ok(props)
    }
    pub fn opening(&self, codepage: u32, out: &mut Writer) -> Result<Vec<u32>> {
        opening(
            self.subject.as_deref(),
            &self.recipient_set()?,
            codepage,
            out,
        )
    }
    pub fn recipient_set(&self) -> Result<recipients::Set> {
        recipients::Set::load(
            self.headers.as_ref().ok_or(CoreError::Quota)?,
            self.recipient_state.as_ref(),
        )
    }
    /// Full metadata is loaded only for a property reopened as a stream. The
    /// bounded table/read projection must never become silent truncation.
    pub async fn expand(&mut self, tx: &mut Transaction<'_, Postgres>, owner: Uuid) -> Result<()> {
        let (subject,from,headers,preview,id):(String,String,Json,String,String)=sqlx::query_as("SELECT subject,from_address,headers,preview,message_id FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(owner).bind(self.id).fetch_optional(&mut **tx).await?.ok_or(CoreError::NotFound)?;
        self.subject = Some(subject);
        self.from_address = Some(from);
        self.headers = Some(headers);
        self.preview = Some(preview);
        self.message_id = Some(id);
        Ok(())
    }
    pub fn subjects(&self) -> Option<(String, &str)> {
        self.subject.as_deref().map(split_subject)
    }
    pub fn mid(&self) -> Result<u64> {
        identifiers::short(self.counter)
    }
    pub fn properties(&self, identity: identifiers::Identity) -> Result<Properties> {
        let mid = self.mid()?;
        let mut props = Properties::default();
        props.put(0x0ffe, Value::Int(5));
        props.put(0x001a, Value::Text("IPM.Note".into()));
        props.put(0x67aa, Value::Bool(false));
        props.put(0x6748, Value::Long(self.folder as u64));
        props.put(0x674a, Value::Long(mid));
        props.put(
            0x0fff,
            Value::Binary(identifiers::message_entry(
                identity,
                self.folder as u64,
                mid,
            )?),
        );
        props.put(
            0x0e09,
            Value::Binary(identifiers::folder_entry(identity, self.folder as u64)?),
        );
        props.put(
            0x0ff9,
            Value::Binary(identifiers::long_term(identity.replica, mid)?),
        );
        // Source keys are 22-byte GIDs, unlike padded 24-byte LongTermIDs.
        props.put(
            0x65e0,
            Value::Binary(identifiers::long_term(identity.replica, mid)?[..22].to_vec()),
        );
        props.put(
            0x65e1,
            Value::Binary(
                identifiers::long_term(identity.replica, self.folder as u64)?[..22].to_vec(),
            ),
        );
        props.put(0x0ff6, Value::Binary(mid.to_le_bytes().to_vec()));
        props.put(0x674d, Value::Long(mid));
        props.put(0x674e, Value::Int(0));
        props.put(0x0ff5, Value::Int(1));
        props.put(0x0ff4, Value::Int(7));
        props.put(0x0ff7, Value::Int(1));
        let draft = self.flags.iter().any(|flag| flag == "\\Draft");
        let seen = self.flags.iter().any(|flag| flag == "\\Seen");
        props.put(
            0x0e07,
            Value::Int(
                u32::from(seen)
                    | if draft { 8 } else { 0 }
                    | if self.has_attachment { 16 } else { 0 },
            ),
        );
        props.put(0x0e69, Value::Bool(seen));
        props.put(
            0x0e17,
            Value::Int(
                if super::conflicts::Manifest::active(
                    self.native_state.as_ref().and_then(|v| v.get("conflicts")),
                    self.change_number,
                ) {
                    0x800
                } else {
                    0
                },
            ),
        );
        props.put(
            0x0e08,
            Value::Int(self.size.clamp(0, u32::MAX as i64) as u32),
        );
        props.put(0x0e08, Value::Long(self.size.max(0) as u64));
        props.put(0x0e1b, Value::Bool(self.has_attachment));
        // Large bodies are read through bounded streams, not materialized in
        // every property row or mailbox table projection.
        props.put(0x1000, Value::TooLarge(0x1f));
        props.put(0x007d, Value::TooLarge(0x1f));
        if self.has_html {
            props.put(0x1013, Value::TooLarge(0x102));
        }
        props.put(0x0e1f, Value::Bool(false));
        props.put(0x1016, Value::Int(if self.has_html { 3 } else { 1 }));
        props.put(0x3fde, Value::Int(65001));
        props.put(0x0e06, Value::Time(filetime(self.received_at)));
        props.put(
            0x0039,
            Value::Time(filetime(self.sent_at.unwrap_or(self.received_at))),
        );
        props.put(0x3007, Value::Time(filetime(self.received_at)));
        props.put(
            0x3008,
            Value::Time(
                self.modified_ticks
                    .map_or_else(|| filetime(self.modified_at), |ticks| ticks as u64),
            ),
        );
        props.put(0x6709, Value::Time(filetime(self.committed_at)));
        let change = identifiers::short(self.change_number)?;
        props.put(0x67a4, Value::Long(change));
        let (key, predecessors) = super::origin::current(
            identity.replica,
            self.change_number,
            self.native_state
                .as_ref()
                .and_then(|value| value.get("sync")),
        )?;
        props.put(0x65e2, Value::Binary(key));
        props.put(0x65e3, Value::Binary(predecessors.encode()?));
        text(&mut props, 0x0037, &self.subject);
        text(&mut props, 0x5d01, &self.from_address);
        text(&mut props, 0x5d02, &self.from_address);
        text(&mut props, 0x0c1f, &self.from_address);
        text(&mut props, 0x0065, &self.from_address);
        props.put(0x0c1e, Value::Text("SMTP".into()));
        props.put(0x0064, Value::Text("SMTP".into()));
        super::submission::project(identity, &mut props, self.native_state.as_ref());
        text(&mut props, 0x3fd9, &self.preview);
        if let Some((prefix, normalized)) = self.subjects() {
            props.put(0x0e1d, Value::Text(normalized.into()));
            props.put(0x003d, Value::Text(prefix.into()));
            props.put(0x0070, Value::Text(normalized.into()));
        } else {
            for id in [0x0e1d, 0x003d, 0x0070] {
                props.put(id, Value::TooLarge(0x1f));
            }
        }
        if let Some(id) = &self.message_id {
            props.put(
                0x1035,
                Value::Text(if id.is_empty() {
                    String::new()
                } else {
                    format!("<{id}>")
                }),
            );
        } else {
            props.put(0x1035, Value::TooLarge(0x1f));
        }
        if let Some(headers) = &self.headers {
            super::senders::project(
                &mut props,
                headers,
                self.native_state
                    .as_ref()
                    .and_then(|state| state.get("senders")),
            );
            for (id, key) in [(0x0e04, "to"), (0x0e03, "cc"), (0x0e02, "bcc")] {
                let display = headers[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|address| {
                        address["name"]
                            .as_str()
                            .filter(|value| !value.is_empty())
                            .or(address["email"].as_str())
                            .unwrap_or_default()
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                props.put(id, Value::Text(display));
            }
        } else {
            for id in [0x0c1a, 0x0042, 0x0e04, 0x0e03, 0x0e02] {
                props.put(id, Value::TooLarge(0x1f));
            }
            for id in [0x0041, 0x003b, 0x0c19, 0x0c1d] {
                props.put(id, Value::TooLarge(0x102));
            }
        }
        Ok(props)
    }
    pub fn recipients(&self) -> Result<Vec<(u8, &str, &str)>> {
        let headers = self.headers.as_ref().ok_or(CoreError::Quota)?;
        let mut rows = Vec::new();
        for (kind, key) in [(1, "to"), (2, "cc"), (3, "bcc")] {
            for address in headers[key].as_array().into_iter().flatten() {
                let email = address["email"].as_str().unwrap_or_default();
                let name = address["name"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .unwrap_or(email);
                rows.push((kind, email, name));
                ensure!(rows.len() <= u16::MAX as usize, CoreError::Quota);
            }
        }
        Ok(rows)
    }
    /// SMTP recipients with Unicode address/display fields, no extra columns.
    pub fn recipient_rows(
        &self,
        start: usize,
        read: bool,
        codepage: u32,
        out: &mut Writer,
    ) -> Result<u8> {
        self.recipient_set()?
            .write(start as u32, read, &[], codepage, out)
    }
}

pub(super) fn opening(
    subject: Option<&str>,
    recipients: &recipients::Set,
    codepage: u32,
    out: &mut Writer,
) -> Result<Vec<u32>> {
    let columns = recipients.columns()?;
    ensure!(
        out.remaining() >= 8 + columns.len() * 4,
        super::rop::Failure(0x47d)
    );
    out.byte(0)?;
    if let Some(subject) = subject {
        let (prefix, normalized) = split_subject(subject);
        if (prefix.encode_utf16().count() + normalized.encode_utf16().count()) * 2 + 6
            <= out.remaining().saturating_sub(5 + columns.len() * 4)
        {
            out.byte(4)?;
            out.unicode(&prefix)?;
            out.byte(4)?;
            out.unicode(normalized)?;
        } else {
            out.byte(0)?;
            out.byte(0)?;
        }
    } else {
        out.byte(0)?;
        out.byte(0)?;
    }
    out.u16(recipients.0.len() as u16)?;
    out.u16(columns.len() as u16)?;
    for tag in &columns {
        out.u32(*tag)?;
    }
    let mut rows = Writer::new(out.remaining().saturating_sub(1));
    let count = recipients.write(0, false, &columns, codepage, &mut rows)?;
    out.byte(count)?;
    out.raw(&rows.finish())?;
    Ok(columns)
}

/// MS-OXCMAIL 2.2.3.2.6.1 recognizes one short prefix, rather than the
/// more aggressive list/forward markers used by mail threading algorithms.
pub(super) fn split_subject(subject: &str) -> (String, &str) {
    for (count, (index, character)) in subject.char_indices().take(4).enumerate() {
        if character == ':' {
            if count > 0 {
                return (
                    format!("{}: ", &subject[..index]),
                    subject[index + 1..].trim_start_matches(' '),
                );
            }
            break;
        }
        if character == ' ' || character.is_ascii_digit() {
            break;
        }
    }
    (String::new(), subject)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mime_subjects_follow_the_exchange_prefix_rule_without_losing_list_tags() {
        for (subject, prefix, normalized) in [
            ("Re:  Report", "Re: ", "Report"),
            ("Fw:Report", "Fw: ", "Report"),
            ("ABC: Report", "ABC: ", "Report"),
            ("ABCD: Report", "", "ABCD: Report"),
            ("R2: Report", "", "R2: Report"),
            ("Re : Report", "", "Re : Report"),
            ("[list] Report (fwd)", "", "[list] Report (fwd)"),
            ("答复: Report", "答复: ", "Report"),
            ("RE: Fwd:  Report", "RE: ", "Fwd:  Report"),
            (": Report", "", ": Report"),
        ] {
            assert_eq!(split_subject(subject), (prefix.to_string(), normalized));
        }
    }
}
