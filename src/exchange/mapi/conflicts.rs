//! A conflict note holds immutable original versions as embedded attachments.
//! ICS sends those originals, never the temporary winning wrapper itself.
use super::{
    attachment_state, editors, identifiers, messages, origin, properties::Value, recipients,
    rop::Failure, senders, sync_state::Predecessors,
};
use crate::{
    core::{App, CoreError},
    jmap::interop,
    model::User,
};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use sqlx::{Postgres, Transaction};
use std::{collections::BTreeMap, sync::Arc};
use uuid::Uuid;

const MAX_VERSIONS: usize = 8;
const MAX_METADATA: usize = 128 * 1024;
const CLIENT_FIELDS: [&str; 5] = [
    "mapiRecipients",
    "mapiAttachments",
    "mapiSenders",
    "mapiTransport",
    "mapiProperties",
];

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Version {
    pub message: u32,
    pub attachment: u32,
    pub key: String,
    pub pcl: String,
    pub modified: u64,
    pub change: i64,
    pub replica: Uuid,
    pub record: Uuid,
    pub metadata: Json,
    pub flags: Vec<String>,
}
impl Version {
    fn attachment_record(&self) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(self.record.as_bytes());
        digest.update(self.key.as_bytes());
        digest.finalize()[..16].to_vec()
    }
    pub fn modified_at(&self) -> Result<DateTime<Utc>> {
        Utc.timestamp_opt(
            (self.modified / 10000000) as i64 - 11644473600,
            ((self.modified % 10000000) * 100) as u32,
        )
        .single()
        .ok_or_else(|| Failure(0x8004011b).into())
    }
    pub fn history(&self) -> Result<Predecessors> {
        ensure!(
            self.pcl.len() <= 65536 && self.key.len() <= 32,
            Failure(0x8004011b)
        );
        let key = STANDARD.decode(&self.key)?;
        ensure!((17..=24).contains(&key.len()), Failure(0x8004011b));
        let mut history = Predecessors::decode(&STANDARD.decode(&self.pcl)?)?;
        history.include(key[..16].try_into()?, &key[16..])?;
        Ok(history)
    }
    pub fn origin(&self, counter: i64) -> Json {
        json!({"replica":self.replica,"counter":counter,"key":self.key,"pcl":self.pcl})
    }
    fn wins(&self, previous: &Self) -> Result<bool> {
        // Compare the GUID's *wire bytes*, not its UUID string/integer order.
        // For an exact tie the newly imported candidate wins.
        let key = STANDARD.decode(&self.key)?;
        let old = STANDARD.decode(&previous.key)?;
        ensure!(key.len() >= 17 && old.len() >= 17, Failure(0x8004011b));
        Ok((self.modified, &key[..16]) >= (previous.modified, &old[..16]))
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Manifest {
    version: u8,
    pub counter: i64,
    normal_count: u32,
    normal_size: u64,
    pub versions: Vec<Version>,
}
impl Manifest {
    pub fn parse(value: Option<&Json>, counter: i64) -> Result<Option<Self>> {
        let Some(value) =
            value.filter(|v| v["version"] == 1 && v["counter"].as_i64() == Some(counter))
        else {
            return Ok(None);
        };
        ensure!(
            serde_json::to_vec(value)?.len() <= MAX_METADATA,
            CoreError::Quota
        );
        let manifest: Self = serde_json::from_value(value.clone())?;
        ensure!(
            (2..=MAX_VERSIONS).contains(&manifest.versions.len()),
            Failure(0x8004011b)
        );
        ensure!(
            manifest.normal_count as usize == manifest.versions.len()
                && manifest.normal_size <= i64::MAX as u64,
            Failure(0x8004011b)
        );
        let mut messages = std::collections::BTreeSet::new();
        let mut attachments = std::collections::BTreeSet::new();
        for item in &manifest.versions {
            identifiers::short(item.change)?;
            ensure!(
                item.message != 0
                    && messages.insert(item.message)
                    && attachments.insert(item.attachment),
                Failure(0x8004011b)
            );
            ensure!(
                item.metadata.is_object() && item.flags.len() <= 128,
                Failure(0x8004011b)
            );
            item.history()?;
        }
        Ok(Some(manifest))
    }
    pub fn active(value: Option<&Json>, counter: i64) -> bool {
        value.is_some_and(|v| v["version"] == 1 && v["counter"].as_i64() == Some(counter))
    }
}
pub(super) struct Captured {
    raw: Vec<u8>,
    current: Version,
    previous: Option<Manifest>,
    // Kept by every worker/result that owns captured metadata.
    memory: Arc<editors::Memory>,
}
pub(super) async fn capture(
    app: &App,
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    editor: &Arc<editors::Editor>,
    current: &messages::Message,
) -> Result<Captured> {
    let memory = Arc::new(editor.reserve_metadata(MAX_METADATA * 8)?);
    let (record, stored): (Uuid, Option<Json>) = sqlx::query_as("SELECT public_id,CASE WHEN octet_length(p::text)<=131072 THEN p END FROM (SELECT public_id,jsonb_build_object('mapiRecipients',properties->'mapiRecipients','mapiAttachments',properties->'mapiAttachments','mapiSenders',properties->'mapiSenders','mapiTransport',properties->'mapiTransport','mapiProperties',properties->'mapiProperties','mapiConflicts',CASE WHEN properties#>>'{mapiConflicts,counter}'=$3::text THEN properties->'mapiConflicts' END) p FROM exchange_objects WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted) x")
        .bind(user.id).bind(current.id).bind(current.change_number.to_string()).fetch_optional(&mut **tx).await?.unwrap_or((current.id,Some(json!({}))));
    let mut stored = stored.ok_or(CoreError::Quota)?;
    let previous = Manifest::parse(stored.get("mapiConflicts"), current.change_number)?;
    stored
        .as_object_mut()
        .ok_or(Failure(0x8004011b))?
        .remove("mapiConflicts");
    let props = current.properties(user.into())?;
    let binary = |tag| -> Result<String> {
        let Some((_, Value::Binary(value))) = props.value(tag, true) else {
            return Err(Failure(0x8004011b).into());
        };
        Ok(STANDARD.encode(value))
    };
    let Some((_, Value::Time(modified))) = props.value(0x30080040, true) else {
        return Err(Failure(0x8004011b).into());
    };
    let version = Version {
        message: 0,
        attachment: 0,
        key: binary(0x65e20102)?,
        pcl: binary(0x65e30102)?,
        modified: *modified,
        change: current.change_number,
        replica: user.sync_id,
        record,
        metadata: stored,
        flags: current.flags().to_vec(),
    };
    let raw = messages::raw_on(tx, user.id, current.id, editor.mid, current.blob_id).await?;
    ensure!(raw.len() <= app.config.max_message_bytes, CoreError::Quota);
    Ok(Captured {
        raw,
        current: version,
        previous,
        memory,
    })
}

pub(super) struct Incoming {
    pub raw: Vec<u8>,
    pub import: Arc<origin::Import>,
    pub ready: Option<attachment_state::Ready>,
    pub recipients: recipients::Set,
    pub senders: Option<senders::Links>,
    pub values: BTreeMap<u16, Value>,
    pub flags: Vec<String>,
}
pub(super) struct Prepared {
    pub raw: Option<Vec<u8>>,
    pub ready: Option<attachment_state::Ready>,
    pub winner: Version,
    pub flags: Vec<String>,
    history: Predecessors,
    manifest: Manifest,
    incoming: usize,
    _memory: Arc<editors::Memory>,
}
impl Prepared {
    pub fn stored(&self, counter: i64, blob: Uuid) -> Result<Json> {
        let mut manifest = self.manifest.clone();
        manifest.counter = counter;
        manifest.versions[self.incoming].change = counter;
        for item in &mut manifest.versions {
            if item.metadata["mapiAttachments"].is_object() {
                item.metadata["mapiAttachments"]["blob"] = blob.to_string().into();
            }
        }
        let mut winner = self.winner.metadata.clone();
        winner
            .as_object_mut()
            .ok_or(Failure(0x8004011b))?
            .retain(|key, _| CLIENT_FIELDS.contains(&key.as_str()));
        winner["mapiSync"] = json!({"replica":self.winner.replica,"counter":counter,"key":self.winner.key,"pcl":STANDARD.encode(self.history.encode()?)});
        winner["mapiConflicts"] = serde_json::to_value(manifest)?;
        ensure!(
            serde_json::to_vec(&winner)?.len() <= MAX_METADATA,
            CoreError::Quota
        );
        Ok(winner)
    }
}
pub(super) async fn prepare(
    app: &App,
    editor: &Arc<editors::Editor>,
    captured: Captured,
    incoming: Incoming,
    hold: interop::Hold,
) -> Result<Prepared> {
    let cpu = app.cpu_permit()?;
    let root = editor.clone();
    let maximum = app.config.max_message_bytes;
    tokio::task::spawn_blocking(move || {
        let _cpu = cpu;
        let _hold = hold;
        build(&root, captured, incoming, maximum)
    })
    .await?
}
fn headers(message: mail_parser::MessageRef<'_>) -> Json {
    json!({"from":crate::mail::addresses(message.from()),"sender":crate::mail::addresses(message.sender()),"to":crate::mail::addresses(message.to()),"cc":crate::mail::addresses(message.cc()),"bcc":crate::mail::addresses(message.bcc())})
}
fn build(
    editor: &Arc<editors::Editor>,
    captured: Captured,
    incoming: Incoming,
    maximum: usize,
) -> Result<Prepared> {
    let seen = captured.current.flags.iter().any(|flag| flag == "\\Seen");
    let mut versions: Vec<(Version, Vec<u8>)> = Vec::new();
    if let Some(previous) = captured.previous {
        let parsed = crate::mail::parsed(&captured.raw)?;
        for version in previous.versions {
            if incoming
                .import
                .header
                .predecessors
                .includes(&version.history()?)?
            {
                continue;
            }
            let message = parsed
                .messages()
                .nth(version.message as usize)
                .ok_or(Failure(0x8004011b))?;
            let container = message.container().ok_or(Failure(0x8004011b))?;
            let part = parsed
                .attachments()
                .nth(version.attachment as usize)
                .ok_or(Failure(0x8004011b))?;
            ensure!(part.id() == container.id(), Failure(0x8004011b));
            versions.push((version, message.raw().to_vec()));
        }
    } else {
        versions.push((captured.current, captured.raw));
    }
    ensure!(versions.len() < MAX_VERSIONS, CoreError::Quota);
    let parsed = crate::mail::parsed(&incoming.raw)?;
    let headers = headers(parsed.root());
    let mut metadata = json!({"mapiRecipients":incoming.recipients.stored(&headers)?});
    if let Some(ready) = incoming.ready {
        metadata["mapiAttachments"] = ready.stored(Uuid::nil());
    }
    if let Some(senders) = incoming.senders {
        metadata["mapiSenders"] = senders.stored(&headers);
    }
    let options = incoming
        .values
        .into_iter()
        .filter(|(id, _)| super::submission::option(*id))
        .collect::<BTreeMap<_, _>>();
    if !options.is_empty() {
        metadata["mapiTransport"] = serde_json::to_value(options)?;
    }
    drop(parsed);
    let candidate = Version {
        message: 0,
        attachment: 0,
        key: STANDARD.encode(&incoming.import.header.key),
        pcl: STANDARD.encode(incoming.import.header.predecessors.encode()?),
        modified: messages::filetime(incoming.import.header.modified),
        change: 0,
        replica: editor.identity().replica,
        record: editor.record_id(),
        metadata,
        flags: incoming.flags,
    };
    let incoming_index = versions.len();
    versions.push((candidate, incoming.raw));
    let mut winner_index = 0;
    let mut history = versions[0].0.history()?;
    for (index, (version, _)) in versions.iter().enumerate().skip(1) {
        history.merge(&version.history()?)?;
        if version.wins(&versions[winner_index].0)? {
            winner_index = index;
        }
    }
    let winner = versions[winner_index].0.clone();
    let mut flags = winner.flags.clone();
    flags.retain(|flag| flag != "\\Seen");
    if seen {
        flags.push("\\Seen".into());
    }
    let raw = wrap(
        &versions[winner_index].1,
        versions.iter().map(|(_, raw)| raw.as_slice()),
        maximum,
    )?;
    let parsed = crate::mail::parsed(&raw)?;
    let attached = parsed.attachments().collect::<Vec<_>>();
    ensure!(attached.len() >= versions.len(), Failure(0x8004011b));
    let first = attached.len() - versions.len();
    for (index, (version, original)) in versions.iter_mut().enumerate() {
        let part = attached[first + index];
        let mail_parser::PartKind::Message(message) = part.kind() else {
            return Err(Failure(0x8004011b).into());
        };
        ensure!(message.raw() == original.as_slice(), Failure(0x8004011b));
        version.message = message.id();
        version.attachment = (first + index) as u32;
    }
    drop(parsed);
    let records = versions
        .iter()
        .map(|(version, _)| (version.attachment, version.attachment_record()))
        .collect::<Vec<_>>();
    let ready = attachment_state::Ready::conflict(
        editor,
        &raw,
        winner.record,
        winner.metadata.get("mapiAttachments"),
        &records,
    )?;
    let normal_size = versions.iter().try_fold(0u64, |total, (_, raw)| {
        total.checked_add(raw.len() as u64).ok_or(CoreError::Quota)
    })?;
    let manifest = Manifest {
        version: 1,
        counter: 0,
        normal_count: versions.len() as u32,
        normal_size,
        versions: versions.into_iter().map(|(version, _)| version).collect(),
    };
    ensure!(
        serde_json::to_vec(&manifest)?.len() <= MAX_METADATA,
        CoreError::Quota
    );
    Ok(Prepared {
        raw: Some(raw),
        ready: Some(ready),
        winner,
        flags,
        history,
        manifest,
        incoming: incoming_index,
        _memory: captured.memory,
    })
}

/// Keep the winning MIME entity byte-for-byte, including related/alternative
/// nesting and transfer encodings. Each original is a recoverable full message.
fn wrap<'a>(
    winner: &[u8],
    versions: impl IntoIterator<Item = &'a [u8]>,
    maximum: usize,
) -> Result<Vec<u8>> {
    let versions = versions.into_iter().collect::<Vec<_>>();
    let boundary = format!("solidmailer_conflict_{}", Uuid::new_v4().simple());
    ensure!(
        !winner
            .windows(boundary.len())
            .any(|w| w == boundary.as_bytes())
            && versions.iter().all(|raw| !raw
                .windows(boundary.len())
                .any(|w| w == boundary.as_bytes())),
        CoreError::RateLimited
    );
    let end = winner
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(Failure(0x8004011b))?;
    let mut ordinary = Vec::new();
    let mut content = Vec::new();
    let mut destination = Some(false);
    for line in winner[..end + 2].split_inclusive(|b| *b == b'\n') {
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let name = line.split(|b| *b == b':').next().unwrap_or_default();
            destination = if name.eq_ignore_ascii_case(b"mime-version") {
                None
            } else {
                Some(name.len() >= 8 && name[..8].eq_ignore_ascii_case(b"content-"))
            };
        }
        match destination {
            Some(true) => content.extend_from_slice(line),
            Some(false) => ordinary.extend_from_slice(line),
            None => {}
        }
    }
    let prefix = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n--{boundary}\r\n"
    );
    let headers = (0..versions.len()).map(|index| format!("\r\n--{boundary}\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"conflict-{}.eml\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",index+1)).collect::<Vec<_>>();
    let suffix = format!("\r\n--{boundary}--\r\n");
    let size = [
        ordinary.len(),
        prefix.len(),
        content.len(),
        2,
        winner.len() - end - 4,
        suffix.len(),
    ]
    .into_iter()
    .chain(headers.iter().map(String::len))
    .chain(versions.iter().map(|raw| raw.len()))
    .try_fold(0usize, |total, length| {
        total.checked_add(length).ok_or(CoreError::Quota)
    })?;
    ensure!(size <= maximum, CoreError::Quota);
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&ordinary);
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(&content);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&winner[end + 4..]);
    for (header, version) in headers.iter().zip(&versions) {
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(version);
    }
    out.extend_from_slice(suffix.as_bytes());
    ensure!(out.len() == size, Failure(0x8004011b));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(guid: Uuid, modified: u64) -> Version {
        let mut key = guid.to_bytes_le().to_vec();
        key.extend_from_slice(&1u64.to_be_bytes());
        Version {
            message: 1,
            attachment: 0,
            key: STANDARD.encode(key),
            pcl: String::new(),
            modified,
            change: 1,
            replica: Uuid::new_v4(),
            record: Uuid::new_v4(),
            metadata: json!({}),
            flags: Vec::new(),
        }
    }
    #[test]
    fn lww_uses_exact_ticks_and_wire_guid_bytes_and_import_wins_exact_ties() {
        let a = version(
            Uuid::parse_str("00000100-0000-0000-0000-000000000001").unwrap(),
            1003,
        );
        let b = version(
            Uuid::parse_str("000000ff-0000-0000-0000-000000000001").unwrap(),
            1003,
        );
        assert!(
            b.wins(&a).unwrap(),
            "UUID display order replaced the wire comparison"
        );
        assert!(!a.wins(&b).unwrap());
        assert!(
            a.wins(&a).unwrap(),
            "an exact tie did not choose the import"
        );
        let mut later = a.clone();
        later.modified += 1;
        assert!(later.wins(&b).unwrap(), "submicrosecond time was ignored");
    }
    #[test]
    fn wrapper_preserves_nested_mime_bytes_and_original_messages() {
        let winner = b"From: one@example.test\r\nSubject: Winner\r\nMIME-Version: 1.0\r\n folded-version-comment\r\nContent-Type: multipart/mixed;\r\n boundary=original\r\nX-Keep: first\r\n second\r\n\r\n--original\r\nContent-Type: multipart/alternative; boundary=alt\r\n\r\n--alt\r\nContent-Type: text/plain; charset=windows-1252\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nWinner caf=E9.\r\n--alt\r\nContent-Type: text/html\r\n\r\n<p>Winner.</p>\r\n--alt--\r\n--original\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=data.bin\r\nContent-Transfer-Encoding: base64\r\n\r\n/wAB\r\n--original\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=nested.eml\r\n\r\nFrom: inner@example.test\r\nSubject: Nested\r\n\r\nNested body.\r\n--original--\r\n";
        let other = b"From: other@example.test\r\nSubject: Other\r\n\r\nOther original.\r\n";
        let raw = wrap(winner, [winner.as_slice(), other.as_slice()], 1024 * 1024).unwrap();
        let parsed = crate::mail::parsed(&raw).unwrap();
        assert_eq!(parsed.subject(), Some("Winner"));
        assert!(
            parsed
                .root_part()
                .raw_headers()
                .windows(10)
                .any(|w| w == b"X-Keep: fi")
        );
        assert!(
            !parsed
                .root_part()
                .raw_headers()
                .windows(22)
                .any(|w| w == b"folded-version-comment")
        );
        let parts = parsed.attachments().collect::<Vec<_>>();
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0].decoded().as_ref(), [255, 0, 1]);
        for (part, original) in parts[2..].iter().zip([winner.as_slice(), other.as_slice()]) {
            let mail_parser::PartKind::Message(message) = part.kind() else {
                panic!("original was not an embedded message");
            };
            assert_eq!(message.raw(), original);
        }
        assert!(
            parsed
                .text_bodies()
                .any(|body| body.contains("Winner café."))
        );
        assert!(
            parsed
                .html_bodies()
                .any(|body| body.contains("<p>Winner.</p>"))
        );
        assert!(wrap(winner, [winner.as_slice(), other.as_slice()], winner.len()).is_err());
        assert!(wrap(winner, [winner.as_slice(), other.as_slice()], raw.len()).is_ok());
        assert!(wrap(winner, [winner.as_slice(), other.as_slice()], raw.len() - 1).is_err());
    }
}
