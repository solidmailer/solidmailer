//! Attachment numbers are scoped to one immutable MIME version. Snapshot rows
//! retain only numbers, never unbounded filenames or decoded attachment data.
use super::{
    messages,
    properties::{Properties, Value},
    rop::Failure,
    wire::Writer,
};
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use mail_parser::{MessagePart, PartKind};
use tokio::sync::OwnedSemaphorePermit;
use uuid::Uuid;

#[derive(Clone, Copy)]
pub(super) struct Source {
    pub folder: u64,
    pub mid: u64,
    pub blob: Uuid,
    /// Global parsed message index within this immutable blob (zero is root).
    pub message: u32,
}
pub(super) struct Loaded {
    raw: Vec<u8>,
    root: messages::Message,
    _cpu: OwnedSemaphorePermit,
    _transfer: OwnedSemaphorePermit,
}
impl Loaded {
    pub async fn run<T: Send + 'static>(
        self,
        render: impl FnOnce(&[u8], &messages::Message) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        tokio::task::spawn_blocking(move || {
            let loaded = self;
            render(&loaded.raw, &loaded.root)
        })
        .await?
    }
}
pub(super) async fn validate(app: &App, user: &User, source: Source) -> Result<()> {
    let mut tx = app.pool.begin().await?;
    messages::check(
        &mut tx,
        user.id,
        source.folder,
        source.mid,
        Some(source.blob),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
pub(super) async fn load(app: &App, user: &User, source: Source) -> Result<Loaded> {
    let mut tx = app.pool.begin().await?;
    let item = messages::open(&mut tx, user.id, source.folder, source.mid).await?;
    ensure!(item.blob_id == source.blob, Failure(0x80040109));
    let transfer = app
        .transfer_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let cpu = app.cpu_permit()?;
    tx.commit().await?;
    let raw = messages::raw(app, user.id, item.id, source.mid, source.blob).await?;
    Ok(Loaded {
        raw,
        root: item,
        _cpu: cpu,
        _transfer: transfer,
    })
}
pub(super) fn message<'a>(
    message: &'a mail_parser::Message<'_>,
    source: Source,
) -> Result<mail_parser::MessageRef<'a>> {
    message
        .messages()
        .nth(source.message as usize)
        .ok_or_else(|| CoreError::NotFound.into())
}
pub(super) fn part<'a>(
    message: mail_parser::MessageRef<'a>,
    number: u32,
) -> Result<MessagePart<'a>> {
    message
        .attachments()
        .nth(number as usize)
        .ok_or_else(|| CoreError::NotFound.into())
}
fn name(value: &str) -> String {
    value
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default()
        .replace('\0', "")
}
pub(super) fn project(
    source: Source,
    number: u32,
    part: MessagePart<'_>,
    writable: bool,
) -> Result<Properties> {
    let mut props = Properties::default();
    let filename = name(
        part.attachment_name()
            .filter(|value| !value.is_empty())
            .unwrap_or("attachment"),
    );
    let (base, extension) = filename.rsplit_once('.').unwrap_or((&filename, ""));
    let dos_component = |value: &str| {
        value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_~".contains(&byte))
    };
    let short = if !base.is_empty()
        && base.len() <= 8
        && extension.len() <= 3
        && dos_component(base)
        && dos_component(extension)
    {
        filename.clone()
    } else {
        format!("a{number:07}.dat")
    };
    let mime = part
        .content_type()
        .and_then(|value| {
            value
                .subtype()
                .map(|subtype| format!("{}/{}", value.ctype(), subtype))
        })
        .unwrap_or_else(|| {
            match part.kind() {
                PartKind::Text => "text/plain",
                PartKind::Html => "text/html",
                PartKind::Message(_) => "message/rfc822",
                _ => "application/octet-stream",
            }
            .into()
        })
        .to_ascii_lowercase();
    let embedded = matches!(part.kind(), PartKind::Message(_));
    let inline = part
        .content_disposition()
        .is_some_and(|value| value.is_inline());
    let mut record = source.blob.as_bytes().to_vec();
    record.extend_from_slice(&source.message.to_le_bytes());
    record.extend_from_slice(&number.to_le_bytes());
    props.put(0x0ffe, Value::Int(7));
    props.put(0x0ff4, Value::Int(if writable { 7 } else { 2 }));
    props.put(0x0ff7, Value::Int(u32::from(writable)));
    props.put(0x0e21, Value::Int(number));
    props.put(
        0x0e20,
        Value::Int(u32::try_from(part.decoded_len()).map_err(|_| CoreError::Quota)?),
    );
    props.put(0x3705, Value::Int(if embedded { 5 } else { 1 }));
    if !embedded {
        props.put(0x3701, Value::TooLarge(0x102));
    }
    props.put(0x3001, Value::Text(filename.clone()));
    props.put(0x3704, Value::Text(short));
    props.put(0x3707, Value::Text(filename.clone()));
    props.put(
        0x3703,
        Value::Text(
            filename
                .rsplit_once('.')
                .map(|(_, value)| format!(".{value}"))
                .unwrap_or_default(),
        ),
    );
    props.put(0x370e, Value::Text(mime));
    if part
        .content_type()
        .is_some_and(|value| value.ctype().eq_ignore_ascii_case("text"))
    {
        props.put(
            0x371b,
            Value::Text(
                part.content_type()
                    .and_then(|value| value.attribute("charset"))
                    .unwrap_or("us-ascii")
                    .replace('\0', ""),
            ),
        );
    }
    props.put(0x370b, Value::Int(u32::MAX));
    props.put(
        0x3714,
        Value::Int(if inline && part.content_id().is_some() {
            4
        } else {
            0
        }),
    );
    props.put(0x7ffe, Value::Bool(inline));
    props.put(0x0ff9, Value::Binary(record));
    props.put(0x0ff6, Value::Binary(number.to_le_bytes().to_vec()));
    props.put(0x0ff5, Value::Int(1));
    props.put(0x674d, Value::Long(u64::from(number)));
    props.put(0x674e, Value::Int(0));
    if let Some(value) = part.content_id() {
        props.put(0x3712, Value::Text(value.replace('\0', "")));
    }
    if let Some(value) = part.content_location() {
        props.put(0x3713, Value::Text(value.replace('\0', "")));
    }
    Ok(props)
}
pub(super) async fn list(app: &App, user: &User, source: Source) -> Result<Vec<u32>> {
    load(app, user, source)
        .await?
        .run(move |raw, _| {
            let parsed = crate::mail::parsed(raw)?;
            let count = message(&parsed, source)?.attachments().len();
            ensure!(count <= 4096, CoreError::Quota);
            Ok((0..count as u32).collect())
        })
        .await
}
pub(super) async fn properties(
    app: &App,
    user: &User,
    source: Source,
    number: u32,
    writable: bool,
) -> Result<Properties> {
    load(app, user, source)
        .await?
        .run(move |raw, _| {
            let parsed = crate::mail::parsed(raw)?;
            project(
                source,
                number,
                part(message(&parsed, source)?, number)?,
                writable,
            )
        })
        .await
}
pub(super) async fn query(
    app: &App,
    user: &User,
    source: Source,
    total: usize,
    columns: Vec<u32>,
    position: usize,
    unicode: bool,
    codepage: u32,
    forward: bool,
    count: u16,
    maximum: usize,
    writable: bool,
) -> Result<(usize, u16, Vec<u8>, Vec<usize>)> {
    if count == 0 {
        validate(app, user, source).await?;
        return Ok((position, 0, Vec::new(), Vec::new()));
    }
    load(app, user, source)
        .await?
        .run(move |raw, _| {
            let parsed = crate::mail::parsed(raw)?;
            let parts = message(&parsed, source)?.attachments().collect::<Vec<_>>();
            ensure!(parts.len() == total, Failure(0x80040109));
            let mut cursor = position.min(total);
            let mut returned = 0;
            let mut rows = Writer::new(maximum.saturating_sub(3));
            let mut sizes = Vec::new();
            while returned < count
                && rows.remaining() >= Properties::minimum(&columns)
                && if forward { cursor < total } else { cursor > 0 }
            {
                let index = if forward {
                    let index = cursor;
                    cursor += 1;
                    index
                } else {
                    cursor -= 1;
                    cursor
                };
                let props = project(source, index as u32, parts[index], writable)?;
                let bytes = props.row(&columns, unicode, codepage, 0, rows.remaining())?;
                sizes.push(bytes.len());
                rows.raw(&bytes)?;
                returned += 1;
            }
            // Serialization order is handled by the shared table writer. Return
            // the scanned window while NoAdvance preserves the stored cursor.
            Ok((cursor, returned, rows.finish(), sizes))
        })
        .await
}
