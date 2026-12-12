//! Native FastTransfer downloads. One immutable message is rendered per
//! admitted file pair; mailbox synchronization can advance between messages
//! without retaining an entire mailbox's bodies or a database connection.
use super::{
    attachments::{self, Source},
    fx_wire::Encoder,
    identifiers, messages,
    properties::{Properties, Value},
    rop::Failure,
    session::Object,
    streams,
};
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use mail_parser::{MessagePart, MessageRef, PartKind};
use serde_json::Value as Json;
use std::{
    io::{BufWriter, Write},
    sync::Arc,
};
use uuid::Uuid;

#[derive(Clone)]
pub(super) struct Selection {
    pub include: bool,
    pub tags: Vec<u32>,
    pub children: bool,
}
impl Selection {
    pub(super) fn allows(&self, tag: u32) -> bool {
        self.tags.iter().any(|value| *value >> 16 == tag >> 16) == self.include
    }
    fn all() -> Self {
        Self {
            include: false,
            tags: Vec::new(),
            children: true,
        }
    }
}
#[derive(Clone, Copy)]
pub(super) struct Synchronized {
    pub id: u64,
    pub change: u64,
    pub read: u64,
}
/// Render one actual message change, with its fixed ICS header, from the same
/// immutable capture as its body and children. No mailbox MIME is prefetched.
pub(super) async fn synchronize(
    app: &App,
    user: &User,
    folder: u64,
    mid: u64,
    configuration: super::sync::Configuration,
    codepage: u32,
) -> Result<Option<(Arc<Download>, Synchronized)>> {
    let data = app.mapi_sessions.streams.admit(user.id)?;
    let index = app.mapi_sessions.streams.admit(user.id)?;
    let (source, loaded) = attachments::load_current(app, user, folder, mid).await?;
    let (record_root, metadata) = loaded.metadata(app, user.id).await?;
    let identity = user.into();
    let directory = app.config.data_dir.clone();
    loaded
        .run(move |raw, root| {
            if !super::sync::matches(&configuration.restriction, &root.properties(identity)?)? {
                return Ok(None);
            }
            let parsed = crate::mail::parsed(raw)?;
            let message = attachments::message(&parsed, source)?;
            let mut out = Encoder::new(
                BufWriter::with_capacity(65536, data.file(&directory)?),
                BufWriter::with_capacity(8192, index.file(&directory)?),
                configuration.options & !0x10,
                codepage,
            )?;
            if let Some(manifest) = root.conflict_manifest()? {
                for version in manifest.versions {
                    let nested = parsed
                        .messages()
                        .nth(version.message as usize)
                        .ok_or(Failure(0x8004011b))?;
                    let item = root.embedded(nested, root.counter)?;
                    let mut render = Render {
                        out: &mut out,
                        identity,
                        root: &item,
                        record_root: version.record,
                        metadata: version.metadata.get("mapiAttachments"),
                        change_metadata: true,
                    };
                    render.synchronized(
                        Source {
                            message: 0,
                            ..source
                        },
                        &item,
                        nested,
                        &configuration,
                        mid,
                    )?;
                }
            } else {
                let mut render = Render {
                    out: &mut out,
                    identity,
                    root,
                    record_root,
                    metadata: metadata.as_ref(),
                    change_metadata: true,
                };
                render.synchronized(source, root, message, &configuration, mid)?;
            }
            Ok(Some((
                finish(out, None, None)?,
                Synchronized {
                    id: root.counter as u64,
                    change: root.change_number as u64,
                    read: root.read_number as u64,
                },
            )))
        })
        .await
}
pub(super) struct Download {
    pub data: Arc<streams::Buffer>,
    pub index: Arc<streams::Buffer>,
    source: Option<Source>,
    folder: Option<u64>,
}
#[derive(Clone)]
pub(super) enum Cursor {
    Snapshot {
        download: Arc<Download>,
        position: u64,
    },
    Messages {
        sequence: Arc<Sequence>,
        next: u64,
        current: Option<(Arc<Download>, u64)>,
    },
}
pub(super) struct Portion {
    pub status: u16,
    pub progress: u16,
    pub total: u16,
    pub bytes: Vec<u8>,
}
impl Cursor {
    pub fn snapshot(download: Arc<Download>) -> Self {
        Self::Snapshot {
            download,
            position: 0,
        }
    }
    pub fn messages(sequence: Arc<Sequence>) -> Self {
        Self::Messages {
            sequence,
            next: 0,
            current: None,
        }
    }
    pub async fn buffer(&mut self, app: &App, user: &User, count: usize) -> Result<Portion> {
        match self {
            Self::Snapshot { download, position } => {
                let bytes = download.read(app, user, *position, count).await?;
                *position += bytes.len() as u64;
                let done = *position == download.data.length;
                Ok(Portion {
                    status: if done {
                        3
                    } else if bytes.is_empty() {
                        2
                    } else {
                        1
                    },
                    progress: if done {
                        u16::MAX
                    } else {
                        ((u128::from(*position) * u128::from(u16::MAX))
                            / u128::from(download.data.length.max(1)))
                            as u16
                    },
                    total: u16::MAX,
                    bytes,
                })
            }
            Self::Messages {
                sequence,
                next,
                current,
            } => {
                sequence.validate(app, user).await?;
                let total = sequence.targets.length / 8;
                if *next == total {
                    return Ok(Portion {
                        status: 3,
                        progress: total as u16,
                        total: total as u16,
                        bytes: Vec::new(),
                    });
                }
                // A zero-size probe must not materialize an entire message.
                if current.is_none() && count == 0 {
                    return Ok(Portion {
                        status: 2,
                        progress: *next as u16,
                        total: total as u16,
                        bytes: Vec::new(),
                    });
                }
                if current.is_none() {
                    *current = Some((sequence.generate(app, user, *next).await?, 0));
                }
                let (download, position) = current.as_mut().expect("generated transfer file");
                // The whole immutable item was authorized and captured before
                // its first byte. Finish that snapshot even if its MIME is
                // replaced or expunged midway; never splice a new version into
                // the middle of a variable value. Account authorization is
                // still checked by every Execute and folder validation above.
                let bytes = download
                    .data
                    .read_fx(app, download.index.clone(), *position, count)
                    .await?;
                *position += bytes.len() as u64;
                if *position == download.data.length {
                    *current = None;
                    *next += 1;
                }
                Ok(Portion {
                    status: if *next == total {
                        3
                    } else if bytes.is_empty() {
                        2
                    } else {
                        1
                    },
                    progress: *next as u16,
                    total: total as u16,
                    bytes,
                })
            }
        }
    }
}
pub(super) struct Sequence {
    targets: Arc<streams::Buffer>,
    folder: u64,
    options: u8,
    flags: u8,
    codepage: u32,
}
impl Sequence {
    pub async fn create(
        app: &App,
        user: &User,
        folder: u64,
        ids: &[u64],
        flags: u8,
        options: u8,
        codepage: u32,
    ) -> Result<Arc<Self>> {
        ensure!(!ids.is_empty() && ids.len() <= 8192, Failure(0x80070057));
        ensure!(flags & !0x37 == 0, Failure(0x80070057));
        Encoder::new(std::io::sink(), std::io::sink(), options, codepage)?;
        let counters = ids
            .iter()
            .map(|mid| identifiers::counter(*mid).map_err(|_| CoreError::NotFound.into()))
            .collect::<Result<Vec<_>>>()?;
        let mut tx = app.pool.begin().await?;
        crate::core::lock_owner(&mut tx, user.id).await?;
        ensure!(
            super::store::exists(&mut tx, user.id, folder).await?,
            CoreError::NotFound
        );
        let mailbox = messages::mailbox(&mut tx, user.id, folder).await?;
        let valid:bool=sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM unnest($3::bigint[]) requested(mid) LEFT JOIN mailbox_messages mm ON mm.owner_id=$1 AND mm.mailbox_id=$2 AND mm.mapi_id=requested.mid WHERE mm.mapi_id IS NULL)")
            .bind(user.id).bind(mailbox).bind(counters).fetch_one(&mut *tx).await?;
        ensure!(valid, CoreError::NotFound);
        tx.commit().await?;
        app.mapi_sessions.collect()?;
        let admission = app.mapi_sessions.streams.admit(user.id)?;
        let cpu = app.cpu_permit()?;
        let directory = app.config.data_dir.clone();
        let ids = ids.to_vec();
        let targets = tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            let mut out = BufWriter::with_capacity(8192, admission.file(&directory)?);
            for id in ids {
                out.write_all(&id.to_le_bytes())
                    .map_err(streams::stream_error)?;
            }
            out.flush().map_err(streams::stream_error)?;
            Ok(Arc::new(
                out.into_inner()
                    .map_err(|e| streams::stream_error(e.into_error()))?
                    .finish(),
            ))
        })
        .await??;
        Ok(Arc::new(Self {
            targets,
            folder,
            flags,
            options,
            codepage,
        }))
    }
    async fn validate(&self, app: &App, user: &User) -> Result<()> {
        let mut tx = app.pool.begin().await?;
        ensure!(
            super::store::exists(&mut tx, user.id, self.folder).await?,
            CoreError::NotFound
        );
        tx.commit().await?;
        Ok(())
    }
    async fn generate(&self, app: &App, user: &User, index: u64) -> Result<Arc<Download>> {
        let value = self.targets.read(app, index * 8, 8).await?;
        ensure!(value.len() == 8, "truncated FastTransfer message list");
        let mid = u64::from_le_bytes(value.try_into().unwrap());
        match self.message(app, user, mid).await {
            Ok(download) => Ok(download),
            Err(error) if self.options & 4 != 0 && recoverable(&error) => {
                self.validate(app, user).await?;
                let code = if let Some(error) = error.downcast_ref::<Failure>() {
                    error.0
                } else if matches!(
                    crate::core::classify_error(&error),
                    Some(CoreError::Forbidden | CoreError::Unauthorized)
                ) {
                    0x80070005
                } else {
                    0x8004010f
                };
                let admission = app.mapi_sessions.streams.admit(user.id)?;
                let index_admission = app.mapi_sessions.streams.admit(user.id)?;
                let directory = app.config.data_dir.clone();
                let cpu = app.cpu_permit()?;
                tokio::task::spawn_blocking(move || {
                    let _cpu = cpu;
                    let mut out = Encoder::new(
                        BufWriter::new(admission.file(&directory)?),
                        BufWriter::new(index_admission.file(&directory)?),
                        9,
                        1252,
                    )?;
                    out.property(0x400f0003, &Value::Int(code))?;
                    finish(out, None, None)
                })
                .await?
            }
            Err(error) => Err(error),
        }
    }
    async fn message(&self, app: &App, user: &User, mid: u64) -> Result<Arc<Download>> {
        let admission = app.mapi_sessions.streams.admit(user.id)?;
        let index_admission = app.mapi_sessions.streams.admit(user.id)?;
        let (source, loaded) = attachments::load_current(app, user, self.folder, mid).await?;
        let (record_root, metadata) = loaded.metadata(app, user.id).await?;
        let identity = user.into();
        let directory = app.config.data_dir.clone();
        let options = self.options;
        let codepage = self.codepage;
        let flags = self.flags;
        loaded
            .run(move |raw, root| {
                let parsed = crate::mail::parsed(raw)?;
                let message = attachments::message(&parsed, source)?;
                let mut out = Encoder::new(
                    BufWriter::with_capacity(65536, admission.file(&directory)?),
                    BufWriter::with_capacity(8192, index_admission.file(&directory)?),
                    options,
                    codepage,
                )?;
                out.marker(0x400c0003)?;
                out.property(0x674a0014, &Value::Long(mid))?;
                let mut props = root.properties(identity)?;
                let original = props.value(0x0fff0102, true).and_then(|(_, value)| {
                    if let Value::Binary(value) = value {
                        Some(value.clone())
                    } else {
                        None
                    }
                });
                props.remove(0x0fff);
                if flags & 0x20 != 0 {
                    if let Some(original) = original {
                        props.put(0x3a12, Value::Binary(original));
                    }
                }
                let mut render = Render {
                    out: &mut out,
                    identity,
                    root,
                    record_root,
                    metadata: metadata.as_ref(),
                    change_metadata: flags & 0x20 != 0,
                };
                render.message_properties(source, root, message, &Selection::all(), 0, props)?;
                out.marker(0x400d0003)?;
                finish(out, Some(source), None)
            })
            .await
    }
}
fn recoverable(error: &anyhow::Error) -> bool {
    matches!(
        crate::core::classify_error(error),
        Some(CoreError::NotFound | CoreError::Forbidden)
    ) || error
        .downcast_ref::<Failure>()
        .is_some_and(|error| matches!(error.0, 0x80040109 | 0x80040102 | 0x8007000e))
}
impl Download {
    pub async fn read(&self, app: &App, user: &User, offset: u64, count: usize) -> Result<Vec<u8>> {
        if let Some(source) = self.source {
            attachments::validate(app, user, source).await?;
        }
        if let Some(folder) = self.folder {
            let mut tx = app.pool.begin().await?;
            ensure!(
                super::store::exists(&mut tx, user.id, folder).await?,
                CoreError::NotFound
            );
            tx.commit().await?;
        }
        self.data
            .read_fx(app, self.index.clone(), offset, count)
            .await
    }
}
pub(super) fn finish(
    out: Encoder<BufWriter<streams::Staging>, BufWriter<streams::Staging>>,
    source: Option<Source>,
    folder: Option<u64>,
) -> Result<Arc<Download>> {
    let (data, index) = out.finish()?;
    let data = data
        .into_inner()
        .map_err(|e| streams::stream_error(e.into_error()))?;
    let index = index
        .into_inner()
        .map_err(|e| streams::stream_error(e.into_error()))?;
    Ok(Arc::new(Download {
        data: Arc::new(data.finish()),
        index: Arc::new(index.finish()),
        source,
        folder,
    }))
}

pub(super) async fn open(
    app: &App,
    user: &User,
    object: &Object,
    selection: Selection,
    options: u8,
    codepage: u32,
    defaults: &[u64; 13],
) -> Result<Arc<Download>> {
    // Validate flags before fetching MIME or admitting retained files.
    Encoder::new(std::io::sink(), std::io::sink(), options, codepage)?;
    app.mapi_sessions.collect()?;
    let admission = app.mapi_sessions.streams.admit(user.id)?;
    let index_admission = app.mapi_sessions.streams.admit(user.id)?;
    let directory = app.config.data_dir.clone();
    let identity = user.into();
    match object {
        Object::Message {
            folder, id, blob, ..
        }
        | Object::Embedded {
            source:
                Source {
                    folder,
                    mid: id,
                    blob,
                    ..
                },
            ..
        }
        | Object::Attachment {
            source:
                Source {
                    folder,
                    mid: id,
                    blob,
                    ..
                },
            ..
        } => {
            if let Object::Message {
                editor: Some(editor),
                ..
            } = object
            {
                ensure!(editor.pristine()?, Failure(0x80040102));
            }
            let (source, embedded_mid, attachment) = match object {
                Object::Embedded { source, mid, .. } => (*source, Some(*mid), None),
                Object::Attachment { source, number, .. } => (*source, None, Some(*number)),
                _ => (
                    Source {
                        folder: *folder,
                        mid: *id,
                        blob: *blob,
                        message: 0,
                    },
                    None,
                    None,
                ),
            };
            let loaded = attachments::load_full(app, user, source).await?;
            let (record_root, metadata) = loaded.metadata(app, user.id).await?;
            loaded
                .run(move |raw, root| {
                    let parsed = crate::mail::parsed(raw)?;
                    let message = attachments::message(&parsed, source)?;
                    let mut out = Encoder::new(
                        BufWriter::with_capacity(65536, admission.file(&directory)?),
                        BufWriter::with_capacity(8192, index_admission.file(&directory)?),
                        options,
                        codepage,
                    )?;
                    let mut render = Render {
                        out: &mut out,
                        identity,
                        root,
                        record_root,
                        metadata: metadata.as_ref(),
                        change_metadata: true,
                    };
                    if let Some(number) = attachment {
                        render.attachment(
                            source,
                            number,
                            attachments::part(message, number)?,
                            &selection,
                            0,
                            false,
                        )?;
                    } else {
                        let embedded;
                        let item = if let Some(mid) = embedded_mid {
                            embedded = root.embedded(message, identifiers::counter(mid)?)?;
                            &embedded
                        } else {
                            root
                        };
                        render.message(source, item, message, &selection, 0)?;
                    }
                    finish(out, Some(source), None)
                })
                .await
        }
        Object::EditableAttachment { attachment, .. } => {
            let mut props = attachment.properties(app, user).await?;
            let embedded = matches!(props.value(0x37050003, true), Some((_, Value::Int(5))));
            props.remove(0x3701);
            if embedded && selection.allows(0x3701000d) {
                let (source, ordinal) = super::attachment_state::Set::source(
                    &attachment.lease.root,
                    attachment.number,
                )?;
                let loaded = attachments::load_full(app, user, source).await?;
                let (record_root, metadata) = loaded.metadata(app, user.id).await?;
                let hold = attachment.clone();
                loaded
                    .run(move |raw, root| {
                        let _hold = hold;
                        let parsed = crate::mail::parsed(raw)?;
                        let part =
                            attachments::part(attachments::message(&parsed, source)?, ordinal)?;
                        let PartKind::Message(nested) = part.kind() else {
                            return Err(Failure(0x80040109).into());
                        };
                        let mut out = Encoder::new(
                            BufWriter::with_capacity(65536, admission.file(&directory)?),
                            BufWriter::with_capacity(8192, index_admission.file(&directory)?),
                            options,
                            codepage,
                        )?;
                        properties(&mut out, &props, &selection, None)?;
                        let mut render = Render {
                            out: &mut out,
                            identity,
                            root,
                            record_root,
                            metadata: metadata.as_ref(),
                            change_metadata: true,
                        };
                        render.embedded(source, nested, 0)?;
                        finish(out, Some(source), None)
                    })
                    .await
            } else {
                let body = if selection.allows(0x37010102) {
                    Some(attachment.buffer(app, user).await?)
                } else {
                    None
                };
                let source = attachment.lease.root.saved()?.map(|saved| Source {
                    folder: attachment.lease.root.folder,
                    mid: saved.mid,
                    blob: saved.blob,
                    message: 0,
                });
                let cpu = app.cpu_permit()?;
                let transfer = app
                    .transfer_slots
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| CoreError::RateLimited)?;
                let hold = attachment.clone();
                tokio::task::spawn_blocking(move || {
                    let _cpu = cpu;
                    let _transfer = transfer;
                    let _hold = hold;
                    let mut out = Encoder::new(
                        BufWriter::with_capacity(65536, admission.file(&directory)?),
                        BufWriter::with_capacity(8192, index_admission.file(&directory)?),
                        options,
                        codepage,
                    )?;
                    properties(&mut out, &props, &selection, None)?;
                    if let Some(body) = body {
                        out.binary_reader(0x37010102, body.length, body.reader())?;
                    }
                    finish(out, source, None)
                })
                .await?
            }
        }
        Object::Folder { id, .. } if !selection.children => {
            let mut tx = app.pool.begin().await?;
            let props = super::store::properties(
                app,
                &mut tx,
                user,
                object,
                defaults,
                app.config.max_message_bytes,
            )
            .await?;
            tx.commit().await?;
            let cpu = app.cpu_permit()?;
            let folder = *id;
            tokio::task::spawn_blocking(move || {
                let _cpu = cpu;
                let mut out = Encoder::new(
                    BufWriter::with_capacity(65536, admission.file(&directory)?),
                    BufWriter::with_capacity(8192, index_admission.file(&directory)?),
                    options,
                    codepage,
                )?;
                properties(&mut out, &props, &selection, None)?;
                finish(out, None, Some(folder))
            })
            .await?
        }
        _ => Err(Failure(0x80040102).into()),
    }
}

fn properties<W: Write, I: Write>(
    out: &mut Encoder<W, I>,
    props: &Properties,
    selection: &Selection,
    skip: Option<u16>,
) -> Result<()> {
    for tag in props.tags(true) {
        let id = (tag >> 16) as u16;
        // MS-OXCFXICS 3.2.5.12: provider-internal nontransmittable fields.
        if (0x6600..=0x67ff).contains(&id) || Some(id) == skip || !selection.allows(tag) {
            continue;
        }
        let (_, value) = props.value(tag, true).ok_or(CoreError::NotFound)?;
        out.property(tag, value)?;
    }
    Ok(())
}
struct Render<'a, W, I> {
    out: &'a mut Encoder<W, I>,
    identity: identifiers::Identity,
    root: &'a messages::Message,
    record_root: Uuid,
    metadata: Option<&'a Json>,
    change_metadata: bool,
}
impl<W: Write, I: Write> Render<'_, W, I> {
    fn synchronized(
        &mut self,
        source: Source,
        item: &messages::Message,
        message: MessageRef<'_>,
        configuration: &super::sync::Configuration,
        mid: u64,
    ) -> Result<()> {
        let mut props = item.properties(self.identity)?;
        let size = props
            .value(0x0e080003, true)
            .ok_or(CoreError::NotFound)?
            .1
            .clone();
        if configuration.flags & 0x8000 != 0 {
            self.out.marker(0x4075000b)?;
            self.out.property(3, &size)?;
            self.out.property(0xb, &Value::Bool(false))?;
        }
        self.out.marker(0x40120003)?;
        for tag in [0x65e00102, 0x30080040, 0x65e20102, 0x65e30102] {
            self.out
                .property(tag, props.value(tag, true).ok_or(CoreError::NotFound)?.1)?;
        }
        self.out.property(0x67aa000b, &Value::Bool(false))?;
        if configuration.extra & 1 != 0 {
            self.out.property(0x674a0014, &Value::Long(mid))?;
        }
        if configuration.extra & 2 != 0 {
            self.out.property(0x0e080003, &size)?;
        }
        if configuration.extra & 4 != 0 {
            self.out.property(
                0x67a40014,
                &Value::Long(identifiers::short(item.change_number)?),
            )?;
        }
        self.out.marker(0x40150003)?;
        for id in [0x65e0, 0x3008, 0x65e2, 0x65e3] {
            props.remove(id);
        }
        let selection = Selection {
            include: configuration.flags & 0x80 != 0,
            tags: configuration.tags.clone(),
            children: true,
        };
        self.message_properties(source, item, message, &selection, 0, props)
    }
    fn message(
        &mut self,
        source: Source,
        item: &messages::Message,
        message: MessageRef<'_>,
        selection: &Selection,
        depth: usize,
    ) -> Result<()> {
        self.message_properties(
            source,
            item,
            message,
            selection,
            depth,
            item.properties(self.identity)?,
        )
    }
    fn message_properties(
        &mut self,
        source: Source,
        item: &messages::Message,
        message: MessageRef<'_>,
        selection: &Selection,
        depth: usize,
        mut props: Properties,
    ) -> Result<()> {
        ensure!(depth <= 32, CoreError::Quota);
        // Unlike root property filters, SendEntryId affects all messages in
        // the operation, including messages nested inside attachments.
        if !self.change_metadata {
            for id in [0x65e0, 0x65e2, 0x3008, 0x65e3, 0x3a12] {
                props.remove(id);
            }
        }
        if source.message != 0 {
            // Embedded messages are subobjects, with no standalone folder
            // entry or transmittable store identity. In particular a purely
            // streamed nested message must not manufacture a source/change
            // key from the temporary counter used for property projection.
            for id in [
                0x0fff, 0x0e09, 0x0ff9, 0x0ff6, 0x65e0, 0x65e1, 0x65e2, 0x65e3,
            ] {
                props.remove(id);
            }
        }
        for id in [0x1000, 0x1013, 0x007d] {
            props.remove(id);
        }
        properties(self.out, &props, selection, None)?;
        if selection.allows(0x1000001f) {
            let bodies: Vec<_> = message.text_bodies().collect();
            let parts: Vec<&str> = bodies
                .iter()
                .enumerate()
                .flat_map(|(i, body)| {
                    (i > 0)
                        .then_some("\r\n")
                        .into_iter()
                        .chain(std::iter::once(body.as_ref()))
                })
                .collect();
            self.out.text_parts(0x1000, parts.into_iter())?;
        }
        if item.has_html && selection.allows(0x10130102) {
            let bodies: Vec<_> = message.html_bodies().collect();
            let parts: Vec<&[u8]> = bodies
                .iter()
                .enumerate()
                .flat_map(|(i, body)| {
                    (i > 0)
                        .then_some(b"\r\n".as_slice())
                        .into_iter()
                        .chain(std::iter::once(body.as_bytes()))
                })
                .collect();
            self.out.binary_parts(0x10130102, parts.into_iter())?;
        }
        if selection.allows(0x007d001f) {
            let raw = message.root_part().raw_headers();
            let headers = std::str::from_utf8(raw)
                .map(std::borrow::Cow::Borrowed)
                .unwrap_or_else(|_| {
                    std::borrow::Cow::Owned(raw.iter().map(|b| char::from(*b)).collect())
                });
            self.out.text(0x007d, &headers)?;
        }
        if !selection.children {
            return Ok(());
        }
        if selection.allows(0x0e12000d) {
            self.out.property(0x40160003, &Value::Int(0x0e12000d))?;
            for row in item.recipient_set()?.0.values() {
                self.out.marker(0x40030003)?;
                self.out.property(0x30000003, &Value::Int(row.id))?;
                properties(
                    self.out,
                    &row.properties()?,
                    &Selection::all(),
                    Some(0x3000),
                )?;
                self.out.marker(0x40040003)?;
            }
        }
        if selection.allows(0x0e13000d) {
            self.out.property(0x40160003, &Value::Int(0x0e13000d))?;
            ensure!(message.attachments().len() <= 4096, CoreError::Quota);
            for (number, part) in message.attachments().enumerate() {
                self.attachment(source, number as u32, part, &Selection::all(), depth, true)?;
            }
        }
        Ok(())
    }
    fn attachment(
        &mut self,
        source: Source,
        number: u32,
        part: MessagePart<'_>,
        selection: &Selection,
        depth: usize,
        child: bool,
    ) -> Result<()> {
        let mut props = attachments::project(source, number, part, false)?;
        attachments::decorate(
            &mut props,
            self.root,
            source,
            number,
            number,
            part,
            self.record_root,
            self.metadata,
        )?;
        if child {
            self.out.marker(0x40000003)?;
            self.out.property(0x0e210003, &Value::Int(number))?;
        }
        props.remove(0x3701);
        properties(self.out, &props, selection, child.then_some(0x0e21))?;
        if selection.allows(0x37010102) {
            match part.kind() {
                PartKind::Message(nested) => {
                    self.embedded(source, nested, depth)?;
                }
                _ => self.out.binary(0x37010102, &part.decoded())?,
            }
        }
        if child {
            self.out.marker(0x400e0003)?;
        }
        Ok(())
    }
    fn embedded(&mut self, source: Source, nested: MessageRef<'_>, depth: usize) -> Result<()> {
        self.out.marker(0x40010003)?;
        let source = Source {
            message: nested.id(),
            ..source
        };
        // Embedded identity is not transmittable; downloading does not allocate
        // a persistent native MID for every nested MIME message.
        let item = self.root.embedded(nested, 1)?;
        self.message(source, &item, nested, &Selection::all(), depth + 1)?;
        self.out.marker(0x40020003)
    }
}
