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
    fn allows(&self, tag: u32) -> bool {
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
pub(super) struct Download {
    pub data: Arc<streams::Buffer>,
    pub index: Arc<streams::Buffer>,
    source: Option<Source>,
    folder: Option<u64>,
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
fn finish(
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
    let owner = user.id;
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
            let (record_root, metadata) = loaded.metadata(app, owner).await?;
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
                        owner,
                        root,
                        record_root,
                        metadata: metadata.as_ref(),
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
                            embedded = root.embedded(message, identifiers::counter(mid)?);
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
                let (record_root, metadata) = loaded.metadata(app, owner).await?;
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
                            owner,
                            root,
                            record_root,
                            metadata: metadata.as_ref(),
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
    owner: Uuid,
    root: &'a messages::Message,
    record_root: Uuid,
    metadata: Option<&'a Json>,
}
impl<W: Write, I: Write> Render<'_, W, I> {
    fn message(
        &mut self,
        source: Source,
        item: &messages::Message,
        message: MessageRef<'_>,
        selection: &Selection,
        depth: usize,
    ) -> Result<()> {
        ensure!(depth <= 32, CoreError::Quota);
        let mut props = item.properties(self.owner)?;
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
        props.put(
            0x0ff9,
            Value::Binary(attachments::record_key(
                self.record_root,
                source.message,
                number,
            )),
        );
        props.put(
            0x3007,
            Value::Time(messages::filetime(self.root.received_at)),
        );
        props.put(
            0x3008,
            Value::Time(messages::filetime(self.root.modified_at)),
        );
        super::attachment_state::apply_stored(
            &mut props,
            self.metadata.filter(|_| source.message == 0),
            number,
            part,
            source.blob,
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
        let item = self.root.embedded(nested, 1);
        self.message(source, &item, nested, &Selection::all(), depth + 1)?;
        self.out.marker(0x40020003)
    }
}
