//! Parsed ROP batches. Each operation owns its transaction, so delivery can
//! acquire all recipient fences in the same order as SMTP and JMAP.
use super::{
    attachment_state, attachments, editors, embedded, fast_transfer, messages, notifications,
    properties::{self, Properties},
    read_flags, recipients, replicas, rpc,
    session::{Context, Fault, Object},
    store, streams, sync, tables, transport,
    wire::{Reader, Writer},
};
use crate::{
    core::{self, App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use chrono::{Datelike, Timelike};

#[derive(Debug, thiserror::Error)]
#[error("unsupported MAPI operation")]
struct Unsupported;
#[derive(Debug, thiserror::Error)]
#[error("MAPI operation failed")]
pub(super) struct Failure(pub u32);
fn failure_code(error: &anyhow::Error) -> u32 {
    if let Some(error) = error.downcast_ref::<Failure>() {
        return error.0;
    }
    match core::classify_error(error) {
        Some(CoreError::NotFound) => 0x8004010f,
        Some(CoreError::Unauthorized | CoreError::Forbidden) => 0x80070005,
        Some(CoreError::Quota) => 0x8004060c,
        Some(CoreError::RateLimited) => 0x8004010b,
        Some(CoreError::Invalid(_)) => 0x80070057,
        _ => {
            tracing::error!(error=%error,"MAPI operation failed");
            0x80004005
        }
    }
}
enum Operation {
    ImportMove {
        fields: [Vec<u8>; 5],
    },
    ImportDeletes {
        flags: u8,
        keys: Option<Vec<Vec<u8>>>,
    },
    ImportHierarchy {
        hierarchy: Vec<(u32, properties::Input)>,
        values: Vec<(u32, properties::Input)>,
    },
    ImportMessage {
        output: u8,
        flags: u8,
        values: Vec<(u32, properties::Input)>,
    },
    Collector {
        output: u8,
        contents: bool,
    },
    ImportRead {
        changes: Vec<(Vec<u8>, bool)>,
    },
    ReserveIds {
        count: u32,
    },
    DeletedIds {
        declaration: replicas::Deleted,
    },
    Synchronization {
        output: u8,
        configuration: sync::Configuration,
    },
    StateBegin {
        tag: u32,
        length: u32,
    },
    StateContinue {
        bytes: Vec<u8>,
    },
    StateEnd,
    TransferState {
        output: u8,
    },
    CopyMessages {
        output: u8,
        ids: Vec<u64>,
        flags: u8,
        options: u8,
    },
    FastTransfer {
        output: u8,
        level: u8,
        flags: u32,
        options: u8,
        include: bool,
        tags: Vec<u32>,
    },
    TransferBuffer {
        count: u16,
    },
    TellVersion {
        version: [u16; 3],
    },
    Release,
    RegisterNotification {
        output: u8,
        registration: notifications::Registration,
    },
    Logon {
        flags: u8,
        open: u32,
        dn: String,
    },
    State,
    Submit {
        flags: u8,
        transport: bool,
    },
    AddressTypes,
    TransportFolder,
    Receive {
        class: String,
    },
    Open {
        output: u8,
        folder: u64,
        mode: u8,
    },
    OpenMessage {
        output: u8,
        codepage: u16,
        folder: u64,
        mode: u8,
        message: u64,
    },
    CreateMessage {
        output: u8,
        codepage: u16,
        folder: u64,
        associated: bool,
    },
    SetProperties {
        values: Vec<(u32, properties::Input)>,
    },
    Save {
        response: u8,
        flags: u8,
    },
    ChangeRecipients {
        changes: Option<recipients::Changes>,
    },
    Reload,
    Recipients {
        start: u32,
    },
    ReadMessage {
        response: u8,
        flags: u8,
    },
    ReadMessages {
        flags: u8,
        ids: Vec<u64>,
    },
    OpenStream {
        output: u8,
        tag: u32,
        mode: u8,
    },
    CloneStream {
        output: u8,
    },
    CopyStream {
        target: u8,
        count: u64,
    },
    ReadStream {
        count: u32,
    },
    WriteStream {
        bytes: Vec<u8>,
        extended: bool,
    },
    SetStreamSize {
        length: u64,
    },
    CommitStream,
    SeekStream {
        origin: u8,
        offset: i64,
    },
    StreamSize,
    AttachmentTable {
        output: u8,
        flags: u8,
    },
    OpenAttachment {
        output: u8,
        flags: u8,
        number: u32,
    },
    CreateAttachment {
        output: u8,
    },
    DeleteAttachment {
        number: u32,
    },
    SaveAttachment {
        response: u8,
        flags: u8,
    },
    OpenEmbedded {
        output: u8,
        codepage: u16,
        mode: u8,
    },
    ValidAttachments,
    Properties {
        size: u16,
        unicode: bool,
        tags: Vec<u32>,
    },
    AllProperties {
        size: u16,
        unicode: bool,
    },
    PropertyList,
    Hierarchy {
        output: u8,
        flags: u8,
    },
    Contents {
        output: u8,
        flags: u8,
    },
    Columns {
        flags: u8,
        tags: Vec<u32>,
    },
    Rows {
        flags: u8,
        forward: bool,
        count: u16,
    },
    TableStatus,
    ResetTable,
    Position,
    Seek {
        origin: u8,
        rows: i32,
        want: bool,
    },
    Fraction {
        numerator: u32,
        denominator: u32,
    },
}
struct Request {
    tag: u8,
    logon: u8,
    index: u8,
    op: Operation,
}
impl Request {
    fn response_index(&self) -> u8 {
        if let Operation::ReadMessage { response, .. }
        | Operation::Save { response, .. }
        | Operation::SaveAttachment { response, .. } = self.op
        {
            return response;
        }
        if let Operation::Open { output, .. }
        | Operation::CopyMessages { output, .. }
        | Operation::FastTransfer { output, .. }
        | Operation::Synchronization { output, .. }
        | Operation::Collector { output, .. }
        | Operation::ImportMessage { output, .. }
        | Operation::TransferState { output }
        | Operation::RegisterNotification { output, .. }
        | Operation::Hierarchy { output, .. }
        | Operation::Contents { output, .. }
        | Operation::OpenMessage { output, .. }
        | Operation::CreateMessage { output, .. }
        | Operation::OpenStream { output, .. }
        | Operation::CloneStream { output }
        | Operation::OpenAttachment { output, .. }
        | Operation::CreateAttachment { output }
        | Operation::OpenEmbedded { output, .. }
        | Operation::AttachmentTable { output, .. } = self.op
        {
            output
        } else {
            self.index
        }
    }
    fn reserved_response(&self) -> usize {
        match &self.op {
            Operation::ImportMessage { .. }
            | Operation::ImportHierarchy { .. }
            | Operation::ImportMove { .. } => 14,
            Operation::ReserveIds { .. } => 28,
            Operation::FastTransfer { .. }
            | Operation::Collector { .. }
            | Operation::ImportRead { .. }
            | Operation::ImportDeletes { .. }
            | Operation::DeletedIds { .. }
            | Operation::CopyMessages { .. }
            | Operation::Synchronization { .. }
            | Operation::StateBegin { .. }
            | Operation::StateContinue { .. }
            | Operation::StateEnd
            | Operation::TransferState { .. }
            | Operation::TellVersion { .. } => 6,
            Operation::TransferBuffer { count } => 15 + usize::from(*count > 0),
            Operation::Release => 0,
            Operation::RegisterNotification { .. } => 6,
            Operation::Logon { .. } => 166,
            Operation::State => 10,
            Operation::Submit { transport, .. } => {
                if *transport {
                    7
                } else {
                    6
                }
            }
            Operation::AddressTypes => 18,
            Operation::TransportFolder => 14,
            Operation::Receive { .. } => 15,
            Operation::Open { .. } => 8,
            Operation::OpenMessage { .. } | Operation::Reload => 14,
            Operation::CreateMessage { .. } | Operation::Save { .. } => 15,
            Operation::SetProperties { values } => 8 + values.len() * 10,
            Operation::OpenEmbedded { .. } => 23,
            Operation::Recipients { .. } => 7,
            Operation::ReadMessage { .. } | Operation::ReadMessages { .. } => 7,
            Operation::OpenStream { .. } | Operation::StreamSize => 10,
            Operation::WriteStream { extended, .. } => {
                if *extended {
                    10
                } else {
                    8
                }
            }
            Operation::SetStreamSize { .. } | Operation::CommitStream => 6,
            Operation::CloneStream { .. } => 6,
            Operation::CopyStream { .. } => 26,
            // A nonempty read needs at least one data byte. Reserving only
            // DataSize could otherwise turn buffer exhaustion into false EOF.
            Operation::ReadStream { count } => {
                if *count == 0 {
                    8
                } else {
                    9
                }
            }
            Operation::SeekStream { .. } => 14,
            Operation::AttachmentTable { .. } | Operation::OpenAttachment { .. } => 6,
            Operation::CreateAttachment { .. } => 10,
            Operation::DeleteAttachment { .. } | Operation::SaveAttachment { .. } => 6,
            Operation::ValidAttachments => 8,
            Operation::Properties { tags, .. } => 6 + Properties::minimum(tags),
            Operation::AllProperties { .. } => 6 + 2 + 128 * 8,
            Operation::PropertyList => 6 + 2 + 128 * 4,
            Operation::Hierarchy { .. } | Operation::Contents { .. } => 10,
            Operation::Columns { .. } | Operation::TableStatus => 7,
            Operation::ResetTable => 6,
            Operation::Rows { .. } => 9,
            Operation::Position => 14,
            Operation::Seek { .. } => 11,
            Operation::Fraction { .. } | Operation::ChangeRecipients { .. } => 6,
        }
    }
}
fn parse(bytes: &[u8]) -> Result<(Vec<Request>, Vec<u32>)> {
    let mut input = Reader::new(bytes);
    let size = input.u16()? as usize;
    ensure!(size >= 2, Fault(12));
    let mut rops = Reader::new(input.take(size - 2)?);
    let mut requests = Vec::new();
    while rops.remaining() > 0 {
        ensure!(requests.len() < 512, Fault(9));
        let tag = rops.byte()?;
        let logon = rops.byte()?;
        let mut index = rops.byte()?;
        let op = match tag {
            0x70 => {
                let output = rops.byte()?;
                let kind = rops.byte()?;
                let options = rops.byte()?;
                let flags = rops.u16()?;
                let length = rops.u16()? as usize;
                let restriction = rops.take(length)?.to_vec();
                let extra = rops.u32()?;
                let count = rops.u16()? as usize;
                ensure!(count <= 4096, Fault(9));
                let tags = (0..count).map(|_| rops.u32()).collect::<Result<Vec<_>>>()?;
                Operation::Synchronization {
                    output,
                    configuration: sync::Configuration {
                        kind,
                        options,
                        flags,
                        restriction,
                        extra,
                        tags,
                    },
                }
            }
            0x75 => Operation::StateBegin {
                tag: rops.u32()?,
                length: rops.u32()?,
            },
            0x76 => {
                let count = rops.u32()? as usize;
                ensure!(count <= 256 * 1024, Fault(9));
                Operation::StateContinue {
                    bytes: rops.take(count)?.to_vec(),
                }
            }
            0x77 => Operation::StateEnd,
            0x82 => Operation::TransferState {
                output: rops.byte()?,
            },
            0x4b => {
                let output = rops.byte()?;
                let count = rops.u16()? as usize;
                ensure!(count <= 8192, Fault(9));
                let ids = (0..count).map(|_| rops.u64()).collect::<Result<Vec<_>>>()?;
                Operation::CopyMessages {
                    output,
                    ids,
                    flags: rops.byte()?,
                    options: rops.byte()?,
                }
            }
            0x4d | 0x69 => {
                let output = rops.byte()?;
                let level = rops.byte()?;
                let flags = if tag == 0x4d {
                    rops.u32()?
                } else {
                    u32::from(rops.byte()?)
                };
                let options = rops.byte()?;
                let count = rops.u16()? as usize;
                ensure!(count <= 4096, Fault(9));
                let tags = (0..count).map(|_| rops.u32()).collect::<Result<Vec<_>>>()?;
                Operation::FastTransfer {
                    output,
                    level,
                    flags,
                    options,
                    include: tag == 0x69,
                    tags,
                }
            }
            0x4e => {
                let size = rops.u16()?;
                Operation::TransferBuffer {
                    count: if size == 0xbabe { rops.u16()? } else { size },
                }
            }
            0x86 => Operation::TellVersion {
                version: [rops.u16()?, rops.u16()?, rops.u16()?],
            },
            1 => Operation::Release,
            0x29 => Operation::RegisterNotification {
                output: rops.byte()?,
                registration: notifications::Registration::read(&mut rops)?,
            },
            0xfe => {
                let flags = rops.byte()?;
                let open = rops.u32()?;
                rops.u32()?;
                let bytes = rops.binary16(4096)?;
                let mut dn = Reader::new(bytes);
                let value = if bytes.is_empty() {
                    String::new()
                } else {
                    dn.ascii(4095)?.to_string()
                };
                dn.finish()?;
                Operation::Logon {
                    flags,
                    open,
                    dn: value,
                }
            }
            0x7b => Operation::State,
            0x7f => Operation::ReserveIds { count: rops.u32()? },
            0x78 => Operation::ImportMove {
                fields: [
                    rops.binary32(65535)?.to_vec(),
                    rops.binary32(65535)?.to_vec(),
                    rops.binary32(65535)?.to_vec(),
                    rops.binary32(65535)?.to_vec(),
                    rops.binary32(65535)?.to_vec(),
                ],
            },
            0x74 => {
                let flags = rops.byte()?;
                let count = rops.u16()? as usize;
                ensure!(count <= 256, Fault(9));
                let mut keys = None;
                for _ in 0..count {
                    let tag = rops.u32()?;
                    if tag == 0x00001102 {
                        let length = rops.u32()? as usize;
                        ensure!(length <= 4096, Fault(9));
                        let mut values = Vec::with_capacity(length);
                        for _ in 0..length {
                            values.push(rops.binary16(65535)?.to_vec());
                        }
                        if count == 1 {
                            keys = Some(values);
                        }
                    } else {
                        properties::input(&mut rops, tag as u16)?;
                    }
                }
                Operation::ImportDeletes { flags, keys }
            }
            0x93 => Operation::DeletedIds {
                declaration: replicas::Deleted::read(rops.binary16(65535)?)?,
            },
            0x73 => {
                let mut arrays = Vec::with_capacity(2);
                for _ in 0..2 {
                    let count = rops.u16()? as usize;
                    ensure!(count <= 256, Fault(9));
                    let mut values = Vec::with_capacity(count);
                    for _ in 0..count {
                        let tag = rops.u32()?;
                        values.push((tag, properties::input(&mut rops, tag as u16)?));
                    }
                    arrays.push(values);
                }
                let values = arrays.pop().expect("property values");
                Operation::ImportHierarchy {
                    hierarchy: arrays.pop().expect("hierarchy values"),
                    values,
                }
            }
            0x72 => {
                let output = rops.byte()?;
                let flags = rops.byte()?;
                let count = rops.u16()? as usize;
                ensure!(count <= 256, Fault(9));
                let mut values = Vec::with_capacity(count);
                for _ in 0..count {
                    let tag = rops.u32()?;
                    values.push((tag, properties::input(&mut rops, tag as u16)?));
                }
                Operation::ImportMessage {
                    output,
                    flags,
                    values,
                }
            }
            0x7e => Operation::Collector {
                output: rops.byte()?,
                contents: rops.boolean()?,
            },
            0x80 => {
                let bytes = rops.binary16(65535)?;
                let mut input = Reader::new(bytes);
                let mut changes = Vec::new();
                while input.remaining() != 0 {
                    changes.push((input.binary16(24)?.to_vec(), input.boolean()?));
                }
                Operation::ImportRead { changes }
            }
            0x32 => Operation::Submit {
                flags: rops.byte()?,
                transport: false,
            },
            0x4a => Operation::Submit {
                flags: 0,
                transport: true,
            },
            0x49 => Operation::AddressTypes,
            0x6d => Operation::TransportFolder,
            0x27 => Operation::Receive {
                class: rops.ascii(255)?.to_string(),
            },
            2 => Operation::Open {
                output: rops.byte()?,
                folder: rops.u64()?,
                mode: rops.byte()?,
            },
            3 => Operation::OpenMessage {
                output: rops.byte()?,
                codepage: rops.u16()?,
                folder: rops.u64()?,
                mode: rops.byte()?,
                message: rops.u64()?,
            },
            6 => Operation::CreateMessage {
                output: rops.byte()?,
                codepage: rops.u16()?,
                folder: rops.u64()?,
                associated: rops.boolean()?,
            },
            0xa => {
                let bytes = rops.binary16(65535)?;
                let mut values = Reader::new(bytes);
                let count = values.u16()? as usize;
                ensure!(count <= 256, Fault(9));
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let tag = values.u32()?;
                    let value = properties::input(&mut values, tag as u16)?;
                    items.push((tag, value));
                }
                values.finish()?;
                Operation::SetProperties { values: items }
            }
            0xc => {
                let response = index;
                index = rops.byte()?;
                Operation::Save {
                    response,
                    flags: rops.byte()?,
                }
            }
            0xd => {
                rops.u32()?;
                Operation::ChangeRecipients { changes: None }
            }
            0xe => Operation::ChangeRecipients {
                changes: Some(recipients::Changes::parse(&mut rops)?),
            },
            0x10 => {
                ensure!(rops.u16()? == 0, Fault(12));
                Operation::Reload
            }
            0xf => {
                let start = rops.u32()?;
                ensure!(rops.u16()? == 0, Fault(12));
                Operation::Recipients { start }
            }
            0x11 => {
                let response = index;
                index = rops.byte()?;
                Operation::ReadMessage {
                    response,
                    flags: rops.byte()?,
                }
            }
            0x66 => {
                rops.boolean()?; // Synchronous completion is permitted.
                let flags = rops.byte()?;
                let count = rops.u16()? as usize;
                let ids = rops
                    .take(count * 8)?
                    .chunks_exact(8)
                    .map(|id| u64::from_le_bytes(id.try_into().unwrap()))
                    .collect();
                Operation::ReadMessages { flags, ids }
            }
            0x2b => Operation::OpenStream {
                output: rops.byte()?,
                tag: rops.u32()?,
                mode: rops.byte()?,
            },
            0x2c => {
                let count = rops.u16()?;
                Operation::ReadStream {
                    count: if count == 0xbabe {
                        rops.u32()?
                    } else {
                        u32::from(count)
                    },
                }
            }
            0x2e => Operation::SeekStream {
                origin: rops.byte()?,
                offset: rops.u64()? as i64,
            },
            0x2d | 0x90 | 0xa3 => Operation::WriteStream {
                bytes: rops.binary16(65535)?.to_vec(),
                extended: tag == 0xa3,
            },
            0x2f => Operation::SetStreamSize {
                length: rops.u64()?,
            },
            0x5d => Operation::CommitStream,
            0x5e => Operation::StreamSize,
            0x3b => Operation::CloneStream {
                output: rops.byte()?,
            },
            0x3a => Operation::CopyStream {
                target: rops.byte()?,
                count: rops.u64()?,
            },
            0x21 => Operation::AttachmentTable {
                output: rops.byte()?,
                flags: rops.byte()?,
            },
            0x22 => Operation::OpenAttachment {
                output: rops.byte()?,
                flags: rops.byte()?,
                number: rops.u32()?,
            },
            0x23 => Operation::CreateAttachment {
                output: rops.byte()?,
            },
            0x24 => Operation::DeleteAttachment {
                number: rops.u32()?,
            },
            0x25 => {
                let response = index;
                index = rops.byte()?;
                Operation::SaveAttachment {
                    response,
                    flags: rops.byte()?,
                }
            }
            0x52 => Operation::ValidAttachments,
            0x46 => Operation::OpenEmbedded {
                output: rops.byte()?,
                codepage: rops.u16()?,
                mode: rops.byte()?,
            },
            7 => {
                let size = rops.u16()?;
                let unicode = rops.u16()? != 0;
                let count = rops.u16()? as usize;
                ensure!(count <= 256, Fault(9));
                let mut tags = Vec::with_capacity(count);
                for _ in 0..count {
                    tags.push(rops.u32()?);
                }
                Operation::Properties {
                    size,
                    unicode,
                    tags,
                }
            }
            8 => Operation::AllProperties {
                size: rops.u16()?,
                unicode: rops.u16()? != 0,
            },
            9 => Operation::PropertyList,
            4 => Operation::Hierarchy {
                output: rops.byte()?,
                flags: rops.byte()?,
            },
            5 => Operation::Contents {
                output: rops.byte()?,
                flags: rops.byte()?,
            },
            0x12 => {
                let flags = rops.byte()?;
                let count = rops.u16()? as usize;
                ensure!((1..=128).contains(&count), Fault(9));
                let mut tags = Vec::with_capacity(count);
                for _ in 0..count {
                    tags.push(rops.u32()?);
                }
                Operation::Columns { flags, tags }
            }
            0x15 => Operation::Rows {
                flags: rops.byte()?,
                forward: rops.boolean()?,
                count: rops.u16()?,
            },
            0x16 => Operation::TableStatus,
            0x81 => Operation::ResetTable,
            0x17 => Operation::Position,
            0x18 => Operation::Seek {
                origin: rops.byte()?,
                rows: rops.u32()? as i32,
                want: rops.boolean()?,
            },
            0x1a => Operation::Fraction {
                numerator: rops.u32()?,
                denominator: rops.u32()?,
            },
            _ => return Err(Unsupported.into()),
        };
        requests.push(Request {
            tag,
            logon,
            index,
            op,
        });
    }
    ensure!(
        input.remaining() % 4 == 0 && input.remaining() / 4 <= 256,
        Fault(12)
    );
    let mut handles = Vec::new();
    while input.remaining() != 0 {
        handles.push(input.u32()?);
    }
    for request in &requests {
        ensure!(
            (request.index as usize) < handles.len()
                && (request.response_index() as usize) < handles.len(),
            Fault(12)
        );
        if let Operation::CopyStream { target, .. } = request.op {
            ensure!((target as usize) < handles.len(), Fault(12));
        }
    }
    Ok((requests, handles))
}
fn reply(error: u32, bytes: &[u8]) -> Result<Vec<u8>> {
    let mut out = Writer::new(262144 + 32);
    out.u32(0)?;
    out.u32(error)?;
    out.u32(0)?;
    out.u32(bytes.len() as u32)?;
    out.raw(bytes)?;
    out.u32(0)?;
    Ok(out.finish())
}
fn failure(status: u32) -> Vec<u8> {
    let mut bytes = status.to_le_bytes().to_vec();
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes
}
fn too_small(input: &[u8], handles: &[u32], needed: usize, maximum: usize) -> Result<Vec<u8>> {
    let size = u16::from_le_bytes(input[..2].try_into()?) as usize;
    let unprocessed = &input[2..size];
    let output_size = 2 + 3 + unprocessed.len() + handles.len() * 4;
    if needed + 8 > u16::MAX as usize
        || output_size + 8 > maximum
        || output_size > u16::MAX as usize
    {
        return Ok(failure(0x47d));
    }
    let mut out = Writer::new(output_size);
    out.u16((unprocessed.len() + 5) as u16)?;
    out.byte(0xff)?;
    out.u16((needed + 8) as u16)?;
    out.raw(unprocessed)?;
    for handle in handles {
        out.u32(*handle)?;
    }
    reply(0, &rpc::pack(&out.finish(), maximum)?)
}
pub(super) struct Prepared(Plan);
enum Plan {
    Reply(Vec<u8>),
    Batch {
        requests: Vec<Request>,
        handles: Vec<u32>,
        maximum: usize,
    },
}
/// Parse and admit the complete binary batch before the transport acknowledges
/// it. No handle or persistent state is changed during preparation.
pub(super) fn prepare(body: &[u8]) -> Result<Prepared> {
    let mut input = Reader::new(body);
    input.u32().map_err(|_| Fault(12))?;
    let raw = input.binary32(262144).map_err(|_| Fault(12))?;
    let maximum = input.u32().map_err(|_| Fault(12))? as usize;
    transport::auxiliary(&mut input).map_err(|_| Fault(12))?;
    input.finish().map_err(|_| Fault(12))?;
    // Notification retrieval has no ROP payload. Both a framed empty ROP list
    // and a zero-length RopBuffer are valid Execute requests.
    let empty = [2, 0];
    let blocks = if raw.is_empty() {
        vec![std::borrow::Cow::Borrowed(empty.as_slice())]
    } else {
        rpc::unpack(raw, 262144).map_err(|_| Fault(12))?
    };
    if blocks.len() != 1 {
        return Ok(Prepared(Plan::Reply(reply(0x80040102, &[])?)));
    }
    let (requests, handles) = match parse(&blocks[0]) {
        Ok(value) => value,
        Err(error) if error.is::<Unsupported>() => {
            return Ok(Prepared(Plan::Reply(reply(0x80040102, &[])?)));
        }
        Err(_) => return Err(Fault(12).into()),
    };
    let needed = 2
        + handles.len() * 4
        + requests
            .iter()
            .map(Request::reserved_response)
            .sum::<usize>();
    if maximum < 8 || needed > maximum - 8 || needed > u16::MAX as usize {
        return Ok(Prepared(Plan::Reply(too_small(
            &blocks[0], &handles, needed, maximum,
        )?)));
    }
    Ok(Prepared(Plan::Batch {
        requests,
        handles,
        maximum,
    }))
}
impl Prepared {
    pub async fn execute(self, app: &App, user: &User, context: &mut Context) -> Result<Vec<u8>> {
        let (requests, mut handles, maximum) = match self.0 {
            Plan::Reply(bytes) => return Ok(bytes),
            Plan::Batch {
                requests,
                handles,
                maximum,
            } => (requests, handles, maximum),
        };
        let response_maximum = (maximum - 8).min(u16::MAX as usize);
        let mut output = Writer::new(response_maximum - 2 - handles.len() * 4);
        let mut reserved: usize = requests.iter().map(Request::reserved_response).sum();
        for request in requests {
            reserved -= request.reserved_response();
            if matches!(request.op, Operation::Release) {
                let handle = handles[request.index as usize];
                if context
                    .handles
                    .get(&handle)
                    .is_some_and(|object| object.logon() == request.logon)
                {
                    if let Some(object) = context.handles.remove(&handle) {
                        notifications::cancel(&object);
                        context.notifications.changed.notify_waiters();
                        let editor = match object {
                            Object::Store { logon } => {
                                context.release_logon(logon);
                                None
                            }
                            Object::EditableStream {
                                editor,
                                data,
                                attachment,
                                ..
                            } => {
                                drop(data);
                                drop(attachment);
                                Some(editor)
                            }
                            Object::Stream {
                                editor, attachment, ..
                            } => {
                                drop(attachment);
                                editor
                            }
                            Object::EditableAttachment { attachment, .. } => {
                                let root = attachment.lease.root.clone();
                                drop(attachment);
                                Some(root)
                            }
                            Object::Table { rows, .. } => {
                                let root = tables::editing_root(&rows);
                                drop(rows);
                                root
                            }
                            _ => None,
                        };
                        if let Some(editor) = editor {
                            if !editor.retained()? {
                                for object in context.handles.values_mut() {
                                    if let Object::Message {
                                        editor: pending, ..
                                    } = object
                                    {
                                        if pending.as_ref().is_some_and(|active| {
                                            std::sync::Arc::ptr_eq(active, &editor)
                                        }) {
                                            *pending = None;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                handles[request.index as usize] = u32::MAX;
                continue;
            }
            // Reserve every later operation's mandatory reply before allowing a
            // variable property value to consume the remaining response buffer.
            let payload_maximum = (output.remaining() - reserved - 6).min(properties::ROW_LIMIT);
            let mut payload = Writer::new(payload_maximum);
            let result = single(app, user, context, &mut handles, &request, &mut payload).await;
            output.byte(request.tag)?;
            output.byte(request.response_index())?;
            match result {
                Ok(()) => {
                    output.u32(0)?;
                    output.raw(&payload.finish())?;
                }
                Err(error) => {
                    let code = failure_code(&error);
                    output.u32(code)?;
                    // MS-OXCROPS 2.2.9.2–4 includes the byte count even on
                    // failure. Omitting it would misframe the next ROP.
                    match &request.op {
                        Operation::TransferBuffer { .. } => {
                            output.u16(0)?; // TransferStatus=Error, including failures.
                            output.u16(0)?;
                            output.u16(0)?;
                            output.byte(0)?;
                            output.u16(0)?;
                        }
                        Operation::ReadStream { .. }
                        | Operation::WriteStream {
                            extended: false, ..
                        } => output.u16(0)?,
                        Operation::WriteStream { extended: true, .. } => output.u32(0)?,
                        Operation::CopyStream { target, .. } => {
                            if code == 0x503 {
                                output.u32(u32::from(*target))?;
                            }
                            output.u64(0)?;
                            output.u64(0)?;
                        }
                        _ => {}
                    }
                }
            }
        }
        notifications::drain(app, user.id, context, &mut output).await?;
        let mut buffer = Writer::new(u16::MAX as usize);
        let output = output.finish();
        buffer.u16((output.len() + 2) as u16)?;
        buffer.raw(&output)?;
        for handle in handles {
            buffer.u32(handle)?;
        }
        reply(0, &rpc::pack(&buffer.finish(), maximum.min(262144))?)
    }
}
fn object<'a>(context: &'a Context, handles: &[u32], request: &Request) -> Result<&'a Object> {
    object_at(context, handles, request.logon, request.index)
}
fn object_at<'a>(
    context: &'a Context,
    handles: &[u32],
    logon: u8,
    index: u8,
) -> Result<&'a Object> {
    let object = context
        .handles
        .get(&handles[index as usize])
        .ok_or(Failure(0x80040108))?;
    ensure!(
        object.logon() == logon && context.logons.contains_key(&logon),
        Failure(0x80040108)
    );
    Ok(object)
}
async fn editor_buffer(
    app: &App,
    user: &User,
    editor: &std::sync::Arc<editors::Editor>,
    props: Properties,
    tag: u32,
) -> Result<std::sync::Arc<streams::Buffer>> {
    if let Some(data) = editor.active_stream(tag)? {
        return data
            .converted(app, user, tag, editor.codepage, editor.clone())
            .await;
    }
    if let Some((_, properties::Value::Error(_, code))) = props.value(tag, true) {
        return Err(Failure(*code).into());
    }
    if props
        .value(tag, true)
        .is_some_and(|(_, value)| matches!(value, properties::Value::TooLarge(_)))
    {
        if tag >> 16 == 0x1000 {
            if let Some(data) = editor.active_stream(0x10130102)? {
                return data
                    .converted(app, user, tag, editor.codepage, editor.clone())
                    .await;
            }
        }
        let saved = editor.saved()?.ok_or(CoreError::NotFound)?;
        streams::open(app, user, editor.folder, saved.mid, tag, editor.codepage).await
    } else {
        streams::projected(app, user, props, tag, editor.codepage, editor.clone()).await
    }
}
async fn projected(
    app: &App,
    user: &User,
    object: &Object,
    defaults: &[u64; 13],
) -> Result<Properties> {
    if let Object::EditableAttachment { attachment, .. } = object {
        return attachment.properties(app, user).await;
    }
    if let Object::Draft { editor, .. }
    | Object::Message {
        editor: Some(editor),
        ..
    } = object
    {
        return editor.properties(app, user).await;
    }
    if let Object::Embedded {
        source,
        mid,
        writable,
        ..
    } = object
    {
        return embedded::properties(app, user, *source, *mid, *writable).await;
    }
    if let Object::Attachment {
        source,
        number,
        writable,
        ..
    } = object
    {
        return attachments::properties(app, user, *source, *number, *writable).await;
    }
    let mut tx = app.pool.begin().await?;
    let mut props = store::properties(
        app,
        &mut tx,
        user,
        object,
        defaults,
        app.config.max_message_bytes,
    )
    .await?;
    tx.commit().await?;
    if let Object::Message { writable, .. } = object {
        props.put(
            0x0ff4,
            properties::Value::Int(if *writable { 7 } else { 2 }),
        );
        props.put(0x0ff7, properties::Value::Int(u32::from(*writable)));
    }
    Ok(props)
}
fn message_editor(
    app: &App,
    user: &User,
    context: &Context,
    handles: &[u32],
    request: &Request,
    write: bool,
) -> Result<std::sync::Arc<editors::Editor>> {
    match object(context, handles, request)? {
        Object::Draft { editor, .. } => {
            ensure!(!write || editor.writable()?, CoreError::Forbidden);
            Ok(editor.clone())
        }
        Object::Message {
            editor: Some(editor),
            writable,
            ..
        } => {
            ensure!(!write || *writable, CoreError::Forbidden);
            Ok(editor.clone())
        }
        Object::Message {
            folder,
            id,
            blob,
            codepage,
            version,
            writable,
            ..
        } => {
            ensure!(*writable, CoreError::Forbidden);
            editors::Editor::new(
                app,
                user,
                *folder,
                *codepage,
                *id,
                Some(editors::Saved {
                    mid: *id,
                    blob: *blob,
                    version: *version,
                }),
            )
        }
        _ => Err(Failure(0x4b9).into()),
    }
}
fn check_stream_owner(
    editor: &std::sync::Arc<editors::Editor>,
    attachment: &Option<std::sync::Arc<attachment_state::Attachment>>,
    data: &std::sync::Arc<streams::Editable>,
) -> Result<()> {
    if let Some(attachment) = attachment {
        attachment.check_stream(data)
    } else {
        editor.check_stream(data)
    }
}
fn keep_editor(context: &mut Context, handle: u32, editor: &std::sync::Arc<editors::Editor>) {
    if let Some(Object::Message {
        editor: pending, ..
    }) = context.handles.get_mut(&handle)
    {
        *pending = Some(editor.clone());
    }
}
fn message_source(object: &Object) -> Result<(attachments::Source, u32, bool)> {
    match object {
        Object::Message {
            folder,
            id,
            blob,
            codepage,
            writable,
            ..
        } => Ok((
            attachments::Source {
                folder: *folder,
                mid: *id,
                blob: *blob,
                message: 0,
            },
            *codepage,
            *writable,
        )),
        Object::Embedded {
            source,
            codepage,
            writable,
            ..
        } => Ok((*source, *codepage, *writable)),
        _ => Err(Failure(0x80040102).into()),
    }
}
async fn single(
    app: &App,
    user: &User,
    context: &mut Context,
    handles: &mut [u32],
    request: &Request,
    out: &mut Writer,
) -> Result<()> {
    let view = matches!(
        request.op,
        Operation::Rows { .. }
            | Operation::Position
            | Operation::Seek { .. }
            | Operation::Fraction { .. }
    );
    if let Some(Object::Table { rows, .. }) = context.handles.get(&handles[request.index as usize])
    {
        if let Some(next) = tables::refresh(app, user, rows).await? {
            if let Some(Object::Table { rows, position, .. }) =
                context.handles.get_mut(&handles[request.index as usize])
            {
                *position = if let Some(row) = rows.rows.get(*position) {
                    next.rows.partition_point(|new| new.0 < row.0)
                } else if let Some(row) = rows.rows.last() {
                    next.rows.partition_point(|new| new.0 <= row.0)
                } else {
                    0
                };
                *rows = next;
            }
        }
    }
    if view && context.logons.contains_key(&request.logon) {
        let ipm = context.logons[&request.logon][3];
        if let Some(Object::Table {
            logon,
            rows,
            position,
            watch,
            ..
        }) = context.handles.get_mut(&handles[request.index as usize])
        {
            if *logon == request.logon {
                let bookmark = tables::Bookmark::capture(rows, *position)?;
                if tables::refresh_live(app, user, rows, ipm).await? {
                    *position = bookmark.restore(rows)?;
                }
                if let Some(watch) = watch {
                    if let Some(scope) = tables::scope(rows, ipm)? {
                        watch.update_scope(scope)?;
                    }
                }
            }
        }
    }
    match &request.op {
        Operation::ImportMove { fields } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            let upload = sync.lock().await.upload()?;
            upload.move_message(app, user, fields).await?;
            out.u64(0)?;
        }
        Operation::ImportHierarchy { hierarchy, values } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            let upload = sync.lock().await.upload()?;
            upload
                .hierarchy(app, user, hierarchy, values, context.codepage)
                .await?;
            out.u64(0)?;
        }
        Operation::ImportMessage {
            output,
            flags,
            values,
        } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            let upload = sync.lock().await.upload()?;
            context.can_allocate()?;
            let editor = upload
                .message(app, user, *flags, values, context.codepage)
                .await?;
            handles[*output as usize] = context.allocate(Object::Draft {
                logon: request.logon,
                editor,
                recipient_columns: std::sync::Arc::new(Vec::new()),
            })?;
            out.u64(0)?;
        }
        Operation::Collector { output, contents } => {
            let Object::Folder { id, .. } = object(context, handles, request)? else {
                return Err(Failure(0x80040108).into());
            };
            let folder = *id;
            context.can_allocate()?;
            let upload =
                sync::Context::collecting(app, user, folder, *contents, context.codepage).await?;
            handles[*output as usize] = context.allocate(Object::Synchronization {
                logon: request.logon,
                context: std::sync::Arc::new(tokio::sync::Mutex::new(upload)),
            })?;
        }
        Operation::ImportRead { changes } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            let upload = sync.lock().await.upload()?;
            upload.read(app, user, changes).await?;
        }
        Operation::ImportDeletes { flags, keys } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            let upload = sync.lock().await.upload()?;
            upload
                .delete(
                    app,
                    user,
                    *flags,
                    keys.as_deref().ok_or(Failure(0x80070057))?,
                )
                .await?;
        }
        Operation::ReserveIds { count } => {
            ensure!(
                matches!(object(context, handles, request)?, Object::Store { .. }),
                Failure(0x80040108)
            );
            let first = replicas::reserve(app, user, *count).await?;
            out.guid(user.sync_id)?;
            out.raw(&first.to_be_bytes()[2..])?;
        }
        Operation::DeletedIds { declaration } => {
            let Object::Folder { id, .. } = object(context, handles, request)? else {
                return Err(Failure(0x80040108).into());
            };
            replicas::deleted(app, user, *id, declaration).await?;
        }
        Operation::Synchronization {
            output,
            configuration,
        } => {
            let Object::Folder { id, .. } = object(context, handles, request)? else {
                return Err(Failure(0x80040108).into());
            };
            let folder = *id;
            context.can_allocate()?;
            let sync =
                sync::Context::new(app, user, folder, configuration, context.codepage).await?;
            handles[*output as usize] = context.allocate(Object::Synchronization {
                logon: request.logon,
                context: std::sync::Arc::new(tokio::sync::Mutex::new(sync)),
            })?;
        }
        Operation::StateBegin { tag, length } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            sync.lock().await.begin(*tag, *length as usize)?;
        }
        Operation::StateContinue { bytes } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            sync.lock().await.append(bytes)?;
        }
        Operation::StateEnd => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            sync.lock().await.end(app, user).await?;
        }
        Operation::TransferState { output } => {
            let Object::Synchronization { context: sync, .. } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040108).into());
            };
            let sync = sync.clone();
            context.can_allocate()?;
            let download = sync.lock().await.checkpoint(app, user).await?;
            handles[*output as usize] = context.allocate(Object::FastTransfer {
                logon: request.logon,
                cursor: fast_transfer::Cursor::snapshot(download),
                error: None,
                version: None,
            })?;
        }
        Operation::CopyMessages {
            output,
            ids,
            flags,
            options,
        } => {
            let Object::Folder { id, .. } = object(context, handles, request)? else {
                return Err(Failure(0x80040108).into());
            };
            let folder = *id;
            context.can_allocate()?;
            let sequence = fast_transfer::Sequence::create(
                app,
                user,
                folder,
                ids,
                *flags,
                *options,
                context.codepage,
            )
            .await?;
            handles[*output as usize] = context.allocate(Object::FastTransfer {
                logon: request.logon,
                cursor: fast_transfer::Cursor::messages(sequence),
                error: None,
                version: None,
            })?;
        }
        Operation::FastTransfer {
            output,
            level,
            flags,
            options,
            include,
            tags,
        } => {
            let source = object(context, handles, request)?.clone();
            ensure!(!*include || !tags.is_empty(), Failure(0x80070057));
            let allowed = if *include { 0xe } else { 0x260e };
            ensure!(flags & !allowed == 0, Failure(0x80070057));
            ensure!(
                flags & 0x2000 == 0
                    || matches!(source, Object::Message { .. } | Object::Embedded { .. }),
                Failure(0x80070057)
            );
            context.can_allocate()?;
            let codepage = match source {
                Object::Message { codepage, .. }
                | Object::Embedded { codepage, .. }
                | Object::Attachment { codepage, .. } => codepage,
                Object::EditableAttachment { ref attachment, .. } => attachment.lease.root.codepage,
                _ => context.codepage,
            };
            let selection = fast_transfer::Selection {
                include: *include,
                tags: tags.clone(),
                children: *level == 0 || matches!(source, Object::Attachment { .. }),
            };
            let download = fast_transfer::open(
                app,
                user,
                &source,
                selection,
                *options,
                codepage,
                &context.logons[&request.logon],
            )
            .await?;
            handles[*output as usize] = context.allocate(Object::FastTransfer {
                logon: request.logon,
                cursor: fast_transfer::Cursor::snapshot(download),
                error: None,
                version: None,
            })?;
        }
        Operation::TellVersion { version } => match object(context, handles, request)? {
            Object::FastTransfer { .. } => {
                if let Some(Object::FastTransfer {
                    version: stored, ..
                }) = context.handles.get_mut(&handles[request.index as usize])
                {
                    *stored = Some(*version);
                }
            }
            Object::Synchronization { context: sync, .. } => {
                sync.lock().await.version = Some(*version)
            }
            _ => return Err(Failure(0x80040108).into()),
        },
        Operation::TransferBuffer { count } => {
            if let Object::Synchronization { context: sync, .. } =
                object(context, handles, request)?
            {
                let sync = sync.clone();
                let mut sync = sync.lock().await;
                if let Some(code) = sync.error {
                    return Err(Failure(code).into());
                }
                let maximum = usize::from(*count).min(out.remaining().saturating_sub(9));
                let portion = match sync.prepare(app, user, maximum).await {
                    Ok(result) => result,
                    Err(error) => {
                        if !matches!(core::classify_error(&error), Some(CoreError::RateLimited)) {
                            sync.error = Some(failure_code(&error));
                        }
                        return Err(error);
                    }
                };
                out.u16(portion.status)?;
                out.u16(portion.progress)?;
                out.u16(portion.total)?;
                out.byte(0)?;
                out.u16(portion.bytes.len() as u16)?;
                out.raw(&portion.bytes)?;
                sync.commit();
                return Ok(());
            }
            let (mut cursor, error) = match object(context, handles, request)? {
                Object::FastTransfer { cursor, error, .. } => (cursor.clone(), *error),
                _ => return Err(Failure(0x80040108).into()),
            };
            if let Some(code) = error {
                return Err(Failure(code).into());
            }
            let maximum = usize::from(*count).min(out.remaining().saturating_sub(9));
            let portion = match cursor.buffer(app, user, maximum).await {
                Ok(portion) => portion,
                Err(error) => {
                    if let Some(Object::FastTransfer { error: stored, .. }) =
                        context.handles.get_mut(&handles[request.index as usize])
                    {
                        *stored = Some(failure_code(&error));
                    }
                    return Err(error);
                }
            };
            out.u16(portion.status)?;
            out.u16(portion.progress)?;
            out.u16(portion.total)?;
            out.byte(0)?;
            out.u16(portion.bytes.len() as u16)?;
            out.raw(&portion.bytes)?;
            if let Some(Object::FastTransfer { cursor: stored, .. }) =
                context.handles.get_mut(&handles[request.index as usize])
            {
                *stored = cursor;
            }
        }
        Operation::RegisterNotification {
            output,
            registration,
        } => {
            ensure!(
                matches!(object(context, handles, request)?, Object::Store { .. }),
                Failure(0x80040108)
            );
            context.can_allocate()?;
            ensure!(
                context
                    .notifications
                    .snapshot()?
                    .iter()
                    .filter(|subscription| !subscription.is_table())
                    .count()
                    < 32,
                CoreError::Quota
            );
            let mut tx = app.pool.begin().await?;
            core::lock_owner(&mut tx, user.id).await?;
            if let Some((folder, message)) = registration.scope {
                ensure!(
                    store::exists(&mut tx, user.id, folder).await?,
                    CoreError::NotFound
                );
                if message != 0 {
                    let found: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailbox_messages mm JOIN exchange_objects f ON f.owner_id=mm.owner_id AND f.kind='folder' AND f.source_id=mm.mailbox_id WHERE mm.owner_id=$1 AND f.id=$2 AND mm.mapi_id=$3)")
                        .bind(user.id).bind(super::identifiers::counter(folder)?).bind(super::identifiers::counter(message)?).fetch_one(&mut *tx).await?;
                    ensure!(found, CoreError::NotFound);
                }
            }
            let head: i64 = sqlx::query_scalar("SELECT COALESCE((SELECT current_seq FROM exchange_event_states WHERE owner_id=$1),0)")
                .bind(user.id).fetch_one(&mut *tx).await?;
            // Allocate only after validation; the handle is then included in all
            // RopNotify records belonging to this subscription.
            let placeholder = std::sync::Arc::new(notifications::Subscription::new(
                request.logon,
                0,
                *registration,
                context.logons[&request.logon][3],
                head,
            )?);
            tx.commit().await?;
            let handle = context.allocate(Object::Notification {
                logon: request.logon,
                subscription: placeholder,
            })?;
            let Some(Object::Notification { subscription, .. }) = context.handles.get_mut(&handle)
            else {
                unreachable!("new notification handle")
            };
            std::sync::Arc::get_mut(subscription)
                .expect("new notification has one owner")
                .handle = handle;
            context.notifications.insert(subscription)?;
            handles[*output as usize] = handle;
        }
        Operation::Logon { flags, open, dn } => {
            ensure!(flags & 1 != 0, Failure(0x80040102));
            ensure!(
                dn.is_empty()
                    || dn.eq_ignore_ascii_case(&crate::exchange::discovery::legacy_dn(user.id)),
                Failure(0x80070005)
            );
            ensure!(open & 1 == 0 || user.role == "admin", Failure(0x80070005));
            let mut tx = app.pool.begin().await?;
            let folders = store::folders(app, &mut tx, user.id).await?;
            let seq: i64 = sqlx::query_scalar("SELECT change_seq FROM users WHERE id=$1")
                .bind(user.id)
                .fetch_one(&mut *tx)
                .await?;
            out.byte(flags & 7)?;
            for id in folders.defaults {
                out.u64(id)?;
            }
            out.byte(7)?;
            out.guid(user.id)?;
            out.u16(1)?;
            out.guid(user.sync_id)?;
            let now = chrono::Utc::now();
            for value in [
                now.second() as u8,
                now.minute() as u8,
                now.hour() as u8,
                now.weekday().num_days_from_sunday() as u8,
                now.day() as u8,
                now.month() as u8,
            ] {
                out.byte(value)?;
            }
            out.u16(now.year() as u16)?;
            out.u64(0)?;
            out.u32(0)?;
            tx.commit().await?;
            app.notify(user.id, seq, "Mailbox");
            context.release_logon(request.logon);
            context.logons.insert(request.logon, folders.defaults);
            handles[request.index as usize] = context.allocate(Object::Store {
                logon: request.logon,
            })?;
        }
        Operation::State => {
            ensure!(
                matches!(object(context, handles, request)?, Object::Store { .. }),
                Failure(0x80040108)
            );
            out.u32(0)?;
        }
        Operation::AddressTypes => {
            ensure!(
                matches!(object(context, handles, request)?, Object::Store { .. }),
                Failure(0x4b9)
            );
            out.u16(2)?;
            out.u16(8)?;
            out.ascii("SMTP")?;
            out.ascii("EX")?;
        }
        Operation::TransportFolder => {
            ensure!(
                matches!(object(context, handles, request)?, Object::Store { .. }),
                Failure(0x4b9)
            );
            out.u64(context.logons[&request.logon][5])?;
        }
        Operation::Submit { flags, transport } => {
            ensure!(*flags <= 1, Failure(0x80040102));
            let selected = object(context, handles, request)?.clone();
            let columns = match &selected {
                Object::Draft {
                    recipient_columns, ..
                }
                | Object::Message {
                    recipient_columns, ..
                } => recipient_columns.clone(),
                _ => return Err(Failure(0x80040102).into()),
            };
            let editor = message_editor(app, user, context, handles, request, true)?;
            // Implicit Save may complete before delivery is rejected. Retain
            // its current version so a caller can repair and retry its draft.
            keep_editor(context, handles[request.index as usize], &editor);
            let saved = super::submission::submit(app, user, &editor, *flags)
                .await
                .map_err(|error| {
                    // MS-OXOMSG 3.3.5.7: a transport that cannot handle a
                    // message returns ecNotSupported so the spooler can try
                    // another transport. Never report success without either
                    // accepting delivery or producing a durable NDR.
                    if *transport {
                        tracing::debug!(error=%error,"native transport did not accept message");
                        Failure(0x80040102).into()
                    } else if core::is_quota(&error) {
                        Failure(0x4d9).into()
                    } else {
                        error
                    }
                })?;
            let retained = editor.retained()?.then(|| editor.clone());
            context.handles.insert(
                handles[request.index as usize],
                Object::Message {
                    logon: request.logon,
                    folder: editor.folder,
                    id: saved.mid,
                    blob: saved.blob,
                    codepage: editor.codepage,
                    writable: false,
                    version: saved.version,
                    editor: retained,
                    recipient_columns: columns,
                },
            );
            if *transport {
                out.byte(1)?;
            }
        }
        Operation::Receive { class } => {
            ensure!(
                matches!(object(context, handles, request)?, Object::Store { .. }),
                Failure(0x80040108)
            );
            ensure!(
                class.bytes().all(|byte| (32..=126).contains(&byte)),
                Failure(0x80070057)
            );
            out.u64(context.logons[&request.logon][4])?;
            out.ascii("")?;
        }
        Operation::Open {
            output,
            folder,
            mode,
        } => {
            ensure!(
                matches!(
                    object(context, handles, request)?,
                    Object::Store { .. } | Object::Folder { .. }
                ),
                Failure(0x80040108)
            );
            ensure!(*mode == 0, Failure(0x80040102));
            let mut tx = app.pool.begin().await?;
            ensure!(
                store::exists(&mut tx, user.id, *folder).await?,
                Failure(0x8004010f)
            );
            tx.commit().await?;
            handles[*output as usize] = context.allocate(Object::Folder {
                logon: request.logon,
                id: *folder,
            })?;
            out.byte(0)?;
            out.byte(0)?;
        }
        Operation::Properties { size, unicode, .. }
        | Operation::AllProperties { size, unicode } => {
            let selected = object(context, handles, request)?.clone();
            let mut props =
                projected(app, user, &selected, &context.logons[&request.logon]).await?;
            if matches!(
                selected,
                Object::Message { .. } | Object::Embedded { .. } | Object::Draft { .. }
            ) {
                if let Operation::Properties { tags, .. } = &request.op {
                    // Best body must fit a body type the client requested.
                    if tags.iter().any(|tag| tag >> 16 == 0x1000)
                        && !tags.iter().any(|tag| tag >> 16 == 0x1013)
                    {
                        props.put(0x1016, properties::Value::Int(1));
                    }
                }
            }
            let codepage = if let Object::Message { codepage, .. }
            | Object::Embedded { codepage, .. }
            | Object::Attachment { codepage, .. } = selected
            {
                codepage
            } else if let Object::Draft { editor, .. } = selected {
                editor.codepage
            } else if let Object::EditableAttachment { attachment, .. } = selected {
                attachment.lease.root.codepage
            } else {
                context.codepage
            };
            let bytes = if let Operation::Properties { tags, .. } = &request.op {
                props.row(tags, *unicode, codepage, *size, out.remaining())?
            } else {
                props.all(*unicode, codepage, *size, out.remaining())?
            };
            out.raw(&bytes)?;
        }
        Operation::PropertyList => {
            let selected = object(context, handles, request)?.clone();
            let props = projected(app, user, &selected, &context.logons[&request.logon]).await?;
            let tags = props.tags(true);
            ensure!(tags.len() <= 128, CoreError::Quota);
            out.u16(tags.len() as u16)?;
            for tag in tags {
                out.u32(tag)?;
            }
        }
        Operation::Hierarchy { output, flags } | Operation::Contents { output, flags } => {
            let Object::Folder { id, .. } = object(context, handles, request)? else {
                return Err(Failure(0x80040102).into());
            };
            let rows = if matches!(request.op, Operation::Contents { .. }) {
                tables::contents(app, user, *id, *flags).await?
            } else {
                tables::hierarchy(app, user, *id, *flags).await?
            };
            out.u32(rows.rows.len() as u32)?;
            let unicode = flags & 0x40 != 0;
            handles[*output as usize] = context.allocate(Object::Table {
                logon: request.logon,
                rows,
                columns: Vec::new(),
                position: 0,
                unicode,
                watch: None,
            })?;
        }
        Operation::OpenMessage {
            output,
            codepage,
            folder,
            mode,
            message,
        } => {
            ensure!(
                matches!(
                    object(context, handles, request)?,
                    Object::Store { .. } | Object::Folder { .. }
                ),
                Failure(0x80040108)
            );
            ensure!(mode & 4 == 0, Failure(0x8004010f));
            let codepage = if *codepage == 0x0fff {
                context.codepage
            } else {
                u32::from(*codepage)
            };
            ensure!(matches!(codepage, 1252 | 65001), Failure(0x80040102));
            let mut tx = app.pool.begin().await?;
            let item = messages::open(&mut tx, user.id, *folder, *message).await?;
            let recipient_columns = std::sync::Arc::new(item.opening(codepage, out)?);
            tx.commit().await?;
            handles[*output as usize] = context.allocate(Object::Message {
                logon: request.logon,
                folder: *folder,
                id: *message,
                blob: item.blob_id,
                codepage,
                writable: mode & 1 != 0,
                version: item.change_number,
                editor: None,
                recipient_columns,
            })?;
        }
        Operation::CreateMessage {
            output,
            codepage,
            folder,
            associated,
        } => {
            ensure!(
                matches!(
                    object(context, handles, request)?,
                    Object::Store { .. } | Object::Folder { .. }
                ),
                Failure(0x4b9)
            );
            ensure!(!associated, Failure(0x80040102));
            let codepage = if *codepage == 0x0fff {
                context.codepage
            } else {
                u32::from(*codepage)
            };
            ensure!(matches!(codepage, 1252 | 65001), Failure(0x3ef));
            let mut tx = app.pool.begin().await?;
            core::lock_owner(&mut tx, user.id).await?;
            ensure!(
                messages::mailbox(&mut tx, user.id, *folder)
                    .await?
                    .is_some(),
                CoreError::NotFound
            );
            let counter: i64 = sqlx::query_scalar("SELECT nextval('exchange_objects_id_seq')")
                .fetch_one(&mut *tx)
                .await?;
            tx.commit().await?;
            let mid = super::identifiers::short(counter)?;
            let editor = editors::Editor::new(app, user, *folder, codepage, mid, None)?;
            let handle = context.allocate(Object::Draft {
                logon: request.logon,
                editor,
                recipient_columns: std::sync::Arc::new(Vec::new()),
            })?;
            out.byte(1)?;
            out.u64(mid)?;
            handles[*output as usize] = handle;
        }
        Operation::SetProperties { values } => {
            let selected = object(context, handles, request)?.clone();
            if let Object::EditableAttachment { attachment, .. } = &selected {
                let problems = attachment.set(app, user, values).await?;
                out.u16(problems.len() as u16)?;
                for (index, tag, error) in problems {
                    out.u16(index)?;
                    out.u32(tag)?;
                    out.u32(error)?;
                }
                return Ok(());
            }
            let editor = match selected {
                Object::Draft { editor, .. }
                | Object::Message {
                    editor: Some(editor),
                    writable: true,
                    ..
                } => editor,
                Object::Message {
                    folder,
                    id,
                    blob,
                    codepage,
                    writable: true,
                    version,
                    ..
                } => editors::Editor::new(
                    app,
                    user,
                    folder,
                    codepage,
                    id,
                    Some(editors::Saved {
                        mid: id,
                        blob,
                        version,
                    }),
                )?,
                Object::Message {
                    writable: false, ..
                } => return Err(CoreError::Forbidden.into()),
                _ => return Err(Failure(0x80040102).into()),
            };
            let problems = editor.set(values)?;
            if let Some(Object::Message {
                editor: pending, ..
            }) = context.handles.get_mut(&handles[request.index as usize])
            {
                *pending = if editor.retained()? {
                    Some(editor)
                } else {
                    None
                };
            }
            out.u16(problems.len() as u16)?;
            for (index, tag, error) in problems {
                out.u16(index)?;
                out.u32(tag)?;
                out.u32(error)?;
            }
        }
        Operation::Save { response, flags } => {
            let flags = flags & 7;
            ensure!(matches!(flags, 0 | 1 | 2 | 4), Failure(0x80070057));
            let selected = object(context, handles, request)?.clone();
            let recipient_columns = match &selected {
                Object::Message {
                    recipient_columns, ..
                }
                | Object::Draft {
                    recipient_columns, ..
                } => recipient_columns.clone(),
                _ => std::sync::Arc::new(Vec::new()),
            };
            let editor = match selected {
                Object::Draft { editor, .. }
                | Object::Message {
                    editor: Some(editor),
                    writable: true,
                    ..
                } => editor,
                Object::Message {
                    folder,
                    id,
                    blob,
                    codepage,
                    writable: true,
                    version,
                    ..
                } => editors::Editor::new(
                    app,
                    user,
                    folder,
                    codepage,
                    id,
                    Some(editors::Saved {
                        mid: id,
                        blob,
                        version,
                    }),
                )?,
                Object::Message {
                    writable: false, ..
                } => return Err(CoreError::Forbidden.into()),
                _ => return Err(Failure(0x80040102).into()),
            };
            let Object::Folder { id: parent, .. } =
                object_at(context, handles, request.logon, *response)?
            else {
                return Err(Failure(0x4b9).into());
            };
            ensure!(*parent == editor.folder, Failure(0x80070057));
            let saved = editor.save(app, user, flags == 4).await?;
            let writable = matches!(flags, 2 | 4);
            editor.set_writable(writable)?;
            let retained = if editor.retained()? {
                Some(editor.clone())
            } else {
                None
            };
            let object = Object::Message {
                logon: request.logon,
                folder: editor.folder,
                id: saved.mid,
                blob: saved.blob,
                codepage: editor.codepage,
                writable,
                version: saved.version,
                editor: retained,
                recipient_columns,
            };
            context
                .handles
                .insert(handles[request.index as usize], object);
            out.byte(request.index)?;
            out.u64(saved.mid)?;
        }
        Operation::ChangeRecipients { changes } => {
            let selected = object(context, handles, request)?.clone();
            let editor = match selected {
                Object::Draft { editor, .. }
                | Object::Message {
                    editor: Some(editor),
                    writable: true,
                    ..
                } => editor,
                Object::Message {
                    folder,
                    id,
                    blob,
                    codepage,
                    writable: true,
                    version,
                    ..
                } => editors::Editor::new(
                    app,
                    user,
                    folder,
                    codepage,
                    id,
                    Some(editors::Saved {
                        mid: id,
                        blob,
                        version,
                    }),
                )?,
                Object::Message {
                    writable: false, ..
                } => return Err(CoreError::Forbidden.into()),
                _ => return Err(Failure(0x4b9).into()),
            };
            editor
                .change_recipients(app, user, changes.is_none(), changes.as_ref())
                .await?;
            if let Some(Object::Message {
                editor: pending, ..
            }) = context.handles.get_mut(&handles[request.index as usize])
            {
                *pending = if editor.retained()? {
                    Some(editor)
                } else {
                    None
                };
            }
        }
        Operation::Reload => {
            let selected = object(context, handles, request)?.clone();
            let columns = match selected {
                Object::Draft { editor, .. }
                | Object::Message {
                    editor: Some(editor),
                    ..
                } => editor.opening(app, user, out).await?,
                Object::Message {
                    folder,
                    id,
                    codepage,
                    ..
                } => {
                    let mut tx = app.pool.begin().await?;
                    let columns = messages::open(&mut tx, user.id, folder, id)
                        .await?
                        .opening(codepage, out)?;
                    tx.commit().await?;
                    columns
                }
                Object::Embedded {
                    source,
                    mid,
                    codepage,
                    ..
                } => embedded::reload(app, user, source, mid, codepage, out).await?,
                _ => return Err(Failure(0x4b9).into()),
            };
            if let Some(
                Object::Message {
                    recipient_columns, ..
                }
                | Object::Draft {
                    recipient_columns, ..
                },
            ) = context.handles.get_mut(&handles[request.index as usize])
            {
                *recipient_columns = std::sync::Arc::new(columns);
            }
        }
        Operation::Recipients { start } => {
            if let Object::Draft {
                editor,
                recipient_columns,
                ..
            }
            | Object::Message {
                editor: Some(editor),
                recipient_columns,
                ..
            } = object(context, handles, request)?
            {
                let mut rows = Writer::new(out.remaining().saturating_sub(1));
                let count = editor.recipients(app, user).await?.write(
                    *start,
                    true,
                    recipient_columns,
                    editor.codepage,
                    &mut rows,
                )?;
                out.byte(count)?;
                out.raw(&rows.finish())?;
                return Ok(());
            }
            if let Object::Embedded {
                source,
                mid,
                codepage,
                ..
            } = object(context, handles, request)?
            {
                let (count, rows) = embedded::recipients(
                    app,
                    user,
                    *source,
                    *mid,
                    *start,
                    *codepage,
                    out.remaining(),
                )
                .await?;
                out.byte(count)?;
                out.raw(&rows)?;
                return Ok(());
            }
            let Object::Message {
                folder,
                id,
                codepage,
                recipient_columns,
                ..
            } = object(context, handles, request)?
            else {
                return Err(Failure(0x80040102).into());
            };
            let mut tx = app.pool.begin().await?;
            let item = messages::open(&mut tx, user.id, *folder, *id).await?;
            let mut rows = Writer::new(out.remaining().saturating_sub(1));
            let count = item.recipient_set()?.write(
                *start,
                true,
                recipient_columns,
                *codepage,
                &mut rows,
            )?;
            out.byte(count)?;
            out.raw(&rows.finish())?;
            tx.commit().await?;
        }
        Operation::ReadMessage { response, flags } => {
            ensure!(
                !matches!(object(context, handles, request)?, Object::Embedded { .. }),
                Failure(0x80040102)
            );
            let Object::Message { folder, id, .. } = object(context, handles, request)? else {
                return Err(Failure(0x4b9).into());
            };
            let Object::Folder { id: parent, .. } =
                object_at(context, handles, request.logon, *response)?
            else {
                return Err(Failure(0x4b9).into());
            };
            ensure!(*parent == *folder, Failure(0x80070057));
            ensure!(
                !read_flags::set(app, user, *folder, &[*id], *flags).await?,
                CoreError::NotFound
            );
            out.byte(0)?; // ReadStatusChanged is zero in private-store mode.
        }
        Operation::ReadMessages { flags, ids } => {
            let Object::Folder { id, .. } = object(context, handles, request)? else {
                return Err(Failure(0x4b9).into());
            };
            out.byte(u8::from(
                read_flags::set(app, user, *id, ids, *flags).await?,
            ))?;
        }
        Operation::CopyStream { target, count } => {
            let source = object(context, handles, request)?.clone();
            let (data, source_position, source_editor) = match source {
                Object::EditableStream {
                    data,
                    editor,
                    position,
                    attachment,
                    ..
                } => {
                    if let Some(attachment) = attachment {
                        attachment.validate(app, user).await?;
                    } else {
                        editor.validate(app, user).await?;
                    }
                    (streams::Data::Write(data), position, Some(editor))
                }
                Object::Stream {
                    data,
                    editor,
                    position,
                    folder,
                    message,
                    version,
                    attachment,
                    ..
                } => {
                    if let Some(attachment) = attachment {
                        attachment.validate(app, user).await?;
                    } else if let Some(editor) = &editor {
                        editor.validate(app, user).await?;
                    } else {
                        let mut tx = app.pool.begin().await?;
                        messages::check(&mut tx, user.id, folder, message, version).await?;
                        tx.commit().await?;
                    }
                    (streams::Data::Read(data), position, editor)
                }
                _ => return Err(Failure(0x80040102).into()),
            };
            ensure!(
                context.handles.contains_key(&handles[*target as usize]),
                Failure(0x503)
            );
            let destination = object_at(context, handles, request.logon, *target)?.clone();
            let Object::EditableStream {
                data: destination,
                editor,
                position,
                writable,
                attachment,
                ..
            } = destination
            else {
                return Err(Failure(0x80030005).into());
            };
            ensure!(writable, Failure(0x80030005));
            if let Some(attachment) = &attachment {
                attachment.validate(app, user).await?;
            } else {
                editor.validate(app, user).await?;
            }
            check_stream_owner(&editor, &attachment, &destination)?;
            let count = streams::copy(
                app,
                data,
                destination,
                source_position,
                position,
                *count,
                source_editor,
                editor,
            )
            .await?;
            out.u64(count)?;
            out.u64(count)?;
            for (index, next) in [
                (request.index, source_position + count),
                (*target, position + count),
            ] {
                match context
                    .handles
                    .get_mut(&handles[index as usize])
                    .expect("validated copy stream")
                {
                    Object::Stream { position, .. } | Object::EditableStream { position, .. } => {
                        *position = next
                    }
                    _ => unreachable!(),
                }
            }
        }
        Operation::CloneStream { output } => {
            context.can_allocate()?;
            let source = object(context, handles, request)?.clone();
            match &source {
                Object::EditableStream {
                    attachment: Some(attachment),
                    ..
                }
                | Object::Stream {
                    attachment: Some(attachment),
                    ..
                } => attachment.validate(app, user).await?,
                Object::EditableStream { editor, .. }
                | Object::Stream {
                    editor: Some(editor),
                    ..
                } => {
                    editor.validate(app, user).await?;
                }
                Object::Stream {
                    folder,
                    message,
                    version,
                    ..
                } => {
                    let mut tx = app.pool.begin().await?;
                    messages::check(&mut tx, user.id, *folder, *message, *version).await?;
                    tx.commit().await?;
                }
                _ => return Err(Failure(0x80040102).into()),
            }
            handles[*output as usize] = context.allocate(source)?;
        }
        Operation::OpenStream { output, tag, mode } => {
            ensure!(*mode <= 2, Failure(0x80030057));
            context.can_allocate()?;
            let selected = object(context, handles, request)?.clone();
            if let Object::EditableAttachment { attachment, .. } = &selected {
                let root = attachment.lease.root.clone();
                let props = attachment.properties(app, user).await?;
                if *tag == 0x37010102 {
                    ensure!(
                        !matches!(
                            props.value(0x37050003, true),
                            Some((_, properties::Value::Int(5)))
                        ),
                        Failure(0x80040102)
                    );
                    let editable = if *mode != 0 {
                        Some(attachment.open_stream(app, user, *mode).await?)
                    } else {
                        attachment.active_stream()?
                    };
                    if let Some(data) = editable {
                        out.u32(data.length()? as u32)?;
                        handles[*output as usize] = context.allocate(Object::EditableStream {
                            logon: request.logon,
                            editor: root,
                            data,
                            position: 0,
                            writable: *mode != 0,
                            attachment: Some(attachment.clone()),
                        })?;
                        return Ok(());
                    }
                } else {
                    ensure!(*mode == 0, Failure(0x80040102));
                    ensure!(props.value(*tag, true).is_some(), CoreError::NotFound);
                }
                let data = if *tag == 0x37010102 {
                    attachment.buffer(app, user).await?
                } else {
                    streams::projected(app, user, props, *tag, root.codepage, root.clone()).await?
                };
                out.u32(data.length as u32)?;
                handles[*output as usize] = context.allocate(Object::Stream {
                    logon: request.logon,
                    folder: root.folder,
                    message: root.mid,
                    version: None,
                    data,
                    position: 0,
                    editor: Some(root),
                    attachment: Some(attachment.clone()),
                })?;
                return Ok(());
            }
            if *mode != 0 {
                ensure!(
                    matches!(
                        (tag >> 16, *tag as u16),
                        (0x0037 | 0x1000, 0x1e | 0x1f) | (0x1013, 0x102)
                    ),
                    Failure(0x80040102)
                );
                let editor = match &selected {
                    Object::Draft { editor, .. }
                    | Object::Message {
                        editor: Some(editor),
                        writable: true,
                        ..
                    } => editor.clone(),
                    Object::Message {
                        folder,
                        id,
                        blob,
                        codepage,
                        writable: true,
                        version,
                        ..
                    } => editors::Editor::new(
                        app,
                        user,
                        *folder,
                        *codepage,
                        *id,
                        Some(editors::Saved {
                            mid: *id,
                            blob: *blob,
                            version: *version,
                        }),
                    )?,
                    Object::Message {
                        writable: false, ..
                    } => return Err(Failure(0x80030005).into()),
                    _ => return Err(Failure(0x80040102).into()),
                };
                ensure!(editor.writable()?, Failure(0x80030005));
                editor.validate(app, user).await?;
                let active = editor.active_stream(*tag)?;
                let data = if *mode == 1 && active.as_ref().is_some_and(|data| data.tag == *tag) {
                    active.expect("matching editable stream")
                } else {
                    let mut props = editor.properties(app, user).await?;
                    let html_codepage = match props.value(0x3fde0003, true) {
                        Some((_, properties::Value::Int(cpid))) => *cpid,
                        _ => 65001,
                    };
                    let buffer = if *mode == 2 {
                        props = Properties::default();
                        props.put(
                            (tag >> 16) as u16,
                            if *tag as u16 == 0x102 {
                                properties::Value::Binary(Vec::new())
                            } else {
                                properties::Value::Text(String::new())
                            },
                        );
                        streams::projected(app, user, props, *tag, editor.codepage, editor.clone())
                            .await?
                    } else {
                        editor_buffer(app, user, &editor, props, *tag).await?
                    };
                    let maximum = app
                        .config
                        .max_message_bytes
                        .saturating_mul(if *tag as u16 == 0x1f { 2 } else { 1 });
                    streams::Editable::from_buffer(
                        buffer,
                        *tag,
                        editor.codepage,
                        html_codepage,
                        maximum,
                        *mode == 2,
                    )?
                };
                editor.attach_stream(data.clone())?;
                let parent = handles[request.index as usize];
                if let Some(Object::Message {
                    editor: pending, ..
                }) = context.handles.get_mut(&parent)
                {
                    *pending = Some(editor.clone());
                }
                out.u32(u32::try_from(data.length()?).map_err(|_| CoreError::Quota)?)?;
                handles[*output as usize] = context.allocate(Object::EditableStream {
                    logon: request.logon,
                    editor,
                    data,
                    position: 0,
                    writable: true,
                    attachment: None,
                })?;
                return Ok(());
            }
            let editing = match &selected {
                Object::Draft { editor, .. }
                | Object::Message {
                    editor: Some(editor),
                    ..
                } => Some(editor.clone()),
                _ => None,
            };
            let (folder, id, version, data) = if let Some(editor) = &editing {
                if let Some(data) = editor.active_stream(*tag)?.filter(|data| data.tag == *tag) {
                    out.u32(u32::try_from(data.length()?).map_err(|_| CoreError::Quota)?)?;
                    handles[*output as usize] = context.allocate(Object::EditableStream {
                        logon: request.logon,
                        editor: editor.clone(),
                        data,
                        position: 0,
                        writable: false,
                        attachment: None,
                    })?;
                    return Ok(());
                }
                let props = editor.properties(app, user).await?;
                let data = editor_buffer(app, user, editor, props, *tag).await?;
                (editor.folder, editor.mid, None, data)
            } else {
                match selected {
                    Object::Message {
                        folder,
                        id,
                        codepage,
                        ..
                    } => (
                        folder,
                        id,
                        None,
                        streams::open(app, user, folder, id, *tag, codepage).await?,
                    ),
                    Object::Attachment {
                        source,
                        number,
                        codepage,
                        writable,
                        ..
                    } => (
                        source.folder,
                        source.mid,
                        Some(source.blob),
                        streams::attachment(app, user, source, number, *tag, codepage, writable)
                            .await?,
                    ),
                    Object::Embedded {
                        source,
                        mid,
                        codepage,
                        writable,
                        ..
                    } => (
                        source.folder,
                        source.mid,
                        Some(source.blob),
                        streams::embedded(app, user, source, mid, *tag, codepage, writable).await?,
                    ),
                    _ => return Err(Failure(0x80040102).into()),
                }
            };
            out.u32(u32::try_from(data.length).map_err(|_| CoreError::Quota)?)?;
            handles[*output as usize] = context.allocate(Object::Stream {
                logon: request.logon,
                folder,
                message: id,
                version,
                data,
                position: 0,
                editor: editing,
                attachment: None,
            })?;
        }
        Operation::ReadStream { .. }
        | Operation::SeekStream { .. }
        | Operation::StreamSize
        | Operation::WriteStream { .. }
        | Operation::SetStreamSize { .. }
        | Operation::CommitStream => {
            if let Object::EditableStream {
                editor,
                data,
                position,
                writable,
                attachment,
                ..
            } = object(context, handles, request)?.clone()
            {
                if let Some(attachment) = &attachment {
                    attachment.validate(app, user).await?;
                } else {
                    editor.validate(app, user).await?;
                }
                let mut next = position;
                match &request.op {
                    Operation::ReadStream { count } => {
                        ensure!(*count <= 0x80000000, Failure(0x80070057));
                        let count = (*count as usize)
                            .min(out.remaining().saturating_sub(2))
                            .min(properties::ROW_LIMIT);
                        let bytes = data.read(app, position, count, editor.clone()).await?;
                        out.u16(bytes.len() as u16)?;
                        out.raw(&bytes)?;
                        next = position + bytes.len() as u64;
                    }
                    Operation::StreamSize => out.u32(data.length()? as u32)?,
                    Operation::SeekStream { origin, offset } => {
                        let base = match origin {
                            0 => 0,
                            1 => position,
                            2 => data.length()?,
                            _ => return Err(Failure(0x80030057).into()),
                        };
                        let wanted = i128::from(base) + i128::from(*offset);
                        ensure!((0..=0x80000000).contains(&wanted), Failure(0x80030019));
                        next = wanted as u64;
                        if next > data.length()? && writable {
                            check_stream_owner(&editor, &attachment, &data)?;
                            data.resize(app, next, editor.clone()).await?;
                        }
                        out.u64(next)?;
                    }
                    Operation::WriteStream { bytes, extended } => {
                        ensure!(writable, Failure(0x80030005));
                        check_stream_owner(&editor, &attachment, &data)?;
                        data.write(app, position, bytes.clone(), editor.clone())
                            .await?;
                        next = position + bytes.len() as u64;
                        if *extended {
                            out.u32(bytes.len() as u32)?;
                        } else {
                            out.u16(bytes.len() as u16)?;
                        }
                    }
                    Operation::SetStreamSize { length } => {
                        ensure!(writable, Failure(0x80030005));
                        check_stream_owner(&editor, &attachment, &data)?;
                        data.resize(app, *length, editor.clone()).await?;
                    }
                    Operation::CommitStream => {
                        ensure!(writable, Failure(0x80030005));
                        check_stream_owner(&editor, &attachment, &data)?;
                    }
                    _ => unreachable!(),
                }
                let Object::EditableStream { position, .. } = context
                    .handles
                    .get_mut(&handles[request.index as usize])
                    .expect("existing stream")
                else {
                    unreachable!()
                };
                *position = next;
                return Ok(());
            }
            let Object::Stream {
                folder,
                message,
                data,
                position,
                version,
                editor,
                attachment,
                ..
            } = object(context, handles, request)?.clone()
            else {
                return Err(Failure(0x80040102).into());
            };
            if let Some(attachment) = attachment {
                attachment.validate(app, user).await?;
            } else if let Some(editor) = editor {
                editor.validate(app, user).await?;
            } else {
                let mut tx = app.pool.begin().await?;
                messages::check(&mut tx, user.id, folder, message, version).await?;
                tx.commit().await?;
            }
            let next = match &request.op {
                Operation::ReadStream { count } => {
                    ensure!(*count <= 0x80000000, Failure(0x80070057));
                    let bytes = data
                        .read(
                            app,
                            position,
                            (*count as usize).min(out.remaining().saturating_sub(2)),
                        )
                        .await?;
                    out.u16(bytes.len() as u16)?;
                    out.raw(&bytes)?;
                    position
                        .checked_add(bytes.len() as u64)
                        .ok_or(Failure(0x80070057))?
                }
                Operation::SeekStream { origin, offset } => {
                    let base = match origin {
                        0 => 0,
                        1 => position,
                        2 => data.length,
                        _ => return Err(Failure(0x80030057).into()),
                    };
                    let desired = i128::from(base) + i128::from(*offset);
                    ensure!((0..=0x80000000).contains(&desired), Failure(0x80030019));
                    let next = desired as u64;
                    out.u64(next)?;
                    next
                }
                Operation::StreamSize => {
                    out.u32(data.length as u32)?;
                    position
                }
                Operation::WriteStream { .. }
                | Operation::SetStreamSize { .. }
                | Operation::CommitStream => return Err(Failure(0x80030005).into()),
                _ => unreachable!(),
            };
            let Some(Object::Stream { position, .. }) =
                context.handles.get_mut(&handles[request.index as usize])
            else {
                unreachable!();
            };
            *position = next;
        }
        Operation::CreateAttachment { output } => {
            context.can_allocate()?;
            let root = message_editor(app, user, context, handles, request, true)?;
            let attachment = attachment_state::Attachment::create(&root, app, user).await?;
            out.u32(attachment.number)?;
            keep_editor(context, handles[request.index as usize], &root);
            handles[*output as usize] = context.allocate(Object::EditableAttachment {
                logon: request.logon,
                attachment,
            })?;
        }
        Operation::DeleteAttachment { number } => {
            let root = message_editor(app, user, context, handles, request, true)?;
            attachment_state::Set::remove(&root, app, user, *number).await?;
            keep_editor(context, handles[request.index as usize], &root);
        }
        Operation::SaveAttachment { response, flags } => {
            let Object::EditableAttachment { attachment, .. } =
                object(context, handles, request)?.clone()
            else {
                return Err(Failure(0x80040102).into());
            };
            let parent = object_at(context, handles, request.logon, *response)?;
            let root = match parent {
                Object::Draft { editor, .. }
                | Object::Message {
                    editor: Some(editor),
                    ..
                } => editor,
                _ => return Err(Failure(0x4b9).into()),
            };
            ensure!(
                std::sync::Arc::ptr_eq(root, &attachment.lease.root),
                Failure(0x80070057)
            );
            attachment.save(app, user, *flags).await?;
        }
        Operation::AttachmentTable { output, flags } => {
            if matches!(
                object(context, handles, request)?,
                Object::Draft { .. }
                    | Object::Message { writable: true, .. }
                    | Object::Message {
                        editor: Some(_),
                        ..
                    }
            ) {
                let root = message_editor(app, user, context, handles, request, false)?;
                let rows = tables::editing_attachments(app, user, &root, *flags).await?;
                let handle = context.allocate(Object::Table {
                    logon: request.logon,
                    rows,
                    columns: Vec::new(),
                    position: 0,
                    unicode: flags & 0x40 != 0,
                    watch: None,
                })?;
                keep_editor(context, handles[request.index as usize], &root);
                handles[*output as usize] = handle;
                return Ok(());
            }
            let (source, _, writable) = message_source(object(context, handles, request)?)?;
            let rows = tables::attachments(app, user, source, *flags, writable).await?;
            handles[*output as usize] = context.allocate(Object::Table {
                logon: request.logon,
                rows,
                columns: Vec::new(),
                position: 0,
                unicode: flags & 0x40 != 0,
                watch: None,
            })?;
        }
        Operation::OpenAttachment {
            output,
            flags,
            number,
        } => {
            let selected = object(context, handles, request)?.clone();
            if matches!(
                selected,
                Object::Draft { .. }
                    | Object::Message { writable: true, .. }
                    | Object::Message {
                        editor: Some(_),
                        ..
                    }
            ) {
                context.can_allocate()?;
                ensure!(matches!(flags, 0 | 1 | 3), Failure(0x80070057));
                let root = message_editor(app, user, context, handles, request, false)?;
                ensure!(*flags != 1 || root.writable()?, CoreError::Forbidden);
                let write = flags & 1 != 0 && root.writable()?;
                let attachment =
                    attachment_state::Attachment::open(&root, app, user, *number, write).await?;
                keep_editor(context, handles[request.index as usize], &root);
                handles[*output as usize] = context.allocate(Object::EditableAttachment {
                    logon: request.logon,
                    attachment,
                })?;
                return Ok(());
            }
            let (source, codepage, writable) = message_source(&selected)?;
            ensure!(matches!(flags, 0 | 1 | 3), Failure(0x80070057));
            ensure!(*flags != 1 || writable, Failure(0x80070005));
            let writable = writable && flags & 1 != 0;
            // Validate both the current MIME version and attachment number
            // before allocating a persistent object handle.
            attachments::properties(app, user, source, *number, writable).await?;
            handles[*output as usize] = context.allocate(Object::Attachment {
                logon: request.logon,
                source,
                number: *number,
                codepage,
                writable,
            })?;
        }
        Operation::ValidAttachments => {
            if matches!(
                object(context, handles, request)?,
                Object::Draft { .. }
                    | Object::Message { writable: true, .. }
                    | Object::Message {
                        editor: Some(_),
                        ..
                    }
            ) {
                let root = message_editor(app, user, context, handles, request, false)?;
                let ids = attachment_state::Set::numbers(&root, app, user).await?;
                ensure!(out.remaining() >= 2 + ids.len() * 4, Failure(0x47d));
                out.u16(ids.len() as u16)?;
                for id in ids {
                    out.u32(id)?;
                }
                keep_editor(context, handles[request.index as usize], &root);
                return Ok(());
            }
            if matches!(object(context, handles, request)?, Object::Draft { .. }) {
                out.u16(0)?;
                return Ok(());
            }
            let (source, _, _) = message_source(object(context, handles, request)?)?;
            let ids = attachments::list(app, user, source).await?;
            ensure!(out.remaining() >= 2 + ids.len() * 4, Failure(0x47d));
            out.u16(ids.len() as u16)?;
            for id in ids {
                out.u32(id)?;
            }
        }
        Operation::OpenEmbedded {
            output,
            codepage,
            mode,
        } => {
            let (source, number, writable) = match object(context, handles, request)?.clone() {
                Object::Attachment {
                    source,
                    number,
                    writable,
                    ..
                } => (source, number, writable),
                Object::EditableAttachment { attachment, .. } => {
                    attachment.validate(app, user).await?;
                    let (source, ordinal) =
                        attachment_state::Set::source(&attachment.lease.root, attachment.number)?;
                    (source, ordinal, attachment.writable()?)
                }
                _ => return Err(Failure(0x4b9).into()),
            };
            ensure!(*mode <= 2, Failure(0x80070057));
            ensure!(*mode == 0 || writable, Failure(0x80070005));
            ensure!(*mode != 2, Failure(0x80040102)); // creation is a separate mutation path
            let codepage = if *codepage == 0x0fff {
                context.codepage
            } else {
                u32::from(*codepage)
            };
            ensure!(matches!(codepage, 1252 | 65001), Failure(0x3ef));
            let (source, item) = embedded::open(app, user, source, number).await?;
            let mid = item.mid()?;
            out.byte(0)?;
            out.u64(mid)?;
            item.opening(codepage, out)?;
            handles[*output as usize] = context.allocate(Object::Embedded {
                logon: request.logon,
                source,
                mid,
                codepage,
                writable: *mode == 1,
            })?;
        }
        Operation::Columns { flags, tags } => {
            ensure!(*flags & !1 == 0, Failure(0x80070057));
            ensure!(
                matches!(object(context, handles, request)?, Object::Table { .. }),
                Failure(0x80040102)
            );
            let Some(Object::Table { columns, .. }) =
                context.handles.get_mut(&handles[request.index as usize])
            else {
                unreachable!()
            };
            *columns = tags.clone();
            out.byte(0)?;
        }
        Operation::Rows {
            flags,
            forward,
            count,
        } => {
            let Object::Table {
                rows,
                columns,
                position,
                unicode,
                ..
            } = object(context, handles, request)?.clone()
            else {
                return Err(Failure(0x80040102).into());
            };
            ensure!(!columns.is_empty(), Failure(0x4b9));
            ensure!(
                *count == 0 || out.remaining() >= 3 + Properties::minimum(&columns),
                Failure(0x47d)
            );
            let next = tables::query(
                app,
                user,
                &rows,
                &columns,
                position,
                unicode,
                context.codepage,
                *flags,
                *forward,
                *count,
                out,
            )
            .await?;
            let Some(Object::Table { position, .. }) =
                context.handles.get_mut(&handles[request.index as usize])
            else {
                unreachable!()
            };
            *position = next;
        }
        Operation::TableStatus => {
            ensure!(
                matches!(object(context, handles, request)?, Object::Table { .. }),
                Failure(0x80040102)
            );
            out.byte(0)?;
        }
        Operation::ResetTable => {
            object(context, handles, request)?;
            let Some(Object::Table {
                columns,
                position,
                watch,
                ..
            }) = context.handles.get_mut(&handles[request.index as usize])
            else {
                return Err(Failure(0x80040102).into());
            };
            if let Some(subscription) = watch.take() {
                subscription.cancel();
            }
            columns.clear();
            *position = 0;
            context.notifications.changed.notify_waiters();
        }
        Operation::Position => {
            let Object::Table { rows, position, .. } = object(context, handles, request)? else {
                return Err(Failure(0x80040102).into());
            };
            out.u32(*position as u32)?;
            out.u32(rows.rows.len() as u32)?;
        }
        Operation::Seek {
            origin,
            rows: distance,
            want,
        } => {
            object(context, handles, request)?;
            let Some(Object::Table { rows, position, .. }) =
                context.handles.get_mut(&handles[request.index as usize])
            else {
                return Err(Failure(0x80040102).into());
            };
            let base = match origin {
                0 => 0,
                1 => *position,
                2 => rows.rows.len(),
                _ => return Err(Failure(0x80070057).into()),
            };
            let desired = base as i64 + *distance as i64;
            let next = desired.clamp(0, rows.rows.len() as i64) as usize;
            out.byte(u8::from(next as i64 != desired))?;
            out.u32(if *want {
                (next as i64 - base as i64) as i32 as u32
            } else {
                0
            })?;
            *position = next;
        }
        Operation::Fraction {
            numerator,
            denominator,
        } => {
            object(context, handles, request)?;
            ensure!(*denominator != 0, Failure(0x80070057));
            let Some(Object::Table { rows, position, .. }) =
                context.handles.get_mut(&handles[request.index as usize])
            else {
                return Err(Failure(0x80040102).into());
            };
            *position = if numerator >= denominator {
                rows.rows.len()
            } else {
                ((rows.rows.len() as u64) * (*numerator as u64) / (*denominator as u64)) as usize
            };
        }
        Operation::Release => unreachable!("Release is handled without a response"),
    }
    if view {
        let state = context.notifications.clone();
        let ipm = context.logons[&request.logon][3];
        let handle = handles[request.index as usize];
        if let Some(Object::Table { rows, watch, .. }) = context.handles.get_mut(&handle) {
            if watch.is_none() && tables::notifies(rows) {
                if let Some(scope) = tables::scope(rows, ipm)? {
                    let subscription = std::sync::Arc::new(notifications::Subscription::table(
                        request.logon,
                        handle,
                        scope,
                        rows.head,
                    ));
                    state.insert(&subscription)?;
                    *watch = Some(subscription);
                }
            }
        }
    }
    Ok(())
}
