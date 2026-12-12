//! Private, anonymous property files. Retention has separate byte and file
//! admission globally and per account, independent of HTTP response buffers.
use super::{
    messages,
    properties::{Properties, Value},
    rop::Failure,
};
use crate::{
    core::{App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufWriter, Write},
    os::unix::fs::{FileExt, PermissionsExt},
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

const OWNER_BYTES: usize = 256 * 1024 * 1024;
struct Owner {
    bytes: Arc<Semaphore>,
    files: Arc<Semaphore>,
}
pub(super) struct Budgets {
    bytes: Arc<Semaphore>,
    files: Arc<Semaphore>,
    owners: Mutex<HashMap<Uuid, Weak<Owner>>>,
}
impl Default for Budgets {
    fn default() -> Self {
        Self {
            bytes: Arc::new(Semaphore::new(512 * 1024 * 1024)),
            files: Arc::new(Semaphore::new(256)),
            owners: Mutex::new(HashMap::new()),
        }
    }
}
impl Budgets {
    fn admit(&self, owner: Uuid) -> Result<Admission> {
        let mut owners = self.owners.lock().map_err(|_| CoreError::RateLimited)?;
        owners.retain(|_, entry| entry.strong_count() > 0);
        let id = owner;
        let owner = owners.get(&id).and_then(Weak::upgrade).unwrap_or_else(|| {
            Arc::new(Owner {
                bytes: Arc::new(Semaphore::new(OWNER_BYTES)),
                files: Arc::new(Semaphore::new(32)),
            })
        });
        owners.insert(id, Arc::downgrade(&owner));
        drop(owners);
        let global_file = self
            .files
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let owner_file = owner
            .files
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let global = self
            .bytes
            .clone()
            .try_acquire_many_owned(0)
            .map_err(|_| CoreError::RateLimited)?;
        let own = owner
            .bytes
            .clone()
            .try_acquire_many_owned(0)
            .map_err(|_| CoreError::RateLimited)?;
        Ok(Admission {
            global,
            own,
            global_bytes: self.bytes.clone(),
            owner,
            _global_file: global_file,
            _owner_file: owner_file,
        })
    }
}
struct Admission {
    global: OwnedSemaphorePermit,
    own: OwnedSemaphorePermit,
    global_bytes: Arc<Semaphore>,
    owner: Arc<Owner>,
    _global_file: OwnedSemaphorePermit,
    _owner_file: OwnedSemaphorePermit,
}
impl Admission {
    // All filesystem operations run in the owned blocking task, including
    // creation on a filesystem that could stall before the first write.
    fn file(self, directory: &std::path::Path) -> Result<Staging> {
        // Explicit creation permissions are required: anonymous O_TMPFILE
        // creation can otherwise inherit 0666 masked only by the process umask.
        let file = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o600))
            .tempfile_in(directory)?
            .into_file();
        Ok(Staging {
            file,
            length: 0,
            checked: 0,
            global: self.global,
            own: self.own,
            global_bytes: self.global_bytes,
            owner: self.owner,
            _global_file: self._global_file,
            _owner_file: self._owner_file,
        })
    }
}
#[cfg(test)]
impl Budgets {
    fn writer(&self, owner: Uuid, directory: &std::path::Path) -> Result<Staging> {
        self.admit(owner)?.file(directory)
    }
}

struct Staging {
    file: File,
    length: usize,
    checked: usize,
    global: OwnedSemaphorePermit,
    own: OwnedSemaphorePermit,
    global_bytes: Arc<Semaphore>,
    owner: Arc<Owner>,
    _global_file: OwnedSemaphorePermit,
    _owner_file: OwnedSemaphorePermit,
}
impl Write for Staging {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let next = self
            .length
            .checked_add(bytes.len())
            .ok_or(io::ErrorKind::FileTooLarge)?;
        if next > OWNER_BYTES {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        if self.length == 0 || self.length - self.checked >= 1024 * 1024 {
            let free = rustix::fs::fstatvfs(&self.file).map_err(io::Error::from)?;
            if u128::from(free.f_bavail) * u128::from(free.f_frsize)
                < bytes.len() as u128 + 128 * 1024 * 1024
            {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.checked = self.length;
        }
        // A short OS write can leave already charged, unwritten bytes. Reuse
        // that reservation instead of charging the retry twice.
        let unused = self.global.num_permits() - self.length;
        let count = u32::try_from(bytes.len().saturating_sub(unused))
            .map_err(|_| io::ErrorKind::FileTooLarge)?;
        let global = self
            .global_bytes
            .clone()
            .try_acquire_many_owned(count)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        let own = self
            .owner
            .bytes
            .clone()
            .try_acquire_many_owned(count)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        self.global.merge(global);
        self.own.merge(own);
        let written = self.file.write(bytes)?;
        self.length += written;
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
impl Staging {
    fn finish(mut self) -> Buffer {
        if let Some(extra) = self.global.split(self.global.num_permits() - self.length) {
            drop(extra);
        }
        if let Some(extra) = self.own.split(self.own.num_permits() - self.length) {
            drop(extra);
        }
        Buffer {
            file: self.file,
            length: self.length as u64,
            _global: self.global,
            _own: self.own,
            _owner: self.owner,
            _global_file: self._global_file,
            _owner_file: self._owner_file,
        }
    }
}
pub(super) struct Buffer {
    file: File,
    pub length: u64,
    _global: OwnedSemaphorePermit,
    _own: OwnedSemaphorePermit,
    _owner: Arc<Owner>,
    _global_file: OwnedSemaphorePermit,
    _owner_file: OwnedSemaphorePermit,
}
impl Buffer {
    pub async fn read(self: &Arc<Self>, app: &App, offset: u64, count: usize) -> Result<Vec<u8>> {
        ensure!(count <= super::properties::ROW_LIMIT, CoreError::Quota);
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            let count = data.length.saturating_sub(offset).min(count as u64) as usize;
            let mut bytes = vec![0u8; count];
            let mut read = 0;
            while read < count {
                let part = data
                    .file
                    .read_at(&mut bytes[read..], offset + read as u64)?;
                ensure!(part > 0, "property stream ended before its recorded size");
                read += part;
            }
            Ok(bytes)
        })
        .await?
    }
}
fn stream_error(error: io::Error) -> anyhow::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock => CoreError::RateLimited.into(),
        io::ErrorKind::FileTooLarge => CoreError::Quota.into(),
        _ => error.into(),
    }
}
fn text(out: &mut impl Write, value: &str, kind: u16, codepage: u32) -> io::Result<()> {
    if kind == 0x1f {
        let mut bytes = [0u8; 8192];
        let mut used = 0;
        for unit in value.encode_utf16() {
            bytes[used..used + 2].copy_from_slice(&unit.to_le_bytes());
            used += 2;
            if used == bytes.len() {
                out.write_all(&bytes)?;
                used = 0;
            }
        }
        out.write_all(&bytes[..used])
    } else if codepage == 65001 {
        out.write_all(value.as_bytes())
    } else {
        let mut bytes = [0u8; 8192];
        let mut used = 0;
        for character in value.chars() {
            bytes[used] = super::properties::windows_1252(character);
            used += 1;
            if used == bytes.len() {
                out.write_all(&bytes)?;
                used = 0;
            }
        }
        out.write_all(&bytes[..used])
    }
}
fn render(
    out: &mut impl Write,
    props: &Properties,
    raw: Option<&[u8]>,
    tag: u32,
    codepage: u32,
) -> Result<()> {
    let id = (tag >> 16) as u16;
    let kind = tag as u16;
    if matches!(id, 0x1000 | 0x1013 | 0x007d) && raw.is_some() {
        let parsed = crate::mail::parsed(raw.ok_or(CoreError::NotFound)?)?;
        if id == 0x007d {
            ensure!(matches!(kind, 0x1e | 0x1f), Failure(0x80040102));
            let raw = parsed.root_part().raw_headers();
            let header = std::str::from_utf8(raw)
                .map(std::borrow::Cow::Borrowed)
                .unwrap_or_else(|_| {
                    std::borrow::Cow::Owned(raw.iter().map(|byte| char::from(*byte)).collect())
                });
            text(out, &header, kind, codepage).map_err(stream_error)?;
        } else if id == 0x1013 {
            ensure!(kind == 0x102, Failure(0x80040102));
            ensure!(props.value(tag, true).is_some(), CoreError::NotFound);
            for (index, body) in parsed.html_bodies().enumerate() {
                if index > 0 {
                    out.write_all(b"\r\n").map_err(stream_error)?;
                }
                out.write_all(body.as_bytes()).map_err(stream_error)?;
            }
        } else {
            ensure!(matches!(kind, 0x1e | 0x1f), Failure(0x80040102));
            for (index, body) in parsed.text_bodies().enumerate() {
                if index > 0 {
                    text(out, "\r\n", kind, codepage).map_err(stream_error)?;
                }
                text(out, &body, kind, codepage).map_err(stream_error)?;
            }
        }
        return Ok(());
    }
    let (kind, value) = props.value(tag, true).ok_or(CoreError::NotFound)?;
    match value {
        Value::Text(value) => text(out, value, kind, codepage).map_err(stream_error),
        Value::Binary(value) => out.write_all(value).map_err(stream_error),
        Value::TooLarge(_) => Err(CoreError::Quota.into()),
        _ => Err(Failure(0x80040102).into()),
    }
}
pub(super) async fn projected(
    app: &App,
    user: &User,
    props: Properties,
    tag: u32,
    codepage: u32,
    editor: Arc<super::editors::Editor>,
) -> Result<Arc<Buffer>> {
    ensure!(
        matches!(tag as u16, 0x1e | 0x1f | 0x102),
        Failure(0x80040102)
    );
    let transfer = app
        .transfer_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let cpu = app.cpu_permit()?;
    let admission = app.mapi_sessions.streams.admit(user.id)?;
    let directory = app.config.data_dir.clone();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let _editor = editor;
        let _transfer = transfer;
        let _cpu = cpu;
        let mut out = BufWriter::with_capacity(65536, admission.file(&directory)?);
        render(&mut out, &props, None, tag, codepage)?;
        out.flush().map_err(stream_error)?;
        let staging = out
            .into_inner()
            .map_err(|error| stream_error(error.into_error()))?;
        Ok(Arc::new(staging.finish()))
    })
    .await?
}
pub(super) async fn open(
    app: &App,
    user: &User,
    folder: u64,
    mid: u64,
    tag: u32,
    codepage: u32,
) -> Result<Arc<Buffer>> {
    ensure!(
        matches!(tag as u16, 0x1e | 0x1f | 0x102),
        Failure(0x80040102)
    );
    app.mapi_sessions.collect()?;
    let mut tx = app.pool.begin().await?;
    let mut item = messages::open(&mut tx, user.id, folder, mid).await?;
    let mut props = item.properties(user.id)?;
    let needs_raw = matches!(tag >> 16, 0x1000 | 0x1013 | 0x007d);
    if matches!(tag >> 16, 0x1000 | 0x007d) {
        ensure!(matches!(tag as u16, 0x1e | 0x1f), Failure(0x80040102));
    }
    if tag >> 16 == 0x1013 {
        ensure!(tag as u16 == 0x102, Failure(0x80040102));
    }
    ensure!(props.value(tag, true).is_some(), CoreError::NotFound);
    let transfer = app
        .transfer_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| CoreError::RateLimited)?;
    let cpu = app.cpu_permit()?;
    let admission = app.mapi_sessions.streams.admit(user.id)?;
    let directory = app.config.data_dir.clone();
    if !needs_raw
        && props
            .value(tag, true)
            .is_some_and(|(_, value)| matches!(value, Value::TooLarge(_)))
    {
        item.expand(&mut tx, user.id).await?;
        props = item.properties(user.id)?;
    }
    tx.commit().await?;
    let raw = if needs_raw {
        Some(messages::raw(app, user.id, item.id, mid, item.blob_id).await?)
    } else {
        None
    };
    tokio::task::spawn_blocking(move || -> Result<_> {
        let _transfer = transfer;
        let _cpu = cpu;
        let staging = admission.file(&directory)?;
        let mut out = BufWriter::with_capacity(65536, staging);
        render(&mut out, &props, raw.as_deref(), tag, codepage)?;
        out.flush().map_err(stream_error)?;
        let staging = out
            .into_inner()
            .map_err(|error| stream_error(error.into_error()))?;
        Ok(Arc::new(staging.finish()))
    })
    .await?
}
pub(super) async fn attachment(
    app: &App,
    user: &User,
    source: super::attachments::Source,
    number: u32,
    tag: u32,
    codepage: u32,
    writable: bool,
) -> Result<Arc<Buffer>> {
    ensure!(
        matches!(tag as u16, 0x1e | 0x1f | 0x102),
        Failure(0x80040102)
    );
    app.mapi_sessions.collect()?;
    let admission = app.mapi_sessions.streams.admit(user.id)?;
    let directory = app.config.data_dir.clone();
    super::attachments::load(app, user, source)
        .await?
        .run(move |raw, _| {
            let parsed = crate::mail::parsed(raw)?;
            let part =
                super::attachments::part(super::attachments::message(&parsed, source)?, number)?;
            let props = super::attachments::project(source, number, part, writable)?;
            ensure!(props.value(tag, true).is_some(), CoreError::NotFound);
            let mut out = BufWriter::with_capacity(65536, admission.file(&directory)?);
            if tag == 0x37010102 {
                out.write_all(&part.decoded()).map_err(stream_error)?;
            } else {
                render(&mut out, &props, None, tag, codepage)?;
            }
            out.flush().map_err(stream_error)?;
            let staging = out
                .into_inner()
                .map_err(|error| stream_error(error.into_error()))?;
            Ok(Arc::new(staging.finish()))
        })
        .await
}
pub(super) async fn embedded(
    app: &App,
    user: &User,
    source: super::attachments::Source,
    mid: u64,
    tag: u32,
    codepage: u32,
    writable: bool,
) -> Result<Arc<Buffer>> {
    ensure!(
        matches!(tag as u16, 0x1e | 0x1f | 0x102),
        Failure(0x80040102)
    );
    app.mapi_sessions.collect()?;
    let admission = app.mapi_sessions.streams.admit(user.id)?;
    let directory = app.config.data_dir.clone();
    let owner = user.id;
    super::attachments::load(app, user, source)
        .await?
        .run(move |raw, root| {
            let parsed = crate::mail::parsed(raw)?;
            let message = super::attachments::message(&parsed, source)?;
            let item = root.embedded(message, super::identifiers::counter(mid)?);
            let props = item.embedded_properties(owner, writable)?;
            ensure!(props.value(tag, true).is_some(), CoreError::NotFound);
            let mut out = BufWriter::with_capacity(65536, admission.file(&directory)?);
            render(&mut out, &props, Some(message.raw()), tag, codepage)?;
            out.flush().map_err(stream_error)?;
            let staging = out
                .into_inner()
                .map_err(|error| stream_error(error.into_error()))?;
            Ok(Arc::new(staging.finish()))
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    #[test]
    fn files_are_anonymous_and_limits_follow_account_and_shared_file_lifetimes() {
        let directory = tempfile::tempdir().unwrap();
        let budgets = Budgets::default();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        let mut files = (0..32)
            .map(|_| budgets.writer(a, directory.path()).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(files[0].file.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(files[0].file.metadata().unwrap().nlink(), 0);
        assert!(budgets.writer(a, directory.path()).is_err());
        let other = budgets.writer(b, directory.path()).unwrap();
        files.pop();
        let restored = budgets.writer(a, directory.path()).unwrap();
        drop((files, other, restored));
        assert_eq!(budgets.files.available_permits(), 256);
        let ids = (0..8).map(|_| Uuid::new_v4()).collect::<Vec<_>>();
        let mut all = Vec::new();
        for id in ids {
            for _ in 0..32 {
                all.push(budgets.writer(id, directory.path()).unwrap());
            }
        }
        assert!(budgets.writer(Uuid::new_v4(), directory.path()).is_err());
        drop(all);
        assert_eq!(budgets.files.available_permits(), 256);
        // Use small byte capacities to exercise the exact native admission path
        // without allocating hundreds of megabytes to prove a quota boundary.
        let global = Arc::new(Semaphore::new(2048));
        let owner = Arc::new(Owner {
            bytes: Arc::new(Semaphore::new(1024)),
            files: Arc::new(Semaphore::new(32)),
        });
        let budgets = Budgets {
            bytes: global.clone(),
            files: Arc::new(Semaphore::new(256)),
            owners: Mutex::new(HashMap::from([(a, Arc::downgrade(&owner))])),
        };
        let mut staging = budgets.writer(a, directory.path()).unwrap();
        assert_eq!(
            staging.write(&[0u8; 1536]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            global.available_permits(),
            2048,
            "failed owner admission consumed global bytes"
        );
        assert_eq!(staging.file.metadata().unwrap().len(), 0);
        staging.write_all(&[0u8; 512]).unwrap();
        let data = Arc::new(staging.finish());
        let held = data.clone();
        drop(data);
        assert_eq!(global.available_permits(), 1536);
        assert_eq!(owner.bytes.available_permits(), 512);
        let mut second = budgets.writer(a, directory.path()).unwrap();
        assert_eq!(
            second.write(&[0u8; 513]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(second);
        drop(held);
        assert_eq!(global.available_permits(), 2048);
        assert_eq!(owner.bytes.available_permits(), 1024);
        assert_eq!(owner.files.available_permits(), 32);
        assert_eq!(
            std::fs::read_dir(directory.path()).unwrap().count(),
            0,
            "anonymous files left visible entries"
        );
    }
}
