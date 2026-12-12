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
    io::{self, BufWriter, Read, Write},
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
    pub(super) fn admit(&self, owner: Uuid) -> Result<Admission> {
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
pub(super) struct Admission {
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
    pub(super) fn file(self, directory: &std::path::Path) -> Result<Staging> {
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

pub(super) struct Staging {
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
    pub(super) fn finish(mut self) -> Buffer {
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
            global_bytes: self.global_bytes,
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
    global_bytes: Arc<Semaphore>,
}
struct BufferReader<'a> {
    data: &'a Buffer,
    position: u64,
}
impl Read for BufferReader<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self
            .data
            .length
            .saturating_sub(self.position)
            .min(bytes.len() as u64) as usize;
        let count = self.data.file.read_at(&mut bytes[..count], self.position)?;
        self.position += count as u64;
        Ok(count)
    }
}

pub(super) enum Data {
    Read(Arc<Buffer>),
    Write(Arc<Editable>),
}

fn copy_locked(
    source: &File,
    source_length: u64,
    target: &Editable,
    state: &mut Staging,
    source_offset: u64,
    target_offset: u64,
    requested: u64,
    shared: bool,
) -> Result<u64> {
    let count = source_length.saturating_sub(source_offset).min(requested);
    if count == 0 {
        return Ok(0);
    }
    let end = target_offset
        .checked_add(count)
        .ok_or(Failure(0x80040305))?;
    ensure!(end <= target.maximum as u64, Failure(0x80040305));
    if end > state.length as u64 {
        target.resize_locked(state, end as usize)?;
    }
    target.mark_changed();
    target
        .failed
        .store(true, std::sync::atomic::Ordering::Release);
    let mut buffer = vec![0; super::properties::ROW_LIMIT];
    let backward = shared && target_offset > source_offset && target_offset < source_offset + count;
    let mut remaining = count;
    while remaining > 0 {
        let length = remaining.min(buffer.len() as u64) as usize;
        let offset = if backward {
            remaining - length as u64
        } else {
            count - remaining
        };
        source.read_exact_at(&mut buffer[..length], source_offset + offset)?;
        state
            .file
            .write_all_at(&buffer[..length], target_offset + offset)?;
        remaining -= length as u64;
    }
    target
        .failed
        .store(false, std::sync::atomic::Ordering::Release);
    Ok(count)
}

/// Copy with one bounded I/O buffer. Shared-file overlap follows memmove
/// semantics so a forward write cannot overwrite unread source bytes.
pub(super) async fn copy(
    app: &App,
    source: Data,
    target: Arc<Editable>,
    source_offset: u64,
    target_offset: u64,
    requested: u64,
    source_editor: Option<Arc<super::editors::Editor>>,
    target_editor: Arc<super::editors::Editor>,
) -> Result<u64> {
    let cpu = app.cpu_permit()?;
    tokio::task::spawn_blocking(move || {
        let _cpu = cpu;
        let _source_editor = source_editor;
        let _target_editor = target_editor;
        match source {
            Data::Read(source) => {
                let mut state = target.state.lock().map_err(|_| CoreError::RateLimited)?;
                copy_locked(
                    &source.file,
                    source.length,
                    &target,
                    &mut state,
                    source_offset,
                    target_offset,
                    requested,
                    false,
                )
            }
            Data::Write(source) if Arc::ptr_eq(&source, &target) => {
                let mut state = target.state.lock().map_err(|_| CoreError::RateLimited)?;
                let file = state.file.try_clone()?;
                let length = state.length as u64;
                copy_locked(
                    &file,
                    length,
                    &target,
                    &mut state,
                    source_offset,
                    target_offset,
                    requested,
                    true,
                )
            }
            Data::Write(source) => {
                let source = source.state.lock().map_err(|_| CoreError::RateLimited)?;
                let mut state = target.state.lock().map_err(|_| CoreError::RateLimited)?;
                copy_locked(
                    &source.file,
                    source.length as u64,
                    &target,
                    &mut state,
                    source_offset,
                    target_offset,
                    requested,
                    false,
                )
            }
        }
    })
    .await?
}

fn snapshot_file(
    data: &Editable,
    admission: Admission,
    directory: &std::path::Path,
    maximum: usize,
) -> Result<Buffer> {
    let state = data.state.lock().map_err(|_| CoreError::RateLimited)?;
    ensure!(
        !data.failed.load(std::sync::atomic::Ordering::Acquire),
        Failure(0x8004011b)
    );
    snapshot_range(&state.file, state.length, admission, directory, maximum)
}
fn snapshot_range(
    source: &File,
    length: usize,
    admission: Admission,
    directory: &std::path::Path,
    maximum: usize,
) -> Result<Buffer> {
    ensure!(length <= maximum, Failure(0x80040305));
    let mut output = admission.file(directory)?;
    let mut buffer = vec![0; super::properties::ROW_LIMIT];
    let mut offset = 0;
    while offset < length {
        let count = buffer.len().min(length - offset);
        source.read_exact_at(&mut buffer[..count], offset as u64)?;
        output.write_all(&buffer[..count]).map_err(stream_error)?;
        offset += count;
    }
    Ok(output.finish())
}

/// Mutable property buffers share the existing disk and file admissions. Every
/// operation owns the buffer through its blocking I/O, including cancellation.
pub(super) struct Editable {
    state: Mutex<Staging>,
    pub tag: u32,
    pub codepage: u32,
    html_codepage: std::sync::atomic::AtomicU32,
    changed: std::sync::atomic::AtomicBool,
    failed: std::sync::atomic::AtomicBool,
    maximum: usize,
}
impl Editable {
    /// Attachment-save snapshots own a separate anonymous file. Later writes
    /// to the open stream cannot change a version staged on the parent message.
    pub async fn snapshot(
        self: &Arc<Self>,
        app: &App,
        user: &User,
        maximum: usize,
        hold: crate::jmap::interop::Hold,
    ) -> Result<Arc<Buffer>> {
        let maximum = maximum.min(app.config.max_message_bytes);
        let cpu = app.cpu_permit()?;
        let transfer = app
            .transfer_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let admission = app.mapi_sessions.streams.admit(user.id)?;
        let directory = app.config.data_dir.clone();
        let data = self.clone();
        tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let _transfer = transfer;
            let _hold = hold;
            snapshot_file(&data, admission, &directory, maximum).map(Arc::new)
        })
        .await?
    }
    pub fn from_buffer(
        data: Arc<Buffer>,
        tag: u32,
        codepage: u32,
        html_codepage: u32,
        maximum: usize,
        changed: bool,
    ) -> Result<Arc<Self>> {
        let data = Arc::try_unwrap(data).map_err(|_| CoreError::RateLimited)?;
        ensure!(data.length <= maximum as u64, Failure(0x80040305));
        Ok(Arc::new(Self {
            state: Mutex::new(Staging {
                file: data.file,
                length: data.length as usize,
                checked: 0,
                global: data._global,
                own: data._own,
                global_bytes: data.global_bytes,
                owner: data._owner,
                _global_file: data._global_file,
                _owner_file: data._owner_file,
            }),
            tag,
            codepage,
            html_codepage: std::sync::atomic::AtomicU32::new(html_codepage),
            changed: std::sync::atomic::AtomicBool::new(changed),
            failed: std::sync::atomic::AtomicBool::new(false),
            maximum,
        }))
    }
    pub fn changed(&self) -> bool {
        self.changed.load(std::sync::atomic::Ordering::Acquire)
    }
    pub fn mark_changed(&self) {
        self.changed
            .store(true, std::sync::atomic::Ordering::Release);
    }
    pub fn clean(&self) {
        self.changed
            .store(false, std::sync::atomic::Ordering::Release);
    }
    pub fn html_codepage(&self) -> u32 {
        self.html_codepage
            .load(std::sync::atomic::Ordering::Acquire)
    }
    pub fn set_html_codepage(&self, codepage: u32) {
        self.html_codepage
            .store(codepage, std::sync::atomic::Ordering::Release);
    }
    pub fn length(&self) -> Result<u64> {
        Ok(self
            .state
            .lock()
            .map_err(|_| CoreError::RateLimited)?
            .length as u64)
    }
    fn resize_locked(&self, state: &mut Staging, length: usize) -> Result<()> {
        ensure!(length <= self.maximum, Failure(0x80040305));
        let old = state.length;
        if length > old {
            let free = rustix::fs::fstatvfs(&state.file)?;
            ensure!(
                u128::from(free.f_bavail) * u128::from(free.f_frsize)
                    >= (length - old) as u128 + 128 * 1024 * 1024,
                CoreError::RateLimited
            );
            let count =
                u32::try_from(length - state.global.num_permits()).map_err(|_| CoreError::Quota)?;
            let global = state
                .global_bytes
                .clone()
                .try_acquire_many_owned(count)
                .map_err(|_| CoreError::RateLimited)?;
            let own = state
                .owner
                .bytes
                .clone()
                .try_acquire_many_owned(count)
                .map_err(|_| CoreError::Quota)?;
            state.file.set_len(length as u64)?;
            state.global.merge(global);
            state.own.merge(own);
        } else {
            state.file.set_len(length as u64)?;
            let excess = state.global.num_permits() - length;
            drop(state.global.split(excess));
            drop(state.own.split(excess));
        }
        state.length = length;
        Ok(())
    }
    pub async fn resize(
        self: &Arc<Self>,
        app: &App,
        length: u64,
        editor: Arc<super::editors::Editor>,
    ) -> Result<()> {
        let length = usize::try_from(length).map_err(|_| Failure(0x80040305))?;
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _cpu = cpu;
            let _editor = editor;
            let mut state = data.state.lock().map_err(|_| CoreError::RateLimited)?;
            data.resize_locked(&mut state, length)?;
            data.changed
                .store(true, std::sync::atomic::Ordering::Release);
            data.failed
                .store(false, std::sync::atomic::Ordering::Release);
            Ok(())
        })
        .await?
    }
    pub async fn write(
        self: &Arc<Self>,
        app: &App,
        offset: u64,
        bytes: Vec<u8>,
        editor: Arc<super::editors::Editor>,
    ) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or(Failure(0x80040305))?;
        ensure!(end <= self.maximum as u64, Failure(0x80040305));
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let _cpu = cpu;
            let _editor = editor;
            let mut state = data.state.lock().map_err(|_| CoreError::RateLimited)?;
            if end > state.length as u64 {
                data.resize_locked(&mut state, end as usize)?;
            }
            data.changed
                .store(true, std::sync::atomic::Ordering::Release);
            data.failed
                .store(true, std::sync::atomic::Ordering::Release);
            state.file.write_all_at(&bytes, offset)?;
            data.failed
                .store(false, std::sync::atomic::Ordering::Release);
            Ok(())
        })
        .await?
    }
    pub async fn read(
        self: &Arc<Self>,
        app: &App,
        offset: u64,
        count: usize,
        editor: Arc<super::editors::Editor>,
    ) -> Result<Vec<u8>> {
        ensure!(count <= super::properties::ROW_LIMIT, CoreError::Quota);
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            let _editor = editor;
            let state = data.state.lock().map_err(|_| CoreError::RateLimited)?;
            let count = (state.length as u64)
                .saturating_sub(offset)
                .min(count as u64) as usize;
            let mut bytes = vec![0; count];
            state.file.read_exact_at(&mut bytes, offset)?;
            Ok(bytes)
        })
        .await?
    }
    fn decode(&self, mut bytes: Vec<u8>) -> Value {
        let kind = self.tag as u16;
        if self.failed.load(std::sync::atomic::Ordering::Acquire) {
            return Value::Error(if kind == 0x102 { kind } else { 0x1f }, 0x8004011b);
        }
        if kind == 0x102 {
            return Value::Binary(bytes);
        }
        let text = if kind == 0x1f {
            if bytes.len() % 2 != 0 {
                return Value::Error(0x1f, 0x8004011b);
            }
            if bytes.ends_with(&[0, 0]) {
                bytes.truncate(bytes.len() - 2);
            }
            let maximum = self.maximum / 2;
            let mut text = String::with_capacity(bytes.len().min(maximum));
            for character in char::decode_utf16(
                bytes
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]])),
            ) {
                let Ok(character) = character else {
                    return Value::Error(0x1f, 0x8004011b);
                };
                if text.len().saturating_add(character.len_utf8()) > maximum {
                    return Value::Error(0x1f, 0x80040305);
                }
                text.push(character);
            }
            Some(text)
        } else {
            if bytes.last() == Some(&0) {
                bytes.pop();
            }
            match super::properties::string8_limited(&bytes, self.codepage, self.maximum) {
                Ok(text) => Some(text),
                Err(error) if crate::core::is_quota(&error) => {
                    return Value::Error(0x1f, 0x80040305);
                }
                Err(_) => None,
            }
        };
        match text {
            Some(text) if !text.contains('\0') => Value::Text(text),
            _ => Value::Error(0x1f, 0x8004011b),
        }
    }
    pub async fn value(
        self: &Arc<Self>,
        app: &App,
        maximum: usize,
        editor: Arc<super::editors::Editor>,
        hold: Option<crate::jmap::interop::Hold>,
    ) -> Result<Value> {
        if self.length()? > maximum as u64 {
            return Ok(Value::TooLarge(if self.tag as u16 == 0x102 {
                0x102
            } else {
                0x1f
            }));
        }
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            let _editor = editor;
            let _hold = hold;
            let state = data.state.lock().map_err(|_| CoreError::RateLimited)?;
            let mut bytes = vec![0; state.length];
            state.file.read_exact_at(&mut bytes, 0)?;
            Ok(data.decode(bytes))
        })
        .await?
    }
    pub async fn converted(
        self: &Arc<Self>,
        app: &App,
        user: &User,
        tag: u32,
        codepage: u32,
        editor: Arc<super::editors::Editor>,
    ) -> Result<Arc<Buffer>> {
        let html_to_plain = self.tag >> 16 == 0x1013 && tag >> 16 == 0x1000;
        ensure!(
            (tag >> 16 == self.tag >> 16 || html_to_plain) && matches!(tag as u16, 0x1e | 0x1f),
            Failure(0x80040102)
        );
        let transfer = app
            .transfer_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        let admission = app.mapi_sessions.streams.admit(user.id)?;
        let directory = app.config.data_dir.clone();
        let maximum = app.config.max_message_bytes;
        tokio::task::spawn_blocking(move || -> Result<_> {
            let _transfer = transfer;
            let _cpu = cpu;
            let _editor = editor;
            let state = data.state.lock().map_err(|_| CoreError::RateLimited)?;
            let mut bytes = vec![0; state.length];
            state.file.read_exact_at(&mut bytes, 0)?;
            let value = if html_to_plain {
                let html =
                    super::properties::string8_limited(&bytes, data.html_codepage(), maximum)?;
                ensure!(!html.contains('\0'), Failure(0x8004011b));
                Value::Text(mail_parser::html_to_text(&html))
            } else {
                data.decode(bytes)
            };
            let mut props = Properties::default();
            if let Value::Error(_, code) = &value {
                return Err(Failure(*code).into());
            }
            props.put((tag >> 16) as u16, value);
            let mut out = BufWriter::with_capacity(65536, admission.file(&directory)?);
            render(&mut out, &props, None, tag, codepage)?;
            out.flush().map_err(stream_error)?;
            Ok(Arc::new(
                out.into_inner()
                    .map_err(|e| stream_error(e.into_error()))?
                    .finish(),
            ))
        })
        .await?
    }
}
impl Buffer {
    /// Positional reads do not share or mutate the file descriptor's cursor.
    /// Callers must keep their CPU/transfer admission in the blocking worker.
    pub fn reader(&self) -> impl Read + '_ {
        BufferReader {
            data: self,
            position: 0,
        }
    }
    pub async fn duplicate(
        self: &Arc<Self>,
        app: &App,
        user: &User,
        hold: crate::jmap::interop::Hold,
    ) -> Result<Arc<Self>> {
        let cpu = app.cpu_permit()?;
        let transfer = app
            .transfer_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| CoreError::RateLimited)?;
        let admission = app.mapi_sessions.streams.admit(user.id)?;
        let directory = app.config.data_dir.clone();
        let maximum = app.config.max_message_bytes;
        let source = self.clone();
        tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let _transfer = transfer;
            let _hold = hold;
            snapshot_range(
                &source.file,
                source.length as usize,
                admission,
                &directory,
                maximum,
            )
            .map(Arc::new)
        })
        .await?
    }
    /// A caller's owned composition admission follows this full-file read.
    pub async fn bytes(
        self: &Arc<Self>,
        app: &App,
        maximum: usize,
        hold: crate::jmap::interop::Hold,
    ) -> Result<Vec<u8>> {
        let maximum = maximum.min(app.config.max_message_bytes);
        ensure!(self.length <= maximum as u64, Failure(0x80040305));
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let _cpu = cpu;
            let _hold = hold;
            let mut bytes = vec![0; data.length as usize];
            data.file.read_exact_at(&mut bytes, 0)?;
            Ok(bytes)
        })
        .await?
    }
    /// Find a legal lexical cut using a separately admitted on-disk atom index.
    pub async fn read_fx(
        self: &Arc<Self>,
        app: &App,
        index: Arc<Self>,
        offset: u64,
        count: usize,
    ) -> Result<Vec<u8>> {
        ensure!(count <= super::properties::ROW_LIMIT, CoreError::Quota);
        let cpu = app.cpu_permit()?;
        let data = self.clone();
        tokio::task::spawn_blocking(move || -> Result<_> {
            let _cpu = cpu;
            ensure!(index.length % 16 == 0, "invalid FastTransfer atom index");
            let mut end = offset.saturating_add(count as u64).min(data.length);
            let mut low = 0;
            let mut high = index.length / 16;
            let mut atom = [0u8; 16];
            while low < high {
                let middle = low + (high - low) / 2;
                index.file.read_exact_at(&mut atom, middle * 16)?;
                let start = u64::from_le_bytes(atom[..8].try_into().unwrap());
                if start < end {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            if low > 0 {
                index.file.read_exact_at(&mut atom, (low - 1) * 16)?;
                let start = u64::from_le_bytes(atom[..8].try_into().unwrap());
                let stop = u64::from_le_bytes(atom[8..].try_into().unwrap());
                ensure!(
                    start < stop && stop <= data.length,
                    "invalid FastTransfer atom"
                );
                if end < stop {
                    end = start;
                }
            }
            ensure!(end >= offset, "FastTransfer position lies inside an atom");
            let mut bytes = vec![0u8; (end - offset) as usize];
            data.file.read_exact_at(&mut bytes, offset)?;
            Ok(bytes)
        })
        .await?
    }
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
pub(super) fn stream_error(error: io::Error) -> anyhow::Error {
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
    let mut props = item.properties(user.into())?;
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
        props = item.properties(user.into())?;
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
pub(super) async fn attachment_bytes(
    app: &App,
    user: &User,
    source: super::attachments::Source,
    number: u32,
) -> Result<Arc<Buffer>> {
    let admission = app.mapi_sessions.streams.admit(user.id)?;
    let directory = app.config.data_dir.clone();
    let maximum = app.config.max_message_bytes;
    super::attachments::load(app, user, source)
        .await?
        .run(move |raw, _| {
            let parsed = crate::mail::parsed(raw)?;
            let part =
                super::attachments::part(super::attachments::message(&parsed, source)?, number)?;
            ensure!(part.decoded_len() <= maximum, Failure(0x80040305));
            let mut output = admission.file(&directory)?;
            output.write_all(&part.decoded()).map_err(stream_error)?;
            Ok(Arc::new(output.finish()))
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
    let identity = user.into();
    super::attachments::load(app, user, source)
        .await?
        .run(move |raw, root| {
            let parsed = crate::mail::parsed(raw)?;
            let message = super::attachments::message(&parsed, source)?;
            let item = root.embedded(message, super::identifiers::counter(mid)?)?;
            let props = item.embedded_properties(identity, writable)?;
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
    fn saved_attachment_snapshots_are_independent_and_keep_their_own_admission() {
        let directory = tempfile::tempdir().unwrap();
        let budgets = Budgets::default();
        let owner = Uuid::new_v4();
        let mut staging = budgets.writer(owner, directory.path()).unwrap();
        staging.write_all(b"original").unwrap();
        let data = Editable::from_buffer(
            Arc::new(staging.finish()),
            0x37010102,
            65001,
            65001,
            128,
            true,
        )
        .unwrap();
        let snapshot =
            snapshot_file(&data, budgets.admit(owner).unwrap(), directory.path(), 128).unwrap();
        assert_eq!(budgets.files.available_permits(), 254);
        {
            let state = data.state.lock().unwrap();
            state.file.write_all_at(b"modified", 0).unwrap();
        }
        let mut bytes = [0; 8];
        snapshot.file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"original");
        assert!(snapshot_file(&data, budgets.admit(owner).unwrap(), directory.path(), 7).is_err());
        assert_eq!(
            budgets.files.available_permits(),
            254,
            "failed snapshot retained a file slot"
        );
        data.failed
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(
            snapshot_file(&data, budgets.admit(owner).unwrap(), directory.path(), 128).is_err()
        );
        drop(data);
        assert_eq!(budgets.files.available_permits(), 255);
        snapshot.file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"original");
        drop(snapshot);
        assert_eq!(budgets.files.available_permits(), 256);
        assert_eq!(budgets.bytes.available_permits(), 512 * 1024 * 1024);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
    #[test]
    fn stream_copy_preserves_overlapping_ranges_across_chunks_and_refuses_growth_before_writes() {
        let directory = tempfile::tempdir().unwrap();
        let budgets = Budgets::default();
        let mut staging = budgets.writer(Uuid::new_v4(), directory.path()).unwrap();
        let mut expected = (0..100007usize)
            .map(|index| (index * 37) as u8)
            .collect::<Vec<_>>();
        staging.write_all(&expected).unwrap();
        let data = Editable::from_buffer(
            Arc::new(staging.finish()),
            0x10130102,
            65001,
            65001,
            120000,
            false,
        )
        .unwrap();
        let mut state = data.state.lock().unwrap();
        let file = state.file.try_clone().unwrap();
        let count = copy_locked(
            &file,
            state.length as u64,
            &data,
            &mut state,
            0,
            17,
            100003,
            true,
        )
        .unwrap();
        assert_eq!(count, 100003);
        expected.resize(100020, 0);
        expected.copy_within(0..100003, 17);
        let mut actual = vec![0; state.length];
        state.file.read_exact_at(&mut actual, 0).unwrap();
        assert_eq!(actual, expected);
        copy_locked(
            &file,
            state.length as u64,
            &data,
            &mut state,
            17,
            0,
            100003,
            true,
        )
        .unwrap();
        expected.copy_within(17..100020, 0);
        state.file.read_exact_at(&mut actual, 0).unwrap();
        assert_eq!(actual, expected);
        data.clean();
        let charged = state.global.num_permits();
        assert!(
            copy_locked(
                &file,
                state.length as u64,
                &data,
                &mut state,
                0,
                120000,
                1,
                true
            )
            .is_err()
        );
        assert_eq!(state.global.num_permits(), charged);
        assert_eq!(state.length, expected.len());
        assert!(!data.changed());
        assert_eq!(
            copy_locked(
                &file,
                state.length as u64,
                &data,
                &mut state,
                200000,
                120000,
                u64::MAX,
                true
            )
            .unwrap(),
            0
        );
        state.file.read_exact_at(&mut actual, 0).unwrap();
        assert_eq!(actual, expected);
    }
    #[test]
    fn editable_growth_zero_fills_and_failed_admission_preserves_bytes_and_quota() {
        let directory = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4();
        let global = Arc::new(Semaphore::new(32));
        let owner = Arc::new(Owner {
            bytes: Arc::new(Semaphore::new(16)),
            files: Arc::new(Semaphore::new(32)),
        });
        let budgets = Budgets {
            bytes: global.clone(),
            files: Arc::new(Semaphore::new(256)),
            owners: Mutex::new(HashMap::from([(id, Arc::downgrade(&owner))])),
        };
        let mut staging = budgets.writer(id, directory.path()).unwrap();
        staging.write_all(b"abcd").unwrap();
        let data = Editable::from_buffer(
            Arc::new(staging.finish()),
            0x10130102,
            1252,
            1252,
            16,
            false,
        )
        .unwrap();
        let mut state = data.state.lock().unwrap();
        data.resize_locked(&mut state, 8).unwrap();
        let mut bytes = [0; 8];
        state.file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"abcd\0\0\0\0");
        assert_eq!(
            (global.available_permits(), owner.bytes.available_permits()),
            (24, 8)
        );
        let held = owner.bytes.clone().try_acquire_many_owned(8).unwrap();
        assert!(data.resize_locked(&mut state, 12).is_err());
        assert_eq!((state.length, state.file.metadata().unwrap().len()), (8, 8));
        assert_eq!(
            global.available_permits(),
            24,
            "owner refusal leaked global admission"
        );
        drop(held);
        assert!(data.resize_locked(&mut state, 17).is_err());
        data.resize_locked(&mut state, 2).unwrap();
        assert_eq!(
            (global.available_permits(), owner.bytes.available_permits()),
            (30, 14)
        );
        data.resize_locked(&mut state, 8).unwrap();
        state.file.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(
            &bytes, b"ab\0\0\0\0\0\0",
            "regrowth exposed truncated bytes"
        );
        drop(state);
        drop(data);
        assert_eq!(
            (global.available_permits(), owner.bytes.available_permits()),
            (32, 16)
        );
        assert_eq!(budgets.files.available_permits(), 256);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
    #[test]
    fn editable_text_reports_partial_or_invalid_encoding_and_bounds_expansion() {
        let directory = tempfile::tempdir().unwrap();
        let budgets = Budgets::default();
        let file = |tag, codepage, maximum| {
            Editable::from_buffer(
                Arc::new(
                    budgets
                        .writer(Uuid::new_v4(), directory.path())
                        .unwrap()
                        .finish(),
                ),
                tag,
                codepage,
                codepage,
                maximum,
                false,
            )
            .unwrap()
        };
        let unicode = file(0x1000001f, 1252, 64);
        assert!(matches!(
            unicode.decode(vec![65]),
            Value::Error(0x1f, 0x8004011b)
        ));
        assert!(matches!(
            unicode.decode(vec![0, 0xd8]),
            Value::Error(0x1f, 0x8004011b)
        ));
        assert!(matches!(
            unicode.decode(vec![65, 0, 0, 0, 66, 0]),
            Value::Error(0x1f, 0x8004011b)
        ));
        let encoded = "A 📨\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(matches!(unicode.decode(encoded), Value::Text(value) if value == "A 📨"));
        let utf8 = file(0x1000001e, 65001, 64);
        assert!(matches!(
            utf8.decode(vec![0xf0, 0x9f]),
            Value::Error(0x1f, 0x8004011b)
        ));
        assert!(
            matches!(utf8.decode(b"caf\xc3\xa9\0".to_vec()), Value::Text(value) if value == "café")
        );
        let ansi = file(0x1000001e, 1252, 2);
        assert!(matches!(ansi.decode(vec![0xe9]), Value::Text(value) if value == "é"));
        assert!(matches!(
            ansi.decode(vec![0xe9, 0xe9]),
            Value::Error(0x1f, 0x80040305)
        ));
        unicode
            .failed
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(matches!(
            unicode.decode(vec![65, 0]),
            Value::Error(0x1f, 0x8004011b)
        ));
    }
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
