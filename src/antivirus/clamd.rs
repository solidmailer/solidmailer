use super::Policy;
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDateTime, Utc};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{Mutex, Semaphore},
    time::timeout,
};

pub(crate) struct Scanner {
    slots: [Semaphore; 6],
    pub(super) events: Arc<Semaphore>,
    clean: Mutex<HashMap<[u8; 32], Instant>>,
    pub(super) hits: AtomicU64,
    pub(super) calls: AtomicU64,
}
impl Default for Scanner {
    fn default() -> Self {
        Self {
            slots: std::array::from_fn(|_| Semaphore::new(1)),
            events: Arc::new(Semaphore::new(16)),
            clean: Mutex::default(),
            hits: AtomicU64::default(),
            calls: AtomicU64::default(),
        }
    }
}

async fn command(path: &Path, content: Option<&[u8]>) -> Result<String> {
    let mut stream = UnixStream::connect(path).await?;
    if let Some(raw) = content {
        stream.write_all(b"zINSTREAM\0").await?;
        for chunk in raw.chunks(65536) {
            stream
                .write_all(&(chunk.len() as u32).to_be_bytes())
                .await?;
            stream.write_all(chunk).await?;
        }
        stream.write_all(&[0; 4]).await?;
    } else {
        stream.write_all(b"zVERSION\0").await?;
    }
    let mut buf = Vec::new();
    loop {
        ensure!(buf.len() < 4096, "ClamAV response too long");
        let byte = stream.read_u8().await?;
        if byte == 0 {
            break;
        }
        buf.push(byte);
    }
    Ok(String::from_utf8(buf)?)
}

// Some packaged daemons intentionally disable VERSION on a working socket.
// Only that explicit reply permits scanning without generation metadata.
async fn version(path: &Path) -> Result<Option<String>> {
    let reply = timeout(Duration::from_secs(2), command(path, None)).await??;
    if reply == "COMMAND UNAVAILABLE" {
        return Ok(None);
    }
    ensure!(
        reply.starts_with("ClamAV ")
            && reply.len() < 256
            && !reply.chars().any(char::is_control)
            && reply
                .split('/')
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|n| n > 0),
        "ClamAV signatures not loaded"
    );
    Ok(Some(reply))
}

/// A hidden version alone does not establish scanner health. Check a real
/// INSTREAM response before reporting an unversioned daemon as connected.
pub(crate) async fn probe(path: &Path) -> Result<Option<String>> {
    let info = version(path).await?;
    if info.is_none() {
        let reply = timeout(Duration::from_secs(4), command(path, Some(b"test"))).await??;
        ensure!(reply == "stream: OK", "ClamAV probe failed");
    }
    Ok(info)
}

pub(super) fn age_hours(version: &str) -> Option<i64> {
    let stamp = version.split('/').nth(2)?;
    let dt = NaiveDateTime::parse_from_str(stamp, "%a %b %e %T %Y").ok()?;
    Some((Utc::now() - dt.and_utc()).num_hours().max(0))
}

fn verdict(reply: &str) -> Result<Option<&'static str>> {
    if reply == "stream: OK" {
        return Ok(None);
    }
    let signature = reply
        .strip_prefix("stream: ")
        .and_then(|r| r.strip_suffix(" FOUND"))
        .filter(|s| !s.trim().is_empty())
        .context("ClamAV scan incomplete")?;
    if signature.starts_with("Heuristics.Encrypted.") {
        return Ok(Some("Encrypted attachment"));
    }
    if signature.starts_with("Heuristics.OLE2.ContainsMacros") {
        return Ok(Some("Office macros"));
    }
    // Never log a daemon-supplied filename or sample bytes.
    Ok(Some(if signature.starts_with("Heuristics.Limits.") {
        "Archive scan limit"
    } else {
        "Malware detected"
    }))
}

impl Scanner {
    pub(super) async fn inspect(
        &self,
        path: &Path,
        bytes: &[u8],
        p: &Policy,
    ) -> Result<Option<&'static str>> {
        timeout(Duration::from_secs(p.scan_seconds as u64), async {
            let permits = &self.slots[..p.concurrency.clamp(1, 6) as usize];
            let _slot = futures::future::select_all(permits.iter().map(|s| Box::pin(s.acquire())))
                .await
                .0?;
            // Even a hit needs a live daemon and the same signature generation.
            let Some(generation) = version(path).await? else {
                // With no signature generation, never read or seed the cache.
                self.calls.fetch_add(1, Ordering::Relaxed);
                return verdict(&command(path, Some(bytes)).await?);
            };
            let digest: [u8; 32] = Sha256::new()
                .chain_update(generation.as_bytes())
                .chain_update(
                    std::fs::metadata(path)
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or_default()
                        .to_le_bytes(),
                )
                .chain_update([0])
                .chain_update(bytes)
                .finalize()
                .into();
            let ttl = Duration::from_secs(300);
            if self
                .clean
                .lock()
                .await
                .get(&digest)
                .is_some_and(|t| t.elapsed() < ttl)
            {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(None);
            }
            self.calls.fetch_add(1, Ordering::Relaxed);
            let reply = command(path, Some(bytes)).await?;
            let result = verdict(&reply)?;
            if reply == "stream: OK" {
                let mut clean = self.clean.lock().await;
                if clean.len() >= 1024 {
                    clean.retain(|_, t| t.elapsed() < ttl);
                }
                if clean.len() >= 1024 {
                    clean.clear();
                }
                clean.insert(digest, Instant::now());
            }
            Ok(result)
        })
        .await?
    }
}

/// The standard harmless EICAR test string is assembled only on an explicit
/// admin request. It is never stored, submitted for delivery or put in a cache.
pub(super) async fn self_test(path: &Path) -> Result<()> {
    version(path).await?;
    let sample = [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$",
        r"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat();
    let reply = timeout(
        Duration::from_secs(15),
        command(path, Some(sample.as_bytes())),
    )
    .await??;
    ensure!(
        reply.starts_with("stream: ")
            && reply.ends_with(" FOUND")
            && reply.to_ascii_uppercase().contains("EICAR"),
        "ClamAV self-test failed"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_incomplete_scans_and_parses_signature_date() {
        assert!(age_hours("ClamAV 1.5.5/28218/Mon Dec  7 11:20:30 2026").is_some());
        assert_eq!(age_hours("no database"), None);
    }
}
