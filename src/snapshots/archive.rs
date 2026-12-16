use super::*;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use hmac::{Hmac, Mac};
use rand::RngCore;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use zeroize::Zeroizing;
const MAGIC: &[u8; 8] = b"SMBAK01\n";
const BLOCK: usize = 256 * 1024;
type Key = Zeroizing<[u8; 32]>;

fn private(path: &Path) -> Result<fs::File> {
    Ok(fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}
fn load(path: &Path, create: bool) -> Result<Key> {
    if create && !path.exists() {
        let mut key = Key::default();
        rand::rngs::OsRng.fill_bytes(key.as_mut());
        let mut file = private(path)?;
        file.write_all(key.as_ref())?;
        file.sync_all()?;
        fs::File::open(path.parent().context("Backup directory")?)?.sync_all()?;
    }
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_file() && meta.len() == 32 && meta.mode() & 0o077 == 0,
        "Provide the original 32-byte recovery key with mode 0600"
    );
    let mut key = Key::default();
    f.read_exact(key.as_mut())?;
    Ok(key)
}
fn cipher(key: &Key, salt: &[u8]) -> Aes256Gcm {
    let mut h = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref()).expect("32-byte HMAC key");
    h.update(MAGIC);
    h.update(salt);
    Aes256Gcm::new_from_slice(&h.finalize().into_bytes()).expect("32-byte AES key")
}
fn nonce(i: u64, last: bool) -> Nonce<aes_gcm::aead::consts::U12> {
    let mut n = [0; 12];
    n[..8].copy_from_slice(&i.to_be_bytes());
    n[11] = u8::from(last);
    Nonce::from(n)
}
/// Independent file keys, ordered authenticated frames and a mandatory
/// authenticated end marker. Bound memory even for very large archives.
pub(super) fn encrypt(source: &Path, dest: &Path, recovery: &Path) -> Result<()> {
    let key = load(recovery, true)?;
    let mut input = fs::File::open(source)?;
    let mut out = private(dest)?;
    let mut salt = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let aead = cipher(&key, &salt);
    out.write_all(MAGIC)?;
    out.write_all(&salt)?;
    let mut block = vec![0u8; BLOCK];
    for i in 0u64.. {
        let n = input.read(&mut block)?;
        let encrypted = aead
            .encrypt(&nonce(i, n == 0), &block[..n])
            .map_err(|_| anyhow::anyhow!("Encryption failed"))?;
        out.write_all(&(n as u32).to_be_bytes())?;
        out.write_all(&encrypted)?;
        if n == 0 {
            break;
        }
    }
    out.sync_all()?;
    Ok(())
}
fn decrypt(source: &Path, dest: &Path, recovery: &Path) -> Result<()> {
    let key = load(recovery, false)?;
    let mut input = fs::File::open(source)?;
    let mut header = [0u8; 40];
    input.read_exact(&mut header)?;
    ensure!(&header[..8] == MAGIC, "Unknown backup format");
    let aead = cipher(&key, &header[8..]);
    let mut out = private(dest)?;
    let mut buf = vec![0u8; BLOCK + 16];
    for i in 0u64.. {
        let mut size = [0; 4];
        input.read_exact(&mut size)?;
        let n = u32::from_be_bytes(size) as usize;
        ensure!(n <= BLOCK, "Invalid frame size");
        input.read_exact(&mut buf[..n + 16])?;
        let data = aead
            .decrypt(&nonce(i, n == 0), &buf[..n + 16])
            .map_err(|_| anyhow::anyhow!("Invalid recovery key or corrupt backup"))?;
        if n == 0 {
            ensure!(input.read(&mut buf)? == 0, "Unexpected trailing bytes");
            break;
        }
        out.write_all(&data)?;
    }
    out.sync_all()?;
    Ok(())
}
pub(super) fn pg_restore() -> &'static str {
    if Path::new("/opt/solidmailer/pg_restore").is_file() {
        "/opt/solidmailer/pg_restore"
    } else {
        "pg_restore"
    }
}
fn check(path: &Path, dir: &Path, full: bool) -> Result<()> {
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(fs::File::open(path)?));
    let mut expected = None;
    let mut files = serde_json::Map::new();
    for entry in tar.entries()? {
        let mut entry = entry?;
        let name = entry.path()?.to_str().context("Invalid path")?.to_owned();
        ensure!(
            entry.header().entry_type().is_file() && !files.contains_key(&name),
            "Invalid archive entry"
        );
        if name == "manifest.json" {
            ensure!(
                expected.is_none() && entry.size() < 1024 * 1024,
                "Invalid manifest"
            );
            let manifest: Value = serde_json::from_reader(entry)?;
            ensure!(manifest["format"] == 1, "Unknown manifest");
            expected = Some(manifest["files"].clone());
            continue;
        }
        let mut output = if full
            && matches!(
                name.as_str(),
                "config.toml"
                    | "bootstrap-token"
                    | "tls/certificate.pem"
                    | "tls/private-key.pem"
                    | "tls/acme-account.json"
            ) {
            ensure!(
                entry.size() <= 1024 * 1024,
                "Unexpected configuration file size"
            );
            Some(private(&dir.join(&name))?)
        } else if full
            && name.strip_prefix("keys/").is_some_and(|n| {
                !n.is_empty()
                    && n != "."
                    && n != ".."
                    && n.len() <= 128
                    && n.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
            })
        {
            ensure!(entry.size() <= 65536, "Unexpected key size");
            Some(private(&dir.join(&name))?)
        } else if matches!(name.as_str(), "database.dump" | "mail-index.jsonl") {
            Some(private(&dir.join(&name))?)
        } else {
            None
        };
        let mut hash = Sha256::new();
        let size = entry.size();
        let mut block = vec![0u8; 65536];
        loop {
            let n = entry.read(&mut block)?;
            if n == 0 {
                break;
            }
            hash.update(&block[..n]);
            if let Some(f) = &mut output {
                f.write_all(&block[..n])?;
            }
        }
        files.insert(
            name,
            json!({"bytes":size,"sha256":hex::encode(hash.finalize())}),
        );
    }
    ensure!(
        files.contains_key("config.toml")
            && files.contains_key("database.dump")
            && (full || files.contains_key("mail-index.jsonl"))
            && expected == Some(Value::Object(files)),
        "Backup manifest verification failed"
    );
    let status = std::process::Command::new(pg_restore())
        .arg("--list")
        .arg(dir.join("database.dump"))
        .stdout(std::process::Stdio::null())
        .status()?;
    ensure!(status.success(), "PostgreSQL archive verification failed");
    Ok(())
}
pub(super) fn stage(source: &Path, key: Option<&Path>, dir: &Path) -> Result<()> {
    for sub in ["tls", "keys"] {
        fs::DirBuilder::new().mode(0o700).create(dir.join(sub))?;
    }
    if let Some(key) = key {
        let archive = dir.join("verified.tar.gz");
        decrypt(source, &archive, key)?;
        check(&archive, dir, true)?;
        let bytes = load(key, false)?;
        let mut file = private(&dir.join("backup-recovery.key"))?;
        file.write_all(bytes.as_ref())?;
        file.sync_all()?;
    } else {
        check(source, dir, true)?;
    }
    Ok(())
}
pub(super) fn verify(source: &Path, recovery: &Path, dir: &Path) -> Result<()> {
    let archive = dir.join("verified.tar.gz");
    decrypt(source, &archive, recovery)?;
    check(&archive, dir, false)
}
/// Offline path for a full restore even when PostgreSQL is unavailable.
pub fn unlock(source: &Path, key: &Path, destination: &Path) -> Result<()> {
    let parent = destination
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp = tempfile::Builder::new()
        .prefix(".unlock-")
        .tempdir_in(parent)?;
    verify(source, key, tmp.path())?;
    fs::hard_link(tmp.path().join("verified.tar.gz"), destination)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}
#[test]
fn rejects_truncation_or_wrong_key() {
    let t = tempfile::tempdir().unwrap();
    let path = |n: &str| t.path().join(n);
    fs::write(path("source"), vec![42u8; BLOCK + 19]).unwrap();
    encrypt(&path("source"), &path("a"), &path("key")).unwrap();
    decrypt(&path("a"), &path("out"), &path("key")).unwrap();
    assert_eq!(fs::read(path("out")).unwrap(), vec![42u8; BLOCK + 19]);
    load(&path("other"), true).unwrap();
    assert!(decrypt(&path("a"), &path("reject"), &path("other")).is_err());
    let mut bytes = fs::read(path("a")).unwrap();
    bytes.truncate(bytes.len() - 20);
    fs::write(path("a"), bytes).unwrap();
    assert!(decrypt(&path("a"), &path("short"), &path("key")).is_err());
}
