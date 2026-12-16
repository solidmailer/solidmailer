use crate::config::Config;
use anyhow::{Context, Result, ensure};
use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{self as unixfs, Mode, OFlags},
};
use sha2::{Digest, Sha256};
use sqlx::Connection;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::process::Command;

fn directory_at(parent: impl AsFd, name: impl rustix::path::Arg) -> Result<OwnedFd> {
    Ok(unixfs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

fn private_file(
    parent: impl AsFd,
    name: impl rustix::path::Arg,
    owner: &fs::Metadata,
    limit: u64,
) -> Result<Vec<u8>> {
    let fd = unixfs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = fs::File::from(fd);
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= limit,
        "Invalid private runtime backup file"
    );
    let readable = (metadata.uid() == owner.uid() && metadata.mode() & 0o400 != 0)
        || (metadata.gid() == owner.gid() && metadata.mode() & 0o040 != 0)
        || metadata.mode() & 0o004 != 0;
    ensure!(
        readable,
        "Runtime backup file is not readable by the service account"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "Runtime backup file exceeds size limit"
    );
    Ok(bytes)
}

fn optional_file(
    parent: impl AsFd,
    name: &str,
    owner: &fs::Metadata,
    limit: u64,
) -> Result<Option<Vec<u8>>> {
    match private_file(parent, name, owner, limit) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error)
            if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Anchor reads to directory descriptors: a daemon-controlled symlink cannot
/// make the root updater archive secrets belonging to another server project.
fn runtime_files(config: &Config) -> Result<Vec<(String, Vec<u8>)>> {
    let root = unixfs::open(
        &config.data_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let owner = fs::File::from(root.try_clone()?).metadata()?;
    let mut files = Vec::new();
    if let Some(token) = optional_file(&root, "bootstrap-token", &owner, 128)? {
        files.push(("bootstrap-token".into(), token));
    }
    match directory_at(&root, "tls") {
        Ok(tls) => {
            match unixfs::readlinkat(&tls, "current", Vec::new()) {
                Ok(link) => {
                    let link = link.to_str()?;
                    let (directory, version) =
                        link.split_once('/').context("Invalid TLS backup link")?;
                    ensure!(
                        directory == "versions" && uuid::Uuid::parse_str(version).is_ok(),
                        "TLS backup link must name a version inside the data directory"
                    );
                    let versions = directory_at(&tls, "versions")?;
                    let version = directory_at(&versions, version)?;
                    files.push((
                        "tls/certificate.pem".into(),
                        private_file(&version, "certificate.pem", &owner, 128 * 1024)?,
                    ));
                    files.push((
                        "tls/private-key.pem".into(),
                        private_file(&version, "private-key.pem", &owner, 64 * 1024)?,
                    ));
                }
                Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(error.into()),
            }
            if let Some(account) = optional_file(&tls, "acme-account.json", &owner, 64 * 1024)? {
                files.push(("tls/acme-account.json".into(), account));
            }
        }
        Err(error)
            if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error),
    }
    match directory_at(&root, "keys") {
        Ok(directory) => {
            let mut entries = unixfs::Dir::read_from(&directory)?;
            let mut count = 0;
            for entry in &mut entries {
                let entry = entry?;
                let name = entry.file_name().to_str()?;
                if matches!(name, "." | "..") {
                    continue;
                }
                count += 1;
                ensure!(
                    count <= 16
                        && !name.is_empty()
                        && name.len() <= 128
                        && name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte)),
                    "Invalid runtime key directory"
                );
                files.push((
                    format!("keys/{name}"),
                    private_file(&directory, name, &owner, 64 * 1024)?,
                ));
            }
        }
        Err(error)
            if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error),
    }
    Ok(files)
}

/// Configure libpq without putting a password or connection URL in process arguments.
pub fn postgres_command(program: &str, database_url: &str) -> Result<Command> {
    let url = url::Url::parse(database_url)?;
    ensure!(
        matches!(url.scheme(), "postgres" | "postgresql"),
        "A PostgreSQL URL is required"
    );
    let decode = |value: &str| -> Result<String> {
        Ok(percent_encoding::percent_decode_str(value)
            .decode_utf8()?
            .into_owned())
    };
    let mut command = Command::new(program);
    let host = url
        .host()
        .map(|host| match host {
            url::Host::Ipv6(address) => address.to_string(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "localhost".into());
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PG") {
            command.env_remove(name);
        }
    }
    command
        .env("PGHOST", host)
        .env("PGPORT", url.port().unwrap_or(5432).to_string())
        .env("PGUSER", decode(url.username())?)
        .env("PGPASSWORD", decode(url.password().unwrap_or_default())?)
        .env("PGDATABASE", decode(url.path().trim_start_matches('/'))?)
        .env("PGPASSFILE", "/dev/null")
        .env("PGCONNECT_TIMEOUT", "15")
        .env("PGSSLMODE", "prefer")
        .env_remove("PGSSLROOTCERT")
        .env_remove("PGSSLCERT")
        .env_remove("PGSSLKEY");
    for (name, value) in url.query_pairs() {
        let variable = match name.as_ref() {
            "host" => Some("PGHOST"),
            "port" => Some("PGPORT"),
            "sslmode" => Some("PGSSLMODE"),
            "sslrootcert" => Some("PGSSLROOTCERT"),
            "sslcert" => Some("PGSSLCERT"),
            "sslkey" => Some("PGSSLKEY"),
            "sslpassword" => Some("PGSSLPASSWORD"),
            "options" => Some("PGOPTIONS"),
            "application_name" => Some("PGAPPNAME"),
            _ => None,
        };
        if let Some(variable) = variable {
            command.env(variable, value.as_ref());
        }
    }
    command.kill_on_drop(true);
    Ok(command)
}

/// Back up durable PostgreSQL data and the private configuration/certificate pair.
pub(crate) async fn preflight(
    config: &Config,
    parent: &Path,
    copies: u64,
    extra: u64,
) -> Result<()> {
    let mut connection = crate::db::maintenance(config).await?;
    let (size,reserve):(i64,i32)=sqlx::query_as("SELECT pg_database_size(current_database()),reserve_mib FROM traffic_policy WHERE singleton")
        .fetch_one(&mut connection).await?;
    crate::volumes::mail_space(config, reserve, 1)?;
    crate::volumes::require(
        parent,
        reserve,
        (size as u64).saturating_mul(copies).saturating_add(extra),
    )
}

pub async fn create(config: &Config, _config_path: &Path, output: &Path) -> Result<()> {
    create_archive(config, output, false).await
}
pub(crate) async fn create_archive(config: &Config, output: &Path, indexed: bool) -> Result<()> {
    ensure!(!output.exists(), "Backup destination already exists");
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    preflight(config, parent, if indexed { 3 } else { 2 }, 1024 * 1024).await?;
    let temporary = tempfile::Builder::new()
        .prefix(".solidmailer-backup-")
        .tempdir_in(parent)?;
    let dump_path = temporary.path().join("database.dump");
    let dump = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&dump_path)?;
    let mut connection = crate::db::maintenance(config).await?;
    let mut transaction = connection.begin().await?;
    sqlx::raw_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ; SET LOCAL statement_timeout='60s'; SET LOCAL lock_timeout='60s'; SET LOCAL idle_in_transaction_session_timeout=0")
        .execute(&mut *transaction).await?;
    // Export at the top transaction level, before the file-capture savepoint.
    // Rolling back the savepoint releases its settings lock while retaining
    // this same exported database snapshot for pg_dump.
    let snapshot: String = sqlx::query_scalar("SELECT pg_export_snapshot()")
        .fetch_one(&mut *transaction)
        .await?;
    sqlx::query("SAVEPOINT solidmailer_backup_files")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .fetch_one(&mut *transaction)
        .await?;
    let config_bytes = toml::to_string(config)?.into_bytes();
    let private_files = runtime_files(config)?;
    let credential_key = private_files
        .iter()
        .find(|(name, _)| name == "keys/app-credentials-v1.key")
        .map(|(_, bytes)| crate::credentials::Key::from_bytes(bytes))
        .transpose()?;
    let verifier:Option<(uuid::Uuid,uuid::Uuid,Vec<u8>)>=sqlx::query_as("SELECT owner_id,id,ntlm_verifier FROM app_passwords WHERE ntlm_verifier IS NOT NULL ORDER BY id LIMIT 1")
        .fetch_optional(&mut *transaction).await?;
    if let Some((owner, credential, encrypted)) = verifier {
        let key = credential_key.as_ref().context(
            "Backup requires the application credential key used by its database snapshot",
        )?;
        let mut secret = key
            .open_secret(owner, credential, &encrypted)
            .context("Backup application credential key does not match its database snapshot")?;
        secret.fill(0);
    }
    crate::integrations::validate_key(&mut transaction, credential_key.as_ref()).await?;
    sqlx::query("ROLLBACK TO SAVEPOINT solidmailer_backup_files")
        .execute(&mut *transaction)
        .await?;
    sqlx::query("RELEASE SAVEPOINT solidmailer_backup_files")
        .execute(&mut *transaction)
        .await?;
    let pg_dump = if Path::new("/opt/solidmailer/pg_dump").is_file() {
        "/opt/solidmailer/pg_dump"
    } else {
        "pg_dump"
    };
    let child = postgres_command(pg_dump, &config.database_url)?
        .args([
            "--format=custom",
            "--no-owner",
            "--no-acl",
            "--lock-wait-timeout=60s",
            "--snapshot",
        ])
        .arg(&snapshot)
        .stdout(Stdio::from(dump))
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot execute pg_dump; install the matching PostgreSQL client tools")?;
    // Command::output replaces stdout with a pipe in Tokio. Keep the explicit
    // dump-file redirection, then collect only the diagnostic pipe.
    let status = tokio::time::timeout(Duration::from_secs(3600), child.wait_with_output())
        .await
        .context("PostgreSQL backup exceeded the one-hour deadline")??;
    ensure!(
        status.status.success(),
        "PostgreSQL backup failed; check connectivity, privileges and client/server versions"
    );
    let index = temporary.path().join("mail-index.jsonl");
    if indexed {
        use futures::TryStreamExt;
        // A small recovery index from the exported snapshot avoids a second
        // copy of the message bodies and requires no CREATE DATABASE grant.
        let mut writer = std::io::BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&index)?,
        );
        let mut rows=sqlx::query_scalar::<_,String>("SELECT json_build_object('owner',m.owner_id,'address',u.email,'id',m.id,'blob',m.blob_id,
            'received',m.received_at,'flags',mm.flags,'folder',b.name)::text FROM messages m JOIN users u ON u.id=m.owner_id
            JOIN mailbox_messages mm ON mm.message_id=m.id JOIN mailboxes b ON b.id=mm.mailbox_id AND b.owner_id=m.owner_id")
            .fetch(&mut *transaction);
        while let Some(row) = rows.try_next().await? {
            writeln!(writer, "{row}")?;
        }
        writer.flush()?;
    }
    transaction.commit().await?;
    let mut dump = fs::File::open(&dump_path)?;
    let mut magic = [0; 5];
    dump.read_exact(&mut magic)
        .context("PostgreSQL produced an incomplete backup")?;
    ensure!(
        &magic == b"PGDMP",
        "PostgreSQL produced an invalid custom-format backup"
    );
    let archive_path = temporary.path().join("backup.tar.gz");
    let archive_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&archive_path)?;
    let encoder = flate2::write::GzEncoder::new(archive_file, flate2::Compression::fast());
    let mut archive = tar::Builder::new(encoder);
    let mut files = serde_json::Map::new();
    files.insert("config.toml".into(),serde_json::json!({"bytes":config_bytes.len(),"sha256":hex::encode(Sha256::digest(&config_bytes))}));
    add(&mut archive, "config.toml", &config_bytes)?;
    for (name, bytes) in private_files {
        files.insert(
            name.clone(),
            serde_json::json!({"bytes":bytes.len(),"sha256":hex::encode(Sha256::digest(&bytes))}),
        );
        add(&mut archive, &name, &bytes)?;
    }
    let mut database = fs::File::open(&dump_path)?;
    let mut hash = Sha256::new();
    let mut block = [0u8; 64 * 1024];
    loop {
        let count = database.read(&mut block)?;
        if count == 0 {
            break;
        }
        hash.update(&block[..count]);
    }
    files.insert("database.dump".into(),serde_json::json!({"bytes":database.metadata()?.len(),"sha256":hex::encode(hash.finalize())}));
    archive.append_path_with_name(&dump_path, "database.dump")?;
    if indexed {
        let mut file = fs::File::open(&index)?;
        let mut digest = Sha256::new();
        let size = std::io::copy(&mut file, &mut digest)?;
        files.insert(
            "mail-index.jsonl".into(),
            serde_json::json!({"bytes":size,"sha256":hex::encode(digest.finalize())}),
        );
        archive.append_path_with_name(index, "mail-index.jsonl")?;
    }
    add(&mut archive,"manifest.json",serde_json::to_string_pretty(&serde_json::json!({"format":1,"solidmailer":crate::VERSION,"created_at":chrono::Utc::now(),"database":"PostgreSQL","contains_secrets":true,"files":files}))?.as_bytes())?;
    let mut file = archive.into_inner()?.finish()?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    // A hard link is an atomic, no-overwrite publication on the same filesystem.
    fs::hard_link(&archive_path, output)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn add<W: Write>(archive: &mut tar::Builder<W>, path: &str, bytes: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_gnu();
    header.set_mode(0o600);
    header.set_uid(0);
    header.set_gid(0);
    header.set_size(bytes.len() as u64);
    header.set_mtime(0);
    header.set_cksum();
    archive.append_data(&mut header, path, bytes)?;
    Ok(())
}
