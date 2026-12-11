use crate::config::Config;
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::Stdio,
};
use tokio::process::Command;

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
pub async fn create(config: &Config, config_path: &Path, output: &Path) -> Result<()> {
    ensure!(!output.exists(), "Backup destination already exists");
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temporary = tempfile::Builder::new()
        .prefix(".solidmailer-backup-")
        .tempdir_in(parent)?;
    let dump_path = temporary.path().join("database.dump");
    let dump = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&dump_path)?;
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
        ])
        .stdout(Stdio::from(dump))
        .stderr(Stdio::piped())
        .spawn()
        .context("Cannot execute pg_dump; install the matching PostgreSQL client tools")?;
    // Command::output replaces stdout with a pipe in Tokio. Keep the explicit
    // dump-file redirection, then collect only the diagnostic pipe.
    let status = child.wait_with_output().await?;
    ensure!(
        status.status.success(),
        "PostgreSQL backup failed; check connectivity, privileges and client/server versions"
    );
    let mut dump = fs::File::open(&dump_path)?;
    let mut magic = [0; 5];
    dump.read_exact(&mut magic)
        .context("PostgreSQL produced an incomplete backup")?;
    ensure!(
        &magic == b"PGDMP",
        "PostgreSQL produced an invalid custom-format backup"
    );
    let config_bytes = fs::read(config_path)?;
    let certificate_dir = fs::canonicalize(config.data_dir.join("tls/current")).ok();
    let archive_path = temporary.path().join("backup.tar.gz");
    let archive_file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&archive_path)?;
    let encoder = flate2::write::GzEncoder::new(archive_file, flate2::Compression::fast());
    let mut archive = tar::Builder::new(encoder);
    add(&mut archive, "config.toml", &config_bytes)?;
    if let Ok(token) = fs::read(config.data_dir.join("bootstrap-token")) {
        add(&mut archive, "bootstrap-token", &token)?;
    }
    archive.append_path_with_name(&dump_path, "database.dump")?;
    if let Some(directory) = certificate_dir {
        add(
            &mut archive,
            "tls/certificate.pem",
            &fs::read(directory.join("certificate.pem"))?,
        )?;
        add(
            &mut archive,
            "tls/private-key.pem",
            &fs::read(directory.join("private-key.pem"))?,
        )?;
    }
    if let Ok(account) = fs::read(config.data_dir.join("tls/acme-account.json")) {
        add(&mut archive, "tls/acme-account.json", &account)?;
    }
    add(&mut archive,"manifest.json",serde_json::to_string_pretty(&serde_json::json!({"format":1,"solidmailer":crate::VERSION,"created_at":chrono::Utc::now(),"database":"PostgreSQL","contains_secrets":true}))?.as_bytes())?;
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
