//! Restore only into an offline, empty destination. Source database credentials
//! must never replace the destination connection or be used to connect to it.
use super::archive;
use crate::{backup, config::Config, db, recovery, tls, volumes};
use anyhow::{Context, Result, ensure};
use std::{fs, path::Path, process::Stdio};

pub async fn restore_server(
    config: &Config,
    source: &Path,
    key: Option<&Path>,
    apply: bool,
    floor: Option<u32>,
) -> Result<Option<recovery::Report>> {
    // A standalone restore has no App or listener to initialize rustls.
    // The archived certificate must be checked before either can start.
    tls::ensure_crypto_provider();
    config.validate()?;
    let data = &config.data_dir;
    ensure!(
        fs::symlink_metadata(data)?.is_dir(),
        "Use a fresh data directory"
    );
    let mut connection = db::unfenced(config).await?;
    ensure!(
        sqlx::query_scalar::<_, bool>("SELECT pg_try_advisory_lock($1)")
            .bind(db::RECOVERY_LOCK)
            .fetch_one(&mut connection)
            .await?,
        "Stop the server before restoring"
    );
    ensure!(sqlx::query_scalar::<_,bool>("SELECT NOT EXISTS(SELECT FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema')")
        .fetch_one(&mut connection).await?,"Restore requires an empty database. Use the installer with --no-start");
    let targets = [
        "keys",
        "tls",
        "bootstrap-token",
        "backup-recovery.key",
        "restored-config.toml",
        ".restore-in-progress",
    ];
    for target in targets {
        ensure!(
            matches!(fs::symlink_metadata(data.join(target)),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "Destination already contains {target}"
        );
    }
    let size = fs::metadata(source)?.len();
    volumes::require(data, 256, size.saturating_mul(3))?;
    let stage = tempfile::Builder::new()
        .prefix(".restore-")
        .tempdir_in(data)?;
    let dir = stage.path();
    eprintln!("Verifying backup manifest, database dump and private files…");
    archive::stage(source, key, dir)?;
    let mut archived: Config = toml::from_str(&fs::read_to_string(dir.join("config.toml"))?)
        .map_err(|_| anyhow::anyhow!("Cannot parse archived configuration"))?;
    archived.data_dir = data.to_owned();
    archived.database_url = config.database_url.clone();
    archived.storage_volumes = config.storage_volumes.clone();
    fs::write(dir.join("config.toml"), toml::to_string_pretty(&archived)?)?;
    fs::rename(dir.join("config.toml"), dir.join("restored-config.toml"))?;
    let tls_dir = dir.join("tls");
    let cert = tls_dir.join("certificate.pem");
    let private = tls_dir.join("private-key.pem");
    if cert.exists() || private.exists() {
        tls::install_pair(
            &tls_dir,
            &fs::read_to_string(&cert)?,
            &fs::read_to_string(&private)?,
        )?;
        fs::remove_file(cert)?;
        fs::remove_file(private)?;
        let mut test = config.clone();
        test.data_dir = dir.to_owned();
        tls::TlsManager::open(&test).await?;
    }
    let dump = dir.join("database.dump");
    volumes::mail_space(config, 256, fs::metadata(&dump)?.len().saturating_mul(3))?;
    if !apply {
        return Ok(None);
    }
    let marker = data.join(".restore-in-progress");
    fs::File::create_new(&marker)?.sync_all()?;
    fs::File::open(data)?.sync_all()?;
    eprintln!("Restoring PostgreSQL in a single transaction…");
    let mut command = backup::postgres_command(archive::pg_restore(), &config.database_url)?;
    let dbname = command
        .as_std()
        .get_envs()
        .find_map(|(name, v)| (name == "PGDATABASE").then_some(v).flatten())
        .context("Missing database name")?
        .to_owned();
    ensure!(
        !dbname.to_string_lossy().contains('=') && !dbname.to_string_lossy().contains("://"),
        "Expected a database name"
    );
    let status = command
        .args([
            "--no-owner",
            "--no-acl",
            "--no-password",
            "--single-transaction",
            "--exit-on-error",
            "--dbname",
        ])
        .arg(dbname)
        .arg(dump)
        .stdin(Stdio::null())
        .status()
        .await?;
    if !status.success() {
        fs::remove_file(&marker)?;
        anyhow::bail!("Database restore failed. Check PostgreSQL diagnostics")
    }
    for name in &targets[..5] {
        let path = dir.join(name);
        if path.exists() {
            fs::rename(path, data.join(name))?;
        }
    }
    eprintln!("Verifying account keys and holding restored deliveries…");
    let report = recovery::finish(config, floor, connection).await?;
    fs::remove_file(marker)?;
    fs::File::open(data)?.sync_all()?;
    Ok(Some(report))
}
