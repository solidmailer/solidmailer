//! Optional physical disaster recovery. No database or application secrets are
//! read here. PostgreSQL runs the archive command as the cluster owner.
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use clap::Subcommand;
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

#[derive(Subcommand)]
pub enum Action {
    /// Create a new private repository and print PostgreSQL archive settings.
    Init {
        repository: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// PostgreSQL archive_command handler. Run from the cluster data directory.
    Archive {
        repository: PathBuf,
        source: PathBuf,
    },
    /// Take and verify a streaming base backup. Select the local cluster via PGHOST/PGPORT.
    Base { repository: PathBuf },
    /// Stage a verified base in a new directory. Never starts or promotes the cluster.
    Prepare {
        base: PathBuf,
        target: PathBuf,
        #[arg(long)]
        at: DateTime<Utc>,
    },
}

fn checked(path: &Path) -> Result<&str> {
    let s = path.to_str().context("Expected an absolute path")?;
    ensure!(
        path.is_absolute()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            && !s.split('/').any(|p| matches!(p, "." | "..")),
        "Use an absolute path with letters, digits, dot, underscore or dash"
    );
    Ok(s)
}
fn private(path: &Path) -> Result<()> {
    checked(path)?;
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_dir()
            && meta.mode() & 0o077 == 0
            && meta.uid() == rustix::process::getuid().as_raw()
            && path.canonicalize()? == path,
        "Expected a private directory owned by the cluster user"
    );
    Ok(())
}
fn mkdir(path: &Path) -> Result<()> {
    checked(path)?;
    fs::DirBuilder::new().mode(0o700).create(path)?;
    private(path)
}
fn tool(name: &str) -> Command {
    let program = Path::new("/opt/solidmailer/pg_dump")
        .canonicalize()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join(name)))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name));
    let mut command = Command::new(program);
    command.env("LC_ALL", "C");
    command
}
fn identity(data: &Path) -> Result<String> {
    ensure!(
        fs::read_to_string(data.join("PG_VERSION"))?.trim() == "19",
        "Expected a PostgreSQL 19 cluster"
    );
    let info = tool("pg_controldata")
        .arg(data)
        .output()
        .context("Run as the PostgreSQL owner with server tools on PATH")?;
    ensure!(
        info.status.success(),
        "Cannot read the PostgreSQL control file"
    );
    let text = String::from_utf8(info.stdout)?;
    let id = text
        .lines()
        .find_map(|line| line.strip_prefix("Database system identifier:"))
        .context("Missing system identifier")?
        .trim()
        .parse::<u64>()?;
    Ok(id.to_string())
}
fn check_cluster(repo: &Path, data: &Path) -> Result<()> {
    private(repo)?;
    private(&repo.join("wal"))?;
    ensure!(
        fs::read_to_string(repo.join("system-id"))? == identity(data)?,
        "Repository belongs to another cluster"
    );
    Ok(())
}
fn archive(repo: &Path, source: &Path) -> Result<()> {
    ensure!(
        source.parent() == Some(Path::new("pg_wal")) && source.symlink_metadata()?.is_file(),
        "Expected a pg_wal file"
    );
    check_cluster(repo, Path::new("."))?;
    let wal = repo.join("wal");
    let dest = wal.join(source.file_name().context("Missing WAL name")?);
    let mut file = tempfile::NamedTempFile::new_in(&wal)?;
    std::io::copy(&mut fs::File::open(source)?, &mut file)?;
    file.as_file().sync_all()?;
    if let Err(e) = file.persist_noclobber(&dest) {
        ensure!(
            e.error.kind() == std::io::ErrorKind::AlreadyExists
                && dest.symlink_metadata()?.is_file(),
            "Cannot archive WAL file: {}",
            e.error
        );
        // A crash after publication may cause another archive attempt.
        let mut a = fs::File::open(source)?;
        let mut b = fs::File::open(dest)?;
        ensure!(
            a.metadata()?.len() == b.metadata()?.len(),
            "Conflicting WAL sizes"
        );
        let (mut x, mut y) = ([0u8; 65536], [0u8; 65536]);
        loop {
            let n = a.read(&mut x)?;
            if n == 0 {
                break;
            }
            b.read_exact(&mut y[..n])?;
            ensure!(x[..n] == y[..n], "Conflicting WAL contents");
        }
    }
    fs::File::open(wal)?.sync_all()?;
    Ok(())
}
fn verify(base: &Path) -> Result<()> {
    ensure!(
        tool("pg_verifybackup").arg(base).status()?.success(),
        "Base backup did not verify"
    );
    Ok(())
}
fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    mkdir(to)?;
    for item in fs::read_dir(from)? {
        let item = item?;
        let kind = item.file_type()?;
        let dest = to.join(item.file_name());
        if kind.is_dir() {
            copy_tree(&item.path(), &dest)?;
        } else {
            ensure!(
                kind.is_file(),
                "Only regular files are supported in the base backup"
            );
            fs::copy(item.path(), dest)?;
        }
    }
    Ok(())
}
fn command(repo: &Path) -> String {
    format!(
        "/usr/local/bin/solidmailer pitr archive {} %p",
        repo.display()
    )
}

pub fn run(action: Action) -> Result<()> {
    ensure!(
        !rustix::process::getuid().is_root(),
        "Run pitr as the PostgreSQL cluster owner"
    );
    match action {
        Action::Init {
            repository: repo,
            data_dir,
        } => {
            let data = data_dir.canonicalize()?;
            let id = identity(&data)?;
            ensure!(
                !repo.starts_with(&data),
                "Keep archives outside the data directory"
            );
            mkdir(&repo)?;
            mkdir(&repo.join("wal"))?;
            fs::write(repo.join("system-id"), id)?;
            println!(
                "archive_mode = on\narchive_timeout = '60s'\narchive_command = '{}'",
                command(&repo)
            );
        }
        Action::Archive { repository, source } => archive(&repository, &source)?,
        Action::Base { repository: repo } => {
            private(&repo)?;
            let result=tool("psql").args(["-XAtw","-d","postgres","-c",
              "SELECT json_build_array(current_setting('data_directory'),current_setting('archive_command'))
               WHERE current_setting('archive_mode')='on' AND NOT pg_is_in_recovery()
               AND NOT EXISTS (SELECT FROM pg_tablespace WHERE pg_tablespace_location(oid)<>'')"]).output()?;
            let info: Option<(String, String)> = serde_json::from_slice(&result.stdout).ok();

            ensure!(
                result.status.success()
                    && info.as_ref().is_some_and(|(_, cmd)| *cmd == command(&repo)),
                "Use a local primary with this repository enabled and no external tablespaces"
            );
            let (data, _) = info.context("Cannot read PostgreSQL archive settings")?;
            check_cluster(&repo, Path::new(&data))?;
            let staging = tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .prefix(".partial-")
                .tempdir_in(&repo)?;
            ensure!(
                tool("pg_basebackup")
                    .args(["-w", "-X", "stream", "--manifest-checksums=SHA256", "-D"])
                    .arg(staging.path())
                    .status()?
                    .success(),
                "Base backup failed"
            );
            private(staging.path())?;
            check_cluster(&repo, staging.path())?;
            verify(staging.path())?;
            let base = repo.join(format!("base-{}", uuid::Uuid::new_v4()));
            fs::rename(staging.path(), &base)?;
            fs::File::open(&repo)?.sync_all()?;
            println!("{}", base.display());
        }
        Action::Prepare { base, target, at } => {
            private(&base)?;
            let repo = base
                .parent()
                .context("Select a base backup inside the repository")?;
            check_cluster(repo, &base)?;
            let dest = checked(&target)?;
            ensure!(
                !target.starts_with(repo) && dest.len() < 80,
                "Use a new short path outside the repository"
            );
            verify(&base)?;
            copy_tree(&base, &target)?;
            verify(&target)?;
            // Debian-family clusters often store these files outside PGDATA.
            fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(target.join("postgresql.conf"))?;
            fs::write(target.join("pg_hba.conf"), "local all all peer\n")?;
            fs::write(target.join("pg_ident.conf"), "")?;
            let mut config = fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(target.join("postgresql.auto.conf"))?;
            writeln!(
                config,
                "\n# solidMailer staged recovery\narchive_mode = off\nprimary_conninfo = ''\nlisten_addresses = ''\nunix_socket_directories = '{dest}'\ndata_directory = '{dest}'\nexternal_pid_file = ''\nhba_file = '{dest}/pg_hba.conf'\nident_file = '{dest}/pg_ident.conf'\nrestore_command = 'cp {}/wal/%f %p'\nrecovery_target_time = '{}'\nrecovery_target_action = 'pause'",
                repo.display(),
                at.to_rfc3339()
            )?;
            config.sync_all()?;
            fs::File::create_new(target.join("recovery.signal"))?.sync_all()?;
            fs::File::open(&target)?.sync_all()?;
            println!(
                "Prepared {} for local inspection at {}. Start manually and check replay before promotion.",
                dest, at
            );
        }
    }
    Ok(())
}
