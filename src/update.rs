use crate::{backup, config::Config, db::DATABASE_SCHEMA};
use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use reqwest::{Client, redirect::Policy};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink},
    path::{Component, Path, PathBuf},
    time::Duration,
};
use tokio::{io::AsyncWriteExt, process::Command};

const REPOSITORY: &str = "solidmailer/solidmailer";
const INSTALL_ROOT: &str = "/opt/solidmailer";
const PUBLIC_KEY: &[u8; 32] = include_bytes!("../assets/release-public-key.bin");
const MAX_ARCHIVE: u64 = 160 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u32,
    pub repository: String,
    pub version: String,
    /// Automatic updates must preserve this database compatibility generation.
    pub database_schema: u32,
    pub assets: Vec<Asset>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asset {
    pub target: String,
    pub name: String,
    pub size: u64,
    pub sha256: String,
    pub binary_sha256: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

pub struct Available {
    pub manifest: Manifest,
    bytes: Vec<u8>,
    signature: Vec<u8>,
    pub asset: Asset,
}

pub fn target() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64-unknown-linux-musl"),
        "aarch64" => Ok("aarch64-unknown-linux-musl"),
        _ => bail!("This CPU architecture has no official solidMailer release asset"),
    }
}

pub fn verified_manifest(
    bytes: &[u8],
    signature: &[u8],
    public_key: &[u8; 32],
) -> Result<Manifest> {
    ensure!(
        bytes.len() <= 64 * 1024,
        "Release manifest exceeds size limit"
    );
    let key = VerifyingKey::from_bytes(public_key)?;
    key.verify_strict(bytes, &Signature::from_slice(signature)?)
        .context("Release signature verification failed")?;
    let manifest: Manifest = serde_json::from_slice(bytes).context("Invalid release manifest")?;
    ensure!(
        manifest.format == 1 && manifest.repository == REPOSITORY,
        "Unsupported release manifest"
    );
    let version = Version::parse(&manifest.version)?;
    ensure!(
        version.pre.is_empty() && version.build.is_empty(),
        "Only stable release versions are supported"
    );
    ensure!(
        !manifest.assets.is_empty() && manifest.assets.len() <= 4,
        "Invalid release asset list"
    );
    let mut targets = HashSet::new();
    for asset in &manifest.assets {
        ensure!(
            matches!(
                asset.target.as_str(),
                "x86_64-unknown-linux-musl" | "aarch64-unknown-linux-musl"
            ) && targets.insert(&asset.target),
            "Invalid or duplicate release target"
        );
        ensure!(
            asset.name == format!("solidmailer-v{}-{}.tar.gz", manifest.version, asset.target),
            "Invalid release asset name"
        );
        ensure!(
            asset.size > 0 && asset.size <= MAX_ARCHIVE,
            "Invalid release archive size"
        );
        for hash in [&asset.sha256, &asset.binary_sha256] {
            ensure!(
                hash.len() == 64
                    && hash
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "Invalid SHA-256 digest"
            );
        }
    }
    Ok(manifest)
}

fn client() -> Result<Client> {
    Ok(Client::builder()
        .user_agent(concat!("solidMailer/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("Too many redirects")
            } else if attempt.url().scheme() != "https" {
                attempt.error("HTTPS is required")
            } else {
                attempt.follow()
            }
        }))
        .build()?)
}

async fn small(client: &Client, url: &str, limit: usize) -> Result<Vec<u8>> {
    let mut response = client.get(url).send().await?.error_for_status()?;
    ensure!(
        response
            .content_length()
            .is_none_or(|length| length <= limit as u64),
        "Download exceeds size limit"
    );
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= limit,
            "Download exceeds size limit"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub async fn available(requested: Option<&str>) -> Result<Available> {
    let client = client()?;
    let endpoint = if let Some(version) = requested {
        let version = Version::parse(version.trim_start_matches('v'))?;
        ensure!(
            version.pre.is_empty() && version.build.is_empty(),
            "Choose a stable release version"
        );
        format!("https://api.github.com/repos/{REPOSITORY}/releases/tags/v{version}")
    } else {
        format!("https://api.github.com/repos/{REPOSITORY}/releases/latest")
    };
    let release: Release = serde_json::from_slice(&small(&client, &endpoint, 1024 * 1024).await?)?;
    ensure!(
        !release.draft && !release.prerelease,
        "The selected release is not a published stable release"
    );
    let version = release
        .tag_name
        .strip_prefix('v')
        .context("Release tag must begin with v")?;
    let parsed = Version::parse(version)?;
    ensure!(parsed.to_string() == version, "Invalid release version");
    let base = format!("https://github.com/{REPOSITORY}/releases/download/v{version}");
    let bytes = small(&client, &format!("{base}/manifest.json"), 64 * 1024).await?;
    let signature = small(&client, &format!("{base}/manifest.json.sig"), 64).await?;
    let manifest = verified_manifest(&bytes, &signature, PUBLIC_KEY)?;
    ensure!(
        manifest.version == version,
        "Signed manifest does not match the GitHub release tag"
    );
    let asset = manifest
        .assets
        .iter()
        .find(|asset| asset.target == target().unwrap_or_default())
        .context("The release has no asset for this CPU architecture")?
        .clone();
    Ok(Available {
        manifest,
        bytes,
        signature,
        asset,
    })
}

fn available_local(directory: &Path, requested: Option<&str>) -> Result<Available> {
    let path = directory.join("manifest.json");
    ensure!(
        fs::metadata(&path)?.len() <= 64 * 1024,
        "Release manifest exceeds size limit"
    );
    let bytes = fs::read(path)?;
    let path = directory.join("manifest.json.sig");
    ensure!(
        fs::metadata(&path)?.len() == 64,
        "Invalid release signature length"
    );
    let signature = fs::read(path)?;
    let manifest = verified_manifest(&bytes, &signature, PUBLIC_KEY)?;
    if let Some(version) = requested {
        ensure!(
            Version::parse(version.trim_start_matches('v'))? == Version::parse(&manifest.version)?,
            "Signed local release does not match the requested version"
        );
    }
    let asset = manifest
        .assets
        .iter()
        .find(|asset| asset.target == target().unwrap_or_default())
        .context("Release has no asset for this CPU architecture")?
        .clone();
    Ok(Available {
        manifest,
        bytes,
        signature,
        asset,
    })
}

fn check_upgrade(current: &Version, manifest: &Manifest) -> Result<()> {
    let next = Version::parse(&manifest.version)?;
    ensure!(
        next >= *current,
        "Refusing to downgrade the installed release"
    );
    ensure!(
        manifest.database_schema == DATABASE_SCHEMA,
        "This release requires a database compatibility migration; follow its release migration instructions"
    );
    Ok(())
}

pub async fn update(
    config: &Config,
    config_path: &Path,
    requested: Option<&str>,
    check: bool,
    release_dir: Option<&Path>,
) -> Result<()> {
    let release = if let Some(directory) = release_dir {
        available_local(directory, requested)?
    } else {
        available(requested).await?
    };
    let current = Version::parse(crate::VERSION)?;
    check_upgrade(&current, &release.manifest)?;
    println!(
        "Installed: {current}; available: {}",
        release.manifest.version
    );
    if check || Version::parse(&release.manifest.version)? == current {
        return Ok(());
    }
    ensure!(
        rustix::process::geteuid().is_root(),
        "Run solidmailer update as root"
    );
    let root = Path::new(INSTALL_ROOT);
    check_directory(root)?;
    let _lock = update_lock(root)?;
    let previous = current_version(root)?;
    check_upgrade(&Version::parse(&previous)?, &release.manifest)?;
    if previous == release.manifest.version {
        println!("solidMailer {previous} is already active.");
        return Ok(());
    }
    ensure_schema(config).await?;
    backup::preflight(
        config,
        root,
        0,
        release.asset.size.saturating_add(128 * 1024 * 1024),
    )
    .await?;
    let service = Service::detect()?;
    let temporary = tempfile::Builder::new()
        .prefix(".download-")
        .tempdir_in(root)?;
    let archive = temporary.path().join("release.tar.gz");
    let url = format!(
        "https://github.com/{REPOSITORY}/releases/download/v{}/{}",
        release.manifest.version, release.asset.name
    );
    if let Some(directory) = release_dir {
        let source = directory.join(&release.asset.name);
        ensure!(
            fs::metadata(&source)?.len() == release.asset.size,
            "Local release length does not match the signed manifest"
        );
        tokio::fs::copy(source, &archive).await?;
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o600))?;
    } else {
        let mut response = client()?.get(url).send().await?.error_for_status()?;
        ensure!(
            response
                .content_length()
                .is_none_or(|length| length == release.asset.size),
            "Release archive length does not match its signed manifest"
        );
        let mut file = tokio::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&archive)
            .await?;
        let mut hash = Sha256::new();
        let mut size = 0u64;
        while let Some(chunk) = response.chunk().await? {
            size = size
                .checked_add(chunk.len() as u64)
                .context("Download size overflow")?;
            ensure!(
                size <= release.asset.size,
                "Release archive exceeds signed size"
            );
            hash.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.sync_all().await?;
        drop(file);
        ensure!(
            size == release.asset.size && hex::encode(hash.finalize()) == release.asset.sha256,
            "Release archive checksum verification failed"
        );
    }
    let root_buf = root.to_path_buf();
    let manifest_bytes = release.bytes.clone();
    let signature = release.signature.clone();
    let asset = release.asset.clone();
    let staged = tokio::task::spawn_blocking(move || {
        stage(&root_buf, &manifest_bytes, &signature, &archive, &asset)
    })
    .await??;
    service.prepare(&staged).await?;
    let version_output = Command::new(staged.join("solidmailer"))
        .arg("--version")
        .output()
        .await?;
    ensure!(
        version_output.status.success()
            && String::from_utf8_lossy(&version_output.stdout).trim()
                == format!("solidmailer {}", release.manifest.version),
        "The staged binary reports an unexpected version"
    );
    let backups = root.join("backups");
    fs::create_dir_all(&backups)?;
    check_directory(&backups)?;
    fs::set_permissions(&backups, fs::Permissions::from_mode(0o700))?;
    let backup_path = backups.join(format!(
        "before-v{}-{}.tar.gz",
        release.manifest.version,
        uuid::Uuid::new_v4()
    ));
    // A failed update must not discard the last successful rollback target.
    backup::preflight(config, &backups, 2, 1024 * 1024).await?;
    let prior = previous_state(root, &previous);
    service.run("stop").await?;
    if let Err(error) = backup::create(config, config_path, &backup_path).await {
        // No switch has happened. In particular a full backup disk must not
        // require creating a new symlink before the old server can restart.
        service
            .run("start")
            .await
            .context("Backup failed and the current service could not restart")?;
        return Err(error.context(
            "Backup failed before the version switch. The current service was restarted",
        ));
    }
    let outcome = async {
        atomic_json(root,&serde_json::json!({"previous":previous,"next":release.manifest.version,"backup":backup_path,"phase":"switching"}))?;
        activate(root,&release.manifest.version)?;
        service.run("start").await?;
        healthy(config,&release.manifest.version).await
    }.await;
    if let Err(error) = outcome {
        restore_service(&service, root, &previous, config)
            .await
            .context("Update failed and the previous service could not be restored")?;
        let state = prior.unwrap_or_else(|| serde_json::json!({
            "previous":previous,"failed":release.manifest.version,"backup":backup_path,"phase":"failed"
        }));
        atomic_json(root, &state)
            .context("Previous service restored but the update state could not be saved")?;
        return Err(error.context("Update failed. The previous binary was restored"));
    }
    atomic_json(
        root,
        &serde_json::json!({"previous":previous,"current":release.manifest.version,"backup":backup_path,"phase":"complete"}),
    )?;
    println!(
        "Updated to {}. Backup: {}",
        release.manifest.version,
        backup_path.display()
    );
    if let Err(e) = rotate_backups(&backups, &backup_path, config.update_backup_retention) {
        eprintln!("Update completed. Backup rotation needs attention. {e}");
    }
    Ok(())
}

fn rotate_backups(dir: &Path, current: &Path, keep: usize) -> Result<()> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path == current {
            continue;
        }
        let Some(stem) = path
            .file_name()
            .and_then(|v| v.to_str())
            .and_then(|v| v.strip_prefix("before-v"))
            .and_then(|v| v.strip_suffix(".tar.gz"))
        else {
            continue;
        };
        if !stem.is_ascii() || stem.len() <= 37 {
            continue;
        }
        let (version, suffix) = stem.split_at(stem.len() - 37);
        if Version::parse(version).is_err()
            || !suffix.starts_with('-')
            || uuid::Uuid::parse_str(&suffix[1..]).is_err()
        {
            continue;
        }
        let file = fs::symlink_metadata(&path)?;
        if file.is_file() {
            files.push((file.modified()?, path));
        }
    }
    files.sort_unstable_by(|a, b| b.cmp(a));
    for (_, path) in files.into_iter().skip(keep.saturating_sub(1)) {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub async fn rollback(config: &Config) -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "Run solidmailer rollback as root"
    );
    ensure_schema(config).await?;
    let root = Path::new(INSTALL_ROOT);
    check_directory(root)?;
    let _lock = update_lock(root)?;
    let state: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join("update-state.json"))?)?;
    let previous = state["previous"]
        .as_str()
        .context("No previous release is recorded")?;
    let current = current_version(root)?;
    ensure!(
        previous != current,
        "The previous release is already active"
    );
    let path = root
        .join("releases")
        .join(format!("v{}", Version::parse(previous)?));
    check_directory(&path)?;
    let manifest = verified_manifest(
        &fs::read(path.join("manifest.json"))?,
        &fs::read(path.join("manifest.json.sig"))?,
        PUBLIC_KEY,
    )?;
    ensure!(
        manifest.database_schema == DATABASE_SCHEMA && manifest.version == previous,
        "The previous release has a different database compatibility generation"
    );
    let asset = manifest
        .assets
        .iter()
        .find(|asset| asset.target == target().unwrap_or_default())
        .context("Previous release target is unavailable")?;
    verify_file(&path.join("solidmailer"), &asset.binary_sha256)?;
    let service = Service::detect()?;
    service.run("stop").await?;
    if let Err(error) = async {
        if Version::parse(previous)? < Version::new(0,3,3) {
            let mut connection=crate::db::maintenance(config).await?;
            let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM protection_rules)
                OR EXISTS(SELECT FROM screening WHERE lock_scores OR cardinality(trusted_ips)>0 OR cardinality(denied_ips)>0 OR cardinality(disabled_groups)>0)
                OR EXISTS(SELECT FROM antivirus_policy WHERE active_pdf OR cardinality(extensions)>0 OR cardinality(mime_types)>0)")
                .fetch_one(&mut connection).await?;
            ensure!(!active,"Review and clear v0.3.3 protection overrides before rolling back to a release that cannot enforce them");
        }
        if Version::parse(previous)? < Version::new(0,3,0) {
            crate::components::check_rollback(config)?;
        }
        // Older workers cannot interpret outbound review state. Check after
        // draining the service so a new hold cannot race this decision.
        if Version::parse(previous)? < Version::new(0,2,7) {
            let mut connection=crate::db::maintenance(config).await?;
            let held:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM sender_guard WHERE paused_at IS NOT NULL)
                OR EXISTS(SELECT FROM queue WHERE status='pending' AND outbound_review IN ('flagged','cancel'))")
                .fetch_one(&mut connection).await?;
            ensure!(!held,"Resolve outbound holds in Admin → Spam and wait for cancellations before rolling back");
        }
        if Version::parse(previous)? < Version::new(0,2,8) {
            let mut connection=crate::db::maintenance(config).await?;
            let restricted:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM client_policy WHERE app_only OR cardinality(protocols)<7)
                OR EXISTS(SELECT FROM users WHERE client_app_only OR cardinality(client_protocols)<7)
                OR EXISTS(SELECT FROM app_passwords WHERE expires_at IS NOT NULL OR cardinality(protocols)<7)")
                .fetch_one(&mut connection).await?;
            ensure!(!restricted,"Remove scoped or expiring app credentials and restore default client policies before rolling back to a release without these controls");
        }
        if Version::parse(previous)? < Version::new(0,2,9) {
            let mut connection=crate::db::maintenance(config).await?;
            let active:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM antivirus_policy WHERE outbound OR internal OR webdav OR (started IS NOT NULL AND finished IS NULL))
                OR EXISTS(SELECT FROM quarantine WHERE antivirus_hold) OR EXISTS(SELECT FROM screening WHERE antivirus)")
                .fetch_one(&mut connection).await?;
            ensure!(!active,"Stop rescans, resolve antivirus holds and disable scanning before rolling back to a version without these controls");
        }
        activate(root, previous)?;
        service.run("start").await?;
        healthy(config, previous).await
    }
    .await
    {
        restore_service(&service, root, &current, config)
            .await
            .context("Rollback failed and the current service could not be restored")?;
        return Err(error.context("Rollback failed. The current release was restored"));
    }
    atomic_json(
        root,
        &serde_json::json!({"previous":current,"current":previous,"phase":"complete"}),
    )?;
    println!("Restored solidMailer {previous}");
    Ok(())
}

fn previous_state(root: &Path, current: &str) -> Option<serde_json::Value> {
    let path = root.join("update-state.json");
    let file = fs::symlink_metadata(&path).ok()?;
    if !file.is_file() || file.len() > 64 * 1024 {
        return None;
    }
    let state: serde_json::Value = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    let previous = state["previous"].as_str()?;
    (state["phase"] == "complete"
        && state["current"] == current
        && previous != current
        && Version::parse(previous).is_ok())
    .then_some(state)
}

async fn restore_service(
    service: &Service,
    root: &Path,
    version: &str,
    config: &Config,
) -> Result<()> {
    if current_version(root).as_deref().ok() != Some(version) {
        let _ = service.run("stop").await;
        activate(root, version)?;
    }
    service.run("start").await?;
    healthy(config, version).await
}

fn update_lock(root: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(root.join(".update.lock"))?;
    file.try_lock()
        .context("Another solidMailer update is running")?;
    Ok(file)
}
fn check_directory(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_dir()
            && !meta.file_type().is_symlink()
            && meta.uid() == 0
            && meta.mode() & 0o022 == 0,
        "Installation directory must be owned by root and must not be writable by other users: {}",
        path.display()
    );
    Ok(())
}

fn verify_file(path: &Path, expected: &str) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_file()
            && !metadata.file_type().is_symlink()
            && metadata.len() <= 256 * 1024 * 1024
            && metadata.uid() == 0
            && metadata.mode() & 0o022 == 0,
        "Invalid release file or permissions"
    );
    let mut file = File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
    }
    ensure!(
        hex::encode(hash.finalize()) == expected,
        "Release binary checksum mismatch"
    );
    Ok(())
}

fn stage(
    root: &Path,
    bytes: &[u8],
    signature: &[u8],
    archive: &Path,
    asset: &Asset,
) -> Result<PathBuf> {
    let manifest = verified_manifest(bytes, signature, PUBLIC_KEY)?;
    let signed = manifest
        .assets
        .iter()
        .find(|value| value.target == asset.target)
        .context("Missing release target")?;
    ensure!(
        signed.sha256 == asset.sha256 && signed.binary_sha256 == asset.binary_sha256,
        "Release asset does not match manifest"
    );
    verify_file(archive, &asset.sha256)?;
    let releases = root.join("releases");
    fs::create_dir_all(&releases)?;
    check_directory(&releases)?;
    let destination = releases.join(format!("v{}", manifest.version));
    if destination.exists() {
        check_directory(&destination)?;
        verify_file(&destination.join("solidmailer"), &asset.binary_sha256)?;
        return Ok(destination);
    }
    let temporary = tempfile::Builder::new()
        .prefix(".stage-")
        .tempdir_in(&releases)?;
    extract(archive, temporary.path())?;
    verify_file(&temporary.path().join("solidmailer"), &asset.binary_sha256)?;
    fs::set_permissions(
        temporary.path().join("solidmailer"),
        fs::Permissions::from_mode(0o755),
    )?;
    for (name, data) in [("manifest.json", bytes), ("manifest.json.sig", signature)] {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(temporary.path().join(name))?;
        file.write_all(data)?;
        file.sync_all()?;
    }
    fs::set_permissions(temporary.path(), fs::Permissions::from_mode(0o755))?;
    File::open(temporary.path())?.sync_all()?;
    fs::rename(temporary.path(), &destination)?;
    File::open(&releases)?.sync_all()?;
    Ok(destination)
}

fn extract(archive: &Path, destination: &Path) -> Result<()> {
    let decoder = flate2::read::GzDecoder::new(File::open(archive)?);
    let mut archive = tar::Archive::new(decoder.take(300 * 1024 * 1024));
    let mut found = HashSet::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let components: Vec<_> = path.components().collect();
        ensure!(
            components.len() == 1
                && matches!(components[0], Component::Normal(_))
                && entry.header().entry_type().is_file(),
            "Release archive contains an unsafe path or entry type"
        );
        let name = path.to_str().context("Invalid archive path encoding")?;
        ensure!(
            matches!(
                name,
                "solidmailer"
                    | "LICENSE"
                    | "THIRD-PARTY-NOTICES.txt"
                    | "README.md"
                    | "release-public-key.pem"
            ) && found.insert(name.to_string()),
            "Unexpected or duplicate archive entry"
        );
        let limit = if name == "solidmailer" {
            256 * 1024 * 1024
        } else if name == "THIRD-PARTY-NOTICES.txt" {
            16 * 1024 * 1024
        } else {
            1024 * 1024
        };
        ensure!(entry.size() <= limit, "Archive entry exceeds size limit");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o644)
            .open(destination.join(&path))?;
        let copied = std::io::copy(&mut entry, &mut file)?;
        ensure!(copied <= limit, "Archive entry exceeds size limit");
        file.sync_all()?;
    }
    ensure!(
        found.contains("solidmailer")
            && found.contains("LICENSE")
            && found.contains("THIRD-PARTY-NOTICES.txt"),
        "Release archive is missing required files"
    );
    Ok(())
}

fn current_version(root: &Path) -> Result<String> {
    check_directory(&root.join("releases"))?;
    let current = fs::canonicalize(root.join("current"))?;
    ensure!(
        current.parent() == Some(root.join("releases").as_path()),
        "Current binary is outside the release directory"
    );
    check_directory(&current)?;
    let name = current
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix('v'))
        .context("Invalid current release directory")?;
    let version = Version::parse(name)?;
    ensure!(
        version.to_string() == name,
        "Invalid release directory version"
    );
    Ok(name.to_string())
}

fn activate(root: &Path, version: &str) -> Result<()> {
    let version = Version::parse(version)?;
    let destination = root.join("releases").join(format!("v{version}"));
    check_directory(&destination)?;
    let temporary = root.join(format!(".current-{}", uuid::Uuid::new_v4()));
    symlink(format!("releases/v{version}"), &temporary)?;
    fs::rename(temporary, root.join("current"))?;
    File::open(root)?.sync_all()?;
    Ok(())
}

fn atomic_json(root: &Path, state: &serde_json::Value) -> Result<()> {
    let temporary = root.join(format!(".state-{}", uuid::Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(&serde_json::to_vec_pretty(state)?)?;
    file.sync_all()?;
    fs::rename(temporary, root.join("update-state.json"))?;
    File::open(root)?.sync_all()?;
    Ok(())
}

pub async fn restart(config: &Config) -> Result<()> {
    Service::detect()?.run("restart").await?;
    healthy(config, crate::VERSION).await
}
/// Only a verified manifest can make a version compatible. Render GitHub
/// release notes as plain text in the panel.
pub async fn catalog() -> Result<serde_json::Value> {
    use serde_json::{Value, json};
    let client = client()?;
    let releases: Vec<Value> = serde_json::from_slice(
        &small(
            &client,
            &format!("https://api.github.com/repos/{REPOSITORY}/releases?per_page=10"),
            2 * 1024 * 1024,
        )
        .await?,
    )?;
    let mut versions = Vec::new();
    for r in releases
        .iter()
        .filter(|r| r["draft"] == false && r["prerelease"] == false)
    {
        let Some(tag) = r["tag_name"].as_str() else {
            continue;
        };
        if let Some(version) = tag.strip_prefix('v').and_then(|v| Version::parse(v).ok()) {
            versions.push(json!({"version":version.to_string(),"published":r["published_at"],"changelog":r["body"].as_str().unwrap_or("").chars().take(16384).collect::<String>()}));
        }
    }
    let latest = available(None).await?;
    Ok(
        json!({"installed":crate::VERSION,"schema":DATABASE_SCHEMA,"target":target()?,"latest":latest.manifest.version,
        "newer":Version::parse(&latest.manifest.version)?>Version::parse(crate::VERSION)?,
        "compatible":latest.manifest.database_schema==DATABASE_SCHEMA,"versions":versions}),
    )
}

enum Service {
    Systemd,
    OpenRc,
}
impl Service {
    fn detect() -> Result<Self> {
        if Path::new("/run/systemd/system").is_dir() {
            Ok(Self::Systemd)
        } else if Path::new("/run/openrc").is_dir() {
            Ok(Self::OpenRc)
        } else {
            bail!("No supported service manager is running (systemd or OpenRC required)")
        }
    }
    async fn prepare(&self, release: &Path) -> Result<()> {
        if matches!(self, Self::OpenRc) {
            let setcap = ["/usr/sbin/setcap", "/sbin/setcap"]
                .into_iter()
                .find(|path| Path::new(path).is_file())
                .context("OpenRC updates require setcap from the system libcap tools")?;
            let output = Command::new(setcap)
                .arg("cap_net_bind_service=ep")
                .arg(release.join("solidmailer"))
                .output()
                .await?;
            ensure!(
                output.status.success(),
                "Cannot grant the verified binary permission to bind mail service ports"
            );
        }
        Ok(())
    }
    async fn run(&self, action: &str) -> Result<()> {
        let (program, args) = match self {
            Self::Systemd => ("/usr/bin/systemctl", vec![action, "solidmailer.service"]),
            Self::OpenRc => ("/sbin/rc-service", vec!["solidmailer", action]),
        };
        let output = tokio::time::timeout(
            Duration::from_secs(45),
            Command::new(program).args(args).kill_on_drop(true).output(),
        )
        .await
        .context("Service operation timed out")??;
        ensure!(
            output.status.success(),
            "Service {action} failed; inspect the solidmailer service journal"
        );
        Ok(())
    }
}

async fn healthy(config: &Config, version: &str) -> Result<()> {
    let mut address = config.http_bind;
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            std::net::Ipv4Addr::LOCALHOST.into()
        } else {
            std::net::Ipv6Addr::LOCALHOST.into()
        });
    }
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()?;
    for _ in 0..30 {
        if let Ok(response) = client.get(format!("http://{address}/healthz")).send().await {
            if response.status().is_success() {
                if let Ok(response) = client
                    .get(format!("http://{address}/api/status"))
                    .send()
                    .await
                {
                    if let Ok(status) = response.json::<serde_json::Value>().await {
                        if status["version"].as_str() == Some(version)
                            && (status["configured"] == false
                                || client
                                    .get(format!("http://{address}/readyz"))
                                    .send()
                                    .await
                                    .is_ok_and(|r| r.status().is_success()))
                        {
                            return Ok(());
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("The new service did not pass its health and version checks")
}

async fn ensure_schema(config: &Config) -> Result<()> {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect(&config.database_url)
        .await?;
    let generation: i32 =
        sqlx::query_scalar("SELECT database_schema FROM settings WHERE singleton")
            .fetch_one(&pool)
            .await?;
    pool.close().await;
    ensure!(
        generation == DATABASE_SCHEMA as i32,
        "The database compatibility generation cannot be updated or rolled back by this binary"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn backup_rotation_preserves_current_custom_and_linked_files() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let generated = || root.join(format!("before-v0.2.3-{}.tar.gz", uuid::Uuid::new_v4()));
        let current = generated();
        let old = generated();
        let unrelated = root.join("before-v0.2.3-personal.tar.gz");
        let link = generated();
        for path in [&current, &old, &unrelated] {
            fs::write(path, "test").unwrap();
        }
        std::os::unix::fs::symlink(&unrelated, &link).unwrap();
        rotate_backups(root, &current, 1).unwrap();
        assert!(current.exists() && unrelated.exists() && link.is_symlink());
        assert!(!old.exists());
    }
    #[test]
    fn only_a_completed_switch_to_the_active_release_is_a_rollback_point() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(previous_state(root, "0.2.2").is_none());
        let prior = serde_json::json!({"phase":"complete","previous":"0.2.1","current":"0.2.2","backup":"prior.tar.gz"});
        atomic_json(root, &prior).unwrap();
        assert_eq!(previous_state(root, "0.2.2"), Some(prior.clone()));
        assert!(previous_state(root, "0.2.0").is_none());
        let mut interrupted = prior.clone();
        interrupted["phase"] = serde_json::json!("switching");
        atomic_json(root, &interrupted).unwrap();
        assert!(previous_state(root, "0.2.2").is_none());
    }

    fn manifest() -> Manifest {
        Manifest {
            format: 1,
            repository: REPOSITORY.into(),
            version: "0.0.2".into(),
            database_schema: DATABASE_SCHEMA,
            assets: vec![Asset {
                target: "x86_64-unknown-linux-musl".into(),
                name: "solidmailer-v0.0.2-x86_64-unknown-linux-musl.tar.gz".into(),
                size: 100,
                sha256: "a".repeat(64),
                binary_sha256: "b".repeat(64),
            }],
        }
    }
    #[test]
    fn signatures_bind_every_manifest_field_and_enforce_versions() {
        // A test-only key; the production signing key never appears in source.
        let key = SigningKey::from_bytes(&[29; 32]);
        let bytes = serde_json::to_vec(&manifest()).unwrap();
        let signature = key.sign(&bytes).to_bytes();
        assert!(verified_manifest(&bytes, &signature, &key.verifying_key().to_bytes()).is_ok());
        let mut tampered = bytes.clone();
        tampered[15] ^= 1;
        assert!(verified_manifest(&tampered, &signature, &key.verifying_key().to_bytes()).is_err());
        assert!(verified_manifest(&bytes, &[0; 64], &key.verifying_key().to_bytes()).is_err());
        assert!(check_upgrade(&Version::new(0, 0, 3), &manifest()).is_err());
        assert!(check_upgrade(&Version::new(0, 0, 1), &manifest()).is_ok());
        let mut old_reader = manifest();
        old_reader.database_schema = DATABASE_SCHEMA - 1;
        let bytes = serde_json::to_vec(&old_reader).unwrap();
        let verified_old = verified_manifest(
            &bytes,
            &key.sign(&bytes).to_bytes(),
            &key.verifying_key().to_bytes(),
        )
        .unwrap();
        assert!(
            check_upgrade(&Version::new(0, 0, 1), &verified_old).is_err(),
            "a valid signature allowed an older reader generation"
        );
        let mut wrong = manifest();
        wrong.assets[0].name = "../solidmailer".into();
        let bytes = serde_json::to_vec(&wrong).unwrap();
        assert!(
            verified_manifest(
                &bytes,
                &key.sign(&bytes).to_bytes(),
                &key.verifying_key().to_bytes()
            )
            .is_err()
        );
    }
    #[test]
    fn archive_rejects_links_and_unknown_entries() {
        for name in ["solidmailer", "unexpected"] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("asset.tar.gz");
            let output = directory.path().join("out");
            fs::create_dir(&output).unwrap();
            let encoder = flate2::write::GzEncoder::new(
                File::create(&path).unwrap(),
                flate2::Compression::fast(),
            );
            let mut archive = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            header.set_mode(0o777);
            if name == "solidmailer" {
                header.set_entry_type(tar::EntryType::Symlink);
                header.set_link_name("/etc/passwd").unwrap();
            }
            header.set_cksum();
            archive
                .append_data(&mut header, name, std::io::empty())
                .unwrap();
            archive.into_inner().unwrap().finish().unwrap();
            assert!(extract(&path, &output).is_err());
            assert!(!output.join("solidmailer").exists());
        }
    }
}
