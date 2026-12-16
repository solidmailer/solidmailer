//! Measure the filesystem holding the actual destination, including separate
//! PostgreSQL/WAL mounts. Remote database storage is monitored by its operator.
use crate::{config::Config, core::CoreError, storage::DiskReserve};
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub(crate) struct Volume {
    path: PathBuf,
    total: u64,
    free: u64,
    available: bool,
    pub warning: bool,
}

fn measure(path: &Path) -> Result<(u64, u64)> {
    let stat =
        rustix::fs::statvfs(path).with_context(|| format!("Cannot measure {}", path.display()))?;
    Ok((
        stat.f_blocks.saturating_mul(stat.f_frsize),
        stat.f_bavail.saturating_mul(stat.f_frsize),
    ))
}
pub(crate) fn require(path: &Path, reserve: i32, bytes: u64) -> Result<()> {
    let (_, free) = measure(path)?;
    let needed = bytes.saturating_add((reserve.max(0) as u64) * 1024 * 1024);
    ensure!(
        free >= needed,
        anyhow::Error::new(CoreError::Quota)
            .context(DiskReserve)
            .context(format!(
                "Insufficient free space on {} ({needed} bytes required including reserve)",
                path.display()
            ))
    );
    Ok(())
}
pub(crate) fn mail_space(config: &Config, reserve: i32, bytes: u64) -> Result<()> {
    for path in std::iter::once(&config.data_dir).chain(&config.storage_volumes) {
        require(path, reserve, bytes)?;
    }
    Ok(())
}
pub(crate) fn status(config: &Config, threshold: i32) -> Vec<Volume> {
    let mut paths = vec![config.data_dir.clone()];
    paths.extend(config.storage_volumes.iter().cloned());
    let root = Path::new("/opt/solidmailer");
    for extra in [
        config.data_dir.join("backups"),
        root.to_owned(),
        root.join("backups"),
    ] {
        if extra.is_dir() {
            paths.push(extra);
        }
    }
    paths.sort();
    paths.dedup();
    paths
        .into_iter()
        .map(|path| match measure(&path) {
            Ok((total, free)) => Volume {
                path,
                total,
                free,
                available: true,
                warning: total == 0
                    || u128::from(total.saturating_sub(free)) * 100
                        >= u128::from(total) * threshold as u128,
            },
            Err(_) => Volume {
                path,
                total: 0,
                free: 0,
                available: false,
                warning: true,
            },
        })
        .collect()
}

/// Older installations did not save PostgreSQL mount points. Include the
/// conventional local roots without reading PGDATA as the mail account.
pub(crate) fn discover_local(config: &mut Config) {
    if !config.storage_volumes.is_empty() || config.data_dir != Path::new("/var/lib/solidmailer") {
        return;
    }
    let Ok(url) = url::Url::parse(&config.database_url) else {
        return;
    };
    if !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
        return;
    }
    let Ok(mounts) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return;
    };
    for mount in mounts
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().nth(4))
    {
        let path = Path::new(mount);
        if matches!(mount, "/" | "/var" | "/var/lib")
            || ["/var/lib/postgresql", "/var/lib/pgsql", "/var/lib/postgres"]
                .iter()
                .any(|base| path.starts_with(base))
        {
            if !mount.contains('\\')
                && !config.storage_volumes.iter().any(|p| p == path)
                && config.storage_volumes.len() < 16
            {
                config.storage_volumes.push(path.to_owned());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_mount_is_reported_and_cannot_admit_writes() {
        let d = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: d.path().to_owned(),
            storage_volumes: vec![d.path().join("unmounted")],
            ..Config::default()
        };
        let rows = status(&config, 100);
        assert!(
            rows.iter()
                .any(|row| row.path == config.storage_volumes[0] && !row.available && row.warning)
        );
        assert!(mail_space(&config, 0, 1).is_err());
        assert!(require(&config.data_dir, 0, u64::MAX).is_err());
    }
}
