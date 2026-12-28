//! Maintenance of the local distribution packages, isolated from the web process.
use crate::{
    config::Config,
    core::{App, invalid},
    management::lock_admin,
    model::User,
};
use anyhow::{Context, Result, ensure};
use chrono::{NaiveDateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
};

const STATE: &str = "/opt/solidmailer/components.json";
const DATA: &str = "/var/lib/solidmailer";
const CLI: &str = "/opt/solidmailer/current/solidmailer";
const ACTIONS: [&str; 7] = [
    "disable",
    "enable",
    "check",
    "clamav",
    "rspamd",
    "postgresql",
    "solidmailer",
];

// Host integration is shipped in the signed binary. Use the same isolated
// system Python dependency as the installer, without site customizations.
pub fn run(config: &Path, action: &str, managed: &[String]) -> Result<()> {
    ensure!(
        rustix::process::geteuid().is_root(),
        "Run component maintenance as root"
    );
    ensure!(
        config == Path::new("/etc/solidmailer/config.toml")
            && std::env::current_exe()?.canonicalize()? == fs::canonicalize(CLI)?,
        "Component maintenance requires the active installed CLI and standard configuration"
    );
    if action == "scheduled" {
        let data = Path::new(DATA);
        let s = status(data)?;
        let now = Utc::now().timestamp();
        // Idle timer ticks shouldn't start an interpreter or connect to the database.
        if pending(data).is_none()
            && !tuning_pending(data)
            && s["running"].is_null()
            && s["sampled"]
                .as_i64()
                .is_some_and(|t| (0..900).contains(&(now - t)))
            && s["attempted"]
                .as_i64()
                .is_some_and(|t| t > 0 && (0..3600).contains(&(now - t)))
        {
            return Ok(());
        }
    }
    let config = Config::load(config)?;
    ensure!(
        config.data_dir == Path::new(DATA),
        "Component maintenance requires the installed data directory"
    );
    if action == "setup" && managed.iter().any(|label| label == "postgresql") {
        let url = url::Url::parse(&config.database_url)?;
        ensure!(
            matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
                && !url
                    .query_pairs()
                    .any(|(k, _)| matches!(k.as_ref(), "host" | "hostaddr" | "service")),
            "Only adopt an installer-provisioned local PostgreSQL 19 server"
        );
    }
    let mut child = Command::new("/usr/bin/python3")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/opt/solidmailer")
        .env("LC_ALL", "C")
        .env("HOME", "/root")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("NEEDRESTART_MODE", "l")
        .current_dir("/")
        .args(["-I", "-S", "-", action])
        .args(managed)
        .stdin(Stdio::piped())
        .spawn()
        .context("Start the Linux component worker")?;
    let result = child
        .stdin
        .take()
        .context("Component worker input")?
        .write_all(include_bytes!("components/host.py"));
    let status = child.wait()?;
    result?;
    ensure!(
        status.success(),
        "Component maintenance did not complete. Check the service log and Admin → System → Updates."
    );
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    action: String,
}

fn status(data: &Path) -> Result<Value> {
    if data != Path::new(DATA) || !Path::new(STATE).try_exists()? {
        return Ok(json!({}));
    }
    let meta = fs::symlink_metadata(STATE)?;
    ensure!(
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.len() <= 32768,
        "Unsafe component state"
    );
    Ok(serde_json::from_slice(&fs::read(STATE)?)?)
}

fn pending(data: &Path) -> Option<&'static str> {
    ACTIONS.into_iter().find(|action| {
        data.join(format!(".component-{action}"))
            .symlink_metadata()
            .is_ok()
    })
}

fn validate(state: &Value, action: &str, now: i64) -> Result<()> {
    ensure!(
        ACTIONS.contains(&action),
        invalid("Unknown component action")
    );
    ensure!(
        state["interval"].is_number(),
        invalid("Register the component worker from the server CLI first")
    );
    ensure!(
        state["running"].is_null(),
        invalid("Maintenance is in progress")
    );
    if action == "enable" {
        ensure!(
            state["security_supported"] == true,
            invalid("This distribution does not classify security updates")
        );
    }
    if !matches!(action, "disable" | "enable") {
        ensure!(
            state["requests"][action]
                .as_i64()
                .is_none_or(|t| t <= now - 900),
            invalid("Wait 15 minutes between checks for this component")
        );
    }
    if matches!(action, "clamav" | "rspamd" | "postgresql") {
        ensure!(
            state["repository_error"] != true
                && state["packages"]
                    .as_array()
                    .is_some_and(|rows| rows.iter().any(|row| row["name"] == action
                        && row["managed"] == true
                        && row["updatable"] == true)),
            invalid("Check for updates or use the system package manager")
        );
    }
    Ok(())
}

fn labels(state: &Value, key: &str) -> String {
    state["packages"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|row| row[key] == true)
        .filter_map(|row| match row["name"].as_str()? {
            "clamav" => Some("ClamAV"),
            "rspamd" => Some("Rspamd"),
            "postgresql" => Some("PostgreSQL"),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn check_rollback(config: &Config) -> Result<()> {
    let state = status(&config.data_dir)?;
    ensure!(
        state["automatic"] != true
            && state["running"].is_null()
            && pending(&config.data_dir).is_none(),
        "Finish component maintenance and turn off automatic security updates before rolling back below v0.3.0"
    );
    Ok(())
}

impl App {
    pub async fn components(&self, actor: &User) -> Result<Value> {
        self.require_admin(actor).await?;
        let mut state = status(&self.config.data_dir)?;
        state["pending"] = json!(
            pending(&self.config.data_dir)
                .or_else(|| tuning_pending(&self.config.data_dir).then_some("tune"))
        );
        state["installed"] = json!(crate::VERSION);
        let pg: String = sqlx::query_scalar("SHOW server_version")
            .fetch_one(&self.pool)
            .await?;
        state["database"] = json!(pg);
        let port: i32 = sqlx::query_scalar("SELECT rspamd_port FROM screening")
            .fetch_one(&self.pool)
            .await?;
        state["rspamd"] = json!(
            reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(2))
                .build()?
                .get(format!("http://127.0.0.1:{port}/ping"))
                .send()
                .await
                .is_ok_and(|r| r.status().is_success())
        );
        let probe = crate::antivirus::scanner_probe(&self.config.clamav_socket).await;
        state["clamav_version_hidden"] = json!(matches!(probe, Ok(None)));
        if let Ok(Some(version)) = probe {
            state["signature_published"] = json!(
                version
                    .split('/')
                    .nth(2)
                    .and_then(|v| NaiveDateTime::parse_from_str(v, "%a %b %e %T %Y").ok())
                    .map(|v| v.and_utc().timestamp())
            );
            state["clamav"] = json!(version);
        }
        Ok(state)
    }

    pub async fn request_component(&self, actor: &User, request: Request) -> Result<()> {
        self.require_admin(actor).await?;
        let action = request.action.as_str();
        let data = &self.config.data_dir;
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        validate(&status(data)?, action, Utc::now().timestamp())?;
        ensure!(
            pending(data).is_none() && !tuning_pending(data),
            invalid("Another request is pending")
        );
        // Commit the authorization and audit record before signalling the
        // privileged worker. No request payload is ever stored.
        crate::directory::audit(&mut tx, actor, "components.request", action).await?;
        tx.commit().await?;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(data.join(format!(".component-{action}")))
            .map_err(|_| invalid("Could not queue the component request"))?;
        Ok(())
    }

    pub(crate) async fn component_notifications(&self) -> Result<()> {
        let state = status(&self.config.data_dir)?;
        if state["interval"].is_null() {
            return Ok(());
        }
        let configured: bool = sqlx::query_scalar(
            "SELECT configured AND 'updates'=ANY(categories) FROM settings,operations",
        )
        .fetch_one(&self.pool)
        .await?;
        if !configured {
            return Ok(());
        }
        let available = labels(&state, "available");
        if !available.is_empty() && state["repository_error"] != true {
            self.alert(
                None,
                "Component updates",
                &format!("Updates available for {available}. Review System → Updates."),
            )
            .await?;
        }
        let unsupported = labels(&state, "unsupported");
        if !unsupported.is_empty() {
            self.alert(
                None,
                "Component support",
                &format!(
                    "Review missing or outdated components and vendor support for {unsupported}."
                ),
            )
            .await?;
        }
        if state["error"].is_string()
            || state["repository_error"] == true
            || state["sampled"]
                .as_i64()
                .is_some_and(|v| v < Utc::now().timestamp() - 86400)
        {
            self.alert(None,"Component maintenance","A component check failed or became overdue. Review System → Updates and the maintenance log.").await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maintenance_requests_are_limited_to_managed_targets() {
        let mut s = json!({"interval":1,"requests":{"check":1000},"packages":[{"name":"clamav","managed":true,"updatable":true},{"name":"rspamd","managed":false,"updatable":true}]});
        for name in [
            "",
            "clamav/update",
            "../update",
            "all",
            "scheduled",
            "setup",
            "enable",
            "rspamd",
            "postgresql",
            "check",
        ] {
            assert!(validate(&s, name, 1500).is_err());
        }
        assert!(validate(&s, "clamav", 1500).is_ok());
        assert!(validate(&s, "check", 1900).is_ok());
        s["running"] = json!("daily");
        assert!(validate(&s, "clamav", 1500).is_err());
        assert!(validate(&json!({}), "check", 1500).is_err());
    }
}

/// A closed set of empty marker names. The privileged adapter independently
/// enumerates the same values. It never parses a service-owned file.
#[derive(Deserialize)]
#[serde(tag = "engine", deny_unknown_fields)]
pub(crate) enum Tuning {
    #[serde(rename = "clamav")]
    Clam {
        recursion: u8,
        expanded: u16,
        threads: u8,
        checks: u8,
    },
    #[serde(rename = "rspamd")]
    Spam { workers: u8, resolver: u8 },
}
impl Tuning {
    fn marker(self) -> Result<(&'static str, String)> {
        match self {
            Self::Clam {
                recursion,
                expanded,
                threads,
                checks,
            } if [8, 12, 17, 24].contains(&recursion)
                && [100, 200, 300, 400].contains(&expanded)
                && [1, 2, 3, 4].contains(&threads)
                && [4, 8, 12, 24].contains(&checks) =>
            {
                Ok((
                    "clamav",
                    format!("clamav-{recursion}-{expanded}-{threads}-{checks}"),
                ))
            }
            Self::Spam { workers, resolver } if (1..=4).contains(&workers) && resolver <= 2 => {
                Ok(("rspamd", format!("rspamd-{workers}-{resolver}")))
            }
            _ => Err(invalid("Unsupported scanner configuration")),
        }
    }
}
fn tuning_pending(data: &Path) -> bool {
    fs::read_dir(data).is_ok_and(|mut list| {
        list.any(|e| {
            e.is_ok_and(|f| {
                f.file_name()
                    .as_encoded_bytes()
                    .starts_with(b".component-tune-")
            })
        })
    })
}
impl App {
    pub(crate) async fn tune_scanner(&self, actor: &User, options: Tuning) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        lock_admin(&mut tx, actor).await?;
        let (label, key) = options.marker()?;
        let data = &self.config.data_dir;
        let state = status(data)?;
        ensure!(
            state["managed"]
                .as_array()
                .is_some_and(|v| v.contains(&json!(label))),
            invalid("Only installer-managed scanners can be changed")
        );
        ensure!(
            state["running"].is_null() && pending(data).is_none() && !tuning_pending(data),
            invalid("Finish pending maintenance first")
        );
        ensure!(
            state["requests"]["tune"]
                .as_i64()
                .is_none_or(|t| t <= Utc::now().timestamp() - 900),
            invalid("Wait 15 minutes between scanner changes")
        );
        crate::directory::audit(&mut tx, actor, "protection.tune", &key).await?;
        tx.commit().await?;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(data.join(format!(".component-tune-{key}")))
            .map_err(|_| invalid("Could not request scanner configuration"))?;
        Ok(())
    }
}
