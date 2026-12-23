mod pitr;
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use serde_json::json;
use solidmailer::{config::Config, core::App, management::UserUpdate, model::User};
use std::{
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing_subscriber::prelude::*;

#[derive(Parser)]
#[command(
    name = "solidmailer",
    version,
    about = "solidMailer server and management CLI"
)]
struct Cli {
    /// Path to the private server configuration.
    #[arg(long, global = true, default_value = "/etc/solidmailer/config.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show AI routes and usage, or apply a revisioned JSON policy from stdin.
    Ai {
        #[arg(long)]
        configure: bool,
    },
    /// Print build and source information.
    Version,
    /// Run the server in the foreground (normally managed by systemd or OpenRC).
    Serve,
    /// Create a server configuration. Read the database URL from SOLIDMAILER_DATABASE_URL.
    Init {
        #[arg(long, default_value = "/var/lib/solidmailer")]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8080")]
        http_bind: std::net::SocketAddr,
        /// Disable local Rspamd scanning at first setup.
        #[arg(long)]
        without_rspamd: bool,
        /// Disable local antivirus scanning at first setup.
        #[arg(long)]
        without_clamav: bool,
        /// Extra local mail storage mounts (PostgreSQL, WAL or tablespaces).
        #[arg(long)]
        storage_volume: Vec<PathBuf>,
    },
    /// Validate configuration and database connectivity.
    Check,
    /// Print the one-time setup token while the server is unconfigured.
    SetupToken,
    /// Print server, storage and queue status as JSON.
    Status,
    /// Drain connections and restart the installed service.
    Restart,
    /// Monitor server health, maintain PostgreSQL or configure alerts.
    #[command(subcommand)]
    System(SystemCommand),
    /// Schedule, run, verify and recover encrypted backups.
    #[command(subcommand)]
    Snapshots(SnapshotCommand),
    /// Archive PostgreSQL WAL and stage point-in-time recovery as the cluster owner.
    #[command(subcommand)]
    Pitr(pitr::Action),
    /// Transfer messages, accounts, contacts and calendars.
    #[command(subcommand)]
    Migrate(MigrationCommand),
    /// Verify and decrypt an encrypted backup offline.
    UnlockBackup {
        source: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Inspect panel access, DNS records, TLS, queues and database status.
    Doctor {
        /// Check just the panel, without external DNS queries.
        #[arg(long)]
        panel: bool,
        /// Allow local management HTTPS for 30 minutes. Preserves sign-in requirements.
        #[arg(long)]
        recover_panel: bool,
    },
    /// Review client access. Apply a policy from JSON on stdin or revoke a mailbox's app passwords.
    ClientAccess {
        #[arg(long)]
        mailbox: Option<String>,
        #[arg(long, conflicts_with = "revoke_all")]
        apply: bool,
        #[arg(long, requires = "mailbox")]
        revoke_all: bool,
        /// Revoke one app password by its ID.
        #[arg(long,requires="mailbox",conflicts_with_all=["revoke_all","apply"])]
        revoke: Option<uuid::Uuid>,
    },
    /// Inspect diagnostics for a domain, or save settings and run checks from JSON on stdin.
    Diagnostics {
        domain: String,
        #[arg(long)]
        run: bool,
    },
    /// Inspect local antivirus, apply a JSON policy or run an administrator action.
    Antivirus {
        #[arg(long, conflicts_with = "action")]
        apply: bool,
        #[arg(value_enum)]
        action: Option<solidmailer::antivirus::Action>,
    },
    /// Review outbound holds and per-mailbox spam learning.
    Guard {
        #[arg(long,conflicts_with_all=["resume","cancel","reset_learning"])]
        apply: bool,
        #[arg(long,conflicts_with_all=["cancel","reset_learning"])]
        resume: Option<String>,
        #[arg(long, conflicts_with = "reset_learning")]
        cancel: Option<String>,
        #[arg(long)]
        reset_learning: Option<String>,
    },
    /// Manage independent server administrators and local access recovery.
    #[command(subcommand)]
    Admin(AdminCommand),
    #[command(subcommand)]
    User(UserCommand),
    #[command(subcommand)]
    Domain(DomainCommand),
    #[command(subcommand)]
    Alias(AliasCommand),
    /// Manage automatic delivery destinations.
    #[command(subcommand)]
    Forward(ForwardCommand),
    #[command(subcommand)]
    Queue(QueueCommand),
    #[command(subcommand)]
    Tls(TlsCommand),
    /// Configure an optional extra password for the administration portal.
    #[command(subcommand)]
    ManagementAccess(ManagementAccessCommand),
    /// Control the administration panel independently of webmail and API keys.
    #[command(subcommand)]
    Webpanel(PanelCommand),
    /// Control all webmail sites, the standalone hostname and its browser password.
    #[command(subcommand)]
    Webmail(WebmailCommand),
    /// Monitor delivery and configure queue retries and sending limits.
    #[command(subcommand)]
    Traffic(TrafficCommand),
    /// Inspect outbound rules or apply one JSON rule from stdin.
    Routing {
        #[arg(long)]
        apply: bool,
    },
    /// List team mailboxes or apply one JSON grant from stdin.
    Teams {
        #[arg(long)]
        apply: bool,
    },
    /// Inspect or set expiry and recovery policy from JSON on stdin.
    Retention {
        #[arg(long)]
        apply: bool,
    },
    /// Search recently deleted messages or restore one to its original account.
    Deleted {
        #[arg(long, default_value = "")]
        search: String,
        #[arg(long)]
        restore: Option<uuid::Uuid>,
    },
    /// Inspect or configure a domain's certificate, DKIM and DNS automation.
    Automation {
        domain: String,
        #[arg(long)]
        apply: bool,
    },
    /// TLS policies, daily reporting and optional delivery relay.
    #[command(subcommand)]
    Transport(TransportCommand),
    /// Manage authentication checks, Rspamd, spam reports and quarantine.
    #[command(subcommand)]
    Spam(SpamCommand),
    /// Create a private PostgreSQL and server-configuration backup.
    Backup {
        #[arg(long)]
        output: PathBuf,
    },
    /// Validate or restore a full backup on a fresh, stopped installation.
    Restore {
        source: PathBuf,
        /// Required for encrypted .smbak snapshots.
        #[arg(long)]
        key: Option<PathBuf>,
        /// Write the checked backup to the empty destination, then run recovery.
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        uid_validity_floor: Option<u32>,
    },
    /// Complete an offline database/file restore and invalidate cached client state.
    Recover {
        /// Highest UIDVALIDITY issued by the source, if its clock moved backward.
        #[arg(long)]
        uid_validity_floor: Option<u32>,
    },
    /// Fetch and verify a GitHub release; apply an atomic update with a backup.
    Update {
        #[arg(long)]
        check: bool,
        #[arg(long, conflicts_with = "components")]
        version: Option<String>,
        /// Check or apply managed Linux package updates instead of a GitHub release.
        #[arg(long, conflicts_with = "release_dir")]
        components: bool,
        /// Register the daily component worker. Automatic upgrades start off.
        #[arg(long, requires="components", conflicts_with_all=["check","only","security","scheduled"])]
        setup: bool,
        /// Explicitly adopt locally installed components when registering the worker.
        #[arg(long, requires="setup", value_delimiter=',', value_parser=["clamav","rspamd","postgresql"])]
        manage: Vec<String>,
        /// Restrict a manual upgrade to one component.
        #[arg(long, requires="components", value_parser=["clamav","rspamd","postgresql"], conflicts_with_all=["check","security","scheduled"])]
        only: Option<String>,
        /// Automatically install classified scanner security updates on supported systems.
        #[arg(long, requires="components", value_parser=["on","off"], conflicts_with_all=["check","scheduled"])]
        security: Option<String>,
        #[arg(long, requires = "components", hide = true, conflicts_with = "check")]
        scheduled: bool,
        /// Apply a locally supplied release bundle verified with the pinned public key.
        #[arg(long)]
        release_dir: Option<PathBuf>,
    },
    /// Restore the previous binary within the same database compatibility generation.
    Rollback,
}

#[derive(Subcommand)]
enum AdminCommand {
    List,
    Add {
        username: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long, default_value = "")]
        recovery_email: String,
        #[arg(long)]
        password_stdin: bool,
    },
    Enable {
        username: String,
    },
    Disable {
        username: String,
    },
    /// Replace the password, enable the account, clear recovery email and TOTP and revoke sessions.
    Recover {
        username: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Clear a lost authenticator and revoke console sessions for a username or delegated mailbox.
    ResetFactor {
        login: String,
    },
}
#[derive(Subcommand)]
enum UserCommand {
    /// Recover a locked-out mailbox locally and sign out browser sessions.
    ResetTotp {
        email: String,
    },
    /// Choose the primary address or a permitted alias for new webmail messages.
    Sender {
        email: String,
        address: String,
    },
    /// Update an account display name or quota in bytes.
    Edit {
        email: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        quota: Option<i64>,
    },
    /// Rename within a domain, revoking credentials. Optionally keep the original as an alias.
    Rename {
        email: String,
        new_address: String,
        #[arg(long)]
        retain_alias: bool,
    },
    /// Permanently remove a suspended mailbox. Repeat the address with --confirm.
    Delete {
        email: String,
        #[arg(long)]
        confirm: String,
    },
    /// Print Sieve and vacation settings, or replace them using JSON on stdin.
    Rules {
        email: String,
        #[arg(long)]
        set: bool,
    },
    List,
    Add {
        email: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long, default_value_t = 1073741824i64)]
        quota: i64,
        #[arg(long)]
        password_stdin: bool,
    },
    Password {
        email: String,
        #[arg(long)]
        password_stdin: bool,
    },
    Disable {
        email: String,
    },
    Enable {
        email: String,
    },
}
#[derive(Subcommand)]
enum DomainCommand {
    /// Delegate management to an ordinary user or revoke the grant.
    Admin {
        domain: String,
        email: String,
        #[arg(long)]
        revoke: bool,
    },
    /// Set plus addressing or choose an active catch-all address (off disables it).
    Routing {
        domain: String,
        #[arg(long)]
        plus: Option<bool>,
        #[arg(long)]
        catch_all: Option<String>,
    },
    List,
    Add {
        name: String,
        /// Send postmaster and abuse here. Defaults to the first mailbox created on this domain.
        #[arg(long)]
        deliver_to: Option<String>,
    },
    /// Remove an empty domain. Repeat its name with --confirm.
    Remove {
        name: String,
        #[arg(long)]
        confirm: String,
    },
}
#[derive(Subcommand)]
enum ForwardCommand {
    /// Deliver a test message through a verified forwarding route.
    Test {
        address: String,
    },
    List,
    /// Set up to ten targets. External addresses receive a verification code.
    Set {
        address: String,
        #[arg(required = true)]
        destinations: Vec<String>,
        #[arg(long)]
        standalone: bool,
        #[arg(long)]
        keep_copy: bool,
    },
    /// Read the destination confirmation code from stdin.
    Verify {
        address: String,
        destination: String,
    },
    Remove {
        address: String,
        #[arg(long)]
        standalone: bool,
    },
}
#[derive(Subcommand)]
enum AliasCommand {
    /// Replace the owner, receive and send permissions and optional RFC 3339 expiration.
    Set {
        address: String,
        email: String,
        #[arg(long)]
        no_receive: bool,
        #[arg(long)]
        no_send: bool,
        #[arg(long)]
        expires: Option<chrono::DateTime<chrono::Utc>>,
    },
    List,
    Add {
        address: String,
        email: String,
    },
    Remove {
        address: String,
    },
}
#[derive(Subcommand)]
enum QueueCommand {
    List {
        #[arg(long, default_value = "all")]
        view: String,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    Restore {
        id: uuid::Uuid,
    },
    Retry {
        id: uuid::Uuid,
    },
}
#[derive(Subcommand)]
enum TlsCommand {
    Status,
    Import {
        certificate: PathBuf,
        private_key: PathBuf,
    },
    Renew,
}

#[derive(Subcommand)]
enum TrafficCommand {
    Status,
    Stats,
    /// Set recipient limits for a mailbox or a domain. Zero is unlimited.
    Limit {
        target: String,
        #[arg(long)]
        hourly: i32,
        #[arg(long)]
        daily: i32,
    },
    /// Configure retry and storage policy. Omitted values remain unchanged.
    Configure {
        #[arg(long)]
        retry_minutes: Option<i32>,
        #[arg(long)]
        max_retry_minutes: Option<i32>,
        #[arg(long)]
        expire_hours: Option<i32>,
        #[arg(long)]
        recovery_days: Option<i32>,
        #[arg(long)]
        tracking_days: Option<i32>,
        #[arg(long)]
        reserve_mib: Option<i32>,
        #[arg(long)]
        storage_warning_percent: Option<i32>,
    },
    Track {
        #[arg(default_value = "")]
        query: String,
    },
    Audit {
        #[arg(default_value = "")]
        query: String,
    },
}
#[derive(Subcommand)]
enum MigrationCommand {
    /// Read one source and destination as JSON from stdin. Repeat sync while more is true.
    Wizard {
        #[arg(long)]
        discover: bool,
    },
    /// Review copy and verification results without credentials.
    Sources,
    Status,
    Import {
        #[arg(value_enum)]
        format: solidmailer::migration::Format,
        file: PathBuf,
        #[arg(long)]
        mailbox: Option<String>,
        #[arg(long, default_value = "INBOX")]
        folder: String,
        #[arg(long)]
        resume: Option<uuid::Uuid>,
    },
    Export {
        #[arg(value_parser=["mbox","eml"])]
        format: String,
        output: PathBuf,
        #[arg(long)]
        mailbox: String,
        #[arg(long, default_value = "INBOX")]
        folder: String,
    },
    Imap {
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = 993)]
        port: u16,
        #[arg(long)]
        username: String,
        #[arg(long)]
        mailbox: String,
        #[arg(long, default_value = "INBOX")]
        source_folder: String,
        #[arg(long, default_value = "INBOX")]
        folder: String,
        #[arg(long)]
        password_stdin: bool,
        #[arg(long)]
        resume: Option<uuid::Uuid>,
    },
}
#[derive(Subcommand)]
enum SnapshotCommand {
    Status,
    Configure {
        file: PathBuf,
    },
    Create,
    Verify {
        snapshot: uuid::Uuid,
    },
    Restore {
        snapshot: uuid::Uuid,
        mailbox: String,
    },
}
#[derive(Subcommand)]
enum SystemCommand {
    Hosts,
    ConsoleHost {
        #[arg(default_value = "")]
        hostname: String,
        #[arg(long)]
        management_port_only: bool,
    },
    Site {
        file: PathBuf,
    },
    RemoveSite {
        hostname: String,
    },
    Certificates,
    Certificate {
        hostname: String,
        file: PathBuf,
    },
    Monitor,
    Analyze,
    Notifications,
    Updates,
    Channels {
        file: PathBuf,
    },
    TestDelivery {
        email: String,
    },
}
#[derive(Subcommand)]
enum TransportCommand {
    Status,
    Configure {
        file: PathBuf,
    },
    Publish {
        domain: String,
        #[arg(value_parser=["testing","enforce","none"])]
        mode: String,
        #[arg(long, default_value_t = 86400)]
        max_age: i32,
        #[arg(long)]
        reports: bool,
    },
}
#[derive(Subcommand)]
enum SpamCommand {
    Status,
    Reputation {
        domain: String,
    },
    Dkim {
        domain: String,
        #[arg(value_parser=["stage","activate","cancel"])]
        action: String,
    },
    ImportReport {
        domain: String,
        file: PathBuf,
    },
    /// Apply a JSON policy as printed by "spam status".
    Configure {
        file: PathBuf,
    },
    Rspamd {
        #[arg(value_parser=clap::value_parser!(bool),action=clap::ArgAction::Set)]
        enabled: bool,
        #[arg(long, default_value_t = 11333)]
        port: i32,
    },
    Reports,
    Quarantine {
        #[arg(default_value = "")]
        query: String,
    },
    Release {
        id: uuid::Uuid,
    },
    Discard {
        id: uuid::Uuid,
    },
}
#[derive(Subcommand)]
enum PanelCommand {
    /// Display the policy and any temporary access deadline.
    Status,
    /// Resume the saved listener policy or select an explicit mode.
    Enable {
        #[arg(long, value_enum)]
        mode: Option<ActiveMode>,
        /// Disable the panel again after this duration (e.g. 30m, 2h, at most 24h).
        #[arg(long="for", value_parser=panel_duration)]
        duration: Option<u32>,
    },
    /// End all administration sessions and close every panel route.
    Disable,
}
#[derive(Clone, Copy, clap::ValueEnum)]
enum ActiveMode {
    Public,
    Restricted,
    Local,
}
fn panel_duration(input: &str) -> Result<u32, String> {
    let (value, scale) = if let Some(v) = input.strip_suffix('m') {
        (v, 60)
    } else if let Some(v) = input.strip_suffix('h') {
        (v, 3600)
    } else if let Some(v) = input.strip_suffix('s') {
        (v, 1)
    } else {
        return Err("Use a duration such as 30m or 2h".into());
    };
    value
        .parse::<u32>()
        .ok()
        .and_then(|v| v.checked_mul(scale))
        .filter(|s| (1..=86400).contains(s))
        .ok_or_else(|| "Use a duration between 1s and 24h".into())
}

#[derive(Subcommand)]
enum WebmailCommand {
    /// Enable webmail on its saved hostnames.
    Enable,
    /// Turn off all webmail sites and end webmail sessions.
    Disable,
    /// Display the current webmail address and browser password status.
    Status,
    /// Use a dedicated hostname. Supplying a username sets a browser password.
    Set {
        hostname: String,
        #[arg(long)]
        username: Option<String>,
        #[arg(long, requires = "username")]
        password_stdin: bool,
    },
    /// Remove the shared browser password while keeping the webmail hostname.
    DisableGate,
    /// Return webmail to the main server and remove the shared password.
    UseServer,
}

#[derive(Subcommand)]
enum ManagementAccessCommand {
    /// Print whether the additional management gate is enabled.
    Status,
    /// Set separate gate credentials; existing gate sessions are revoked.
    Enable {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password_stdin: bool,
    },
    /// Disable the gate locally, including when its password has been lost.
    Disable,
}

#[derive(Default)]
struct Inputs {
    config: Option<Config>,
    password: Option<String>,
    tls: Option<(String, String)>,
}

fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(io::stderr)
                .with_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| "solidmailer=info".into()),
                ),
        )
        .with(solidmailer::logging::CaptureLayer.with_filter(
            tracing_subscriber::filter::filter_fn(|metadata| {
                metadata.target().starts_with("solidmailer::")
            }),
        ))
        .init();
    let cli = Cli::parse();
    if let Command::Pitr(action) = cli.command {
        return pitr::run(action);
    }
    if let Command::Update {
        components: true,
        check,
        setup,
        manage,
        only,
        security,
        scheduled,
        ..
    } = &cli.command
    {
        let action = if *setup {
            "setup"
        } else if *scheduled {
            "scheduled"
        } else if *check {
            "check"
        } else if let Some(value) = security {
            if value == "on" { "enable" } else { "disable" }
        } else {
            only.as_deref().unwrap_or("all")
        };
        return solidmailer::components::run(&cli.config, action, manage);
    }
    let mut inputs = Inputs::default();
    let data_operation = matches!(
        cli.command,
        Command::SetupToken
            | Command::Ai { .. }
            | Command::Status
            | Command::Doctor { .. }
            | Command::Webpanel(_)
            | Command::ClientAccess { .. }
            | Command::Diagnostics { .. }
            | Command::Antivirus { .. }
            | Command::Guard { .. }
            | Command::Admin(_)
            | Command::User(_)
            | Command::Domain(_)
            | Command::Alias(_)
            | Command::Forward(_)
            | Command::Queue(_)
            | Command::Tls(_)
            | Command::ManagementAccess(_)
            | Command::Webmail(_)
            | Command::Traffic(_)
            | Command::Routing { .. }
            | Command::Teams { .. }
            | Command::Retention { .. }
            | Command::Deleted { .. }
            | Command::Automation { .. }
            | Command::Transport(_)
            | Command::System(_)
            | Command::Snapshots(_)
            | Command::Migrate(_)
            | Command::Spam(_)
            | Command::Restore { .. }
            | Command::Recover { .. }
    );
    if data_operation && rustix::process::geteuid().is_root() {
        let config = Config::load(&cli.config)?;
        let metadata = std::fs::symlink_metadata(&config.data_dir)
            .context(if matches!(&cli.command, Command::Recover { .. }) {
                "Restored data directory is unavailable; restore private files before completing recovery"
            } else {
                "Server data directory is unavailable; start the service first"
            })?;
        ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "The server data path must be a real directory"
        );
        if metadata.uid() != 0 {
            // Read explicitly supplied root-private inputs before dropping privileges.
            // Complete the drop before constructing Tokio or any worker threads.
            match &cli.command {
                Command::Admin(
                    AdminCommand::Add { password_stdin, .. }
                    | AdminCommand::Recover { password_stdin, .. },
                )
                | Command::User(
                    UserCommand::Add { password_stdin, .. }
                    | UserCommand::Password { password_stdin, .. },
                ) => inputs.password = Some(new_password(*password_stdin)?),
                Command::Migrate(MigrationCommand::Imap { password_stdin, .. }) => {
                    inputs.password = Some(imap_password(*password_stdin)?)
                }
                Command::Webmail(WebmailCommand::Set {
                    username: Some(_),
                    password_stdin,
                    ..
                })
                | Command::ManagementAccess(ManagementAccessCommand::Enable {
                    password_stdin,
                    ..
                }) => {
                    inputs.password = Some(new_password(*password_stdin)?);
                }
                Command::Tls(TlsCommand::Import {
                    certificate,
                    private_key,
                }) => {
                    inputs.tls = Some((
                        std::fs::read_to_string(certificate)?,
                        std::fs::read_to_string(private_key)?,
                    ))
                }
                _ => {}
            }
            ensure!(
                std::fs::read_dir("/proc/self/task")?.count() == 1,
                "Cannot drop credentials after worker threads have started"
            );
            let uid = rustix::process::Uid::from_raw(metadata.uid());
            let gid = rustix::process::Gid::from_raw(metadata.gid());
            let scanner = solidmailer::config::scanner_group(
                metadata.uid(),
                metadata.gid(),
                &String::from_utf8_lossy(&std::fs::read("/etc/passwd").unwrap_or_default()),
                &String::from_utf8_lossy(&std::fs::read("/etc/group").unwrap_or_default()),
            );
            rustix::thread::set_thread_groups(scanner.as_slice())?;
            rustix::thread::set_thread_res_gid(gid, gid, gid)?;
            rustix::thread::set_thread_res_uid(uid, uid, uid)?;
            inputs.config = Some(config);
        }
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(cli, inputs))
}

fn load_config(path: &Path, inputs: &Inputs) -> Result<Config> {
    match &inputs.config {
        Some(config) => Ok(config.clone()),
        None => Config::load(path),
    }
}

async fn run(cli: Cli, mut inputs: Inputs) -> Result<()> {
    match cli.command {
        Command::Version => println!(
            "solidMailer {}\n{}\nAGPL-3.0-or-later",
            solidmailer::VERSION,
            solidmailer::SOURCE_URL
        ),
        Command::Init {
            data_dir,
            http_bind,
            without_rspamd,
            without_clamav,
            storage_volume,
        } => {
            let database_url = std::env::var("SOLIDMAILER_DATABASE_URL")
                .context("Set SOLIDMAILER_DATABASE_URL before creating the configuration")?;
            let config = Config {
                database_url,
                data_dir,
                http_bind,
                setup_rspamd: !without_rspamd,
                setup_clamav: !without_clamav,
                storage_volumes: storage_volume,
                ..Config::default()
            };
            config.validate()?;
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o640)
                .open(&cli.config)
                .with_context(|| {
                    format!(
                        "Cannot create {}; an existing configuration is preserved",
                        cli.config.display()
                    )
                })?;
            file.write_all(toml::to_string_pretty(&config)?.as_bytes())?;
            file.sync_all()?;
            println!("Configuration created: {}", cli.config.display());
        }
        Command::SetupToken => {
            let config = load_config(&cli.config, &inputs)?;
            let token=std::fs::read_to_string(config.data_dir.join("bootstrap-token")).context("No setup token is present; start the service or check whether setup is already complete")?;
            print!("{token}");
        }
        Command::Check => {
            let config = load_config(&cli.config, &inputs)?;
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(1)
                .acquire_timeout(std::time::Duration::from_secs(10))
                .connect(&config.database_url)
                .await?;
            let version: String = sqlx::query_scalar("SHOW server_version")
                .fetch_one(&pool)
                .await?;
            pool.close().await;
            println!("Configuration and PostgreSQL {version} are available");
        }
        Command::Update {
            check,
            version,
            release_dir,
            ..
        } => {
            let config = load_config(&cli.config, &inputs)?;
            solidmailer::update::update(
                &config,
                &cli.config,
                version.as_deref(),
                check,
                release_dir.as_deref(),
            )
            .await?;
        }
        Command::UnlockBackup {
            source,
            key,
            output,
        } => solidmailer::snapshots::unlock(&source, &key, &output)?,
        Command::Restart => {
            solidmailer::update::restart(&load_config(&cli.config, &inputs)?).await?
        }
        Command::Rollback => {
            let config = load_config(&cli.config, &inputs)?;
            solidmailer::update::rollback(&config).await?;
        }
        Command::Restore {
            source,
            key,
            apply,
            uid_validity_floor,
        } => {
            let config = load_config(&cli.config, &inputs)?;
            match solidmailer::snapshots::restore_server(
                &config,
                &source,
                key.as_deref(),
                apply,
                uid_validity_floor,
            )
            .await?
            {
                None => println!(
                    "Backup and empty destination verified. Repeat with --apply to restore."
                ),
                Some(report) => {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                    println!(
                        "Recovery complete. Review restored-config.toml in the data directory against the installed configuration. Run solidmailer check, start the service and review held deliveries."
                    );
                }
            }
        }
        Command::Recover { uid_validity_floor } => {
            let config = load_config(&cli.config, &inputs)?;
            let report = solidmailer::recovery::complete(&config, uid_validity_floor).await?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        command => {
            let config = load_config(&cli.config, &inputs)?;
            if let Command::Backup { output } = command {
                solidmailer::backup::create(&config, &cli.config, &output).await?;
                println!("Backup created: {}", output.display());
                return Ok(());
            }
            let app = App::open(config).await?;
            if let Command::Serve = command {
                return solidmailer::server::run(app).await;
            }
            execute(app.clone(), command, &mut inputs).await?;
            app.pool.close().await;
        }
    }
    Ok(())
}

async fn administrator(app: &App) -> Result<User> {
    app.first_admin().await
}

async fn account(app: &App, email: &str) -> Result<User> {
    let email = solidmailer::config::email(email)?;
    sqlx::query_as(
        "SELECT id,COALESCE(sync_identity,id) AS sync_id,email,display_name,role,active,quota_bytes,change_seq FROM users WHERE email=$1",
    )
    .bind(email)
    .fetch_optional(&app.pool)
    .await?
    .context("Account not found")
}

fn imap_password(stdin: bool) -> Result<String> {
    if !stdin {
        return Ok(rpassword::prompt_password("Source IMAP password: ")?);
    }
    let mut value = String::new();
    io::stdin().take(2051).read_to_string(&mut value)?;
    Ok(value.trim_end_matches(['\r', '\n']).to_string())
}

fn new_password(stdin: bool) -> Result<String> {
    let password = if stdin {
        let mut password = String::new();
        io::stdin().take(1026).read_to_string(&mut password)?;
        password.trim_end_matches(['\r', '\n']).to_string()
    } else {
        let password = rpassword::prompt_password("New password: ")?;
        ensure!(
            password == rpassword::prompt_password("Confirm password: ")?,
            "Passwords do not match"
        );
        password
    };
    ensure!(
        (12..=1024).contains(&password.len()),
        "Password must contain 12 to 1024 bytes"
    );
    Ok(password)
}

async fn execute(app: Arc<App>, command: Command, inputs: &mut Inputs) -> Result<()> {
    match command {
        Command::Admin(command) => match command {
            AdminCommand::Recover {
                username,
                password_stdin,
            } => {
                let password = match inputs.password.take() {
                    Some(p) => p,
                    None => new_password(password_stdin)?,
                };
                app.recover_admin_locally(&username, password).await?;
                println!(
                    "Password replaced. Sessions, authenticator and recovery address cleared."
                );
            }
            AdminCommand::ResetFactor { login } => {
                app.reset_factor_locally(&login).await?;
                println!("Authenticator and console sessions cleared.");
            }
            AdminCommand::List => println!(
                "{}",
                serde_json::to_string_pretty(
                    &app.administrators(&administrator(&app).await?).await?
                )?
            ),
            AdminCommand::Add {
                username,
                name,
                recovery_email,
                password_stdin,
            } => {
                let password = match inputs.password.take() {
                    Some(p) => p,
                    None => new_password(password_stdin)?,
                };
                let id = app
                    .add_admin(
                        &administrator(&app).await?,
                        solidmailer::console::NewAdmin {
                            username,
                            display_name: name,
                            password,
                            recovery_email,
                        },
                    )
                    .await?;
                println!("Administrator created ({id})");
            }
            AdminCommand::Enable { username } => {
                app.set_admin_active_locally(&username, true).await?
            }
            AdminCommand::Disable { username } => {
                app.set_admin_active_locally(&username, false).await?
            }
        },
        Command::Migrate(command) => {
            let actor = administrator(&app).await?;
            let result = match command {
                MigrationCommand::Wizard { discover } => {
                    app.wizard(
                        &actor,
                        serde_json::from_reader(io::stdin().take(16384))?,
                        discover,
                    )
                    .await?
                }
                MigrationCommand::Sources => json!(app.migration_sources(&actor).await?),
                MigrationCommand::Status => json!(app.migrations(&actor).await?),
                MigrationCommand::Import {
                    format,
                    file,
                    mailbox,
                    folder,
                    resume,
                } => {
                    let owner = if let Some(address) = mailbox {
                        Some(account(&app, &address).await?.id)
                    } else {
                        None
                    };
                    json!({"job":app.migrate_file(&actor,owner,format,&file,&folder,resume).await?})
                }
                MigrationCommand::Export {
                    format,
                    output,
                    mailbox,
                    folder,
                } => {
                    let owner = account(&app, &mailbox).await?;
                    json!({"count":app.export_mail(&actor,owner.id,&folder,&output,format=="mbox").await?})
                }
                MigrationCommand::Imap {
                    host,
                    port,
                    username,
                    mailbox,
                    source_folder,
                    folder,
                    password_stdin,
                    resume,
                } => {
                    let owner = account(&app, &mailbox).await?;
                    let password = match inputs.password.take() {
                        Some(p) => p,
                        None => imap_password(password_stdin)?,
                    };
                    let source = solidmailer::migration::ImapSource {
                        host,
                        port,
                        username,
                        password: zeroize::Zeroizing::new(password),
                        folder: source_folder,
                    };
                    json!({"job":app.migrate_imap(&actor,owner.id,source,&folder,resume).await?})
                }
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Snapshots(command) => {
            use solidmailer::snapshots::Request as Task;
            let actor = administrator(&app).await?;
            match command {
                SnapshotCommand::Status => (),
                SnapshotCommand::Configure { file } => {
                    app.backup_schedule(&actor, serde_json::from_slice(&std::fs::read(file)?)?)
                        .await?
                }
                action => {
                    let task = match action {
                        SnapshotCommand::Create => Task::Create,
                        SnapshotCommand::Verify { snapshot } => Task::Verify { snapshot },
                        SnapshotCommand::Restore { snapshot, mailbox } => {
                            Task::Restore { snapshot, mailbox }
                        }
                        _ => unreachable!(),
                    };
                    app.queue_backup(&actor, task).await?;
                    app.run_backup_jobs().await?;
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.backup_status(&actor).await?)?
            );
        }
        Command::System(command) => {
            let actor = administrator(&app).await?;
            let result = match command {
                SystemCommand::Hosts => app.browser_hosts(&actor).await?,
                SystemCommand::ConsoleHost {
                    hostname,
                    management_port_only,
                } => {
                    app.set_console_host(
                        &actor,
                        solidmailer::hosts::ConsoleHost {
                            hostname,
                            public_https: !management_port_only,
                        },
                    )
                    .await?;
                    app.browser_hosts(&actor).await?
                }
                SystemCommand::Site { file } => {
                    app.save_web_host(&actor, serde_json::from_slice(&std::fs::read(file)?)?)
                        .await?;
                    app.browser_hosts(&actor).await?
                }
                SystemCommand::RemoveSite { hostname } => {
                    app.remove_web_host(&actor, &hostname).await?;
                    app.browser_hosts(&actor).await?
                }
                SystemCommand::Certificates => {
                    solidmailer::tls::TlsManager::open(&app.config)
                        .await?
                        .certificates(&app, &actor)
                        .await?
                }
                SystemCommand::Certificate { hostname, file } => {
                    let tls = solidmailer::tls::TlsManager::open(&app.config).await?;
                    tls.certificate_action(
                        &app,
                        &actor,
                        &hostname,
                        serde_json::from_slice(&std::fs::read(file)?)?,
                    )
                    .await?;
                    tls.certificates(&app, &actor).await?
                }
                SystemCommand::Analyze => {
                    app.maintain_database(&actor).await?;
                    app.monitor(&actor).await?
                }
                SystemCommand::Monitor => app.monitor(&actor).await?,
                SystemCommand::Updates => {
                    let mut catalog = solidmailer::update::catalog().await?;
                    catalog["components"] = app.components(&actor).await?;
                    catalog
                }
                SystemCommand::Notifications => app.notification_center(&actor).await?,
                SystemCommand::Channels { file } => {
                    app.set_channels(&actor, serde_json::from_slice(&std::fs::read(file)?)?)
                        .await?;
                    app.notification_center(&actor).await?
                }
                SystemCommand::TestDelivery { email } => {
                    app.test_delivery(&actor, &email).await?;
                    json!({"queued":true})
                }
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Routing { apply }
        | Command::Teams { apply }
        | Command::Retention { apply }
        | Command::Automation { apply, .. } => {
            let actor = administrator(&app).await?;
            fn input<T: serde::de::DeserializeOwned>() -> Result<T> {
                Ok(serde_json::from_reader(io::stdin().take(131072))?)
            }
            let value = match command {
                Command::Routing { .. } => {
                    if apply {
                        app.set_routing(&actor, input()?).await?;
                    }
                    app.routing(&actor).await?
                }
                Command::Teams { .. } => {
                    if apply {
                        app.change_team(&actor, true, input()?).await?;
                    }
                    json!(app.teams(&actor, true).await?)
                }
                Command::Retention { .. } => {
                    if apply {
                        app.set_retention(&actor, input()?).await?;
                    }
                    json!(app.retention().await?)
                }
                Command::Automation { domain, .. } => {
                    if apply {
                        app.set_automation(&actor, &domain, input()?).await?;
                    }
                    app.automation(&actor, &domain).await?
                }
                _ => unreachable!(),
            };
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
        Command::Deleted { search, restore } => {
            let actor = administrator(&app).await?;
            if let Some(id) = restore {
                app.recover_mail(&actor, id).await?;
                println!("Message restored to Inbox");
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&app.deleted_mail(&actor, &search).await?)?
                );
            }
        }
        Command::Transport(command) => {
            let actor = administrator(&app).await?;
            match command {
                TransportCommand::Status => (),
                TransportCommand::Configure { file } => {
                    app.set_transport(&actor, serde_json::from_slice(&std::fs::read(file)?)?)
                        .await?
                }
                TransportCommand::Publish {
                    domain,
                    mode,
                    max_age,
                    reports,
                } => {
                    app.set_domain_policy(
                        &actor,
                        &domain,
                        solidmailer::transport::DomainPolicy {
                            mode,
                            max_age,
                            reports,
                        },
                    )
                    .await?
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.transport_status(&actor).await?)?
            );
        }
        Command::Ai { configure } => {
            let actor = administrator(&app).await?;
            if configure {
                let mut data = zeroize::Zeroizing::new(Vec::new());
                io::stdin().take(16385).read_to_end(&mut data)?;
                ensure!(data.len() <= 16384, "AI settings must fit in 16 KiB");
                let update = serde_json::from_slice(&data)
                    .map_err(|_| anyhow::anyhow!("Invalid AI settings JSON"))?;
                app.ai_update(&actor, update).await?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.ai_admin(&actor).await?)?
            );
        }
        Command::Spam(command) => {
            let actor = administrator(&app).await?;
            let result = match command {
                SpamCommand::Reputation { domain } => app.reputation(&actor, &domain).await?,
                SpamCommand::Dkim { domain, action } => {
                    app.rotate_dkim(&actor, &domain, &action).await?
                }
                SpamCommand::ImportReport { domain, file } => {
                    app.import_aggregate(&actor, &domain, &std::fs::read(file)?)
                        .await?;
                    app.reputation(&actor, &domain).await?
                }
                SpamCommand::Status => json!(app.spam_settings(&actor).await?),
                SpamCommand::Reports => json!(app.spam_reports(&actor).await?),
                SpamCommand::Quarantine { query } => json!(app.quarantine(&actor, &query).await?),
                SpamCommand::Release { id } | SpamCommand::Discard { id } => {
                    app.review_spam(&actor, id, matches!(command, SpamCommand::Release { .. }))
                        .await?;
                    json!({"reviewed":id})
                }
                SpamCommand::Configure { file } => {
                    let input = serde_json::from_slice(&std::fs::read(file)?)?;
                    app.set_spam_settings(&actor, input).await?;
                    json!(app.spam_settings(&actor).await?)
                }
                SpamCommand::Rspamd { enabled, port } => {
                    let mut input = app.spam_settings(&actor).await?;
                    input.rspamd = enabled;
                    input.rspamd_port = port;
                    app.set_spam_settings(&actor, input).await?;
                    json!(app.spam_settings(&actor).await?)
                }
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Traffic(command) => {
            use solidmailer::traffic::{Limit, Policy, Search};
            let actor = administrator(&app).await?;
            let result = match command {
                TrafficCommand::Stats => app.mail_stats(&actor).await?,
                TrafficCommand::Status => app.traffic_settings(&actor).await?,
                TrafficCommand::Limit {
                    target,
                    hourly,
                    daily,
                } => {
                    app.set_send_limit(
                        &actor,
                        Limit {
                            target,
                            hourly,
                            daily,
                        },
                    )
                    .await?;
                    app.traffic_settings(&actor).await?
                }
                TrafficCommand::Configure {
                    retry_minutes,
                    max_retry_minutes,
                    expire_hours,
                    recovery_days,
                    tracking_days,
                    reserve_mib,
                    storage_warning_percent,
                } => {
                    let old: Policy = serde_json::from_value(
                        app.traffic_settings(&actor).await?["policy"].clone(),
                    )?;
                    let policy = Policy {
                        retry_minutes: retry_minutes.unwrap_or(old.retry_minutes),
                        max_retry_minutes: max_retry_minutes.unwrap_or(old.max_retry_minutes),
                        expire_hours: expire_hours.unwrap_or(old.expire_hours),
                        recovery_days: recovery_days.unwrap_or(old.recovery_days),
                        tracking_days: tracking_days.unwrap_or(old.tracking_days),
                        reserve_mib: reserve_mib.unwrap_or(old.reserve_mib),
                        storage_warning_percent: storage_warning_percent
                            .unwrap_or(old.storage_warning_percent),
                    };
                    app.update_traffic_policy(&actor, policy).await?;
                    json!(policy)
                }
                TrafficCommand::Track { query } => json!(
                    app.track_mail(
                        &actor,
                        Search {
                            query,
                            ..Default::default()
                        }
                    )
                    .await?
                ),
                TrafficCommand::Audit { query } => json!(
                    app.audit_history(
                        &actor,
                        Search {
                            query,
                            ..Default::default()
                        }
                    )
                    .await?
                ),
            };
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Command::Webpanel(command) => {
            use solidmailer::web_interfaces::Mode;
            match command {
                PanelCommand::Status => (),
                PanelCommand::Enable { mode, duration } => {
                    app.set_panel(
                        mode.map(|m| match m {
                            ActiveMode::Public => Mode::Public,
                            ActiveMode::Restricted => Mode::Restricted,
                            ActiveMode::Local => Mode::Local,
                        }),
                        duration,
                    )
                    .await?
                }
                PanelCommand::Disable => app.set_panel(Some(Mode::Disabled), None).await?,
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.web_interfaces().await?)?
            );
        }
        Command::Webmail(command) => {
            use solidmailer::management_access::WebmailUpdate;
            let current = app.webmail_access().await?;
            let update = match command {
                WebmailCommand::Enable | WebmailCommand::Disable => {
                    app.set_webmail_enabled(matches!(command, WebmailCommand::Enable))
                        .await?;
                    None
                }
                WebmailCommand::Status => None,
                WebmailCommand::Set {
                    hostname,
                    username,
                    password_stdin,
                } => {
                    let password = if username.is_some() {
                        Some(match inputs.password.take() {
                            Some(value) => value,
                            None => new_password(password_stdin)?,
                        })
                    } else {
                        None
                    };
                    ensure!(
                        !hostname.trim().is_empty(),
                        "Use webmail use-server to remove the standalone hostname"
                    );
                    Some(WebmailUpdate {
                        hostname,
                        enabled: username.is_some() || current.enabled,
                        username: username.unwrap_or_else(|| current.username.clone()),
                        password,
                    })
                }
                WebmailCommand::DisableGate | WebmailCommand::UseServer => Some(WebmailUpdate {
                    hostname: if matches!(command, WebmailCommand::UseServer) {
                        String::new()
                    } else {
                        current.hostname.clone()
                    },
                    enabled: false,
                    username: String::new(),
                    password: None,
                }),
            };
            let status = match update {
                Some(input) => app.set_webmail_access(None, input).await?,
                None => current,
            };
            let mut output = json!(status);
            output["enabled"] = app.web_interfaces().await?["webmail"].clone();
            output["gate_enabled"] = json!(status.enabled);
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        Command::ManagementAccess(command) => {
            let status = match command {
                ManagementAccessCommand::Status => app.management_access().await?,
                ManagementAccessCommand::Enable {
                    username,
                    password_stdin,
                } => {
                    let password = match inputs.password.take() {
                        Some(value) => value,
                        None => new_password(password_stdin)?,
                    };
                    app.set_management_access(
                        None,
                        solidmailer::management_access::Update {
                            enabled: true,
                            username,
                            password: Some(password),
                        },
                    )
                    .await?
                    .status
                }
                ManagementAccessCommand::Disable => {
                    app.set_management_access(
                        None,
                        solidmailer::management_access::Update {
                            enabled: false,
                            username: String::new(),
                            password: None,
                        },
                    )
                    .await?
                    .status
                }
            };
            println!("{}", serde_json::to_string_pretty(&status)?);
        }
        Command::Check => {
            let version: String = sqlx::query_scalar("SHOW server_version")
                .fetch_one(&app.pool)
                .await?;
            println!("Configuration and PostgreSQL {version} are available");
        }
        Command::ClientAccess {
            mailbox,
            apply,
            revoke_all,
            revoke,
        } => {
            let actor = administrator(&app).await?;
            let owner = if let Some(address) = mailbox {
                Some(account(&app, &address).await?.id)
            } else {
                None
            };
            if apply {
                app.set_client_access(
                    &actor,
                    owner,
                    serde_json::from_reader(io::stdin().take(16384))?,
                )
                .await?;
            }
            if revoke_all || revoke.is_some() {
                app.revoke_client_credentials(
                    &actor,
                    owner.context("Specify the mailbox")?,
                    revoke,
                )
                .await?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.client_access(&actor, owner).await?)?
            );
        }
        Command::Diagnostics { domain, run } => {
            let actor = administrator(&app).await?;
            if run {
                let mut p: solidmailer::diagnostics::Plan =
                    serde_json::from_reader(io::stdin().take(16384))?;
                p.domain = domain.clone();
                app.run_diagnostics(&actor, p).await?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.diagnostic_history(&actor, &domain).await?)?
            );
        }
        Command::Antivirus { apply, action } => {
            let actor = administrator(&app).await?;
            if apply {
                app.set_antivirus(&actor, serde_json::from_reader(io::stdin().take(16384))?)
                    .await?;
            }
            if let Some(action) = action {
                app.antivirus_action(&actor, action).await?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.antivirus_status(&actor).await?)?
            );
        }
        Command::Guard {
            apply,
            resume,
            cancel,
            reset_learning,
        } => {
            let actor = administrator(&app).await?;
            if apply {
                app.set_guard_policy(&actor, serde_json::from_reader(io::stdin().take(16384))?)
                    .await?;
            }
            if let Some(email) = resume.as_ref().or(cancel.as_ref()) {
                app.resolve_guard(&actor, account(&app, email).await?.id, cancel.is_some())
                    .await?;
            }
            if let Some(email) = reset_learning {
                app.reset_learning(&actor, account(&app, &email).await?.id)
                    .await?;
            }
            let mut state = app.guard_status(&actor).await?;
            state["learning"] = json!(app.learning_stats(&actor).await?);
            println!("{}", serde_json::to_string_pretty(&state)?);
        }
        Command::Doctor { panel: true, .. }
        | Command::Doctor {
            recover_panel: true,
            ..
        } => {
            if matches!(
                command,
                Command::Doctor {
                    recover_panel: true,
                    ..
                }
            ) {
                app.recover_panel().await?;
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&app.panel_diagnostics().await?)?
            );
        }
        Command::Status | Command::Doctor { .. } => {
            let settings = app.settings().await?;
            let pending: i64 = sqlx::query_scalar("SELECT active FROM spool_total")
                .fetch_one(&app.pool)
                .await?;
            let failed: i64 =
                sqlx::query_scalar("SELECT count(*) FROM queue WHERE status='failed'")
                    .fetch_one(&app.pool)
                    .await?;
            let version: String = sqlx::query_scalar("SHOW server_version")
                .fetch_one(&app.pool)
                .await?;
            let mut output = json!({"version":solidmailer::VERSION,"settings":settings,"database_version":version,"pending_deliveries":pending,"failed_deliveries":failed});
            output["direct_delivery_ipv6"] = json!(app.config.outbound_ipv6);
            if matches!(command, Command::Doctor { .. }) {
                output["web_interfaces"] = app.panel_diagnostics().await?;
            }
            if matches!(command, Command::Doctor { .. }) && settings.configured {
                let resolver = hickory_resolver::TokioResolver::builder_tokio()?.build()?;
                let ips = resolver
                    .lookup_ip(&settings.hostname)
                    .await
                    .map(|records| records.iter().map(|ip| ip.to_string()).collect::<Vec<_>>())
                    .map_err(|error| error.to_string());
                output["dns"] = json!({"addresses":ips});
                if !settings.primary_domain.is_empty() {
                    let mx = resolver
                        .mx_lookup(&settings.primary_domain)
                        .await
                        .map(|records| {
                            records
                                .answers()
                                .iter()
                                .filter_map(|record| match &record.data {
                                    hickory_resolver::proto::rr::RData::MX(record) => {
                                        Some(format!("{} {}", record.preference, record.exchange))
                                    }
                                    _ => None,
                                })
                                .collect::<Vec<_>>()
                        })
                        .map_err(|error| error.to_string());
                    let spf = resolver
                        .txt_lookup(&settings.primary_domain)
                        .await
                        .map(|records| {
                            records
                                .answers()
                                .iter()
                                .filter_map(|record| match &record.data {
                                    hickory_resolver::proto::rr::RData::TXT(record) => {
                                        Some(record.to_string())
                                    }
                                    _ => None,
                                })
                                .collect::<Vec<_>>()
                        })
                        .map_err(|error| error.to_string());
                    let dmarc = resolver
                        .txt_lookup(format!("_dmarc.{}", settings.primary_domain))
                        .await
                        .map(|records| {
                            records
                                .answers()
                                .iter()
                                .filter_map(|record| match &record.data {
                                    hickory_resolver::proto::rr::RData::TXT(record) => {
                                        Some(record.to_string())
                                    }
                                    _ => None,
                                })
                                .collect::<Vec<_>>()
                        })
                        .map_err(|error| error.to_string());
                    output["dns"]["mx"] = json!(mx);
                    output["dns"]["txt"] = json!(spf);
                    output["dns"]["dmarc"] = json!(dmarc);
                }
            }
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        Command::User(command) => {
            let admin = administrator(&app).await?;
            match command {
                UserCommand::Sender { email, address } => {
                    app.default_sender(&admin, account(&app, &email).await?.id, &address)
                        .await?
                }
                UserCommand::Edit { email, name, quota } => {
                    let u = account(&app, &email).await?;
                    app.update_user(
                        &admin,
                        u.id,
                        UserUpdate {
                            display_name: name.unwrap_or(u.display_name),
                            role: u.role,
                            active: u.active,
                            quota_bytes: quota.unwrap_or(u.quota_bytes),
                        },
                    )
                    .await?;
                }
                UserCommand::Rename {
                    email,
                    new_address,
                    retain_alias,
                } => {
                    app.rename_account(
                        &admin,
                        account(&app, &email).await?.id,
                        &new_address,
                        retain_alias,
                    )
                    .await?
                }
                UserCommand::Delete { email, confirm } => {
                    app.delete_account(&admin, account(&app, &email).await?.id, &confirm)
                        .await?
                }
                UserCommand::Rules { email, set } => {
                    let id = account(&app, &email).await?.id;
                    if set {
                        let data = serde_json::from_reader(io::stdin().take(131072))?;
                        app.set_rules(&admin, id, data).await?;
                    } else {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&app.rules(&admin, id).await?)?
                        );
                    }
                }
                UserCommand::List => println!(
                    "{}",
                    serde_json::to_string_pretty(&app.directory(&admin).await?)?
                ),
                UserCommand::Add {
                    email,
                    name,
                    quota,
                    password_stdin,
                } => {
                    let user = app
                        .create_user(
                            &admin,
                            &email,
                            &name,
                            match inputs.password.take() {
                                Some(password) => password,
                                None => new_password(password_stdin)?,
                            },
                            "user",
                            quota,
                        )
                        .await?;
                    println!("Created {} ({})", user.email, user.id);
                }
                UserCommand::ResetTotp { email } => app.reset_mail_factor(&admin, &email).await?,
                UserCommand::Password {
                    email,
                    password_stdin,
                } => {
                    let user = account(&app, &email).await?;
                    app.set_password(
                        &admin,
                        user.id,
                        match inputs.password.take() {
                            Some(password) => password,
                            None => new_password(password_stdin)?,
                        },
                    )
                    .await?;
                    println!(
                        "Password changed and existing credentials revoked for {}",
                        user.email
                    );
                }
                UserCommand::Enable { email } => set_active(&app, &admin, &email, true).await?,
                UserCommand::Disable { email } => set_active(&app, &admin, &email, false).await?,
            }
        }
        Command::Domain(command) => {
            let admin = administrator(&app).await?;
            match command {
                DomainCommand::Admin {
                    domain,
                    email,
                    revoke,
                } => {
                    app.set_delegate(&admin, &domain, account(&app, &email).await?.id, !revoke)
                        .await?
                }
                DomainCommand::Routing {
                    domain,
                    plus,
                    catch_all,
                } => {
                    let d = app
                        .domains(&admin)
                        .await?
                        .into_iter()
                        .find(|d| d.name == domain)
                        .context("Domain not found")?;
                    let target = match catch_all.as_deref() {
                        Some("off") => None,
                        Some(email) => Some(account(&app, email).await?.id),
                        None => d.catch_all,
                    };
                    app.domain_options(
                        &admin,
                        &domain,
                        solidmailer::directory::DomainOptions {
                            catch_all: target,
                            plus_addressing: plus.unwrap_or(d.plus_addressing),
                        },
                    )
                    .await?;
                }
                DomainCommand::List => println!(
                    "{}",
                    serde_json::to_string_pretty(&app.domains(&admin).await?)?
                ),
                DomainCommand::Remove { name, confirm } => {
                    app.remove_domain(&admin, &name, &confirm).await?
                }
                DomainCommand::Add { name, deliver_to } => {
                    let target = match deliver_to {
                        Some(email) => Some(account(&app, &email).await?.id),
                        None => None,
                    };
                    app.add_domain_with_target(&admin, &name, target).await?;
                    println!("Domain added; use domain list to obtain its DKIM DNS key");
                }
            }
        }
        Command::Alias(command) => {
            let admin = administrator(&app).await?;
            match command {
                AliasCommand::Set {
                    address,
                    email,
                    no_receive,
                    no_send,
                    expires,
                } => {
                    app.write_alias(
                        &admin,
                        &address,
                        Some(solidmailer::directory::AliasOptions {
                            owner_id: account(&app, &email).await?.id,
                            receive: !no_receive,
                            send_as: !no_send,
                            expires_at: expires,
                        }),
                        false,
                    )
                    .await?
                }
                AliasCommand::List => println!(
                    "{}",
                    serde_json::to_string_pretty(&app.aliases(&admin).await?)?
                ),
                AliasCommand::Add { address, email } => {
                    app.add_alias(&admin, &address, account(&app, &email).await?.id)
                        .await?;
                    println!("Alias created");
                }
                AliasCommand::Remove { address } => {
                    app.remove_alias(&admin, &address).await?;
                    println!("Alias removed");
                }
            }
        }
        Command::Forward(command) => {
            use solidmailer::forwarding::{Route, Verification};
            let admin = administrator(&app).await?;
            match command {
                ForwardCommand::List => println!(
                    "{}",
                    serde_json::to_string_pretty(&app.forwarders(&admin).await?)?
                ),
                ForwardCommand::Set {
                    address,
                    destinations,
                    standalone,
                    keep_copy,
                } => {
                    app.set_forwarder(
                        &admin,
                        Route {
                            address,
                            destinations,
                            standalone,
                            keep_copy,
                        },
                    )
                    .await?
                }
                ForwardCommand::Remove {
                    address,
                    standalone,
                } => {
                    app.set_forwarder(
                        &admin,
                        Route {
                            address,
                            standalone,
                            keep_copy: false,
                            destinations: vec![],
                        },
                    )
                    .await?
                }
                ForwardCommand::Test { address } => app.test_forwarder(&admin, &address).await?,
                ForwardCommand::Verify {
                    address,
                    destination,
                } => {
                    let mut code = String::new();
                    io::stdin().take(256).read_to_string(&mut code)?;
                    app.verify_forwarder(
                        &admin,
                        Verification {
                            address,
                            destination,
                            code,
                        },
                    )
                    .await?;
                }
            }
        }
        Command::Queue(command) => {
            let admin = administrator(&app).await?;
            match command {
                QueueCommand::Restore { id } => app.restore_queue(&admin, id).await?,
                QueueCommand::List { view, offset } => println!(
                    "{}",
                    serde_json::to_string_pretty(&app.queue_page(&admin, &view, offset).await?)?
                ),
                QueueCommand::Retry { id } => {
                    app.retry_queue(&admin, id).await?;
                    println!("Delivery scheduled for retry");
                }
            }
        }
        Command::Tls(command) => {
            let manager = solidmailer::tls::TlsManager::open(&app.config).await?;
            match command {
                TlsCommand::Status => {
                    println!("{}", serde_json::to_string_pretty(&manager.info()?)?)
                }
                TlsCommand::Import {
                    certificate,
                    private_key,
                } => {
                    let (certificate, private_key) = match inputs.tls.take() {
                        Some(pair) => pair,
                        None => (
                            std::fs::read_to_string(certificate)?,
                            std::fs::read_to_string(private_key)?,
                        ),
                    };
                    let mut tx = app.pool.begin().await?;
                    let (hostname, webmail): (String, String) = sqlx::query_as(
                        "SELECT hostname,webmail_hostname FROM settings WHERE singleton FOR UPDATE",
                    )
                    .fetch_one(&mut *tx)
                    .await?;
                    manager
                        .install_for_hosts(&certificate, &private_key, &hostname, &webmail)
                        .await?;
                    sqlx::query("UPDATE settings SET tls_mode='manual',tls_status='ready',tls_error=NULL WHERE singleton").execute(&mut *tx).await?;
                    tx.commit().await?;
                    println!("Certificate imported");
                }
                TlsCommand::Renew => {
                    let changed=sqlx::query(
                        "UPDATE settings SET tls_status='pending',tls_error=NULL WHERE singleton AND tls_mode='automatic'",
                    )
                    .execute(&app.pool)
                    .await?;
                    ensure!(changed.rows_affected() == 1, "Automatic TLS is not enabled");
                    println!("Certificate renewal requested");
                }
            }
        }
        _ => anyhow::bail!("Unsupported command"),
    }
    Ok(())
}

async fn set_active(app: &App, admin: &User, email: &str, active: bool) -> Result<()> {
    let user = account(app, email).await?;
    app.update_user(
        admin,
        user.id,
        UserUpdate {
            display_name: user.display_name,
            role: user.role,
            active,
            quota_bytes: user.quota_bytes,
        },
    )
    .await?;
    println!(
        "{} {}",
        user.email,
        if active { "enabled" } else { "disabled" }
    );
    Ok(())
}
