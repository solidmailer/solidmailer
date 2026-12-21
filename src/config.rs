use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub database_url: String,
    pub data_dir: PathBuf,
    pub http_bind: SocketAddr,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub https_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub management_https_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub acme_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub smtp_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub submission_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub smtps_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub imap_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub imaps_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub pop3_bind: Option<SocketAddr>,
    #[serde(
        deserialize_with = "optional_address",
        serialize_with = "serialize_address"
    )]
    pub pop3s_bind: Option<SocketAddr>,
    pub max_message_bytes: usize,
    pub max_connections: usize,
    pub max_connections_per_ip: usize,
    pub database_connections: u32,
    pub outbound_workers: usize,
    pub outbound_per_domain: usize,
    pub storage_volumes: Vec<PathBuf>,
    pub update_backup_retention: usize,
    pub database_statement_timeout_secs: u32,
    pub database_lock_timeout_secs: u32,
    pub allow_insecure_auth_on_loopback: bool,
    pub outbound_require_tls: bool,
    /// Direct delivery uses IPv4 until the operator configures IPv6 mail identity.
    pub outbound_ipv6: bool,
    pub setup_rspamd: bool,
    pub setup_clamav: bool,
    pub clamav_socket: PathBuf,
    pub outbound_relay: Option<Relay>,
}

fn optional_address<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<SocketAddr>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Value {
        Address(SocketAddr),
        Disabled(bool),
    }
    match Value::deserialize(deserializer)? {
        Value::Address(address) => Ok(Some(address)),
        Value::Disabled(false) => Ok(None),
        Value::Disabled(true) => Err(serde::de::Error::custom(
            "a listener requires a socket address or false",
        )),
    }
}
fn serialize_address<S: serde::Serializer>(
    address: &Option<SocketAddr>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match address {
        Some(address) => address.serialize(serializer),
        None => serializer.serialize_bool(false),
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    #[serde(default)]
    pub implicit_tls: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            database_url: String::new(),
            data_dir: "/var/lib/solidmailer".into(),
            http_bind: "127.0.0.1:8080".parse().expect("constant address"),
            https_bind: Some("0.0.0.0:443".parse().expect("constant address")),
            management_https_bind: Some("0.0.0.0:8443".parse().expect("constant address")),
            acme_bind: Some("0.0.0.0:80".parse().expect("constant address")),
            smtp_bind: Some("0.0.0.0:25".parse().expect("constant address")),
            submission_bind: Some("0.0.0.0:587".parse().expect("constant address")),
            smtps_bind: Some("0.0.0.0:465".parse().expect("constant address")),
            imap_bind: Some("0.0.0.0:143".parse().expect("constant address")),
            imaps_bind: Some("0.0.0.0:993".parse().expect("constant address")),
            pop3_bind: Some("0.0.0.0:110".parse().expect("constant address")),
            pop3s_bind: Some("0.0.0.0:995".parse().expect("constant address")),
            max_message_bytes: (25 * 1024 * 1024).min(crate::limits::message_size_limit()),
            max_connections: 256,
            max_connections_per_ip: 64,
            database_connections: 16,
            outbound_workers: 3,
            outbound_per_domain: 1,
            storage_volumes: Vec::new(),
            update_backup_retention: 2,
            database_statement_timeout_secs: 60,
            database_lock_timeout_secs: 15,
            allow_insecure_auth_on_loopback: false,
            outbound_require_tls: false,
            outbound_ipv6: false,
            setup_rspamd: true,
            setup_clamav: true,
            clamav_socket: "/run/clamav/clamd.ctl".into(),
            outbound_relay: None,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("Cannot read configuration {}", path.display()))?;
        let mut config: Self = toml::from_str(&text).map_err(|error: toml::de::Error| {
            let line = error
                .span()
                .map(|span| {
                    text.as_bytes()[..span.start.min(text.len())]
                        .iter()
                        .filter(|byte| **byte == b'\n')
                        .count()
                        + 1
                })
                .unwrap_or(1);
            // TOML's normal error display can quote a database password from the input.
            anyhow::anyhow!(
                "Invalid TOML configuration near line {line}; check field names, types and syntax"
            )
        })?;
        if let Ok(value) = std::env::var("SOLIDMAILER_DATABASE_URL") {
            config.database_url = value;
        }
        crate::volumes::discover_local(&mut config);
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=16).contains(&self.outbound_workers)
                && (1..=self.outbound_workers).contains(&self.outbound_per_domain),
            "Invalid outbound concurrency"
        );
        ensure!(
            (1..=30).contains(&self.update_backup_retention),
            "Invalid storage policy"
        );
        ensure!(
            self.storage_volumes.len() <= 16
                && self.storage_volumes.iter().all(|p| p.is_absolute()),
            "Use absolute storage volume paths"
        );
        ensure!(
            (1..=4096).contains(&self.max_connections_per_ip),
            "max_connections_per_ip must be between 1 and 4096"
        );
        ensure!(
            self.database_url.starts_with("postgres://")
                || self.database_url.starts_with("postgresql://"),
            "database_url must be a PostgreSQL connection URL"
        );
        let database =
            url::Url::parse(&self.database_url).context("Invalid PostgreSQL connection URL")?;
        ensure!(
            database.fragment().is_none()
                && !database.username().is_empty()
                && !database.path().trim_matches('/').is_empty()
                && !self.database_url.chars().any(char::is_control),
            "PostgreSQL URL requires an explicit user and database without fragments or control characters"
        );
        let parameters: std::collections::HashMap<_, _> = database.query_pairs().collect();
        let parsed_host = database.host().map(|host| match host {
            url::Host::Ipv6(address) => address.to_string(),
            other => other.to_string(),
        });
        let host = parameters
            .get("host")
            .map(|value| value.as_ref())
            .or(parsed_host.as_deref())
            .unwrap_or("localhost");
        let local = host == "localhost"
            || host.starts_with('/')
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        if !local {
            ensure!(
                parameters
                    .get("sslmode")
                    .is_some_and(|mode| mode == "verify-full"),
                "Remote PostgreSQL connections require sslmode=verify-full"
            );
        }
        for name in ["sslrootcert", "sslcert", "sslkey"] {
            if let Some(value) = parameters.get(name) {
                ensure!(
                    std::path::Path::new(value.as_ref()).is_absolute(),
                    "PostgreSQL TLS file paths must be absolute"
                );
            }
        }
        ensure!(
            self.data_dir.is_absolute(),
            "data_dir must be an absolute path"
        );
        ensure!(
            (1024..=100 * 1024 * 1024).contains(&self.max_message_bytes),
            "max_message_bytes must be between 1 KiB and 100 MiB"
        );
        ensure!(
            (1..=4096).contains(&self.max_connections),
            "max_connections must be between 1 and 4096"
        );
        ensure!(
            (1..=128).contains(&self.database_connections),
            "database_connections must be between 1 and 128"
        );
        ensure!(
            (1..=3600).contains(&self.database_statement_timeout_secs),
            "database_statement_timeout_secs must be between 1 and 3600"
        );
        ensure!(
            (1..=60).contains(&self.database_lock_timeout_secs)
                && self.database_lock_timeout_secs <= self.database_statement_timeout_secs,
            "database_lock_timeout_secs must be between 1 and 60 and no larger than the statement timeout"
        );
        if self.allow_insecure_auth_on_loopback {
            ensure!(
                self.http_bind.ip().is_loopback(),
                "insecure development authentication requires a loopback HTTP listener"
            );
        }
        let mut addresses = vec![self.http_bind];
        for address in [
            self.https_bind,
            self.management_https_bind
                .filter(|address| Some(*address) != self.https_bind),
            self.acme_bind,
            self.smtp_bind,
            self.submission_bind,
            self.smtps_bind,
            self.imap_bind,
            self.imaps_bind,
            self.pop3_bind,
            self.pop3s_bind,
        ]
        .into_iter()
        .flatten()
        {
            ensure!(
                !addresses.contains(&address),
                "duplicate listener address: {address}"
            );
            addresses.push(address);
        }
        if let Some(relay) = &self.outbound_relay {
            ensure!(
                !relay.host.is_empty() && relay.port != 0,
                "relay host and port are required"
            );
            ensure!(
                relay.username.is_some() == relay.password.is_some(),
                "relay username and password must be configured together"
            );
        }
        Ok(())
    }

    pub fn webmail_url(&self, hostname: &str) -> String {
        let port = self
            .https_bind
            .or(self.management_https_bind)
            .map(|a| a.port())
            .unwrap_or(443);
        if port == 443 {
            format!("https://{hostname}/")
        } else {
            format!("https://{hostname}:{port}/")
        }
    }
    pub fn tls_certificate(&self) -> PathBuf {
        self.data_dir.join("tls/current/certificate.pem")
    }
    pub fn tls_private_key(&self) -> PathBuf {
        self.data_dir.join("tls/current/private-key.pem")
    }
}

pub fn domain(input: &str) -> Result<String> {
    let input = input.trim().trim_end_matches('.');
    ensure!(
        !input.is_empty() && input.len() <= 253 && !input.contains(['/', '\\', ':', '@']),
        "invalid domain"
    );
    let value = idna::domain_to_ascii_strict(input)
        .map_err(|_| anyhow::anyhow!("invalid internationalized domain"))?
        .to_ascii_lowercase();
    ensure!(value.contains('.'), "use a fully qualified domain name");
    for label in value.split('.') {
        ensure!(
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-'),
            "invalid domain label"
        );
    }
    ensure!(
        value.parse::<std::net::IpAddr>().is_err(),
        "a domain name is required, not an IP address"
    );
    Ok(value)
}

pub fn email(input: &str) -> Result<String> {
    Ok(transport_email(input)?.to_ascii_lowercase())
}

/// Hosted account names are case-insensitive, but an external SMTP recipient's
/// local part belongs to its destination server and must retain its spelling.
pub fn transport_email(input: &str) -> Result<String> {
    ensure!(
        input.len() <= 254 && !input.contains(['\r', '\n', '\0']),
        "invalid email address"
    );
    let (local, host) = input
        .trim()
        .rsplit_once('@')
        .context("email address must contain @")?;
    ensure!(
        !local.is_empty()
            && local.len() <= 64
            && !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains(".."),
        "invalid email local part"
    );
    ensure!(
        local
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".!#$%&'*+-/=?^_`{|}~".contains(&c)),
        "invalid email local part"
    );
    Ok(format!("{}@{}", local, domain(host)?))
}

pub fn mailbox_path(input: &str) -> Result<String> {
    use unicode_normalization::UnicodeNormalization;
    ensure!(
        !input.is_empty() && input.len() <= 512 && !input.chars().any(char::is_control),
        "invalid mailbox name"
    );
    let mut value = input.nfc().collect::<String>();
    if value
        .split('/')
        .next()
        .is_some_and(|part| part.eq_ignore_ascii_case("inbox"))
    {
        value.replace_range(..5, "INBOX");
    }
    ensure!(
        !value.starts_with('/')
            && !value.ends_with('/')
            && value.len() <= 512
            && value.split('/').count() <= 32
            && value
                .split('/')
                .all(|part| !part.is_empty() && part.len() <= 255 && part != "." && part != ".."),
        "invalid mailbox hierarchy"
    );
    Ok(value)
}

// Only preserve the scanner group explicitly granted to the installed service
// account. A configurable socket or data directory must never grant a group.
pub fn scanner_group(
    uid: u32,
    gid: u32,
    passwd: &str,
    groups: &str,
) -> Option<rustix::process::Gid> {
    let service = passwd
        .lines()
        .find_map(|line| line.strip_prefix("solidmailer:"))?;
    let mut fields = service.split(':').skip(1);
    if fields.next()?.parse::<u32>().ok()? != uid || fields.next()?.parse::<u32>().ok()? != gid {
        return None;
    }
    let scanner = groups
        .lines()
        .find_map(|line| line.strip_prefix("clamav:"))?;
    let mut fields = scanner.split(':').skip(1);
    let id = fields.next()?.parse::<u32>().ok()?;
    if id == 0 || id == u32::MAX || !fields.next()?.split(',').any(|name| name == "solidmailer") {
        return None;
    }
    Some(rustix::process::Gid::from_raw(id))
}

pub fn dav_path(input: &str) -> Result<String> {
    ensure!(
        input.len() <= 2048 && !input.contains(['\\', '\0', '\r', '\n']),
        "invalid resource path"
    );
    if input.split('/').any(|p| p == "." || p == "..") {
        bail!("resource traversal is forbidden");
    }
    Ok(input.trim_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_service_user_gets_its_explicit_scanner_membership() {
        let passwd = "solidmailer:x:975:976::/var/lib/solidmailer:/usr/sbin/nologin\n";
        let groups = "mail:x:12:solidmailer\nclamav:x:125:another,solidmailer\n";
        assert_eq!(
            scanner_group(975, 976, passwd, groups).unwrap().as_raw(),
            125
        );
        assert!(scanner_group(971, 976, passwd, groups).is_none());
        assert!(scanner_group(975, 977, passwd, groups).is_none());
        for entry in [
            "clamav:x:0:solidmailer",
            "clamav:x:50:solidmailer2",
            "other:x:51:solidmailer",
            "clamav:x:52:",
        ] {
            assert!(scanner_group(975, 976, passwd, entry).is_none());
        }
    }

    #[test]
    fn addresses_and_paths_reject_injection() {
        for address in [
            "a@example.com\r\nRCPT TO:<b@example.com>",
            "a@@example.com",
            "a@127.0.0.1",
            ".a@example.com",
            "a..b@example.com",
        ] {
            assert!(email(address).is_err(), "{address:?}");
        }
        assert_eq!(email("Alice@EXAMPLE.COM").unwrap(), "alice@example.com");
        assert_eq!(domain("münchen.example").unwrap(), "xn--mnchen-3ya.example");
        assert!(mailbox_path("../Inbox").is_err());
        assert!(dav_path("files/../../secret").is_err());
        assert!(dav_path("files\\secret").is_err());
    }

    #[test]
    fn disabled_listeners_remain_disabled_after_configuration_round_trip() {
        let config = Config {
            database_url: "postgresql://test:example@127.0.0.1/test".into(),
            smtp_bind: None,
            https_bind: None,
            management_https_bind: None,
            ..Config::default()
        };
        let encoded = toml::to_string(&config).unwrap();
        assert!(encoded.contains("smtp_bind = false"));
        let decoded: Config = toml::from_str(&encoded).unwrap();
        assert!(decoded.smtp_bind.is_none() && decoded.https_bind.is_none());
        assert!(decoded.management_https_bind.is_none());
        assert_eq!(decoded.imaps_bind, config.imaps_bind);
        decoded.validate().unwrap();
    }

    #[test]
    fn existing_configuration_enables_direct_management_by_default() {
        let config: Config = toml::from_str(
            "database_url = 'postgresql://test:example@127.0.0.1/test'\nhttps_bind = '0.0.0.0:443'",
        )
        .unwrap();
        assert_eq!(
            config.management_https_bind,
            Some("0.0.0.0:8443".parse().unwrap())
        );
        config.validate().unwrap();
        let mut duplicate = config.clone();
        duplicate.management_https_bind = Some(config.http_bind);
        assert!(duplicate.validate().is_err());
        let legacy_custom_port: Config = toml::from_str(
            "database_url = 'postgresql://test:example@127.0.0.1/test'\nhttps_bind = '0.0.0.0:8443'",
        )
        .unwrap();
        legacy_custom_port.validate().unwrap();
    }
}
