//! Client discovery never queries the mailbox directory or accepts caller-supplied server names.
use super::*;
use crate::client_access::Policy;
use crate::{config::Config, dns::Record};
use axum::extract::Query;
use sha2::{Digest, Sha256};

pub(super) fn public() -> Router<HttpState> {
    Router::new()
        .route("/mail/config-v1.1.xml", get(autoconfig))
        .route(
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            get(autoconfig),
        )
        .route(
            "/.well-known/user-agent-configuration.json",
            get(configuration),
        )
}

pub(super) fn panel() -> Router<HttpState> {
    Router::new()
        .route("/admin/domains/{domain}/records", get(domain_records))
        .route("/admin/teams", get(admin_teams).put(change_team))
        .route("/mail/teams", get(teams).put(delegate))
        .route("/mail/device", get(device))
        .route("/mail/device/apple.mobileconfig", get(profile))
        .route(
            "/admin/domains/{domain}/automation",
            get(automation).put(set_automation),
        )
        .route("/admin/routing", get(routing).put(set_routing))
        .route("/admin/retention", get(retention).put(set_retention))
        .route("/admin/recovery/messages", get(deleted))
        .route("/admin/recovery/messages/{id}/restore", post(restore))
}
async fn routing(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.routing(&actor.user).await?))
}
async fn set_routing(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::routing::Rule>,
) -> Result<StatusCode, ApiError> {
    s.app.set_routing(&actor.user, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn retention(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<crate::retention::Retention>, ApiError> {
    s.app.require_admin(&actor.user).await?;
    Ok(Json(s.app.retention().await?))
}
async fn set_retention(
    State(s): State<HttpState>,
    actor: Actor,
    Json(p): Json<crate::retention::Retention>,
) -> Result<StatusCode, ApiError> {
    s.app.set_retention(&actor.user, p).await?;
    Ok(StatusCode::NO_CONTENT)
}
#[derive(Deserialize)]
struct Search {
    #[serde(default)]
    q: String,
}
async fn deleted(
    State(s): State<HttpState>,
    actor: Actor,
    Query(input): Query<Search>,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.deleted_mail(&actor.user, &input.q).await?))
}
async fn restore(
    State(s): State<HttpState>,
    actor: Actor,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    s.app.recover_mail(&actor.user, id).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn services(c: &Config) -> [(&'static str, Option<SocketAddr>); 6] {
    [
        ("imaps", c.imaps_bind),
        ("pop3s", c.pop3s_bind),
        ("submissions", c.smtps_bind),
        ("submission", c.submission_bind),
        ("caldavs", c.https_bind),
        ("carddavs", c.https_bind),
    ]
}
fn service_scope(name: &str) -> &str {
    match name {
        "imaps" => "imap",
        "pop3s" => "pop3",
        "submission" | "submissions" | "submit" => "smtp",
        "caldavs" => "caldav",
        "carddavs" => "carddav",
        other => other,
    }
}
fn pacc(c: &Config, host: &str, policy: &Policy) -> String {
    let mut protocols = json!({});
    if c.https_bind.is_some_and(|s| s.port() == 443) {
        for name in ["jmap", "caldav", "carddav"] {
            if !policy.allows(name) {
                continue;
            }
            protocols[name] = json!({"url":format!("https://{host}/.well-known/{name}")});
        }
    }
    for (name, addr, default) in [
        ("imap", c.imaps_bind, 993),
        ("pop3", c.pop3s_bind, 995),
        ("submit", c.smtps_bind, 465),
    ] {
        if policy.allows(service_scope(name)) && addr.is_some_and(|s| s.port() == default) {
            protocols[name] = json!({"host":host});
        }
    }
    json!({"protocols":protocols,"authentication":{"password":true}}).to_string()
}
pub(crate) fn records(c: &Config, domain: &str, host: &str, policy: &Policy) -> Vec<Record> {
    let mut records = Vec::new();
    for (name, addr) in services(c) {
        if !policy.allows(service_scope(name)) {
            continue;
        }
        if let Some(addr) = addr {
            records.push(Record {
                kind: "SRV".into(),
                name: format!("_{name}._tcp.{domain}"),
                priority: None,
                content: format!("0 1 {} {host}", addr.port()),
            });
        }
    }
    if c.https_bind.is_some_and(|a| a.port() == 443) {
        let digest = STANDARD.encode(Sha256::digest(pacc(c, host, policy).as_bytes()));
        records.push(Record {
            kind: "TXT".into(),
            name: format!("_ua-auto-config.{domain}"),
            priority: None,
            content: format!("v=UAAC1; a=sha256; d={digest}"),
        });
    }
    records
}

async fn discover(
    s: &HttpState,
    headers: &HeaderMap,
    prefix: &str,
    query: Option<&str>,
) -> Result<(String, String), ApiError> {
    let host = management_access::hostname(headers);
    let settings = s.app.settings().await?;
    let domain = host
        .strip_prefix(prefix)
        .or_else(|| {
            if host == settings.hostname {
                query.and_then(|email| email.rsplit_once('@').map(|(_, d)| d))
            } else {
                None
            }
        })
        .unwrap_or(&host);
    let domain = crate::config::domain(domain).map_err(|_| CoreError::NotFound)?;
    if !settings.configured
        || !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM domains WHERE name=$1 AND active)",
        )
        .bind(&domain)
        .fetch_one(&s.app.pool)
        .await?
    {
        return Err(CoreError::NotFound.into());
    }
    Ok((domain, settings.hostname))
}
async fn configuration(
    State(s): State<HttpState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (_, host) = discover(&s, &headers, "ua-auto-config.", None).await?;
    Ok((
        [(header::CONTENT_TYPE, "application/json")],
        pacc(&s.app.config, &host, &s.app.server_policy().await?),
    )
        .into_response())
}
#[derive(Deserialize)]
struct Auto {
    #[serde(rename = "emailaddress")]
    email: Option<String>,
}
async fn autoconfig(
    State(s): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<Auto>,
) -> Result<Response, ApiError> {
    let (domain, host) = discover(&s, &headers, "autoconfig.", query.email.as_deref()).await?;
    let c = &s.app.config;
    let policy = s.app.server_policy().await?;
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><clientConfig version="1.1"><emailProvider id="{domain}"><domain>{domain}</domain><displayName>{domain}</displayName><displayShortName>{domain}</displayShortName>"#
    );
    for (side, kind, addr, tls) in [
        ("incoming", "imap", c.imaps_bind, "SSL"),
        ("incoming", "imap", c.imap_bind, "STARTTLS"),
        ("incoming", "pop3", c.pop3s_bind, "SSL"),
        ("incoming", "pop3", c.pop3_bind, "STARTTLS"),
        ("outgoing", "smtp", c.smtps_bind, "SSL"),
        ("outgoing", "smtp", c.submission_bind, "STARTTLS"),
    ] {
        if let Some(addr) = addr
            && policy.allows(kind)
        {
            xml += &format!(
                r#"<{side}Server type="{kind}"><hostname>{host}</hostname><port>{}</port><socketType>{tls}</socketType><authentication>password-cleartext</authentication><username>%EMAILADDRESS%</username></{side}Server>"#,
                addr.port()
            );
        }
    }
    xml += "</emailProvider></clientConfig>";
    Ok((
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        xml,
    )
        .into_response())
}
async fn device(State(s): State<HttpState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    let c = &s.app.config;
    let policy = s.app.effective_policy(actor.user.id).await?;
    let mut ports = json!({});
    for (key, addr) in services(c).into_iter().chain([
        ("jmap", c.https_bind),
        ("webdav", c.https_bind),
        ("imap", c.imap_bind),
        ("pop3", c.pop3_bind),
    ]) {
        if !policy.allows(service_scope(key)) {
            continue;
        }
        if let Some(addr) = addr {
            ports[key] = json!(addr.port());
        }
    }
    Ok(Json(
        json!({"email":actor.user.email,"hostname":s.app.settings().await?.hostname,"ports":ports,"app_only":policy.app_only,"retention":s.app.retention().await?}),
    ))
}
async fn profile(State(s): State<HttpState>, actor: Actor) -> Result<Response, ApiError> {
    let c = &s.app.config;
    let policy = s.app.effective_policy(actor.user.id).await?;
    if !policy.allows("imap") || !policy.allows("smtp") {
        return Err(CoreError::Forbidden.into());
    }
    let imap = c.imaps_bind.ok_or(CoreError::NotFound)?.port();
    let smtp = c.smtps_bind.ok_or(CoreError::NotFound)?.port();
    let host = s.app.settings().await?.hostname;
    let address = quick_xml::escape::escape(&actor.user.email);
    let id = actor.user.id;
    let outer = Uuid::new_v4();
    let inner = Uuid::new_v4();
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>dev.solidmailer.{id}</string>
<key>PayloadUUID</key><string>{outer}</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadDisplayName</key><string>solidMailer · {address}</string>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.apple.mail.managed</string>
<key>PayloadIdentifier</key><string>dev.solidmailer.{id}.mail</string>
<key>PayloadUUID</key><string>{inner}</string><key>PayloadVersion</key><integer>1</integer>
<key>PayloadDisplayName</key><string>{address}</string>
<key>EmailAccountDescription</key><string>{address}</string>
<key>EmailAccountType</key><string>EmailTypeIMAP</string>
<key>EmailAddress</key><string>{address}</string>
<key>IncomingMailServerHostName</key><string>{host}</string>
<key>IncomingMailServerPortNumber</key><integer>{imap}</integer>
<key>IncomingMailServerUseSSL</key><true/>
<key>IncomingMailServerAuthentication</key><string>EmailAuthPassword</string>
<key>IncomingMailServerUsername</key><string>{address}</string>
<key>OutgoingMailServerHostName</key><string>{host}</string>
<key>OutgoingMailServerPortNumber</key><integer>{smtp}</integer>
<key>OutgoingMailServerUseSSL</key><true/>
<key>OutgoingMailServerAuthentication</key><string>EmailAuthPassword</string>
<key>OutgoingMailServerUsername</key><string>{address}</string>
<key>OutgoingPasswordSameAsIncomingPassword</key><true/>
</dict></array></dict></plist>"#
    );
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-apple-aspen-config"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=solidmailer.mobileconfig",
            ),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        xml,
    )
        .into_response())
}

#[test]
fn discovery_uses_only_advertised_ports() {
    let mut c = Config::default();
    let host = "mail.example.org";
    let policy = Policy {
        protocols: crate::client_access::all(),
        app_only: false,
    };
    let p = pacc(&c, host, &policy);
    let txt = records(&c, "example.org", host, &policy).pop().unwrap();
    assert!(txt.content.ends_with(&STANDARD.encode(Sha256::digest(p))));
    c.pop3s_bind = None;
    c.smtps_bind = Some("127.0.0.1:2465".parse().unwrap());
    assert!(!pacc(&c, host, &policy).contains("submit"));
    assert!(!pacc(&c, host, &policy).contains("pop3"));
    assert!(
        records(&c, "example.org", host, &policy)
            .iter()
            .any(|r| r.content == "0 1 2465 mail.example.org")
    );
}
async fn automation(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
) -> Result<Json<Value>, ApiError> {
    Ok(Json(s.app.automation(&actor.user, &domain).await?))
}
async fn set_automation(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
    Json(input): Json<crate::automation::Settings>,
) -> Result<StatusCode, ApiError> {
    s.app.set_automation(&actor.user, &domain, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn admin_teams(
    State(s): State<HttpState>,
    actor: Actor,
) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.teams(&actor.user, true).await?))
}
async fn change_team(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::teams::Change>,
) -> Result<StatusCode, ApiError> {
    s.app.change_team(&actor.user, true, input).await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn teams(State(s): State<HttpState>, actor: Actor) -> Result<Json<Vec<Value>>, ApiError> {
    Ok(Json(s.app.teams(&actor.user, false).await?))
}
async fn delegate(
    State(s): State<HttpState>,
    actor: Actor,
    Json(input): Json<crate::teams::Change>,
) -> Result<StatusCode, ApiError> {
    s.app.change_team(&actor.user, false, input).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn domain_records(
    State(s): State<HttpState>,
    actor: Actor,
    Path(domain): Path<String>,
) -> Result<Json<Vec<Record>>, ApiError> {
    Ok(Json(s.app.desired_dns(&actor.user, &domain).await?))
}
