use crate::{
    auth::Principal,
    config,
    core::{App, CoreError},
    net::{Wire, sasl_plain},
    tls::TlsManager,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::Arc;

pub async fn connection(
    app: Arc<App>,
    tls: Arc<TlsManager>,
    mut wire: Wire,
    submission: bool,
) -> Result<()> {
    let settings = app.settings().await?;
    if !settings.configured {
        wire.write("421 4.3.2 Complete server setup first\r\n")
            .await?;
        return Ok(());
    }
    wire.write(format!("220 {} ESMTP solidMailer\r\n", settings.hostname))
        .await?;
    let mut greeting = String::new();
    let mut sender: Option<Principal> = None;
    let mut envelope: Option<String> = None;
    let mut expected_bytes = 1i64;
    let mut recipients = Vec::new();
    let mut authentication_failures = 0;
    let mut messages = 0;
    loop {
        let line = wire.text_line(512).await?;
        if let Some(user) = &sender {
            if !user.valid(&app.pool).await? {
                wire.write("421 4.7.0 Authentication is no longer valid\r\n")
                    .await?;
                break;
            }
        }
        let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
        match command.to_ascii_uppercase().as_str() {
            "EHLO" | "HELO" => {
                if argument.is_empty()
                    || argument.len() > 253
                    || !argument
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b".-_:[]".contains(&c))
                {
                    wire.write("501 5.5.2 Invalid greeting hostname\r\n")
                        .await?;
                    continue;
                }
                greeting = argument.to_string();
                envelope = None;
                recipients.clear();
                if command.eq_ignore_ascii_case("HELO") {
                    wire.write(format!("250 {}\r\n", settings.hostname)).await?;
                    continue;
                }
                let mut reply = format!(
                    "250-{}\r\n250-SIZE {}\r\n250-8BITMIME\r\n250-PIPELINING\r\n",
                    settings.hostname, app.config.max_message_bytes
                );
                if !wire.secure {
                    reply.push_str("250-STARTTLS\r\n");
                }
                if submission && wire.auth_allowed(app.config.allow_insecure_auth_on_loopback) {
                    reply.push_str("250-AUTH PLAIN LOGIN\r\n");
                }
                reply.push_str("250 HELP\r\n");
                wire.write(reply).await?;
            }
            "STARTTLS" => {
                if wire.secure || envelope.is_some() || !argument.is_empty() {
                    wire.write("503 5.5.1 STARTTLS is not available in this state\r\n")
                        .await?;
                    continue;
                }
                wire.write("220 2.0.0 Ready to start TLS\r\n").await?;
                wire = wire.upgrade(tls.server_config(false).await).await?;
                greeting.clear();
                sender = None;
                envelope = None;
                recipients.clear();
            }
            "AUTH" => {
                if !submission {
                    wire.write("502 5.5.1 Use the authenticated submission service\r\n")
                        .await?;
                    continue;
                }
                if greeting.is_empty() || sender.is_some() || envelope.is_some() {
                    wire.write("503 5.5.1 AUTH is not available in this state\r\n")
                        .await?;
                    continue;
                }
                if !wire.auth_allowed(app.config.allow_insecure_auth_on_loopback) {
                    wire.write("538 5.7.11 Encryption is required\r\n").await?;
                    continue;
                }
                let (mechanism, initial) = argument.split_once(' ').unwrap_or((argument, ""));
                let credentials = if mechanism.eq_ignore_ascii_case("PLAIN") {
                    let value = if initial.is_empty() {
                        wire.write("334 \r\n").await?;
                        wire.text_line(4096).await?
                    } else {
                        initial.to_string()
                    };
                    sasl_plain(&value)
                } else if mechanism.eq_ignore_ascii_case("LOGIN") {
                    let name = if initial.is_empty() {
                        wire.write("334 VXNlcm5hbWU6\r\n").await?;
                        wire.text_line(2048).await?
                    } else {
                        initial.to_string()
                    };
                    wire.write("334 UGFzc3dvcmQ6\r\n").await?;
                    let password = wire.text_line(4096).await?;
                    decode_login(&name, &password)
                } else {
                    wire.write("504 5.5.4 Unsupported authentication mechanism\r\n")
                        .await?;
                    continue;
                };
                let authenticated = match credentials {
                    Ok((name, password)) => {
                        match app
                            .authenticate_session_from(&name, &password, wire.peer.ip())
                            .await
                        {
                            Ok(user) => user,
                            Err(error) => {
                                tracing::debug!(error=%error,"SMTP authentication temporarily unavailable");
                                wire.write("454 4.7.0 Authentication temporarily unavailable; retry later\r\n").await?;
                                continue;
                            }
                        }
                    }
                    Err(_) => None,
                };
                if let Some(user) = authenticated {
                    sender = Some(user);
                    wire.write("235 2.7.0 Authentication successful\r\n")
                        .await?;
                } else {
                    authentication_failures += 1;
                    wire.write("535 5.7.8 Authentication failed\r\n").await?;
                    if authentication_failures >= 5 {
                        wire.write("421 4.7.0 Too many authentication failures\r\n")
                            .await?;
                        break;
                    }
                }
            }
            "MAIL" => {
                if greeting.is_empty() {
                    wire.write("503 5.5.1 Send EHLO first\r\n").await?;
                    continue;
                }
                if submission && sender.is_none() {
                    wire.write("530 5.7.0 Authentication required\r\n").await?;
                    continue;
                }
                if envelope.is_some() {
                    wire.write("503 5.5.1 Transaction already in progress\r\n")
                        .await?;
                    continue;
                }
                match address_argument(argument, "FROM", true) {
                    Ok((address, parameters)) => {
                        let mut valid = true;
                        expected_bytes = 1;
                        for parameter in parameters.split_whitespace() {
                            if let Some((name, value)) = parameter.split_once('=') {
                                if name.eq_ignore_ascii_case("SIZE") {
                                    expected_bytes = value.parse::<i64>().unwrap_or(1).max(1);
                                    if !value
                                        .parse::<usize>()
                                        .is_ok_and(|size| size <= app.config.max_message_bytes)
                                    {
                                        valid = false;
                                    }
                                } else if name.eq_ignore_ascii_case("BODY") {
                                    if !value.eq_ignore_ascii_case("8BITMIME")
                                        && !value.eq_ignore_ascii_case("7BIT")
                                    {
                                        valid = false;
                                    }
                                } else {
                                    valid = false;
                                }
                            } else {
                                valid = false;
                            }
                        }
                        if !valid {
                            wire.write("555 5.5.4 Unsupported or invalid MAIL parameters\r\n")
                                .await?;
                            continue;
                        }
                        if let Some(user) = &sender {
                            if address.is_empty()
                                || (!app.can_send_as(&user.user, &address).await?
                                    && app.team_sender(&user.user, &address).await?.is_none())
                            {
                                wire.write("553 5.7.1 Sender address is not authorized\r\n")
                                    .await?;
                                continue;
                            }
                        }
                        envelope = Some(address);
                        recipients.clear();
                        wire.write("250 2.1.0 Sender accepted\r\n").await?;
                    }
                    Err(_) => wire.write("501 5.5.2 Invalid sender address\r\n").await?,
                }
            }
            "RCPT" => {
                if envelope.is_none() {
                    wire.write("503 5.5.1 Send MAIL FROM first\r\n").await?;
                    continue;
                }
                if recipients.len() >= 100 {
                    wire.write("452 4.5.3 Too many recipients\r\n").await?;
                    continue;
                }
                match address_argument(argument, "TO", false) {
                    Ok((address, parameters)) if parameters.is_empty() => {
                        let local = app.resolve_recipient(&address).await?;
                        if local.is_none()
                            && (sender.is_none() || app.is_local_domain(&address).await?)
                        {
                            wire.write("550 5.7.1 Recipient unavailable or relaying denied\r\n")
                                .await?;
                            continue;
                        }
                        // A 452 here applies only to this address. DATA still
                        // commits atomically and rechecks the actual stored size.
                        if local.is_some() {
                            match crate::delivery_store::recipient_room(
                                &app,
                                &address,
                                expected_bytes,
                            )
                            .await
                            {
                                Ok(true) => {}
                                Ok(false) => {
                                    wire.write("452 4.2.2 Mailbox quota exceeded\r\n").await?;
                                    continue;
                                }
                                Err(_) => {
                                    wire.write("451 4.3.0 Unable to check recipient storage\r\n")
                                        .await?;
                                    continue;
                                }
                            }
                        }
                        if !recipients.contains(&address) {
                            recipients.push(address);
                        }
                        wire.write("250 2.1.5 Recipient accepted\r\n").await?;
                    }
                    _ => {
                        wire.write("501 5.5.2 Invalid recipient or unsupported parameters\r\n")
                            .await?
                    }
                }
            }
            "DATA" => {
                if envelope.is_none() || recipients.is_empty() || !argument.is_empty() {
                    wire.write("503 5.5.1 A sender and recipient are required\r\n")
                        .await?;
                    continue;
                }
                let Ok(_transfer) = app.transfer_slots.try_acquire() else {
                    wire.write("452 4.3.1 Server transfer capacity reached; retry later\r\n")
                        .await?;
                    continue;
                };
                wire.write("354 End message with <CRLF>.<CRLF>\r\n").await?;
                let mut raw = Vec::new();
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
                loop {
                    let mut line = match tokio::time::timeout_at(deadline, wire.line(1000)).await {
                        Ok(result) => result?,
                        Err(_) => {
                            wire.write("421 4.4.2 DATA transfer timed out\r\n").await?;
                            return Ok(());
                        }
                    };
                    ensure!(
                        line.ends_with(b"\r\n"),
                        "SMTP DATA requires CRLF line endings"
                    );
                    if line == b".\r\n" {
                        break;
                    }
                    if line.first() == Some(&b'.') {
                        line.remove(0);
                    }
                    if raw.len() + line.len() > app.config.max_message_bytes {
                        wire.write("552 5.3.4 Message size limit exceeded\r\n")
                            .await?;
                        return Ok(());
                    }
                    raw.extend_from_slice(&line);
                }
                // DATA can remain open after its credential is revoked. Do
                // not turn a previously authorized upload into a queued send.
                if let Some(principal) = &sender {
                    if !principal.valid(&app.pool).await? {
                        wire.write("421 4.7.0 Authentication is no longer valid\r\n")
                            .await?;
                        break;
                    }
                }
                let identifier = uuid::Uuid::new_v4();
                let trace = format!(
                    "Received: from {} ({}) by {} with {} id {}; {}\r\n",
                    greeting,
                    wire.peer.ip(),
                    settings.hostname,
                    if sender.is_some() {
                        "ESMTPSA"
                    } else if wire.secure {
                        "ESMTPS"
                    } else {
                        "ESMTP"
                    },
                    identifier,
                    chrono::Utc::now().to_rfc2822()
                );
                let mut traced = trace.into_bytes();
                let result = async {
                    let screening = if sender.is_none() {
                        let conn = crate::screening::Connection {
                            ip: wire.peer.ip(),
                            helo: &greeting,
                            hostname: &settings.hostname,
                            sender: envelope.as_deref().unwrap_or_default(),
                            recipients: &recipients,
                            trace: identifier,
                        };
                        let decision = app.screen(&conn, &raw).await?;
                        traced.extend_from_slice(decision.headers.as_bytes());
                        traced.extend(crate::mail::without_headers(
                            &raw,
                            &[
                                b"Authentication-Results",
                                b"X-solidMailer-Scan",
                                b"X-solidMailer-Score",
                                b"X-Spam-Status",
                                b"X-Spam-Flag",
                            ],
                        ));
                        Some(decision)
                    } else {
                        traced.extend(raw);
                        None
                    };
                    if let (Some(principal), Some(address)) = (&sender, &envelope)
                        && let Some(grant) = app.team_sender(&principal.user, address).await?
                    {
                        let team = crate::db::user(&app.pool, grant.owner)
                            .await?
                            .ok_or(CoreError::Forbidden)?;
                        ensure!(
                            crate::mail::sender_addresses(&traced)?
                                .iter()
                                .all(|from| from.eq_ignore_ascii_case(&team.email)),
                            CoreError::Forbidden
                        );
                        return crate::teams::ACCESS
                            .scope(
                                grant,
                                app.deliver_traced(
                                    address,
                                    &recipients,
                                    traced,
                                    Some(&team),
                                    true,
                                    identifier,
                                    screening,
                                ),
                            )
                            .await;
                    }
                    app.deliver_traced(
                        envelope.as_deref().unwrap_or_default(),
                        &recipients,
                        traced,
                        sender.as_ref().map(|principal| &principal.user),
                        false,
                        identifier,
                        screening,
                    )
                    .await
                }
                .await;
                match result {
                    Ok(_) => {
                        tracing::info!("SMTP message accepted into durable storage");
                        wire.write(format!("250 2.0.0 Message accepted as {identifier}\r\n"))
                            .await?
                    }
                    Err(error) => {
                        let response = if let Some(r) =
                            error.downcast_ref::<crate::screening::Rejection>()
                        {
                            r.0
                        } else {
                            match crate::core::classify_error(&error) {
                                Some(CoreError::Forbidden) => {
                                    "550 5.7.1 Message sender is not authorized\r\n"
                                }
                                Some(CoreError::Quota)
                                    if error.is::<crate::storage::DiskReserve>() =>
                                {
                                    "452 4.3.1 Server storage temporarily unavailable\r\n"
                                }
                                Some(CoreError::Quota) => "452 4.2.2 Mailbox quota exceeded\r\n",
                                Some(CoreError::RateLimited)
                                    if error.is::<crate::traffic::SendingLimit>() =>
                                {
                                    "452 4.7.0 Hourly or daily sending limit reached\r\n"
                                }
                                Some(CoreError::Invalid(_)) => {
                                    "554 5.6.0 Message format or size is invalid\r\n"
                                }
                                Some(CoreError::NotFound) => {
                                    "550 5.1.1 Recipient is no longer available\r\n"
                                }
                                _ => {
                                    tracing::error!(error=%error,"SMTP durable delivery failed");
                                    "451 4.3.0 Temporary storage failure; retry later\r\n"
                                }
                            }
                        };
                        crate::traffic::Event {
                            trace: identifier,
                            message_id: "",
                            from: envelope.as_deref().unwrap_or_default(),
                            recipients: &recipients,
                            outgoing: sender.is_some(),
                            status: if response.starts_with('5') {
                                "rejected"
                            } else {
                                "deferred"
                            },
                            detail: response.trim(),
                        }
                        .report(&app)
                        .await;
                        wire.write(response).await?;
                    }
                }
                envelope = None;
                recipients.clear();
                messages += 1;
                if messages >= 1000 {
                    wire.write("421 4.7.0 Connection transaction limit reached\r\n")
                        .await?;
                    break;
                }
            }
            "RSET" => {
                envelope = None;
                recipients.clear();
                wire.write("250 2.0.0 Transaction reset\r\n").await?;
            }
            "NOOP" => wire.write("250 2.0.0 OK\r\n").await?,
            "VRFY" => wire.write("252 2.5.2 Cannot verify user\r\n").await?,
            "HELP" => {
                wire.write("214 2.0.0 EHLO HELO MAIL RCPT DATA RSET NOOP STARTTLS AUTH QUIT\r\n")
                    .await?
            }
            "QUIT" => {
                wire.write("221 2.0.0 Goodbye\r\n").await?;
                break;
            }
            _ => wire.write("500 5.5.1 Command not recognized\r\n").await?,
        }
    }
    Ok(())
}

fn address_argument<'a>(
    argument: &'a str,
    kind: &str,
    allow_empty: bool,
) -> Result<(String, &'a str)> {
    let (prefix, rest) = argument.split_once(':').context("missing path prefix")?;
    ensure!(prefix.eq_ignore_ascii_case(kind), "invalid path prefix");
    let rest = rest.trim_start();
    let rest = rest
        .strip_prefix('<')
        .context("path must be enclosed in brackets")?;
    let (address, parameters) = rest.split_once('>').context("missing path terminator")?;
    let address = if address.is_empty() && allow_empty {
        String::new()
    } else {
        config::transport_email(address)?
    };
    Ok((address, parameters.trim()))
}

fn decode_login(username: &str, password: &str) -> Result<(String, String)> {
    Ok((
        String::from_utf8(STANDARD.decode(username)?)?,
        String::from_utf8(STANDARD.decode(password)?)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn envelope_paths_do_not_accept_command_injection() {
        assert!(
            address_argument(
                "FROM:<a@example.com\r\nRCPT TO:<b@example.com>",
                "FROM",
                true
            )
            .is_err()
        );
        assert!(address_argument("TO:<>", "TO", false).is_err());
        assert_eq!(
            address_argument("FROM:<> SIZE=2", "FROM", true).unwrap(),
            ("".into(), "SIZE=2")
        );
    }
}
