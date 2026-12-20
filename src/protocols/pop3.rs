use super::Sasl;
use crate::{auth::Principal, core::App, net::Wire, tls::TlsManager};
use anyhow::{Context, Result};
use std::{collections::HashSet, sync::Arc};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct Entry {
    id: Uuid,
    size: i64,
    uid: i64,
}

async fn commit_deletions(app: &App, owner: Uuid, mailbox: Uuid, uids: &[i64]) -> Result<()> {
    if uids.is_empty() {
        return Ok(());
    }
    let mut tx = app.pool.begin().await?;
    crate::core::lock_owner(&mut tx, owner).await?;
    // A move out of the Inbox and back preserves the message UUID but
    // creates a new UID. Only commit deletions from this POP3 snapshot.
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT message_id FROM mailbox_messages WHERE mailbox_id=$1 AND uid=ANY($2)",
    )
    .bind(mailbox)
    .bind(uids)
    .fetch_all(&mut *tx)
    .await?;
    let seq = crate::core::unlink_tx(&mut tx, owner, mailbox, &ids).await?;
    tx.commit().await?;
    if seq > 0 {
        app.notify(owner, seq, "Email");
    }
    Ok(())
}

struct MaildropGuard {
    app: Arc<App>,
    owner: Uuid,
}
impl Drop for MaildropGuard {
    fn drop(&mut self) {
        if let Ok(mut locks) = self.app.maildrop_locks.lock() {
            locks.remove(&self.owner);
        }
    }
}

pub async fn connection(app: Arc<App>, tls: Arc<TlsManager>, mut wire: Wire) -> Result<()> {
    if !app.settings().await?.configured {
        wire.write("-ERR Complete server setup first\r\n").await?;
        return Ok(());
    }
    wire.write("+OK solidMailer POP3 ready\r\n").await?;
    let mut username = String::new();
    let mut account: Option<Principal> = None;
    let mut guard = None;
    let mut _snapshot_budget = None;
    let mut mailbox = Uuid::nil();
    let mut entries: Vec<Entry> = Vec::new();
    let mut deleted: HashSet<usize> = HashSet::new();
    let mut failures = 0;
    loop {
        let line = wire.text_line(2048).await?;
        if let Some(user) = &account {
            if !user.valid(&app.pool).await? {
                wire.write("-ERR [AUTH] Authentication is no longer valid\r\n")
                    .await?;
                break;
            }
        }
        let (command, argument) = line.split_once(' ').unwrap_or((&line, ""));
        let command = command.to_ascii_uppercase();
        match command.as_str() {
            "CAPA" => {
                wire.write("+OK Capability list\r\nTOP\r\nUIDL\r\nRESP-CODES\r\n")
                    .await?;
                if account.is_none() && !wire.secure {
                    wire.write("STLS\r\n").await?;
                }
                if account.is_none()
                    && wire.auth_allowed(app.config.allow_insecure_auth_on_loopback)
                {
                    wire.write("USER\r\nSASL PLAIN LOGIN\r\n").await?;
                }
                wire.write("IMPLEMENTATION solidMailer\r\n.\r\n").await?;
            }
            "STLS" if account.is_none() && !wire.secure => {
                wire.write("+OK Begin TLS\r\n").await?;
                wire = wire.upgrade(tls.server_config(false).await).await?;
                username.clear();
            }
            "USER" if account.is_none() => {
                if !wire.auth_allowed(app.config.allow_insecure_auth_on_loopback) {
                    wire.write("-ERR [AUTH] TLS is required\r\n").await?;
                    continue;
                }
                username = argument.to_string();
                wire.write("+OK Send password\r\n").await?;
            }
            "PASS" | "AUTH" if account.is_none() => {
                if !wire.auth_allowed(app.config.allow_insecure_auth_on_loopback) {
                    wire.write("-ERR [AUTH] TLS is required\r\n").await?;
                    continue;
                }
                let credentials = if command == "PASS" {
                    if username.is_empty() {
                        wire.write("-ERR Send USER first\r\n").await?;
                        continue;
                    }
                    Sasl::Credentials(username.clone(), argument.to_string())
                } else {
                    username.clear();
                    let (mechanism, initial) = argument
                        .split_once(' ')
                        .map_or((argument, None), |(name, s)| (name, Some(s)));
                    super::authenticate(&mut wire, mechanism, initial, "+").await?
                };
                let user = match credentials {
                    Sasl::Credentials(name, password) => match app
                        .authenticate_session_from(&name, &password, wire.peer.ip(), "pop3")
                        .await
                    {
                        Ok(user) => user,
                        Err(error) => {
                            tracing::debug!(error=%error,"POP3 authentication temporarily unavailable");
                            wire.write("-ERR [SYS/TEMP] Authentication temporarily unavailable; retry later\r\n").await?;
                            continue;
                        }
                    },
                    Sasl::Unsupported => {
                        wire.write("-ERR Unsupported authentication mechanism\r\n")
                            .await?;
                        continue;
                    }
                    Sasl::Cancelled => {
                        wire.write("-ERR Authentication cancelled\r\n").await?;
                        continue;
                    }
                    Sasl::Invalid => {
                        wire.write("-ERR Invalid authentication response\r\n")
                            .await?;
                        continue;
                    }
                };
                let Some(principal) = user else {
                    failures += 1;
                    wire.write("-ERR [AUTH] Invalid credentials\r\n").await?;
                    if failures >= 5 {
                        return Ok(());
                    }
                    continue;
                };
                let user = &principal.user;
                let acquired = {
                    let mut locks = app
                        .maildrop_locks
                        .lock()
                        .map_err(|_| anyhow::anyhow!("maildrop lock unavailable"))?;
                    locks.insert(user.id)
                };
                if !acquired {
                    wire.write("-ERR [IN-USE] Maildrop is already locked\r\n")
                        .await?;
                    continue;
                }
                guard = Some(MaildropGuard {
                    app: app.clone(),
                    owner: user.id,
                });
                let inbox = app.mailbox_named(user.id, "INBOX").await?;
                mailbox = inbox.id;
                let snapshot=async {
                    let mut tx=app.pool.begin().await?;
                    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY").execute(&mut *tx).await?;
                    let count:i64=sqlx::query_scalar("SELECT count(*) FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE mm.mailbox_id=$1 AND m.owner_id=$2").bind(mailbox).bind(user.id).fetch_one(&mut *tx).await?;
                    anyhow::ensure!((0..=100000).contains(&count),crate::core::CoreError::RateLimited);
                    let budget=app.snapshot_budget.clone().try_acquire_many_owned(count as u32).map_err(|_|crate::core::CoreError::RateLimited)?;
                    let rows:Vec<Entry>=sqlx::query_as("SELECT m.id,m.size,mm.uid FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE mm.mailbox_id=$1 AND m.owner_id=$2 ORDER BY mm.uid LIMIT 100001").bind(mailbox).bind(user.id).fetch_all(&mut *tx).await?;
                    tx.commit().await?;
                    Ok::<_,anyhow::Error>((rows,budget))
                }.await;
                match snapshot {
                    Ok((rows, budget)) => {
                        entries = rows;
                        _snapshot_budget = Some(budget);
                    }
                    Err(error) => {
                        tracing::debug!(error=%error,"POP3 snapshot unavailable");
                        guard = None;
                        wire.write("-ERR [SYS/TEMP] Maildrop capacity is busy; retry later\r\n")
                            .await?;
                        continue;
                    }
                }
                wire.write(format!("+OK {} messages\r\n", entries.len()))
                    .await?;
                account = Some(principal);
            }
            "QUIT" => {
                if let Some(user) = &account {
                    let uids: Vec<_> = deleted
                        .iter()
                        .filter_map(|index| entries.get(*index).map(|entry| entry.uid))
                        .collect();
                    if let Err(error) = commit_deletions(&app, user.user.id, mailbox, &uids).await {
                        tracing::error!(error=%error,"POP3 deletion commit failed");
                        wire.write(
                            "-ERR [SYS/TEMP] Cannot commit deletions; messages preserved\r\n",
                        )
                        .await?;
                        return Ok(());
                    }
                }
                wire.write("+OK Goodbye\r\n").await?;
                break;
            }
            _ if account.is_none() => wire.write("-ERR [AUTH] Authenticate first\r\n").await?,
            "STAT" => {
                let (count, size) = entries
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !deleted.contains(index))
                    .fold((0, 0i64), |(count, size), (_, entry)| {
                        (count + 1, size + entry.size)
                    });
                wire.write(format!("+OK {count} {size}\r\n")).await?;
            }
            "LIST" | "UIDL" => {
                let selected = if argument.is_empty() {
                    None
                } else {
                    match parse_index(argument, &entries, &deleted) {
                        Ok(index) => Some(index),
                        Err(_) => {
                            wire.write("-ERR No such message\r\n").await?;
                            continue;
                        }
                    }
                };
                if let Some(index) = selected {
                    let entry = &entries[index];
                    wire.write(format!(
                        "+OK {} {}\r\n",
                        index + 1,
                        if command == "LIST" {
                            entry.size.to_string()
                        } else {
                            entry.id.simple().to_string()
                        }
                    ))
                    .await?;
                } else {
                    wire.write("+OK Message listing\r\n").await?;
                    for (index, entry) in entries
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| !deleted.contains(index))
                    {
                        wire.write(format!(
                            "{} {}\r\n",
                            index + 1,
                            if command == "LIST" {
                                entry.size.to_string()
                            } else {
                                entry.id.simple().to_string()
                            }
                        ))
                        .await?;
                    }
                    wire.write(".\r\n").await?;
                }
            }
            "RETR" | "TOP" => {
                let mut arguments = argument.split_whitespace();
                let index =
                    match parse_index(arguments.next().unwrap_or_default(), &entries, &deleted) {
                        Ok(index) => index,
                        Err(_) => {
                            wire.write("-ERR No such message\r\n").await?;
                            continue;
                        }
                    };
                let top = if command == "TOP" {
                    match arguments.next().and_then(|v| v.parse::<usize>().ok()) {
                        Some(value) => Some(value),
                        None => {
                            wire.write("-ERR Invalid body line count\r\n").await?;
                            continue;
                        }
                    }
                } else {
                    None
                };
                let _transfer = app.transfer_slots.acquire().await?;
                let raw = match app
                    .raw_message(
                        account.as_ref().context("missing account")?.user.id,
                        entries[index].id,
                    )
                    .await
                {
                    Ok(raw) => raw,
                    Err(_) => {
                        wire.write("-ERR Message is no longer available\r\n")
                            .await?;
                        continue;
                    }
                };
                let bytes = if let Some(lines) = top {
                    top_lines(&raw, lines)
                } else {
                    &raw
                };
                wire.write(format!("+OK {} octets\r\n", bytes.len()))
                    .await?;
                wire.dot_message(bytes).await?;
            }
            "DELE" => match parse_index(argument, &entries, &deleted) {
                Ok(index) => {
                    deleted.insert(index);
                    wire.write("+OK Marked for deletion\r\n").await?;
                }
                Err(_) => wire.write("-ERR No such message\r\n").await?,
            },
            "RSET" => {
                deleted.clear();
                wire.write("+OK Deletions reset\r\n").await?;
            }
            "NOOP" => wire.write("+OK\r\n").await?,
            _ => {
                wire.write("-ERR Unsupported command or invalid state\r\n")
                    .await?
            }
        }
    }
    drop(guard);
    Ok(())
}

fn parse_index(argument: &str, entries: &[Entry], deleted: &HashSet<usize>) -> Result<usize> {
    let index = argument
        .parse::<usize>()?
        .checked_sub(1)
        .context("message indices start at 1")?;
    anyhow::ensure!(
        index < entries.len() && !deleted.contains(&index),
        "no such message"
    );
    Ok(index)
}

fn top_lines(raw: &[u8], count: usize) -> &[u8] {
    let mut position = 0;
    let mut in_body = false;
    let mut lines = 0;
    while position < raw.len() {
        if in_body && lines >= count {
            return &raw[..position];
        }
        let end = raw[position..]
            .iter()
            .position(|&b| b == b'\n')
            .map(|n| position + n + 1)
            .unwrap_or(raw.len());
        if in_body {
            lines += 1;
        } else if &raw[position..end] == b"\r\n" || &raw[position..end] == b"\n" {
            in_body = true;
        }
        position = end;
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn top_returns_headers_and_requested_lines() {
        let raw = b"Subject: test\r\n\r\none\r\ntwo\r\n";
        assert_eq!(top_lines(raw, 0), b"Subject: test\r\n\r\n");
        assert_eq!(top_lines(raw, 1), b"Subject: test\r\n\r\none\r\n");
        assert_eq!(top_lines(raw, 20), raw);
    }
}
