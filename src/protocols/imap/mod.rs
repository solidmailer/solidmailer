mod fetch;
mod search;
pub(crate) mod syntax;

use crate::{
    auth::Principal,
    core::{self, App, CoreError},
    model::Mailbox,
    net::{Wire, sasl_plain},
    tls::TlsManager,
};
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use std::{collections::HashMap, sync::Arc, time::Duration};
use syntax::{Arg, quoted, text, utf7_decode, utf7_encode};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt},
    sync::OwnedSemaphorePermit,
};
use uuid::Uuid;

const MAX_SNAPSHOT: usize = 100_000;

#[derive(Clone, Debug, sqlx::FromRow)]
pub struct Record {
    id: Uuid,
    uid: i64,
    flags: Vec<String>,
    size: i64,
    received_at: DateTime<Utc>,
    received_offset: i32,
    present: bool,
    recent: bool,
}
impl Record {
    fn internal_date(&self) -> DateTime<chrono::FixedOffset> {
        self.received_at.with_timezone(
            &chrono::FixedOffset::east_opt(self.received_offset)
                .unwrap_or(chrono::FixedOffset::east_opt(0).expect("zero offset is valid")),
        )
    }
}

struct Selected {
    mailbox: Mailbox,
    read_only: bool,
    entries: Vec<Record>,
    budget: OwnedSemaphorePermit,
}

struct Session {
    authentication: Option<Principal>,
    selected: Option<Selected>,
    failures: u8,
}

pub async fn connection(app: Arc<App>, tls: Arc<TlsManager>, mut wire: Wire) -> Result<()> {
    if !app.settings().await?.configured {
        wire.write("* BYE Complete server setup first\r\n").await?;
        return Ok(());
    }
    wire.write(format!(
        "* OK [CAPABILITY {}] solidMailer ready\r\n",
        capabilities(&app, &wire, false)
    ))
    .await?;
    let mut session = Session {
        authentication: None,
        selected: None,
        failures: 0,
    };
    loop {
        let command = match syntax::read(&app, &mut wire, session.authentication.is_some()).await {
            Ok(command) => command,
            Err(error) => {
                tracing::debug!(error=%error,"IMAP command stream ended");
                let _ = wire
                    .write("* BYE Invalid command stream or connection closed\r\n")
                    .await;
                return Ok(());
            }
        };
        let arguments = &command.arguments;
        let tag = text(arguments.first())?;
        let name = text(arguments.get(1))?.to_ascii_uppercase();
        let args = &arguments[2..];
        if let Some(principal) = &session.authentication {
            if !authorized(&app, &mut wire, principal).await? {
                break;
            }
        }
        match name.as_str() {
            "STARTTLS" if session.authentication.is_none() && !wire.secure && args.is_empty() => {
                wire.write(format!("{tag} OK Begin TLS\r\n")).await?;
                drop(command);
                wire = wire.upgrade(tls.server_config(false).await).await?;
                continue;
            }
            "LOGOUT" if args.is_empty() => {
                wire.write(format!("* BYE Goodbye\r\n{tag} OK LOGOUT completed\r\n"))
                    .await?;
                break;
            }
            _ => {}
        }
        let result = execute(&app, &mut wire, &mut session, &name, args).await;
        match result {
            Ok(None) => break,
            Ok(Some(code)) => {
                wire.write(format!("{tag} OK {code}{name} completed\r\n"))
                    .await?
            }
            Err(error) => {
                let response = match crate::core::classify_error(&error) {
                    Some(CoreError::Unauthorized) => {
                        "NO [AUTHENTICATIONFAILED] Authentication failed"
                    }
                    Some(CoreError::Forbidden) => {
                        "NO [NOPERM] Permission denied or mailbox is read only"
                    }
                    Some(CoreError::NotFound) => "NO [NONEXISTENT] Object no longer exists",
                    Some(CoreError::Conflict) => "NO [ALREADYEXISTS] Object exists or changed",
                    Some(CoreError::Quota) => "NO [OVERQUOTA] Account quota exceeded",
                    Some(CoreError::RateLimited) => "NO [LIMIT] Retry later",
                    Some(CoreError::Invalid(_)) => "NO [CANNOT] Invalid operation",
                    None if error.downcast_ref::<sqlx::Error>().is_some() => {
                        tracing::error!(error=%error,"IMAP database operation failed");
                        "NO [SERVERBUG] Temporary server failure"
                    }
                    None => "BAD Invalid or unsupported command arguments",
                };
                wire.write(format!("{tag} {response}\r\n")).await?;
            }
        }
        if session.failures >= 5 {
            wire.write("* BYE Too many authentication failures\r\n")
                .await?;
            break;
        }
    }
    Ok(())
}

fn capabilities(app: &App, wire: &Wire, authenticated: bool) -> String {
    let mut value =
        "IMAP4rev1 UIDPLUS MOVE IDLE NAMESPACE ID LITERAL+ SASL-IR UNSELECT".to_string();
    if !authenticated {
        if !wire.secure {
            value.push_str(" STARTTLS");
        }
        if wire.auth_allowed(app.config.allow_insecure_auth_on_loopback) {
            value.push_str(" AUTH=PLAIN")
        } else {
            value.push_str(" LOGINDISABLED")
        }
    }
    value
}

async fn execute(
    app: &Arc<App>,
    wire: &mut Wire,
    session: &mut Session,
    name: &str,
    args: &[Arg],
) -> Result<Option<String>> {
    match name {
        "CAPABILITY" => {
            ensure!(args.is_empty(), "unexpected arguments");
            wire.write(format!(
                "* CAPABILITY {}\r\n",
                capabilities(app, wire, session.authentication.is_some())
            ))
            .await?;
            return Ok(Some(String::new()));
        }
        "NOOP" | "CHECK" => {
            ensure!(args.is_empty(), "unexpected arguments");
            if let Some(selected) = &mut session.selected {
                refresh(
                    app,
                    wire,
                    session
                        .authentication
                        .as_ref()
                        .context("missing user")?
                        .user
                        .id,
                    selected,
                )
                .await?;
            }
            return Ok(Some(String::new()));
        }
        "ID" => {
            wire.write(&format!(
                "* ID (\"name\" \"solidMailer\" \"version\" \"{}\")\r\n",
                crate::VERSION
            ))
            .await?;
            return Ok(Some(String::new()));
        }
        "LOGIN" | "AUTHENTICATE" => {
            ensure!(session.authentication.is_none(), CoreError::Forbidden);
            ensure!(
                wire.auth_allowed(app.config.allow_insecure_auth_on_loopback),
                CoreError::Forbidden
            );
            let (username, password) = if name == "LOGIN" {
                ensure!(args.len() == 2, "LOGIN requires username and password");
                (
                    text(args.first())?.to_string(),
                    text(args.get(1))?.to_string(),
                )
            } else {
                ensure!(
                    args.len() == 1 || args.len() == 2,
                    "invalid authentication arguments"
                );
                ensure!(
                    text(args.first())?.eq_ignore_ascii_case("PLAIN"),
                    "unsupported SASL mechanism"
                );
                let response = if args.len() == 2 {
                    text(args.get(1))?.to_string()
                } else {
                    wire.write("+ \r\n").await?;
                    wire.text_line(4096).await?
                };
                sasl_plain(&response)?
            };
            let user = app
                .authenticate_session_from(&username, &password, wire.peer.ip())
                .await?;
            if user.is_none() {
                session.failures += 1;
                return Err(CoreError::Unauthorized.into());
            }
            session.authentication = user;
            return Ok(Some(format!(
                "[CAPABILITY {}] ",
                capabilities(app, wire, true)
            )));
        }
        _ => {}
    }
    let principal = session
        .authentication
        .as_ref()
        .ok_or(CoreError::Unauthorized)?;
    let owner = principal.user.id;
    match name {
        "NAMESPACE" => {
            ensure!(args.is_empty(), "unexpected arguments");
            wire.write("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n").await?;
        }
        "LIST" | "LSUB" => {
            ensure!(args.len() == 2, "LIST requires reference and pattern");
            let reference = utf7_decode(text(args.first())?)?;
            let pattern = utf7_decode(text(args.get(1))?)?;
            if pattern.is_empty() {
                wire.write(format!("* {name} (\\Noselect) \"/\" \"\"\r\n"))
                    .await?;
            } else {
                let pattern = if pattern.starts_with('/') {
                    pattern.trim_start_matches('/').to_string()
                } else {
                    format!("{reference}{pattern}")
                };
                let boxes = app.mailboxes(owner).await?;
                let mut entries: HashMap<String, Option<&Mailbox>> = HashMap::new();
                for mailbox in &boxes {
                    if name == "LSUB" && !mailbox.subscribed {
                        continue;
                    }
                    entries.insert(mailbox.name.clone(), Some(mailbox));
                    let mut parent = mailbox.name.as_str();
                    while let Some((head, _)) = parent.rsplit_once('/') {
                        entries.entry(head.to_string()).or_insert(None);
                        parent = head;
                    }
                }
                let mut keys: Vec<_> = entries.keys().collect();
                keys.sort();
                for key in keys {
                    if !syntax::list_match(&pattern, key) {
                        continue;
                    }
                    let mut flags = Vec::new();
                    if let Some(mailbox) = entries[key] {
                        if let Some(role) = &mailbox.role {
                            if let Some(flag) = special_use(role) {
                                flags.push(flag);
                            }
                        }
                    } else {
                        flags.push("\\Noselect");
                    }
                    flags.push(
                        if entries
                            .keys()
                            .any(|other| other.starts_with(&format!("{key}/")))
                        {
                            "\\HasChildren"
                        } else {
                            "\\HasNoChildren"
                        },
                    );
                    wire.write(format!(
                        "* {name} ({}) \"/\" {}\r\n",
                        flags.join(" "),
                        quoted(&utf7_encode(key))
                    ))
                    .await?;
                }
            }
        }
        "CREATE" => {
            ensure!(args.len() == 1, "invalid CREATE");
            app.create_mailbox(owner, &decode_name(args.first())?)
                .await?;
        }
        "RENAME" => {
            ensure!(args.len() == 2, "invalid RENAME");
            let mailbox = app
                .mailbox_named(owner, &decode_name(args.first())?)
                .await?;
            app.rename_imap_mailbox(owner, mailbox.id, &decode_name(args.get(1))?)
                .await?;
        }
        "DELETE" => {
            ensure!(args.len() == 1, "invalid DELETE");
            let mailbox = app
                .mailbox_named(owner, &decode_name(args.first())?)
                .await?;
            app.delete_mailbox(owner, mailbox.id).await?;
            if session
                .selected
                .as_ref()
                .is_some_and(|s| s.mailbox.id == mailbox.id)
            {
                session.selected = None;
            }
        }
        "SUBSCRIBE" | "UNSUBSCRIBE" => {
            ensure!(args.len() == 1, "invalid subscription");
            let mailbox = app
                .mailbox_named(owner, &decode_name(args.first())?)
                .await?;
            sqlx::query("UPDATE mailboxes SET subscribed=$1 WHERE id=$2 AND owner_id=$3")
                .bind(name == "SUBSCRIBE")
                .bind(mailbox.id)
                .bind(owner)
                .execute(&app.pool)
                .await?;
        }
        "SELECT" | "EXAMINE" => {
            ensure!(args.len() == 1, "invalid SELECT");
            session.selected = None;
            let mailbox = app
                .mailbox_named(owner, &decode_name(args.first())?)
                .await?;
            let read_only = name == "EXAMINE";
            let entries = snapshot(app, owner, mailbox.id, read_only).await?;
            let budget = app
                .snapshot_budget
                .clone()
                .try_acquire_many_owned(entries.len().max(1) as u32)
                .map_err(|_| CoreError::RateLimited)?;
            wire.write("* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n")
                .await?;
            wire.write(format!("* {} EXISTS\r\n* {} RECENT\r\n* OK [UIDVALIDITY {}] Stable mailbox identity\r\n* OK [UIDNEXT {}] Next UID\r\n* OK [PERMANENTFLAGS ({})] Supported flags\r\n",entries.len(),entries.iter().filter(|r|r.recent).count(),mailbox.uid_validity,mailbox.uid_next,if read_only{""}else{"\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*"})).await?;
            if let Some(index) = entries
                .iter()
                .position(|row| !row.flags.iter().any(|flag| flag == "\\Seen"))
            {
                wire.write(format!(
                    "* OK [UNSEEN {}] First unseen message\r\n",
                    index + 1
                ))
                .await?;
            }
            session.selected = Some(Selected {
                mailbox,
                read_only,
                entries,
                budget,
            });
            return Ok(Some(format!(
                "[{}] ",
                if read_only { "READ-ONLY" } else { "READ-WRITE" }
            )));
        }
        "STATUS" => {
            ensure!(
                args.len() >= 4 && args[1].is("(") && args.last().is_some_and(|arg| arg.is(")")),
                "invalid STATUS"
            );
            let mailbox = app
                .mailbox_named(owner, &decode_name(args.first())?)
                .await?;
            let mut values = Vec::new();
            for arg in &args[2..args.len() - 1] {
                let attribute = arg.text()?.to_ascii_uppercase();
                let value =
                    match attribute.as_str() {
                        "MESSAGES" => mailbox.total,
                        "UNSEEN" => mailbox.unread,
                        "UIDNEXT" => mailbox.uid_next,
                        "UIDVALIDITY" => mailbox.uid_validity,
                        "RECENT" => sqlx::query_scalar(
                            "SELECT count(*) FROM mailbox_messages WHERE mailbox_id=$1 AND recent",
                        )
                        .bind(mailbox.id)
                        .fetch_one(&app.pool)
                        .await?,
                        _ => bail!("unsupported status attribute"),
                    };
                values.push(format!("{attribute} {value}"));
            }
            wire.write(format!(
                "* STATUS {} ({})\r\n",
                quoted(&utf7_encode(&mailbox.name)),
                values.join(" ")
            ))
            .await?;
        }
        "APPEND" => {
            ensure!(args.len() >= 2, "invalid APPEND");
            let mailbox = app
                .mailbox_named(owner, &decode_name(args.first())?)
                .await?;
            let Some(Arg::Literal(raw)) = args.last() else {
                bail!("APPEND requires a message literal")
            };
            let mut offset = 1;
            let mut flags = Vec::new();
            let mut received = None;
            if args.get(offset).is_some_and(|arg| arg.is("(")) {
                offset += 1;
                while offset < args.len() - 1 && !args[offset].is(")") {
                    flags.push(args[offset].text()?.to_string());
                    offset += 1;
                }
                ensure!(
                    args.get(offset).is_some_and(|arg| arg.is(")")),
                    "unterminated flags"
                );
                offset += 1;
            }
            if offset < args.len() - 1 {
                received = Some(DateTime::parse_from_str(
                    text(args.get(offset))?,
                    "%d-%b-%Y %H:%M:%S %z",
                )?);
                offset += 1;
            }
            ensure!(offset == args.len() - 1, "invalid APPEND arguments");
            let (_, uid) = app
                .append_with_date(owner, mailbox.id, raw.clone(), flags, received)
                .await?;
            return Ok(Some(format!("[APPENDUID {} {uid}] ", mailbox.uid_validity)));
        }
        "UNSELECT" | "CLOSE" => {
            ensure!(args.is_empty(), "unexpected arguments");
            let selected = session
                .selected
                .as_ref()
                .context("select a mailbox first")?;
            if name == "CLOSE" && !selected.read_only {
                expunge(app, owner, selected, None).await?;
            }
            session.selected = None;
        }
        _ => {
            let selected = session
                .selected
                .as_mut()
                .context("select a mailbox first")?;
            let (command, args, uid) = if name == "UID" {
                (text(args.first())?.to_ascii_uppercase(), &args[1..], true)
            } else {
                (name.to_string(), args, false)
            };
            if matches!(
                command.as_str(),
                "FETCH" | "STORE" | "SEARCH" | "COPY" | "MOVE" | "EXPUNGE"
            ) {
                refresh_flags(app, wire, owner, selected).await?;
            }
            match command.as_str() {
                "FETCH" => fetch_messages(app, wire, owner, selected, args, uid).await?,
                "STORE" => store(app, wire, owner, selected, args, uid).await?,
                "SEARCH" => {
                    let expression = search::Search::parse(args)?;
                    let mut found = Vec::new();
                    let maximum = selected.entries.len() as u32;
                    let uid_max = selected.entries.last().map(|r| r.uid as u32).unwrap_or(0);
                    let _transfer = app.transfer_slots.acquire().await?;
                    for (index, record) in selected.entries.iter().enumerate() {
                        if !record.present {
                            continue;
                        }
                        let raw = if expression.needs_body() {
                            match app.raw_message(owner, record.id).await {
                                Ok(raw) => Some(raw),
                                Err(error)
                                    if matches!(
                                        error.downcast_ref::<CoreError>(),
                                        Some(CoreError::NotFound)
                                    ) =>
                                {
                                    continue;
                                }
                                Err(error) => return Err(error),
                            }
                        } else {
                            None
                        };
                        if expression.matches(
                            record,
                            index as u32 + 1,
                            maximum,
                            uid_max,
                            raw.as_deref(),
                        )? {
                            found.push(if uid {
                                record.uid.to_string()
                            } else {
                                (index + 1).to_string()
                            });
                        }
                    }
                    wire.write(format!(
                        "* SEARCH{}\r\n",
                        if found.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", found.join(" "))
                        }
                    ))
                    .await?;
                }
                "COPY" | "MOVE" => {
                    ensure!(args.len() == 2, "COPY/MOVE requires a set and destination");
                    ensure!(
                        command != "MOVE" || !selected.read_only,
                        CoreError::Forbidden
                    );
                    let target = app.mailbox_named(owner, &decode_name(args.get(1))?).await?;
                    let ids = selected_ids(selected, text(args.first())?, uid)?;
                    let mapped = app
                        .copy_or_move(
                            owner,
                            selected.mailbox.id,
                            target.id,
                            &ids,
                            command == "MOVE",
                        )
                        .await?;
                    if command == "MOVE" {
                        refresh(app, wire, owner, selected).await?;
                    }
                    if !mapped.is_empty() {
                        return Ok(Some(format!(
                            "[COPYUID {} {} {}] ",
                            target.uid_validity,
                            mapped
                                .iter()
                                .map(|v| v.0.to_string())
                                .collect::<Vec<_>>()
                                .join(","),
                            mapped
                                .iter()
                                .map(|v| v.1.to_string())
                                .collect::<Vec<_>>()
                                .join(",")
                        )));
                    }
                }
                "EXPUNGE" => {
                    ensure!(!selected.read_only, CoreError::Forbidden);
                    let set = if uid {
                        ensure!(args.len() == 1, "UID EXPUNGE requires a set");
                        Some(text(args.first())?)
                    } else {
                        ensure!(args.is_empty(), "unexpected arguments");
                        None
                    };
                    expunge(app, owner, selected, set).await?;
                    refresh(app, wire, owner, selected).await?;
                }
                "IDLE" if !uid => {
                    ensure!(args.is_empty(), "unexpected arguments");
                    if !idle(app, wire, principal, selected).await? {
                        return Ok(None);
                    }
                }
                _ => bail!("unsupported command"),
            }
        }
    }
    Ok(Some(String::new()))
}

fn special_use(role: &str) -> Option<&'static str> {
    match role {
        "drafts" => Some("\\Drafts"),
        "sent" => Some("\\Sent"),
        "trash" => Some("\\Trash"),
        "junk" => Some("\\Junk"),
        "archive" => Some("\\Archive"),
        _ => None,
    }
}
fn decode_name(arg: Option<&Arg>) -> Result<String> {
    let name = utf7_decode(text(arg)?)?;
    Ok(if name.eq_ignore_ascii_case("INBOX") {
        "INBOX".to_string()
    } else {
        name.trim_end_matches('/').to_string()
    })
}

async fn snapshot(app: &App, owner: Uuid, mailbox: Uuid, read_only: bool) -> Result<Vec<Record>> {
    snapshot_authenticated(app, owner, mailbox, read_only, None).await
}

async fn snapshot_authenticated(
    app: &App,
    owner: Uuid,
    mailbox: Uuid,
    read_only: bool,
    principal: Option<&Principal>,
) -> Result<Vec<Record>> {
    let _transfer = app.transfer_slots.acquire().await?;
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, owner).await?;
    if let Some(principal) = principal {
        ensure!(
            principal.user.id == owner && principal.valid_locked(&mut tx).await?,
            CoreError::Unauthorized
        );
    }
    let entries:Vec<Record>=sqlx::query_as("SELECT m.id,mm.uid,mm.flags,m.size,m.received_at,m.received_offset,mm.recent,true present FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE mm.mailbox_id=$1 AND m.owner_id=$2 ORDER BY mm.uid LIMIT 100001")
        .bind(mailbox).bind(owner).fetch_all(&mut *tx).await?;
    ensure!(
        entries.len() <= MAX_SNAPSHOT,
        CoreError::Invalid("mailbox selection limit reached".into())
    );
    if !read_only {
        sqlx::query("UPDATE mailbox_messages SET recent=false WHERE mailbox_id=$1 AND recent")
            .bind(mailbox)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(entries)
}

async fn refresh(app: &App, wire: &mut Wire, owner: Uuid, selected: &mut Selected) -> Result<()> {
    app.mailbox(owner, selected.mailbox.id).await?;
    let entries = snapshot(app, owner, selected.mailbox.id, selected.read_only).await?;
    refresh_entries(app, wire, selected, entries, None).await?;
    Ok(())
}

async fn refresh_entries(
    app: &App,
    wire: &mut Wire,
    selected: &mut Selected,
    mut entries: Vec<Record>,
    principal: Option<&Principal>,
) -> Result<bool> {
    let needed = entries.len().max(1);
    if needed > selected.budget.num_permits() {
        let extra = app
            .snapshot_budget
            .clone()
            .try_acquire_many_owned((needed - selected.budget.num_permits()) as u32)
            .map_err(|_| CoreError::RateLimited)?;
        selected.budget.merge(extra);
    }
    // Retain row admission during the final credential query and all output.
    // A shrinking refresh still owns its old rows until they are replaced.
    if let Some(principal) = principal {
        if !authorized(app, wire, principal).await? {
            return Ok(false);
        }
    }
    let old: HashMap<_, _> = selected
        .entries
        .iter()
        .map(|entry| (entry.uid, entry))
        .collect();
    let actual: HashMap<_, _> = entries.iter().map(|entry| (entry.uid, entry)).collect();
    let mut removed = 0;
    for (index, entry) in selected.entries.iter().enumerate() {
        if !actual.contains_key(&entry.uid) {
            wire.write(format!("* {} EXPUNGE\r\n", index + 1 - removed))
                .await?;
            removed += 1;
        }
    }
    if entries.len() != selected.entries.len() - removed {
        wire.write(format!("* {} EXISTS\r\n", entries.len()))
            .await?;
    }
    for (index, entry) in entries.iter_mut().enumerate() {
        if let Some(previous) = old.get(&entry.uid) {
            entry.recent |= previous.recent;
            if entry.flags != previous.flags {
                write_flags(wire, index + 1, entry, true).await?;
            }
        }
    }
    let recent = entries.iter().filter(|entry| entry.recent).count();
    if recent != selected.entries.iter().filter(|entry| entry.recent).count() {
        wire.write(format!("* {recent} RECENT\r\n")).await?;
    }
    selected.entries = entries;
    if needed < selected.budget.num_permits() {
        drop(
            selected
                .budget
                .split(selected.budget.num_permits() - needed),
        );
    }
    Ok(true)
}

/// Refresh flags without renumbering sequences. RFC 3501 forbids unsolicited
/// EXPUNGE while FETCH/STORE/SEARCH is running, so retain vanished placeholders
/// until NOOP/IDLE or another operation can announce the expunge safely.
async fn refresh_flags(
    app: &App,
    wire: &mut Wire,
    owner: Uuid,
    selected: &mut Selected,
) -> Result<()> {
    selected.mailbox = app.mailbox(owner, selected.mailbox.id).await?;
    let rows:Vec<(i64,Vec<String>)>=sqlx::query_as("SELECT mm.uid,mm.flags FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE mm.mailbox_id=$1 AND m.owner_id=$2 ORDER BY mm.uid LIMIT 100001").bind(selected.mailbox.id).bind(owner).fetch_all(&app.pool).await?;
    ensure!(
        rows.len() <= MAX_SNAPSHOT,
        CoreError::Invalid("mailbox selection limit exceeded".into())
    );
    let current = rows.into_iter().collect::<HashMap<_, _>>();
    for (index, record) in selected.entries.iter_mut().enumerate() {
        record.present = current.contains_key(&record.uid);
        if let Some(flags) = current.get(&record.uid) {
            if flags != &record.flags {
                record.flags = flags.clone();
                write_flags(wire, index + 1, record, true).await?;
            }
        }
    }
    Ok(())
}

fn selected_ids(selected: &Selected, set: &str, uid: bool) -> Result<Vec<Uuid>> {
    let maximum = if uid {
        selected.entries.last().map(|r| r.uid as u32).unwrap_or(0)
    } else {
        selected.entries.len() as u32
    };
    let ranges = syntax::sequence_set(set, maximum)?;
    Ok(selected
        .entries
        .iter()
        .enumerate()
        .filter(|(index, entry)| {
            entry.present
                && syntax::in_set(
                    if uid {
                        entry.uid as u32
                    } else {
                        *index as u32 + 1
                    },
                    &ranges,
                )
        })
        .map(|(_, entry)| entry.id)
        .collect())
}

fn visible_flags(record: &Record) -> String {
    let mut flags = record.flags.clone();
    if record.recent {
        flags.push("\\Recent".into());
    }
    flags.join(" ")
}
async fn write_flags(wire: &mut Wire, index: usize, record: &Record, uid: bool) -> Result<()> {
    wire.write(format!(
        "* {index} FETCH (FLAGS ({}){})\r\n",
        visible_flags(record),
        if uid {
            format!(" UID {}", record.uid)
        } else {
            String::new()
        }
    ))
    .await
}

async fn fetch_messages(
    app: &App,
    wire: &mut Wire,
    owner: Uuid,
    selected: &mut Selected,
    args: &[Arg],
    uid: bool,
) -> Result<()> {
    ensure!(args.len() >= 2, "FETCH requires set and attributes");
    let ids = selected_ids(selected, text(args.first())?, uid)?;
    let mut attributes = syntax::flag_arguments(&args[1..])?;
    if attributes.len() == 1 {
        attributes = match attributes[0].to_ascii_uppercase().as_str() {
            "ALL" => vec!["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"],
            "FAST" => vec!["FLAGS", "INTERNALDATE", "RFC822.SIZE"],
            "FULL" => vec!["FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"],
            _ => Vec::new(),
        }
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>()
        .into_iter()
        .chain(
            if matches!(
                attributes[0].to_ascii_uppercase().as_str(),
                "ALL" | "FAST" | "FULL"
            ) {
                None
            } else {
                Some(attributes[0].clone())
            },
        )
        .collect();
    }
    ensure!(
        !attributes.is_empty() && attributes.len() <= 100,
        "invalid FETCH attributes"
    );
    if uid && !attributes.iter().any(|v| v.eq_ignore_ascii_case("UID")) {
        attributes.push("UID".into());
    }
    let _transfer = app.transfer_slots.acquire().await?;
    for index in 0..selected.entries.len() {
        if !ids.contains(&selected.entries[index].id) {
            continue;
        }
        let needs_raw = attributes.iter().any(|v| {
            !matches!(
                v.to_ascii_uppercase().as_str(),
                "FLAGS" | "UID" | "INTERNALDATE" | "RFC822.SIZE"
            )
        });
        let record = &selected.entries[index];
        let raw = if needs_raw {
            match app.raw_message(owner, record.id).await {
                Ok(raw) => Some(raw),
                Err(error)
                    if matches!(error.downcast_ref::<CoreError>(), Some(CoreError::NotFound)) =>
                {
                    selected.entries[index].present = false;
                    continue;
                }
                Err(error) => return Err(error),
            }
        } else {
            None
        };
        let mut mark_seen = false;
        let mut response_bytes = 0usize;
        // Validate and prepare before starting a literal response, so errors cannot corrupt framing.
        let mut parts: Vec<(String, Option<Vec<u8>>)> = Vec::new();
        for attribute in &attributes {
            let upper = attribute.to_ascii_uppercase();
            let value = match upper.as_str() {
                "FLAGS" => format!("FLAGS ({})", visible_flags(record)),
                "UID" => format!("UID {}", record.uid),
                "INTERNALDATE" => format!(
                    "INTERNALDATE {}",
                    quoted(
                        &record
                            .internal_date()
                            .format("%d-%b-%Y %H:%M:%S %z")
                            .to_string()
                    )
                ),
                "RFC822.SIZE" => format!("RFC822.SIZE {}", record.size),
                "ENVELOPE" => format!(
                    "ENVELOPE {}",
                    fetch::envelope(
                        fetch::parsed(raw.as_deref().context("missing MIME data")?)?.root()
                    )
                ),
                "BODY" | "BODYSTRUCTURE" => format!(
                    "{upper} {}",
                    fetch::body_structure(
                        fetch::parsed(raw.as_deref().context("missing MIME data")?)?.root_part(),
                        upper == "BODYSTRUCTURE",
                        0
                    )
                ),
                _ => {
                    let section = fetch::section_limited(
                        raw.as_deref().context("missing MIME data")?,
                        attribute,
                        128 * 1024 * 1024 - response_bytes,
                    )?;
                    mark_seen |= section.marks_seen;
                    response_bytes = response_bytes
                        .checked_add(section.bytes.len() + section.label.len() + 32)
                        .context("FETCH response overflow")?;
                    ensure!(response_bytes <= 128 * 1024 * 1024, CoreError::RateLimited);
                    parts.push((
                        format!("{} {{{}}}\r\n", section.label, section.bytes.len()),
                        Some(section.bytes),
                    ));
                    continue;
                }
            };
            response_bytes = response_bytes
                .checked_add(value.len())
                .context("FETCH response overflow")?;
            ensure!(response_bytes <= 128 * 1024 * 1024, CoreError::RateLimited);
            parts.push((value, None));
        }
        if mark_seen && !selected.read_only && !record.flags.iter().any(|flag| flag == "\\Seen") {
            selected.entries[index].flags = app
                .store_flags(
                    owner,
                    selected.mailbox.id,
                    record.id,
                    "add",
                    &["\\Seen".into()],
                )
                .await?;
            let flags = format!("FLAGS ({})", visible_flags(&selected.entries[index]));
            for (value, literal) in &mut parts {
                if literal.is_none() && value.starts_with("FLAGS (") {
                    *value = flags.clone();
                }
            }
        }
        let record = &selected.entries[index];
        wire.write(format!("* {} FETCH (", index + 1)).await?;
        for (index, (value, bytes)) in parts.into_iter().enumerate() {
            if index > 0 {
                wire.write(" ").await?;
            }
            wire.write(value).await?;
            if let Some(bytes) = bytes {
                wire.write(bytes).await?;
            }
        }
        wire.write(")\r\n").await?;
        if mark_seen && !attributes.iter().any(|v| v.eq_ignore_ascii_case("FLAGS")) {
            write_flags(wire, index + 1, record, uid).await?;
        }
    }
    Ok(())
}

async fn store(
    app: &App,
    wire: &mut Wire,
    owner: Uuid,
    selected: &mut Selected,
    args: &[Arg],
    uid: bool,
) -> Result<()> {
    ensure!(!selected.read_only, CoreError::Forbidden);
    ensure!(args.len() >= 3, "STORE requires set, operation and flags");
    let ids = selected_ids(selected, text(args.first())?, uid)?;
    let operation = text(args.get(1))?.to_ascii_uppercase();
    let silent = operation.ends_with(".SILENT");
    let action = match operation.trim_end_matches(".SILENT") {
        "FLAGS" => "replace",
        "+FLAGS" => "add",
        "-FLAGS" => "remove",
        _ => bail!("invalid STORE operation"),
    };
    let flags = syntax::flag_arguments(&args[2..])?;
    for (index, record) in selected.entries.iter_mut().enumerate() {
        if ids.contains(&record.id) {
            record.flags = app
                .store_flags(owner, selected.mailbox.id, record.id, action, &flags)
                .await?;
            if !silent {
                write_flags(wire, index + 1, record, uid).await?;
            }
        }
    }
    Ok(())
}

async fn expunge(app: &App, owner: Uuid, selected: &Selected, set: Option<&str>) -> Result<()> {
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, owner).await?;
    let rows:Vec<(Uuid,i64)>=sqlx::query_as("SELECT message_id,uid FROM mailbox_messages WHERE mailbox_id=$1 AND '\\Deleted'=ANY(flags) ORDER BY uid")
        .bind(selected.mailbox.id).fetch_all(&mut *tx).await?;
    let range = set
        .map(|set| {
            syntax::sequence_set(
                set,
                selected.entries.last().map(|r| r.uid as u32).unwrap_or(0),
            )
        })
        .transpose()?;
    let mut latest = 0;
    for (id, uid) in rows {
        if range
            .as_ref()
            .is_some_and(|range| !syntax::in_set(uid as u32, range))
        {
            continue;
        }
        sqlx::query("DELETE FROM mailbox_messages WHERE mailbox_id=$1 AND message_id=$2")
            .bind(selected.mailbox.id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let remains: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mailbox_messages WHERE message_id=$1)")
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        if !remains {
            sqlx::query("DELETE FROM messages WHERE id=$1 AND owner_id=$2")
                .bind(id)
                .bind(owner)
                .execute(&mut *tx)
                .await?;
        }
        latest = core::change(
            &mut tx,
            owner,
            "Email",
            &id.to_string(),
            if remains { "updated" } else { "destroyed" },
        )
        .await?;
    }
    if latest > 0 {
        latest = core::change(
            &mut tx,
            owner,
            "Mailbox",
            &selected.mailbox.id.to_string(),
            "updated",
        )
        .await?;
    }
    tx.commit().await?;
    if latest > 0 {
        app.notify(owner, latest, "Email");
    }
    Ok(())
}

async fn authorized(app: &App, wire: &mut Wire, principal: &Principal) -> Result<bool> {
    if principal.valid(&app.pool).await? {
        return Ok(true);
    }
    wire.write("* BYE Authentication is no longer valid\r\n")
        .await?;
    Ok(false)
}

async fn refresh_idle(
    app: &App,
    wire: &mut Wire,
    principal: &Principal,
    selected: &mut Selected,
) -> Result<bool> {
    if !authorized(app, wire, principal).await? {
        return Ok(false);
    }
    let captured = async {
        app.mailbox(principal.user.id, selected.mailbox.id).await?;
        snapshot_authenticated(
            app,
            principal.user.id,
            selected.mailbox.id,
            selected.read_only,
            Some(principal),
        )
        .await
    }
    .await;
    match captured {
        Ok(entries) => refresh_entries(app, wire, selected, entries, Some(principal)).await,
        Err(error) => {
            // Deactivation may reject the owner lock, and revocation may reject
            // the verifier lock. Close the session rather than completing IDLE.
            if !authorized(app, wire, principal).await? {
                return Ok(false);
            }
            Err(error)
        }
    }
}

async fn idle(
    app: &App,
    wire: &mut Wire,
    principal: &Principal,
    selected: &mut Selected,
) -> Result<bool> {
    let owner = principal.user.id;
    let mut changes = app.changes.subscribe();
    if !refresh_idle(app, wire, principal, selected).await? {
        return Ok(false);
    }
    wire.write("+ Idling\r\n").await?;
    let mut keepalive = tokio::time::interval(Duration::from_secs(29 * 60));
    keepalive.tick().await;
    let mut polling = tokio::time::interval(Duration::from_secs(30));
    polling.tick().await;
    let mut line = Vec::new();
    loop {
        tokio::select! {
            result=async {(&mut wire.reader).take((1025-line.len()) as u64).read_until(b'\n',&mut line).await}=>{
                let count=result?;ensure!(count>0&&line.len()<=1024,"IDLE client disconnected or line too large");
                if line.ends_with(b"\n"){ensure!(line==b"DONE\r\n"||line==b"done\r\n"||line==b"DONE\n", "expected DONE");return authorized(app,wire,principal).await}
            }
            event=changes.recv()=>{if (event.is_err()||event.is_ok_and(|event|event.owner==owner))&&!refresh_idle(app,wire,principal,selected).await?{return Ok(false)}}
            _=polling.tick()=>{if !refresh_idle(app,wire,principal,selected).await?{return Ok(false)}}
            _=keepalive.tick()=>{if !authorized(app,wire,principal).await?{return Ok(false)}wire.write("* OK Still idling\r\n").await?;}
        }
    }
}
