mod acl;
mod fetch;
mod index;
mod search;
mod sync;
pub(crate) use index::grams;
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
    revision: i64,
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
    highest: i64,
    condstore: bool,
    qresync: bool,
    removals: bool,
    recent: usize,
    mailbox: Mailbox,
    read_only: bool,
    entries: Vec<Record>,
    budget: OwnedSemaphorePermit,
}

struct Session {
    condstore: bool,
    qresync: bool,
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
        condstore: false,
        qresync: false,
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
        let result = acl::run(&app, &mut wire, &mut session, &name, args).await;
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
        "IMAP4rev1 UIDPLUS MOVE IDLE NAMESPACE ID LITERAL+ SASL-IR UNSELECT ENABLE CONDSTORE QRESYNC ACL RIGHTS=texk".to_string();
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
                refresh(app, wire, selected.mailbox.owner_id, selected).await?;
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
    let grant = crate::teams::ACCESS
        .try_with(Clone::clone)
        .unwrap_or_else(|_| crate::teams::Grant::personal(&principal.user));
    let owner = grant.owner;
    match name {
        "ENABLE" => {
            ensure!(
                session.selected.is_none() && !args.is_empty(),
                "ENABLE before SELECT"
            );
            let mut list = String::new();
            if args.iter().any(|a| a.is("QRESYNC")) {
                session.qresync = true;
                list.push_str(" QRESYNC");
            }
            if session.qresync || args.iter().any(|a| a.is("CONDSTORE")) {
                session.condstore = true;
                list.push_str(" CONDSTORE");
            }
            wire.write(format!("* ENABLED{list}\r\n")).await?;
        }
        "NAMESPACE" => {
            ensure!(args.is_empty(), "unexpected arguments");
            wire.write("* NAMESPACE ((\"\" \"/\")) NIL ((\"Shared/\" \"/\"))\r\n")
                .await?;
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
                let boxes = acl::list(app, &principal.user).await?;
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
            ensure!(!args.is_empty(), "invalid SELECT");
            let request = sync::select(&args[1..], session.qresync)?;
            session.condstore |= args.len() > 1;
            session.selected = None;
            let mailbox = app
                .mailbox_named(owner, &decode_name(args.first())?)
                .await?;
            let read_only = name == "EXAMINE" || !grant.rights.contains(['w', 'i', 'e']);
            let mut mailbox = mailbox;
            let (entries, highest, next) = snapshot(app, owner, mailbox.id, read_only).await?;
            mailbox.uid_next = next;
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
            if session.condstore {
                wire.write(format!(
                    "* OK [HIGHESTMODSEQ {highest}] Mailbox revision\r\n"
                ))
                .await?;
            }
            session.selected = Some(Selected {
                highest,
                recent: entries.iter().filter(|r| r.recent).count(),
                condstore: session.condstore,
                qresync: session.qresync,
                removals: false,
                mailbox,
                read_only,
                entries,
                budget,
            });
            if let Some(req) = request {
                sync::replay(app, wire, session.selected.as_ref().unwrap(), req).await?;
            }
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
                        "HIGHESTMODSEQ" => {
                            session.condstore = true;
                            if let Some(s) = session.selected.as_mut() {
                                s.condstore = true;
                            }
                            sqlx::query_scalar("SELECT highest FROM imap_state WHERE id=$1")
                                .bind(mailbox.id)
                                .fetch_one(&app.pool)
                                .await?
                        }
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
                quoted(&utf7_encode(&if grant.delegated() {
                    format!("Shared/{}/{}", grant.email, mailbox.name)
                } else {
                    mailbox.name
                })),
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
            if flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted")) {
                grant.require('t')?;
            }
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
            if name == "CLOSE" && !selected.read_only && grant.has('e') {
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
                if matches!(command.as_str(), "FETCH" | "SEARCH" | "STORE")
                    && args
                        .iter()
                        .any(|a| a.is("MODSEQ") || a.is("CHANGEDSINCE") || a.is("UNCHANGEDSINCE"))
                {
                    selected.condstore = true;
                    session.condstore = true;
                }
                sync::advance(app, wire, owner, selected, false, None).await?;
            }
            match command.as_str() {
                "FETCH" => fetch_messages(app, wire, owner, selected, args, uid).await?,
                "STORE" => return Ok(Some(store(app, wire, owner, selected, args, uid).await?)),
                "SEARCH" => {
                    let expression = search::Search::parse(args)?;
                    let mut found = Vec::new();
                    let mut batch = index::Batch::default();
                    let mut max_modseq = 0;
                    let want_modseq = args.iter().any(|a| a.is("MODSEQ"));
                    let candidates =
                        index::candidates(app, owner, selected.mailbox.id, &expression).await?;
                    let maximum = selected.entries.len() as u32;
                    let uid_max = selected.entries.last().map(|r| r.uid as u32).unwrap_or(0);
                    let _transfer = app.transfer_slots.acquire().await?;
                    for (index, record) in selected.entries.iter().enumerate() {
                        if !record.present
                            || candidates.as_ref().is_some_and(|c| !c.contains(&record.id))
                        {
                            continue;
                        }
                        let raw = if expression.needs_body() {
                            let Some(raw) = batch
                                .take(app, owner, &selected.entries, index, candidates.as_ref())
                                .await?
                            else {
                                continue;
                            };
                            Some(raw)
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
                            max_modseq = max_modseq.max(record.revision);
                            found.push(if uid {
                                record.uid.to_string()
                            } else {
                                (index + 1).to_string()
                            });
                        }
                    }
                    if want_modseq && max_modseq > 0 {
                        found.push(format!("(MODSEQ {max_modseq})"));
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

async fn snapshot(
    app: &App,
    owner: Uuid,
    mailbox: Uuid,
    read_only: bool,
) -> Result<(Vec<Record>, i64, i64)> {
    let _transfer = app.transfer_slots.acquire().await?;
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, owner).await?;
    let (highest, next): (i64, i64) =
        sqlx::query_as("SELECT highest,uid_next FROM imap_state WHERE id=$1 AND owner_id=$2")
            .bind(mailbox)
            .bind(owner)
            .fetch_one(&mut *tx)
            .await?;
    let entries:Vec<Record>=sqlx::query_as("SELECT m.id,mm.uid,mm.flags,mm.imap_rev revision,m.size,m.received_at,m.received_offset,mm.recent,true present FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE mm.mailbox_id=$1 AND m.owner_id=$2 ORDER BY mm.uid LIMIT 100001")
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
    Ok((entries, highest, next))
}
async fn refresh(app: &App, wire: &mut Wire, owner: Uuid, selected: &mut Selected) -> Result<()> {
    sync::advance(app, wire, owner, selected, true, None).await?;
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
async fn write_flags(
    wire: &mut Wire,
    index: usize,
    record: &Record,
    uid: bool,
    condstore: bool,
) -> Result<()> {
    wire.write(format!(
        "* {index} FETCH (FLAGS ({}){}{})\r\n",
        visible_flags(record),
        if condstore {
            format!(" MODSEQ ({})", record.revision)
        } else {
            String::new()
        },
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
    let ids: std::collections::HashSet<_> = selected_ids(selected, text(args.first())?, uid)?
        .into_iter()
        .collect();
    let mut since = None;
    let mut args = args;
    if let Some(i) = args
        .iter()
        .position(|v| v.is("CHANGEDSINCE") || v.is("VANISHED"))
    {
        ensure!(
            i > 2 && args[i - 1].is("(") && args.last().unwrap().is(")"),
            "Invalid FETCH modifier"
        );
        let mut vanish = false;
        let mut j = i;
        while j < args.len() - 1 {
            if args[j].is("CHANGEDSINCE") && since.is_none() {
                since = Some(text(args.get(j + 1))?.parse::<u64>()?);
                j += 2;
            } else if args[j].is("VANISHED") && !vanish {
                vanish = true;
                j += 1;
            } else {
                bail!("Invalid FETCH modifier")
            }
        }
        if vanish {
            ensure!(
                uid && selected.qresync,
                "VANISHED requires QRESYNC and UID FETCH"
            );
            let v = since.context("Missing CHANGEDSINCE")?.min(i64::MAX as u64) as i64;
            let ranges = syntax::sequence_set(
                text(args.first())?,
                selected.entries.last().map(|r| r.uid as u32).unwrap_or(0),
            )?;
            sync::earlier(app, wire, selected, v, Some(&ranges)).await?;
        }
        args = &args[..i - 1];
    }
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
    if (since.is_some()
        || selected.condstore && attributes.iter().any(|a| a.eq_ignore_ascii_case("FLAGS")))
        && !attributes.iter().any(|a| a.eq_ignore_ascii_case("MODSEQ"))
    {
        attributes.push("MODSEQ".into());
    }
    if uid && !attributes.iter().any(|v| v.eq_ignore_ascii_case("UID")) {
        attributes.push("UID".into());
    }
    let _transfer = app.transfer_slots.acquire().await?;
    let mut batch = index::Batch::default();
    for index in 0..selected.entries.len() {
        if !ids.contains(&selected.entries[index].id)
            || since.is_some_and(|m| selected.entries[index].revision as u64 <= m)
        {
            continue;
        }
        let needs_raw = attributes.iter().any(|v| {
            !matches!(
                v.to_ascii_uppercase().as_str(),
                "FLAGS" | "UID" | "INTERNALDATE" | "RFC822.SIZE" | "MODSEQ"
            )
        });
        let record = &selected.entries[index];
        let raw = if needs_raw {
            let Some(v) = batch
                .take(app, owner, &selected.entries, index, Some(&ids))
                .await?
            else {
                selected.entries[index].present = false;
                selected.removals = true;
                continue;
            };
            Some(v)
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
                "MODSEQ" => format!("MODSEQ ({})", record.revision),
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
        if mark_seen
            && crate::teams::current(owner).is_none_or(|g| g.has('s'))
            && !selected.read_only
            && !record.flags.iter().any(|flag| flag == "\\Seen")
        {
            let (changed, revision) = app
                .conditional_flags(
                    owner,
                    selected.mailbox.id,
                    record.id,
                    "add",
                    &["\\Seen".into()],
                    None,
                )
                .await?
                .ok_or(CoreError::Conflict)?;
            selected.entries[index].flags = changed;
            selected.entries[index].revision = revision;
            let flags = format!("FLAGS ({})", visible_flags(&selected.entries[index]));
            for (value, literal) in &mut parts {
                if literal.is_none() && value.starts_with("MODSEQ ") {
                    *value = format!("MODSEQ ({revision})");
                }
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
            write_flags(wire, index + 1, record, uid, selected.condstore).await?;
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
) -> Result<String> {
    ensure!(!selected.read_only, CoreError::Forbidden);
    ensure!(args.len() >= 3, "STORE requires set, operation and flags");
    let ids: std::collections::HashSet<_> = selected_ids(selected, text(args.first())?, uid)?
        .into_iter()
        .collect();
    let mut modified = Vec::new();
    let (args, unchanged) = if args[1].is("(") {
        ensure!(
            args.len() >= 7 && args[2].is("UNCHANGEDSINCE") && args[4].is(")"),
            "Invalid STORE modifier"
        );
        (&args[4..], Some(args[3].text()?.parse::<u64>()?))
    } else {
        (args, None)
    };
    let operation = text(args.get(1))?.to_ascii_uppercase();
    let silent = operation.ends_with(".SILENT");
    let action = match operation.trim_end_matches(".SILENT") {
        "FLAGS" => "replace",
        "+FLAGS" => "add",
        "-FLAGS" => "remove",
        _ => bail!("invalid STORE operation"),
    };
    let flags = syntax::flag_arguments(&args[2..])?;
    if let Some(g) = crate::teams::current(owner) {
        let deleted = flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted"));
        if deleted {
            g.require('t')?;
        }
        if flags.iter().any(|f| !f.eq_ignore_ascii_case("\\Deleted")) || action == "replace" {
            g.require('w')?;
        }
        if action == "replace" && !g.has('t') {
            ensure!(
                !selected.entries.iter().any(|r| ids.contains(&r.id)
                    && r.flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted"))),
                CoreError::Forbidden
            );
        }
    }
    for (index, record) in selected.entries.iter_mut().enumerate() {
        if ids.contains(&record.id) {
            let Some((changed, revision)) = app
                .conditional_flags(
                    owner,
                    selected.mailbox.id,
                    record.id,
                    action,
                    &flags,
                    unchanged,
                )
                .await?
            else {
                modified.push(if uid { record.uid } else { index as i64 + 1 });
                continue;
            };
            let old = record.revision;
            record.flags = changed;
            record.revision = revision;
            if !silent {
                write_flags(wire, index + 1, record, uid, selected.condstore).await?;
            } else if selected.condstore && revision != old {
                wire.write(format!(
                    "* {} FETCH (UID {} MODSEQ ({}))\r\n",
                    index + 1,
                    record.uid,
                    revision
                ))
                .await?;
            }
        }
    }
    Ok(if modified.is_empty() {
        String::new()
    } else {
        format!("[MODIFIED {}] ", sync::numbers(modified))
    })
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
    let ids: Vec<_> = rows
        .into_iter()
        .filter(|(_, uid)| {
            range
                .as_ref()
                .is_none_or(|range| syntax::in_set(*uid as u32, range))
        })
        .map(|(id, _)| id)
        .collect();
    // Use the same batch delete and thread journal as JMAP and POP3.
    let latest = core::unlink_tx(&mut tx, owner, selected.mailbox.id, &ids).await?;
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
    match sync::advance(
        app,
        wire,
        selected.mailbox.owner_id,
        selected,
        true,
        Some(principal),
    )
    .await
    {
        Ok(v) => Ok(v),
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
    let owner = selected.mailbox.owner_id;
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
