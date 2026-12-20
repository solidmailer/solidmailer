//! Extended mailbox discovery and batched STATUS for visible folders.
use super::*;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default)]
struct Options {
    subscribed: bool,
    special: bool,
    recursive: bool,
    show_subscribed: bool,
    status: Vec<String>,
    patterns: Vec<String>,
    extended: bool,
}
fn take_group<'a>(args: &mut &'a [Arg]) -> Result<&'a [Arg]> {
    ensure!(args.first().is_some_and(|a| a.is("(")), "expected list");
    let end = args
        .iter()
        .position(|a| a.is(")"))
        .context("unterminated list")?;
    let values = &args[1..end];
    *args = &args[end + 1..];
    Ok(values)
}

pub(super) fn attributes(args: &[Arg]) -> Result<Vec<String>> {
    ensure!(!args.is_empty() && args.len() <= 16, "invalid status items");
    args.iter()
        .map(|arg| {
            let name = arg.text()?.to_ascii_uppercase();
            ensure!(
                matches!(
                    name.as_str(),
                    "MESSAGES"
                        | "RECENT"
                        | "UIDNEXT"
                        | "UIDVALIDITY"
                        | "UNSEEN"
                        | "HIGHESTMODSEQ"
                        | "SIZE"
                        | "DELETED"
                ),
                "unsupported status attribute"
            );
            Ok(name)
        })
        .collect()
}
impl Options {
    fn parse(name: &str, mut args: &[Arg]) -> Result<Self> {
        let mut opt = Self {
            extended: args.len() != 2,
            ..Self::default()
        };
        if opt.extended {
            ensure!(name == "LIST", "unexpected LSUB options");
            if args.first().is_some_and(|a| a.is("(")) {
                for item in take_group(&mut args)? {
                    match item.text()?.to_ascii_uppercase().as_str() {
                        "SUBSCRIBED" => {
                            opt.subscribed = true;
                            opt.show_subscribed = true;
                        }
                        "SPECIAL-USE" => opt.special = true,
                        "REMOTE" => {} // All visible mailboxes are local.
                        "RECURSIVEMATCH" => opt.recursive = true,
                        _ => bail!("unknown LIST selection"),
                    }
                }
            }
        }
        ensure!(
            !opt.recursive || opt.subscribed,
            "RECURSIVEMATCH requires SUBSCRIBED"
        );
        let reference = utf7_decode(text(args.first())?)?;
        args = &args[1..];
        let patterns = if opt.extended && args.first().is_some_and(|a| a.is("(")) {
            take_group(&mut args)?
        } else {
            let (first, rest) = args.split_first().context("missing LIST pattern")?;
            args = rest;
            std::slice::from_ref(first)
        };
        ensure!((1..=32).contains(&patterns.len()), "invalid LIST patterns");
        for arg in patterns {
            let part = utf7_decode(arg.text()?)?;
            if part.is_empty() {
                continue;
            }
            opt.patterns.push(if part.starts_with('/') {
                part.trim_start_matches('/').to_owned()
            } else {
                format!("{reference}{part}")
            });
        }
        ensure!(
            opt.patterns.iter().map(String::len).sum::<usize>() <= 4096,
            "LIST pattern limit reached"
        );
        if !args.is_empty() {
            ensure!(
                args[0].is("RETURN")
                    && args.get(1).is_some_and(|v| v.is("("))
                    && args.last().is_some_and(|v| v.is(")")),
                "invalid LIST return options"
            );
            args = &args[2..args.len() - 1];
            while let Some((arg, rest)) = args.split_first() {
                args = rest;
                match arg.text()?.to_ascii_uppercase().as_str() {
                    "SUBSCRIBED" => opt.show_subscribed = true,
                    "CHILDREN" | "SPECIAL-USE" => {}
                    "STATUS" if opt.status.is_empty() => {
                        opt.status = attributes(take_group(&mut args)?)?
                    }
                    _ => bail!("unsupported return option"),
                }
            }
        }
        Ok(opt)
    }
    fn selected(&self, mailbox: &Mailbox) -> bool {
        (!self.subscribed || mailbox.subscribed)
            && (!self.special || mailbox.role.as_deref().and_then(special_use).is_some())
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct Extra {
    id: Uuid,
    highest: i64,
    recent: i64,
    deleted: i64,
    size: i64,
}
pub(super) async fn extra(
    app: &App,
    attrs: &[String],
    ids: &[Uuid],
) -> Result<HashMap<Uuid, Extra>> {
    if ids.is_empty()
        || !attrs
            .iter()
            .any(|a| matches!(a.as_str(), "HIGHESTMODSEQ" | "RECENT" | "SIZE" | "DELETED"))
    {
        return Ok(HashMap::new());
    }
    let rows:Vec<Extra>=sqlx::query_as(r#"SELECT s.id,s.highest,count(*) FILTER (WHERE mm.recent) recent,
        count(*) FILTER (WHERE '\Deleted'=ANY(mm.flags)) deleted,coalesce(sum(m.size),0)::bigint size
        FROM imap_state s LEFT JOIN mailbox_messages mm ON mm.mailbox_id=s.id
        LEFT JOIN messages m ON m.id=mm.message_id AND $2
        WHERE s.id=ANY($1) GROUP BY s.id,s.highest"#)
        .bind(ids).bind(attrs.iter().any(|v|v=="SIZE")).fetch_all(&app.pool).await?;
    Ok(rows.into_iter().map(|e| (e.id, e)).collect())
}

pub(super) fn status(
    name: &str,
    m: &Mailbox,
    attrs: &[String],
    extra: &HashMap<Uuid, Extra>,
) -> Result<String> {
    let mut values = Vec::new();
    for a in attrs {
        let value = match a.as_str() {
            "MESSAGES" => m.total,
            "UNSEEN" => m.unread,
            "UIDNEXT" => m.uid_next,
            "UIDVALIDITY" => m.uid_validity,
            attr => {
                let x = extra.get(&m.id).ok_or(CoreError::NotFound)?;
                match attr {
                    "RECENT" => x.recent,
                    "DELETED" => x.deleted,
                    "SIZE" => x.size,
                    "HIGHESTMODSEQ" => x.highest,
                    _ => bail!("unsupported STATUS item"),
                }
            }
        };
        values.push(format!("{a} {value}"));
    }
    Ok(format!("* STATUS {name} ({})\r\n", values.join(" ")))
}

pub(super) async fn run(
    app: &App,
    wire: &mut Wire,
    user: &crate::model::User,
    name: &str,
    args: &[Arg],
) -> Result<bool> {
    let options = Options::parse(name, args)?;
    if options.patterns.is_empty() {
        wire.write(format!("* {name} (\\Noselect) \"/\" \"\"\r\n"))
            .await?;
        return Ok(false);
    }
    let boxes = acl::list(app, user).await?;
    let mut entries = BTreeMap::new();
    let mut parents = HashSet::new();
    let mut matching_children = HashSet::new();
    for mailbox in &boxes {
        if name == "LSUB" && !mailbox.subscribed {
            continue;
        }
        entries.insert(mailbox.name.as_str(), Some(mailbox));
        let mut parent = mailbox.name.as_str();
        while let Some((head, _)) = parent.rsplit_once('/') {
            entries.entry(head).or_insert(None);
            parents.insert(head);
            if options.recursive && options.selected(mailbox) {
                matching_children.insert(head);
            }
            parent = head;
        }
    }
    entries.retain(|key, value| {
        let selection = value.map_or(!options.subscribed && !options.special, |m| {
            options.selected(m)
        });
        (selection || matching_children.contains(key))
            && options.patterns.iter().any(|p| syntax::list_match(p, key))
    });
    let ids: Vec<Uuid> = entries.values().filter_map(|m| m.map(|m| m.id)).collect();
    let extra = extra(app, &options.status, &ids).await?;
    for (key, mailbox) in entries {
        let path = quoted(&utf7_encode(key));
        let mut flags = Vec::new();
        let mut line = None;
        if let Some(m) = mailbox {
            if let Some(flag) = m.role.as_deref().and_then(special_use) {
                flags.push(flag);
            }
            if options.show_subscribed && m.subscribed {
                flags.push("\\Subscribed");
            }
            if !options.status.is_empty() && options.selected(m) {
                match status(&path, m, &options.status, &extra) {
                    Ok(result) => line = Some(result),
                    Err(_) => flags.push("\\Noselect"),
                }
            }
        } else if options.extended {
            flags.push("\\NonExistent")
        } else {
            flags.push("\\Noselect")
        }
        flags.push(if parents.contains(key) {
            "\\HasChildren"
        } else {
            "\\HasNoChildren"
        });
        let child = if matching_children.contains(key) {
            " (CHILDINFO (\"SUBSCRIBED\"))"
        } else {
            ""
        };
        wire.write(format!(
            "* {name} ({}) \"/\" {path}{child}\r\n{}",
            flags.join(" "),
            line.unwrap_or_default()
        ))
        .await?;
    }
    Ok(options.status.iter().any(|v| v == "HIGHESTMODSEQ"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extended_syntax() {
        for value in [
            r#"() "" ("%" "INBOX") RETURN (STATUS (UNSEEN SIZE) SUBSCRIBED CHILDREN)"#,
            r#"(SPECIAL-USE) "" "*""#,
            r#"(SUBSCRIBED RECURSIVEMATCH) "" "%""#,
        ] {
            assert!(
                Options::parse("LIST", &syntax::tokenize(value).unwrap()).is_ok(),
                "{value}"
            );
        }
        for value in [
            r#"(RECURSIVEMATCH) "" "*""#,
            r#""" "*" RETURN (STATUS ())"#,
            r#""" "*" RETURN (STATUS (BOGUS))"#,
            r#""" "*" RETURN ("#,
            r#"(UNKNOWN) "" "*""#,
        ] {
            assert!(Options::parse("LIST", &syntax::tokenize(value).unwrap()).is_err());
        }
    }
}
