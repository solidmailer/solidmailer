use super::*;
use crate::{
    model::User,
    teams::{self, Change, Grant},
};

async fn resolve(app: &App, user: &User, path: &str) -> Result<(Grant, String)> {
    if let Some((address, name)) = path.strip_prefix("Shared/").and_then(|v| v.split_once('/'))
        && address.contains('@')
    {
        let grant = app
            .memberships_for(user)
            .await?
            .into_iter()
            .find(|g| g.email.eq_ignore_ascii_case(address))
            .ok_or(CoreError::Forbidden)?;
        let name = if name.eq_ignore_ascii_case("INBOX") {
            "INBOX"
        } else {
            name
        };
        return Ok((grant, name.into()));
    }
    Ok((Grant::personal(user), path.into()))
}

pub(super) async fn list(app: &App, user: &User) -> Result<Vec<Mailbox>> {
    let mut boxes = app.mailboxes(user.id).await?;
    let grants = app.memberships_for(user).await?;
    if grants.is_empty() {
        return Ok(boxes);
    }
    let hidden: Vec<Uuid> =
        sqlx::query_scalar("SELECT mailbox_id FROM team_unsubscribed WHERE member_id=$1")
            .bind(user.id)
            .fetch_all(&app.pool)
            .await?;
    for grant in grants {
        for mut b in app.mailboxes(grant.owner).await? {
            b.name = format!("Shared/{}/{}", grant.email, b.name);
            b.subscribed = !hidden.contains(&b.id);
            boxes.push(b);
        }
    }
    Ok(boxes)
}

async fn acl(
    app: &App,
    wire: &mut Wire,
    user: &User,
    g: &Grant,
    command: &str,
    path: &str,
    args: &[Arg],
) -> Result<()> {
    app.mailbox_named(g.owner, path).await?;
    let name = quoted(text(args.first())?);
    let managed =
        sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM teams WHERE owner_id=$1)")
            .bind(g.owner)
            .fetch_one(&app.pool)
            .await?;
    let rights = if managed { &g.rights } else { "lrswipkxte" };
    if command == "MYRIGHTS" {
        wire.write(format!("* MYRIGHTS {name} {rights}\r\n"))
            .await?;
        return Ok(());
    }
    ensure!(rights.contains('a'), CoreError::Forbidden);
    match command {
        "GETACL" => {
            let mut line = format!("* ACL {name} {} {}", quoted(&g.email), teams::FULL);
            for (email,rights) in sqlx::query_as::<_,(String,String)>("SELECT email,rights FROM team_members JOIN users u ON u.id=member_id WHERE owner_id=$1 ORDER BY email").bind(g.owner).fetch_all(&app.pool).await?{
                line+=&format!(" {} {rights}",quoted(&email));
            }
            wire.write(format!("{line}\r\n")).await?;
        }
        "LISTRIGHTS" => {
            let member = quoted(text(args.get(1))?);
            wire.write(format!(
                "* LISTRIGHTS {name} {member} lr sw i p kx te a\r\n"
            ))
            .await?;
        }
        "SETACL" | "DELETEACL" => {
            // Never interpret a request to share one child as sharing its siblings.
            ensure!(path.eq_ignore_ascii_case("INBOX"), CoreError::Forbidden);
            let rights = if command == "DELETEACL" {
                String::new()
            } else {
                text(args.get(2))?.into()
            };
            app.change_team(
                user,
                false,
                Change {
                    mailbox: g.email.clone(),
                    member: Some(text(args.get(1))?.into()),
                    rights,
                    enabled: None,
                },
            )
            .await?;
        }
        _ => bail!("unsupported ACL operation"),
    }
    Ok(())
}

pub(super) async fn run(
    app: &Arc<App>,
    wire: &mut Wire,
    session: &mut Session,
    tag: &str,
    name: &str,
    args: &[Arg],
) -> Result<Option<String>> {
    let Some(principal) = session.authentication.as_ref() else {
        return execute(app, wire, session, tag, name, args).await;
    };
    let actor = &principal.user;
    let (cmd, shift) = if name == "UID" {
        (text(args.first())?.to_ascii_uppercase(), 1)
    } else {
        (name.to_owned(), 0)
    };
    let named = matches!(
        name,
        "SELECT"
            | "EXAMINE"
            | "STATUS"
            | "APPEND"
            | "CREATE"
            | "DELETE"
            | "RENAME"
            | "SUBSCRIBE"
            | "UNSUBSCRIBE"
            | "GETACL"
            | "MYRIGHTS"
            | "LISTRIGHTS"
            | "SETACL"
            | "DELETEACL"
    );
    let mut translated = None;
    let grant = if named {
        let (g, path) = resolve(app, actor, &decode_name(args.first())?).await?;
        if matches!(
            name,
            "GETACL" | "MYRIGHTS" | "LISTRIGHTS" | "SETACL" | "DELETEACL"
        ) {
            acl(app, wire, actor, &g, name, &path, args).await?;
            return Ok(Some(String::new()));
        }
        if g.delegated() {
            if matches!(name, "SUBSCRIBE" | "UNSUBSCRIBE") {
                let mailbox = app.mailbox_named(g.owner, &path).await?;
                if name == "SUBSCRIBE" {
                    sqlx::query(
                        "DELETE FROM team_unsubscribed WHERE member_id=$1 AND mailbox_id=$2",
                    )
                    .bind(actor.id)
                    .bind(mailbox.id)
                    .execute(&app.pool)
                    .await?;
                } else {
                    sqlx::query(
                        "INSERT INTO team_unsubscribed VALUES($1,$2,$3) ON CONFLICT DO NOTHING",
                    )
                    .bind(g.owner)
                    .bind(actor.id)
                    .bind(mailbox.id)
                    .execute(&app.pool)
                    .await?;
                }
                return Ok(Some(String::new()));
            }
            let mut v = Vec::with_capacity(args.len());
            v.push(Arg::Text(utf7_encode(&path)));
            v.extend_from_slice(&args[1..]);
            translated = Some(v);
        }
        g
    } else if matches!(
        cmd.as_str(),
        "FETCH"
            | "SEARCH"
            | "STORE"
            | "MOVE"
            | "COPY"
            | "EXPUNGE"
            | "NOOP"
            | "CHECK"
            | "CLOSE"
            | "IDLE"
    ) && let Some(s) = &session.selected
    {
        app.grant(actor, s.mailbox.owner_id).await?
    } else {
        Grant::personal(actor)
    };
    if matches!(cmd.as_str(), "MOVE" | "COPY" | "RENAME") {
        let (target, path) = resolve(app, actor, &decode_name(args.get(shift + 1))?).await?;
        ensure!(target.owner == grant.owner, CoreError::Forbidden);
        if grant.delegated() {
            translated.get_or_insert_with(|| args.to_vec())[shift + 1] =
                Arg::Text(utf7_encode(&path));
        }
    }
    match cmd.as_str() {
        "APPEND" | "MOVE" | "COPY" => grant.require('i')?,
        "CREATE" | "RENAME" => grant.require('k')?,
        "DELETE" => {
            grant.require('x')?;
            grant.require('e')?;
        }
        "EXPUNGE" => grant.require('e')?,
        _ => {}
    }
    let args = translated.as_deref().unwrap_or(args);
    teams::ACCESS
        .scope(grant, execute(app, wire, session, tag, name, args))
        .await
}
