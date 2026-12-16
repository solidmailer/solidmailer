//! iTIP meeting changes and iMIP messages. Calendar writes and outgoing
//! invitations commit together. Passive imports never create an invitation.
use super::{
    content::{self, Component, Property},
    store::Conditions,
};
use crate::{
    config,
    core::{self, App, CoreError},
    mail,
    model::User,
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use sqlx::{Acquire, Postgres, Transaction};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;
type Tx<'a> = Transaction<'a, Postgres>;

pub(super) async fn admission(tx: &mut Tx<'_>) -> Result<()> {
    sqlx::query("SELECT singleton FROM settings WHERE singleton FOR SHARE")
        .execute(&mut **tx)
        .await?;
    sqlx::query("SELECT pg_advisory_xact_lock(833742915)")
        .execute(&mut **tx)
        .await?;
    Ok(())
}
fn prop(name: &str, value: &str) -> Property {
    Property {
        name: name.into(),
        value: value.into(),
        parameters: BTreeMap::new(),
    }
}
fn set(c: &mut Component, name: &str, value: &str) {
    c.properties.retain(|p| p.name != name);
    c.properties.push(prop(name, value));
}
fn stamp() -> String {
    Utc::now().format("%Y%m%dT%H%M%SZ").to_string()
}
fn seq(c: &Component) -> Result<i64> {
    Ok(i64::from(
        c.value("SEQUENCE").unwrap_or("0").parse::<u32>()?,
    ))
}
fn instance(c: &Component) -> Result<String> {
    Ok(if let Some(p) = c.property("RECURRENCE-ID") {
        ensure!(
            !p.parameters.contains_key("RANGE"),
            "Unsupported recurrence range"
        );
        content::datetime(p)?.0.to_rfc3339()
    } else {
        String::new()
    })
}
fn events(root: &Component) -> impl Iterator<Item = &Component> {
    root.children.iter().filter(|e| e.name == "VEVENT")
}
fn events_mut(root: &mut Component) -> impl Iterator<Item = &mut Component> {
    root.children.iter_mut().filter(|e| e.name == "VEVENT")
}
pub(super) fn address(p: &Property) -> Option<String> {
    if p.value.get(..7)?.eq_ignore_ascii_case("mailto:") {
        config::email(&p.value[7..]).ok()
    } else {
        None
    }
}
fn organizer(c: &Component) -> Option<String> {
    if c.values("ORGANIZER").count() != 1 {
        return None;
    }
    c.property("ORGANIZER").and_then(address)
}
fn attendee<'a>(c: &'a Component, email: &str) -> Option<&'a Property> {
    c.values("ATTENDEE")
        .find(|p| address(p).as_deref() == Some(email))
}
fn participation(p: &Property) -> &str {
    p.parameters
        .get("PARTSTAT")
        .and_then(|v| v.first())
        .map(String::as_str)
        .unwrap_or("NEEDS-ACTION")
}
fn answer(c: &mut Component, email: &str, status: &str) -> Result<()> {
    let p = c
        .properties
        .iter_mut()
        .find(|p| p.name == "ATTENDEE" && address(p).as_deref() == Some(email))
        .context("Not an attendee")?;
    p.parameters.insert("PARTSTAT".into(), vec![status.into()]);
    p.parameters.remove("RSVP");
    Ok(())
}
fn guests(root: &Component) -> BTreeSet<String> {
    events(root)
        .flat_map(|e| e.values("ATTENDEE"))
        .filter(|p| {
            !p.parameters
                .get("SCHEDULE-AGENT")
                .is_some_and(|v| v.iter().any(|a| matches!(a.as_str(), "NONE" | "CLIENT")))
        })
        .filter_map(address)
        .collect()
}
fn line(out: &mut String, s: &str) {
    let mut width = 0;
    for c in s.chars() {
        if width + c.len_utf8() > 75 {
            out.push_str("\r\n ");
            width = 1
        }
        out.push(c);
        width += c.len_utf8()
    }
    out.push_str("\r\n");
}
fn render(c: &Component) -> String {
    let mut out = format!("BEGIN:{}\r\n", c.name);
    for p in &c.properties {
        let mut v = p.name.clone();
        for (name, values) in &p.parameters {
            v.push(';');
            v.push_str(name);
            v.push('=');
            for (i, s) in values.iter().enumerate() {
                if i > 0 {
                    v.push(',')
                }
                let escaped = s.replace('^', "^^").replace('"', "^'").replace('\n', "^n");
                if escaped.contains([';', ':', ',']) {
                    v.push('"');
                    v.push_str(&escaped);
                    v.push('"')
                } else {
                    v.push_str(&escaped)
                }
            }
        }
        v.push(':');
        v.push_str(&p.value);
        line(&mut out, &v);
    }
    for child in &c.children {
        out.push_str(&render(child))
    }
    out.push_str(&format!("END:{}\r\n", c.name));
    out
}
// Create a detached instance using only the organizer's timing and event
// data. A reply is allowed to change participation, never the invitation.
fn occurrence(master: &Component, id: &Property) -> Result<Component> {
    let (date, all_day) = content::datetime(id)?;
    let limit = date
        .checked_add_signed(chrono::Duration::seconds(1))
        .context("Invalid occurrence")?;
    ensure!(
        (master.property("RRULE").is_some() || master.property("RDATE").is_some())
            && super::filters::recurrences(master, limit)?.contains(&date),
        CoreError::Conflict
    );
    let mut event = master.clone();
    let (start, end) = super::filters::start_end(master)?;
    event.properties.retain(|p| {
        !matches!(
            p.name.as_str(),
            "RRULE" | "RDATE" | "EXDATE" | "DTSTART" | "DTEND" | "DURATION"
        )
    });
    event.properties.push(id.clone());
    let mut date = id.clone();
    date.name = "DTSTART".into();
    event.properties.push(date);
    if let (Some(a), Some(b)) = (start, end)
        && b > a
    {
        let duration = if all_day {
            format!("P{}D", (b - a).num_days())
        } else {
            format!("PT{}S", (b - a).num_seconds())
        };
        set(&mut event, "DURATION", &duration);
    }
    Ok(event)
}

fn encoded_subject(mut text: &str) -> String {
    let mut words = Vec::new();
    while !text.is_empty() {
        let mut n = text.len().min(42);
        while !text.is_char_boundary(n) {
            n -= 1;
        }
        words.push(format!("=?UTF-8?B?{}?=", STANDARD.encode(&text[..n])));
        text = &text[n..];
    }
    words.join("\r\n ")
}
fn semantic(root: &Component) -> String {
    let mut c = root.clone();
    for e in events_mut(&mut c) {
        e.properties
            .retain(|p| !matches!(p.name.as_str(), "SEQUENCE" | "DTSTAMP" | "LAST-MODIFIED"))
    }
    render(&c)
}
fn mime(root: &Component, method: &str, from: &str, to: &str, id: Uuid) -> Result<Vec<u8>> {
    let mut calendar = root.clone();
    set(&mut calendar, "METHOD", method);
    for event in events_mut(&mut calendar) {
        event.children.retain(|c| c.name != "VALARM");
        if method == "REPLY" {
            event
                .properties
                .retain(|p| p.name != "ATTENDEE" || address(p).as_deref() == Some(from));
            set(event, "DTSTAMP", &stamp());
        }
    }
    let title = events(&calendar)
        .next()
        .and_then(|e| e.value("SUMMARY"))
        .map(content::unescape)
        .unwrap_or_else(|| "Meeting".into());
    let prefix = match method {
        "CANCEL" => "Cancelled",
        "REPLY" => "Response",
        _ => "Invitation",
    };
    let subject = format!(
        "{prefix} · {}",
        title
            .chars()
            .filter(|c| !c.is_control())
            .take(100)
            .collect::<String>()
    );
    let subject = encoded_subject(&subject);
    let b64 = STANDARD.encode(render(&calendar));
    let mut raw = format!(
        "From: {from}\r\nTo: {to}\r\nDate: {}\r\nMessage-ID: <{id}@{}>\r\nSubject: {subject}\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"meeting-{id}\"\r\n\r\n--meeting-{id}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{prefix} from {from}. Open the calendar invitation to view the details.\r\n\r\n--meeting-{id}\r\nContent-Type: text/calendar; charset=utf-8; method={method}; name=\"meeting.ics\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"meeting.ics\"\r\n\r\n",
        Utc::now().to_rfc2822(),
        crate::directory::host(from)
    );
    for chunk in b64.as_bytes().chunks(76) {
        raw.push_str(std::str::from_utf8(chunk)?);
        raw.push_str("\r\n")
    }
    raw.push_str(&format!("--meeting-{id}--\r\n"));
    Ok(raw.into_bytes())
}
async fn queue(
    app: &App,
    tx: &mut Tx<'_>,
    owner: Uuid,
    from: &str,
    to: &str,
    root: &Component,
    method: &str,
) -> Result<()> {
    if from == to {
        return Ok(());
    }
    crate::delivery_store::capacity(tx, owner, 1).await?;
    let id = Uuid::new_v4();
    let raw = mime(root, method, from, to, id)?;
    ensure!(raw.len() <= app.config.max_message_bytes, CoreError::Quota);
    let blob = app.write_blob(tx, &raw).await?;
    sqlx::query("INSERT INTO queue(id,owner_id,recovery_blob,envelope_from,recipient,status,automation,message_ref)
        VALUES($1,$2,$3,$4,$5,'local','calendar',$6)")
        .bind(id).bind(owner).bind(blob).bind(from).bind(to).bind(format!("{id}@{}",crate::directory::host(from))).execute(&mut **tx).await?;
    Ok(())
}

pub(super) async fn on_write(
    app: &App,
    tx: &mut Tx<'_>,
    owner: Uuid,
    path: &str,
    data: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    let existing: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT content FROM dav_nodes WHERE owner_id=$1 AND path=$2 AND resource_type='VEVENT'",
    )
    .bind(owner)
    .bind(path)
    .fetch_optional(&mut **tx)
    .await?;
    if existing == data {
        return Ok(data);
    }
    let prior = existing.as_deref().map(content::parse).transpose()?;
    let mut root = match data.as_ref() {
        Some(raw) => content::parse(raw).map_err(core::invalid)?,
        None => {
            if let Some(c) = &prior {
                c.clone()
            } else {
                return Ok(None);
            }
        }
    };
    if root.name != "VCALENDAR" || root.value("METHOD").is_some() {
        return Ok(data);
    }
    let Some(org) = events(&root).next().and_then(organizer).or_else(|| {
        prior
            .as_ref()
            .and_then(|r| events(r).next().and_then(organizer))
    }) else {
        return Ok(data);
    };
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id=$1")
        .bind(owner)
        .fetch_one(&mut **tx)
        .await?;
    if org != email {
        // CalDAV attendee participation changes are sent only to the same organizer.
        if let Some(old) = prior.as_ref()
            && events(old).next().and_then(organizer).as_ref() == Some(&org)
        {
            let mut replies = Vec::new();
            for e in events(&root) {
                let Some(before) = events(old)
                    .find(|o| o.value("RECURRENCE-ID") == e.value("RECURRENCE-ID"))
                    .or_else(|| events(old).find(|o| o.property("RECURRENCE-ID").is_none()))
                    .and_then(|o| attendee(o, &email))
                else {
                    continue;
                };
                let status = if data.is_none() {
                    "DECLINED"
                } else {
                    attendee(e, &email)
                        .map(participation)
                        .unwrap_or("NEEDS-ACTION")
                };
                if matches!(status, "ACCEPTED" | "TENTATIVE" | "DECLINED")
                    && status != participation(before)
                {
                    let mut reply = e.clone();
                    answer(&mut reply, &email, status)?;
                    replies.push(reply);
                }
            }
            if !replies.is_empty() {
                let mut reply = root.clone();
                reply.children.retain(|e| e.name == "VTIMEZONE");
                reply.children.extend(replies);
                queue(app, tx, owner, &email, &org, &reply, "REPLY").await?;
            }
        }
        return Ok(data);
    }
    let before = prior.as_ref().map(guests).unwrap_or_default();
    let after = if data.is_some() {
        guests(&root)
    } else {
        BTreeSet::new()
    };
    if before.is_empty() && after.is_empty() {
        return Ok(data);
    }
    ensure!(
        before.union(&after).count() <= 100 && render(&root).len() <= 512 * 1024,
        CoreError::Quota
    );
    ensure!(
        events(&root).all(|e| organizer(e).as_ref() == Some(&org)
            || (after.is_empty() && e.property("ORGANIZER").is_none())),
        CoreError::Conflict
    );
    if data.is_some()
        && prior
            .as_ref()
            .is_some_and(|old| semantic(old) == semantic(&root))
    {
        return Ok(existing);
    }
    let previous = prior
        .as_ref()
        .map(|r| events(r).map(seq).collect::<Result<Vec<_>>>())
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .max()
        .unwrap_or(-1);
    let revision = events(&root)
        .map(seq)
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .max()
        .unwrap_or(0)
        .max(previous + 1);
    ensure!(revision <= u32::MAX as i64, CoreError::Conflict);
    for event in events_mut(&mut root) {
        set(event, "SEQUENCE", &revision.to_string());
        set(event, "DTSTAMP", &stamp());
    }
    if let Some(mut cancelled) = prior {
        for event in events_mut(&mut cancelled) {
            set(event, "STATUS", "CANCELLED");
            set(event, "SEQUENCE", &revision.to_string());
            set(event, "DTSTAMP", &stamp());
        }
        for removed in before.difference(&after) {
            queue(app, tx, owner, &email, removed, &cancelled, "CANCEL").await?;
        }
    }
    let method = if events(&root)
        .any(|e| e.property("RECURRENCE-ID").is_none() && e.value("STATUS") == Some("CANCELLED"))
    {
        "CANCEL"
    } else {
        "REQUEST"
    };
    for to in &after {
        queue(app, tx, owner, &email, to, &root, method).await?;
    }
    Ok(data.map(|_| render(&root).into_bytes()))
}

/// Dispatch through the ordinary routing, allowance, signing and delivery path.
/// The original job and all its deliveries change state in one commit.
pub(crate) async fn dispatch(app: &App, id: Uuid, lease: Uuid, owner: Uuid) -> Result<()> {
    let mut tx = app.pool.begin().await?;
    admission(&mut tx).await?;
    let (to,from,raw):(String,String,Vec<u8>)=sqlx::query_as("SELECT q.recipient,q.envelope_from,b.raw FROM queue q JOIN blobs b ON q.recovery_blob=b.id
        WHERE q.id=$1 AND q.owner_id=$2 AND q.lease_token=$3 AND q.status='local' AND q.automation='calendar'")
        .bind(id).bind(owner).bind(lease).fetch_one(&mut *tx).await?;
    let mut plan = crate::delivery_store::resolve(&mut tx, &[to], true, &from).await?;
    plan.trace = id;
    crate::delivery_store::lock(&mut tx, &[&plan], Some(owner)).await?;
    ensure!(
        crate::delivery_store::allowed_sender(&mut tx, owner, &from).await?,
        CoreError::Forbidden
    );
    let signed = app.sign_message_tx(&mut tx, &from, raw).await?;
    let parsed = mail::metadata(&signed)?;
    if !plan.remote.is_empty() {
        // Keep one job, its original expiry, and one final delivery event.
        // Signing and handoff to the SMTP worker do not signify delivery.
        crate::traffic::reserve(&mut tx, owner, &from, &parsed.from, 1).await?;
        let blob = app.write_blob(&mut tx, &signed).await?;
        if !crate::storage::holds(&mut tx, owner, blob).await? {
            crate::storage::check(&mut tx, owner, signed.len() as i64).await?;
        }
        ensure!(
            sqlx::query(
                "UPDATE queue SET status='pending',blob_id=$3,recovery_blob=NULL,
           lease_until=NULL,lease_token=NULL,last_error=NULL,next_attempt=now(),attempts=0
           WHERE id=$1 AND lease_token=$2 AND status='local'"
            )
            .bind(id)
            .bind(lease)
            .bind(blob)
            .execute(&mut *tx)
            .await?
            .rows_affected()
                == 1,
            CoreError::Conflict
        );
        tx.commit().await?;
        return Ok(());
    }
    ensure!(sqlx::query("UPDATE queue SET status='delivered',completed_at=now(),lease_until=NULL,lease_token=NULL,last_error=NULL
        WHERE id=$1 AND lease_token=$2 AND status='local'").bind(id).bind(lease).execute(&mut *tx).await?.rows_affected()==1,CoreError::Conflict);
    let outcome = crate::delivery_store::persist(
        app,
        &mut tx,
        &plan,
        &from,
        &signed,
        &parsed,
        Some(owner),
        false,
        None,
    )
    .await?;
    tx.commit().await?;
    for (account, seq) in outcome.notices {
        app.notify(account, seq, "Email");
    }
    Ok(())
}

fn invitation(raw: &[u8], part: Option<&str>) -> Result<Component> {
    let message = mail::parsed(raw)?;
    for item in message.root().parts() {
        if part.is_some_and(|id| id != item.id().to_string()) || item.decoded_len() > 512 * 1024 {
            continue;
        }
        let mime = item.content_type();
        let is_calendar = mime.is_some_and(|m| {
            m.ctype().eq_ignore_ascii_case("text")
                && m.subtype()
                    .is_some_and(|s| s.eq_ignore_ascii_case("calendar"))
        });
        if !is_calendar
            && !item
                .attachment_name()
                .is_some_and(|n| n.to_lowercase().ends_with(".ics"))
        {
            continue;
        }
        let root = content::parse(&item.decoded())?;
        let method = root.value("METHOD").context("Missing invitation method")?;
        ensure!(
            root.name == "VCALENDAR"
                && root.value("VERSION") == Some("2.0")
                && root.values("METHOD").count() == 1
                && mime
                    .and_then(|m| m.attribute("method"))
                    .is_none_or(|m| m.eq_ignore_ascii_case(method))
                && matches!(method, "REQUEST" | "REPLY" | "CANCEL"),
            "Unknown or conflicting meeting method"
        );
        let uid = events(&root)
            .next()
            .and_then(|e| e.value("UID"))
            .context("Missing event UID")?;
        ensure!(
            !uid.is_empty()
                && uid.len() <= 1024
                && events(&root).count() <= 1000
                && events(&root)
                    .all(|e| e.values("UID").count() == 1 && e.value("UID") == Some(uid)),
            "Invalid meeting series"
        );
        return Ok(root);
    }
    Err(CoreError::NotFound.into())
}
fn accepted_status(s: &str) -> bool {
    matches!(s, "ACCEPTED" | "DECLINED" | "TENTATIVE")
}

async fn merge(
    app: &App,
    tx: &mut Tx<'_>,
    owner: Uuid,
    sender: &str,
    mut incoming: Component,
    action: Option<&str>,
) -> Result<Option<i64>> {
    let method = incoming
        .value("METHOD")
        .context("Invalid method")?
        .to_owned();
    let uid = content::unescape(
        events(&incoming)
            .next()
            .and_then(|e| e.value("UID"))
            .context("Missing UID")?,
    );
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id=$1")
        .bind(owner)
        .fetch_one(&mut **tx)
        .await?;
    let sender = config::email(sender)?;
    let is_reply = method == "REPLY";
    let org = if is_reply { &email } else { &sender };
    ensure!(
        email != sender && events(&incoming).all(|e| organizer(e).as_ref() == Some(org)),
        CoreError::Forbidden
    );
    if action.is_some() {
        ensure!(
            method == "REQUEST" && action.is_some_and(accepted_status),
            CoreError::Forbidden
        );
    }
    let stored:Option<(String,Vec<u8>)>=sqlx::query_as("SELECT path,content FROM dav_nodes WHERE owner_id=$1 AND resource_uid=$2 AND resource_type='VEVENT'
        ORDER BY (parent_path='calendars/default') DESC,path LIMIT 1").bind(owner).bind(&uid).fetch_optional(&mut **tx).await?;
    if stored.is_none() && action.is_none() && method != "CANCEL" {
        return Ok(None);
    }
    incoming.properties.retain(|p| p.name != "METHOD");
    incoming
        .children
        .retain(|c| matches!(c.name.as_str(), "VTIMEZONE" | "VEVENT"));
    for e in events_mut(&mut incoming) {
        e.children.retain(|v| v.name != "VALARM")
    }
    let (path, mut calendar) = if let Some((path, raw)) = stored {
        let root = content::parse(&raw)?;
        ensure!(
            events(&root).all(|e| organizer(e).as_ref() == Some(org)),
            CoreError::Conflict
        );
        (path, root)
    } else {
        let mut root = incoming.clone();
        root.children.retain(|c| c.name == "VTIMEZONE");
        (format!("calendars/default/{}.ics", Uuid::new_v4()), root)
    };
    let mut changed = false;
    let mut replaced_series = None;
    let mut replies = Vec::new();
    let mut seen = BTreeSet::new();
    for e in events(&incoming) {
        let key = instance(e)?;
        ensure!(seen.insert(key.clone()), CoreError::Conflict);
        let revision = seq(e)?;
        let time = content::datetime(e.property("DTSTAMP").context("Missing DTSTAMP")?)?.0;
        // An exception may share the master's SEQUENCE, DTSTAMP and action.
        // Deduplicate only against that instance, but respect newer series changes.
        let prior:Option<(i64,DateTime<Utc>,String)>=sqlx::query_as("SELECT revision,stamp,action FROM calendar_revisions
          WHERE owner_id=$1 AND uid=$2 AND sender=$4 AND (instance=$3 OR (instance='' AND (revision>$5 OR
             (revision=$5 AND (stamp>$6 OR action='CANCEL')))))
          ORDER BY revision DESC,stamp DESC,(action='CANCEL') DESC LIMIT 1")
            .bind(owner).bind(&uid).bind(&key).bind(&sender).bind(revision).bind(time).fetch_optional(&mut **tx).await?;
        let pos = calendar
            .children
            .iter()
            .position(|c| c.name == "VEVENT" && instance(c).ok().as_ref() == Some(&key));
        let mut current = pos.map(|i| calendar.children[i].clone());
        if current.is_none()
            && !key.is_empty()
            && (is_reply || method == "CANCEL")
            && let Some(master) = events(&calendar).find(|v| v.property("RECURRENCE-ID").is_none())
        {
            current = Some(occurrence(master, e.property("RECURRENCE-ID").unwrap())?);
        }
        let target = if is_reply { &sender } else { &email };
        let version = current.as_ref().map(seq).transpose()?.unwrap_or(-1);
        let status = if is_reply {
            let value = participation(attendee(e, target).ok_or(CoreError::Forbidden)?);
            ensure!(
                accepted_status(value),
                CoreError::Invalid("Unsupported response".into())
            );
            value
        } else {
            action.unwrap_or(&method)
        };
        if revision < version
            || prior.as_ref().is_some_and(|(v, t, a)| {
                (*v, *t) > (revision, time)
                    || (*v == revision
                        && *t == time
                        && (a == status || a == "CANCEL" || action.is_none() && !is_reply))
            })
        {
            if action.is_some()
                && (revision < version
                    || prior
                        .as_ref()
                        .is_some_and(|(v, t, a)| (*v, *t) > (revision, time) || a == "CANCEL"))
            {
                return Err(CoreError::Conflict.into());
            }
            continue;
        }
        let mut replacement = None;
        if is_reply {
            let Some(mut item) = current else { continue };
            if version != revision || item.value("STATUS") == Some("CANCELLED") {
                continue;
            }
            answer(&mut item, &sender, status)?;
            replacement = Some(item);
        } else if method == "CANCEL" {
            if key.is_empty() {
                for item in events_mut(&mut calendar) {
                    if seq(item)? <= revision {
                        set(item, "STATUS", "CANCELLED");
                        set(item, "SEQUENCE", &revision.to_string());
                        changed = true;
                    }
                }
            } else if let Some(mut item) = current {
                set(&mut item, "STATUS", "CANCELLED");
                set(&mut item, "SEQUENCE", &revision.to_string());
                replacement = Some(item);
            }
        } else {
            ensure!(attendee(e, &email).is_some(), CoreError::Forbidden);
            if key.is_empty() && revision > version {
                replaced_series = Some(revision);
            }
            let mut item = e.clone();
            if let Some(reply) = action {
                answer(&mut item, &email, reply)?;
                replies.push(item.clone());
            } else if version == revision
                && let Some(previous) = current.as_ref().and_then(|c| attendee(c, &email))
            {
                answer(&mut item, &email, participation(previous))?;
            }
            replacement = Some(item);
        }
        if let Some(item) = replacement {
            if let Some(pos) = pos {
                calendar.children[pos] = item
            } else {
                calendar.children.push(item)
            }
            changed = true;
        }
        sqlx::query("INSERT INTO calendar_revisions(owner_id,uid,instance,sender,revision,stamp,action) VALUES($1,$2,$3,$4,$5,$6,$7)
            ON CONFLICT(owner_id,uid,instance,sender) DO UPDATE SET revision=excluded.revision,stamp=excluded.stamp,action=excluded.action,changed=now()")
            .bind(owner).bind(&uid).bind(&key).bind(&sender).bind(revision).bind(time).bind(status).execute(&mut **tx).await?;
    }
    if !changed {
        return Ok(None);
    }
    if let Some(revision) = replaced_series {
        // A newly scheduled series supersedes older detached occurrences
        // omitted from the organizer's replacement. Preserve later changes.
        calendar.children.retain(|c| {
            c.name != "VEVENT"
                || c.property("RECURRENCE-ID").is_none()
                || instance(c).is_ok_and(|key| seen.contains(&key))
                || seq(c).is_ok_and(|v| v >= revision)
        });
    }
    let (_, latest) = app
        .dav_put_tx(
            tx,
            owner,
            &path,
            render(&calendar).into_bytes(),
            "text/calendar",
            &Conditions::default(),
            false,
        )
        .await?;
    if !replies.is_empty() {
        incoming.children.retain(|e| e.name == "VTIMEZONE");
        incoming.children.extend(replies);
        queue(app, tx, owner, &email, &sender, &incoming, "REPLY").await?;
    }
    Ok(Some(latest))
}

pub(crate) async fn incoming(
    app: &App,
    tx: &mut Tx<'_>,
    owner: Uuid,
    raw: &[u8],
    sender: &str,
) -> Result<()> {
    if !raw.windows(9).any(|s| s.eq_ignore_ascii_case(b"/calendar")) {
        return Ok(());
    }
    let Ok(data) = invitation(raw, None) else {
        return Ok(());
    };
    let mut attempt = tx.begin().await?;
    // Invalid/stale scheduling data must never prevent mail delivery.
    match merge(app, &mut attempt, owner, sender, data, None).await {
        Ok(_) => attempt.commit().await?,
        Err(_) => attempt.rollback().await?,
    }
    Ok(())
}
impl App {
    pub async fn meeting(
        &self,
        actor: &User,
        message: Uuid,
        part: &str,
        action: Option<&str>,
    ) -> Result<serde_json::Value> {
        let _slot = self.transfer_slots.acquire().await?;
        let raw = self.raw_message(actor.id, message).await?;
        let data = invitation(&raw, Some(part)).map_err(core::invalid)?;
        let sender = mail::metadata(&raw)?.from;
        let info = {
            let e = events(&data).next().ok_or(CoreError::NotFound)?;
            let method = data.value("METHOD");
            let can_reply = method == Some("REQUEST")
                && organizer(e).as_deref() == Some(sender.to_ascii_lowercase().as_str())
                && attendee(e, &actor.email).is_some();
            serde_json::json!({"summary":content::unescape(e.value("SUMMARY").unwrap_or("Meeting")),"method":method,"can_reply":can_reply,
                "start":e.property("DTSTART").and_then(|p|content::datetime(p).ok()).map(|v|v.0),"recurring":e.property("RRULE").is_some()})
        };
        if let Some(status) = action {
            ensure!(
                info["can_reply"] == true && accepted_status(status),
                CoreError::Forbidden
            );
            let mut tx = self.pool.begin().await?;
            admission(&mut tx).await?;
            core::lock_owner(&mut tx, actor.id).await?;
            let change = merge(self, &mut tx, actor.id, &sender, data, Some(status)).await?;
            tx.commit().await?;
            if let Some(seq) = change {
                self.notify(actor.id, seq, "Dav");
            }
        }
        Ok(info)
    }
}
