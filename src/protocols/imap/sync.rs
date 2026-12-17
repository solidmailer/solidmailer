//! RFC 7162 mailbox deltas, conditional operations and expunge history.
use super::*;
type Ranges = Vec<(u32, u32)>;
pub(super) struct Resync {
    validity: i64,
    since: i64,
    known: Option<Ranges>,
}

pub(super) fn select(args: &[Arg], enabled: bool) -> Result<Option<Resync>> {
    if args.is_empty() {
        return Ok(None);
    }
    ensure!(
        args.len() >= 3 && args[0].is("(") && args.last().unwrap().is(")"),
        "Invalid selection modifiers"
    );
    let mut args = &args[1..args.len() - 1];
    let mut request = None;
    let mut cond = false;
    while !args.is_empty() {
        if args[0].is("CONDSTORE") && !cond {
            cond = true;
            args = &args[1..];
            continue;
        }
        ensure!(
            args[0].is("QRESYNC")
                && enabled
                && args.len() >= 5
                && args[1].is("(")
                && request.is_none(),
            "Enable QRESYNC first"
        );
        let validity = args[2].text()?.parse::<u32>()? as i64;
        let since = args[3].text()?.parse::<i64>()?;
        ensure!(validity > 0 && since > 0, "Invalid resync state");
        args = &args[4..];
        let mut known = None;
        if !args[0].is("(") && !args[0].is(")") {
            known = Some(fixed(args[0].text()?)?);
            args = &args[1..];
        }
        // Sequence match data is an optional optimization. We keep the UID journal.
        if args.first().is_some_and(|a| a.is("(")) {
            ensure!(
                args.len() >= 5 && args[3].is(")"),
                "Invalid known sequences"
            );
            let size = |ranges: Ranges| {
                ranges
                    .iter()
                    .map(|(a, b)| u64::from(b - a) + 1)
                    .sum::<u64>()
            };
            ensure!(
                size(fixed(args[1].text()?)?) == size(fixed(args[2].text()?)?),
                "Mismatched sequences"
            );
            args = &args[4..];
        }
        ensure!(
            args.first().is_some_and(|a| a.is(")")),
            "Unterminated QRESYNC"
        );
        args = &args[1..];
        request = Some(Resync {
            validity,
            since,
            known,
        });
    }
    Ok(request)
}
fn fixed(s: &str) -> Result<Ranges> {
    ensure!(!s.contains('*'), "Wildcard in saved UIDs");
    syntax::sequence_set(s, u32::MAX)
}
pub(super) fn numbers(values: impl IntoIterator<Item = i64>) -> String {
    let mut out = Vec::new();
    let mut start = 0;
    let mut end = 0;
    for n in values {
        if start > 0 && n != end + 1 {
            out.push(range(start, end));
            start = 0
        }
        if start == 0 {
            start = n
        }
        end = n;
    }
    if start != 0 {
        out.push(range(start, end))
    }
    out.join(",")
}
fn range(start: i64, end: i64) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}:{end}")
    }
}
pub(super) async fn earlier(
    app: &App,
    wire: &mut Wire,
    selected: &Selected,
    since: i64,
    known: Option<&Ranges>,
) -> Result<()> {
    let filter = |uid: i64| known.is_none_or(|ranges| syntax::in_set(uid as u32, ranges));
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, selected.mailbox.owner_id).await?;
    let floor: i64 = sqlx::query_scalar("SELECT imap_floor FROM mailboxes WHERE id=$1")
        .bind(selected.mailbox.id)
        .fetch_one(&mut *tx)
        .await?;
    let mut gone = Vec::new();
    if since >= floor {
        let ids:Vec<i64>=sqlx::query_scalar("SELECT uid FROM imap_removed WHERE mailbox_id=$1 AND revision>$2 AND revision<=$3 ORDER BY uid LIMIT 100001")
          .bind(selected.mailbox.id).bind(since).bind(selected.highest).fetch_all(&mut *tx).await?;
        if ids.len() <= MAX_SNAPSHOT {
            let set = numbers(ids.into_iter().filter(|n| filter(*n)));
            if !set.is_empty() {
                gone.push(set)
            }
        } else {
            gone = gaps(selected, known)
        }
    } else {
        gone = gaps(selected, known)
    }
    tx.commit().await?;
    if !gone.is_empty() {
        wire.write(format!("* VANISHED (EARLIER) {}\r\n", gone.join(",")))
            .await?;
    }
    Ok(())
}
// Journal compaction fallback. Never expand a client-supplied UID range.
fn gaps(selected: &Selected, known: Option<&Ranges>) -> Vec<String> {
    let mut ranges = known.cloned().unwrap_or_else(|| vec![(1, u32::MAX)]);
    ranges.sort_unstable();
    let mut out = Vec::new();
    let mut prev = 0;
    for (lo, hi) in ranges {
        let mut next = i64::from(lo).max(prev + 1);
        let end = i64::from(hi).min(selected.mailbox.uid_next - 1);
        if end < next {
            continue;
        }
        prev = end;
        let i = selected.entries.partition_point(|r| r.uid < next);
        for r in selected.entries[i..]
            .iter()
            .take_while(|r| r.uid <= end)
            .filter(|r| r.present)
        {
            if next < r.uid {
                out.push(range(next, r.uid - 1))
            }
            next = r.uid + 1;
        }
        if next <= end {
            out.push(range(next, end))
        }
    }
    out
}
pub(super) async fn replay(
    app: &App,
    wire: &mut Wire,
    selected: &Selected,
    req: Resync,
) -> Result<()> {
    if req.validity == selected.mailbox.uid_validity {
        earlier(app, wire, selected, req.since, req.known.as_ref()).await?;
        for (index, r) in selected.entries.iter().enumerate() {
            if r.revision > req.since
                && req
                    .known
                    .as_ref()
                    .is_none_or(|set| syntax::in_set(r.uid as u32, set))
            {
                write_flags(wire, index + 1, r, true, true).await?;
            }
        }
    }
    Ok(())
}

pub(super) async fn advance(
    app: &App,
    wire: &mut Wire,
    owner: Uuid,
    s: &mut Selected,
    expunge: bool,
    principal: Option<&Principal>,
) -> Result<bool> {
    let mut tx = app.pool.begin().await?;
    core::lock_owner(&mut tx, owner).await?;
    if let Some(p) = principal {
        ensure!(
            (p.user.id == owner
                || crate::teams::current(owner).is_some_and(|g| g.member == p.user.id))
                && p.valid_locked(&mut tx).await?,
            CoreError::Unauthorized
        );
    }
    let (highest, floor, next): (i64, i64, i64) = sqlx::query_as(
        "SELECT highest,imap_floor,uid_next FROM imap_state WHERE id=$1 AND owner_id=$2",
    )
    .bind(s.mailbox.id)
    .bind(owner)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(CoreError::NotFound)?;
    if highest == s.highest && next == s.mailbox.uid_next && !(expunge && s.removals) {
        tx.commit().await?;
        if let Some(p) = principal {
            return authorized(app, wire, p).await;
        }
        return Ok(true);
    }
    let reset = s.highest < floor;
    let since = if reset { 0 } else { s.highest };
    let rows:Vec<Record>=sqlx::query_as("SELECT m.id,mm.uid,mm.flags,mm.imap_rev revision,m.size,m.received_at,m.received_offset,mm.recent,true present FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id WHERE mm.mailbox_id=$1 AND m.owner_id=$2 AND mm.imap_rev>$3 ORDER BY mm.uid LIMIT 100001")
        .bind(s.mailbox.id).bind(owner).bind(since).fetch_all(&mut *tx).await?;
    let removed: Vec<i64> = if reset {
        s.entries
            .iter()
            .filter(|r| rows.binary_search_by_key(&r.uid, |e| e.uid).is_err())
            .map(|r| r.uid)
            .collect()
    } else {
        sqlx::query_scalar(
            "SELECT uid FROM imap_removed WHERE mailbox_id=$1 AND revision>$2 AND uid<$3",
        )
        .bind(s.mailbox.id)
        .bind(since)
        .bind(s.mailbox.uid_next)
        .fetch_all(&mut *tx)
        .await?
    };
    let added = rows.iter().filter(|r| r.uid >= s.mailbox.uid_next).count();
    let needed = added + s.entries.len();
    ensure!(needed <= MAX_SNAPSHOT * 2, CoreError::RateLimited);
    if needed > s.budget.num_permits() {
        s.budget.merge(
            app.snapshot_budget
                .clone()
                .try_acquire_many_owned((needed - s.budget.num_permits()) as u32)
                .map_err(|_| CoreError::RateLimited)?,
        );
    }
    if added > 0 && !s.read_only {
        sqlx::query(
            "UPDATE mailbox_messages SET recent=false WHERE mailbox_id=$1 AND uid>=$2 AND recent",
        )
        .bind(s.mailbox.id)
        .bind(s.mailbox.uid_next)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    if let Some(p) = principal
        && !authorized(app, wire, p).await?
    {
        return Ok(false);
    }
    let mut recent = s.recent;
    for uid in removed {
        if let Ok(i) = s.entries.binary_search_by_key(&uid, |r| r.uid) {
            s.entries[i].present = false;
            s.removals = true;
        }
    }
    if expunge && s.removals {
        let mut gone = Vec::new();
        for (i, r) in s.entries.iter().enumerate() {
            if !r.present {
                if r.recent {
                    recent -= 1
                }
                if !s.qresync {
                    wire.write(format!("* {} EXPUNGE\r\n", i + 1 - gone.len()))
                        .await?;
                }
                gone.push(r.uid);
            }
        }
        if s.qresync && !gone.is_empty() {
            wire.write(format!("* VANISHED {}\r\n", numbers(gone)))
                .await?;
        }
        s.entries.retain(|r| r.present);
        s.removals = false;
    }
    if added > 0 {
        wire.write(format!("* {} EXISTS\r\n", s.entries.len() + added))
            .await?;
    }
    for mut r in rows {
        if r.uid >= s.mailbox.uid_next {
            if r.recent {
                recent += 1
            }
            s.entries.push(r);
        } else if let Ok(index) = s.entries.binary_search_by_key(&r.uid, |e| e.uid) {
            let previous = &s.entries[index];
            if r.revision > previous.revision {
                r.recent = previous.recent;
                write_flags(wire, index + 1, &r, true, s.condstore).await?;
                s.entries[index] = r;
            }
        }
    }
    if recent != s.recent {
        wire.write(format!("* {recent} RECENT\r\n")).await?;
    }
    s.recent = recent;
    s.highest = highest;
    s.mailbox.uid_next = next;
    let extra = s
        .budget
        .num_permits()
        .saturating_sub(s.entries.len().max(1));
    if extra > 0 {
        drop(s.budget.split(extra));
    }
    Ok(true)
}
