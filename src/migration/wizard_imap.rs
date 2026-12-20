use super::*;
use crate::{
    migration::wizard::{BATCH, Folder, Request, Run},
    protocols::imap::syntax::utf7_decode,
};
use std::collections::BTreeSet;

fn source(p: &Request) -> ImapSource {
    ImapSource {
        host: p.server.clone(),
        port: 993,
        username: p.username.clone(),
        password: p.password.clone(),
        folder: if p.folder.is_empty() {
            "INBOX".to_string()
        } else {
            p.folder.clone()
        },
    }
}
fn string(s: &str) -> Result<(String, &str)> {
    let s = s.trim_start();
    if let Some(tail) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut escape = false;
        for (i, c) in tail.char_indices() {
            if escape {
                out.push(c);
                escape = false
            } else if c == '\\' {
                escape = true
            } else if c == '"' {
                return Ok((out, &tail[i + 1..]));
            } else {
                out.push(c)
            }
        }
        anyhow::bail!("Unterminated folder name")
    }
    Ok(s.split_once(' ')
        .map_or((s.to_string(), ""), |(a, b)| (a.to_string(), b)))
}
fn folder(line: &str) -> Result<Option<Folder>> {
    if !line.to_ascii_uppercase().starts_with("* LIST ") {
        return Ok(None);
    }
    let (flags, rest) = line[7..]
        .trim()
        .strip_prefix('(')
        .and_then(|v| v.split_once(')'))
        .context("Invalid LIST")?;
    let flags = flags.to_ascii_lowercase();
    let has = |flag: &str| flags.split_whitespace().any(|f| f == flag);
    if has("\\noselect") || has("\\nonexistent") {
        return Ok(None);
    }
    let (delim, rest) = string(rest)?;
    let (name, _) = string(rest)?;
    let folder = utf7_decode(&name)?;
    ensure!(
        !folder.is_empty() && folder.len() <= 2048 && !folder.chars().any(char::is_control),
        "Unsupported folder"
    );
    let path = if delim.eq_ignore_ascii_case("nil") {
        folder.clone()
    } else {
        ensure!(delim.chars().count() == 1, "Invalid folder separator");
        folder.replace(&delim, "/")
    };
    let destination = if folder.eq_ignore_ascii_case("INBOX") {
        "INBOX".into()
    } else if has("\\sent") {
        "Sent".into()
    } else if has("\\drafts") {
        "Drafts".into()
    } else if has("\\junk") {
        "Junk".into()
    } else if has("\\trash") {
        "Trash".into()
    } else {
        path
    };
    Ok(Some(Folder {
        folder,
        destination,
    }))
}
pub(in crate::migration) async fn discover(p: &Request) -> Result<Vec<Folder>> {
    let source = source(p);
    let list = async {
        let mut client = source.open(4096, true).await?;
        client.login(&source).await?;
        let (lines, _) = client.command("LIST \"\" \"*\"").await?;
        let folders = lines
            .iter()
            .filter_map(|line| folder(line).transpose())
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            !folders.is_empty() && folders.len() <= 1000,
            "Folder count outside range"
        );
        Ok::<_, anyhow::Error>(folders)
    }
    .await;
    list.map_err(|_|invalid("Could not list folders. Check the public IMAP hostname, TLS on 993, login and folder count."))
}
fn fetch_metadata(uid: u32, lines: &[String]) -> Result<(Vec<String>, DateTime<Utc>)> {
    let line = lines
        .iter()
        .find(|line| line.to_ascii_uppercase().contains(" FETCH "))
        .context("Missing FETCH")?;
    let text = lines.join(" ");
    let up = text.to_ascii_uppercase();
    ensure!(
        line.starts_with("* ")
            && up
                .split_once("UID ")
                .and_then(|(_, v)| v.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|v| v.parse::<u32>().ok())
                == Some(uid),
        "UID mismatch"
    );
    let start = up.find("FLAGS (").context("Missing message flags")? + 7;
    let flags = text[start..]
        .split_once(')')
        .context("Invalid message flags")?
        .0
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let date = up
        .split_once("INTERNALDATE \"")
        .and_then(|(_, v)| v.split_once('"'))
        .context("Missing receipt date")?
        .0;
    let date = DateTime::parse_from_str(date, "%e-%b-%Y %H:%M:%S %z")?.with_timezone(&Utc);
    Ok((crate::mail::normalize_flags(&flags)?, date))
}
pub(in crate::migration) async fn sync(run: &Run<'_>, p: &Request) -> Result<Value> {
    let source = source(p);
    let mut client = source
        .open(run.app.config.max_message_bytes, true)
        .await
        .map_err(|_| invalid("Cannot reach a public, trusted IMAP server on port 993"))?;
    let validity = client
        .select(&source)
        .await
        .map_err(|_| invalid("Check the IMAP login, selected folder and UIDVALIDITY"))?;
    sync_folder(run, &mut client, validity).await
}
async fn search<T: AsyncRead + AsyncWrite + Unpin>(
    client: &mut Client<T>,
    query: &str,
) -> Result<BTreeSet<u32>> {
    let (lines, _) = client
        .command(query)
        .await
        .map_err(|_| invalid("Could not list source message identifiers"))?;
    let mut uids = BTreeSet::new();
    let mut found = false;
    for line in lines {
        let mut fields = line.split_whitespace();
        if fields.next() == Some("*")
            && fields
                .next()
                .is_some_and(|s| s.eq_ignore_ascii_case("SEARCH"))
        {
            found = true;
            for number in fields {
                let uid = number.parse::<u32>()?;
                ensure!(
                    uid > 0 && uids.len() < 500_000,
                    invalid("Use a smaller folder or the CLI for folders over 500,000 messages")
                );
                uids.insert(uid);
            }
        }
    }
    ensure!(
        found,
        invalid("The IMAP source did not return a SEARCH result")
    );
    Ok(uids)
}
async fn next_uids<T: AsyncRead + AsyncWrite + Unpin>(
    client: &mut Client<T>,
    checkpoint: i64,
    expected: i64,
    verified: i64,
) -> Result<(BTreeSet<u32>, i64)> {
    // Limit intermediate responses for large folders. Sparse ranges and
    // the final batch always fall back to a complete verification list.
    if checkpoint > 0 && checkpoint < i64::from(u32::MAX) && expected > verified + BATCH as i64 {
        let start = checkpoint as u32 + 1;
        let end = start.saturating_add(1023);
        let page = search(client, &format!("UID SEARCH UID {start}:{end}")).await?;
        if page.len() > BATCH && page.iter().all(|uid| (start..=end).contains(uid)) {
            return Ok((page, expected));
        }
    }
    let all = search(client, "UID SEARCH ALL").await?;
    let count = all.len() as i64;
    Ok((all, count))
}
async fn sync_folder<T: AsyncRead + AsyncWrite + Unpin>(
    run: &Run<'_>,
    client: &mut Client<T>,
    validity: u32,
) -> Result<Value> {
    let mut tx = run.app.pool.begin().await?;
    run.check(&mut tx).await?;
    let (checkpoint,expected,verified):(i64,i64,i64)=sqlx::query_as("UPDATE migration_sources SET validity=$2 WHERE id=$1 AND (validity IS NULL OR validity=$2) RETURNING checkpoint,expected,verified")
        .bind(run.id).bind(i64::from(validity)).fetch_optional(&mut *tx).await?
        .ok_or_else(||invalid("Source UIDVALIDITY changed. Review the folder before importing more messages."))?;
    let dest: Uuid =
        match sqlx::query_scalar("SELECT id FROM mailboxes WHERE name=$1 AND owner_id=$2")
            .bind(&run.destination)
            .bind(run.owner)
            .fetch_optional(&mut *tx)
            .await?
        {
            Some(id) => id,
            None => {
                crate::mailbox_store::create(&mut tx, run.owner, &run.destination)
                    .await?
                    .0
            }
        };
    tx.commit().await?;
    let (uids, expected) = next_uids(client, checkpoint, expected, verified).await?;
    let batch = uids
        .iter()
        .copied()
        .filter(|n| i64::from(*n) > checkpoint)
        .take(BATCH + 1)
        .collect::<Vec<_>>();
    for &uid in batch.iter().take(BATCH) {
        let (lines, body) = client
            .command(&format!(
                "UID FETCH {uid} (UID FLAGS INTERNALDATE BODY.PEEK[])"
            ))
            .await
            .map_err(|_| {
                invalid(format!(
                    "UID {uid} could not be fetched. Check message size and retry."
                ))
            })?;
        let raw = crate::mail::canonicalize(
            body.ok_or_else(|| invalid(format!("UID {uid} disappeared. Refresh the folder.")))?,
        )
        .map_err(|_| invalid(format!("UID {uid} has an unsupported message format")))?;
        ensure!(
            raw.len() <= run.app.config.max_message_bytes,
            invalid(format!("UID {uid} exceeds the message limit"))
        );
        let (flags, date) = fetch_metadata(uid, &lines)
            .map_err(|_| invalid(format!("Check flags and INTERNALDATE on UID {uid}")))?;
        let parsed = crate::mail::metadata(&raw)
            .map_err(|_| invalid(format!("Invalid MIME data on UID {uid}")))?;
        let mut tx = run.app.pool.begin().await?;
        run.check(&mut tx).await?;
        let blob = run.app.write_blob(&mut tx, &raw).await?;
        let (id, _, seq) = core::append_tx(
            &mut tx,
            run.owner,
            dest,
            blob,
            &parsed,
            raw.len() as i64,
            &flags,
            Some(date),
        )
        .await?;
        sqlx::query(
            "INSERT INTO migration_items(source_id,remote_key,local_id,digest) VALUES($1,$2,$3,$4)",
        )
        .bind(run.id)
        .bind(uid.to_string())
        .bind(id)
        .bind(hex::encode(Sha256::digest(&raw)))
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE migration_sources SET checkpoint=$2,verified=verified+1,updated_at=now() WHERE id=$1")
            .bind(run.id)
            .bind(i64::from(uid))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        run.app.notify(run.owner, seq, "Email");
    }
    let more = batch.len() > BATCH;
    let count = if more {
        verified + BATCH as i64
    } else {
        sqlx::query_scalar("SELECT count(*) FROM migration_items i JOIN messages m ON m.id=i.local_id
            JOIN mailbox_messages mm ON mm.message_id=m.id AND mm.mailbox_id=$2
            JOIN blobs b ON b.id=m.blob_id AND b.sha256=i.digest
            JOIN unnest($3::text[]) x(uid) ON x.uid=i.remote_key WHERE i.source_id=$1 AND m.owner_id=$4")
            .bind(run.id).bind(dest).bind(uids.iter().map(u32::to_string).collect::<Vec<_>>()).bind(run.owner).fetch_one(&run.app.pool).await?
    };
    run.progress(count, expected, more).await
}
#[test]
fn folders_and_original_date() {
    let f = folder(r#"* LIST (\HasNoChildren) "." "Family.&AMQ-""#)
        .unwrap()
        .unwrap();
    assert_eq!(f.destination, "Family/Ä");
    assert!(
        folder(r#"* LIST (\Noselect) "/" parent"#)
            .unwrap()
            .is_none()
    );
    let(flags,when)=fetch_metadata(23,&[r#"* 4 FETCH (UID 23 FLAGS (\Seen \Flagged custom) INTERNALDATE " 4-Feb-2026 15:03:00 +0100" BODY[] {23}"#.into()]).unwrap();
    assert_eq!(flags, ["\\Seen", "\\Flagged", "custom"]);
    assert_eq!(when.to_rfc3339(), "2026-02-04T14:03:00+00:00");
}

#[cfg(test)]
pub(in crate::migration) async fn exercise(run: &Run<'_>) -> Result<()> {
    async fn pass(
        run: &Run<'_>,
        validity: u32,
        list: &'static str,
        fetch: Vec<u32>,
    ) -> Result<Value> {
        let (reader, peer) = tokio::io::duplex(8192);
        let mut client = Client {
            reader: BufReader::new(reader),
            counter: 0,
            limit: 8192,
        };
        let mock = tokio::spawn(async move {
            let mut reader = BufReader::new(peer);
            let mut line = String::new();
            if reader.read_line(&mut line).await.unwrap() == 0 {
                return;
            }
            assert_eq!(line, "S1 UID SEARCH ALL\r\n");
            reader
                .get_mut()
                .write_all(format!("* SEARCH {list}\r\nS1 OK done\r\n").as_bytes())
                .await
                .unwrap();
            for (i, uid) in fetch.into_iter().enumerate() {
                line.clear();
                reader.read_line(&mut line).await.unwrap();
                assert!(line.contains(&format!("UID FETCH {uid} ")));
                let raw = format!(
                    "From: sender@example.test\r\nSubject: Imported {uid}\r\n\r\nlocal fixture\r\n"
                );
                let response = format!(
                    "* 1 FETCH (UID {uid} FLAGS (\\Seen \\Flagged) INTERNALDATE \"12-Mar-2024 12:34:56 +0200\" BODY[] {{{}}}\r\n{raw})\r\nS{} OK fetched\r\n",
                    raw.len(),
                    i + 2
                );
                reader
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
            }
        });
        let value = sync_folder(run, &mut client, validity).await;
        drop(client);
        mock.await?;
        value
    }
    // The source closes the connection after the first UID was committed.
    assert!(pass(run, 12, "7 9", vec![7]).await.is_err());
    let saved: i64 = sqlx::query_scalar("SELECT checkpoint FROM migration_sources WHERE id=$1")
        .bind(run.id)
        .fetch_one(&run.app.pool)
        .await?;
    assert_eq!(saved, 7);
    assert_eq!(pass(run, 12, "7 9", vec![9]).await?["verified"], 2);
    assert_eq!(pass(run, 12, "7 9", vec![]).await?["verified"], 2);
    assert_eq!(pass(run, 12, "9 12", vec![12]).await?["verified"], 2);
    assert!(pass(run, 13, "9 12", vec![]).await.is_err());
    let rows:Vec<(Vec<String>,DateTime<Utc>)>=sqlx::query_as("SELECT mm.flags,m.received_at FROM messages m JOIN mailbox_messages mm ON mm.message_id=m.id JOIN mailboxes b ON b.id=mm.mailbox_id WHERE m.owner_id=$1 AND b.name=$2")
        .bind(run.owner).bind(&run.destination).fetch_all(&run.app.pool).await?;
    assert_eq!(rows.len(), 3);
    for (flags, date) in rows {
        assert_eq!(flags, ["\\Seen", "\\Flagged"]);
        assert_eq!(date.to_rfc3339(), "2024-03-12T10:34:56+00:00");
    }
    sqlx::query(
        "UPDATE migration_items SET digest='changed' WHERE source_id=$1 AND remote_key='9'",
    )
    .bind(run.id)
    .execute(&run.app.pool)
    .await?;
    assert_eq!(pass(run, 12, "9 12", vec![]).await?["status"], "mismatch");
    Ok(())
}

#[tokio::test]
async fn large_folder_uses_bounded_ranges_before_final_verification() {
    let (reader, peer) = tokio::io::duplex(8192);
    let mut client = Client {
        reader: BufReader::new(reader),
        counter: 0,
        limit: 8192,
    };
    let mock = tokio::spawn(async move {
        let mut reader = BufReader::new(peer);
        for (i, (cmd, ids)) in [
            (
                "UID SEARCH UID 49:1072",
                (49..=150)
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
            ("UID SEARCH UID 97:1120", "97 98".into()),
            ("UID SEARCH ALL", "7 97 98".into()),
        ]
        .into_iter()
        .enumerate()
        {
            let tag = format!("S{}", i + 1);
            let mut query = String::new();
            reader.read_line(&mut query).await.unwrap();
            assert_eq!(query, format!("{tag} {cmd}\r\n"));
            reader
                .get_mut()
                .write_all(format!("* SEARCH {ids}\r\n{tag} OK done\r\n").as_bytes())
                .await
                .unwrap();
        }
    });
    let (page, count) = next_uids(&mut client, 48, 150, 48).await.unwrap();
    assert_eq!((page.len(), count), (102, 150));
    let (all, count) = next_uids(&mut client, 96, 150, 96).await.unwrap();
    assert_eq!((all.len(), count), (3, 3));
    mock.await.unwrap();
}
