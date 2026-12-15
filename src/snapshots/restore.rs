use super::*;
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use tokio::io::AsyncBufReadExt;

#[derive(Deserialize)]
struct Message {
    owner: Uuid,
    address: String,
    id: Uuid,
    blob: Uuid,
    received: DateTime<Utc>,
    flags: Vec<String>,
    folder: String,
}
/// pg_restore is used only as a reader, never connected to the live database.
/// Keep only the selected account's index. Stream one blob at a time.
pub(super) async fn mailbox(
    app: &App,
    dir: &Path,
    job: Uuid,
    snapshot: Uuid,
    owner: Uuid,
    address: &str,
) -> Result<()> {
    let mut files =
        tokio::io::BufReader::new(tokio::fs::File::open(dir.join("mail-index.jsonl")).await?)
            .lines();
    let mut selected: HashMap<Uuid, BTreeMap<Uuid, Vec<Message>>> = HashMap::new();
    while let Some(line) = files.next_line().await? {
        let item: Message = serde_json::from_str(&line)?;
        if item.owner == owner && item.address == address {
            selected
                .entry(item.blob)
                .or_default()
                .entry(item.id)
                .or_default()
                .push(item);
        }
    }
    ensure!(
        !selected.is_empty(),
        "No messages for this mailbox identity in the selected backup"
    );
    let mut cmd = tokio::process::Command::new(archive::pg_restore());
    let mut child = cmd
        .args([
            "--data-only",
            "--no-owner",
            "--no-acl",
            "--table=blobs",
            "--file=-",
        ])
        .arg(dir.join("database.dump"))
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines =
        tokio::io::BufReader::new(child.stdout.take().context("No database output")?).lines();
    let mut in_blobs = false;
    while let Some(line) = lines.next_line().await? {
        if !in_blobs {
            in_blobs = line.starts_with("COPY public.blobs (id, sha256, raw,");
            continue;
        }
        if line == "\\." {
            in_blobs = false;
            continue;
        }
        let mut cols = line.split('\t');
        let id = Uuid::parse_str(cols.next().context("Missing blob")?)?;
        let Some(items) = selected.remove(&id) else {
            continue;
        };
        let digest = cols.next().context("Missing checksum")?;
        let raw = hex::decode(
            cols.next()
                .and_then(|v| v.strip_prefix("\\\\x"))
                .context("Invalid blob encoding")?,
        )?;
        ensure!(
            hex::encode(Sha256::digest(&raw)) == digest,
            "Blob checksum differs"
        );
        let metadata = crate::mail::metadata(&raw)?;
        for (original, copies) in items {
            let mut tx = app.pool.begin().await?;
            core::lock_owner(&mut tx, owner).await?;
            ensure!(
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND email=$2 AND active)"
                )
                .bind(owner)
                .bind(address)
                .fetch_one(&mut *tx)
                .await?,
                CoreError::Conflict
            );
            if sqlx::query("INSERT INTO restored_messages VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
                .bind(snapshot)
                .bind(owner)
                .bind(original)
                .execute(&mut *tx)
                .await?
                .rows_affected()
                == 0
            {
                tx.rollback().await?;
                continue;
            }
            let mut created: Option<(Uuid, i64)> = None;
            let blob = app.write_blob(&mut tx, &raw).await?;
            for item in copies {
                let folder = format!(
                    "Restored-{}/{}",
                    &snapshot.simple().to_string()[..8],
                    item.folder
                );
                let folder = if crate::config::mailbox_path(&folder).is_ok() {
                    folder
                } else {
                    format!("Restored-{}/Other", &snapshot.simple().to_string()[..8])
                };
                let mailbox: Uuid = match sqlx::query_scalar(
                    "SELECT id FROM mailboxes WHERE name=$1 AND owner_id=$2",
                )
                .bind(&folder)
                .bind(owner)
                .fetch_optional(&mut *tx)
                .await?
                {
                    Some(m) => m,
                    None => {
                        crate::mailbox_store::create(&mut tx, owner, &folder)
                            .await?
                            .0
                    }
                };
                let flags: Vec<_> = item
                    .flags
                    .into_iter()
                    .filter(|s| !s.eq_ignore_ascii_case("\\Deleted"))
                    .collect();
                if let Some((id, seq)) = created {
                    let uid:i64=sqlx::query_scalar("UPDATE mailboxes SET uid_next=uid_next+1 WHERE id=$1 AND owner_id=$2 RETURNING uid_next-1")
                        .bind(mailbox).bind(owner).fetch_one(&mut *tx).await?;
                    ensure!(uid <= u32::MAX as i64, CoreError::Quota);
                    sqlx::query("INSERT INTO mailbox_messages(mailbox_id,message_id,uid,flags,modseq) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING")
                      .bind(mailbox).bind(id).bind(uid).bind(flags).bind(seq).execute(&mut *tx).await?;
                    core::change(&mut tx, owner, "Mailbox", &mailbox.to_string(), "updated")
                        .await?;
                } else {
                    let (id, _, seq) = core::append_tx(
                        &mut tx,
                        owner,
                        mailbox,
                        blob,
                        &metadata,
                        raw.len() as i64,
                        &flags,
                        Some(item.received),
                    )
                    .await?;
                    created = Some((id, seq));
                }
            }
            sqlx::query("UPDATE snapshot_jobs SET restored=restored+1 WHERE id=$1")
                .bind(job)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            if let Some((_, seq)) = created {
                app.notify(owner, seq, "Email");
            }
        }
    }
    ensure!(
        child.wait().await?.success() && selected.is_empty(),
        "Mailbox extraction incomplete"
    );
    Ok(())
}
