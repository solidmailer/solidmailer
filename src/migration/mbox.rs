use super::*;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
fn from(line: &[u8]) -> bool {
    line.iter()
        .skip_while(|&&b| b == b'>')
        .copied()
        .take(5)
        .eq(b"From ".iter().copied())
}
impl Job<'_> {
    pub(super) async fn mbox(&mut self, file: &Path, folder: &str) -> Result<()> {
        let mut reader = BufReader::new(fs::File::open(file)?);
        let mut buf = Vec::new();
        let mut number = 0i64;
        let mut line = Vec::new();
        let limit = self.app.config.max_message_bytes;
        loop {
            line.clear();
            let n = (&mut reader)
                .take(limit as u64 + 1)
                .read_until(b'\n', &mut line)?;
            ensure!(n <= limit, "MBOX line exceeds message limit");
            if n == 0 || line.starts_with(b"From ") {
                if number > 0 {
                    if buf.ends_with(b"\r\n\r\n") {
                        buf.truncate(buf.len() - 2);
                    } else if buf.ends_with(b"\n\n") {
                        buf.pop();
                    }
                    self.append(folder, std::mem::take(&mut buf), Vec::new(), None, number)
                        .await?;
                }
                if n == 0 {
                    break;
                }
                number += 1;
            } else {
                ensure!(number > 0, "Expected an MBOX envelope");
                ensure!(
                    buf.len() + line.len() <= limit + 2,
                    "Message too large at record {number}"
                );
                if from(&line) {
                    buf.extend_from_slice(&line[1..]);
                } else {
                    buf.extend_from_slice(&line);
                }
            }
        }
        ensure!(number > 0, "Empty MBOX");
        Ok(())
    }
}
impl App {
    pub async fn export_mail(
        &self,
        actor: &User,
        owner: Uuid,
        folder: &str,
        output: &Path,
        mbox: bool,
    ) -> Result<u64> {
        use futures::TryStreamExt;
        self.require_admin(actor).await?;
        let mailbox = self.mailbox_named(owner, folder).await?;
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        ensure!(!output.exists(), "Choose a new export path");
        let stage = tempfile::Builder::new()
            .prefix(".export-")
            .tempdir_in(parent)?;
        let create = |file: &Path| {
            fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(file)
        };
        let mut archive = if mbox {
            Some(std::io::BufWriter::new(create(
                &stage.path().join("archive"),
            )?))
        } else {
            None
        };
        let mut count = 0u64;
        let mut records=sqlx::query_as::<_,(Uuid,Vec<u8>,String,DateTime<Utc>)>("SELECT m.id,b.raw,m.from_address,m.received_at
          FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id JOIN blobs b ON b.id=m.blob_id WHERE mm.mailbox_id=$1 AND m.owner_id=$2 ORDER BY mm.uid")
          .bind(mailbox.id).bind(owner).fetch(&self.pool);
        while let Some((id, raw, sender, date)) = records.try_next().await? {
            if let Some(writer) = &mut archive {
                let sender =
                    config::transport_email(&sender).unwrap_or_else(|_| "MAILER-DAEMON".into());
                writeln!(
                    writer,
                    "From {sender} {}",
                    date.format("%a %b %e %H:%M:%S %Y")
                )?;
                for line in raw.split_inclusive(|&b| b == b'\n') {
                    if from(line) {
                        writer.write_all(b">")?;
                    }
                    writer.write_all(line)?;
                }
                writer.write_all(b"\r\n")?;
            } else {
                let mut file = create(&stage.path().join(format!("{id}.eml")))?;
                file.write_all(&raw)?;
                file.sync_all()?;
            }
            count += 1;
        }
        if let Some(mut writer) = archive {
            writer.flush()?;
            writer.get_ref().sync_all()?;
            fs::hard_link(stage.path().join("archive"), output)?;
        } else {
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                stage.path(),
                rustix::fs::CWD,
                output,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
        }
        Ok(count)
    }
}
