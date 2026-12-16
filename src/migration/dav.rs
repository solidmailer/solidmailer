use super::*;
use crate::dav::{content, store::Conditions};
use std::collections::BTreeMap;

fn split(data: &[u8], calendar: bool) -> Result<Vec<Vec<u8>>> {
    let text = std::str::from_utf8(data)?.trim_start_matches('\u{feff}');
    let mut groups = BTreeMap::<String, String>::new();
    let mut header = String::new();
    let mut current = String::new();
    let mut end = String::new();
    for line in text.lines() {
        let upper = line.to_ascii_uppercase();
        if end.is_empty() {
            if (!calendar && upper == "BEGIN:VCARD")
                || (calendar
                    && matches!(
                        upper.as_str(),
                        "BEGIN:VEVENT" | "BEGIN:VTODO" | "BEGIN:VJOURNAL"
                    ))
            {
                end = upper.replacen("BEGIN:", "END:", 1);
            } else if calendar && upper != "END:VCALENDAR" && !upper.starts_with("METHOD:") {
                header.push_str(line);
                header.push_str("\r\n");
                continue;
            } else {
                continue;
            }
        }
        current.push_str(line);
        current.push_str("\r\n");
        if upper == end {
            let component = content::parse(current.as_bytes())?;
            let uid = component
                .value("UID")
                .context("Each imported item needs a UID")?;
            groups
                .entry(uid.to_string())
                .or_default()
                .push_str(&current);
            current.clear();
            end.clear();
        }
    }
    ensure!(
        !groups.is_empty() && end.is_empty() && groups.len() <= 10000,
        "No complete records"
    );
    ensure!(
        header.len().saturating_mul(groups.len()) <= 32 * 1024 * 1024,
        "Oversized calendar"
    );
    Ok(groups
        .into_values()
        .map(|record| {
            if calendar {
                format!("{header}{record}END:VCALENDAR\r\n").into_bytes()
            } else {
                record.into_bytes()
            }
        })
        .collect())
}
async fn one(app: &App, owner: Uuid, data: Vec<u8>, calendar: bool) -> Result<()> {
    let (meta, dir, ext, mime) = if calendar {
        (
            content::calendar(&data)?,
            "calendars/default",
            "ics",
            "text/calendar",
        )
    } else {
        (
            content::card(&data)?,
            "addressbooks/default",
            "vcf",
            "text/vcard",
        )
    };
    let path = format!(
        "{dir}/{}.{}",
        hex::encode(Sha256::digest(meta.uid.as_bytes())),
        ext
    );
    let same: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM dav_nodes d WHERE d.owner_id=$1 AND d.path=$2 AND d.etag=$3)",
    )
    .bind(owner)
    .bind(&path)
    .bind(hex::encode(Sha256::digest(&data)))
    .fetch_one(&app.pool)
    .await?;
    if !same {
        app.write_resource(
            owner,
            &path,
            data,
            mime,
            &Conditions {
                if_none_match: Some("*".into()),
                ..Default::default()
            },
            false,
        )
        .await?;
    }
    Ok(())
}
impl Job<'_> {
    pub(super) async fn dav(&mut self, data: Vec<u8>, calendar: bool) -> Result<()> {
        let owner = self.owner.context("Missing account")?;
        for (i, item) in split(&data, calendar)?.into_iter().enumerate() {
            let n = (i + 1) as i64;
            if n > self.checkpoint {
                one(self.app, owner, item, calendar).await?;
                self.mark(n).await?;
            }
        }
        Ok(())
    }
}
impl App {
    pub async fn import_organizer(
        &self,
        actor: &User,
        data: &[u8],
        calendar: bool,
    ) -> Result<usize> {
        let records = split(data, calendar).map_err(invalid)?;
        let count = records.len();
        for item in records {
            one(self, actor.id, item, calendar).await?;
        }
        Ok(count)
    }
}
