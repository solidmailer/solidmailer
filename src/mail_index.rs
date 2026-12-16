//! MIME search data is shared by immutable blob. Backfill private prerelease
//! snapshots one message at a time without loading the complete mailbox.
use crate::mail;
use anyhow::Result;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

const VERSION: i16 = 6;
pub async fn store(
    tx: &mut Transaction<'_, Postgres>,
    blob: Uuid,
    metadata: &mail::Metadata,
) -> Result<()> {
    let indexed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM blob_mail_index WHERE blob_id=$1 AND version>=$2 AND has_html IS NOT NULL)",
    )
    .bind(blob)
    .bind(VERSION)
    .fetch_one(&mut **tx)
    .await?;
    if indexed {
        return Ok(());
    }
    sqlx::query("INSERT INTO blob_mail_index(blob_id,version,sent_at,has_attachment,search_text,search_fields,sort_subject,sort_from,sort_to,has_html,imap_grams) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT(blob_id) DO UPDATE SET imap_grams=EXCLUDED.imap_grams,version=EXCLUDED.version,sent_at=EXCLUDED.sent_at,has_attachment=EXCLUDED.has_attachment,search_text=EXCLUDED.search_text,search_fields=EXCLUDED.search_fields,sort_subject=EXCLUDED.sort_subject,sort_from=EXCLUDED.sort_from,sort_to=EXCLUDED.sort_to,has_html=EXCLUDED.has_html WHERE blob_mail_index.version<EXCLUDED.version OR blob_mail_index.has_html IS NULL")
        .bind(blob).bind(VERSION).bind(metadata.sent_at).bind(metadata.has_attachment).bind(&metadata.search_text).bind(&metadata.search_fields).bind(&metadata.sort_subject).bind(&metadata.sort_from).bind(&metadata.sort_to).bind(metadata.has_html).bind(&metadata.imap_grams).execute(&mut **tx).await?;
    Ok(())
}
pub async fn initialize(pool: &PgPool) -> Result<()> {
    let mut after = None;
    loop {
        // Continue through the blob index instead of scanning the already
        // processed prefix again for every message in a large upgrade.
        let row: Option<(Uuid, Vec<u8>)> = if let Some(id) = after {
            sqlx::query_as("SELECT b.id,b.raw FROM blobs b WHERE b.id>$2 AND EXISTS(SELECT 1 FROM messages m WHERE m.blob_id=b.id) AND NOT EXISTS(SELECT 1 FROM blob_mail_index bm WHERE bm.blob_id=b.id AND bm.version>=$1 AND bm.has_html IS NOT NULL) ORDER BY b.id LIMIT 1")
                .bind(5i16).bind(id).fetch_optional(pool).await?
        } else {
            sqlx::query_as("SELECT b.id,b.raw FROM blobs b WHERE EXISTS(SELECT 1 FROM messages m WHERE m.blob_id=b.id) AND NOT EXISTS(SELECT 1 FROM blob_mail_index bm WHERE bm.blob_id=b.id AND bm.version>=$1 AND bm.has_html IS NOT NULL) ORDER BY b.id LIMIT 1")
                .bind(5i16).fetch_optional(pool).await?
        };
        let Some((blob, raw)) = row else {
            // A concurrent legacy writer or newly referenced blob can appear
            // below the cursor. Only finish after a complete empty rescan.
            if after.take().is_some() {
                continue;
            }
            return Ok(());
        };
        after = Some(blob);
        let metadata = tokio::task::spawn_blocking(move || mail::metadata(&raw)).await??;
        let mut tx = pool.begin().await?;
        let retained: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM blobs WHERE id=$1 FOR KEY SHARE")
                .bind(blob)
                .fetch_optional(&mut *tx)
                .await?;
        if retained.is_some() {
            // Sender is a derived MIME projection. Backfilling it must not
            // replace mail, reallocate UIDs, or advance content/read versions.
            sqlx::query("UPDATE messages SET headers=jsonb_set(headers,'{sender}',$2::jsonb) WHERE blob_id=$1")
                .bind(blob).bind(&metadata.headers["sender"]).execute(&mut *tx).await?;
            store(&mut tx, blob, &metadata).await?;
        }
        tx.commit().await?;
    }
}

/// Pre-v0.2.5 MIME indexes already serve JMAP. Upgrade the optional IMAP
/// projection without delaying startup or fetching oversized MIME bodies.
pub(crate) async fn refresh_imap(pool: &PgPool) -> Result<()> {
    for _ in 0..8 {
        let rows:Vec<(Uuid,Option<Vec<u8>>)>=sqlx::query_as("SELECT bm.blob_id,CASE WHEN octet_length(b.raw)<=65536 THEN b.raw END FROM blob_mail_index bm JOIN blobs b ON b.id=bm.blob_id WHERE bm.version<6 ORDER BY bm.blob_id LIMIT 64").fetch_all(pool).await?;
        let done = rows.len() < 64;
        if rows.is_empty() {
            break;
        }
        let indexed = tokio::task::spawn_blocking(move || {
            rows.into_iter()
                .map(|(id, raw)| (id, raw.as_deref().and_then(crate::protocols::imap::grams)))
                .collect::<Vec<_>>()
        })
        .await?;
        let mut tx = pool.begin().await?;
        for (id, grams) in indexed {
            sqlx::query(
                "UPDATE blob_mail_index SET imap_grams=$2,version=6 WHERE blob_id=$1 AND version<6",
            )
            .bind(id)
            .bind(grams)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        if done {
            break;
        }
        tokio::task::yield_now().await;
    }
    Ok(())
}
