//! A move assigns a new native view ID without rewriting immutable MIME. A
//! destination that already labels the same Email needs a distinct Email row;
//! otherwise the existing logical Email can retain its JMAP identity.
use super::{
    super::{messages, origin, sync_state::Predecessors},
    collector::gid,
    *,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use serde_json::{Value as Json, json};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
struct Source {
    id: Uuid,
    size: i64,
    before: i64,
    modified: DateTime<Utc>,
    ticks: Option<i64>,
    flags: Vec<String>,
    stored: Option<Json>,
}

pub(super) async fn import(
    app: &App,
    user: &User,
    folder: u64,
    collector: &collector::Collector,
    fields: &[Vec<u8>; 5],
) -> Result<()> {
    let source_folder = identifiers::short(gid(user, &fields[0])?)?;
    let source_mid = gid(user, &fields[1])?;
    let target_mid = gid(user, &fields[3])?;
    ensure!(source_mid != target_mid, Failure(0x80070057));
    ensure!(!fields[2].is_empty(), Failure(0x80070057));
    let incoming = Predecessors::decode(&fields[2]).map_err(|_| Failure(0x80070057))?;
    let key = &fields[4];
    ensure!(
        (17..=24).contains(&key.len())
            && key.len() != 22
            && key[..16] != user.sync_id.to_bytes_le(),
        Failure(0x80070057)
    );
    // Validate the new key against the PCL's namespace widths before any work
    // can consume an allocated ID or remove a source membership.
    let mut supplied = incoming.clone();
    supplied
        .include(key[..16].try_into()?, &key[16..])
        .map_err(|_| Failure(0x80070057))?;
    collector.start();

    let mut connection = SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("move connection")
        .begin()
        .await?;
    replicas::lock(&mut tx, user).await?;
    let source = messages::mailbox(&mut tx, user.id, source_folder)
        .await?
        .ok_or(CoreError::NotFound)?;
    let target = messages::mailbox(&mut tx, user.id, folder)
        .await?
        .ok_or(CoreError::NotFound)?;
    let row: Option<Source> = sqlx::query_as(
        "SELECT m.id,m.size,m.mapi_change_number before,m.mapi_modified_at modified,m.mapi_modified_ticks ticks,mm.flags,x.properties->'mapiSync' stored FROM mailbox_messages mm JOIN messages m ON m.id=mm.message_id AND m.owner_id=mm.owner_id LEFT JOIN exchange_objects x ON x.owner_id=m.owner_id AND x.kind='message' AND x.source_id=m.id AND NOT x.deleted WHERE mm.owner_id=$1 AND mm.mailbox_id=$2 AND mm.mapi_id=$3")
        .bind(user.id).bind(source).bind(source_mid).fetch_optional(&mut *tx).await?;
    let Source {
        id,
        size,
        before,
        modified,
        ticks,
        flags,
        stored,
    } = row.ok_or(Failure(0x80040800))?;
    let (_, mut history) = origin::current(user.sync_id, before, stored.as_ref())?;
    // Only history the server already knows can describe its stored content.
    // Unknown client changes require a subsequent full content upload, even
    // though this move itself still succeeds.
    let newer_client = !history
        .includes(&incoming)
        .map_err(|_| Failure(0x80070057))?;
    if newer_client {
        // Check shared namespace widths without growing the stored PCL. The
        // warning MUST NOT acknowledge either supplied CK or PCL, including
        // when the server's existing history already occupies every slot.
        let _ = history
            .includes(&supplied)
            .map_err(|_| Failure(0x80070057))?;
    } else {
        history.merge(&supplied).map_err(|_| Failure(0x80070057))?;
    }
    replicas::usable(&mut tx, user, folder, target_mid).await?;
    replicas::claim(&mut tx, user, target_mid).await?;
    let fork: bool = sqlx::query_scalar(
        "SELECT $2::uuid<>$3::uuid AND EXISTS(SELECT 1 FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$3 AND message_id=$4)")
        .bind(user.id).bind(source).bind(target).bind(id).fetch_one(&mut *tx).await?;
    if fork {
        crate::storage::check(&mut tx, user.id, size).await?;
    }
    // Keep the message row (and blob reference) throughout a net-zero move.
    // Removing the old membership first also avoids a transient quota failure
    // when an account is exactly at its membership limit.
    sqlx::query("DELETE FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND mapi_id=$3")
        .bind(user.id)
        .bind(source)
        .bind(source_mid)
        .execute(&mut *tx)
        .await?;
    core::change(&mut tx, user.id, "Email", &id.to_string(), "updated").await?;
    let updated: i64 =
        sqlx::query_scalar("SELECT mapi_change_number FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(user.id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    rebase_conflicts(&mut tx, user.id, id, before, updated).await?;
    let moved = if fork {
        let moved = Uuid::new_v4();
        sqlx::query("INSERT INTO messages(id,owner_id,blob_id,thread_id,subject,from_address,to_addresses,headers,preview,size,message_id,received_at,received_offset) SELECT $3,owner_id,blob_id,thread_id,subject,from_address,to_addresses,headers,preview,size,message_id,received_at,received_offset FROM messages WHERE owner_id=$1 AND id=$2")
            .bind(user.id).bind(id).bind(moved).execute(&mut *tx).await?;
        core::change(&mut tx, user.id, "Email", &moved.to_string(), "created").await?;
        // Moves retain stored attachment keys, recipient rows, pending delivery
        // provenance and conflict originals; a normal copy deliberately does not.
        sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT n.owner_id,'message',n.id,n.id,n.change_seq,x.properties FROM messages n JOIN exchange_objects x ON x.owner_id=n.owner_id AND x.kind='message' AND x.source_id=$2 AND NOT x.deleted WHERE n.owner_id=$1 AND n.id=$3 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=EXCLUDED.properties")
            .bind(user.id).bind(id).bind(moved).execute(&mut *tx).await?;
        let thread: Uuid =
            sqlx::query_scalar("SELECT thread_id FROM messages WHERE owner_id=$1 AND id=$2")
                .bind(user.id)
                .bind(moved)
                .fetch_one(&mut *tx)
                .await?;
        core::thread_changed(&mut tx, user.id, thread).await?;
        moved
    } else {
        id
    };
    let (version, sequence): (i64, i64) = sqlx::query_as(
        "SELECT mapi_change_number,change_seq FROM messages WHERE owner_id=$1 AND id=$2",
    )
    .bind(user.id)
    .bind(moved)
    .fetch_one(&mut *tx)
    .await?;
    if fork {
        rebase_conflicts(&mut tx, user.id, moved, updated, version).await?;
    }
    let key = if newer_client {
        let key =
            identifiers::long_term(user.sync_id, identifiers::short(version)?)?[..22].to_vec();
        history.include(key[..16].try_into()?, &key[16..])?;
        key
    } else {
        key.clone()
    };
    let metadata = json!({"replica":user.sync_id,"counter":version,"key":STANDARD.encode(key),"pcl":STANDARD.encode(history.encode()?)});
    sqlx::query("INSERT INTO exchange_objects(owner_id,kind,source_id,public_id,change_seq,properties) SELECT owner_id,'message',id,id,change_seq,jsonb_build_object('mapiSync',$3::jsonb) FROM messages WHERE owner_id=$1 AND id=$2 ON CONFLICT(owner_id,kind,source_id) DO UPDATE SET properties=exchange_objects.properties||EXCLUDED.properties")
        .bind(user.id).bind(moved).bind(metadata).execute(&mut *tx).await?;
    sqlx::query("UPDATE messages SET mapi_modified_at=$3,mapi_modified_ticks=$4,mapi_committed_at=clock_timestamp() WHERE owner_id=$1 AND id=$2")
        .bind(user.id).bind(moved).bind(modified).bind(ticks).execute(&mut *tx).await?;
    let uid: i64 = sqlx::query_scalar(
        "UPDATE mailboxes SET uid_next=uid_next+1 WHERE owner_id=$1 AND id=$2 RETURNING uid_next-1",
    )
    .bind(user.id)
    .bind(target)
    .fetch_one(&mut *tx)
    .await?;
    ensure!(uid <= u32::MAX as i64, CoreError::Quota);
    sqlx::query("INSERT INTO mailbox_messages(owner_id,mailbox_id,message_id,uid,flags,modseq,mapi_id) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(user.id).bind(target).bind(moved).bind(uid).bind(flags).bind(sequence).bind(target_mid).execute(&mut *tx).await?;
    core::change(&mut tx, user.id, "Mailbox", &source.to_string(), "updated").await?;
    let seq = core::change(&mut tx, user.id, "Mailbox", &target.to_string(), "updated").await?;
    let acknowledged = collector
        .acknowledge(app, user, Some(version), None)
        .await?;
    tx.commit().await?;
    connection.complete = true;
    collector.commit(acknowledged);
    app.notify(user.id, seq, "Email");
    ensure!(!newer_client, Failure(0x00040821));
    Ok(())
}

async fn rebase_conflicts(
    tx: &mut Transaction<'_, Postgres>,
    owner: Uuid,
    id: Uuid,
    before: i64,
    after: i64,
) -> Result<()> {
    sqlx::query("UPDATE exchange_objects SET properties=jsonb_set(properties,'{mapiConflicts,counter}',to_jsonb($4::bigint)) WHERE owner_id=$1 AND kind='message' AND source_id=$2 AND NOT deleted AND properties#>'{mapiConflicts,version}'='1'::jsonb AND properties#>'{mapiConflicts,counter}'=to_jsonb($3::bigint)")
        .bind(owner).bind(id).bind(before).bind(after).execute(&mut **tx).await?;
    Ok(())
}
