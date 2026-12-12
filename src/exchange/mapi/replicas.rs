//! Server-namespace IDs reserved by offline clients. A range is published only
//! after its sequence boundary and account-bound free ledger commit together.
use super::{
    editors::SavingConnection,
    identifiers, messages,
    rop::Failure,
    sync_state::Ranges,
    wire::{Reader, malformed},
};
use crate::{
    core::{self, App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use sqlx::{Acquire, Postgres, Transaction};
use uuid::Uuid;

const MAX_COUNTER: i64 = (1i64 << 48) - 1;

/// A compressed declaration, never an allocation proportional to the ID span.
pub(super) struct Deleted {
    replica: Uuid,
    ranges: Ranges,
}
impl Deleted {
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let mut input = Reader::new(bytes);
        let count = input.u32()? as usize;
        ensure!(
            count > 0 && count <= 1365 && input.remaining() == count * 48,
            malformed()
        );
        let mut replica = None;
        let mut ranges = Vec::with_capacity(count);
        for _ in 0..count {
            let first = input.take(24)?;
            let last = input.take(24)?;
            let guid = Uuid::from_bytes_le(first[..16].try_into()?);
            ensure!(
                !guid.is_nil() && replica.is_none_or(|value| value == guid),
                malformed()
            );
            let low = identifiers::counter(identifiers::from_long_term(guid, first)?)? as u64;
            let high = identifiers::counter(identifiers::from_long_term(guid, last)?)? as u64;
            ranges.push((low, high));
            replica = Some(guid);
        }
        input.finish()?;
        Ok(Self {
            replica: replica.expect("nonempty ranges"),
            ranges: Ranges::new(ranges)?,
        })
    }
}

pub(super) async fn deleted(
    app: &App,
    user: &User,
    folder: u64,
    declaration: &Deleted,
) -> Result<()> {
    ensure!(declaration.replica == user.sync_id, Failure(0x80070057));
    let mut connection = SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("replica connection")
        .begin()
        .await?;
    lock(&mut tx, user).await?;
    messages::mailbox(&mut tx, user.id, folder)
        .await?
        .ok_or(CoreError::NotFound)?;
    let folder = identifiers::counter(folder)?;
    let (low, high): (Vec<i64>, Vec<i64>) = declaration
        .ranges
        .intervals()
        .iter()
        .map(|(low, high)| (*low as i64, *high as i64 + 1))
        .unzip();
    let valid: bool = sqlx::query_scalar("WITH requested AS (SELECT range_agg(int8range(lo,hi,'[)')) ids FROM unnest($3::bigint[],$4::bigint[]) AS r(lo,hi)) SELECT COALESCE((SELECT r.ids <@ c.issued_ids FROM mapi_client_ids c CROSS JOIN requested r WHERE c.owner_id=$1 AND c.replica_id=$2),false) AND NOT EXISTS(SELECT 1 FROM mailbox_messages m CROSS JOIN requested r WHERE m.owner_id=$1 AND r.ids @> m.mapi_id) AND NOT EXISTS(SELECT 1 FROM exchange_objects x CROSS JOIN requested r WHERE x.owner_id=$1 AND NOT x.deleted AND r.ids @> x.id)")
        .bind(user.id).bind(user.sync_id).bind(&low).bind(&high).fetch_one(&mut *tx).await?;
    ensure!(valid, Failure(0x80070057));
    sqlx::query("DELETE FROM mapi_folder_holes WHERE owner_id=$1 AND replica_id<>$2")
        .bind(user.id)
        .bind(user.sync_id)
        .execute(&mut *tx)
        .await?;
    let allowed: bool = sqlx::query_scalar("WITH requested AS (SELECT range_agg(int8range(lo,hi,'[)')) ids FROM unnest($4::bigint[],$5::bigint[]) AS r(lo,hi)), merged AS (SELECT r.ids+COALESCE((SELECT ranges FROM mapi_folder_holes WHERE owner_id=$1 AND replica_id=$2 AND folder_id=$3),'{}'::int8multirange) ids FROM requested r) SELECT sm_mapi_range_count(ids)<=4096 AND sm_mapi_range_count(ids)+COALESCE((SELECT sum(sm_mapi_range_count(ranges)) FROM mapi_folder_holes WHERE owner_id=$1 AND replica_id=$2 AND folder_id<>$3),0)<=32768 FROM merged")
        .bind(user.id).bind(user.sync_id).bind(folder).bind(&low).bind(&high).fetch_one(&mut *tx).await?;
    ensure!(allowed, CoreError::Quota);
    sqlx::query("INSERT INTO mapi_folder_holes(owner_id,folder_id,replica_id,ranges) SELECT $1,$3,$2,range_agg(int8range(lo,hi,'[)')) FROM unnest($4::bigint[],$5::bigint[]) AS r(lo,hi) WHERE true ON CONFLICT(owner_id,folder_id) DO UPDATE SET ranges=mapi_folder_holes.ranges+EXCLUDED.ranges,replica_id=EXCLUDED.replica_id")
        .bind(user.id).bind(user.sync_id).bind(folder).bind(&low).bind(&high).execute(&mut *tx).await?;
    tx.commit().await?;
    connection.complete = true;
    Ok(())
}

/// Check again at SaveChanges: another session may declare the hole after the
/// private upload handle was created. The account fence serializes both paths.
pub(super) async fn usable(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    folder: u64,
    counter: i64,
) -> Result<()> {
    let denied: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM mapi_folder_holes WHERE owner_id=$1 AND replica_id=$2 AND folder_id=$3 AND ranges @> $4::bigint)")
        .bind(user.id).bind(user.sync_id).bind(identifiers::counter(folder)?).bind(counter).fetch_one(&mut **tx).await?;
    ensure!(!denied, Failure(0x80040800));
    Ok(())
}

pub(super) async fn reserve(app: &App, user: &User, count: u32) -> Result<u64> {
    // MS-OXCFXICS 3.3.5.8.12 recommends batches through 0x10000. Support that
    // upper bound without allowing an unbounded allocation in one request.
    ensure!((1..=65536).contains(&count), Failure(0x80070057));
    let mut connection = SavingConnection {
        connection: Some(app.pool.acquire().await?),
        complete: false,
    };
    let mut tx = connection
        .connection
        .as_mut()
        .expect("replica connection")
        .begin()
        .await?;
    lock(&mut tx, user).await?;
    sqlx::query("INSERT INTO mapi_client_ids(owner_id,replica_id) VALUES($1,$2) ON CONFLICT(owner_id) DO UPDATE SET replica_id=EXCLUDED.replica_id,free_ids=CASE WHEN mapi_client_ids.replica_id=EXCLUDED.replica_id THEN mapi_client_ids.free_ids ELSE '{}'::int8multirange END,issued_ids=CASE WHEN mapi_client_ids.replica_id=EXCLUDED.replica_id THEN mapi_client_ids.issued_ids ELSE '{}'::int8multirange END")
        .bind(user.id).bind(user.sync_id).execute(&mut *tx).await?;
    // ALTER SEQUENCE takes the lock also needed by nextval/setval. Reading the
    // high water before this lock, or issuing repeated nextval calls, would
    // overlap/interleave with ordinary message and folder versions.
    sqlx::query("ALTER SEQUENCE exchange_objects_id_seq NO CYCLE")
        .execute(&mut *tx)
        .await?;
    let definition: (i64,i64,i64,i64) = sqlx::query_as("SELECT seqcache,seqincrement,seqmin,seqmax FROM pg_sequence WHERE seqrelid='exchange_objects_id_seq'::regclass").fetch_one(&mut *tx).await?;
    ensure!(
        definition == (1, 1, 1, MAX_COUNTER),
        CoreError::Invalid("native ID sequence parameters differ from the installed schema".into())
    );
    let (last, called): (i64, bool) =
        sqlx::query_as("SELECT last_value,is_called FROM exchange_objects_id_seq")
            .fetch_one(&mut *tx)
            .await?;
    let first = last
        .checked_add(i64::from(called))
        .ok_or(CoreError::Quota)?;
    let next = first
        .checked_add(i64::from(count))
        .ok_or(CoreError::Quota)?;
    ensure!(first > 0 && next <= MAX_COUNTER, CoreError::Quota);
    let allowed: bool = sqlx::query_scalar("SELECT sm_mapi_id_ranges_valid(free_ids+int8multirange(int8range($3,$4,'[)'))) AND sm_mapi_issued_ranges_valid(issued_ids+int8multirange(int8range($3,$4,'[)'))) FROM mapi_client_ids WHERE owner_id=$1 AND replica_id=$2")
        .bind(user.id).bind(user.sync_id).bind(first).bind(next).fetch_one(&mut *tx).await?;
    ensure!(allowed, CoreError::Quota);
    // RESTART is transactional, unlike setval. Cancelled or rejected work can
    // roll back; a successful reply can never expose numbers reused by nextval.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER SEQUENCE exchange_objects_id_seq RESTART WITH {next}"
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE mapi_client_ids SET free_ids=free_ids+int8multirange(int8range($3,$4,'[)')),issued_ids=issued_ids+int8multirange(int8range($3,$4,'[)')) WHERE owner_id=$1 AND replica_id=$2")
        .bind(user.id).bind(user.sync_id).bind(first).bind(next).execute(&mut *tx).await?;
    tx.commit().await?;
    connection.complete = true;
    Ok(first as u64)
}

/// Call inside the same transaction that creates an imported object.
pub(super) async fn claim(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    counter: i64,
) -> Result<()> {
    ensure!((1..=MAX_COUNTER).contains(&counter), Failure(0x80070057));
    let changed = sqlx::query("UPDATE mapi_client_ids SET free_ids=free_ids-int8multirange(int8range($3,$3+1,'[)')) WHERE owner_id=$1 AND replica_id=$2 AND free_ids @> $3::bigint")
        .bind(user.id).bind(user.sync_id).bind(counter).execute(&mut **tx).await?.rows_affected();
    ensure!(changed == 1, Failure(0x80040800));
    Ok(())
}

/// Explicit object deletions consume any still-free allocated IDs permanently.
/// This differs from a merely folder-local RopSetLocalReplicaMidsetDeleted
/// hint. Subtraction cannot poison IDs that have not yet been allocated.
pub(super) async fn discard(
    tx: &mut Transaction<'_, Postgres>,
    user: &User,
    counters: &[i64],
) -> Result<()> {
    if counters.is_empty() {
        return Ok(());
    }
    ensure!(
        counters.len() <= 4096 && counters.iter().all(|id| (1..=MAX_COUNTER).contains(id)),
        Failure(0x80070057)
    );
    let allowed: bool = sqlx::query_scalar("WITH removed AS (SELECT range_agg(int8range(id,id+1,'[)')) ids FROM unnest($3::bigint[]) AS requested(id)) SELECT COALESCE((SELECT sm_mapi_id_ranges_valid(c.free_ids-r.ids) FROM mapi_client_ids c CROSS JOIN removed r WHERE c.owner_id=$1 AND c.replica_id=$2),true)")
        .bind(user.id).bind(user.sync_id).bind(counters).fetch_one(&mut **tx).await?;
    ensure!(allowed, CoreError::Quota);
    sqlx::query("WITH removed AS (SELECT range_agg(int8range(id,id+1,'[)')) ids FROM unnest($3::bigint[]) AS requested(id)) UPDATE mapi_client_ids c SET free_ids=c.free_ids-r.ids FROM removed r WHERE c.owner_id=$1 AND c.replica_id=$2")
        .bind(user.id).bind(user.sync_id).bind(counters).execute(&mut **tx).await?;
    Ok(())
}

pub(super) async fn lock(tx: &mut Transaction<'_, Postgres>, user: &User) -> Result<()> {
    core::lock_owner(tx, user.id).await?;
    let replica: Uuid =
        sqlx::query_scalar("SELECT COALESCE(sync_identity,id) FROM users WHERE id=$1")
            .bind(user.id)
            .fetch_one(&mut **tx)
            .await?;
    ensure!(replica == user.sync_id, Failure(0x80040109));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded(replica: Uuid, low: u64, high: u64) -> Vec<u8> {
        let mut bytes = 1u32.to_le_bytes().to_vec();
        for value in [low, high] {
            bytes.extend_from_slice(&replica.to_bytes_le());
            bytes.extend_from_slice(&value.to_be_bytes()[2..]);
            bytes.extend_from_slice(&[0, 0]);
        }
        bytes
    }

    #[test]
    fn offline_deleted_ranges_bound_wire_input_without_expanding_the_counter_span() {
        let replica = Uuid::new_v4();
        let bytes = encoded(replica, 1, MAX_COUNTER as u64);
        let value = Deleted::read(&bytes).unwrap();
        assert_eq!(value.replica, replica);
        assert_eq!(value.ranges.intervals(), &[(1, MAX_COUNTER as u64)]);
        for end in 0..bytes.len() {
            assert!(Deleted::read(&bytes[..end]).is_err());
        }
        for (low, high) in [(0, 1), (2, 1)] {
            assert!(Deleted::read(&encoded(replica, low, high)).is_err());
        }
        let mut wrong = bytes.clone();
        wrong[28] ^= 1; // The range's maximum uses a different REPLGUID.
        assert!(Deleted::read(&wrong).is_err());
        let mut wrong = bytes.clone();
        wrong[26] = 1; // LongTermID padding must be zero.
        assert!(Deleted::read(&wrong).is_err());
        assert!(Deleted::read(&encoded(Uuid::nil(), 1, 2)).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(Deleted::read(&trailing).is_err());
        assert!(Deleted::read(&0u32.to_le_bytes()).is_err());
    }
}
