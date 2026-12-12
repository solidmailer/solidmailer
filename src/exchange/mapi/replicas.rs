//! Server-namespace IDs reserved by offline clients. A range is published only
//! after its sequence boundary and account-bound free ledger commit together.
use super::{editors::SavingConnection, rop::Failure};
use crate::{
    core::{self, App, CoreError},
    model::User,
};
use anyhow::{Result, ensure};
use sqlx::{Acquire, Postgres, Transaction};
use uuid::Uuid;

const MAX_COUNTER: i64 = (1i64 << 48) - 1;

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
    sqlx::query("INSERT INTO mapi_client_ids(owner_id,replica_id) VALUES($1,$2) ON CONFLICT(owner_id) DO UPDATE SET replica_id=EXCLUDED.replica_id,free_ids=CASE WHEN mapi_client_ids.replica_id=EXCLUDED.replica_id THEN mapi_client_ids.free_ids ELSE '{}'::int8multirange END")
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
    let allowed: bool = sqlx::query_scalar("SELECT sm_mapi_id_ranges_valid(free_ids+int8multirange(int8range($3,$4,'[)'))) FROM mapi_client_ids WHERE owner_id=$1 AND replica_id=$2")
        .bind(user.id).bind(user.sync_id).bind(first).bind(next).fetch_one(&mut *tx).await?;
    ensure!(allowed, CoreError::Quota);
    // RESTART is transactional, unlike setval. Cancelled or rejected work can
    // roll back; a successful reply can never expose numbers reused by nextval.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER SEQUENCE exchange_objects_id_seq RESTART WITH {next}"
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE mapi_client_ids SET free_ids=free_ids+int8multirange(int8range($3,$4,'[)')) WHERE owner_id=$1 AND replica_id=$2")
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
