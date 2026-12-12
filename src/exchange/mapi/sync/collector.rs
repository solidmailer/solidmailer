//! Upload state is shared with imported message handles. Immutable charged
//! properties make every checkpoint independent of subsequent successful saves.
use super::super::{
    editors, identifiers, messages, origin, properties::Input, sync_state::Predecessors,
};
use super::*;
use std::sync::Mutex;
use uuid::Uuid;

pub(in crate::exchange::mapi) struct Prepared {
    values: Vec<(usize, Arc<Property>)>,
}

struct Current {
    values: State,
    started: bool,
}
pub(in crate::exchange::mapi) struct Collector {
    folder: u64,
    contents: bool,
    memory: sync_memory::Account,
    current: Mutex<Current>,
}
impl Collector {
    pub(super) fn new(
        folder: u64,
        contents: bool,
        memory: sync_memory::Account,
        values: State,
    ) -> Self {
        Self {
            folder,
            contents,
            memory,
            current: Mutex::new(Current {
                values,
                started: false,
            }),
        }
    }
    fn current(&self) -> std::sync::MutexGuard<'_, Current> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
    pub(super) fn started(&self) -> bool {
        self.current().started
    }
    pub(super) fn snapshot(&self) -> State {
        self.current().values.clone()
    }
    pub(super) fn input(&self, index: usize, value: Arc<Property>) -> Result<()> {
        let mut current = self.current();
        ensure!(!current.started, Failure(0x80040102));
        current.values[index] = value;
        Ok(())
    }
    pub(super) fn start(&self) -> State {
        let mut current = self.current();
        current.started = true;
        current.values.clone()
    }
    pub async fn hierarchy(
        &self,
        app: &App,
        user: &User,
        hierarchy: &[(u32, Input)],
        values: &[(u32, Input)],
        codepage: u32,
    ) -> Result<()> {
        ensure!(!self.contents, Failure(0x80040108));
        let _memory = self.memory.reserve(128 * 1024)?;
        super::folder_upload::import(app, user, self.folder, self, hierarchy, values, codepage)
            .await
    }
    pub async fn message(
        self: &Arc<Self>,
        app: &App,
        user: &User,
        flags: u8,
        values: &[(u32, Input)],
        codepage: u32,
    ) -> Result<Arc<editors::Editor>> {
        ensure!(self.contents, Failure(0x80040108));
        ensure!(flags & !0x50 == 0, Failure(0x80070057));
        ensure!(flags & 0x10 == 0, Failure(0x80040102));
        let memory = self.memory.reserve(65536)?;
        let header = origin::Header::parse(user, values)?;
        self.start();
        let mut tx = app.pool.begin().await?;
        replicas::lock(&mut tx, user).await?;
        let mailbox = messages::mailbox(&mut tx, user.id, self.folder)
            .await?
            .ok_or(CoreError::NotFound)?;
        let counter = identifiers::counter(header.mid)?;
        let current = messages::batch(&mut tx, user.id, self.folder, mailbox, &[counter], false)
            .await?
            .pop();
        let base = if let Some(current) = current {
            let props = current.properties(user.into())?;
            let (_, Value::Binary(pcl)) =
                props.value(0x65e30102, true).ok_or(Failure(0x8004011b))?
            else {
                return Err(Failure(0x8004011b).into());
            };
            match header.compare(&Predecessors::decode(pcl)?)? {
                origin::Relation::Ignore => return Err(Failure(0x80040801).into()),
                origin::Relation::Conflict if flags & 0x40 != 0 => {
                    return Err(Failure(0x80040802).into());
                }
                _ => {}
            }
            Some(editors::Saved {
                mid: header.mid,
                blob: current.blob_id,
                version: current.change_number,
            })
        } else {
            replicas::usable(&mut tx, user, self.folder, counter).await?;
            let free:bool=sqlx::query_scalar("SELECT COALESCE((SELECT free_ids @> $3::bigint FROM mapi_client_ids WHERE owner_id=$1 AND replica_id=$2),false)").bind(user.id).bind(user.sync_id).bind(counter).fetch_one(&mut *tx).await?;
            ensure!(free, Failure(0x80040800));
            None
        };
        ensure!(header.key.len() != 22, Failure(0x80070057));
        tx.commit().await?;
        let mid = header.mid;
        editors::Editor::importing(
            app,
            user,
            self.folder,
            codepage,
            mid,
            Arc::new(origin::Import {
                header,
                base,
                flags,
                collector: self.clone(),
                _memory: memory,
            }),
        )
    }
    pub async fn move_message(&self, app: &App, user: &User, fields: &[Vec<u8>; 5]) -> Result<()> {
        ensure!(self.contents, Failure(0x80040108));
        let _memory = self.memory.reserve(3 * 1024 * 1024 + fields[2].len() * 4)?;
        super::message_move::import(app, user, self.folder, self, fields).await
    }
    pub async fn acknowledge(
        &self,
        app: &App,
        user: &User,
        change: Option<i64>,
        read: Option<i64>,
    ) -> Result<Prepared> {
        let initial = self.snapshot();
        ensure!(read.is_none() || self.contents, Failure(0x80040108));
        let numbers = [(1, change), (3, read)]
            .into_iter()
            .filter_map(|(index, number)| number.map(|number| (index, number)))
            .collect::<Vec<_>>();
        let mut memory = self.memory.reserve(
            numbers
                .iter()
                .map(|(index, _)| initial[*index].value.storage_bytes() * 3 + 8192)
                .sum(),
        )?;
        let cpu = app.cpu_permit()?;
        let replica = user.sync_id;
        tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let mut values = Vec::with_capacity(2);
            for (index, number) in numbers {
                let value = {
                    let previous = ranges(&initial[index].value, replica);
                    GuidSet::one(
                        replica,
                        bounded(previous.union(&Ranges::values([number as u64])?))?,
                    )
                };
                let charge = memory.split(value.storage_bytes())?;
                values.push((
                    index,
                    Arc::new(Property {
                        value,
                        _memory: charge,
                    }),
                ));
            }
            Ok(Prepared { values })
        })
        .await?
    }
    pub fn commit(&self, prepared: Prepared) {
        let mut current = self.current();
        for (index, value) in prepared.values {
            current.values[index] = value;
        }
    }
    pub async fn delete(&self, app: &App, user: &User, flags: u8, keys: &[Vec<u8>]) -> Result<()> {
        ensure!(flags & !3 == 0, Failure(0x80070057));
        ensure!(self.contents == (flags & 1 == 0), Failure(0x80040108));
        // Retained soft deletion has separate storage semantics.
        ensure!(flags & 2 != 0, Failure(0x80040102));
        ensure!(keys.len() <= 4096, Failure(0x80070057));
        let mut requested = std::collections::BTreeSet::new();
        for key in keys {
            requested.insert(gid(user, key)?);
        }
        self.start();
        let _memory = self.memory.reserve(requested.len() * 128 + 8192)?;
        let mut connection = SavingConnection {
            connection: Some(app.pool.acquire().await?),
            complete: false,
        };
        let mut tx = connection
            .connection
            .as_mut()
            .expect("collector connection")
            .begin()
            .await?;
        replicas::lock(&mut tx, user).await?;
        if !self.contents {
            let keys = requested.into_iter().collect::<Vec<_>>();
            let seq = super::hierarchy_delete::delete(
                app,
                &mut tx,
                user,
                self.folder,
                &keys,
                &self.memory,
            )
            .await?;
            tx.commit().await?;
            connection.complete = true;
            if seq != 0 {
                app.notify(user.id, seq, "Mailbox");
            }
            return Ok(());
        }
        let mailbox = messages::mailbox(&mut tx, user.id, self.folder)
            .await?
            .ok_or(CoreError::NotFound)?;
        let keys = requested.into_iter().collect::<Vec<_>>();
        let wrong: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM exchange_objects WHERE owner_id=$1 AND id=ANY($2) AND NOT deleted AND kind<>'message')")
            .bind(user.id).bind(&keys).fetch_one(&mut *tx).await?;
        ensure!(!wrong, Failure(0x80070057));
        let rows: Vec<(i64,Uuid)> = sqlx::query_as("SELECT mapi_id,message_id FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND mapi_id=ANY($3)")
            .bind(user.id).bind(mailbox).bind(&keys).fetch_all(&mut *tx).await?;
        // The global one-use ledger already prevents deleted IDs from being
        // imported again. Hint storage must not impose a new limit on deleting
        // ordinary mail. Subtraction ignores unallocated future counters.
        replicas::discard(&mut tx, user, &keys).await?;
        let messages = rows.iter().map(|row| row.1).collect::<Vec<_>>();
        let seq = core::unlink_tx(&mut tx, user.id, mailbox, &messages).await?;
        tx.commit().await?;
        connection.complete = true;
        if seq != 0 {
            app.notify(user.id, seq, "Email");
        }
        Ok(())
    }
    pub async fn read(&self, app: &App, user: &User, changes: &[(Vec<u8>, bool)]) -> Result<()> {
        ensure!(self.contents, Failure(0x80040108));
        ensure!(
            !changes.is_empty() && changes.len() <= 4096,
            Failure(0x80070057)
        );
        let mut requested = BTreeMap::new();
        for (key, read) in changes {
            requested.insert(gid(user, key)?, *read);
        }
        let initial = self.start();
        let mut memory = self
            .memory
            .reserve(initial[3].value.storage_bytes() * 3 + requested.len() * 128 + 8192)?;
        let mut connection = SavingConnection {
            connection: Some(app.pool.acquire().await?),
            complete: false,
        };
        let mut tx = connection
            .connection
            .as_mut()
            .expect("collector connection")
            .begin()
            .await?;
        replicas::lock(&mut tx, user).await?;
        let mailbox = super::super::messages::mailbox(&mut tx, user.id, self.folder)
            .await?
            .ok_or(CoreError::NotFound)?;
        let keys = requested.keys().copied().collect::<Vec<_>>();
        let rows:Vec<(i64,Uuid,bool)>=sqlx::query_as(r"SELECT mapi_id,message_id,'\Seen'=ANY(flags) FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND mapi_id=ANY($3)").bind(user.id).bind(mailbox).bind(&keys).fetch_all(&mut *tx).await?;
        let mut read = Vec::new();
        let mut unread = Vec::new();
        for (mid, message, seen) in rows {
            let desired = requested[&mid];
            if seen != desired {
                if desired {
                    read.push(message)
                } else {
                    unread.push(message)
                }
            }
        }
        read_flags::apply(&mut tx, user.id, &read, true).await?;
        read_flags::apply(&mut tx, user.id, &unread, false).await?;
        let changed = !read.is_empty() || !unread.is_empty();
        let counters:Vec<i64>=sqlx::query_scalar("SELECT mapi_read_number FROM mailbox_messages WHERE owner_id=$1 AND mailbox_id=$2 AND mapi_id=ANY($3)").bind(user.id).bind(mailbox).bind(&keys).fetch_all(&mut *tx).await?;
        let seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(max(current_seq),0) FROM entity_states WHERE owner_id=$1",
        )
        .bind(user.id)
        .fetch_one(&mut *tx)
        .await?;
        if changed {
            sqlx::query("UPDATE users SET change_seq=$2 WHERE id=$1")
                .bind(user.id)
                .bind(seq)
                .execute(&mut *tx)
                .await?;
        }
        drop(keys);
        drop(requested);
        drop(read);
        drop(unread);
        let cpu = app.cpu_permit()?;
        let replica = user.sync_id;
        let property = tokio::task::spawn_blocking(move || {
            let _cpu = cpu;
            let value = {
                let previous = ranges(&initial[3].value, replica);
                let numbers = Ranges::values(counters.into_iter().map(|counter| counter as u64))?;
                GuidSet::one(replica, bounded(previous.union(&numbers))?)
            };
            drop(initial);
            memory.retain(value.storage_bytes())?;
            Ok::<_, anyhow::Error>(Arc::new(Property {
                value,
                _memory: memory,
            }))
        })
        .await??;
        tx.commit().await?;
        connection.complete = true;
        self.current().values[3] = property;
        if changed {
            app.notify(user.id, seq, "Email");
        }
        Ok(())
    }
}
pub(super) fn gid(user: &User, key: &[u8]) -> Result<i64> {
    ensure!(
        key.len() == 22 && key[..16] == user.sync_id.to_bytes_le(),
        Failure(0x80070057)
    );
    let mut counter = [0u8; 8];
    counter[2..].copy_from_slice(&key[16..]);
    let counter = i64::from_be_bytes(counter);
    ensure!(counter > 0, Failure(0x80070057));
    Ok(counter)
}
