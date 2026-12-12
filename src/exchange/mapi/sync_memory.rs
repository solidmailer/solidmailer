//! Persistent ICS state has separate, measured global and account admission.
//! Charges move into blocking workers so cancellation cannot release them early.
use crate::core::CoreError;
use anyhow::{Result, ensure};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex, Weak},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

pub(super) struct Budgets {
    global: Arc<Semaphore>,
    owners: Mutex<HashMap<Uuid, Weak<Semaphore>>>,
}
impl Default for Budgets {
    fn default() -> Self {
        Self {
            global: Arc::new(Semaphore::new(
                (crate::limits::memory_limit() / 8).clamp(16 * 1024 * 1024, 128 * 1024 * 1024),
            )),
            owners: Mutex::new(HashMap::new()),
        }
    }
}
#[derive(Clone)]
pub(super) struct Account {
    global: Arc<Semaphore>,
    own: Arc<Semaphore>,
}
pub(super) struct Charge {
    global: OwnedSemaphorePermit,
    own: OwnedSemaphorePermit,
}
impl Budgets {
    pub fn account(&self, owner: Uuid) -> Result<Account> {
        let mut owners = self.owners.lock().map_err(|_| CoreError::RateLimited)?;
        owners.retain(|_, entry| entry.strong_count() > 0);
        let own = owners
            .get(&owner)
            .and_then(Weak::upgrade)
            .unwrap_or_else(|| Arc::new(Semaphore::new(64 * 1024 * 1024)));
        owners.insert(owner, Arc::downgrade(&own));
        Ok(Account {
            global: self.global.clone(),
            own,
        })
    }
}
impl Account {
    #[cfg(test)]
    pub fn available(&self) -> (usize, usize) {
        (
            self.global.available_permits(),
            self.own.available_permits(),
        )
    }
    pub fn reserve(&self, bytes: usize) -> Result<Charge> {
        let bytes = u32::try_from(bytes).map_err(|_| CoreError::Quota)?;
        let own = self
            .own
            .clone()
            .try_acquire_many_owned(bytes)
            .map_err(|_| CoreError::RateLimited)?;
        let global = self
            .global
            .clone()
            .try_acquire_many_owned(bytes)
            .map_err(|_| CoreError::RateLimited)?;
        Ok(Charge { global, own })
    }
}
impl Charge {
    pub fn retain(&mut self, bytes: usize) -> Result<()> {
        ensure!(bytes <= self.global.num_permits(), CoreError::Quota);
        drop(self.global.split(self.global.num_permits() - bytes));
        drop(self.own.split(self.own.num_permits() - bytes));
        Ok(())
    }
    pub fn split(&mut self, bytes: usize) -> Result<Self> {
        ensure!(
            bytes <= self.global.num_permits() && bytes <= self.own.num_permits(),
            CoreError::Quota
        );
        Ok(Self {
            global: self.global.split(bytes).expect("checked global charge"),
            own: self.own.split(bytes).expect("checked account charge"),
        })
    }
}
