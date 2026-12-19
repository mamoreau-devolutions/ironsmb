//! Durable opens ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12, 3.3.6.2): opens that outlive their
//! connection for a while, so that the client can reclaim them on a new one.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironsmb_pdu::oplock::LeaseKey;

use crate::connection::Open;
use crate::locks::Owner;

/// A new `FileId`, unique in the process so that a durable open keeps an identifier no other open has.
pub(crate) fn next_file_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What makes an open durable, and what a reconnection must match.
#[derive(Debug, Clone)]
pub(crate) struct DurableInfo {
    /// Version 2: the `CreateGuid` of the CREATE.
    pub(crate) create_guid: Option<[u8; 16]>,
    pub(crate) timeout: Duration,
    /// The user the open belongs to.
    pub(crate) user: String,
    pub(crate) share: String,
    pub(crate) client_guid: [u8; 16],
    pub(crate) lease_key: Option<LeaseKey>,
}

/// A durable open whose connection is gone.
pub(crate) struct Parked {
    pub(crate) open: Open,
    pub(crate) info: DurableInfo,
    /// The open's identity in the lock and oplock tables until it is reclaimed.
    pub(crate) owner: Owner,
    deadline: Instant,
}

/// Disconnected durable opens, by `FileId.Persistent`.
#[derive(Default)]
pub(crate) struct DurableTable {
    parked: Mutex<HashMap<u64, Parked>>,
}

impl DurableTable {
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, Parked>> {
        self.parked.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn park(&self, open: Open, info: DurableInfo, owner: Owner) {
        let deadline = Instant::now() + info.timeout;
        self.lock().insert(
            open.persistent,
            Parked {
                open,
                info,
                owner,
                deadline,
            },
        );
    }

    /// Takes the parked open with this persistent id when `accept` lets it go; an error leaves it parked.
    pub(crate) fn take<E>(
        &self,
        persistent: u64,
        accept: impl FnOnce(&Parked) -> Result<(), E>,
    ) -> Option<Result<Parked, E>> {
        let mut parked = self.lock();
        let entry = parked.get(&persistent)?;
        Some(match accept(entry) {
            Ok(()) => Ok(parked.remove(&persistent).expect("present")),
            Err(error) => Err(error),
        })
    }

    /// Removes the opens that match.
    pub(crate) fn take_where(&self, mut matches: impl FnMut(&Parked) -> bool) -> Vec<Parked> {
        let mut parked = self.lock();
        let ids: Vec<u64> = parked.iter().filter(|(_, p)| matches(p)).map(|(id, _)| *id).collect();
        ids.into_iter().filter_map(|id| parked.remove(&id)).collect()
    }

    /// Removes the opens whose timeout passed.
    pub(crate) fn expired(&self, now: Instant) -> Vec<Parked> {
        let mut parked = self.lock();
        let ids: Vec<u64> = parked
            .iter()
            .filter(|(_, p)| p.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter().filter_map(|id| parked.remove(&id)).collect()
    }
}
