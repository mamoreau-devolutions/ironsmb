//! Oplocks and leases on the client side ([MS-SMB2] 3.2.5.19).
//!
//! Opens that hold an oplock or a lease are registered with their connection. When the server breaks one, the
//! connection updates the open's [`Caching`], tells the subscribers of [`Client::breaks`](crate::Client::breaks)
//! and acknowledges the break when the server asks for it. The client caches neither data nor handles, so it can
//! acknowledge right away.

use std::sync::{Arc, Mutex, PoisonError};

use ironsmb_pdu::FileId;
use ironsmb_pdu::fscc::OplockLevel;
use ironsmb_pdu::oplock::{LeaseKey, LeaseState};

/// What the server lets the client cache for an open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Caching {
    #[default]
    None,
    Oplock(OplockLevel),
    Lease {
        key: LeaseKey,
        state: LeaseState,
        /// Lease version 2 epoch (SMB 3.x).
        epoch: u16,
    },
}

impl Caching {
    /// The lease state, or the equivalent of the oplock level.
    pub fn lease_state(&self) -> LeaseState {
        match *self {
            Self::None => LeaseState::empty(),
            Self::Oplock(level) => match level {
                OplockLevel::II => LeaseState::READ,
                OplockLevel::EXCLUSIVE => LeaseState::RW,
                OplockLevel::BATCH => LeaseState::RWH,
                _ => LeaseState::empty(),
            },
            Self::Lease { state, .. } => state,
        }
    }
}

/// A break the server sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Break {
    Oplock {
        file_id: FileId,
        new_level: OplockLevel,
    },
    Lease {
        key: LeaseKey,
        current: LeaseState,
        new: LeaseState,
    },
}

/// The state of an open that holds an oplock or a lease, shared by the [`File`](crate::File) and the connection.
#[derive(Debug)]
pub(crate) struct OpenRecord {
    pub(crate) file_id: FileId,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) encrypt: bool,
    caching: Mutex<Caching>,
}

impl OpenRecord {
    pub(crate) fn new(file_id: FileId, session_id: u64, tree_id: u32, encrypt: bool, caching: Caching) -> Arc<Self> {
        Arc::new(Self {
            file_id,
            session_id,
            tree_id,
            encrypt,
            caching: Mutex::new(caching),
        })
    }

    pub(crate) fn caching(&self) -> Caching {
        *self.caching.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_caching(&self, caching: Caching) {
        *self.caching.lock().unwrap_or_else(PoisonError::into_inner) = caching;
    }

    pub(crate) fn lease_key(&self) -> Option<LeaseKey> {
        match self.caching() {
            Caching::Lease { key, .. } => Some(key),
            _ => None,
        }
    }
}

/// A new random lease key.
pub(crate) fn new_lease_key() -> LeaseKey {
    let mut key = [0u8; 16];
    // Without a random generator, keys only need to differ between the client's files.
    if getrandom::fill(&mut key).is_err() {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(1);
        key[..8].copy_from_slice(&NEXT.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    }
    key
}
