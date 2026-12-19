//! Oplocks and leases ([MS-SMB2] 3.3.1.11, 3.3.1.12, 3.3.4.6, 3.3.4.7, 3.3.5.22), shared by the connections.
//!
//! A simplified version of the object store rules of [MS-FSA] 2.1.5.18:
//! - an open of a file that another client caches breaks `BATCH` and `EXCLUSIVE` oplocks to level II, and
//!   removes write caching from leases; the open waits until the holders acknowledge (or the break times out);
//! - an open granted while other opens exist gets at most level II, or a lease without write caching;
//! - a write or a truncation breaks the level II oplocks and read caching leases of the other opens, without
//!   waiting.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironsmb_pdu::fscc::OplockLevel;
use ironsmb_pdu::oplock::{
    LeaseBreakNotification, LeaseContext, LeaseFlags, LeaseKey, LeaseState, OplockBreak, OplockBreakResponse,
};
use ironsmb_pdu::{FileId, NtStatus};
use tokio::sync::{Notify, mpsc};
use tracing::debug;

use crate::locks::Owner;

/// A break notification for a connection to send.
#[derive(Debug)]
pub(crate) struct Notice {
    /// Session of the open: the notification is encrypted with its key when `encrypt` is set.
    pub(crate) session_id: u64,
    pub(crate) encrypt: bool,
    pub(crate) body: OplockBreakResponse,
}

/// What a CREATE asks for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Requested {
    None,
    Oplock(OplockLevel),
    Lease(LeaseContext),
}

/// Who asks for an open, to tell which caching conflicts with it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Requester {
    pub(crate) client_guid: [u8; 16],
    pub(crate) lease_key: Option<LeaseKey>,
}

/// The open a grant is for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OpenInfo {
    pub(crate) owner: Owner,
    pub(crate) session_id: u64,
    pub(crate) file_id: FileId,
    pub(crate) client_guid: [u8; 16],
    pub(crate) encrypt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenCaching {
    None,
    Oplock {
        level: OplockLevel,
        breaking_to: Option<(OplockLevel, Instant)>,
    },
    Lease(LeaseKey),
}

#[derive(Debug)]
struct OpenEntry {
    info: OpenInfo,
    caching: OpenCaching,
}

#[derive(Debug)]
struct Lease {
    client_guid: [u8; 16],
    key: LeaseKey,
    state: LeaseState,
    v2: bool,
    epoch: u16,
    breaking_to: Option<(LeaseState, Instant)>,
}

#[derive(Debug, Default)]
struct FileEntry {
    opens: Vec<OpenEntry>,
    leases: Vec<Lease>,
}

/// Oplock and lease grants of every file.
#[derive(Debug, Default)]
pub(crate) struct OplockTable {
    files: Mutex<HashMap<PathBuf, FileEntry>>,
    connections: Mutex<HashMap<u64, mpsc::UnboundedSender<Notice>>>,
    changed: Notify,
}

/// Order of oplock levels.
fn rank(level: OplockLevel) -> u8 {
    match level {
        OplockLevel::BATCH => 3,
        OplockLevel::EXCLUSIVE => 2,
        OplockLevel::II => 1,
        _ => 0,
    }
}

/// Lease states a server grants: R, RH, RW and RWH.
fn valid_lease_state(state: LeaseState) -> LeaseState {
    if state.contains(LeaseState::READ) {
        state & LeaseState::RWH
    } else {
        LeaseState::empty()
    }
}

impl OplockTable {
    fn lock_files(&self) -> MutexGuard<'_, HashMap<PathBuf, FileEntry>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_connections(&self) -> MutexGuard<'_, HashMap<u64, mpsc::UnboundedSender<Notice>>> {
        self.connections.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves when a break is acknowledged or an open goes away. Enable it before checking.
    pub(crate) fn changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }

    pub(crate) fn add_connection(&self, connection: u64) -> mpsc::UnboundedReceiver<Notice> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.lock_connections().insert(connection, tx);
        rx
    }

    /// Forgets a connection and its opens, except the durable opens in `keep`, which keep their grants without a
    /// connection.
    pub(crate) fn remove_connection(&self, connection: u64, keep: &[Owner]) {
        self.lock_connections().remove(&connection);
        let connected = self.connected();
        let mut files = self.lock_files();
        for entry in files.values_mut() {
            entry
                .opens
                .retain(|o| o.info.owner.connection != connection || keep.contains(&o.info.owner));
            settle_disconnected(entry, &connected);
        }
        Self::prune(&mut files);
        drop(files);
        self.changed.notify_waiters();
    }

    fn send(&self, open: &OpenInfo, body: OplockBreakResponse) {
        let notice = Notice {
            session_id: open.session_id,
            encrypt: open.encrypt,
            body,
        };
        if let Some(tx) = self.lock_connections().get(&open.owner.connection) {
            let _ = tx.send(notice);
        }
    }

    /// Removes the leases nobody uses and the files nobody opens.
    fn prune(files: &mut HashMap<PathBuf, FileEntry>) {
        for entry in files.values_mut() {
            let opens = &entry.opens;
            entry.leases.retain(|lease| {
                opens
                    .iter()
                    .any(|o| o.caching == OpenCaching::Lease(lease.key) && o.info.client_guid == lease.client_guid)
            });
        }
        files.retain(|_, entry| !entry.opens.is_empty());
    }

    /// Breaks what conflicts with a new open of `path` by `requester`. Returns when the open has to wait for
    /// acknowledgments, the time the last of these breaks expires. Holders whose connection is gone (durable
    /// opens) lose what the break takes at once.
    pub(crate) fn break_for_open(&self, path: &Path, requester: Requester, timeout: Duration) -> Option<Instant> {
        let now = Instant::now();
        let connected = self.connected();
        let mut notices = Vec::new();
        let wait = {
            let mut files = self.lock_files();
            let entry = files.get_mut(path)?;
            for open in &mut entry.opens {
                if let OpenCaching::Oplock {
                    level,
                    breaking_to: breaking_to @ None,
                } = &mut open.caching
                    && rank(*level) > rank(OplockLevel::II)
                {
                    *breaking_to = Some((OplockLevel::II, now + timeout));
                    notices.push((
                        open.info,
                        OplockBreakResponse::Oplock(OplockBreak {
                            oplock_level: OplockLevel::II,
                            file_id: open.info.file_id,
                        }),
                    ));
                }
            }
            for lease in &mut entry.leases {
                let same = requester.lease_key == Some(lease.key) && requester.client_guid == lease.client_guid;
                if same || lease.breaking_to.is_some() || !lease.state.contains(LeaseState::WRITE) {
                    continue;
                }
                let new_state = lease.state - LeaseState::WRITE;
                lease.breaking_to = Some((new_state, now + timeout));
                if lease.v2 {
                    lease.epoch = lease.epoch.wrapping_add(1);
                }
                let notification = LeaseBreakNotification {
                    new_epoch: if lease.v2 { lease.epoch } else { 0 },
                    ack_required: true,
                    lease_key: lease.key,
                    current_state: lease.state,
                    new_state,
                };
                if let Some(open) = lease_holder(&entry.opens, lease, &connected) {
                    notices.push((open.info, OplockBreakResponse::LeaseNotification(notification)));
                }
            }
            settle_disconnected(entry, &connected);
            pending_deadline(entry)
        };
        for (open, body) in notices {
            debug!(?body, "break for an open");
            self.send(&open, body);
        }
        wait
    }

    fn connected(&self) -> HashSet<u64> {
        self.lock_connections().keys().copied().collect()
    }

    /// Moves an open to another connection of its session, which gets its break notifications.
    pub(crate) fn rehome(&self, path: &Path, old: Owner, connection: u64) {
        let mut files = self.lock_files();
        if let Some(open) = files
            .get_mut(path)
            .and_then(|entry| entry.opens.iter_mut().find(|o| o.info.owner == old))
        {
            open.info.owner.connection = connection;
        }
    }

    /// `true` while the open keeps what a durable handle needs: a batch oplock, or a lease with handle caching
    /// ([MS-SMB2] 3.3.5.9.7).
    pub(crate) fn durable_qualifies(&self, path: &Path, owner: Owner) -> bool {
        let files = self.lock_files();
        let Some(entry) = files.get(path) else {
            return false;
        };
        let Some(open) = entry.opens.iter().find(|o| o.info.owner == owner) else {
            return false;
        };
        match open.caching {
            OpenCaching::Oplock { level, .. } => level == OplockLevel::BATCH,
            OpenCaching::Lease(key) => entry.leases.iter().any(|l| {
                l.key == key && l.client_guid == open.info.client_guid && l.state.contains(LeaseState::HANDLE)
            }),
            OpenCaching::None => false,
        }
    }

    /// Moves a reclaimed durable open to its new connection; returns its oplock level and lease.
    pub(crate) fn reattach(
        &self,
        path: &Path,
        old: Owner,
        info: OpenInfo,
        lease_v2: bool,
    ) -> Option<(OplockLevel, Option<LeaseContext>)> {
        let mut files = self.lock_files();
        let entry = files.get_mut(path)?;
        let open = entry.opens.iter_mut().find(|o| o.info.owner == old)?;
        open.info = info;
        let caching = open.caching;
        match caching {
            OpenCaching::Oplock { level, .. } => Some((level, None)),
            OpenCaching::Lease(key) => {
                let lease = entry
                    .leases
                    .iter()
                    .find(|l| l.key == key && l.client_guid == info.client_guid)?;
                let context = LeaseContext {
                    key,
                    state: lease.state,
                    v2: lease_v2,
                    epoch: if lease_v2 { lease.epoch } else { 0 },
                    ..LeaseContext::default()
                };
                Some((OplockLevel::LEASE, Some(context)))
            }
            OpenCaching::None => Some((OplockLevel::NONE, None)),
        }
    }

    /// Breaks the level II oplocks and the read caching of the other opens of `path`, before `writer` changes
    /// the file. Nothing waits for these breaks.
    pub(crate) fn break_for_write(&self, path: &Path, writer: Owner) {
        let mut notices = Vec::new();
        {
            let mut files = self.lock_files();
            let Some(entry) = files.get_mut(path) else {
                return;
            };
            let writer_lease = entry
                .opens
                .iter()
                .find(|o| o.info.owner == writer)
                .and_then(|o| match o.caching {
                    OpenCaching::Lease(key) => Some((o.info.client_guid, key)),
                    _ => None,
                });
            for open in &mut entry.opens {
                if open.info.owner == writer {
                    continue;
                }
                if let OpenCaching::Oplock {
                    level,
                    breaking_to: None,
                } = open.caching
                    && level == OplockLevel::II
                {
                    open.caching = OpenCaching::Oplock {
                        level: OplockLevel::NONE,
                        breaking_to: None,
                    };
                    notices.push((
                        open.info,
                        OplockBreakResponse::Oplock(OplockBreak {
                            oplock_level: OplockLevel::NONE,
                            file_id: open.info.file_id,
                        }),
                    ));
                }
            }
            let now = Instant::now();
            let mut lease_notices = Vec::new();
            for lease in &mut entry.leases {
                if writer_lease == Some((lease.client_guid, lease.key))
                    || !lease.state.contains(LeaseState::READ)
                    || lease.breaking_to.is_some()
                {
                    continue;
                }
                // A read-only lease breaks without an acknowledgment; RH needs one.
                let ack_required = lease.state != LeaseState::READ;
                if lease.v2 {
                    lease.epoch = lease.epoch.wrapping_add(1);
                }
                let notification = LeaseBreakNotification {
                    new_epoch: if lease.v2 { lease.epoch } else { 0 },
                    ack_required,
                    lease_key: lease.key,
                    current_state: lease.state,
                    new_state: LeaseState::empty(),
                };
                if ack_required {
                    lease.breaking_to = Some((LeaseState::empty(), now + Duration::from_secs(35)));
                } else {
                    lease.state = LeaseState::empty();
                }
                lease_notices.push(((lease.client_guid, lease.key), notification));
            }
            let connected = self.connected();
            settle_disconnected(entry, &connected);
            for ((guid, key), notification) in lease_notices {
                if let Some(open) = entry
                    .opens
                    .iter()
                    .find(|o| o.caching == OpenCaching::Lease(key) && o.info.client_guid == guid)
                {
                    notices.push((open.info, OplockBreakResponse::LeaseNotification(notification)));
                }
            }
        }
        for (open, body) in notices {
            debug!(?body, "break for a write");
            self.send(&open, body);
        }
    }

    /// Ends the breaks of `path` that expired: their holders get what the break offered.
    pub(crate) fn expire(&self, path: &Path, now: Instant) {
        let mut files = self.lock_files();
        let Some(entry) = files.get_mut(path) else {
            return;
        };
        for open in &mut entry.opens {
            if let OpenCaching::Oplock {
                breaking_to: Some((level, deadline)),
                ..
            } = open.caching
                && deadline <= now
            {
                debug!(?level, "oplock break timed out");
                open.caching = OpenCaching::Oplock {
                    level,
                    breaking_to: None,
                };
            }
        }
        for lease in &mut entry.leases {
            if let Some((state, deadline)) = lease.breaking_to
                && deadline <= now
            {
                debug!(?state, "lease break timed out");
                lease.state = state;
                lease.breaking_to = None;
            }
        }
    }

    /// Records a new open of `path` and grants what it can of `requested`; returns the oplock level of the
    /// response and its lease context.
    pub(crate) fn grant(
        &self,
        path: &Path,
        info: OpenInfo,
        requested: Requested,
    ) -> (OplockLevel, Option<LeaseContext>) {
        let mut files = self.lock_files();
        let entry = files.entry(path.to_path_buf()).or_default();
        let others = |key: Option<LeaseKey>| {
            entry.opens.iter().any(|o| match (o.caching, key) {
                (OpenCaching::Lease(other), Some(key)) => other != key || o.info.client_guid != info.client_guid,
                _ => true,
            })
        };
        let (caching, level, context) = match requested {
            Requested::None => (OpenCaching::None, OplockLevel::NONE, None),
            Requested::Oplock(level) => {
                let level = match level {
                    OplockLevel::BATCH | OplockLevel::EXCLUSIVE if !others(None) => level,
                    OplockLevel::BATCH | OplockLevel::EXCLUSIVE | OplockLevel::II => OplockLevel::II,
                    _ => OplockLevel::NONE,
                };
                (
                    OpenCaching::Oplock {
                        level,
                        breaking_to: None,
                    },
                    level,
                    None,
                )
            }
            Requested::Lease(request) => {
                let alone = !others(Some(request.key));
                let wanted = valid_lease_state(request.state);
                let existing = entry
                    .leases
                    .iter_mut()
                    .find(|l| l.key == request.key && l.client_guid == info.client_guid);
                let lease = match existing {
                    Some(lease) => {
                        if alone && lease.breaking_to.is_none() && !wanted.difference(lease.state).is_empty() {
                            lease.state |= wanted;
                            if lease.v2 {
                                lease.epoch = lease.epoch.wrapping_add(1);
                            }
                        }
                        lease
                    }
                    None => {
                        let state = if alone { wanted } else { wanted - LeaseState::WRITE };
                        entry.leases.push(Lease {
                            client_guid: info.client_guid,
                            key: request.key,
                            state: valid_lease_state(state),
                            v2: request.v2,
                            epoch: 1,
                            breaking_to: None,
                        });
                        entry.leases.last_mut().expect("just pushed")
                    }
                };
                let mut flags = LeaseFlags::empty();
                if lease.breaking_to.is_some() {
                    flags |= LeaseFlags::BREAK_IN_PROGRESS;
                }
                let context = LeaseContext {
                    key: lease.key,
                    state: lease.state,
                    flags,
                    v2: request.v2,
                    parent_key: [0; 16],
                    epoch: if request.v2 { lease.epoch } else { 0 },
                };
                (OpenCaching::Lease(request.key), OplockLevel::LEASE, Some(context))
            }
        };
        entry.opens.push(OpenEntry { info, caching });
        (level, context)
    }

    /// Forgets a closed open.
    pub(crate) fn close(&self, path: &Path, owner: Owner) {
        let mut files = self.lock_files();
        if let Some(entry) = files.get_mut(path) {
            entry.opens.retain(|o| o.info.owner != owner);
        }
        Self::prune(&mut files);
        drop(files);
        self.changed.notify_waiters();
    }

    /// Oplock Break Acknowledgment ([MS-SMB2] 3.3.5.22.1).
    pub(crate) fn acknowledge_oplock(
        &self,
        path: &Path,
        owner: Owner,
        level: OplockLevel,
    ) -> Result<OplockLevel, NtStatus> {
        let mut files = self.lock_files();
        let open = files
            .get_mut(path)
            .and_then(|entry| entry.opens.iter_mut().find(|o| o.info.owner == owner))
            .ok_or(NtStatus::INVALID_OPLOCK_PROTOCOL)?;
        let OpenCaching::Oplock {
            breaking_to: Some((offered, _)),
            ..
        } = open.caching
        else {
            return Err(NtStatus::INVALID_OPLOCK_PROTOCOL);
        };
        let result = if rank(level) <= rank(offered) {
            Ok(level)
        } else {
            Err(NtStatus::INVALID_OPLOCK_PROTOCOL)
        };
        open.caching = OpenCaching::Oplock {
            level: result.unwrap_or(OplockLevel::NONE),
            breaking_to: None,
        };
        drop(files);
        self.changed.notify_waiters();
        result
    }

    /// Lease Break Acknowledgment ([MS-SMB2] 3.3.5.22.2).
    pub(crate) fn acknowledge_lease(
        &self,
        client_guid: [u8; 16],
        key: LeaseKey,
        state: LeaseState,
    ) -> Result<LeaseState, NtStatus> {
        let mut files = self.lock_files();
        let lease = files
            .values_mut()
            .flat_map(|entry| entry.leases.iter_mut())
            .find(|l| l.key == key && l.client_guid == client_guid)
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let Some((offered, _)) = lease.breaking_to else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        if !offered.contains(state) {
            return Err(NtStatus::REQUEST_NOT_ACCEPTED);
        }
        lease.state = state;
        lease.breaking_to = None;
        drop(files);
        self.changed.notify_waiters();
        Ok(state)
    }

    #[cfg(test)]
    fn lease_state(&self, path: &Path, key: LeaseKey) -> Option<LeaseState> {
        let files = self.lock_files();
        let entry = files.get(path)?;
        let lease = entry.leases.iter().find(|l| l.key == key)?;
        Some(lease.state)
    }
}

/// An open of `lease` to send its break to: one whose connection is alive.
fn lease_holder<'a>(opens: &'a [OpenEntry], lease: &Lease, connected: &HashSet<u64>) -> Option<&'a OpenEntry> {
    opens.iter().find(|o| {
        o.caching == OpenCaching::Lease(lease.key)
            && o.info.client_guid == lease.client_guid
            && connected.contains(&o.info.owner.connection)
    })
}

/// Ends at once the breaks no connection can acknowledge: the holders get what the break offered.
fn settle_disconnected(entry: &mut FileEntry, connected: &HashSet<u64>) {
    for open in &mut entry.opens {
        if let OpenCaching::Oplock {
            breaking_to: Some((level, _)),
            ..
        } = open.caching
            && !connected.contains(&open.info.owner.connection)
        {
            open.caching = OpenCaching::Oplock {
                level,
                breaking_to: None,
            };
        }
    }
    for lease in &mut entry.leases {
        if let Some((state, _)) = lease.breaking_to
            && lease_holder(&entry.opens, lease, connected).is_none()
        {
            lease.state = state;
            lease.breaking_to = None;
        }
    }
}

/// When the last break of a file in progress expires.
fn pending_deadline(entry: &FileEntry) -> Option<Instant> {
    let opens = entry.opens.iter().filter_map(|o| match o.caching {
        OpenCaching::Oplock {
            breaking_to: Some((_, deadline)),
            ..
        } => Some(deadline),
        _ => None,
    });
    let leases = entry
        .leases
        .iter()
        .filter_map(|l| l.breaking_to.map(|(_, deadline)| deadline));
    opens.chain(leases).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUID_A: [u8; 16] = [0xA; 16];
    const GUID_B: [u8; 16] = [0xB; 16];

    fn info(connection: u64, file: u64, client_guid: [u8; 16]) -> OpenInfo {
        OpenInfo {
            owner: Owner { connection, file },
            session_id: 1,
            file_id: FileId {
                persistent: file,
                volatile: file,
            },
            client_guid,
            encrypt: false,
        }
    }

    fn lease(key: u8, state: LeaseState) -> Requested {
        Requested::Lease(LeaseContext {
            key: [key; 16],
            state,
            ..LeaseContext::default()
        })
    }

    #[test]
    fn oplocks_break_to_level_ii() {
        let table = OplockTable::default();
        let mut notices = table.add_connection(1);
        let path = Path::new("/f");
        let (level, _) = table.grant(path, info(1, 1, GUID_A), Requested::Oplock(OplockLevel::BATCH));
        assert_eq!(level, OplockLevel::BATCH);

        let requester = Requester {
            client_guid: GUID_B,
            lease_key: None,
        };
        let deadline = table.break_for_open(path, requester, Duration::from_secs(1));
        assert!(deadline.is_some(), "waits for the acknowledgment");
        let notice = notices.try_recv().expect("notification");
        assert!(matches!(notice.body, OplockBreakResponse::Oplock(b) if b.oplock_level == OplockLevel::II));

        let owner = Owner { connection: 1, file: 1 };
        assert_eq!(
            table.acknowledge_oplock(path, owner, OplockLevel::BATCH),
            Err(NtStatus::INVALID_OPLOCK_PROTOCOL),
            "more than offered"
        );
        assert!(table.break_for_open(path, requester, Duration::from_secs(1)).is_none());
        let (level, _) = table.grant(path, info(2, 1, GUID_B), Requested::Oplock(OplockLevel::BATCH));
        assert_eq!(level, OplockLevel::II, "another open exists");
    }

    #[test]
    fn leases_lose_write_caching_and_share_keys() {
        let table = OplockTable::default();
        let _notices = table.add_connection(1);
        let path = Path::new("/f");
        let (_, context) = table.grant(path, info(1, 1, GUID_A), lease(1, LeaseState::RWH));
        assert_eq!(context.expect("lease").state, LeaseState::RWH);
        // A second open with the same key shares the lease without breaking it.
        let same = Requester {
            client_guid: GUID_A,
            lease_key: Some([1; 16]),
        };
        assert!(table.break_for_open(path, same, Duration::from_secs(1)).is_none());
        table.grant(path, info(1, 2, GUID_A), lease(1, LeaseState::RWH));

        let other = Requester {
            client_guid: GUID_B,
            lease_key: Some([2; 16]),
        };
        assert!(table.break_for_open(path, other, Duration::from_secs(1)).is_some());
        assert_eq!(
            table.acknowledge_lease(GUID_A, [1; 16], LeaseState::RW),
            Err(NtStatus::REQUEST_NOT_ACCEPTED)
        );
        assert_eq!(
            table.acknowledge_lease(GUID_A, [1; 16], LeaseState::RH),
            Ok(LeaseState::RH)
        );
        let (_, context) = table.grant(path, info(2, 1, GUID_B), lease(2, LeaseState::RWH));
        assert_eq!(context.expect("lease").state, LeaseState::RH);

        table.break_for_write(path, Owner { connection: 2, file: 1 });
        assert_eq!(
            table.lease_state(path, [1; 16]),
            Some(LeaseState::RH),
            "waits for the acknowledgment"
        );
        assert_eq!(
            table.acknowledge_lease(GUID_A, [1; 16], LeaseState::empty()),
            Ok(LeaseState::empty())
        );

        table.close(path, Owner { connection: 1, file: 1 });
        table.close(path, Owner { connection: 1, file: 2 });
        assert_eq!(
            table.lease_state(path, [1; 16]),
            None,
            "the lease goes with its last open"
        );
    }

    #[test]
    fn expired_breaks_downgrade() {
        let table = OplockTable::default();
        let _notices = table.add_connection(1);
        let path = Path::new("/f");
        table.grant(path, info(1, 1, GUID_A), Requested::Oplock(OplockLevel::EXCLUSIVE));
        let requester = Requester {
            client_guid: GUID_B,
            lease_key: None,
        };
        let deadline = table.break_for_open(path, requester, Duration::ZERO).expect("waits");
        table.expire(path, deadline);
        assert!(table.break_for_open(path, requester, Duration::ZERO).is_none());
    }

    #[test]
    fn disconnected_holders_lose_caching_at_once() {
        let table = OplockTable::default();
        let _notices = table.add_connection(1);
        let path = Path::new("/f");
        let batch = info(1, 1, GUID_A);
        let leased = info(1, 2, GUID_A);
        table.grant(path, batch, Requested::Oplock(OplockLevel::BATCH));
        assert!(table.durable_qualifies(path, batch.owner));
        // The connection goes; both opens stay, as durable opens do.
        table.remove_connection(1, &[batch.owner]);
        assert!(table.durable_qualifies(path, batch.owner), "nothing broke yet");
        let requester = Requester {
            client_guid: GUID_B,
            lease_key: None,
        };
        assert!(
            table.break_for_open(path, requester, Duration::from_secs(1)).is_none(),
            "no connection to wait for"
        );
        assert!(!table.durable_qualifies(path, batch.owner), "level II is not enough");
        assert!(!table.durable_qualifies(path, leased.owner), "never granted");
    }
}
