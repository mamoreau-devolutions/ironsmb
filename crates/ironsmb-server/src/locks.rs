//! Byte-range locks shared by every connection of a server ([MS-SMB2] 3.3.5.14).
//!
//! The semantics follow Windows `LockFileEx`: an exclusive lock cannot overlap any locked range, a shared lock
//! can overlap shared locks only, whichever open holds them. Reads conflict with exclusive locks of other
//! opens; writes conflict with every lock but the writer's own exclusive locks.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use tokio::sync::Notify;

/// The open that holds a lock: connection and `FileId.Volatile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Owner {
    pub(crate) connection: u64,
    pub(crate) file: u64,
}

#[derive(Debug, Clone, Copy)]
struct Lock {
    owner: Owner,
    offset: u64,
    length: u64,
    exclusive: bool,
}

/// `true` when the ranges share a byte; a zero-length range overlaps nothing.
fn overlaps(a_offset: u64, a_length: u64, b_offset: u64, b_length: u64) -> bool {
    if a_length == 0 || b_length == 0 {
        return false;
    }
    let a_end = u128::from(a_offset) + u128::from(a_length);
    let b_end = u128::from(b_offset) + u128::from(b_length);
    u128::from(a_offset) < b_end && u128::from(b_offset) < a_end
}

/// One range of a LOCK request.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Range {
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) exclusive: bool,
}

#[derive(Debug, Default)]
pub(crate) struct LockTable {
    files: Mutex<HashMap<PathBuf, Vec<Lock>>>,
    /// Signaled when locks are released, so that blocked LOCK requests try again.
    released: Notify,
}

impl LockTable {
    fn files(&self) -> std::sync::MutexGuard<'_, HashMap<PathBuf, Vec<Lock>>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Future that completes after the next release (create it before checking, to miss none).
    pub(crate) fn released(&self) -> tokio::sync::futures::Notified<'_> {
        self.released.notified()
    }

    /// Takes every range or none of them.
    pub(crate) fn try_lock(&self, path: &Path, owner: Owner, ranges: &[Range]) -> bool {
        let mut files = self.files();
        let locks = files.entry(path.to_path_buf()).or_default();
        let held = locks.len();
        for range in ranges {
            let conflict = locks.iter().any(|lock| {
                (range.exclusive || lock.exclusive) && overlaps(lock.offset, lock.length, range.offset, range.length)
            });
            if conflict {
                locks.truncate(held);
                if locks.is_empty() {
                    files.remove(path);
                }
                return false;
            }
            locks.push(Lock {
                owner,
                offset: range.offset,
                length: range.length,
                exclusive: range.exclusive,
            });
        }
        true
    }

    /// Releases the lock of `owner` on exactly this range.
    pub(crate) fn unlock(&self, path: &Path, owner: Owner, offset: u64, length: u64) -> bool {
        let mut files = self.files();
        let Some(locks) = files.get_mut(path) else {
            return false;
        };
        let Some(index) = locks
            .iter()
            .position(|l| l.owner == owner && l.offset == offset && l.length == length)
        else {
            return false;
        };
        locks.remove(index);
        if locks.is_empty() {
            files.remove(path);
        }
        drop(files);
        self.released.notify_waiters();
        true
    }

    /// Moves the locks of an open to another connection of its session.
    pub(crate) fn rehome(&self, old: Owner, new: Owner) {
        for locks in self.files().values_mut() {
            for lock in locks.iter_mut().filter(|l| l.owner == old) {
                lock.owner = new;
            }
        }
    }

    /// Releases the locks of a closed open, or of every open of a connection when `file` is `None`.
    pub(crate) fn release(&self, connection: u64, file: Option<u64>) {
        let mut released = false;
        self.files().retain(|_, locks| {
            let before = locks.len();
            locks.retain(|l| l.owner.connection != connection || file.is_some_and(|f| l.owner.file != f));
            released |= locks.len() != before;
            !locks.is_empty()
        });
        if released {
            self.released.notify_waiters();
        }
    }

    /// `true` when the locks of other opens forbid this read or write.
    pub(crate) fn conflicts(&self, path: &Path, owner: Owner, offset: u64, length: u64, write: bool) -> bool {
        let files = self.files();
        let Some(locks) = files.get(path) else {
            return false;
        };
        locks.iter().any(|lock| {
            let allowed = if write {
                lock.owner == owner && lock.exclusive
            } else {
                lock.owner == owner || !lock.exclusive
            };
            !allowed && overlaps(lock.offset, lock.length, offset, length)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Owner = Owner { connection: 1, file: 1 };
    const B: Owner = Owner { connection: 2, file: 7 };

    fn range(offset: u64, length: u64, exclusive: bool) -> Range {
        Range {
            offset,
            length,
            exclusive,
        }
    }

    #[test]
    fn exclusive_and_shared() {
        let table = LockTable::default();
        let path = Path::new("f");
        assert!(table.try_lock(path, A, &[range(0, 100, true)]));
        assert!(!table.try_lock(path, B, &[range(50, 10, false)]));
        assert!(
            !table.try_lock(path, A, &[range(99, 1, true)]),
            "same open, overlapping exclusive"
        );
        assert!(table.try_lock(path, B, &[range(100, 10, false)]));
        assert!(table.try_lock(path, A, &[range(105, 10, false)]), "shared over shared");
        assert!(
            table.try_lock(path, B, &[range(0, 0, true)]),
            "zero length overlaps nothing"
        );

        assert!(table.conflicts(path, B, 10, 1, false));
        assert!(!table.conflicts(path, A, 10, 1, false));
        assert!(!table.conflicts(path, A, 10, 1, true));
        assert!(table.conflicts(path, A, 100, 1, true), "shared locks forbid writes");
        assert!(!table.conflicts(path, B, 100, 1, false));

        assert!(!table.unlock(path, B, 0, 100));
        assert!(table.unlock(path, A, 0, 100));
        assert!(table.try_lock(path, B, &[range(50, 10, false)]));
    }

    #[test]
    fn all_or_nothing_and_release() {
        let table = LockTable::default();
        let path = Path::new("f");
        assert!(table.try_lock(path, A, &[range(10, 10, true)]));
        assert!(!table.try_lock(path, B, &[range(0, 5, true), range(15, 1, true)]));
        assert!(
            table.try_lock(path, A, &[range(0, 5, true)]),
            "the first range was rolled back"
        );
        table.release(1, Some(1));
        assert!(table.try_lock(path, B, &[range(0, 100, true)]));
        table.release(2, None);
        assert!(!table.conflicts(path, A, 0, 100, true));
        assert!(table.files().is_empty());
    }

    #[test]
    fn overlap_at_the_end_of_the_file_range() {
        assert!(overlaps(u64::MAX - 1, 10, u64::MAX - 1, 1));
        assert!(!overlaps(0, 10, 10, 10));
    }
}
