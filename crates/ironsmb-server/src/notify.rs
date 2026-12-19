//! Change notifications ([MS-SMB2] 3.3.5.19): changes made through the server, by any connection, are
//! broadcast to the connections, which report them to the directory handles that watch them.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use ironsmb_pdu::CompletionFilter;
use ironsmb_pdu::fscc::{FileAction, FileNotifyInformation};
use tokio::sync::broadcast;

/// Changes a watch buffers before it reports an overflow (`STATUS_NOTIFY_ENUM_DIR`).
const MAX_BUFFERED: usize = 512;
/// Changes the broadcast keeps for slow connections.
const HUB_CAPACITY: usize = 4096;

/// One change to the file system: entries that belong together (the two names of a rename) and what kind of
/// change it is.
#[derive(Debug)]
pub(crate) struct Change {
    pub(crate) entries: Vec<(PathBuf, FileAction)>,
    pub(crate) filter: CompletionFilter,
}

/// Sends changes to every connection.
#[derive(Debug, Clone)]
pub(crate) struct ChangeHub(broadcast::Sender<Arc<Change>>);

impl Default for ChangeHub {
    fn default() -> Self {
        Self(broadcast::channel(HUB_CAPACITY).0)
    }
}

impl ChangeHub {
    pub(crate) fn subscribe(&self) -> broadcast::Receiver<Arc<Change>> {
        self.0.subscribe()
    }

    pub(crate) fn send(&self, filter: CompletionFilter, entries: Vec<(PathBuf, FileAction)>) {
        // No receiver means no connection: nobody watches.
        let _ = self.0.send(Arc::new(Change { entries, filter }));
    }

    pub(crate) fn one(&self, path: &Path, action: FileAction, filter: CompletionFilter) {
        self.send(filter, vec![(path.to_path_buf(), action)]);
    }
}

/// The watch of a directory handle, created by its first CHANGE_NOTIFY.
#[derive(Debug)]
pub(crate) struct Watch {
    directory: PathBuf,
    pub(crate) recursive: bool,
    pub(crate) filter: CompletionFilter,
    pub(crate) buffered: Vec<FileNotifyInformation>,
    pub(crate) overflow: bool,
}

/// Lowercase components, to compare paths as Windows does.
fn folded(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_string_lossy().to_lowercase()),
            Component::Prefix(prefix) => Some(prefix.as_os_str().to_string_lossy().to_lowercase()),
            _ => None,
        })
        .collect()
}

impl Watch {
    pub(crate) fn new(directory: PathBuf, recursive: bool, filter: CompletionFilter) -> Self {
        Self {
            directory,
            recursive,
            filter,
            buffered: Vec::new(),
            overflow: false,
        }
    }

    /// Name of `path` relative to the watched directory, when the watch covers it.
    fn relative_name(&self, path: &Path) -> Option<String> {
        let directory = folded(&self.directory);
        let target = folded(path);
        if target.len() <= directory.len() || target[..directory.len()] != directory[..] {
            return None;
        }
        let depth = target.len() - directory.len();
        if depth > 1 && !self.recursive {
            return None;
        }
        let names: Vec<String> = path
            .components()
            .rev()
            .take(depth)
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect();
        Some(names.into_iter().rev().collect::<Vec<_>>().join("\\"))
    }

    /// Buffers what the watch covers of `change`; returns `true` when something was buffered.
    pub(crate) fn record(&mut self, change: &Change) -> bool {
        if !change.filter.intersects(self.filter) {
            return false;
        }
        let mut recorded = false;
        for (path, action) in &change.entries {
            let Some(file_name) = self.relative_name(path) else {
                continue;
            };
            let entry = FileNotifyInformation {
                action: *action,
                file_name,
            };
            recorded = true;
            // Repeated modifications of a file (one per WRITE) are reported once.
            if entry.action == FileAction::MODIFIED && self.buffered.last() == Some(&entry) {
                continue;
            }
            if self.buffered.len() >= MAX_BUFFERED {
                self.overflow = true;
                self.buffered.clear();
            }
            if !self.overflow {
                self.buffered.push(entry);
            }
        }
        recorded
    }

    /// `true` when there is something to report.
    pub(crate) fn has_news(&self) -> bool {
        self.overflow || !self.buffered.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(path: &str, action: FileAction) -> Change {
        Change {
            entries: vec![(PathBuf::from(path), action)],
            filter: CompletionFilter::FILE_NAME,
        }
    }

    #[test]
    fn covers_children_and_with_recursion_descendants() {
        let mut shallow = Watch::new(PathBuf::from("/srv/Data"), false, CompletionFilter::FILE_NAME);
        assert!(shallow.record(&change("/srv/data/A.txt", FileAction::ADDED)));
        assert!(!shallow.record(&change("/srv/data/sub/b.txt", FileAction::ADDED)));
        assert!(!shallow.record(&change("/srv/data", FileAction::MODIFIED)));
        assert!(!shallow.record(&change("/srv/other/c.txt", FileAction::ADDED)));
        assert_eq!(shallow.buffered[0].file_name, "A.txt");

        let mut deep = Watch::new(PathBuf::from("/srv/data"), true, CompletionFilter::FILE_NAME);
        assert!(deep.record(&change("/srv/data/sub/b.txt", FileAction::ADDED)));
        assert_eq!(deep.buffered[0].file_name, "sub\\b.txt");

        let mut sizes = Watch::new(PathBuf::from("/srv/data"), false, CompletionFilter::SIZE);
        assert!(
            !sizes.record(&change("/srv/data/a.txt", FileAction::ADDED)),
            "filtered out"
        );
    }

    #[test]
    fn coalesces_and_overflows() {
        let mut watch = Watch::new(PathBuf::from("/d"), false, CompletionFilter::FILE_NAME);
        for _ in 0..3 {
            watch.record(&change("/d/f", FileAction::MODIFIED));
        }
        assert_eq!(watch.buffered.len(), 1);
        for i in 0..=MAX_BUFFERED {
            watch.record(&change(&format!("/d/{i}"), FileAction::ADDED));
        }
        assert!(watch.overflow);
        assert!(watch.buffered.is_empty());
    }
}
