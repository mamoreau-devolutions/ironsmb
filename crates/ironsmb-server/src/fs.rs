//! Mapping between SMB paths and attributes and the local file system.

use std::collections::hash_map::DefaultHasher;
use std::fs::Metadata;
use std::hash::{Hash as _, Hasher as _};
use std::io;
use std::path::{Path, PathBuf};

use ironsmb_pdu::NtStatus;
use ironsmb_pdu::fscc::{
    DirectoryEntry, FileAttributes, FileBasicInformation, FileNetworkOpenInformation, FileStandardInformation, FileTime,
};

/// Allocation unit reported to clients.
pub(crate) const CLUSTER_SIZE: u64 = 4096;

/// Splits an SMB path (`dir\file`) into components, rejecting anything that could leave the share.
pub(crate) fn components(name: &str) -> Result<Vec<&str>, NtStatus> {
    let mut parts = Vec::new();
    for part in name.split(['\\', '/']) {
        if part.is_empty() {
            continue;
        }
        if part == "." || part == ".." {
            return Err(NtStatus::OBJECT_PATH_SYNTAX_BAD);
        }
        if part.contains([':', '\0', '*', '?', '"', '<', '>', '|']) {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        parts.push(part);
    }
    Ok(parts)
}

/// Resolves `name`, relative to the share root, to a local path.
pub(crate) fn resolve(root: &Path, name: &str) -> Result<(PathBuf, String), NtStatus> {
    let parts = components(name)?;
    let mut path = root.to_path_buf();
    for part in &parts {
        path.push(part);
    }
    Ok((path, parts.join("\\")))
}

/// Maps an I/O error to the closest NTSTATUS.
pub(crate) fn status_from_io(error: &io::Error) -> NtStatus {
    match error.kind() {
        io::ErrorKind::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
        io::ErrorKind::PermissionDenied => NtStatus::ACCESS_DENIED,
        io::ErrorKind::AlreadyExists => NtStatus::OBJECT_NAME_COLLISION,
        io::ErrorKind::DirectoryNotEmpty => NtStatus::DIRECTORY_NOT_EMPTY,
        io::ErrorKind::NotADirectory => NtStatus::NOT_A_DIRECTORY,
        io::ErrorKind::IsADirectory => NtStatus::FILE_IS_A_DIRECTORY,
        io::ErrorKind::StorageFull => NtStatus::DISK_FULL,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidFilename => NtStatus::OBJECT_NAME_INVALID,
        io::ErrorKind::ReadOnlyFilesystem => NtStatus::MEDIA_WRITE_PROTECTED,
        _ => NtStatus::UNSUCCESSFUL,
    }
}

/// Attributes and times of a file, in SMB terms.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Attributes {
    pub(crate) creation_time: FileTime,
    pub(crate) last_access_time: FileTime,
    pub(crate) last_write_time: FileTime,
    pub(crate) change_time: FileTime,
    pub(crate) end_of_file: u64,
    pub(crate) allocation_size: u64,
    pub(crate) file_attributes: FileAttributes,
    pub(crate) is_dir: bool,
    pub(crate) file_id: u64,
}

impl Attributes {
    pub(crate) fn from_metadata(metadata: &Metadata, relative: &str) -> Self {
        let modified = metadata
            .modified()
            .map(FileTime::from)
            .unwrap_or_else(|_| FileTime::now());
        let accessed = metadata.accessed().map(FileTime::from).unwrap_or(modified);
        let created = metadata.created().map(FileTime::from).unwrap_or(modified);
        let is_dir = metadata.is_dir();
        let end_of_file = if is_dir { 0 } else { metadata.len() };
        let mut file_attributes = if is_dir {
            FileAttributes::DIRECTORY
        } else {
            FileAttributes::ARCHIVE
        };
        if metadata.permissions().readonly() {
            file_attributes |= FileAttributes::READONLY;
        }
        Self {
            creation_time: created,
            last_access_time: accessed,
            last_write_time: modified,
            change_time: modified,
            end_of_file,
            allocation_size: end_of_file.div_ceil(CLUSTER_SIZE) * CLUSTER_SIZE,
            file_attributes,
            is_dir,
            file_id: file_id(relative),
        }
    }

    pub(crate) fn basic(&self) -> FileBasicInformation {
        FileBasicInformation {
            creation_time: self.creation_time,
            last_access_time: self.last_access_time,
            last_write_time: self.last_write_time,
            change_time: self.change_time,
            file_attributes: self.file_attributes,
        }
    }

    pub(crate) fn standard(&self, delete_pending: bool) -> FileStandardInformation {
        FileStandardInformation {
            allocation_size: self.allocation_size,
            end_of_file: self.end_of_file,
            number_of_links: 1,
            delete_pending,
            directory: self.is_dir,
        }
    }

    pub(crate) fn network_open(&self) -> FileNetworkOpenInformation {
        FileNetworkOpenInformation {
            creation_time: self.creation_time,
            last_access_time: self.last_access_time,
            last_write_time: self.last_write_time,
            change_time: self.change_time,
            allocation_size: self.allocation_size,
            end_of_file: self.end_of_file,
            file_attributes: self.file_attributes,
        }
    }

    pub(crate) fn directory_entry(&self, name: String) -> DirectoryEntry {
        DirectoryEntry {
            file_index: 0,
            creation_time: self.creation_time,
            last_access_time: self.last_access_time,
            last_write_time: self.last_write_time,
            change_time: self.change_time,
            end_of_file: self.end_of_file,
            allocation_size: self.allocation_size,
            file_attributes: self.file_attributes,
            ea_size: 0,
            short_name: String::new(),
            file_id: self.file_id,
            file_name: name,
        }
    }
}

/// A stable identifier for a path of a share (`FileId`/`IndexNumber`).
pub(crate) fn file_id(relative: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    relative.to_lowercase().hash(&mut hasher);
    // Zero means "no identifier" to some clients.
    hasher.finish().max(1)
}

/// Matches `name` against a search pattern, case-insensitively.
///
/// Supports `*`, `?` and the DOS wildcards `<`, `>` and `"` (handled as `*`, `?` and `.`).
pub(crate) fn matches_pattern(pattern: &str, name: &str) -> bool {
    if pattern.is_empty() || pattern == "*" || pattern == "*.*" {
        return true;
    }
    let pattern: Vec<char> = pattern
        .chars()
        .map(|c| match c {
            '<' => '*',
            '>' => '?',
            '"' => '.',
            c => c,
        })
        .flat_map(char::to_lowercase)
        .collect();
    let name: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
    wildcard(&pattern, &name)
}

fn wildcard(pattern: &[char], name: &[char]) -> bool {
    // Iterative matcher with backtracking to the last `*`.
    let (mut p, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, n));
                p += 1;
            }
            Some('?') => {
                p += 1;
                n += 1;
            }
            Some(c) if *c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => match star {
                Some((sp, sn)) => {
                    p = sp + 1;
                    n = sn + 1;
                    star = Some((sp, sn + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal() {
        assert_eq!(components("a\\..\\b"), Err(NtStatus::OBJECT_PATH_SYNTAX_BAD));
        assert_eq!(components("a:stream"), Err(NtStatus::OBJECT_NAME_INVALID));
        assert_eq!(components("\\a\\\\b/c").unwrap(), ["a", "b", "c"]);
        assert!(components("").unwrap().is_empty());
    }

    #[test]
    fn patterns() {
        assert!(matches_pattern("*", "anything"));
        assert!(matches_pattern("*.txt", "Notes.TXT"));
        assert!(!matches_pattern("*.txt", "notes.txt.bak"));
        assert!(matches_pattern("a?c", "abc"));
        assert!(!matches_pattern("a?c", "ac"));
        assert!(matches_pattern("file", "FILE"));
        assert!(matches_pattern("*a*b*", "xxaYYbzz"));
        assert!(matches_pattern("<.txt", "x.txt"));
    }
}
