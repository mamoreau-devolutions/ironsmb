//! Tree connects (shares) and path-based operations.

use std::sync::Arc;

use ironsmb_connector::normalize_share_path;
use ironsmb_pdu::fscc::{
    AccessMask, CreateDisposition, CreateOptions, FileAttributes, FileFsFullSizeInformation, FileRenameInformation,
    FsInformationClass, ImpersonationLevel, InfoType, OplockLevel, ShareAccess,
};
use ironsmb_pdu::oplock::{LeaseContext, LeaseKey, LeaseState};
use ironsmb_pdu::{
    Command, CompletionFilter, CreateContext, CreateRequest, CreateResponse, HeaderFlags, RequestBody, ResponseBody,
    ShareCapabilities, ShareFlags, ShareType, TreeConnectResponse, find_create_context,
};

use crate::client::Session;
use crate::file::{DirectoryChanges, DirectoryEntry, File, Metadata};
use crate::oplock::{Caching, OpenRecord, new_lease_key};
use crate::{Error, Result};

/// How to open a file or directory, in the style of [`std::fs::OpenOptions`].
#[derive(Debug, Clone)]
pub struct OpenOptions {
    pub access: AccessMask,
    pub share: ShareAccess,
    pub disposition: CreateDisposition,
    pub options: CreateOptions,
    pub attributes: FileAttributes,
    /// Oplock to ask for ([`OpenOptions::oplock`]).
    pub oplock: OplockLevel,
    /// Lease to ask for ([`OpenOptions::lease`]), which takes precedence over `oplock` when the server supports
    /// leases.
    pub lease: Option<(LeaseKey, LeaseState)>,
}

impl Default for OpenOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl OpenOptions {
    /// Opens an existing file for nothing but attributes; add access with the builder methods.
    pub fn new() -> Self {
        Self {
            access: AccessMask::FILE_READ_ATTRIBUTES | AccessMask::SYNCHRONIZE,
            share: ShareAccess::READ | ShareAccess::WRITE | ShareAccess::DELETE,
            disposition: CreateDisposition::OPEN,
            options: CreateOptions::empty(),
            attributes: FileAttributes::empty(),
            oplock: OplockLevel::NONE,
            lease: None,
        }
    }

    /// Asks for an oplock: `BATCH`, `EXCLUSIVE` or `II`. The server may grant less; see [`File::caching`].
    pub fn oplock(mut self, level: OplockLevel) -> Self {
        self.oplock = level;
        self
    }

    /// Asks for a lease with a new random key, which every open made with these options shares. Leases need
    /// SMB 2.1 or later and a server that supports them; otherwise the `oplock` is asked for instead.
    pub fn lease(self, state: LeaseState) -> Self {
        self.lease_with_key(new_lease_key(), state)
    }

    /// Asks for a lease with the given key: opens of a file with the same key share one lease.
    pub fn lease_with_key(mut self, key: LeaseKey, state: LeaseState) -> Self {
        self.lease = Some((key, state));
        self
    }

    /// Read access (data, attributes and extended attributes).
    pub fn read(mut self, read: bool) -> Self {
        let rights = AccessMask::FILE_READ_DATA | AccessMask::FILE_READ_EA | AccessMask::READ_CONTROL;
        self.access.set(rights, read);
        self
    }

    /// Write access (data, append, attributes and extended attributes).
    pub fn write(mut self, write: bool) -> Self {
        let rights = AccessMask::FILE_WRITE_DATA
            | AccessMask::FILE_APPEND_DATA
            | AccessMask::FILE_WRITE_ATTRIBUTES
            | AccessMask::FILE_WRITE_EA;
        self.access.set(rights, write);
        self
    }

    /// Delete access (needed to rename or delete).
    pub fn delete(mut self, delete: bool) -> Self {
        self.access.set(AccessMask::DELETE, delete);
        self
    }

    /// Creates the file when it does not exist.
    pub fn create(mut self, create: bool) -> Self {
        if create {
            self.disposition = match self.disposition {
                CreateDisposition::OVERWRITE | CreateDisposition::OVERWRITE_IF => CreateDisposition::OVERWRITE_IF,
                CreateDisposition::CREATE => CreateDisposition::CREATE,
                _ => CreateDisposition::OPEN_IF,
            };
        }
        self
    }

    /// Fails when the file exists.
    pub fn create_new(mut self, create_new: bool) -> Self {
        if create_new {
            self.disposition = CreateDisposition::CREATE;
        }
        self
    }

    /// Truncates the file when it exists.
    pub fn truncate(mut self, truncate: bool) -> Self {
        if truncate {
            self.disposition = match self.disposition {
                CreateDisposition::OPEN_IF | CreateDisposition::OVERWRITE_IF => CreateDisposition::OVERWRITE_IF,
                _ => CreateDisposition::OVERWRITE,
            };
        }
        self
    }

    /// Opens (or creates) a directory instead of a file.
    pub fn directory(mut self, directory: bool) -> Self {
        self.options.set(CreateOptions::DIRECTORY_FILE, directory);
        self.options.set(CreateOptions::NON_DIRECTORY_FILE, !directory);
        self
    }

    /// Deletes the file or directory when the last handle closes.
    pub fn delete_on_close(mut self, delete: bool) -> Self {
        self.options.set(CreateOptions::DELETE_ON_CLOSE, delete);
        if delete {
            self.access |= AccessMask::DELETE;
        }
        self
    }

    pub fn share(mut self, share: ShareAccess) -> Self {
        self.share = share;
        self
    }
}

#[derive(Debug)]
struct TreeInner {
    tree_id: u32,
    encrypt: bool,
    response: TreeConnectResponse,
    path: String,
}

/// A connected share.
#[derive(Debug, Clone)]
pub struct Tree {
    session: Session,
    inner: Arc<TreeInner>,
}

impl Tree {
    pub(crate) fn new(
        session: Session,
        tree_id: u32,
        encrypt: bool,
        response: TreeConnectResponse,
        path: String,
    ) -> Self {
        Self {
            session,
            inner: Arc::new(TreeInner {
                tree_id,
                encrypt,
                response,
                path,
            }),
        }
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn tree_id(&self) -> u32 {
        self.inner.tree_id
    }

    /// `\\server\share`.
    pub fn path(&self) -> &str {
        &self.inner.path
    }

    pub fn share_type(&self) -> ShareType {
        self.inner.response.share_type
    }

    pub fn share_flags(&self) -> ShareFlags {
        self.inner.response.share_flags
    }

    pub fn share_capabilities(&self) -> ShareCapabilities {
        self.inner.response.capabilities
    }

    pub fn maximal_access(&self) -> AccessMask {
        self.inner.response.maximal_access
    }

    /// `true` for a DFS share: paths are sent as `server\\share\\path` with `SMB2_FLAGS_DFS_OPERATIONS`
    /// ([MS-SMB2] 3.2.4.3), and the server answers `STATUS_PATH_NOT_COVERED` for paths under a DFS link
    /// (see [`DfsResolver`](crate::DfsResolver)).
    pub fn is_dfs(&self) -> bool {
        self.inner.response.capabilities.contains(ShareCapabilities::DFS)
    }

    /// `true` when messages on this share are encrypted (by the share or the session).
    pub fn is_encrypted(&self) -> bool {
        self.inner.encrypt || self.session.is_encrypted()
    }

    pub(crate) async fn send(&self, body: RequestBody, payload_size: usize) -> Result<crate::connection::Response> {
        self.session
            .send(body, self.inner.tree_id, self.inner.encrypt, payload_size)
            .await
    }

    /// Opens a file or directory (`path` is relative to the share; `/` and `\` are accepted).
    pub async fn open(&self, path: &str, options: &OpenOptions) -> Result<File> {
        let name = normalize_share_path(path).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let info = self.session.client().connection_info();
        let (requested_oplock_level, contexts) = match options.lease {
            Some((key, state)) if info.supports_leasing() => {
                let lease = LeaseContext {
                    key,
                    state,
                    v2: info.dialect.is_smb3(),
                    ..LeaseContext::default()
                };
                let context = CreateContext::new(CreateContext::REQUEST_LEASE, lease.encode());
                (OplockLevel::LEASE, vec![context])
            }
            _ => (options.oplock, Vec::new()),
        };
        let request = CreateRequest {
            requested_oplock_level,
            impersonation_level: ImpersonationLevel::IMPERSONATION,
            desired_access: options.access,
            file_attributes: options.attributes,
            share_access: options.share,
            create_disposition: options.disposition,
            create_options: options.options,
            name: if self.is_dfs() {
                let prefix = self.inner.path.trim_start_matches('\\');
                if name.is_empty() {
                    prefix.to_owned()
                } else {
                    format!("{prefix}\\{name}")
                }
            } else {
                name
            },
            contexts,
        };
        let flags = if self.is_dfs() {
            HeaderFlags::DFS_OPERATIONS
        } else {
            HeaderFlags::empty()
        };
        let response = self
            .session
            .send_with_flags(
                RequestBody::Create(request),
                self.inner.tree_id,
                self.inner.encrypt,
                0,
                flags,
            )
            .await?
            .check(Command::Create)?;
        let ResponseBody::Create(body) = response.body else {
            return Err(Error::protocol("unexpected CREATE response"));
        };
        let caching = granted_caching(&body);
        let mut file = File::new(self.clone(), body);
        if caching != Caching::None {
            let record = OpenRecord::new(
                file.file_id(),
                self.session.session_id(),
                self.inner.tree_id,
                self.inner.encrypt,
                caching,
            );
            self.session.client().connection().register_open(&record);
            file.set_record(record);
        }
        Ok(file)
    }

    /// Watches a directory for changes (see [`File::change_notify`]).
    pub async fn watch(&self, path: &str, filter: CompletionFilter, recursive: bool) -> Result<Watcher> {
        let directory = self.open(path, &OpenOptions::new().read(true).directory(true)).await?;
        Ok(Watcher {
            directory,
            filter,
            recursive,
        })
    }

    /// Creates a directory.
    pub async fn create_directory(&self, path: &str) -> Result<()> {
        let options = OpenOptions::new().directory(true).create_new(true);
        self.open(path, &options).await?.close().await
    }

    /// Creates a directory and its missing parents.
    pub async fn create_directory_all(&self, path: &str) -> Result<()> {
        let path = normalize_share_path(path).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let mut current = String::new();
        for part in path.split('\\') {
            if !current.is_empty() {
                current.push('\\');
            }
            current.push_str(part);
            let options = OpenOptions::new().directory(true).create(true);
            self.open(&current, &options).await?.close().await?;
        }
        Ok(())
    }

    /// Deletes a file.
    pub async fn remove_file(&self, path: &str) -> Result<()> {
        let options = OpenOptions::new().directory(false).delete_on_close(true);
        self.open(path, &options).await?.close().await
    }

    /// Deletes an empty directory.
    pub async fn remove_directory(&self, path: &str) -> Result<()> {
        let options = OpenOptions::new().directory(true).delete_on_close(true);
        self.open(path, &options).await?.close().await
    }

    /// Renames or moves a file or directory within the share.
    pub async fn rename(&self, from: &str, to: &str, replace_if_exists: bool) -> Result<()> {
        let target = normalize_share_path(to).map_err(|e| Error::InvalidInput(e.to_string()))?;
        let file = self.open(from, &OpenOptions::new().delete(true)).await?;
        let mut buffer = ironsmb_core::WriteBuf::new();
        FileRenameInformation {
            replace_if_exists,
            root_directory: 0,
            file_name: target,
        }
        .encode(&mut buffer)?;
        let result = file
            .set_info(
                InfoType::FILE,
                ironsmb_pdu::fscc::FileInformationClass::RENAME.0,
                buffer.into_inner(),
            )
            .await;
        let closed = file.close().await;
        result.and(closed)
    }

    /// Attributes, times and size of a file or directory.
    pub async fn metadata(&self, path: &str) -> Result<Metadata> {
        let file = self.open(path, &OpenOptions::new()).await?;
        let metadata = file.open_metadata().clone();
        file.close().await?;
        Ok(metadata)
    }

    /// `true` when the path exists.
    pub async fn exists(&self, path: &str) -> Result<bool> {
        match self.metadata(path).await {
            Ok(_) => Ok(true),
            Err(e) if e.is_not_found() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Lists a directory (without `.` and `..`). An empty path lists the share root.
    pub async fn list_directory(&self, path: &str) -> Result<Vec<DirectoryEntry>> {
        let options = OpenOptions::new().read(true).directory(true);
        let dir = self.open(path, &options).await?;
        let result = dir.list("*").await;
        let closed = dir.close().await;
        let entries = result?;
        closed?;
        Ok(entries.into_iter().filter(|e| !e.is_dot_entry()).collect())
    }

    /// Reads a whole file.
    pub async fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let file = self.open(path, &OpenOptions::new().read(true).directory(false)).await?;
        let result = file.read_to_end().await;
        let closed = file.close().await;
        let data = result?;
        closed?;
        Ok(data)
    }

    /// Creates or replaces a file with `data`.
    pub async fn write_file(&self, path: &str, data: &[u8]) -> Result<()> {
        let options = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .directory(false);
        let file = self.open(path, &options).await?;
        let result = file.write_all_at(0, data).await;
        let closed = file.close().await;
        result.and(closed)
    }

    /// Size and free space of the volume behind the share.
    pub async fn volume_size(&self) -> Result<FileFsFullSizeInformation> {
        let root = self.open("", &OpenOptions::new().directory(true)).await?;
        let result = root
            .query_info(InfoType::FILESYSTEM, FsInformationClass::FULL_SIZE.0, 32)
            .await;
        let closed = root.close().await;
        let buffer = result?;
        closed?;
        Ok(FileFsFullSizeInformation::decode(&mut ironsmb_core::ReadCursor::new(
            &buffer,
        ))?)
    }

    /// Disconnects from the share.
    pub async fn disconnect(self) -> Result<()> {
        self.send(RequestBody::TreeDisconnect, 0)
            .await?
            .check(Command::TreeDisconnect)?;
        Ok(())
    }
}

/// A directory being watched for changes ([`Tree::watch`]).
#[derive(Debug)]
pub struct Watcher {
    directory: File,
    filter: CompletionFilter,
    recursive: bool,
}

impl Watcher {
    /// Waits for the next changes.
    pub async fn next(&self) -> Result<DirectoryChanges> {
        self.directory.change_notify(self.filter, self.recursive).await
    }

    /// The open directory.
    pub fn directory(&self) -> &File {
        &self.directory
    }

    /// Stops watching.
    pub async fn close(self) -> Result<()> {
        self.directory.close().await
    }
}

/// The oplock or lease a CREATE response grants.
fn granted_caching(response: &CreateResponse) -> Caching {
    match response.oplock_level {
        OplockLevel::NONE => Caching::None,
        OplockLevel::LEASE => find_create_context(&response.contexts, CreateContext::REQUEST_LEASE)
            .and_then(|context| LeaseContext::decode(&context.data).ok())
            .map(|lease| Caching::Lease {
                key: lease.key,
                state: lease.state,
                epoch: lease.epoch,
            })
            .unwrap_or_default(),
        level => Caching::Oplock(level),
    }
}
