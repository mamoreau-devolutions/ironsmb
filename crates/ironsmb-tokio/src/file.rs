//! Open files and directories.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use ironsmb_core::ReadCursor;
pub use ironsmb_pdu::fscc::DirectoryEntry;
use ironsmb_pdu::fscc::{
    FileAttributes, FileInformationClass, FileNetworkOpenInformation, FileNotifyInformation, FileTime, InfoType,
};
use ironsmb_pdu::{
    ChangeNotifyFlags, ChangeNotifyRequest, CloseFlags, CloseRequest, Command, CompletionFilter, CreateResponse,
    FileId, FlushRequest, IoctlFlags, IoctlRequest, LockElement, LockFlags, LockRequest, NtStatus, QueryDirectoryFlags,
    QueryDirectoryRequest, QueryInfoRequest, ReadRequest, RequestBody, ResponseBody, SetInfoRequest, WriteFlags,
    WriteRequest,
};
use tokio::task::JoinSet;

use crate::oplock::{Caching, OpenRecord};
use crate::tree::{DurableHandle, Tree};
use crate::{Error, Result};

/// Concurrent requests used by [`File::read_to_end`] and [`File::write_all_at`].
const PIPELINE_DEPTH: usize = 4;
/// Output buffer of QUERY_DIRECTORY requests.
const DIRECTORY_BUFFER: u32 = 65536;
/// Output buffer of CHANGE_NOTIFY requests.
const NOTIFY_BUFFER: u32 = 65536;

/// Changes reported by one CHANGE_NOTIFY ([`File::change_notify`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DirectoryChanges {
    pub changes: Vec<FileNotifyInformation>,
    /// More changes happened than the server could report (`STATUS_NOTIFY_ENUM_DIR`): list the directory
    /// again to find out what changed.
    pub overflow: bool,
}

/// Attributes, times and size of a file or directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub creation_time: FileTime,
    pub last_access_time: FileTime,
    pub last_write_time: FileTime,
    pub change_time: FileTime,
    pub allocation_size: u64,
    pub end_of_file: u64,
    pub attributes: FileAttributes,
}

impl Metadata {
    pub fn is_dir(&self) -> bool {
        self.attributes.contains(FileAttributes::DIRECTORY)
    }

    pub fn is_file(&self) -> bool {
        !self.is_dir()
    }

    /// Size in bytes.
    pub fn len(&self) -> u64 {
        self.end_of_file
    }

    pub fn is_empty(&self) -> bool {
        self.end_of_file == 0
    }

    pub fn modified(&self) -> Option<SystemTime> {
        self.last_write_time.to_system_time()
    }

    pub fn created(&self) -> Option<SystemTime> {
        self.creation_time.to_system_time()
    }

    pub fn accessed(&self) -> Option<SystemTime> {
        self.last_access_time.to_system_time()
    }
}

impl From<&CreateResponse> for Metadata {
    fn from(r: &CreateResponse) -> Self {
        Self {
            creation_time: r.creation_time,
            last_access_time: r.last_access_time,
            last_write_time: r.last_write_time,
            change_time: r.change_time,
            allocation_size: r.allocation_size,
            end_of_file: r.end_of_file,
            attributes: r.file_attributes,
        }
    }
}

impl From<FileNetworkOpenInformation> for Metadata {
    fn from(i: FileNetworkOpenInformation) -> Self {
        Self {
            creation_time: i.creation_time,
            last_access_time: i.last_access_time,
            last_write_time: i.last_write_time,
            change_time: i.change_time,
            allocation_size: i.allocation_size,
            end_of_file: i.end_of_file,
            attributes: i.file_attributes,
        }
    }
}

/// A handle that can be copied into concurrent tasks.
#[derive(Debug, Clone)]
struct Handle {
    tree: Tree,
    file_id: FileId,
    /// Oplock or lease state, for opens that hold one.
    record: Option<Arc<OpenRecord>>,
}

impl Handle {
    async fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>> {
        let len = len.min(self.tree.session().client().limits().max_read);
        let request = ReadRequest {
            length: len,
            offset,
            file_id: self.file_id,
            ..ReadRequest::default()
        };
        let response = self.tree.send(RequestBody::Read(request), len as usize).await?;
        match response.body {
            ResponseBody::Read(body) => Ok(body.data),
            ResponseBody::Error(_) if response.header.status == NtStatus::END_OF_FILE => Ok(Vec::new()),
            _ => Err(Error::Status {
                command: Command::Read,
                status: response.header.status,
            }),
        }
    }

    async fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        let max = self.tree.session().client().limits().max_write as usize;
        let data = &data[..data.len().min(max)];
        let request = WriteRequest {
            offset,
            file_id: self.file_id,
            remaining_bytes: 0,
            flags: WriteFlags::empty(),
            data: data.to_vec(),
        };
        let response = self
            .tree
            .send(RequestBody::Write(request), data.len())
            .await?
            .check(Command::Write)?;
        match response.body {
            ResponseBody::Write(body) => Ok(body.count as usize),
            _ => Err(Error::protocol("unexpected WRITE response")),
        }
    }

    async fn close(&self) -> Result<()> {
        let request = CloseRequest {
            flags: CloseFlags::empty(),
            file_id: self.file_id,
        };
        let response = self.tree.send(RequestBody::Close(request), 0).await;
        if self.record.is_some() {
            self.tree.session().client().connection().unregister_open(self.file_id);
        }
        response?.check(Command::Close)?;
        Ok(())
    }
}

/// An open file, directory or named pipe.
///
/// Close it with [`File::close`]; a file dropped while open is closed by a background task.
#[derive(Debug)]
pub struct File {
    handle: Handle,
    metadata: Metadata,
    closed: Arc<AtomicBool>,
    durable: Option<DurableHandle>,
}

impl File {
    pub(crate) fn new(tree: Tree, response: CreateResponse) -> Self {
        Self {
            metadata: Metadata::from(&response),
            handle: Handle {
                tree,
                file_id: response.file_id,
                record: None,
            },
            closed: Arc::new(AtomicBool::new(false)),
            durable: None,
        }
    }

    pub fn file_id(&self) -> FileId {
        self.handle.file_id
    }

    pub(crate) fn set_durable(&mut self, durable: DurableHandle) {
        self.durable = Some(durable);
    }

    /// What [`Tree::reconnect`](crate::Tree::reconnect) needs to reopen the file after its connection broke,
    /// when the server made the handle durable.
    pub fn durable_handle(&self) -> Option<DurableHandle> {
        let durable = self.durable.clone()?;
        Some(durable.with_caching(self.caching()))
    }

    pub(crate) fn set_record(&mut self, record: Arc<OpenRecord>) {
        self.handle.record = Some(record);
    }

    /// The oplock or lease the open holds now: what it was granted, lowered by the breaks since.
    pub fn caching(&self) -> Caching {
        self.handle.record.as_ref().map(|r| r.caching()).unwrap_or_default()
    }

    pub fn tree(&self) -> &Tree {
        &self.handle.tree
    }

    /// Metadata returned when the file was opened.
    pub fn open_metadata(&self) -> &Metadata {
        &self.metadata
    }

    /// Reads up to `len` bytes at `offset` in one request (at most the negotiated read size). Returns an empty
    /// vector at the end of the file.
    pub async fn read_at(&self, offset: u64, len: u32) -> Result<Vec<u8>> {
        self.handle.read_at(offset, len).await
    }

    /// Reads the file from `offset` to its end, with several requests in flight.
    pub async fn read_to_end_from(&self, mut offset: u64) -> Result<Vec<u8>> {
        let chunk = u64::from(self.handle.tree.session().client().limits().max_read);
        let size = self.metadata().await?.end_of_file;
        let mut out = Vec::with_capacity(usize::try_from(size.saturating_sub(offset)).unwrap_or(0));

        // Known size: read chunks concurrently, in order.
        while offset < size {
            let mut tasks = JoinSet::new();
            let mut starts = Vec::new();
            for i in 0..PIPELINE_DEPTH as u64 {
                let start = offset + i * chunk;
                if start >= size {
                    break;
                }
                let handle = self.handle.clone();
                let len = (size - start).min(chunk) as u32;
                starts.push(start);
                tasks.spawn(async move { (start, handle.read_at(start, len).await) });
            }
            let mut results = Vec::with_capacity(starts.len());
            while let Some(joined) = tasks.join_next().await {
                let (start, data) = joined.map_err(|e| Error::protocol(format!("read task failed: {e}")))?;
                results.push((start, data?));
            }
            results.sort_by_key(|(start, _)| *start);
            for (start, data) in results {
                if start != offset {
                    // A previous chunk was short (the file shrank): stop the parallel phase.
                    break;
                }
                offset += data.len() as u64;
                let short = (data.len() as u64) < chunk.min(size - start);
                out.extend_from_slice(&data);
                if short {
                    return Ok(out);
                }
            }
        }
        // The file may have grown since the size was queried.
        loop {
            let data = self.handle.read_at(offset, chunk as u32).await?;
            if data.is_empty() {
                return Ok(out);
            }
            offset += data.len() as u64;
            out.extend_from_slice(&data);
        }
    }

    /// Reads the whole file.
    pub async fn read_to_end(&self) -> Result<Vec<u8>> {
        self.read_to_end_from(0).await
    }

    /// Writes up to the negotiated write size at `offset` in one request; returns the bytes written.
    pub async fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        self.handle.write_at(offset, data).await
    }

    /// Writes all of `data` at `offset`, with several requests in flight.
    pub async fn write_all_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let chunk = self.handle.tree.session().client().limits().max_write as usize;
        let data: Arc<[u8]> = Arc::from(data);
        let mut tasks = JoinSet::new();
        let mut position = 0usize;
        loop {
            while tasks.len() < PIPELINE_DEPTH && position < data.len() {
                let start = position;
                let end = (start + chunk).min(data.len());
                position = end;
                let handle = self.handle.clone();
                let data = Arc::clone(&data);
                tasks.spawn(async move {
                    let mut done = start;
                    while done < end {
                        let n = handle.write_at(offset + done as u64, &data[done..end]).await?;
                        if n == 0 {
                            return Err(Error::protocol("the server wrote zero bytes"));
                        }
                        done += n;
                    }
                    Ok::<_, Error>(())
                });
            }
            match tasks.join_next().await {
                Some(joined) => joined.map_err(|e| Error::protocol(format!("write task failed: {e}")))??,
                None => return Ok(()),
            }
        }
    }

    /// Flushes cached data to stable storage on the server.
    pub async fn flush(&self) -> Result<()> {
        let request = FlushRequest {
            file_id: self.handle.file_id,
        };
        self.handle
            .tree
            .send(RequestBody::Flush(request), 0)
            .await?
            .check(Command::Flush)?;
        Ok(())
    }

    /// Locks a byte range, waiting until no other open holds a conflicting lock ([MS-SMB2] 3.2.4.19).
    ///
    /// An exclusive lock keeps other opens from reading and writing the range; a shared lock lets every open
    /// read it and none write it. Dropping the future (or a request timeout) cancels the wait on the server.
    pub async fn lock(&self, offset: u64, length: u64, exclusive: bool) -> Result<()> {
        let flags = if exclusive {
            LockFlags::EXCLUSIVE_LOCK
        } else {
            LockFlags::SHARED_LOCK
        };
        self.lock_ranges(&[LockElement { offset, length, flags }]).await
    }

    /// Locks a byte range if no other open holds a conflicting lock; returns `false` if one does.
    pub async fn try_lock(&self, offset: u64, length: u64, exclusive: bool) -> Result<bool> {
        let mut flags = LockFlags::FAIL_IMMEDIATELY;
        flags |= if exclusive {
            LockFlags::EXCLUSIVE_LOCK
        } else {
            LockFlags::SHARED_LOCK
        };
        match self.lock_ranges(&[LockElement { offset, length, flags }]).await {
            Ok(()) => Ok(true),
            Err(Error::Status {
                status: NtStatus::LOCK_NOT_GRANTED | NtStatus::FILE_LOCK_CONFLICT,
                ..
            }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Releases a range locked by this handle; `offset` and `length` must match the lock exactly.
    pub async fn unlock(&self, offset: u64, length: u64) -> Result<()> {
        self.lock_ranges(&[LockElement {
            offset,
            length,
            flags: LockFlags::UNLOCK,
        }])
        .await
    }

    /// Sends one LOCK request with these elements: all unlocks, or locks that all have
    /// `FAIL_IMMEDIATELY` when there is more than one (the server takes all of them or none).
    pub async fn lock_ranges(&self, locks: &[LockElement]) -> Result<()> {
        let request = LockRequest {
            lock_sequence: 0,
            file_id: self.handle.file_id,
            locks: locks.to_vec(),
        };
        self.handle
            .tree
            .send(RequestBody::Lock(request), 0)
            .await?
            .check(Command::Lock)?;
        Ok(())
    }

    /// Sends a QUERY_INFO request and returns the output buffer.
    pub async fn query_info(&self, info_type: InfoType, class: u8, output_buffer_length: u32) -> Result<Vec<u8>> {
        let request = QueryInfoRequest {
            info_type,
            file_info_class: class,
            output_buffer_length,
            input: Vec::new(),
            additional_information: 0,
            flags: 0,
            file_id: self.handle.file_id,
        };
        let response = self
            .handle
            .tree
            .send(RequestBody::QueryInfo(request), output_buffer_length as usize)
            .await?;
        match response.body {
            ResponseBody::QueryInfo(body) => Ok(body.buffer),
            _ => Err(Error::Status {
                command: Command::QueryInfo,
                status: response.header.status,
            }),
        }
    }

    /// Sends a SET_INFO request.
    pub async fn set_info(&self, info_type: InfoType, class: u8, buffer: Vec<u8>) -> Result<()> {
        let size = buffer.len();
        let request = SetInfoRequest {
            info_type,
            file_info_class: class,
            additional_information: 0,
            file_id: self.handle.file_id,
            buffer,
        };
        self.handle
            .tree
            .send(RequestBody::SetInfo(request), size)
            .await?
            .check(Command::SetInfo)?;
        Ok(())
    }

    /// Current attributes, times and size.
    pub async fn metadata(&self) -> Result<Metadata> {
        let buffer = self
            .query_info(InfoType::FILE, FileInformationClass::NETWORK_OPEN.0, 56)
            .await?;
        Ok(FileNetworkOpenInformation::decode(&mut ReadCursor::new(&buffer))?.into())
    }

    /// Truncates or extends the file.
    pub async fn set_len(&self, len: u64) -> Result<()> {
        self.set_info(
            InfoType::FILE,
            FileInformationClass::END_OF_FILE.0,
            len.to_le_bytes().to_vec(),
        )
        .await
    }

    /// Marks the file for deletion when the last handle closes (needs delete access).
    pub async fn set_delete_on_close(&self, delete: bool) -> Result<()> {
        self.set_info(
            InfoType::FILE,
            FileInformationClass::DISPOSITION.0,
            vec![u8::from(delete)],
        )
        .await
    }

    /// Sends an FSCTL and returns its output.
    pub async fn fsctl(&self, ctl_code: u32, input: Vec<u8>, max_output: u32) -> Result<Vec<u8>> {
        let size = input.len().max(max_output as usize);
        let request = IoctlRequest {
            ctl_code,
            file_id: self.handle.file_id,
            input,
            max_input_response: 0,
            max_output_response: max_output,
            flags: IoctlFlags::IS_FSCTL,
        };
        let response = self.handle.tree.send(RequestBody::Ioctl(request), size).await?;
        match response.body {
            ResponseBody::Ioctl(body) => Ok(body.output),
            _ => Err(Error::Status {
                command: Command::Ioctl,
                status: response.header.status,
            }),
        }
    }

    /// Waits for changes in this directory (and its subdirectories with `watch_tree`) that match `filter`
    /// ([MS-SMB2] 3.2.4.21). The server keeps collecting changes between calls on the same handle, so calling
    /// it again right away misses nothing. Dropping the future cancels the request.
    pub async fn change_notify(&self, filter: CompletionFilter, watch_tree: bool) -> Result<DirectoryChanges> {
        let output = NOTIFY_BUFFER.min(self.handle.tree.session().client().limits().max_transact);
        let request = ChangeNotifyRequest {
            flags: if watch_tree {
                ChangeNotifyFlags::WATCH_TREE
            } else {
                ChangeNotifyFlags::empty()
            },
            output_buffer_length: output,
            file_id: self.handle.file_id,
            completion_filter: filter,
        };
        let response = self
            .handle
            .tree
            .send(RequestBody::ChangeNotify(request), output as usize)
            .await?;
        match (response.header.status, response.body) {
            (NtStatus::NOTIFY_ENUM_DIR, _) => Ok(DirectoryChanges {
                changes: Vec::new(),
                overflow: true,
            }),
            (NtStatus::SUCCESS, ResponseBody::ChangeNotify(body)) => Ok(DirectoryChanges {
                changes: FileNotifyInformation::decode_list(&body.buffer)?,
                overflow: false,
            }),
            (status, _) => Err(Error::Status {
                command: Command::ChangeNotify,
                status,
            }),
        }
    }

    /// Writes `input` to a named pipe and reads the reply (FSCTL_PIPE_TRANSCEIVE).
    pub async fn transceive(&self, input: Vec<u8>, max_output: u32) -> Result<Vec<u8>> {
        self.fsctl(ironsmb_pdu::fscc::fsctl::PIPE_TRANSCEIVE, input, max_output)
            .await
    }

    /// Lists the entries of an open directory that match `pattern` (such as `*`), `.` and `..` included.
    pub async fn list(&self, pattern: &str) -> Result<Vec<DirectoryEntry>> {
        let class = FileInformationClass::ID_BOTH_DIRECTORY;
        let output = DIRECTORY_BUFFER.min(self.handle.tree.session().client().limits().max_transact);
        let mut entries = Vec::new();
        let mut flags = QueryDirectoryFlags::RESTART_SCANS;
        loop {
            let request = QueryDirectoryRequest {
                file_information_class: class,
                flags,
                file_index: 0,
                file_id: self.handle.file_id,
                output_buffer_length: output,
                pattern: pattern.to_owned(),
            };
            let response = self
                .handle
                .tree
                .send(RequestBody::QueryDirectory(request), output as usize)
                .await?;
            match response.body {
                ResponseBody::QueryDirectory(body) => {
                    if body.buffer.is_empty() {
                        return Ok(entries);
                    }
                    entries.extend(DirectoryEntry::decode_list(class, &body.buffer)?);
                }
                ResponseBody::Error(_)
                    if matches!(response.header.status, NtStatus::NO_MORE_FILES | NtStatus::NO_SUCH_FILE) =>
                {
                    return Ok(entries);
                }
                _ => {
                    return Err(Error::Status {
                        command: Command::QueryDirectory,
                        status: response.header.status,
                    });
                }
            }
            flags = QueryDirectoryFlags::empty();
        }
    }

    /// Closes the handle.
    pub async fn close(self) -> Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        self.handle.close().await
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let handle = self.handle.clone();
            runtime.spawn(async move {
                if let Err(e) = handle.close().await {
                    tracing::debug!(error = %e, "background close failed");
                }
            });
        }
    }
}
