//! One client connection: transport framing, signing and encryption, sessions, and command dispatch.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use ironsmb_crypto::{Cipher, PreauthHash, SessionKeys, SigningAlgorithm, transform_session_id};
use ironsmb_pdu::fscc::{AccessMask, DirectoryEntry};
use ironsmb_pdu::{
    Capabilities, Command, Dialect, ErrorResponse, FLAGS_OFFSET, FileId, FrameKind, Header, HeaderFlags, Message,
    NtStatus, RequestBody, ResponseBody, SecurityMode, chain_compound, split_compound, transport_frame,
    transport_frame_len,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio::net::tcp::OwnedReadHalf;
use tokio::sync::mpsc;
use tracing::{debug, trace, warn};

use crate::auth::Acceptor;
use crate::config::{ServerConfig, Share};
use crate::locks::{LockTable, Range};
use crate::pipe::SrvsvcPipe;

/// Credits the server lets a client hold.
const MAX_CREDITS: u32 = 512;

/// Ends the connection.
#[derive(Debug)]
pub(crate) struct Disconnect(pub(crate) &'static str);

/// Why a command failed.
pub(crate) enum Fail {
    Status(NtStatus),
    Disconnect(&'static str),
}

impl From<NtStatus> for Fail {
    fn from(status: NtStatus) -> Self {
        Self::Status(status)
    }
}

pub(crate) type HandlerResult = Result<Reply, Fail>;

/// The response to one request.
pub(crate) struct Reply {
    pub(crate) status: NtStatus,
    pub(crate) body: ResponseBody,
    /// `SessionId` of the response, when it differs from the request's (new session).
    pub(crate) session_id: Option<u64>,
    /// `TreeId` of the response, when it differs from the request's (new tree connect).
    pub(crate) tree_id: Option<u32>,
    /// Forces signing of the response (final SESSION_SETUP response).
    pub(crate) force_sign: bool,
    /// File created by the request, for related compound requests.
    pub(crate) file_id: Option<FileId>,
    /// Makes the reply an interim response with this `AsyncId`; the final response comes later.
    pub(crate) async_id: Option<u64>,
}

impl Reply {
    pub(crate) fn ok(body: ResponseBody) -> Self {
        Self::with_status(NtStatus::SUCCESS, body)
    }

    pub(crate) fn with_status(status: NtStatus, body: ResponseBody) -> Self {
        Self {
            status,
            body,
            session_id: None,
            tree_id: None,
            force_sign: false,
            file_id: None,
            async_id: None,
        }
    }
}

/// A LOCK request waiting for its range ([MS-SMB2] 3.3.4.2).
pub(crate) struct PendingLock {
    pub(crate) async_id: u64,
    pub(crate) message_id: u64,
    pub(crate) session_id: u64,
    pub(crate) tree_id: u32,
    pub(crate) file_id: FileId,
    pub(crate) path: PathBuf,
    pub(crate) range: Range,
    pub(crate) encrypted: bool,
    pub(crate) signed: bool,
    pub(crate) credit_charge: u16,
}

/// Result of NEGOTIATE.
pub(crate) struct Negotiated {
    pub(crate) dialect: Dialect,
    pub(crate) cipher: Option<Cipher>,
    pub(crate) signing: SigningAlgorithm,
    pub(crate) client_capabilities: Capabilities,
    pub(crate) client_guid: [u8; 16],
    pub(crate) client_security_mode: SecurityMode,
    pub(crate) client_dialects: Vec<Dialect>,
    pub(crate) server_capabilities: Capabilities,
    pub(crate) server_security_mode: SecurityMode,
    pub(crate) max_io: u32,
}

pub(crate) struct Session {
    /// Present while authentication is in progress.
    pub(crate) acceptor: Option<Acceptor>,
    pub(crate) preauth: PreauthHash,
    pub(crate) keys: Option<SessionKeys>,
    pub(crate) signing_required: bool,
    pub(crate) encrypt_data: bool,
    pub(crate) user: String,
    pub(crate) trees: HashMap<u32, TreeConnect>,
    pub(crate) next_tree_id: u32,
    pub(crate) opens: HashMap<u64, Open>,
    /// When the session expires (see [`ServerConfig::session_lifetime`]).
    pub(crate) expires_at: Option<Instant>,
}

impl Session {
    pub(crate) fn is_valid(&self) -> bool {
        self.acceptor.is_none() && self.keys.is_some()
    }

    /// `true` while a reauthentication is in progress: the session keeps its keys.
    pub(crate) fn is_reauthenticating(&self) -> bool {
        self.acceptor.is_some() && self.keys.is_some()
    }

    pub(crate) fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|t| Instant::now() >= t)
    }
}

pub(crate) struct TreeConnect {
    /// `None` for `IPC$`.
    pub(crate) share: Option<Share>,
    pub(crate) encrypt: bool,
}

pub(crate) struct Open {
    pub(crate) tree_id: u32,
    pub(crate) path: PathBuf,
    /// Path relative to the share root, `\`-separated, empty for the root.
    pub(crate) relative: String,
    pub(crate) file: Option<File>,
    pub(crate) is_dir: bool,
    pub(crate) access: AccessMask,
    pub(crate) delete_on_close: bool,
    pub(crate) search: Option<Search>,
    /// Named pipe state, for opens on `IPC$`.
    pub(crate) pipe: Option<SrvsvcPipe>,
}

/// State of a directory enumeration.
pub(crate) struct Search {
    pub(crate) pattern: String,
    pub(crate) entries: Vec<DirectoryEntry>,
    pub(crate) position: usize,
}

/// Values a related compound request inherits from the previous one.
#[derive(Default)]
struct CompoundState {
    session_id: u64,
    tree_id: u32,
    file_id: Option<FileId>,
    /// Status of a failed CREATE, which fails the related requests that follow.
    failed: Option<NtStatus>,
}

struct Outgoing {
    bytes: Vec<u8>,
    /// Session whose key signs the response.
    sign: Option<u64>,
}

pub(crate) struct Connection {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) negotiated: Option<Negotiated>,
    /// Connection preauthentication hash (3.1.1).
    pub(crate) preauth: PreauthHash,
    pub(crate) sessions: HashMap<u64, Session>,
    next_session_id: u64,
    pub(crate) next_file_id: u64,
    credits: u32,
    /// Sessions logged off by the current frame, removed once its responses are sealed.
    pub(crate) logged_off: Vec<u64>,
    /// Identifies the connection in the lock table.
    pub(crate) id: u64,
    pub(crate) locks: Arc<LockTable>,
    pub(crate) pending_locks: Vec<PendingLock>,
    next_async_id: u64,
    /// The frame being handled holds more than one request.
    pub(crate) in_compound: bool,
}

pub(crate) async fn serve(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    locks: Arc<LockTable>,
    id: u64,
) -> io::Result<()> {
    let mut connection = Connection::new(config, Arc::clone(&locks), id);
    let result = run(stream, &mut connection, &locks).await;
    locks.release(id, None);
    result
}

async fn run(stream: TcpStream, connection: &mut Connection, locks: &LockTable) -> io::Result<()> {
    let (mut reader, mut writer) = stream.into_split();
    // Reading in its own task keeps `select!` from dropping a half-read frame.
    let (tx, mut frames) = mpsc::channel(4);
    let reader_task = tokio::spawn(async move {
        loop {
            let frame = read_frame(&mut reader).await;
            let end = !matches!(frame, Ok(Some(_)));
            if tx.send(frame).await.is_err() || end {
                return;
            }
        }
    });
    let _abort = AbortOnDrop(reader_task);

    loop {
        let released = locks.released();
        tokio::pin!(released);
        released.as_mut().enable();

        let mut responses = Vec::new();
        match connection.retry_pending_locks() {
            Ok(frames) => responses.extend(frames),
            Err(Disconnect(reason)) => {
                debug!(reason, "closing connection");
                return Ok(());
            }
        }
        for response in responses {
            write_response(&mut writer, &response).await?;
        }

        tokio::select! {
            frame = frames.recv() => {
                let Some(frame) = frame.transpose()?.flatten() else {
                    return Ok(());
                };
                match connection.handle_frame(&frame) {
                    Ok(Some(response)) => write_response(&mut writer, &response).await?,
                    Ok(None) => {}
                    Err(Disconnect(reason)) => {
                        debug!(reason, "closing connection");
                        return Ok(());
                    }
                }
            }
            () = &mut released, if !connection.pending_locks.is_empty() => {}
        }
    }
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn write_response(writer: &mut tokio::net::tcp::OwnedWriteHalf, response: &[u8]) -> io::Result<()> {
    let framed = transport_frame(response).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    writer.write_all(&framed).await
}

async fn read_frame(stream: &mut OwnedReadHalf) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 4];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = transport_frame_len(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut frame = vec![0u8; len];
    stream.read_exact(&mut frame).await?;
    Ok(Some(frame))
}

impl Connection {
    fn new(config: Arc<ServerConfig>, locks: Arc<LockTable>, id: u64) -> Self {
        Self {
            id,
            locks,
            pending_locks: Vec::new(),
            next_async_id: 1,
            in_compound: false,
            config,
            negotiated: None,
            preauth: PreauthHash::default(),
            sessions: HashMap::new(),
            next_session_id: 0x0000_0400_0000_0001,
            next_file_id: 1,
            credits: 1,
            logged_off: Vec::new(),
        }
    }

    pub(crate) fn negotiated(&self) -> Result<&Negotiated, Fail> {
        self.negotiated
            .as_ref()
            .ok_or(Fail::Disconnect("request before NEGOTIATE"))
    }

    pub(crate) fn allocate_async_id(&mut self) -> u64 {
        let id = self.next_async_id;
        self.next_async_id += 1;
        id
    }

    /// Grants the pending locks whose range is now free (and cancels those whose open is gone); returns the
    /// response frames.
    fn retry_pending_locks(&mut self) -> Result<Vec<Vec<u8>>, Disconnect> {
        let mut frames = Vec::new();
        let mut index = 0;
        while index < self.pending_locks.len() {
            let pending = &self.pending_locks[index];
            let open_exists = self
                .sessions
                .get(&pending.session_id)
                .and_then(|s| s.opens.get(&pending.file_id.volatile))
                .is_some();
            let status = if !open_exists {
                NtStatus::CANCELLED
            } else if self.locks.try_lock(
                &pending.path,
                crate::locks::Owner {
                    connection: self.id,
                    file: pending.file_id.volatile,
                },
                &[pending.range],
            ) {
                NtStatus::SUCCESS
            } else {
                index += 1;
                continue;
            };
            let pending = self.pending_locks.remove(index);
            debug!(async_id = pending.async_id, %status, "pending lock completed");
            if let Some(frame) = self.complete_async(&pending, status)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    /// The final response of an asynchronous LOCK ([MS-SMB2] 3.3.4.2).
    fn complete_async(&self, pending: &PendingLock, status: NtStatus) -> Result<Option<Vec<u8>>, Disconnect> {
        let Some(session) = self.sessions.get(&pending.session_id) else {
            return Ok(None);
        };
        let header = Header {
            credit_charge: pending.credit_charge,
            status,
            command: Command::Lock as u16,
            credits: 0,
            flags: HeaderFlags::ASYNC_COMMAND,
            next_command: 0,
            message_id: pending.message_id,
            async_id: pending.async_id,
            tree_id: pending.tree_id,
            session_id: pending.session_id,
            signature: [0; 16],
        };
        let body = if status == NtStatus::SUCCESS {
            ResponseBody::Lock
        } else {
            ResponseBody::Error(ErrorResponse::default())
        };
        let bytes = Message::response(header, body)
            .encode()
            .map_err(|_| Disconnect("failed to encode a response"))?;
        let sign = (!pending.encrypted && session.is_valid() && (pending.signed || session.signing_required))
            .then_some(pending.session_id);
        let encrypted_session = pending.encrypted.then_some(pending.session_id);
        self.seal(vec![Outgoing { bytes, sign }], encrypted_session).map(Some)
    }

    /// SMB2 CANCEL ([MS-SMB2] 3.3.5.16): completes the matching pending request with `STATUS_CANCELLED`.
    fn cancel(&mut self, header: &Header, raw: &[u8]) -> Result<Option<Vec<u8>>, Disconnect> {
        if header.flags.contains(HeaderFlags::SIGNED)
            && let Some(keys) = self.sessions.get(&header.session_id).and_then(|s| s.keys.as_ref())
            && !keys.signer.verify(raw)
        {
            warn!(session_id = header.session_id, "bad signature on CANCEL");
            return Ok(None);
        }
        let position = self.pending_locks.iter().position(|p| {
            p.session_id == header.session_id
                && if header.is_async() {
                    p.async_id == header.async_id
                } else {
                    p.message_id == header.message_id
                }
        });
        let Some(position) = position else {
            debug!(
                message_id = header.message_id,
                async_id = header.async_id,
                "nothing to cancel"
            );
            return Ok(None);
        };
        let pending = self.pending_locks.remove(position);
        debug!(async_id = pending.async_id, "lock cancelled");
        self.complete_async(&pending, NtStatus::CANCELLED)
    }

    pub(crate) fn allocate_session_id(&mut self) -> u64 {
        let id = self.next_session_id;
        self.next_session_id += 1;
        id
    }

    /// Handles one transport frame; returns the response frame payload, if any.
    fn handle_frame(&mut self, frame: &[u8]) -> Result<Option<Vec<u8>>, Disconnect> {
        let kind = FrameKind::detect(frame).map_err(|_| Disconnect("unrecognized frame"))?;
        let (plain, encrypted_session): (Cow<'_, [u8]>, Option<u64>) = match kind {
            FrameKind::Smb2 => (Cow::Borrowed(frame), None),
            FrameKind::Transform => {
                let session_id = transform_session_id(frame).ok_or(Disconnect("short transform header"))?;
                let key = self
                    .sessions
                    .get(&session_id)
                    .and_then(|s| s.keys.as_ref())
                    .and_then(|k| k.client_to_server.as_ref())
                    .ok_or(Disconnect("encrypted message for an unknown session"))?;
                let plain = key.decrypt(frame).map_err(|_| Disconnect("decryption failed"))?;
                (Cow::Owned(plain), Some(session_id))
            }
            FrameKind::Compressed => return Err(Disconnect("compression is not supported")),
            FrameKind::Smb1 => return Err(Disconnect("SMB1 is not supported")),
        };

        let messages = split_compound(&plain).map_err(|_| Disconnect("malformed compound"))?;
        // CANCEL is answered (if at all) by the response of the request it cancels.
        if let [message] = messages.as_slice()
            && let Ok(header) = Header::decode(&mut ironsmb_core::ReadCursor::new(message))
            && header.command() == Some(Command::Cancel)
        {
            return self.cancel(&header, message);
        }
        self.in_compound = messages.len() > 1;
        let mut state = CompoundState::default();
        let mut outgoing = Vec::with_capacity(messages.len());
        for message in messages {
            if let Some(response) = self.handle_message(message, encrypted_session.is_some(), &mut state)? {
                outgoing.push(response);
            }
        }

        let result = if outgoing.is_empty() {
            None
        } else {
            Some(self.seal(outgoing, encrypted_session)?)
        };
        for session_id in std::mem::take(&mut self.logged_off) {
            self.sessions.remove(&session_id);
        }
        Ok(result)
    }

    /// Chains, signs and encrypts the responses of a frame.
    fn seal(&self, outgoing: Vec<Outgoing>, encrypted_session: Option<u64>) -> Result<Vec<u8>, Disconnect> {
        let signers: Vec<Option<u64>> = outgoing.iter().map(|o| o.sign).collect();
        let mut messages: Vec<Vec<u8>> = outgoing.into_iter().map(|o| o.bytes).collect();
        chain_compound(&mut messages);

        if let Some(session_id) = encrypted_session {
            let key = self
                .sessions
                .get(&session_id)
                .and_then(|s| s.keys.as_ref())
                .and_then(|k| k.server_to_client.as_ref())
                .ok_or(Disconnect("no encryption key"))?;
            let chain = messages.concat();
            return key
                .encrypt(session_id, &chain)
                .map_err(|_| Disconnect("encryption failed"));
        }

        for (message, sign) in messages.iter_mut().zip(signers) {
            let Some(session_id) = sign else { continue };
            let Some(keys) = self.sessions.get(&session_id).and_then(|s| s.keys.as_ref()) else {
                continue;
            };
            let flags = u32::from_le_bytes([
                message[FLAGS_OFFSET],
                message[FLAGS_OFFSET + 1],
                message[FLAGS_OFFSET + 2],
                message[FLAGS_OFFSET + 3],
            ]) | HeaderFlags::SIGNED.bits();
            message[FLAGS_OFFSET..FLAGS_OFFSET + 4].copy_from_slice(&flags.to_le_bytes());
            keys.signer.sign(message).map_err(|_| Disconnect("signing failed"))?;
        }
        Ok(messages.concat())
    }

    fn grant_credits(&mut self, header: &Header) -> u16 {
        let charge = u32::from(header.credit_charge.max(1));
        self.credits = self.credits.saturating_sub(charge);
        let requested = u32::from(header.credits.max(1));
        let mut grant = requested.min(MAX_CREDITS.saturating_sub(self.credits));
        if self.credits + grant == 0 {
            grant = 1;
        }
        self.credits += grant;
        u16::try_from(grant).unwrap_or(u16::MAX)
    }

    fn handle_message(
        &mut self,
        raw: &[u8],
        encrypted: bool,
        state: &mut CompoundState,
    ) -> Result<Option<Outgoing>, Disconnect> {
        let (mut header, body) = match Message::decode_request(raw) {
            Ok(message) => (message.header, Some(message.body)),
            Err(error) => {
                let mut cursor = ironsmb_core::ReadCursor::new(raw);
                let header = Header::decode(&mut cursor).map_err(|_| Disconnect("malformed header"))?;
                debug!(%error, command = header.command, "malformed request");
                (header, None)
            }
        };
        if header.is_response() {
            return Err(Disconnect("response sent to the server"));
        }

        let related = header.flags.contains(HeaderFlags::RELATED_OPERATIONS);
        if related {
            header.session_id = state.session_id;
            header.tree_id = state.tree_id;
        } else {
            state.failed = None;
        }
        let command = header.command();
        let signed = header.flags.contains(HeaderFlags::SIGNED);
        trace!(
            ?command,
            message_id = header.message_id,
            session_id = header.session_id,
            "request"
        );

        if command == Some(Command::Cancel) {
            return Ok(None);
        }
        if self.negotiated.is_none() && command != Some(Command::Negotiate) {
            return Err(Disconnect("request before NEGOTIATE"));
        }

        let result = match body {
            None => Err(Fail::Status(NtStatus::INVALID_PARAMETER)),
            Some(_) if related && state.failed.is_some() => {
                Err(Fail::Status(state.failed.unwrap_or(NtStatus::INVALID_PARAMETER)))
            }
            Some(body) => self.check_and_dispatch(raw, &header, body, encrypted, signed, state),
        };

        let reply = match result {
            Ok(reply) => reply,
            Err(Fail::Status(status)) => {
                if command == Some(Command::Create) {
                    state.failed = Some(status);
                }
                Reply::with_status(status, ResponseBody::Error(ErrorResponse::default()))
            }
            Err(Fail::Disconnect(reason)) => return Err(Disconnect(reason)),
        };

        let mut response_header = Header {
            credit_charge: header.credit_charge,
            status: reply.status,
            command: header.command,
            credits: self.grant_credits(&header),
            flags: header.flags & HeaderFlags::RELATED_OPERATIONS,
            next_command: 0,
            message_id: header.message_id,
            async_id: 0,
            tree_id: reply.tree_id.unwrap_or(header.tree_id),
            session_id: reply.session_id.unwrap_or(header.session_id),
            signature: [0; 16],
        };
        if header.flags.contains(HeaderFlags::PRIORITY_MASK) {
            response_header.flags |= header.flags & HeaderFlags::PRIORITY_MASK;
        }
        if let Some(async_id) = reply.async_id {
            response_header.flags |= HeaderFlags::ASYNC_COMMAND;
            response_header.async_id = async_id;
        }
        state.session_id = response_header.session_id;
        state.tree_id = response_header.tree_id;
        if let Some(file_id) = reply.file_id {
            state.file_id = Some(file_id);
        }

        let session_id = response_header.session_id;
        let bytes = Message::response(response_header, reply.body)
            .encode()
            .map_err(|_| Disconnect("failed to encode a response"))?;

        self.after_response(command, reply.status, session_id, raw, &bytes);

        // Interim responses are not signed ([MS-SMB2] 3.3.4.1.1).
        let sign = if encrypted || reply.async_id.is_some() {
            None
        } else {
            let session = self.sessions.get(&session_id).filter(|s| s.keys.is_some());
            match session {
                Some(session) if reply.force_sign || (session.is_valid() && (signed || session.signing_required)) => {
                    Some(session_id)
                }
                _ => None,
            }
        };
        Ok(Some(Outgoing { bytes, sign }))
    }

    /// Updates the preauthentication hashes with the NEGOTIATE and SESSION_SETUP exchanges (3.1.1).
    fn after_response(
        &mut self,
        command: Option<Command>,
        status: NtStatus,
        session_id: u64,
        raw: &[u8],
        bytes: &[u8],
    ) {
        let Some(negotiated) = self.negotiated.as_ref() else {
            return;
        };
        if negotiated.dialect != Dialect::SMB_3_1_1 {
            return;
        }
        match command {
            Some(Command::Negotiate) if status == NtStatus::SUCCESS => {
                self.preauth = PreauthHash::default();
                self.preauth.update(raw);
                self.preauth.update(bytes);
            }
            Some(Command::SessionSetup) if status == NtStatus::MORE_PROCESSING_REQUIRED => {
                // Not for a reauthentication: the keys are already derived.
                if let Some(session) = self.sessions.get_mut(&session_id)
                    && session.keys.is_none()
                {
                    session.preauth.update(bytes);
                }
            }
            _ => {}
        }
    }

    /// Applies the session, signing, encryption and tree checks, then runs the command.
    fn check_and_dispatch(
        &mut self,
        raw: &[u8],
        header: &Header,
        body: RequestBody,
        encrypted: bool,
        signed: bool,
        state: &CompoundState,
    ) -> HandlerResult {
        let needs_session = !matches!(
            body,
            RequestBody::Negotiate(_) | RequestBody::SessionSetup(_) | RequestBody::Echo
        );

        if let Some(session) = self.sessions.get(&header.session_id) {
            if signed
                && !encrypted
                && let Some(keys) = session.keys.as_ref()
                && !keys.signer.verify(raw)
            {
                warn!(session_id = header.session_id, "bad signature");
                return Err(NtStatus::ACCESS_DENIED.into());
            }
            if (needs_session || session.is_reauthenticating()) && session.keys.is_some() && !encrypted {
                if session.encrypt_data {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                if session.signing_required && !signed {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
            }
            // [MS-SMB2] 3.3.5.2.9: an expired session only accepts LOGOFF, CLOSE and LOCK (and reauthentication).
            if session.is_valid()
                && session.is_expired()
                && !matches!(
                    body,
                    RequestBody::Logoff | RequestBody::Close(_) | RequestBody::Lock(_) | RequestBody::SessionSetup(_)
                )
            {
                debug!(session_id = header.session_id, "session expired");
                return Err(NtStatus::NETWORK_SESSION_EXPIRED.into());
            }
        }

        if needs_session {
            let session = self
                .sessions
                .get(&header.session_id)
                .filter(|s| s.is_valid())
                .ok_or(NtStatus::USER_SESSION_DELETED)?;
            let needs_tree = !matches!(body, RequestBody::Logoff | RequestBody::TreeConnect(_));
            if needs_tree {
                let tree = session
                    .trees
                    .get(&header.tree_id)
                    .ok_or(NtStatus::NETWORK_NAME_DELETED)?;
                if tree.encrypt && !encrypted {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
            }
        }

        let file_id = |id: FileId| {
            if id == FileId::RELATED {
                state.file_id.unwrap_or(id)
            } else {
                id
            }
        };
        let sid = header.session_id;
        let tid = header.tree_id;
        match body {
            RequestBody::Negotiate(request) => self.negotiate(&request),
            RequestBody::SessionSetup(request) => self.session_setup(raw, header, &request),
            RequestBody::Logoff => self.logoff(sid),
            RequestBody::TreeConnect(request) => self.tree_connect(sid, &request),
            RequestBody::TreeDisconnect => self.tree_disconnect(sid, tid),
            RequestBody::Create(request) => {
                self.create(sid, tid, &request, header.flags.contains(HeaderFlags::DFS_OPERATIONS))
            }
            RequestBody::Close(request) => self.close(sid, tid, file_id(request.file_id), request.flags),
            RequestBody::Flush(request) => self.flush(sid, tid, file_id(request.file_id)),
            RequestBody::Read(mut request) => {
                request.file_id = file_id(request.file_id);
                self.read(sid, tid, &request)
            }
            RequestBody::Write(mut request) => {
                request.file_id = file_id(request.file_id);
                self.write(sid, tid, &request)
            }
            RequestBody::Lock(mut request) => {
                request.file_id = file_id(request.file_id);
                self.lock(header, encrypted, &request)
            }
            RequestBody::Ioctl(mut request) => {
                request.file_id = file_id(request.file_id);
                self.ioctl(sid, tid, &request)
            }
            RequestBody::Echo => Ok(Reply::ok(ResponseBody::Echo)),
            RequestBody::QueryDirectory(mut request) => {
                request.file_id = file_id(request.file_id);
                self.query_directory(sid, tid, &request)
            }
            RequestBody::QueryInfo(mut request) => {
                request.file_id = file_id(request.file_id);
                self.query_info(sid, tid, &request)
            }
            RequestBody::SetInfo(mut request) => {
                request.file_id = file_id(request.file_id);
                self.set_info(sid, tid, &request)
            }
            RequestBody::ChangeNotify(_) | RequestBody::OplockBreak(_) => Err(NtStatus::NOT_SUPPORTED.into()),
            RequestBody::Cancel => Err(NtStatus::INVALID_PARAMETER.into()),
        }
    }

    pub(crate) fn session(&mut self, session_id: u64) -> Result<&mut Session, Fail> {
        self.sessions
            .get_mut(&session_id)
            .ok_or(Fail::Status(NtStatus::USER_SESSION_DELETED))
    }

    pub(crate) fn tree(&mut self, session_id: u64, tree_id: u32) -> Result<&mut TreeConnect, Fail> {
        self.session(session_id)?
            .trees
            .get_mut(&tree_id)
            .ok_or(Fail::Status(NtStatus::NETWORK_NAME_DELETED))
    }

    pub(crate) fn open(&mut self, session_id: u64, tree_id: u32, file_id: FileId) -> Result<&mut Open, Fail> {
        if file_id.persistent != file_id.volatile {
            return Err(NtStatus::FILE_CLOSED.into());
        }
        self.session(session_id)?
            .opens
            .get_mut(&file_id.volatile)
            .filter(|open| open.tree_id == tree_id)
            .ok_or(Fail::Status(NtStatus::FILE_CLOSED))
    }
}
