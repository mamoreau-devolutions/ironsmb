//! One client connection: transport framing, signing and encryption, sessions, and command dispatch.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use ironsmb_crypto::{Cipher, PreauthHash, SessionKeys, SigningAlgorithm, transform_session_id};
use ironsmb_pdu::fscc::{AccessMask, DirectoryEntry};
use ironsmb_pdu::{
    Capabilities, Command, Dialect, ErrorResponse, FLAGS_OFFSET, FileId, FrameKind, Header, HeaderFlags, Message,
    NtStatus, RequestBody, ResponseBody, SecurityMode, chain_compound, split_compound, transport_frame,
    transport_frame_len,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::{debug, trace, warn};

use crate::auth::Acceptor;
use crate::config::{ServerConfig, Share};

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
        }
    }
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
}

impl Session {
    pub(crate) fn is_valid(&self) -> bool {
        self.acceptor.is_none() && self.keys.is_some()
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
}

pub(crate) async fn serve(mut stream: TcpStream, config: Arc<ServerConfig>) -> io::Result<()> {
    let mut connection = Connection::new(config);
    loop {
        let Some(frame) = read_frame(&mut stream).await? else {
            return Ok(());
        };
        match connection.handle_frame(&frame) {
            Ok(Some(response)) => {
                let framed = transport_frame(&response).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                stream.write_all(&framed).await?;
            }
            Ok(None) => {}
            Err(Disconnect(reason)) => {
                debug!(reason, "closing connection");
                return Ok(());
            }
        }
    }
}

async fn read_frame(stream: &mut TcpStream) -> io::Result<Option<Vec<u8>>> {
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
    fn new(config: Arc<ServerConfig>) -> Self {
        Self {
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

        let sign = if encrypted {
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
                if let Some(session) = self.sessions.get_mut(&session_id) {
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
            if needs_session && session.is_valid() && !encrypted {
                if session.encrypt_data {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                if session.signing_required && !signed {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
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
            RequestBody::Create(request) => self.create(sid, tid, &request),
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
            RequestBody::Lock(request) => {
                self.open(sid, tid, file_id(request.file_id))?;
                Ok(Reply::ok(ResponseBody::Lock))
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
