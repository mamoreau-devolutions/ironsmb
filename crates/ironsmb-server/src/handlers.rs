//! Command handlers.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironsmb_core::{ReadCursor, WriteBuf};
use ironsmb_crypto::{Cipher, PreauthHash, SessionKeys, SigningAlgorithm};
use ironsmb_pdu::dfs::{
    self, DfsReferral, DfsReferralRequest, DfsReferralResponse, ReferralEntryFlags, ReferralHeaderFlags,
};
use ironsmb_pdu::durable::{
    DurableReconnectV2, DurableRequestV2, DurableResponseV2, decode_durable_reconnect_v1, durable_response_v1,
};
use ironsmb_pdu::fscc::{
    AccessMask, CreateAction, CreateDisposition, CreateOptions, DirectoryEntry, FileAction, FileAllInformation,
    FileAttributes, FileFsAttributeInformation, FileFsFullSizeInformation, FileFsSizeInformation,
    FileFsVolumeInformation, FileInformationClass, FileNotifyInformation, FileRenameInformation, FileTime,
    FsInformationClass, InfoType, OplockLevel, fsctl,
};
use ironsmb_pdu::network::{InterfaceCapability, NetworkInterfaceInfo};
use ironsmb_pdu::oplock::{
    LeaseBreakAck, LeaseContext, LeaseState, OplockBreak, OplockBreakRequest, OplockBreakResponse,
};
use ironsmb_pdu::rpc::{self, ShareInfo1};
use ironsmb_pdu::{
    Capabilities, ChangeNotifyFlags, ChangeNotifyRequest, CipherId, CloseFlags, CloseResponse, Command,
    CompletionFilter, CreateContext, CreateRequest, CreateResponse, CreateResponseFlags, Dialect, FileId,
    HashAlgorithm, Header, HeaderFlags, IoctlRequest, IoctlResponse, LockFlags, LockRequest, NegotiateContext,
    NegotiateRequest, NegotiateResponse, NtStatus, OutputBufferResponse, QueryDirectoryFlags, QueryDirectoryRequest,
    QueryInfoRequest, ReadRequest, ReadResponse, ResponseBody, SecurityMode, SessionFlags, SessionSetupFlags,
    SessionSetupRequest, SessionSetupResponse, SetInfoRequest, ShareCapabilities, ShareFlags, ShareType,
    TreeConnectRequest, TreeConnectResponse, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse, WriteRequest,
    WriteResponse, find_create_context,
};
use tracing::{debug, info, warn};

use crate::auth::{Acceptor, AuthStep};
use crate::config::Share;
use crate::connection::{
    Binding, Connection, Fail, HandlerResult, Negotiated, Open, PendingLock, PendingNotify, Reply, Search, Session,
    TreeConnect,
};
use crate::durable::{DurableInfo, DurableTable, Parked, next_file_id};
use crate::fs::{self as sfs, Attributes, CLUSTER_SIZE, status_from_io};
use crate::locks::{LockTable, Owner, Range};
use crate::notify::{ChangeHub, Watch};
use crate::oplocks::{OpenInfo, OplockTable, Requested, Requester};
use crate::pipe::{self, SrvsvcPipe};

/// Capacity reported for every share, in allocation units.
const TOTAL_UNITS: u64 = 1 << 28;
const AVAILABLE_UNITS: u64 = 1 << 27;

/// `FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK`.
const FILE_SYSTEM_ATTRIBUTES: u32 = 0x0000_0007;

/// Expands generic access rights to file-specific ones.
fn normalize_access(access: AccessMask) -> AccessMask {
    let mut out = access & !(AccessMask::GENERIC_READ | AccessMask::GENERIC_WRITE | AccessMask::GENERIC_EXECUTE);
    if access.intersects(AccessMask::GENERIC_ALL | AccessMask::MAXIMUM_ALLOWED) {
        out |= AccessMask::FILE_ALL_ACCESS;
    }
    if access.contains(AccessMask::GENERIC_READ) {
        out |= AccessMask::FILE_GENERIC_READ;
    }
    if access.contains(AccessMask::GENERIC_WRITE) {
        out |= AccessMask::FILE_GENERIC_WRITE;
    }
    if access.contains(AccessMask::GENERIC_EXECUTE) {
        out |= AccessMask::FILE_EXECUTE | AccessMask::FILE_READ_ATTRIBUTES | AccessMask::SYNCHRONIZE;
    }
    out & !(AccessMask::GENERIC_ALL | AccessMask::MAXIMUM_ALLOWED)
}

const WRITE_ACCESS: AccessMask = AccessMask::FILE_WRITE_DATA
    .union(AccessMask::FILE_APPEND_DATA)
    .union(AccessMask::FILE_WRITE_ATTRIBUTES)
    .union(AccessMask::FILE_WRITE_EA)
    .union(AccessMask::DELETE);

fn info_buffer(build: impl FnOnce(&mut WriteBuf) -> Result<(), Fail>) -> Result<Vec<u8>, Fail> {
    let mut buffer = WriteBuf::new();
    build(&mut buffer)?;
    Ok(buffer.into_inner())
}

fn encode_failed<E>(_: E) -> Fail {
    Fail::Status(NtStatus::INVALID_PARAMETER)
}

impl Connection {
    pub(crate) fn negotiate(&mut self, request: &NegotiateRequest) -> HandlerResult {
        if self.negotiated.is_some() {
            return Err(Fail::Disconnect("second NEGOTIATE"));
        }
        let config = Arc::clone(&self.config);
        let dialect = request
            .dialects
            .iter()
            .copied()
            .filter(|d| d.is_known() && config.dialects.contains(d))
            .max()
            .ok_or(NtStatus::NOT_SUPPORTED)?;

        let mut security_mode = SecurityMode::SIGNING_ENABLED;
        if config.require_signing {
            security_mode |= SecurityMode::SIGNING_REQUIRED;
        }
        let large_mtu = config.large_mtu && dialect >= Dialect::SMB_2_1;
        let mut capabilities = Capabilities::empty();
        if large_mtu {
            capabilities |= Capabilities::LARGE_MTU;
        }
        if config.leasing && dialect >= Dialect::SMB_2_1 {
            capabilities |= Capabilities::LEASING;
        }
        if config.multichannel && dialect.is_smb3() {
            capabilities |= Capabilities::MULTI_CHANNEL;
        }
        if config.shares.iter().any(Share::is_dfs) {
            capabilities |= Capabilities::DFS;
        }

        let mut cipher = None;
        let mut signing_id = None;
        let mut contexts = Vec::new();
        if dialect == Dialect::SMB_3_1_1 {
            let mut has_preauth = false;
            for context in &request.contexts {
                match context {
                    NegotiateContext::PreauthIntegrity { hash_algorithms, .. } => {
                        has_preauth = hash_algorithms.contains(&HashAlgorithm::SHA_512);
                    }
                    NegotiateContext::Encryption { ciphers } => {
                        cipher = config.ciphers.iter().copied().find(|c| ciphers.contains(&c.id()));
                        contexts.push(NegotiateContext::Encryption {
                            ciphers: vec![cipher.map_or(CipherId::NONE, Cipher::id)],
                        });
                    }
                    NegotiateContext::Signing { algorithms } => {
                        let selected = config
                            .signing_algorithms
                            .iter()
                            .copied()
                            .find(|a| algorithms.contains(&a.id()))
                            .unwrap_or(SigningAlgorithm::AesCmac);
                        signing_id = Some(selected.id());
                        contexts.push(NegotiateContext::Signing {
                            algorithms: vec![selected.id()],
                        });
                    }
                    _ => {}
                }
            }
            if !has_preauth {
                return Err(NtStatus::INVALID_PARAMETER.into());
            }
            let mut salt = vec![0u8; 32];
            getrandom::fill(&mut salt).map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
            contexts.insert(
                0,
                NegotiateContext::PreauthIntegrity {
                    hash_algorithms: vec![HashAlgorithm::SHA_512],
                    salt,
                },
            );
        } else if dialect.is_smb3()
            && request.capabilities.contains(Capabilities::ENCRYPTION)
            && config.ciphers.contains(&Cipher::Aes128Ccm)
        {
            cipher = Some(Cipher::Aes128Ccm);
            capabilities |= Capabilities::ENCRYPTION;
        }

        let max_io = if large_mtu { config.max_io_size } else { 65536 };
        self.negotiated = Some(Negotiated {
            dialect,
            cipher,
            signing: SigningAlgorithm::for_dialect(dialect, signing_id),
            client_capabilities: request.capabilities,
            client_guid: request.client_guid,
            client_security_mode: request.security_mode,
            client_dialects: request.dialects.clone(),
            server_capabilities: capabilities,
            server_security_mode: security_mode,
            max_io,
        });
        debug!(?dialect, ?cipher, "negotiated");

        let now = FileTime::now().0;
        Ok(Reply::ok(ResponseBody::Negotiate(NegotiateResponse {
            security_mode,
            dialect,
            server_guid: config.server_guid,
            capabilities,
            max_transact_size: max_io,
            max_read_size: max_io,
            max_write_size: max_io,
            system_time: now,
            server_start_time: 0,
            security_buffer: Vec::new(),
            contexts,
        })))
    }

    pub(crate) fn session_setup(
        &mut self,
        raw: &[u8],
        header: &Header,
        request: &SessionSetupRequest,
    ) -> HandlerResult {
        let negotiated = self.negotiated()?;
        let dialect = negotiated.dialect;
        let cipher = negotiated.cipher;
        let signing = negotiated.signing;
        let client_guid = negotiated.client_guid;
        if request.flags.contains(SessionSetupFlags::BINDING) {
            return self.bind_session(raw, header, request);
        }

        let session_id = if header.session_id == 0 {
            let acceptor = Acceptor::new(&self.config).map_err(|e| {
                debug!(%e, "failed to create the security context");
                NtStatus::INSUFFICIENT_RESOURCES
            })?;
            let id = self.allocate_session_id();
            self.sessions.insert(
                id,
                Session {
                    acceptor: Some(acceptor),
                    preauth: self.preauth.clone(),
                    keys: None,
                    signing_required: false,
                    encrypt_data: false,
                    user: String::new(),
                    trees: HashMap::new(),
                    next_tree_id: 1,
                    opens: HashMap::new(),
                    expires_at: None,
                    channels: HashMap::from([(self.id, None)]),
                    dialect,
                    client_guid,
                },
            );
            id
        } else {
            let connection = self.id;
            let session = self
                .sessions
                .get_mut(&header.session_id)
                .filter(|s| s.channels.contains_key(&connection));
            match session {
                Some(session) if session.acceptor.is_some() => header.session_id,
                // [MS-SMB2] 3.3.5.5.2: reauthentication of an established (or expired) session; the session
                // keeps its keys.
                Some(session) => {
                    let acceptor = Acceptor::new(&self.config).map_err(|e| {
                        debug!(%e, "failed to create the security context");
                        NtStatus::INSUFFICIENT_RESOURCES
                    })?;
                    debug!(session_id = header.session_id, "reauthentication");
                    session.acceptor = Some(acceptor);
                    header.session_id
                }
                None => return Err(NtStatus::USER_SESSION_DELETED.into()),
            }
        };

        let config = Arc::clone(&self.config);
        let session = self.session(session_id)?;
        let reauthentication = session.keys.is_some();
        if dialect == Dialect::SMB_3_1_1 && !reauthentication {
            session.preauth.update(raw);
        }
        let Some(acceptor) = session.acceptor.as_mut() else {
            return Err(NtStatus::INVALID_PARAMETER.into());
        };

        let step = acceptor.step(&request.security_buffer);
        let mut reply = match step {
            Ok(AuthStep::Continue(token)) => Reply::with_status(
                NtStatus::MORE_PROCESSING_REQUIRED,
                ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: SessionFlags::empty(),
                    security_buffer: token,
                }),
            ),
            Ok(AuthStep::Done {
                token,
                user,
                session_key,
            }) if reauthentication => {
                // The same user must reauthenticate; the keys stay those of the first authentication.
                if !user.eq_ignore_ascii_case(&session.user) || config.find_user(&user).is_none() {
                    debug!(user, session_user = session.user, "reauthentication rejected");
                    self.remove_session(session_id);
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
                drop(session_key);
                session.acceptor = None;
                session.expires_at = config.session_lifetime.map(|d| Instant::now() + d);
                info!(user, session_id, "session reauthenticated");
                let mut flags = SessionFlags::empty();
                if session.encrypt_data {
                    flags |= SessionFlags::ENCRYPT_DATA;
                }
                let mut reply = Reply::ok(ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: flags,
                    security_buffer: token,
                }));
                reply.force_sign = true;
                reply
            }
            Ok(AuthStep::Done {
                token,
                user,
                session_key,
            }) => {
                let known = config.find_user(&user).is_some();
                let encrypt = config.encrypt_sessions;
                if !known || (encrypt && cipher.is_none()) {
                    debug!(user, known, "session rejected");
                    self.sessions.remove(&session_id);
                    let status = if known {
                        NtStatus::ACCESS_DENIED
                    } else {
                        NtStatus::LOGON_FAILURE
                    };
                    return Err(status.into());
                }
                let preauth: Option<&PreauthHash> = (dialect == Dialect::SMB_3_1_1).then_some(&session.preauth);
                let keys = SessionKeys::derive(dialect, &session_key, preauth, cipher, signing);
                session.keys = Some(keys);
                session.acceptor = None;
                session.signing_required =
                    config.require_signing || request.security_mode.contains(SecurityMode::SIGNING_REQUIRED);
                session.encrypt_data = encrypt;
                session.expires_at = config.session_lifetime.map(|d| Instant::now() + d);
                info!(user, session_id, ?dialect, "session established");
                session.user = user;
                let mut flags = SessionFlags::empty();
                if encrypt {
                    flags |= SessionFlags::ENCRYPT_DATA;
                }
                let mut reply = Reply::ok(ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: flags,
                    security_buffer: token,
                }));
                reply.force_sign = dialect.is_smb3() || session.signing_required;
                reply
            }
            Err(error) => {
                debug!(%error, "authentication failed");
                self.remove_session(session_id);
                return Err(NtStatus::LOGON_FAILURE.into());
            }
        };
        reply.session_id = Some(session_id);
        Ok(reply)
    }

    /// Binds an established session to this connection, a new channel ([MS-SMB2] 3.3.5.5). The session's key
    /// signs the requests and the intermediate responses; the channel's own key, derived from this
    /// authentication of the same user, signs the final response and what follows on this connection.
    fn bind_session(&mut self, raw: &[u8], header: &Header, request: &SessionSetupRequest) -> HandlerResult {
        let negotiated = self.negotiated()?;
        let (dialect, client_guid, signing) = (negotiated.dialect, negotiated.client_guid, negotiated.signing);
        if !dialect.is_smb3() || !self.config.multichannel {
            return Err(NtStatus::REQUEST_NOT_ACCEPTED.into());
        }
        let session_id = header.session_id;
        let connection = self.id;
        let session = self.sessions.get(&session_id).ok_or(NtStatus::USER_SESSION_DELETED)?;
        if session.dialect != dialect || !header.flags.contains(HeaderFlags::SIGNED) {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if session.client_guid != client_guid {
            return Err(NtStatus::USER_SESSION_DELETED.into());
        }
        if !session.is_valid() || session.channels.contains_key(&connection) {
            return Err(NtStatus::REQUEST_NOT_ACCEPTED.into());
        }
        if session.is_expired() {
            return Err(NtStatus::NETWORK_SESSION_EXPIRED.into());
        }
        let session_signer = session
            .keys
            .as_ref()
            .map(|keys| keys.signer.clone())
            .ok_or(NtStatus::REQUEST_NOT_ACCEPTED)?;
        if !session_signer.verify(raw) {
            warn!(session_id, "bad signature on a session binding");
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let user = session.user.clone();
        let binding = match self.bindings.entry(session_id) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let acceptor = Acceptor::new(&self.config).map_err(|e| {
                    debug!(%e, "failed to create the security context");
                    NtStatus::INSUFFICIENT_RESOURCES
                })?;
                entry.insert(Binding {
                    acceptor,
                    preauth: self.preauth.clone(),
                })
            }
        };
        if dialect == Dialect::SMB_3_1_1 {
            binding.preauth.update(raw);
        }
        let mut reply = match binding.acceptor.step(&request.security_buffer) {
            Ok(AuthStep::Continue(token)) => {
                let mut reply = Reply::with_status(
                    NtStatus::MORE_PROCESSING_REQUIRED,
                    ResponseBody::SessionSetup(SessionSetupResponse {
                        session_flags: SessionFlags::empty(),
                        security_buffer: token,
                    }),
                );
                reply.signer = Some(session_signer);
                reply
            }
            Ok(AuthStep::Done {
                token,
                user: bound_user,
                session_key,
            }) => {
                let binding = self.bindings.remove(&session_id).ok_or(NtStatus::INVALID_PARAMETER)?;
                if !bound_user.eq_ignore_ascii_case(&user) {
                    debug!(bound_user, user, "session binding by another user");
                    return Err(NtStatus::NOT_SUPPORTED.into());
                }
                let preauth = (dialect == Dialect::SMB_3_1_1).then_some(&binding.preauth);
                let signer = SessionKeys::derive(dialect, &session_key, preauth, None, signing).signer;
                let session = self
                    .sessions
                    .get_mut(&session_id)
                    .ok_or(NtStatus::USER_SESSION_DELETED)?;
                session.channels.insert(connection, Some(signer.clone()));
                info!(
                    user,
                    session_id,
                    channels = session.channels.len(),
                    "session bound to a new channel"
                );
                let mut reply = Reply::ok(ResponseBody::SessionSetup(SessionSetupResponse {
                    session_flags: SessionFlags::empty(),
                    security_buffer: token,
                }));
                reply.signer = Some(signer);
                reply
            }
            Err(error) => {
                debug!(%error, "session binding failed");
                self.bindings.remove(&session_id);
                return Err(NtStatus::LOGON_FAILURE.into());
            }
        };
        reply.session_id = Some(session_id);
        Ok(reply)
    }

    /// FSCTL_QUERY_NETWORK_INTERFACE_INFO ([MS-SMB2] 3.3.5.15.11): the address the client reached.
    fn network_interfaces(&self, request: &IoctlRequest) -> HandlerResult {
        if !self.negotiated()?.dialect.is_smb3() || !self.config.multichannel {
            return Err(NtStatus::INVALID_DEVICE_REQUEST.into());
        }
        let address = self.local_addr.ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        let output = NetworkInterfaceInfo::encode_list(&[NetworkInterfaceInfo {
            if_index: 1,
            capability: InterfaceCapability::RSS_CAPABLE,
            link_speed: 10_000_000_000,
            address,
        }]);
        if output.len() > request.max_output_response as usize {
            return Err(NtStatus::BUFFER_TOO_SMALL.into());
        }
        Ok(Reply::ok(ResponseBody::Ioctl(IoctlResponse {
            ctl_code: request.ctl_code,
            file_id: request.file_id,
            input: Vec::new(),
            output,
        })))
    }

    /// Removes a session after a failed (re)authentication, closing its opens ([MS-SMB2] 3.3.5.5.3).
    fn remove_session(&mut self, session_id: u64) {
        if let Some(mut session) = self.sessions.remove(&session_id) {
            for (id, open) in session.opens.drain() {
                finish_open(&self.locks, &self.changes, &self.oplocks, id, open);
            }
        }
    }

    pub(crate) fn logoff(&mut self, session_id: u64) -> HandlerResult {
        let (locks, changes, oplocks) = (Arc::clone(&self.locks), self.changes.clone(), Arc::clone(&self.oplocks));
        let session = self.session(session_id)?;
        let opens: Vec<u64> = session.opens.keys().copied().collect();
        for id in opens {
            if let Some(open) = session.opens.remove(&id) {
                finish_open(&locks, &changes, &oplocks, id, open);
            }
        }
        self.logged_off.push(session_id);
        Ok(Reply::ok(ResponseBody::Logoff))
    }

    pub(crate) fn tree_connect(&mut self, session_id: u64, request: &TreeConnectRequest) -> HandlerResult {
        let negotiated = self.negotiated()?;
        let can_encrypt = negotiated.dialect.is_smb3() && negotiated.cipher.is_some();
        let name = request
            .path
            .trim_end_matches('\\')
            .rsplit('\\')
            .next()
            .unwrap_or_default();

        let (tree, response) = if name.eq_ignore_ascii_case("IPC$") {
            (
                TreeConnect {
                    share: None,
                    encrypt: false,
                },
                TreeConnectResponse {
                    share_type: ShareType::PIPE,
                    share_flags: ShareFlags::NO_CACHING,
                    capabilities: ShareCapabilities::empty(),
                    maximal_access: AccessMask::FILE_GENERIC_READ | AccessMask::FILE_GENERIC_WRITE,
                },
            )
        } else {
            let share = self
                .config
                .find_share(name)
                .cloned()
                .ok_or(NtStatus::BAD_NETWORK_NAME)?;
            if share.encrypt && !can_encrypt {
                return Err(NtStatus::ACCESS_DENIED.into());
            }
            let mut flags = ShareFlags::MANUAL_CACHING;
            if share.encrypt {
                flags |= ShareFlags::ENCRYPT_DATA;
            }
            let mut share_capabilities = ShareCapabilities::empty();
            if share.is_dfs() {
                flags |= ShareFlags::DFS | ShareFlags::DFS_ROOT;
                share_capabilities |= ShareCapabilities::DFS;
            }
            let maximal_access = if share.read_only {
                AccessMask::FILE_GENERIC_READ | AccessMask::FILE_EXECUTE
            } else {
                AccessMask::FILE_ALL_ACCESS
            };
            let encrypt = share.encrypt;
            (
                TreeConnect {
                    share: Some(share),
                    encrypt,
                },
                TreeConnectResponse {
                    share_type: ShareType::DISK,
                    share_flags: flags,
                    capabilities: share_capabilities,
                    maximal_access,
                },
            )
        };

        let session = self.session(session_id)?;
        let tree_id = session.next_tree_id;
        session.next_tree_id += 1;
        session.trees.insert(tree_id, tree);
        let mut reply = Reply::ok(ResponseBody::TreeConnect(response));
        reply.tree_id = Some(tree_id);
        Ok(reply)
    }

    pub(crate) fn tree_disconnect(&mut self, session_id: u64, tree_id: u32) -> HandlerResult {
        let (locks, changes, oplocks) = (Arc::clone(&self.locks), self.changes.clone(), Arc::clone(&self.oplocks));
        let session = self.session(session_id)?;
        session.trees.remove(&tree_id).ok_or(NtStatus::NETWORK_NAME_DELETED)?;
        let opens: Vec<u64> = session
            .opens
            .iter()
            .filter(|(_, open)| open.tree_id == tree_id)
            .map(|(id, _)| *id)
            .collect();
        for id in opens {
            if let Some(open) = session.opens.remove(&id) {
                finish_open(&locks, &changes, &oplocks, id, open);
            }
        }
        Ok(Reply::ok(ResponseBody::TreeDisconnect))
    }

    pub(crate) fn create(
        &mut self,
        session_id: u64,
        tree_id: u32,
        request: &CreateRequest,
        dfs_operation: bool,
        may_wait: bool,
    ) -> HandlerResult {
        let tree_encrypt = self.tree(session_id, tree_id)?.encrypt;
        let Some(share) = self.tree(session_id, tree_id)?.share.clone() else {
            return self.create_pipe(session_id, tree_id, request);
        };
        let durable = self.durable_request(request)?;
        if let DurableRequest::Reconnect { file_id, create_guid } = durable {
            return self.reconnect_durable(session_id, tree_id, &share, request, file_id, create_guid);
        }
        let name = if share.is_dfs() {
            dfs_normalize(&share, &request.name, dfs_operation)?
        } else {
            request.name.clone()
        };
        let (path, relative) = sfs::resolve(&share.path, &name)?;
        let mut access = normalize_access(request.desired_access);
        if share.read_only {
            access &= !(WRITE_ACCESS | AccessMask::FILE_DELETE_CHILD);
        }
        let options = request.create_options;
        let disposition = request.create_disposition;
        let wants_dir = options.contains(CreateOptions::DIRECTORY_FILE);
        let wants_file = options.contains(CreateOptions::NON_DIRECTORY_FILE);
        if wants_dir && wants_file {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let overwrite = matches!(
            disposition,
            CreateDisposition::SUPERSEDE | CreateDisposition::OVERWRITE | CreateDisposition::OVERWRITE_IF
        );
        let delete_on_close = options.contains(CreateOptions::DELETE_ON_CLOSE);
        if share.read_only && (delete_on_close || overwrite || disposition == CreateDisposition::CREATE) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if delete_on_close
            && !request
                .desired_access
                .intersects(AccessMask::DELETE | AccessMask::GENERIC_ALL | AccessMask::MAXIMUM_ALLOWED)
        {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }

        let existing = match fs::metadata(&path) {
            Ok(metadata) => Some(metadata),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(status_from_io(&e).into()),
        };

        // Oplocks and leases of other opens break before this open goes ahead ([MS-SMB2] 3.3.5.9).
        let requested = self.requested_caching(request);
        let client_guid = self.negotiated()?.client_guid;
        if existing.as_ref().is_some_and(fs::Metadata::is_file) {
            let requester = Requester {
                client_guid,
                lease_key: match requested {
                    Requested::Lease(lease) => Some(lease.key),
                    _ => None,
                },
            };
            let wait = self
                .oplocks
                .break_for_open(&path, requester, self.config.oplock_break_timeout);
            self.close_lost_durable(&path);
            if let Some(deadline) = wait
                && may_wait
            {
                debug!(path = %path.display(), "create waits for oplock breaks");
                return Err(Fail::Wait { path, deadline });
            }
        }

        let action = match existing {
            Some(metadata) => {
                if disposition == CreateDisposition::CREATE {
                    return Err(NtStatus::OBJECT_NAME_COLLISION.into());
                }
                if metadata.is_dir() && wants_file {
                    return Err(NtStatus::FILE_IS_A_DIRECTORY.into());
                }
                if !metadata.is_dir() && wants_dir {
                    return Err(NtStatus::NOT_A_DIRECTORY.into());
                }
                if overwrite {
                    if metadata.is_dir() {
                        return Err(NtStatus::INVALID_PARAMETER.into());
                    }
                    OpenOptions::new()
                        .write(true)
                        .truncate(true)
                        .open(&path)
                        .map_err(|e| status_from_io(&e))?;
                    if disposition == CreateDisposition::SUPERSEDE {
                        CreateAction::SUPERSEDED
                    } else {
                        CreateAction::OVERWRITTEN
                    }
                } else {
                    CreateAction::OPENED
                }
            }
            None => {
                if matches!(disposition, CreateDisposition::OPEN | CreateDisposition::OVERWRITE) {
                    let parent_exists = path.parent().is_some_and(|p| p.is_dir());
                    return Err(if parent_exists {
                        NtStatus::OBJECT_NAME_NOT_FOUND
                    } else {
                        NtStatus::OBJECT_PATH_NOT_FOUND
                    }
                    .into());
                }
                if !path.parent().is_some_and(|p| p.is_dir()) {
                    return Err(NtStatus::OBJECT_PATH_NOT_FOUND.into());
                }
                if wants_dir {
                    fs::create_dir(&path).map_err(|e| status_from_io(&e))?;
                } else {
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&path)
                        .map_err(|e| status_from_io(&e))?;
                }
                CreateAction::CREATED
            }
        };

        let metadata = fs::metadata(&path).map_err(|e| status_from_io(&e))?;
        let is_dir = metadata.is_dir();
        if action == CreateAction::CREATED {
            self.changes.one(&path, FileAction::ADDED, name_filter(is_dir));
        } else if action != CreateAction::OPENED {
            self.changes.one(
                &path,
                FileAction::MODIFIED,
                CompletionFilter::SIZE | CompletionFilter::LAST_WRITE,
            );
        }
        if delete_on_close && is_dir {
            if relative.is_empty() {
                return Err(NtStatus::ACCESS_DENIED.into());
            }
            let mut entries = fs::read_dir(&path).map_err(|e| status_from_io(&e))?;
            if entries.next().is_some() {
                return Err(NtStatus::DIRECTORY_NOT_EMPTY.into());
            }
        }
        let file = if is_dir {
            None
        } else {
            let writable = access.intersects(AccessMask::FILE_WRITE_DATA | AccessMask::FILE_APPEND_DATA);
            let file = OpenOptions::new()
                .read(true)
                .write(writable)
                .open(&path)
                .map_err(|e| status_from_io(&e))?;
            Some(file)
        };

        let attributes = Attributes::from_metadata(&metadata, &relative);
        let mut contexts = Vec::new();
        if find_create_context(&request.contexts, CreateContext::QUERY_MAXIMAL_ACCESS).is_some() {
            let maximal = if share.read_only {
                AccessMask::FILE_GENERIC_READ | AccessMask::FILE_EXECUTE
            } else {
                AccessMask::FILE_ALL_ACCESS
            };
            let mut data = Vec::with_capacity(8);
            data.extend_from_slice(&0u32.to_le_bytes());
            data.extend_from_slice(&maximal.bits().to_le_bytes());
            contexts.push(CreateContext::new(CreateContext::QUERY_MAXIMAL_ACCESS, data));
        }

        let id = next_file_id();
        let file_id = FileId {
            persistent: id,
            volatile: id,
        };
        let encrypt = tree_encrypt || self.session(session_id)?.encrypt_data;
        let (oplock_level, lease) = if is_dir {
            (OplockLevel::NONE, None)
        } else {
            let info = OpenInfo {
                owner: Owner {
                    connection: self.id,
                    file: id,
                },
                session_id,
                file_id,
                client_guid,
                encrypt,
            };
            self.oplocks.grant(&path, info, requested)
        };
        if let Some(lease) = lease {
            contexts.push(CreateContext::new(CreateContext::REQUEST_LEASE, lease.encode()));
        }
        // Durable when asked for, with a batch oplock or handle caching ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10).
        let caching_allows =
            oplock_level == OplockLevel::BATCH || lease.is_some_and(|lease| lease.state.contains(LeaseState::HANDLE));
        let durable = match durable {
            DurableRequest::V1 | DurableRequest::V2(_) if is_dir || !caching_allows => None,
            DurableRequest::V1 => {
                contexts.push(CreateContext::new(
                    CreateContext::DURABLE_HANDLE_REQUEST,
                    durable_response_v1(),
                ));
                Some((None, self.config.durable_handle_timeout))
            }
            DurableRequest::V2(request) => {
                let timeout = match request.timeout_ms {
                    0 => self.config.durable_handle_timeout,
                    ms => Duration::from_millis(u64::from(ms)).min(MAX_DURABLE_TIMEOUT),
                };
                let response = DurableResponseV2 {
                    timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
                    persistent: false,
                };
                contexts.push(CreateContext::new(
                    CreateContext::DURABLE_HANDLE_REQUEST_V2,
                    response.encode(),
                ));
                Some((Some(request.create_guid), timeout))
            }
            DurableRequest::None | DurableRequest::Reconnect { .. } => None,
        };
        let user = self.session(session_id)?.user.clone();
        let durable = durable.map(|(create_guid, timeout)| DurableInfo {
            create_guid,
            timeout,
            user,
            share: share.name.clone(),
            client_guid,
            lease_key: lease.map(|lease| lease.key),
        });
        let owner = self.id;
        self.session(session_id)?.opens.insert(
            id,
            Open {
                tree_id,
                persistent: id,
                durable,
                owner,
                path,
                relative,
                file,
                is_dir,
                access,
                delete_on_close,
                search: None,
                pipe: None,
                watch: None,
            },
        );

        let mut reply = Reply::ok(ResponseBody::Create(CreateResponse {
            oplock_level,
            flags: CreateResponseFlags::empty(),
            create_action: action,
            creation_time: attributes.creation_time,
            last_access_time: attributes.last_access_time,
            last_write_time: attributes.last_write_time,
            change_time: attributes.change_time,
            allocation_size: attributes.allocation_size,
            end_of_file: attributes.end_of_file,
            file_attributes: attributes.file_attributes,
            file_id,
            contexts,
        }));
        reply.file_id = Some(file_id);
        Ok(reply)
    }

    /// The durable handle contexts of a CREATE ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.7, 3.3.5.9.10, 3.3.5.9.12).
    fn durable_request(&self, request: &CreateRequest) -> Result<DurableRequest, Fail> {
        let invalid = |_| Fail::Status(NtStatus::INVALID_PARAMETER);
        let context = |name| find_create_context(&request.contexts, name).map(|c| c.data.as_slice());
        let smb3 = self.negotiated()?.dialect.is_smb3();
        let v1 = context(CreateContext::DURABLE_HANDLE_REQUEST).is_some();
        let v1_reconnect = context(CreateContext::DURABLE_HANDLE_RECONNECT)
            .map(decode_durable_reconnect_v1)
            .transpose()
            .map_err(invalid)?;
        let (v2, v2_reconnect) = if smb3 {
            (
                context(CreateContext::DURABLE_HANDLE_REQUEST_V2)
                    .map(DurableRequestV2::decode)
                    .transpose()
                    .map_err(invalid)?,
                context(CreateContext::DURABLE_HANDLE_RECONNECT_V2)
                    .map(DurableReconnectV2::decode)
                    .transpose()
                    .map_err(invalid)?,
            )
        } else {
            (None, None)
        };
        let request = match (v1, v1_reconnect, v2, v2_reconnect) {
            (_, Some(file_id), None, None) => DurableRequest::Reconnect {
                file_id,
                create_guid: None,
            },
            (false, None, None, Some(reconnect)) => DurableRequest::Reconnect {
                file_id: reconnect.file_id,
                create_guid: Some(reconnect.create_guid),
            },
            (true, None, None, None) => DurableRequest::V1,
            (false, None, Some(request), None) => DurableRequest::V2(request),
            (false, None, None, None) => DurableRequest::None,
            _ => return Err(NtStatus::INVALID_PARAMETER.into()),
        };
        Ok(match request {
            DurableRequest::V1 | DurableRequest::V2(_) if !self.config.durable_handles => DurableRequest::None,
            request => request,
        })
    }

    /// Reclaims a durable open after its connection broke ([MS-SMB2] 3.3.5.9.7, 3.3.5.9.12).
    fn reconnect_durable(
        &mut self,
        session_id: u64,
        tree_id: u32,
        share: &Share,
        request: &CreateRequest,
        file_id: FileId,
        create_guid: Option<[u8; 16]>,
    ) -> HandlerResult {
        let client_guid = self.negotiated()?.client_guid;
        let tree_encrypt = self.tree(session_id, tree_id)?.encrypt;
        let session = self.session(session_id)?;
        let (user, encrypt) = (session.user.clone(), tree_encrypt || session.encrypt_data);
        let requested = self.requested_caching(request);
        let (lease_key, lease_v2) = match requested {
            Requested::Lease(lease) => (Some(lease.key), lease.v2),
            _ => (None, false),
        };
        let oplocks = Arc::clone(&self.oplocks);
        let accept = |parked: &Parked| {
            let info = &parked.info;
            if info.create_guid != create_guid
                || !info.share.eq_ignore_ascii_case(&share.name)
                || info.lease_key != lease_key
                || (info.lease_key.is_some() && info.client_guid != client_guid)
                || !oplocks.durable_qualifies(&parked.open.path, parked.owner)
            {
                return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
            }
            if !info.user.eq_ignore_ascii_case(&user) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            Ok(())
        };
        let Parked {
            mut open,
            mut info,
            owner,
            ..
        } = match self.durable.take(file_id.persistent, accept) {
            Some(Ok(parked)) => parked,
            Some(Err(status)) => return Err(status.into()),
            None => return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into()),
        };
        let id = next_file_id();
        let file_id = FileId {
            persistent: open.persistent,
            volatile: id,
        };
        let open_info = OpenInfo {
            owner: Owner {
                connection: self.id,
                file: id,
            },
            session_id,
            file_id,
            client_guid,
            encrypt,
        };
        let metadata = fs::metadata(&open.path);
        let granted = self.oplocks.reattach(&open.path, owner, open_info, lease_v2);
        let (Ok(metadata), Some((oplock_level, lease))) = (metadata, granted) else {
            let path = open.path.clone();
            finish_open(&self.locks, &self.changes, &self.oplocks, owner.file, open);
            debug!(path = %path.display(), "durable open vanished");
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into());
        };
        debug!(path = %open.path.display(), "durable open reclaimed");
        let mut contexts = Vec::new();
        if let Some(lease) = lease {
            contexts.push(CreateContext::new(CreateContext::REQUEST_LEASE, lease.encode()));
        }
        if create_guid.is_some() {
            let response = DurableResponseV2 {
                timeout_ms: u32::try_from(info.timeout.as_millis()).unwrap_or(u32::MAX),
                persistent: false,
            };
            contexts.push(CreateContext::new(
                CreateContext::DURABLE_HANDLE_REQUEST_V2,
                response.encode(),
            ));
        } else {
            contexts.push(CreateContext::new(
                CreateContext::DURABLE_HANDLE_REQUEST,
                durable_response_v1(),
            ));
        }
        let attributes = Attributes::from_metadata(&metadata, &open.relative);
        info.client_guid = client_guid;
        open.tree_id = tree_id;
        open.owner = self.id;
        open.durable = Some(info);
        self.session(session_id)?.opens.insert(id, open);
        let mut reply = Reply::ok(ResponseBody::Create(CreateResponse {
            oplock_level,
            flags: CreateResponseFlags::empty(),
            create_action: CreateAction::OPENED,
            creation_time: attributes.creation_time,
            last_access_time: attributes.last_access_time,
            last_write_time: attributes.last_write_time,
            change_time: attributes.change_time,
            allocation_size: attributes.allocation_size,
            end_of_file: attributes.end_of_file,
            file_attributes: attributes.file_attributes,
            file_id,
            contexts,
        }));
        reply.file_id = Some(file_id);
        Ok(reply)
    }

    /// What a CREATE asks for: a lease (when the server grants them), an oplock or nothing.
    fn requested_caching(&self, request: &CreateRequest) -> Requested {
        let Some(negotiated) = self.negotiated.as_ref() else {
            return Requested::None;
        };
        match request.requested_oplock_level {
            OplockLevel::LEASE => {
                let leasing = self.config.leasing && negotiated.dialect >= Dialect::SMB_2_1;
                find_create_context(&request.contexts, CreateContext::REQUEST_LEASE)
                    .filter(|_| leasing)
                    .and_then(|context| LeaseContext::decode(&context.data).ok())
                    .map_or(Requested::None, |mut lease| {
                        lease.v2 &= negotiated.dialect.is_smb3();
                        Requested::Lease(lease)
                    })
            }
            level @ (OplockLevel::II | OplockLevel::EXCLUSIVE | OplockLevel::BATCH) => Requested::Oplock(level),
            _ => Requested::None,
        }
    }

    /// SMB2 OPLOCK_BREAK acknowledgments ([MS-SMB2] 3.3.5.22).
    pub(crate) fn oplock_break(
        &mut self,
        session_id: u64,
        tree_id: u32,
        request: &OplockBreakRequest,
    ) -> HandlerResult {
        match *request {
            OplockBreakRequest::Oplock(ack) => {
                let open = self.open(session_id, tree_id, ack.file_id)?;
                let path = open.path.clone();
                let owner = Owner {
                    connection: open.owner,
                    file: ack.file_id.volatile,
                };
                let level = self.oplocks.acknowledge_oplock(&path, owner, ack.oplock_level)?;
                Ok(Reply::ok(ResponseBody::OplockBreak(OplockBreakResponse::Oplock(
                    OplockBreak {
                        oplock_level: level,
                        file_id: ack.file_id,
                    },
                ))))
            }
            OplockBreakRequest::Lease(ack) => {
                let client_guid = self.negotiated()?.client_guid;
                let state = self.oplocks.acknowledge_lease(client_guid, ack.lease_key, ack.state)?;
                Ok(Reply::ok(ResponseBody::OplockBreak(OplockBreakResponse::Lease(
                    LeaseBreakAck {
                        lease_key: ack.lease_key,
                        state,
                    },
                ))))
            }
        }
    }

    /// Opens a named pipe of `IPC$` (only `srvsvc`).
    fn create_pipe(&mut self, session_id: u64, tree_id: u32, request: &CreateRequest) -> HandlerResult {
        if !pipe::is_known(&request.name) {
            return Err(NtStatus::OBJECT_NAME_NOT_FOUND.into());
        }
        let mut shares: Vec<ShareInfo1> = self
            .config
            .shares
            .iter()
            .map(|share| ShareInfo1 {
                name: share.name.clone(),
                share_type: rpc::STYPE_DISKTREE,
                remark: share.remark.clone(),
            })
            .collect();
        shares.push(ShareInfo1 {
            name: "IPC$".to_owned(),
            share_type: rpc::STYPE_IPC | rpc::STYPE_SPECIAL,
            remark: "Remote IPC".to_owned(),
        });
        let id = next_file_id();
        let file_id = FileId {
            persistent: id,
            volatile: id,
        };
        let owner = self.id;
        self.session(session_id)?.opens.insert(
            id,
            Open {
                tree_id,
                persistent: id,
                durable: None,
                owner,
                path: std::path::PathBuf::new(),
                relative: request.name.clone(),
                file: None,
                is_dir: false,
                access: normalize_access(request.desired_access),
                delete_on_close: false,
                search: None,
                pipe: Some(SrvsvcPipe::new(shares)),
                watch: None,
            },
        );
        let mut reply = Reply::ok(ResponseBody::Create(CreateResponse {
            oplock_level: OplockLevel::NONE,
            flags: CreateResponseFlags::empty(),
            create_action: CreateAction::OPENED,
            creation_time: FileTime::default(),
            last_access_time: FileTime::default(),
            last_write_time: FileTime::default(),
            change_time: FileTime::default(),
            allocation_size: 4096,
            end_of_file: 0,
            file_attributes: FileAttributes::NORMAL,
            file_id,
            contexts: Vec::new(),
        }));
        reply.file_id = Some(file_id);
        Ok(reply)
    }

    pub(crate) fn close(&mut self, session_id: u64, tree_id: u32, file_id: FileId, flags: CloseFlags) -> HandlerResult {
        self.open(session_id, tree_id, file_id)?;
        let open = self
            .session(session_id)?
            .opens
            .remove(&file_id.volatile)
            .ok_or(NtStatus::FILE_CLOSED)?;
        let mut response = CloseResponse::default();
        if flags.contains(CloseFlags::POSTQUERY_ATTRIB)
            && let Ok(metadata) = fs::metadata(&open.path)
        {
            {
                let attributes = Attributes::from_metadata(&metadata, &open.relative);
                response = CloseResponse {
                    flags: CloseFlags::POSTQUERY_ATTRIB,
                    creation_time: attributes.creation_time,
                    last_access_time: attributes.last_access_time,
                    last_write_time: attributes.last_write_time,
                    change_time: attributes.change_time,
                    allocation_size: attributes.allocation_size,
                    end_of_file: attributes.end_of_file,
                    file_attributes: attributes.file_attributes,
                };
            }
        }
        finish_open(&self.locks, &self.changes, &self.oplocks, file_id.volatile, open);
        Ok(Reply::ok(ResponseBody::Close(response)))
    }

    pub(crate) fn flush(&mut self, session_id: u64, tree_id: u32, file_id: FileId) -> HandlerResult {
        let open = self.open(session_id, tree_id, file_id)?;
        if let Some(file) = open.file.as_mut() {
            file.flush().map_err(|e| status_from_io(&e))?;
        }
        Ok(Reply::ok(ResponseBody::Flush))
    }

    pub(crate) fn read(&mut self, session_id: u64, tree_id: u32, request: &ReadRequest) -> HandlerResult {
        let locks = Arc::clone(&self.locks);
        let max_io = self.negotiated()?.max_io;
        if request.length > max_io {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let open = self.open(session_id, tree_id, request.file_id)?;
        if !open
            .access
            .intersects(AccessMask::FILE_READ_DATA | AccessMask::FILE_EXECUTE)
        {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if let Some(pipe) = open.pipe.as_mut() {
            let (data, more) = pipe.read(request.length as usize).ok_or(NtStatus::PIPE_EMPTY)?;
            let status = if more {
                NtStatus::BUFFER_OVERFLOW
            } else {
                NtStatus::SUCCESS
            };
            return Ok(Reply::with_status(
                status,
                ResponseBody::Read(ReadResponse {
                    data_remaining: 0,
                    data,
                }),
            ));
        }
        let owner = Owner {
            connection: open.owner,
            file: request.file_id.volatile,
        };
        if locks.conflicts(&open.path, owner, request.offset, u64::from(request.length), false) {
            return Err(NtStatus::FILE_LOCK_CONFLICT.into());
        }
        let file = open.file.as_mut().ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        file.seek(SeekFrom::Start(request.offset))
            .map_err(|e| status_from_io(&e))?;
        let mut data = vec![0u8; request.length as usize];
        let mut filled = 0;
        while filled < data.len() {
            match file.read(&mut data[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(status_from_io(&e).into()),
            }
        }
        data.truncate(filled);
        if (filled == 0 && request.length > 0) || filled < request.minimum_count as usize {
            return Err(NtStatus::END_OF_FILE.into());
        }
        Ok(Reply::ok(ResponseBody::Read(ReadResponse {
            data_remaining: 0,
            data,
        })))
    }

    pub(crate) fn write(&mut self, session_id: u64, tree_id: u32, request: &WriteRequest) -> HandlerResult {
        let (locks, changes, oplocks) = (Arc::clone(&self.locks), self.changes.clone(), Arc::clone(&self.oplocks));
        let durable = Arc::clone(&self.durable);
        let max_io = self.negotiated()?.max_io;
        if request.data.len() > max_io as usize {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let open = self.open(session_id, tree_id, request.file_id)?;
        if !open
            .access
            .intersects(AccessMask::FILE_WRITE_DATA | AccessMask::FILE_APPEND_DATA)
        {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if let Some(pipe) = open.pipe.as_mut() {
            pipe.write(&request.data);
            return Ok(Reply::ok(ResponseBody::Write(WriteResponse {
                count: u32::try_from(request.data.len()).unwrap_or(u32::MAX),
                remaining: 0,
            })));
        }
        let file = open.file.as_mut().ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
        let offset = if request.offset == u64::MAX {
            file.metadata().map_err(|e| status_from_io(&e))?.len()
        } else {
            request.offset
        };
        let owner = Owner {
            connection: open.owner,
            file: request.file_id.volatile,
        };
        if locks.conflicts(&open.path, owner, offset, request.data.len() as u64, true) {
            return Err(NtStatus::FILE_LOCK_CONFLICT.into());
        }
        let position = SeekFrom::Start(offset);
        file.seek(position).map_err(|e| status_from_io(&e))?;
        file.write_all(&request.data).map_err(|e| status_from_io(&e))?;
        oplocks.break_for_write(&open.path, owner);
        close_lost_durable(&durable, &locks, &changes, &oplocks, &open.path);
        changes.one(
            &open.path,
            FileAction::MODIFIED,
            CompletionFilter::SIZE | CompletionFilter::LAST_WRITE,
        );
        Ok(Reply::ok(ResponseBody::Write(WriteResponse {
            count: u32::try_from(request.data.len()).unwrap_or(u32::MAX),
            remaining: 0,
        })))
    }

    /// SMB2 LOCK ([MS-SMB2] 3.3.5.14). A lock that has to wait gets an interim response; the connection
    /// completes it when the range is released, or with `STATUS_CANCELLED` on CANCEL.
    pub(crate) fn lock(&mut self, header: &Header, encrypted: bool, request: &LockRequest) -> HandlerResult {
        let (session_id, tree_id) = (header.session_id, header.tree_id);
        let file_id = request.file_id;
        let open = self.open(session_id, tree_id, file_id)?;
        if open.file.is_none() {
            return Err(NtStatus::INVALID_DEVICE_REQUEST.into());
        }
        let path = open.path.clone();
        let owner = Owner {
            connection: open.owner,
            file: file_id.volatile,
        };
        let first = request.locks.first().ok_or(NtStatus::INVALID_PARAMETER)?;

        if first.flags.contains(LockFlags::UNLOCK) {
            for element in &request.locks {
                if element
                    .flags
                    .intersects(LockFlags::SHARED_LOCK | LockFlags::EXCLUSIVE_LOCK)
                {
                    return Err(NtStatus::INVALID_PARAMETER.into());
                }
                if !self.locks.unlock(&path, owner, element.offset, element.length) {
                    return Err(NtStatus::RANGE_NOT_LOCKED.into());
                }
            }
            return Ok(Reply::ok(ResponseBody::Lock));
        }

        let mut ranges = Vec::with_capacity(request.locks.len());
        for element in &request.locks {
            let shared = element.flags.contains(LockFlags::SHARED_LOCK);
            let exclusive = element.flags.contains(LockFlags::EXCLUSIVE_LOCK);
            if element.flags.contains(LockFlags::UNLOCK)
                || shared == exclusive
                || (request.locks.len() > 1 && !element.flags.contains(LockFlags::FAIL_IMMEDIATELY))
            {
                return Err(NtStatus::INVALID_PARAMETER.into());
            }
            ranges.push(Range {
                offset: element.offset,
                length: element.length,
                exclusive,
            });
        }
        if self.locks.try_lock(&path, owner, &ranges) {
            return Ok(Reply::ok(ResponseBody::Lock));
        }
        let wait = !first.flags.contains(LockFlags::FAIL_IMMEDIATELY) && !self.in_compound;
        if !wait {
            return Err(NtStatus::LOCK_NOT_GRANTED.into());
        }
        let (request, reply) = self.go_async(header, Command::Lock, file_id, encrypted);
        self.pending_locks.push(PendingLock {
            request,
            owner,
            path,
            range: ranges[0],
        });
        Ok(reply)
    }

    /// SMB2 CHANGE_NOTIFY ([MS-SMB2] 3.3.5.19). The first request on a directory handle starts watching it;
    /// changes are buffered between requests. A request with nothing to report yet gets an interim response
    /// and completes when changes come, when the handle is closed (`STATUS_NOTIFY_CLEANUP`) or on CANCEL.
    pub(crate) fn change_notify(
        &mut self,
        header: &Header,
        encrypted: bool,
        request: &ChangeNotifyRequest,
    ) -> HandlerResult {
        let in_compound = self.in_compound;
        let seq = self.changes.seq();
        let open = self.open(header.session_id, header.tree_id, request.file_id)?;
        if !open.is_dir || open.pipe.is_some() {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if !open.access.contains(AccessMask::FILE_LIST_DIRECTORY) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let recursive = request.flags.contains(ChangeNotifyFlags::WATCH_TREE);
        let watch = open
            .watch
            .get_or_insert_with(|| Watch::new(open.path.clone(), recursive, request.completion_filter).since(seq));
        watch.recursive = recursive;
        watch.filter = request.completion_filter;
        if watch.has_news() {
            let (status, body) = notify_response(watch, request.output_buffer_length);
            return Ok(Reply::with_status(status, body));
        }
        if in_compound {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        let (pending, reply) = self.go_async(header, Command::ChangeNotify, request.file_id, encrypted);
        self.pending_notifies.push(PendingNotify {
            request: pending,
            output_buffer_length: request.output_buffer_length,
        });
        Ok(reply)
    }

    /// FSCTL_DFS_GET_REFERRALS ([MS-DFSC] 3.2.5.5): a link referral for paths under a link, else a root
    /// referral to the share itself.
    fn dfs_referral(&self, request: &IoctlRequest) -> HandlerResult {
        let input = DfsReferralRequest::decode(&request.input).map_err(|_| NtStatus::INVALID_PARAMETER)?;
        if input.max_referral_level < 3 {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        let version = input.max_referral_level.min(dfs::MAX_REFERRAL_LEVEL);
        let components: Vec<&str> = input.request_file_name.split('\\').filter(|c| !c.is_empty()).collect();
        let [server, share_name, rest @ ..] = components.as_slice() else {
            return Err(NtStatus::NOT_FOUND.into());
        };
        let share = self
            .config
            .find_share(share_name)
            .filter(|s| s.is_dfs())
            .ok_or(NtStatus::NOT_FOUND)?;
        let (consumed, server_type, header_flags, targets) = match share.find_link(rest) {
            Some((link, depth)) => (2 + depth, 0, ReferralHeaderFlags::STORAGE_SERVERS, link.targets.clone()),
            None => (
                2,
                dfs::SERVER_TYPE_ROOT,
                ReferralHeaderFlags::REFERRAL_SERVERS | ReferralHeaderFlags::STORAGE_SERVERS,
                vec![format!("\\{server}\\{}", share.name)],
            ),
        };
        let dfs_path = format!("\\{}", components[..consumed].join("\\"));
        let referrals = targets
            .into_iter()
            .enumerate()
            .map(|(index, target)| DfsReferral {
                version,
                server_type,
                flags: if version == 4 && index == 0 {
                    ReferralEntryFlags::TARGET_SET_BOUNDARY
                } else {
                    ReferralEntryFlags::empty()
                },
                time_to_live: 300,
                dfs_path: dfs_path.clone(),
                dfs_alternate_path: dfs_path.clone(),
                network_address: target,
                expanded_names: Vec::new(),
            })
            .collect();
        let output = DfsReferralResponse {
            path_consumed: u16::try_from(dfs_path.encode_utf16().count() * 2).unwrap_or(u16::MAX),
            header_flags,
            referrals,
        }
        .encode()
        .map_err(|_| NtStatus::INVALID_PARAMETER)?;
        if output.len() > request.max_output_response as usize {
            return Err(NtStatus::BUFFER_TOO_SMALL.into());
        }
        Ok(Reply::ok(ResponseBody::Ioctl(IoctlResponse {
            ctl_code: request.ctl_code,
            file_id: request.file_id,
            input: Vec::new(),
            output,
        })))
    }

    pub(crate) fn ioctl(&mut self, session_id: u64, tree_id: u32, request: &IoctlRequest) -> HandlerResult {
        match request.ctl_code {
            fsctl::VALIDATE_NEGOTIATE_INFO => {
                let negotiated = self.negotiated()?;
                if negotiated.dialect == Dialect::SMB_3_1_1 {
                    return Err(Fail::Disconnect("VALIDATE_NEGOTIATE_INFO on 3.1.1"));
                }
                let info = ValidateNegotiateInfoRequest::decode(&request.input)
                    .map_err(|_| Fail::Disconnect("malformed VALIDATE_NEGOTIATE_INFO"))?;
                let matches = info.capabilities == negotiated.client_capabilities
                    && info.guid == negotiated.client_guid
                    && info.security_mode == negotiated.client_security_mode
                    && info.dialects == negotiated.client_dialects;
                if !matches {
                    return Err(Fail::Disconnect("VALIDATE_NEGOTIATE_INFO mismatch"));
                }
                let output = ValidateNegotiateInfoResponse {
                    capabilities: negotiated.server_capabilities,
                    guid: self.config.server_guid,
                    security_mode: negotiated.server_security_mode,
                    dialect: negotiated.dialect,
                }
                .encode();
                Ok(Reply::ok(ResponseBody::Ioctl(IoctlResponse {
                    ctl_code: request.ctl_code,
                    file_id: request.file_id,
                    input: Vec::new(),
                    output,
                })))
            }
            fsctl::DFS_GET_REFERRALS => self.dfs_referral(request),
            fsctl::QUERY_NETWORK_INTERFACE_INFO => self.network_interfaces(request),
            fsctl::PIPE_TRANSCEIVE => {
                let open = self.open(session_id, tree_id, request.file_id)?;
                let pipe = open.pipe.as_mut().ok_or(NtStatus::INVALID_DEVICE_REQUEST)?;
                pipe.write(&request.input);
                let (output, more) = pipe.read(request.max_output_response as usize).unwrap_or_default();
                let status = if more {
                    NtStatus::BUFFER_OVERFLOW
                } else {
                    NtStatus::SUCCESS
                };
                Ok(Reply::with_status(
                    status,
                    ResponseBody::Ioctl(IoctlResponse {
                        ctl_code: request.ctl_code,
                        file_id: request.file_id,
                        input: Vec::new(),
                        output,
                    }),
                ))
            }
            _ => {
                if request.file_id != FileId::RELATED {
                    self.open(session_id, tree_id, request.file_id)?;
                }
                Err(NtStatus::NOT_SUPPORTED.into())
            }
        }
    }

    pub(crate) fn query_directory(
        &mut self,
        session_id: u64,
        tree_id: u32,
        request: &QueryDirectoryRequest,
    ) -> HandlerResult {
        let max_io = self.negotiated()?.max_io;
        let class = request.file_information_class;
        if !DirectoryEntry::supports(class) {
            return Err(NtStatus::INVALID_INFO_CLASS.into());
        }
        let open = self.open(session_id, tree_id, request.file_id)?;
        if !open.is_dir {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        if !open.access.contains(AccessMask::FILE_LIST_DIRECTORY) {
            return Err(NtStatus::ACCESS_DENIED.into());
        }

        let pattern = if request.pattern.is_empty() {
            "*".to_owned()
        } else {
            request.pattern.clone()
        };
        let restart = request
            .flags
            .intersects(QueryDirectoryFlags::RESTART_SCANS | QueryDirectoryFlags::REOPEN)
            || open
                .search
                .as_ref()
                .is_none_or(|s| s.pattern != pattern && !request.pattern.is_empty());
        let first = restart;
        if restart {
            let entries = list_directory(open, &pattern)?;
            open.search = Some(Search {
                pattern,
                entries,
                position: 0,
            });
        }
        let Some(search) = open.search.as_mut() else {
            return Err(NtStatus::INVALID_PARAMETER.into());
        };

        let remaining = &search.entries[search.position..];
        if remaining.is_empty() {
            let status = if first {
                NtStatus::NO_SUCH_FILE
            } else {
                NtStatus::NO_MORE_FILES
            };
            return Err(status.into());
        }
        let remaining = if request.flags.contains(QueryDirectoryFlags::RETURN_SINGLE_ENTRY) {
            &remaining[..1]
        } else {
            remaining
        };
        let max_len = request.output_buffer_length.min(max_io) as usize;
        let (buffer, count) = DirectoryEntry::encode_list(class, remaining, max_len).map_err(encode_failed)?;
        if count == 0 {
            return Err(NtStatus::INFO_LENGTH_MISMATCH.into());
        }
        search.position += count;
        Ok(Reply::ok(ResponseBody::QueryDirectory(OutputBufferResponse { buffer })))
    }

    pub(crate) fn query_info(&mut self, session_id: u64, tree_id: u32, request: &QueryInfoRequest) -> HandlerResult {
        let max_io = self.negotiated()?.max_io;
        let share_name = self
            .tree(session_id, tree_id)?
            .share
            .as_ref()
            .map(|s| s.name.clone())
            .unwrap_or_default();
        let open = self.open(session_id, tree_id, request.file_id)?;
        let metadata = fs::metadata(&open.path).map_err(|e| status_from_io(&e))?;
        let attributes = Attributes::from_metadata(&metadata, &open.relative);

        // Variable-size classes are truncated with STATUS_BUFFER_OVERFLOW; fixed-size ones fail.
        let (buffer, variable) = match request.info_type {
            InfoType::FILE => {
                let class = FileInformationClass(request.file_info_class);
                let buffer = match class {
                    FileInformationClass::BASIC => info_buffer(|b| {
                        attributes.basic().encode(b);
                        Ok(())
                    })?,
                    FileInformationClass::STANDARD => info_buffer(|b| {
                        attributes.standard(open.delete_on_close).encode(b);
                        Ok(())
                    })?,
                    FileInformationClass::INTERNAL => attributes.file_id.to_le_bytes().to_vec(),
                    FileInformationClass::EA | FileInformationClass::MODE | FileInformationClass::ALIGNMENT => {
                        0u32.to_le_bytes().to_vec()
                    }
                    FileInformationClass::ACCESS => open.access.bits().to_le_bytes().to_vec(),
                    FileInformationClass::POSITION => 0u64.to_le_bytes().to_vec(),
                    FileInformationClass::NETWORK_OPEN => info_buffer(|b| {
                        attributes.network_open().encode(b);
                        Ok(())
                    })?,
                    FileInformationClass::ATTRIBUTE_TAG => {
                        let mut out = attributes.file_attributes.bits().to_le_bytes().to_vec();
                        out.extend_from_slice(&0u32.to_le_bytes());
                        out
                    }
                    FileInformationClass::NAME => {
                        let name = ironsmb_core::utf16le(&format!("\\{}", open.relative));
                        let mut out = u32::try_from(name.len()).unwrap_or(0).to_le_bytes().to_vec();
                        out.extend_from_slice(&name);
                        return finish_query(out, true, request.output_buffer_length.min(max_io), 4);
                    }
                    FileInformationClass::ALL => {
                        let all = FileAllInformation {
                            basic: attributes.basic(),
                            standard: attributes.standard(open.delete_on_close),
                            index_number: attributes.file_id,
                            ea_size: 0,
                            access_flags: open.access,
                            current_byte_offset: 0,
                            mode: 0,
                            alignment_requirement: 0,
                            name: format!("\\{}", open.relative),
                        };
                        let buffer = info_buffer(|b| all.encode(b).map_err(encode_failed))?;
                        return finish_query(buffer, true, request.output_buffer_length.min(max_io), 100);
                    }
                    _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
                };
                (buffer, false)
            }
            InfoType::FILESYSTEM => {
                let class = FsInformationClass(request.file_info_class);
                match class {
                    FsInformationClass::VOLUME => {
                        let info = FileFsVolumeInformation {
                            volume_creation_time: FileTime::ZERO,
                            volume_serial_number: 0x1BAD_5EED,
                            supports_objects: false,
                            volume_label: share_name,
                        };
                        (info_buffer(|b| info.encode(b).map_err(encode_failed))?, true)
                    }
                    FsInformationClass::SIZE => {
                        let info = FileFsSizeInformation {
                            total_allocation_units: TOTAL_UNITS,
                            available_allocation_units: AVAILABLE_UNITS,
                            sectors_per_allocation_unit: (CLUSTER_SIZE / 512) as u32,
                            bytes_per_sector: 512,
                        };
                        (
                            info_buffer(|b| {
                                info.encode(b);
                                Ok(())
                            })?,
                            false,
                        )
                    }
                    FsInformationClass::FULL_SIZE => {
                        let info = FileFsFullSizeInformation {
                            total_allocation_units: TOTAL_UNITS,
                            caller_available_allocation_units: AVAILABLE_UNITS,
                            actual_available_allocation_units: AVAILABLE_UNITS,
                            sectors_per_allocation_unit: (CLUSTER_SIZE / 512) as u32,
                            bytes_per_sector: 512,
                        };
                        (
                            info_buffer(|b| {
                                info.encode(b);
                                Ok(())
                            })?,
                            false,
                        )
                    }
                    FsInformationClass::ATTRIBUTE => {
                        let info = FileFsAttributeInformation {
                            file_system_attributes: FILE_SYSTEM_ATTRIBUTES,
                            maximum_component_name_length: 255,
                            file_system_name: "NTFS".to_owned(),
                        };
                        (info_buffer(|b| info.encode(b).map_err(encode_failed))?, true)
                    }
                    FsInformationClass::DEVICE => {
                        // FILE_DEVICE_DISK, no characteristics.
                        let mut out = 7u32.to_le_bytes().to_vec();
                        out.extend_from_slice(&0u32.to_le_bytes());
                        (out, false)
                    }
                    _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
                }
            }
            _ => return Err(NtStatus::NOT_SUPPORTED.into()),
        };
        let minimum = if variable { 0 } else { buffer.len() };
        finish_query(buffer, variable, request.output_buffer_length.min(max_io), minimum)
    }

    pub(crate) fn set_info(&mut self, session_id: u64, tree_id: u32, request: &SetInfoRequest) -> HandlerResult {
        let share = self
            .tree(session_id, tree_id)?
            .share
            .clone()
            .ok_or(NtStatus::INVALID_HANDLE)?;
        if share.read_only {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        if request.info_type != InfoType::FILE {
            return Err(NtStatus::NOT_SUPPORTED.into());
        }
        let class = FileInformationClass(request.file_info_class);
        let mut cursor = ReadCursor::new(&request.buffer);
        let changes = self.changes.clone();
        let oplocks = Arc::clone(&self.oplocks);
        let (durable, locks) = (Arc::clone(&self.durable), Arc::clone(&self.locks));
        {
            let open = self.open(session_id, tree_id, request.file_id)?;
            match class {
                FileInformationClass::BASIC => {
                    if !open.access.contains(AccessMask::FILE_WRITE_ATTRIBUTES) {
                        return Err(NtStatus::ACCESS_DENIED.into());
                    }
                    let info = ironsmb_pdu::fscc::FileBasicInformation::decode(&mut cursor)
                        .map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
                    set_times(open, info.last_access_time, info.last_write_time)?;
                    changes.one(
                        &open.path,
                        FileAction::MODIFIED,
                        CompletionFilter::ATTRIBUTES | CompletionFilter::LAST_WRITE | CompletionFilter::LAST_ACCESS,
                    );
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::END_OF_FILE | FileInformationClass::ALLOCATION => {
                    let size = cursor.read_u64().map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
                    if !open.access.contains(AccessMask::FILE_WRITE_DATA) {
                        return Err(NtStatus::ACCESS_DENIED.into());
                    }
                    let file = open.file.as_mut().ok_or(NtStatus::INVALID_PARAMETER)?;
                    if class == FileInformationClass::END_OF_FILE {
                        file.set_len(size).map_err(|e| status_from_io(&e))?;
                        let owner = Owner {
                            connection: open.owner,
                            file: request.file_id.volatile,
                        };
                        oplocks.break_for_write(&open.path, owner);
                        close_lost_durable(&durable, &locks, &changes, &oplocks, &open.path);
                        changes.one(&open.path, FileAction::MODIFIED, CompletionFilter::SIZE);
                    }
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::DISPOSITION | FileInformationClass::DISPOSITION_EX => {
                    let delete = if class == FileInformationClass::DISPOSITION {
                        cursor.read_u8().map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)? != 0
                    } else {
                        cursor.read_u32().map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)? & 1 != 0
                    };
                    if !open.access.contains(AccessMask::DELETE) {
                        return Err(NtStatus::ACCESS_DENIED.into());
                    }
                    if delete && open.is_dir {
                        if open.relative.is_empty() {
                            return Err(NtStatus::ACCESS_DENIED.into());
                        }
                        let mut entries = fs::read_dir(&open.path).map_err(|e| status_from_io(&e))?;
                        if entries.next().is_some() {
                            return Err(NtStatus::DIRECTORY_NOT_EMPTY.into());
                        }
                    }
                    open.delete_on_close = delete;
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::POSITION | FileInformationClass::MODE => {
                    return Ok(Reply::ok(ResponseBody::SetInfo));
                }
                FileInformationClass::RENAME => {}
                _ => return Err(NtStatus::INVALID_INFO_CLASS.into()),
            }
            if !open.access.contains(AccessMask::DELETE) {
                return Err(NtStatus::ACCESS_DENIED.into());
            }
        }

        // Rename.
        let info = FileRenameInformation::decode(&mut cursor).map_err(|_| NtStatus::INFO_LENGTH_MISMATCH)?;
        if info.root_directory != 0 {
            return Err(NtStatus::INVALID_PARAMETER.into());
        }
        let (target, target_relative) = sfs::resolve(&share.path, &info.file_name)?;
        if target_relative.is_empty() {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let (source, source_relative) = {
            let open = self.open(session_id, tree_id, request.file_id)?;
            (open.path.clone(), open.relative.clone())
        };
        if source_relative.is_empty() {
            return Err(NtStatus::ACCESS_DENIED.into());
        }
        let same_file = source_relative.eq_ignore_ascii_case(&target_relative);
        if !same_file && let Ok(existing) = fs::metadata(&target) {
            {
                if !info.replace_if_exists {
                    return Err(NtStatus::OBJECT_NAME_COLLISION.into());
                }
                if existing.is_dir() {
                    return Err(NtStatus::ACCESS_DENIED.into());
                }
            }
        }
        if !target.parent().is_some_and(|p| p.is_dir()) {
            return Err(NtStatus::OBJECT_PATH_NOT_FOUND.into());
        }
        fs::rename(&source, &target).map_err(|e| status_from_io(&e))?;
        self.changes.send(
            name_filter(target.is_dir()),
            vec![
                (source, FileAction::RENAMED_OLD_NAME),
                (target.clone(), FileAction::RENAMED_NEW_NAME),
            ],
        );

        // Opens under the old path follow the rename.
        let session = self.session(session_id)?;
        let opens_on_path: Vec<u64> = session
            .opens
            .iter()
            .filter(|(_, o)| o.tree_id == tree_id)
            .map(|(id, _)| *id)
            .collect();
        for id in opens_on_path {
            let Some(open) = session.opens.get_mut(&id) else {
                continue;
            };
            if open.relative.eq_ignore_ascii_case(&source_relative) {
                open.path = target.clone();
                open.relative = target_relative.clone();
            } else if let Some(rest) = open
                .relative
                .strip_prefix(&source_relative)
                .filter(|rest| rest.starts_with('\\'))
            {
                open.relative = format!("{target_relative}{rest}");
                let (path, _) = sfs::resolve(&share.path, &open.relative)?;
                open.path = path;
            }
        }
        Ok(Reply::ok(ResponseBody::SetInfo))
    }
}

fn finish_query(mut buffer: Vec<u8>, variable: bool, max: u32, minimum: usize) -> HandlerResult {
    let max = max as usize;
    if buffer.len() <= max {
        return Ok(Reply::ok(ResponseBody::QueryInfo(OutputBufferResponse { buffer })));
    }
    if !variable || max < minimum {
        return Err(NtStatus::INFO_LENGTH_MISMATCH.into());
    }
    buffer.truncate(max);
    Ok(Reply::with_status(
        NtStatus::BUFFER_OVERFLOW,
        ResponseBody::QueryInfo(OutputBufferResponse { buffer }),
    ))
}

fn list_directory(open: &Open, pattern: &str) -> Result<Vec<DirectoryEntry>, Fail> {
    let metadata = fs::metadata(&open.path).map_err(|e| status_from_io(&e))?;
    let own = Attributes::from_metadata(&metadata, &open.relative);
    let mut entries = Vec::new();
    for dot in [".", ".."] {
        if sfs::matches_pattern(pattern, dot) {
            entries.push(own.directory_entry(dot.to_owned()));
        }
    }
    let mut children = Vec::new();
    for entry in fs::read_dir(&open.path).map_err(|e| status_from_io(&e))? {
        let entry = entry.map_err(|e| status_from_io(&e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !sfs::matches_pattern(pattern, &name) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else { continue };
        let relative = if open.relative.is_empty() {
            name.clone()
        } else {
            format!("{}\\{name}", open.relative)
        };
        children.push(Attributes::from_metadata(&metadata, &relative).directory_entry(name));
    }
    children.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    entries.extend(children);
    Ok(entries)
}

fn set_times(open: &Open, accessed: FileTime, modified: FileTime) -> Result<(), Fail> {
    // Zero means "do not change"; -1 (all bits set) means "stop updating", which is not emulated.
    let mut times = fs::FileTimes::new();
    let mut any = false;
    if let Some(time) = Some(accessed)
        .filter(|t| t.0 != 0 && t.0 != u64::MAX)
        .and_then(FileTime::to_system_time)
    {
        times = times.set_accessed(time);
        any = true;
    }
    if let Some(time) = Some(modified)
        .filter(|t| t.0 != 0 && t.0 != u64::MAX)
        .and_then(FileTime::to_system_time)
    {
        times = times.set_modified(time);
        any = true;
    }
    if !any {
        return Ok(());
    }
    if open.is_dir {
        // Directory times are left alone.
        return Ok(());
    }
    // The open's own handle may lack the right to change attributes.
    let file = OpenOptions::new()
        .write(true)
        .open(&open.path)
        .map_err(|e| status_from_io(&e))?;
    file.set_times(times).map_err(|e| status_from_io(&e).into())
}

/// Releases an open, deleting the file when it was marked for deletion.
/// DFS name normalization ([MS-DFSC] 3.2.4.1): drops the `server\share` prefix of a DFS operation, and
/// fails paths that a link covers with `STATUS_PATH_NOT_COVERED`.
fn dfs_normalize(share: &Share, name: &str, dfs_operation: bool) -> Result<String, Fail> {
    let mut components: Vec<&str> = name.split('\\').filter(|c| !c.is_empty()).collect();
    if dfs_operation && components.len() >= 2 && components[1].eq_ignore_ascii_case(&share.name) {
        components.drain(..2);
    }
    if share.find_link(&components).is_some() {
        return Err(NtStatus::PATH_NOT_COVERED.into());
    }
    Ok(components.join("\\"))
}

/// Closes the disconnected durable opens of `path` that a break left without what keeps them durable
/// ([MS-SMB2] 3.3.4.6).
pub(crate) fn close_lost_durable(
    durable: &DurableTable,
    locks: &LockTable,
    changes: &ChangeHub,
    oplocks: &OplockTable,
    path: &Path,
) {
    for parked in durable.take_where(|p| p.open.path == path && !oplocks.durable_qualifies(path, p.owner)) {
        debug!(path = %path.display(), "durable open lost its caching");
        finish_open(locks, changes, oplocks, parked.owner.file, parked.open);
    }
}

/// The longest a version 2 durable handle waits for its client ([MS-SMB2] 3.3.5.9.10).
const MAX_DURABLE_TIMEOUT: Duration = Duration::from_secs(300);

/// The durable handle part of a CREATE.
enum DurableRequest {
    None,
    V1,
    V2(DurableRequestV2),
    /// Reclaims the open with this `FileId`; a version 2 reconnection names its `CreateGuid`.
    Reconnect {
        file_id: FileId,
        create_guid: Option<[u8; 16]>,
    },
}

/// Releases the locks of an open, closes it and deletes the file when asked to.
pub(crate) fn finish_open(locks: &LockTable, changes: &ChangeHub, oplocks: &OplockTable, id: u64, open: Open) {
    locks.release(open.owner, Some(id));
    oplocks.close(
        &open.path,
        Owner {
            connection: open.owner,
            file: id,
        },
    );
    let Open {
        path,
        file,
        is_dir,
        delete_on_close,
        ..
    } = open;
    drop(file);
    if delete_on_close {
        let result = if is_dir {
            fs::remove_dir(&path)
        } else {
            fs::remove_file(&path)
        };
        match result {
            Ok(()) => changes.one(&path, FileAction::REMOVED, name_filter(is_dir)),
            Err(error) => debug!(%error, path = %path.display(), "delete on close failed"),
        }
    }
}

/// `FILE_NAME` or `DIR_NAME`.
fn name_filter(is_dir: bool) -> CompletionFilter {
    if is_dir {
        CompletionFilter::DIR_NAME
    } else {
        CompletionFilter::FILE_NAME
    }
}

/// Takes the buffered changes of a watch as a CHANGE_NOTIFY response: `STATUS_NOTIFY_ENUM_DIR` when changes
/// were lost or do not fit in `output_buffer_length`.
pub(crate) fn notify_response(watch: &mut Watch, output_buffer_length: u32) -> (NtStatus, ResponseBody) {
    let overflow = std::mem::take(&mut watch.overflow);
    let entries = std::mem::take(&mut watch.buffered);
    let buffer = if overflow {
        None
    } else {
        FileNotifyInformation::encode_list(&entries)
            .ok()
            .filter(|b| b.len() <= output_buffer_length as usize)
    };
    match buffer {
        Some(buffer) => (
            NtStatus::SUCCESS,
            ResponseBody::ChangeNotify(OutputBufferResponse { buffer }),
        ),
        None => (
            NtStatus::NOTIFY_ENUM_DIR,
            ResponseBody::ChangeNotify(OutputBufferResponse::default()),
        ),
    }
}
