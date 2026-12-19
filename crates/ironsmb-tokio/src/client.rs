//! Connection establishment, sessions and tree connects.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use ironsmb_connector::{
    ClientConfig, ConnectionInfo, Credentials, KdcClient, Negotiator, SessionInfo, SessionSetup, SessionStep,
};
use ironsmb_pdu::dfs::{DfsReferralRequest, DfsReferralResponse};
use ironsmb_pdu::fscc::fsctl;
use ironsmb_pdu::network::NetworkInterfaceInfo;
use ironsmb_pdu::{
    Command, Dialect, FileId, HeaderFlags, IoctlFlags, IoctlRequest, NtStatus, RequestBody, ResponseBody, ShareFlags,
    ShareType, TreeConnectRequest, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, ToSocketAddrs};

use crate::connection::{Connection, Request, Response, SessionCrypto};
use crate::tree::Tree;
use crate::{Error, Result};

/// Largest read or write this client issues in one request.
const MAX_IO_SIZE: u32 = 8 * 1024 * 1024;
/// Largest read or write without multi-credit requests.
const SMALL_MTU: u32 = 65536;

/// Limits derived from the negotiation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub(crate) max_read: u32,
    pub(crate) max_write: u32,
    pub(crate) max_transact: u32,
}

/// An SMB connection to a server, after NEGOTIATE.
#[derive(Debug, Clone)]
pub struct Client {
    connection: Connection,
    info: Arc<ConnectionInfo>,
    limits: Limits,
    /// The configuration it negotiated with, for more channels of its sessions.
    config: Arc<ClientConfig>,
    /// The server's address, when the client connected over TCP.
    peer: Option<SocketAddr>,
}

impl Client {
    /// Connects over TCP and negotiates. `server_name` is the host name (for the SPN and the share paths).
    pub async fn connect(addr: impl ToSocketAddrs, server_name: &str, config: ClientConfig) -> Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        let peer = stream.peer_addr().ok();
        let mut client = Self::connect_stream(stream, server_name, config).await?;
        client.peer = peer;
        Ok(client)
    }

    /// Negotiates over an established transport (Direct TCP framing).
    pub async fn connect_stream<S>(stream: S, server_name: &str, config: ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let connection = Connection::start(stream);
        let kept = Arc::new(config.clone());
        let mut negotiator = Negotiator::new(config, server_name)?;
        let request = Request::new(RequestBody::Negotiate(negotiator.request().clone()));
        let mut sent_bytes = Vec::new();
        let response = connection
            .send_inspect(request, |bytes| sent_bytes = bytes.to_vec())
            .await?;
        negotiator.request_sent(&sent_bytes);
        let info = negotiator.response_received(&response.raw)?;

        let large_mtu = info.supports_large_mtu();
        connection.set_large_mtu(large_mtu);
        let cap = if large_mtu { MAX_IO_SIZE } else { SMALL_MTU };
        let limits = Limits {
            max_read: info.max_read_size.clamp(1, cap),
            max_write: info.max_write_size.clamp(1, cap),
            max_transact: info.max_transact_size.clamp(1, cap),
        };
        Ok(Self {
            connection,
            info: Arc::new(info),
            limits,
            config: kept,
            peer: None,
        })
    }

    /// What was negotiated.
    pub fn connection_info(&self) -> &ConnectionInfo {
        &self.info
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Oplock and lease breaks the server sends for the opens of this connection, from now on. The client
    /// acknowledges them itself; this tells an application to drop what it cached ([`File::caching`](crate::File::caching)
    /// shows the new state).
    pub fn breaks(&self) -> tokio::sync::broadcast::Receiver<crate::Break> {
        self.connection.subscribe_breaks()
    }

    pub fn dialect(&self) -> Dialect {
        self.info.dialect
    }

    /// Sets a timeout for each request (none by default).
    pub fn set_request_timeout(&self, timeout: Option<Duration>) {
        self.connection.set_request_timeout(timeout);
    }

    /// Sends an ECHO request.
    pub async fn echo(&self) -> Result<()> {
        self.connection
            .send(Request::new(RequestBody::Echo))
            .await?
            .check(Command::Echo)?;
        Ok(())
    }

    /// Authenticates a new session. The session keeps the credentials, to reauthenticate when the server
    /// reports that the session expired.
    pub async fn authenticate(&self, credentials: &Credentials) -> Result<Session> {
        let setup = SessionSetup::new(&self.info, credentials, Arc::new(KdcClient))?;
        let info = match self.run_session_setup(setup, None, false).await? {
            SessionStep::Established(info) => info,
            _ => return Err(Error::protocol("SESSION_SETUP ended without a session")),
        };

        let crypto = Arc::new(SessionCrypto {
            signer: info.keys.as_ref().map(|k| k.signer.clone()),
            encryption: info.keys.as_ref().and_then(|k| k.client_to_server.clone()),
            decryption: info.keys.as_ref().and_then(|k| k.server_to_client.clone()),
            signing_required: info.signing_required,
        });
        self.connection.register_session(info.session_id, Arc::clone(&crypto));
        Ok(Session {
            client: self.clone(),
            crypto,
            info: Arc::new(info),
            shared: Arc::new(SessionShared {
                credentials: std::sync::Mutex::new(credentials.clone()),
                gate: tokio::sync::RwLock::new(()),
                generation: AtomicU64::new(0),
                channels: std::sync::RwLock::new(Vec::new()),
                next_channel: AtomicUsize::new(0),
            }),
        })
    }

    /// Runs a SESSION_SETUP exchange to its end. For a reauthentication, `crypto` signs or encrypts the requests.
    async fn run_session_setup(
        &self,
        mut setup: SessionSetup,
        crypto: Option<&SessionCrypto>,
        encrypt: bool,
    ) -> Result<SessionStep> {
        let blocking = setup.may_block();
        let (returned, first) = run_sspi(setup, blocking, |s| s.start()).await;
        setup = returned;
        let mut request = first?;
        loop {
            let mut sent_bytes = Vec::new();
            let response = self
                .connection
                .send_inspect(
                    Request {
                        session_id: setup.session_id(),
                        session: crypto,
                        encrypt,
                        ..Request::new(RequestBody::SessionSetup(request))
                    },
                    |bytes| sent_bytes = bytes.to_vec(),
                )
                .await?;
            setup.request_sent(&sent_bytes);
            let raw = response.raw;
            let (returned, step) = run_sspi(setup, blocking, move |s| s.response_received(&raw)).await;
            setup = returned;
            match step? {
                SessionStep::Send(next) => request = next,
                done => return Ok(done),
            }
        }
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }
}

/// Runs an SSPI step, on a blocking thread when it may talk to the KDC.
async fn run_sspi<T, F>(mut setup: SessionSetup, blocking: bool, f: F) -> (SessionSetup, Result<T>)
where
    F: FnOnce(&mut SessionSetup) -> ironsmb_connector::ConnectorResult<T> + Send + 'static,
    T: Send + 'static,
{
    if !blocking {
        let result = f(&mut setup).map_err(Error::from);
        return (setup, result);
    }
    match tokio::task::spawn_blocking(move || {
        let result = f(&mut setup).map_err(Error::from);
        (setup, result)
    })
    .await
    {
        Ok(pair) => pair,
        Err(e) => panic!("SSPI task failed: {e}"),
    }
}

/// An authenticated session.
#[derive(Debug, Clone)]
pub struct Session {
    client: Client,
    crypto: Arc<SessionCrypto>,
    info: Arc<SessionInfo>,
    shared: Arc<SessionShared>,
}

/// State shared by the clones of a session.
#[derive(Debug)]
struct SessionShared {
    credentials: std::sync::Mutex<Credentials>,
    /// Requests take it shared; a reauthentication takes it exclusively, so that no request is sent while it
    /// runs ([MS-SMB2] 3.2.4.2.3.1).
    gate: tokio::sync::RwLock<()>,
    /// Number of successful reauthentications.
    generation: AtomicU64,
    /// Connections bound to the session after the first one ([MS-SMB2] 3.2.1.8).
    channels: std::sync::RwLock<Vec<Channel>>,
    /// Spreads requests over the channels.
    next_channel: AtomicUsize,
}

/// A connection of a session, with the keys that protect the session's messages on it.
#[derive(Debug, Clone)]
struct Channel {
    client: Client,
    crypto: Arc<SessionCrypto>,
}

impl Session {
    pub fn info(&self) -> &SessionInfo {
        &self.info
    }

    pub fn session_id(&self) -> u64 {
        self.info.session_id
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// `true` when every message of the session is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.info.encrypt_data
    }

    /// The session's application key, for protocols layered on SMB (such as DCE/RPC over named pipes).
    pub fn application_key(&self) -> Option<&[u8]> {
        self.info.keys.as_ref().map(|k| k.application_key.as_slice())
    }

    /// How many times the session was reauthenticated.
    pub fn reauthentications(&self) -> u64 {
        self.shared.generation.load(Ordering::Acquire)
    }

    /// Reauthenticates the session with its credentials ([MS-SMB2] 3.2.4.2.3.1). Requests that fail with
    /// `STATUS_NETWORK_SESSION_EXPIRED` do this by themselves, then are sent again.
    pub async fn reauthenticate(&self) -> Result<()> {
        self.reauthenticate_after(self.reauthentications(), true, None).await
    }

    /// Reauthenticates the session with other credentials of the same user (after a password change, say),
    /// which later reauthentications use. The server rejects another user. A failed reauthentication ends
    /// the session ([MS-SMB2] 3.2.5.1.9).
    pub async fn reauthenticate_with(&self, credentials: &Credentials) -> Result<()> {
        self.reauthenticate_after(self.reauthentications(), true, Some(credentials))
            .await
    }

    /// Reauthenticates unless another task already did since `generation` (and `force` is false).
    async fn reauthenticate_after(
        &self,
        generation: u64,
        force: bool,
        credentials: Option<&Credentials>,
    ) -> Result<()> {
        let _guard = self.shared.gate.write().await;
        if !force && self.reauthentications() != generation {
            return Ok(());
        }
        let credentials = match credentials {
            Some(c) => c.clone(),
            None => self
                .shared
                .credentials
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        };
        let setup = SessionSetup::reauthenticate(
            &self.client.info,
            &credentials,
            Arc::new(KdcClient),
            self.info.session_id,
        )?;
        let result = self
            .client
            .run_session_setup(setup, Some(&self.crypto), self.info.encrypt_data)
            .await;
        match result {
            Ok(SessionStep::Reauthenticated) => {
                *self.shared.credentials.lock().unwrap_or_else(PoisonError::into_inner) = credentials;
                self.shared.generation.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            Ok(_) => Err(Error::protocol("unexpected end of the reauthentication")),
            Err(error) => {
                // The server removed the session.
                self.unregister_everywhere();
                Err(error)
            }
        }
    }

    /// Sends a request of this session; after `STATUS_NETWORK_SESSION_EXPIRED`, reauthenticates and sends it
    /// again ([MS-SMB2] 3.2.5.1.9).
    pub(crate) async fn send(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
    ) -> Result<Response> {
        self.send_with_flags(body, tree_id, encrypt, payload_size, HeaderFlags::empty())
            .await
    }

    /// Like [`Session::send`], with extra header flags.
    pub(crate) async fn send_with_flags(
        &self,
        body: RequestBody,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
        flags: HeaderFlags,
    ) -> Result<Response> {
        let gate = self.shared.gate.read().await;
        let generation = self.reauthentications();
        let channel = self.next_channel();
        let mut request = self.request(&channel.crypto, Cow::Borrowed(&body), tree_id, encrypt, payload_size);
        request.flags = flags;
        let response = channel.client.connection.send(request).await?;
        drop(gate);
        if response.header.status != NtStatus::NETWORK_SESSION_EXPIRED {
            return Ok(response);
        }
        tracing::debug!(session_id = self.info.session_id, "session expired, reauthenticating");
        self.reauthenticate_after(generation, false, None).await?;
        let _gate = self.shared.gate.read().await;
        let channel = self.next_channel();
        let mut request = self.request(&channel.crypto, Cow::Owned(body), tree_id, encrypt, payload_size);
        request.flags = flags;
        channel.client.connection.send(request).await
    }

    fn request<'a>(
        &self,
        crypto: &'a SessionCrypto,
        body: Cow<'a, RequestBody>,
        tree_id: u32,
        encrypt: bool,
        payload_size: usize,
    ) -> Request<'a> {
        Request {
            body,
            session_id: self.info.session_id,
            tree_id,
            session: Some(crypto),
            encrypt: encrypt || self.info.encrypt_data,
            payload_size,
            flags: HeaderFlags::empty(),
        }
    }

    /// The first channel, through which the session was set up.
    fn primary(&self) -> Channel {
        Channel {
            client: self.client.clone(),
            crypto: Arc::clone(&self.crypto),
        }
    }

    /// The channel for the next request: the open channels take turns.
    fn next_channel(&self) -> Channel {
        let channels = self.shared.channels.read().unwrap_or_else(PoisonError::into_inner);
        if channels.is_empty() {
            return self.primary();
        }
        let primary = self.primary();
        let open: Vec<&Channel> = core::iter::once(&primary)
            .chain(channels.iter())
            .filter(|c| !c.client.connection.is_closed())
            .collect();
        if open.is_empty() {
            return primary;
        }
        let turn = self.shared.next_channel.fetch_add(1, Ordering::Relaxed);
        open[turn % open.len()].clone()
    }

    /// Number of open connections of the session (1 without multichannel).
    pub fn channel_count(&self) -> usize {
        let channels = self.shared.channels.read().unwrap_or_else(PoisonError::into_inner);
        usize::from(!self.client.connection.is_closed())
            + channels.iter().filter(|c| !c.client.connection.is_closed()).count()
    }

    /// Binds `client`, a new connection to the same server, to this session ([MS-SMB2] 3.2.4.1.7): requests
    /// then take turns on the session's connections, and the session goes on while one of them is open.
    /// `client` must have negotiated the same SMB 3.x dialect with the same [`ClientConfig`] (its
    /// `ClientGuid`), and the server must support multichannel. The session's credentials authenticate the
    /// binding.
    pub async fn bind(&self, client: &Client) -> Result<()> {
        if !self.client.info.supports_multichannel() || !client.info.supports_multichannel() {
            return Err(Error::InvalidInput(String::from(
                "the server does not support multichannel",
            )));
        }
        if client.info.dialect != self.client.info.dialect || client.info.client_guid != self.client.info.client_guid {
            return Err(Error::InvalidInput(String::from(
                "a channel must negotiate the session's dialect with the same ClientConfig",
            )));
        }
        let Some(keys) = self.info.keys.as_ref() else {
            return Err(Error::InvalidInput(String::from(
                "guest and anonymous sessions have no channels",
            )));
        };
        let _gate = self.shared.gate.read().await;
        let credentials = self
            .shared
            .credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let setup = SessionSetup::bind(
            &client.info,
            &credentials,
            Arc::new(KdcClient),
            self.info.session_id,
            keys.signer.clone(),
        )?;
        // The session's key signs the binding requests, which are never encrypted ([MS-SMB2] 3.2.4.1.1).
        let binding = SessionCrypto {
            signer: Some(keys.signer.clone()),
            encryption: None,
            decryption: None,
            signing_required: true,
        };
        let SessionStep::Bound(signer) = client.run_session_setup(setup, Some(&binding), false).await? else {
            return Err(Error::protocol("session binding ended without a channel"));
        };
        // The channel signs with its own key and encrypts with the session's.
        let crypto = Arc::new(SessionCrypto {
            signer: Some(signer),
            encryption: self.crypto.encryption.clone(),
            decryption: self.crypto.decryption.clone(),
            signing_required: self.crypto.signing_required,
        });
        client.connection.share_breaks_with(&self.client.connection);
        client
            .connection
            .register_session(self.info.session_id, Arc::clone(&crypto));
        self.shared
            .channels
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Channel {
                client: client.clone(),
                crypto,
            });
        tracing::debug!(session_id = self.info.session_id, "channel added");
        Ok(())
    }

    /// Connects to `addr` (one of [`Session::network_interfaces`], say) with the session's configuration and
    /// binds the new connection to the session (see [`Session::bind`]).
    pub async fn add_channel(&self, addr: SocketAddr) -> Result<Client> {
        let client = Client::connect(addr, &self.client.info.server_name, (*self.client.config).clone()).await?;
        self.bind(&client).await?;
        Ok(client)
    }

    /// The server's network interfaces (`FSCTL_QUERY_NETWORK_INTERFACE_INFO`, [MS-SMB2] 3.2.4.20.10), for
    /// [`Session::add_channel`]. An interface the server reports without a port gets the port of this
    /// connection (445 if unknown).
    pub async fn network_interfaces(&self) -> Result<Vec<NetworkInterfaceInfo>> {
        let ipc = self.tree_connect("IPC$").await?;
        let max_output = self.client.limits.max_transact.min(65536);
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::QUERY_NETWORK_INTERFACE_INFO,
            file_id: FileId::RELATED,
            input: Vec::new(),
            max_input_response: 0,
            max_output_response: max_output,
            flags: IoctlFlags::IS_FSCTL,
        });
        let result = self
            .send(body, ipc.tree_id(), ipc.is_encrypted(), max_output as usize)
            .await
            .and_then(|r| r.check(Command::Ioctl));
        if let Err(error) = ipc.disconnect().await {
            tracing::debug!(%error, "IPC$ disconnect failed");
        }
        let ResponseBody::Ioctl(body) = result?.body else {
            return Err(Error::protocol("unexpected IOCTL response"));
        };
        let port = self.client.peer.map_or(445, |peer| peer.port());
        let mut interfaces = NetworkInterfaceInfo::decode_list(&body.output)?;
        for interface in &mut interfaces {
            if interface.address.port() == 0 {
                interface.address.set_port(port);
            }
        }
        Ok(interfaces)
    }

    /// Forgets the session on each of its connections.
    fn unregister_everywhere(&self) {
        self.client.connection.unregister_session(self.info.session_id);
        for channel in self
            .shared
            .channels
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
        {
            channel.client.connection.unregister_session(self.info.session_id);
        }
    }

    /// Asks the server for a DFS referral ([MS-DFSC] 3.1.4.2) for `path` (`\\server\share\path`, or with one
    /// leading backslash), over `IPC$`.
    pub async fn dfs_referral(&self, path: &str) -> Result<DfsReferralResponse> {
        let request_file_name = format!("\\{}", path.trim_start_matches(['\\', '/']).replace('/', "\\"));
        let ipc = self.tree_connect("IPC$").await?;
        let max_output = self.client.limits.max_transact.min(65535);
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::DFS_GET_REFERRALS,
            file_id: FileId::RELATED,
            input: DfsReferralRequest::new(request_file_name).encode(),
            max_input_response: 0,
            max_output_response: max_output,
            flags: IoctlFlags::IS_FSCTL,
        });
        let result = self
            .send(body, ipc.tree_id(), ipc.is_encrypted(), max_output as usize)
            .await
            .and_then(|r| r.check(Command::Ioctl));
        if let Err(error) = ipc.disconnect().await {
            tracing::debug!(%error, "IPC$ disconnect failed");
        }
        match result?.body {
            ResponseBody::Ioctl(body) => Ok(DfsReferralResponse::decode(&body.output)?),
            _ => Err(Error::protocol("unexpected IOCTL response")),
        }
    }

    /// Connects to a share by name (`data`) or path (`\\server\data`).
    pub async fn tree_connect(&self, share: &str) -> Result<Tree> {
        let path = if share.starts_with("\\\\") {
            share.to_owned()
        } else {
            format!(
                "\\\\{}\\{}",
                self.client.info.server_name,
                share.trim_start_matches(['\\', '/'])
            )
        };
        let body = RequestBody::TreeConnect(TreeConnectRequest {
            flags: 0,
            path: path.clone(),
        });
        let response = self.send(body, 0, false, 0).await?.check(Command::TreeConnect)?;
        let ResponseBody::TreeConnect(body) = response.body else {
            return Err(Error::protocol("unexpected TREE_CONNECT response"));
        };
        let tree_id = response.header.tree_id;
        let encrypt = body.share_flags.contains(ShareFlags::ENCRYPT_DATA) && self.client.info.dialect.is_smb3();
        if encrypt && self.crypto.encryption.is_none() {
            return Err(Error::protocol("the share requires encryption, which is not available"));
        }
        let tree = Tree::new(self.clone(), tree_id, encrypt, body, path);

        let dialect = self.client.info.dialect;
        if (dialect == Dialect::SMB_3_0 || dialect == Dialect::SMB_3_0_2)
            && self.info.keys.is_some()
            && tree.share_type() != ShareType::PRINT
        {
            self.validate_negotiate(&tree).await?;
        }
        Ok(tree)
    }

    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.2.5.5): checks that nobody tampered with the negotiation.
    async fn validate_negotiate(&self, tree: &Tree) -> Result<()> {
        let info = &self.client.info;
        let input = ValidateNegotiateInfoRequest {
            capabilities: info.client_capabilities,
            guid: info.client_guid,
            security_mode: info.client_security_mode,
            dialects: info.offered_dialects.clone(),
        }
        .encode()?;
        let body = RequestBody::Ioctl(IoctlRequest {
            ctl_code: fsctl::VALIDATE_NEGOTIATE_INFO,
            file_id: FileId::RELATED,
            input,
            max_input_response: 0,
            max_output_response: 24,
            flags: IoctlFlags::IS_FSCTL,
        });
        let response = self.send(body, tree.tree_id(), tree.is_encrypted(), 0).await?;
        let signed_or_encrypted = response.encrypted || response.header.flags.contains(HeaderFlags::SIGNED);
        match response.body {
            ResponseBody::Ioctl(body) => {
                if !signed_or_encrypted {
                    return Err(Error::protocol("unsigned VALIDATE_NEGOTIATE_INFO response"));
                }
                let output = ValidateNegotiateInfoResponse::decode(&body.output)?;
                if output.dialect != info.dialect
                    || output.guid != info.server_guid
                    || output.security_mode != info.server_security_mode
                    || output.capabilities != info.server_capabilities
                {
                    return Err(Error::protocol(
                        "VALIDATE_NEGOTIATE_INFO mismatch: the negotiation may have been tampered with",
                    ));
                }
                Ok(())
            }
            // Servers that do not implement the FSCTL answer with a signed error.
            _ if signed_or_encrypted
                && matches!(
                    response.header.status,
                    NtStatus::NOT_SUPPORTED | NtStatus::INVALID_DEVICE_REQUEST | NtStatus::FILE_CLOSED
                ) =>
            {
                tracing::debug!(status = %response.header.status, "server does not validate the negotiation");
                Ok(())
            }
            _ => Err(Error::Status {
                command: Command::Ioctl,
                status: response.header.status,
            }),
        }
    }

    /// Logs the session off.
    pub async fn logoff(self) -> Result<()> {
        let channel = self.next_channel();
        let request = self.request(&channel.crypto, Cow::Owned(RequestBody::Logoff), 0, false, 0);
        let result = channel.client.connection.send(request).await;
        self.unregister_everywhere();
        result?.check(Command::Logoff)?;
        Ok(())
    }
}
