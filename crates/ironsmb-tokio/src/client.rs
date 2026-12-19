//! Connection establishment, sessions and tree connects.

use std::sync::Arc;
use std::time::Duration;

use ironsmb_connector::{
    ClientConfig, ConnectionInfo, Credentials, KdcClient, Negotiator, SessionInfo, SessionSetup, SessionStep,
};
use ironsmb_pdu::fscc::fsctl;
use ironsmb_pdu::{
    Command, Dialect, FileId, IoctlFlags, IoctlRequest, NtStatus, RequestBody, ResponseBody, ShareFlags, ShareType,
    TreeConnectRequest, ValidateNegotiateInfoRequest, ValidateNegotiateInfoResponse,
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, ToSocketAddrs};

use crate::connection::{Connection, Request, SessionCrypto};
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
}

impl Client {
    /// Connects over TCP and negotiates. `server_name` is the host name (for the SPN and the share paths).
    pub async fn connect(addr: impl ToSocketAddrs, server_name: &str, config: ClientConfig) -> Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Self::connect_stream(stream, server_name, config).await
    }

    /// Negotiates over an established transport (Direct TCP framing).
    pub async fn connect_stream<S>(stream: S, server_name: &str, config: ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let connection = Connection::start(stream);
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
        })
    }

    /// What was negotiated.
    pub fn connection_info(&self) -> &ConnectionInfo {
        &self.info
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

    /// Authenticates a new session.
    pub async fn authenticate(&self, credentials: &Credentials) -> Result<Session> {
        let mut setup = SessionSetup::new(&self.info, credentials, Arc::new(KdcClient))?;
        let blocking = setup.may_block();

        let (returned, first) = run_sspi(setup, blocking, |s| s.start()).await;
        setup = returned;
        let mut request = first?;
        let info = loop {
            let mut sent_bytes = Vec::new();
            let response = self
                .connection
                .send_inspect(
                    Request {
                        session_id: setup.session_id(),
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
                SessionStep::Established(info) => break info,
            }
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
        })
    }

    pub(crate) fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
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

    pub(crate) fn request(&self, body: RequestBody, tree_id: u32, encrypt: bool, payload_size: usize) -> Request<'_> {
        Request {
            body,
            session_id: self.info.session_id,
            tree_id,
            session: Some(&self.crypto),
            encrypt: encrypt || self.info.encrypt_data,
            payload_size,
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
        let request = self.request(
            RequestBody::TreeConnect(TreeConnectRequest {
                flags: 0,
                path: path.clone(),
            }),
            0,
            false,
            0,
        );
        let response = self
            .client
            .connection
            .send(request)
            .await?
            .check(Command::TreeConnect)?;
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
        let request = self.request(
            RequestBody::Ioctl(IoctlRequest {
                ctl_code: fsctl::VALIDATE_NEGOTIATE_INFO,
                file_id: FileId::RELATED,
                input,
                max_input_response: 0,
                max_output_response: 24,
                flags: IoctlFlags::IS_FSCTL,
            }),
            tree.tree_id(),
            tree.is_encrypted(),
            0,
        );
        let response = self.client.connection.send(request).await?;
        let signed_or_encrypted =
            response.encrypted || response.header.flags.contains(ironsmb_pdu::HeaderFlags::SIGNED);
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
        let request = self.request(RequestBody::Logoff, 0, false, 0);
        let result = self.client.connection.send(request).await;
        self.client.connection.unregister_session(self.info.session_id);
        result?.check(Command::Logoff)?;
        Ok(())
    }
}
