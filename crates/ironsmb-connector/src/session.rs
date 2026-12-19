//! The SESSION_SETUP exchange ([MS-SMB2] 3.2.4.2.3, 3.2.5.3).

use std::sync::Arc;

use ironsmb_crypto::{PreauthHash, SessionKeys};
use ironsmb_pdu::{
    Command, Dialect, HeaderFlags, Message, NtStatus, ResponseBody, SecurityMode, SessionFlags, SessionSetupRequest,
};
use sspi::network_client::NetworkClient;

use crate::config::{Credentials, EncryptionMode};
use crate::negotiate::ConnectionInfo;
use crate::sspi_auth::SspiSession;
use crate::{ConnectorError, ConnectorResult};

/// An authenticated session.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub session_id: u64,
    pub flags: SessionFlags,
    /// Signing and encryption keys; `None` for guest and anonymous sessions.
    pub keys: Option<SessionKeys>,
    /// The server or the client requires signed messages.
    pub signing_required: bool,
    /// Every message of the session must be encrypted.
    pub encrypt_data: bool,
}

impl SessionInfo {
    pub fn is_guest(&self) -> bool {
        self.flags.contains(SessionFlags::IS_GUEST)
    }

    pub fn is_anonymous(&self) -> bool {
        self.flags.contains(SessionFlags::IS_NULL)
    }
}

/// What the driver does next.
#[derive(Debug)]
pub enum SessionStep {
    /// Send this request (with the session id of [`SessionSetup::session_id`]).
    Send(SessionSetupRequest),
    /// The session is established.
    Established(SessionInfo),
    /// The reauthentication succeeded; the session keeps its keys ([MS-SMB2] 3.2.5.3.2).
    Reauthenticated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Initial,
    RequestReady,
    AwaitingResponse,
    Done,
}

/// Client side of the SESSION_SETUP exchange.
#[derive(Debug)]
pub struct SessionSetup {
    info: ConnectionInfo,
    sspi: SspiSession,
    preauth: PreauthHash,
    session_id: u64,
    state: State,
    reauthentication: bool,
}

impl SessionSetup {
    pub fn new(
        info: &ConnectionInfo,
        credentials: &Credentials,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        let target = credentials
            .spn
            .clone()
            .unwrap_or_else(|| format!("cifs/{}", info.server_name));
        let sspi = SspiSession::new(credentials, target, &info.client_name, network)?;
        Ok(Self {
            info: info.clone(),
            sspi,
            preauth: info.preauth.clone(),
            session_id: 0,
            state: State::Initial,
            reauthentication: false,
        })
    }

    /// Reauthenticates the existing session `session_id` ([MS-SMB2] 3.2.4.2.3.1), when the server answered
    /// `STATUS_NETWORK_SESSION_EXPIRED` or the application asks for it. The session keeps its keys, so the
    /// driver signs (or encrypts) these requests with them and checks the responses as for any other request.
    pub fn reauthenticate(
        info: &ConnectionInfo,
        credentials: &Credentials,
        network: Arc<dyn NetworkClient + Send + Sync>,
        session_id: u64,
    ) -> ConnectorResult<Self> {
        let mut setup = Self::new(info, credentials, network)?;
        setup.session_id = session_id;
        setup.reauthentication = true;
        Ok(setup)
    }

    /// `true` for a reauthentication.
    pub fn is_reauthentication(&self) -> bool {
        self.reauthentication
    }

    /// `true` when the SSPI steps may block (Kerberos talking to the KDC): run them on a blocking thread.
    pub fn may_block(&self) -> bool {
        self.sspi.may_block()
    }

    /// Session id to put in the header of the next request (zero for the first one).
    pub fn session_id(&self) -> u64 {
        self.session_id
    }

    fn request(&mut self, token: Vec<u8>) -> SessionSetupRequest {
        self.state = State::RequestReady;
        let mut security_mode = SecurityMode::SIGNING_ENABLED;
        if self.info.require_signing {
            security_mode |= SecurityMode::SIGNING_REQUIRED;
        }
        SessionSetupRequest {
            security_mode,
            security_buffer: token,
            ..SessionSetupRequest::default()
        }
    }

    /// Produces the first request. May block (see [`SessionSetup::may_block`]).
    pub fn start(&mut self) -> ConnectorResult<SessionSetupRequest> {
        if self.state != State::Initial {
            return Err(ConnectorError::InvalidState("session setup already started"));
        }
        let output = self.sspi.step(None)?;
        Ok(self.request(output.token))
    }

    /// Records a request exactly as it was written.
    pub fn request_sent(&mut self, message: &[u8]) {
        if self.info.dialect == Dialect::SMB_3_1_1 {
            self.preauth.update(message);
        }
        self.state = State::AwaitingResponse;
    }

    /// Processes a response (`message` starts at its SMB2 header). May block (see [`SessionSetup::may_block`]).
    pub fn response_received(&mut self, message: &[u8]) -> ConnectorResult<SessionStep> {
        if self.state != State::AwaitingResponse {
            return Err(ConnectorError::InvalidState("no SESSION_SETUP request outstanding"));
        }
        let response = Message::decode_response(message)?;
        if response.header.command() != Some(Command::SessionSetup) {
            return Err(ConnectorError::protocol("expected a SESSION_SETUP response"));
        }
        if self.session_id == 0 {
            self.session_id = response.header.session_id;
        } else if response.header.session_id != self.session_id {
            return Err(ConnectorError::protocol("SESSION_SETUP response for another session"));
        }
        let status = response.header.status;
        let body = match response.body {
            ResponseBody::SessionSetup(body) => body,
            _ => {
                return Err(ConnectorError::Status {
                    command: Command::SessionSetup,
                    status,
                });
            }
        };

        if status == NtStatus::MORE_PROCESSING_REQUIRED {
            if self.info.dialect == Dialect::SMB_3_1_1 {
                self.preauth.update(message);
            }
            let output = self.sspi.step(Some(&body.security_buffer))?;
            if output.token.is_empty() {
                return Err(ConnectorError::protocol(
                    "the server expects more authentication data but SSPI produced none",
                ));
            }
            return Ok(SessionStep::Send(self.request(output.token)));
        }
        if status != NtStatus::SUCCESS {
            return Err(ConnectorError::Status {
                command: Command::SessionSetup,
                status,
            });
        }

        // The final token (SPNEGO accept-completed with mechListMIC, Kerberos AP-REP) completes the context.
        if !self.sspi.is_complete() && !body.security_buffer.is_empty() {
            self.sspi.step(Some(&body.security_buffer))?;
        }
        self.state = State::Done;
        if self.reauthentication {
            if !self.sspi.is_complete() {
                return Err(ConnectorError::protocol(
                    "the reauthentication did not complete the security context",
                ));
            }
            tracing::debug!(session_id = self.session_id, "session reauthenticated");
            return Ok(SessionStep::Reauthenticated);
        }

        let flags = body.session_flags;
        let unauthenticated = flags.intersects(SessionFlags::IS_GUEST | SessionFlags::IS_NULL);
        let keys = if unauthenticated {
            None
        } else {
            let gss_key = self.sspi.session_key()?;
            if gss_key.is_empty() {
                return Err(ConnectorError::protocol("the security context has no session key"));
            }
            Some(SessionKeys::derive(
                self.info.dialect,
                &gss_key,
                Some(&self.preauth),
                self.info.cipher,
                self.info.signing_algorithm,
            ))
        };

        if let Some(keys) = &keys {
            if response.header.flags.contains(HeaderFlags::SIGNED) {
                if !keys.signer.verify(message) {
                    return Err(ConnectorError::protocol(
                        "invalid signature on the final SESSION_SETUP response (wrong password or tampering)",
                    ));
                }
            } else if self.info.dialect == Dialect::SMB_3_1_1 {
                return Err(ConnectorError::protocol(
                    "the final SESSION_SETUP response is not signed",
                ));
            }
        }

        let encrypt_data = keys.is_some()
            && (flags.contains(SessionFlags::ENCRYPT_DATA) || self.info.encryption == EncryptionMode::Required);
        if encrypt_data {
            if self.info.encryption == EncryptionMode::Disabled {
                return Err(ConnectorError::protocol(
                    "the server requires encryption, which is disabled",
                ));
            }
            if keys.as_ref().is_none_or(|k| k.client_to_server.is_none()) {
                return Err(ConnectorError::protocol(
                    "the session requires encryption but no cipher was negotiated",
                ));
            }
        }
        if unauthenticated && self.info.require_signing {
            return Err(ConnectorError::protocol(
                "guest or anonymous session, but signing is required",
            ));
        }

        tracing::debug!(
            session_id = self.session_id,
            ?flags,
            encrypt_data,
            "session established"
        );
        Ok(SessionStep::Established(SessionInfo {
            session_id: self.session_id,
            flags,
            signing_required: self.info.require_signing && !unauthenticated,
            encrypt_data,
            keys,
        }))
    }
}
