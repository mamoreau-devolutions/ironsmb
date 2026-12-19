//! The NEGOTIATE exchange ([MS-SMB2] 3.2.4.2.2.2, 3.2.5.2).

use ironsmb_crypto::{Cipher, PreauthHash, SigningAlgorithm};
use ironsmb_pdu::{
    Capabilities, CipherId, Command, Dialect, HashAlgorithm, Message, NegotiateContext, NegotiateRequest,
    NegotiateResponse, ResponseBody, SecurityMode, SigningAlgorithmId,
};

use crate::config::{ClientConfig, EncryptionMode};
use crate::{ConnectorError, ConnectorResult};

/// What the client and server agreed on.
#[derive(Debug, Clone)]
pub struct ConnectionInfo {
    pub dialect: Dialect,
    pub server_guid: [u8; 16],
    pub server_capabilities: Capabilities,
    pub server_security_mode: SecurityMode,
    pub max_transact_size: u32,
    pub max_read_size: u32,
    pub max_write_size: u32,
    /// Server time at negotiation (`FILETIME`).
    pub server_system_time: u64,
    /// GSS hint of the server (usually SPNEGO `NegTokenInit2`).
    pub server_security_buffer: Vec<u8>,
    /// Encryption cipher, when the connection supports encryption.
    pub cipher: Option<Cipher>,
    pub signing_algorithm: SigningAlgorithm,
    /// Connection preauthentication integrity hash (3.1.1).
    pub preauth: PreauthHash,
    /// Signing is required by the client or the server.
    pub require_signing: bool,
    pub encryption: EncryptionMode,
    // What the client sent, for FSCTL_VALIDATE_NEGOTIATE_INFO.
    pub client_guid: [u8; 16],
    pub client_security_mode: SecurityMode,
    pub client_capabilities: Capabilities,
    pub offered_dialects: Vec<Dialect>,
    /// Server name, used for the SPN and tree connect paths.
    pub server_name: String,
    pub client_name: String,
}

impl ConnectionInfo {
    /// `true` when the server supports multi-credit requests.
    pub fn supports_large_mtu(&self) -> bool {
        self.dialect != Dialect::SMB_2_0_2 && self.server_capabilities.contains(Capabilities::LARGE_MTU)
    }

    /// `true` when the server grants leases on files (SMB 2.1 and later).
    pub fn supports_leasing(&self) -> bool {
        self.dialect != Dialect::SMB_2_0_2 && self.server_capabilities.contains(Capabilities::LEASING)
    }

    /// `true` when more connections can be bound to a session (SMB 3.x multichannel).
    pub fn supports_multichannel(&self) -> bool {
        self.dialect.is_smb3() && self.server_capabilities.contains(Capabilities::MULTI_CHANNEL)
    }
}

/// Client side of the NEGOTIATE exchange.
#[derive(Debug)]
pub struct Negotiator {
    config: ClientConfig,
    server_name: String,
    request: NegotiateRequest,
    preauth: PreauthHash,
    sent: bool,
}

impl Negotiator {
    /// `server_name` is the host name the client connects to (sent in the 3.1.1 net name context).
    pub fn new(config: ClientConfig, server_name: &str) -> ConnectorResult<Self> {
        config.validate()?;
        let mut security_mode = SecurityMode::SIGNING_ENABLED;
        if config.require_signing {
            security_mode |= SecurityMode::SIGNING_REQUIRED;
        }
        let mut capabilities = Capabilities::empty();
        if config.dialects.iter().any(|d| *d >= Dialect::SMB_2_1) {
            capabilities |= Capabilities::LARGE_MTU | Capabilities::LEASING;
        }
        if config.encryption != EncryptionMode::Disabled && config.dialects.iter().any(|d| d.is_smb3()) {
            capabilities |= Capabilities::ENCRYPTION;
        }
        if config.dialects.iter().any(|d| d.is_smb3()) {
            capabilities |= Capabilities::MULTI_CHANNEL;
        }

        let mut contexts = Vec::new();
        if config.dialects.contains(&Dialect::SMB_3_1_1) {
            let mut salt = vec![0u8; 32];
            getrandom::fill(&mut salt).map_err(|_| ConnectorError::config("random generator failed"))?;
            contexts.push(NegotiateContext::PreauthIntegrity {
                hash_algorithms: vec![HashAlgorithm::SHA_512],
                salt,
            });
            if config.encryption != EncryptionMode::Disabled {
                contexts.push(NegotiateContext::Encryption {
                    ciphers: config.ciphers.iter().map(|c| c.id()).collect(),
                });
            }
            contexts.push(NegotiateContext::Signing {
                algorithms: config.signing_algorithms.iter().map(|a| a.id()).collect(),
            });
            if !server_name.is_empty() {
                contexts.push(NegotiateContext::NetName(server_name.to_owned()));
            }
        }

        let request = NegotiateRequest {
            security_mode,
            capabilities,
            client_guid: config.client_guid,
            dialects: config.dialects.clone(),
            contexts,
        };
        Ok(Self {
            config,
            server_name: server_name.to_owned(),
            request,
            preauth: PreauthHash::default(),
            sent: false,
        })
    }

    /// The request to send, with `MessageId` 0 and no session.
    pub fn request(&self) -> &NegotiateRequest {
        &self.request
    }

    /// Records the request exactly as it was written (for the preauthentication hash).
    pub fn request_sent(&mut self, message: &[u8]) {
        self.preauth.update(message);
        self.sent = true;
    }

    /// Validates the response (`message` starts at the SMB2 header) and returns the connection parameters.
    pub fn response_received(mut self, message: &[u8]) -> ConnectorResult<ConnectionInfo> {
        if !self.sent {
            return Err(ConnectorError::InvalidState(
                "NEGOTIATE response before the request was sent",
            ));
        }
        let response = Message::decode_response(message)?;
        if response.header.command() != Some(Command::Negotiate) {
            return Err(ConnectorError::protocol("expected a NEGOTIATE response"));
        }
        let body = match response.body {
            ResponseBody::Negotiate(body) => body,
            ResponseBody::Error(_) => {
                return Err(ConnectorError::Status {
                    command: Command::Negotiate,
                    status: response.header.status,
                });
            }
            _ => return Err(ConnectorError::protocol("unexpected NEGOTIATE response body")),
        };
        let NegotiateResponse {
            security_mode,
            dialect,
            server_guid,
            capabilities,
            max_transact_size,
            max_read_size,
            max_write_size,
            system_time,
            security_buffer,
            contexts,
            ..
        } = body;

        if !self.config.dialects.contains(&dialect) {
            return Err(ConnectorError::protocol(format!(
                "server selected {dialect}, which was not offered"
            )));
        }
        tracing::debug!(%dialect, ?capabilities, ?security_mode, "negotiated");

        let mut cipher = None;
        let mut signing_id = None;
        if dialect == Dialect::SMB_3_1_1 {
            self.preauth.update(message);
            let mut has_preauth = false;
            for context in &contexts {
                match context {
                    NegotiateContext::PreauthIntegrity { hash_algorithms, .. } => {
                        if hash_algorithms.as_slice() != [HashAlgorithm::SHA_512] {
                            return Err(ConnectorError::protocol("server selected an unknown preauth hash"));
                        }
                        has_preauth = true;
                    }
                    NegotiateContext::Encryption { ciphers } => match ciphers.as_slice() {
                        [CipherId::NONE] => {}
                        [id] => {
                            let selected = Cipher::from_id(*id)
                                .filter(|c| self.config.ciphers.contains(c))
                                .ok_or_else(|| ConnectorError::protocol("server selected a cipher not offered"))?;
                            cipher = Some(selected);
                        }
                        _ => return Err(ConnectorError::protocol("server must select exactly one cipher")),
                    },
                    NegotiateContext::Signing { algorithms } => match algorithms.as_slice() {
                        [id] => {
                            let selected = SigningAlgorithm::from_id(*id)
                                .filter(|a| self.config.signing_algorithms.contains(a))
                                .ok_or_else(|| {
                                    ConnectorError::protocol("server selected a signing algorithm not offered")
                                })?;
                            signing_id = Some(selected.id());
                        }
                        _ => return Err(ConnectorError::protocol("server must select one signing algorithm")),
                    },
                    _ => {}
                }
            }
            if !has_preauth {
                return Err(ConnectorError::protocol("missing preauthentication integrity context"));
            }
        } else if dialect.is_smb3()
            && capabilities.contains(Capabilities::ENCRYPTION)
            && self.config.encryption != EncryptionMode::Disabled
        {
            cipher = Some(Cipher::Aes128Ccm);
        }
        if signing_id.is_none() && dialect == Dialect::SMB_3_1_1 {
            signing_id = Some(SigningAlgorithmId::AES_CMAC);
        }

        if self.config.encryption == EncryptionMode::Required && cipher.is_none() {
            return Err(ConnectorError::protocol(
                "encryption is required but the server does not support it",
            ));
        }

        Ok(ConnectionInfo {
            dialect,
            server_guid,
            server_capabilities: capabilities,
            server_security_mode: security_mode,
            max_transact_size,
            max_read_size,
            max_write_size,
            server_system_time: system_time,
            server_security_buffer: security_buffer,
            cipher,
            signing_algorithm: SigningAlgorithm::for_dialect(dialect, signing_id),
            preauth: self.preauth,
            require_signing: self.config.require_signing || security_mode.contains(SecurityMode::SIGNING_REQUIRED),
            encryption: self.config.encryption,
            client_guid: self.request.client_guid,
            client_security_mode: self.request.security_mode,
            client_capabilities: self.request.capabilities,
            offered_dialects: self.request.dialects,
            server_name: self.server_name,
            client_name: self.config.client_name,
        })
    }
}
