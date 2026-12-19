use core::fmt;

use ironsmb_crypto::CryptoError;
use ironsmb_pdu::{Command, DecodeError, EncodeError, NtStatus};

/// Result type of the connector.
pub type ConnectorResult<T> = Result<T, ConnectorError>;

/// An error raised while negotiating a connection or setting up a session.
#[derive(Debug)]
#[non_exhaustive]
pub enum ConnectorError {
    /// A message from the server could not be decoded.
    Decode(DecodeError),
    /// A message for the server could not be encoded.
    Encode(EncodeError),
    /// The server answered with an error status.
    Status { command: Command, status: NtStatus },
    /// The SSPI provider (Negotiate, NTLM, Kerberos) failed.
    Sspi(sspi::Error),
    /// A function of the system security library failed with this status (`SEC_E_*` on Windows).
    SystemSspi { function: &'static str, status: i32 },
    /// Signing or encryption failed.
    Crypto(CryptoError),
    /// The configuration is invalid.
    Config(String),
    /// The server sent something that does not follow the protocol, or that could be a downgrade attack.
    Protocol(String),
    /// The state machine was used in a way its state does not allow.
    InvalidState(&'static str),
}

impl ConnectorError {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }

    pub(crate) fn config(reason: impl Into<String>) -> Self {
        Self::Config(reason.into())
    }

    /// The NTSTATUS of a [`ConnectorError::Status`] error.
    pub fn status(&self) -> Option<NtStatus> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Status { command, status } => write!(f, "{command:?} failed: {status}"),
            Self::Sspi(e) => write!(f, "SSPI error: {e}"),
            Self::SystemSspi { function, status } => {
                let text = std::io::Error::from_raw_os_error(*status).to_string();
                let text = text.split(" (os error").next().unwrap_or(&text);
                write!(f, "{function} failed with 0x{status:08X}: {text}")
            }
            Self::Crypto(e) => write!(f, "cryptographic error: {e}"),
            Self::Config(reason) => write!(f, "invalid configuration: {reason}"),
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
            Self::InvalidState(reason) => write!(f, "invalid connector state: {reason}"),
        }
    }
}

impl core::error::Error for ConnectorError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Sspi(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<DecodeError> for ConnectorError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for ConnectorError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<sspi::Error> for ConnectorError {
    fn from(e: sspi::Error) -> Self {
        Self::Sspi(e)
    }
}

impl From<CryptoError> for ConnectorError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
