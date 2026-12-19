use core::fmt;
use std::io;

use ironsmb_connector::ConnectorError;
use ironsmb_crypto::CryptoError;
use ironsmb_pdu::{Command, DecodeError, EncodeError, NtStatus};

/// Result type of the client.
pub type Result<T> = core::result::Result<T, Error>;

/// An error of the SMB client.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The transport failed.
    Io(io::Error),
    /// Negotiation or authentication failed.
    Connector(ConnectorError),
    /// The server answered with an error status.
    Status { command: Command, status: NtStatus },
    /// A message could not be decoded.
    Decode(DecodeError),
    /// A message could not be encoded.
    Encode(EncodeError),
    /// Signing or encryption failed, or a signature did not verify.
    Crypto(CryptoError),
    /// The server sent something that does not follow the protocol.
    Protocol(String),
    /// The connection is closed.
    Closed(String),
    /// A request did not complete in time.
    Timeout,
    /// The caller passed an invalid argument.
    InvalidInput(String),
    /// A remote procedure call over a named pipe failed: an RPC fault or a non-zero Win32 result.
    Rpc { operation: &'static str, code: u32 },
}

impl Error {
    pub(crate) fn protocol(reason: impl Into<String>) -> Self {
        Self::Protocol(reason.into())
    }

    /// The NTSTATUS of a server error, also for errors raised during negotiation and authentication.
    pub fn status(&self) -> Option<NtStatus> {
        match self {
            Self::Status { status, .. } => Some(*status),
            Self::Connector(e) => e.status(),
            _ => None,
        }
    }

    /// `true` when the error means the file or directory does not exist.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self.status(),
            Some(NtStatus::OBJECT_NAME_NOT_FOUND | NtStatus::OBJECT_PATH_NOT_FOUND | NtStatus::NO_SUCH_FILE)
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Connector(e) => e.fmt(f),
            Self::Status { command, status } => write!(f, "{command:?} failed: {status}"),
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Crypto(e) => write!(f, "cryptographic error: {e}"),
            Self::Protocol(reason) => write!(f, "protocol violation: {reason}"),
            Self::Closed(reason) => write!(f, "connection closed: {reason}"),
            Self::Timeout => f.write_str("request timed out"),
            Self::InvalidInput(reason) => write!(f, "invalid input: {reason}"),
            Self::Rpc { operation, code } => write!(f, "{operation} failed: 0x{code:08X}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Connector(e) => Some(e),
            Self::Decode(e) => Some(e),
            Self::Encode(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ConnectorError> for Error {
    fn from(e: ConnectorError) -> Self {
        Self::Connector(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for Error {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<CryptoError> for Error {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}
