#![doc = include_str!("../README.md")]

mod config;
mod error;
mod negotiate;
mod session;
pub mod sspi_auth;
#[cfg(windows)]
mod system_sspi;
mod unc;

pub use config::{ClientConfig, Credentials, EncryptionMode, SspiBackend, SspiPackage};
pub use error::{ConnectorError, ConnectorResult};
pub use ironsmb_crypto as crypto;
pub use ironsmb_pdu as pdu;
pub use negotiate::{ConnectionInfo, Negotiator};
pub use session::{SessionInfo, SessionSetup, SessionStep};
pub use sspi;
pub use sspi_auth::KdcClient;
pub use unc::{UncPath, normalize_share_path};
