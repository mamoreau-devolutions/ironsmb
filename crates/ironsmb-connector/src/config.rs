//! Client configuration and credentials.

use core::fmt;
use core::str::FromStr;

use ironsmb_crypto::{Cipher, SigningAlgorithm};
use ironsmb_pdu::Dialect;

use crate::{ConnectorError, ConnectorResult};

/// When the client encrypts messages (SMB 3.x).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EncryptionMode {
    /// Never encrypt; sessions and shares that require encryption fail.
    Disabled,
    /// Encrypt when the server requires it for the session or the share.
    #[default]
    Auto,
    /// Encrypt every message after authentication; fail when the server does not support encryption.
    Required,
}

impl FromStr for EncryptionMode {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "disabled" | "off" | "no" | "false" => Ok(Self::Disabled),
            "auto" | "default" => Ok(Self::Auto),
            "required" | "on" | "yes" | "true" | "always" => Ok(Self::Required),
            other => Err(ConnectorError::config(format!("unknown encryption mode `{other}`"))),
        }
    }
}

/// Settings of an SMB client connection.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Dialects to offer. The server picks the highest one it supports.
    pub dialects: Vec<Dialect>,
    /// Identifies this client; random by default.
    pub client_guid: [u8; 16],
    /// Require signed messages even when the server does not.
    pub require_signing: bool,
    pub encryption: EncryptionMode,
    /// Ciphers to offer (3.1.1), most preferred first.
    pub ciphers: Vec<Cipher>,
    /// Signing algorithms to offer (3.1.1), most preferred first.
    pub signing_algorithms: Vec<SigningAlgorithm>,
    /// Workstation name sent with NTLM.
    pub client_name: String,
}

impl Default for ClientConfig {
    fn default() -> Self {
        let mut client_guid = [0u8; 16];
        // A fixed GUID only weakens multichannel and lease identification, so a random failure is not fatal.
        let _ = getrandom::fill(&mut client_guid);
        Self {
            dialects: Dialect::ALL.to_vec(),
            client_guid,
            require_signing: false,
            encryption: EncryptionMode::Auto,
            ciphers: Cipher::PREFERENCE.to_vec(),
            signing_algorithms: vec![
                SigningAlgorithm::AesGmac,
                SigningAlgorithm::AesCmac,
                SigningAlgorithm::HmacSha256,
            ],
            client_name: default_client_name(),
        }
    }
}

impl ClientConfig {
    /// Offers only dialects between `min` and `max` (inclusive).
    pub fn with_dialect_range(mut self, min: Dialect, max: Dialect) -> Self {
        self.dialects = Dialect::ALL.into_iter().filter(|d| *d >= min && *d <= max).collect();
        self
    }

    pub(crate) fn validate(&self) -> ConnectorResult<()> {
        if self.dialects.is_empty() {
            return Err(ConnectorError::config("no dialect to offer"));
        }
        if let Some(d) = self.dialects.iter().find(|d| !d.is_known()) {
            return Err(ConnectorError::config(format!("unsupported dialect {d}")));
        }
        if self.encryption == EncryptionMode::Required && !self.dialects.iter().any(|d| d.is_smb3()) {
            return Err(ConnectorError::config("encryption requires an SMB 3.x dialect"));
        }
        if self.encryption != EncryptionMode::Disabled && self.ciphers.is_empty() {
            return Err(ConnectorError::config("no cipher to offer"));
        }
        Ok(())
    }
}

fn default_client_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("IRONSMB"))
}

/// SSPI security package used for authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiPackage {
    /// SPNEGO: Kerberos, falling back to NTLM.
    #[default]
    Negotiate,
    Kerberos,
    Ntlm,
}

impl FromStr for SspiPackage {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "negotiate" | "spnego" | "auto" => Ok(Self::Negotiate),
            "kerberos" | "krb5" => Ok(Self::Kerberos),
            "ntlm" => Ok(Self::Ntlm),
            other => Err(ConnectorError::config(format!("unknown SSPI package `{other}`"))),
        }
    }
}

/// Security library that runs the SSPI exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SspiBackend {
    /// The system library when no user name is given (to log in as the current user) and the platform has one,
    /// `sspi-rs` otherwise.
    #[default]
    Auto,
    /// `sspi-rs`: portable, needs a user name and password.
    Portable,
    /// The operating system's security library: SSPI on Windows. Not available elsewhere yet (GSSAPI).
    System,
}

impl SspiBackend {
    /// `true` when this platform has a system security library.
    pub const fn system_available() -> bool {
        cfg!(windows)
    }

    /// The backend `Auto` stands for with these credentials.
    pub fn resolve(self, credentials: &Credentials) -> Self {
        match self {
            Self::Auto if credentials.username.is_empty() && Self::system_available() => Self::System,
            Self::Auto => Self::Portable,
            other => other,
        }
    }
}

impl FromStr for SspiBackend {
    type Err = ConnectorError;

    fn from_str(s: &str) -> ConnectorResult<Self> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "sspi-rs" | "sspirs" | "portable" | "rust" => Ok(Self::Portable),
            "system" | "native" | "windows" | "sspi" | "gssapi" => Ok(Self::System),
            other => Err(ConnectorError::config(format!("unknown SSPI library `{other}`"))),
        }
    }
}

/// Credentials of an SMB session.
#[derive(Clone, Default)]
pub struct Credentials {
    pub package: SspiPackage,
    /// Security library: `sspi-rs` or the system's.
    pub backend: SspiBackend,
    /// User name, as `user`, `DOMAIN\user` or `user@REALM`. With the system library, leave it empty to log in as
    /// the current user.
    pub username: String,
    pub password: String,
    /// NetBIOS domain name, when not part of `username`.
    pub domain: Option<String>,
    /// KDC address, such as `tcp://dc.example.com:88`, or a KDC proxy URL such as
    /// `https://gateway.example.com/KdcProxy` (with the `kdc-proxy` feature). When missing, the KDC is
    /// discovered.
    pub kdc_url: Option<String>,
    /// Service principal name. Defaults to `cifs/<host>`.
    pub spn: Option<String>,
}

impl Credentials {
    /// NTLM or Kerberos (Negotiate) credentials for `username` (`user`, `DOMAIN\user` or `user@REALM`).
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
            ..Self::default()
        }
    }

    /// The current Windows user, through the system security library.
    pub fn current_user() -> Self {
        Self {
            backend: SspiBackend::System,
            ..Self::default()
        }
    }

    pub fn with_package(mut self, package: SspiPackage) -> Self {
        self.package = package;
        self
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("package", &self.package)
            .field("backend", &self.backend)
            .field("username", &self.username)
            .field("password", &"***")
            .field("domain", &self.domain)
            .field("kdc_url", &self.kdc_url)
            .field("spn", &self.spn)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialect_range() {
        let config = ClientConfig::default().with_dialect_range(Dialect::SMB_2_1, Dialect::SMB_3_0_2);
        assert_eq!(
            config.dialects,
            [Dialect::SMB_2_1, Dialect::SMB_3_0, Dialect::SMB_3_0_2]
        );
        assert!(config.validate().is_ok());
        let config = ClientConfig {
            encryption: EncryptionMode::Required,
            ..ClientConfig::default().with_dialect_range(Dialect::SMB_2_0_2, Dialect::SMB_2_1)
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn parse_modes() {
        assert_eq!("Required".parse::<EncryptionMode>().unwrap(), EncryptionMode::Required);
        assert_eq!("ntlm".parse::<SspiPackage>().unwrap(), SspiPackage::Ntlm);
        assert_eq!("sspi-rs".parse::<SspiBackend>().unwrap(), SspiBackend::Portable);
        assert!(!format!("{:?}", Credentials::new("u", "secret")).contains("secret"));
    }
}
