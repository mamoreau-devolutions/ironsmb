//! Server configuration.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use ironsmb_crypto::{Cipher, SigningAlgorithm};
use ironsmb_pdu::Dialect;

/// A user the server accepts.
#[derive(Clone)]
pub struct User {
    /// User name, matched case-insensitively against the NTLM user name.
    pub username: String,
    /// Domain of the account: the user logs in as `user`, and also as `DOMAIN\user` when set.
    pub domain: Option<String>,
    pub password: String,
}

impl User {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            domain: None,
            password: password.into(),
        }
    }

    #[must_use]
    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = Some(domain.into());
        self
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// A disk share backed by a local directory.
#[derive(Debug, Clone)]
pub struct Share {
    /// Share name, matched case-insensitively.
    pub name: String,
    /// Directory the share exposes.
    pub path: PathBuf,
    /// Requires encryption for this share (`SMB2_SHAREFLAG_ENCRYPT_DATA`, 3.x only).
    pub encrypt: bool,
    /// Rejects writes with `STATUS_ACCESS_DENIED`.
    pub read_only: bool,
    /// Description returned by share enumeration.
    pub remark: String,
    /// Makes the share a DFS root ([MS-DFSC]), even without links.
    pub dfs_root: bool,
    /// DFS links of a DFS root share.
    pub dfs_links: Vec<DfsLink>,
}

/// A DFS link: a path of a DFS root share whose content lives elsewhere.
#[derive(Debug, Clone)]
pub struct DfsLink {
    /// Path inside the share, `\`-separated.
    pub path: String,
    /// Targets, such as `\\server\share\dir`, in order of preference.
    pub targets: Vec<String>,
}

impl Share {
    pub fn new(name: impl Into<String>, path: impl Into<PathBuf>) -> Self {
        Self {
            name: name.into(),
            path: path.into(),
            encrypt: false,
            read_only: false,
            remark: String::new(),
            dfs_root: false,
            dfs_links: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_remark(mut self, remark: impl Into<String>) -> Self {
        self.remark = remark.into();
        self
    }

    /// Makes the share a DFS root.
    #[must_use]
    pub fn dfs_root(mut self) -> Self {
        self.dfs_root = true;
        self
    }

    /// Adds a DFS link (and makes the share a DFS root): requests for `path` and below get
    /// `STATUS_PATH_NOT_COVERED`, and referrals send the client to `targets` (`\\server\share[\path]`).
    #[must_use]
    pub fn with_dfs_link<T: Into<String>>(mut self, path: &str, targets: impl IntoIterator<Item = T>) -> Self {
        let path = path
            .split(['\\', '/'])
            .filter(|c| !c.is_empty())
            .collect::<Vec<_>>()
            .join("\\");
        let targets = targets
            .into_iter()
            .map(|t| format!("\\{}", t.into().trim_start_matches(['\\', '/']).replace('/', "\\")))
            .collect();
        self.dfs_links.push(DfsLink { path, targets });
        self.dfs_root = true;
        self
    }

    /// `true` for a DFS root share.
    pub fn is_dfs(&self) -> bool {
        self.dfs_root
    }

    /// The link that covers the path made of `components`, with the number of components it spans.
    pub(crate) fn find_link(&self, components: &[&str]) -> Option<(&DfsLink, usize)> {
        self.dfs_links.iter().find_map(|link| {
            let parts: Vec<&str> = link.path.split('\\').collect();
            let covered =
                parts.len() <= components.len() && parts.iter().zip(components).all(|(a, b)| a.eq_ignore_ascii_case(b));
            covered.then_some((link, parts.len()))
        })
    }

    #[must_use]
    pub fn encrypted(mut self) -> Self {
        self.encrypt = true;
        self
    }

    #[must_use]
    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }
}

/// Server configuration.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Dialects the server accepts; it selects the highest one the client also offers.
    pub dialects: Vec<Dialect>,
    pub server_guid: [u8; 16],
    /// NetBIOS/DNS name of the server, used as the NTLM target name.
    pub computer_name: String,
    /// Requires every session to sign (`SMB2_NEGOTIATE_SIGNING_REQUIRED`).
    pub require_signing: bool,
    /// Encrypts every session (`SMB2_SESSION_FLAG_ENCRYPT_DATA`), for 3.x dialects.
    pub encrypt_sessions: bool,
    /// Ciphers in order of preference; empty disables encryption.
    pub ciphers: Vec<Cipher>,
    /// Signing algorithms in order of preference (3.1.1 negotiation).
    pub signing_algorithms: Vec<SigningAlgorithm>,
    /// Grants large MTU (multi-credit requests) for 2.1 and later.
    pub large_mtu: bool,
    /// Largest read, write and transaction, when large MTU is granted.
    pub max_io_size: u32,
    /// How long a session stays valid after it authenticates. Requests on an expired session fail with
    /// `STATUS_NETWORK_SESSION_EXPIRED` until the client reauthenticates ([MS-SMB2] 3.3.5.2.9). `None` (the
    /// default) never expires sessions.
    pub session_lifetime: Option<Duration>,
    /// Grants leases (`SMB2_GLOBAL_CAP_LEASING`) for 2.1 and later.
    pub leasing: bool,
    /// How long an open waits for the holders of an oplock or a lease to acknowledge its break, before they
    /// lose it ([MS-SMB2] 3.3.2.1: 35 seconds by default).
    pub oplock_break_timeout: Duration,
    /// Grants durable handles: opens holding a batch oplock or a lease with handle caching that survive the loss
    /// of their connection ([MS-SMB2] 3.3.5.9.6, 3.3.5.9.10).
    pub durable_handles: bool,
    /// How long a durable open waits for its client after the connection broke, unless a version 2 request
    /// asks for less (up to 300 seconds).
    pub durable_handle_timeout: Duration,
    /// Lets clients bind more connections to their SMB 3.x sessions (`SMB2_GLOBAL_CAP_MULTI_CHANNEL`).
    pub multichannel: bool,
    pub users: Vec<User>,
    pub shares: Vec<Share>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let mut server_guid = [0u8; 16];
        // A random GUID; a fixed one is good enough when no randomness is available.
        let _ = getrandom::fill(&mut server_guid);
        Self {
            dialects: Dialect::ALL.to_vec(),
            server_guid,
            computer_name: "IRONSMB-SERVER".to_owned(),
            require_signing: false,
            encrypt_sessions: false,
            ciphers: Cipher::PREFERENCE.to_vec(),
            signing_algorithms: vec![
                SigningAlgorithm::AesGmac,
                SigningAlgorithm::AesCmac,
                SigningAlgorithm::HmacSha256,
            ],
            large_mtu: true,
            max_io_size: 8 * 1024 * 1024,
            session_lifetime: None,
            leasing: true,
            oplock_break_timeout: Duration::from_secs(35),
            durable_handles: true,
            durable_handle_timeout: Duration::from_secs(60),
            multichannel: true,
            users: Vec::new(),
            shares: Vec::new(),
        }
    }
}

impl ServerConfig {
    #[must_use]
    pub fn with_user(mut self, user: User) -> Self {
        self.users.push(user);
        self
    }

    #[must_use]
    pub fn with_share(mut self, share: Share) -> Self {
        self.shares.push(share);
        self
    }

    /// Accepts only dialects between `min` and `max` (inclusive).
    #[must_use]
    pub fn with_dialect_range(mut self, min: Dialect, max: Dialect) -> Self {
        self.dialects = Dialect::ALL.into_iter().filter(|d| *d >= min && *d <= max).collect();
        self
    }

    pub(crate) fn find_share(&self, name: &str) -> Option<&Share> {
        self.shares.iter().find(|s| s.name.eq_ignore_ascii_case(name))
    }

    pub(crate) fn find_user(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.username.eq_ignore_ascii_case(name))
    }
}
