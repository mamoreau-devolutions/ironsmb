//! DFS path resolution ([MS-DFSC] 3.1.4): follows referrals from a DFS namespace to the share that holds a
//! path, possibly on another server.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use ironsmb_connector::{ClientConfig, Credentials, UncPath};
use ironsmb_pdu::NtStatus;

use crate::client::{Client, Session};
use crate::tree::Tree;
use crate::{Error, Result};

/// Referrals followed before giving up (a namespace may link to another namespace).
const MAX_HOPS: usize = 8;

type AddressResolver = dyn Fn(&str) -> String + Send + Sync;

/// Resolves UNC paths through DFS namespaces, reusing one authenticated session per server.
pub struct DfsResolver {
    credentials: Credentials,
    config: ClientConfig,
    address: Arc<AddressResolver>,
    sessions: tokio::sync::Mutex<HashMap<String, Session>>,
}

impl fmt::Debug for DfsResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DfsResolver").finish_non_exhaustive()
    }
}

/// Where a UNC path lives once its DFS links are followed.
#[derive(Debug, Clone)]
pub struct ResolvedPath {
    /// The share that holds the path.
    pub tree: Tree,
    /// The path inside [`ResolvedPath::tree`] (empty for its root).
    pub path: String,
    /// The final UNC path, `\\server\share\path`.
    pub unc: String,
}

impl DfsResolver {
    pub fn new(credentials: Credentials, config: ClientConfig) -> Self {
        Self {
            credentials,
            config,
            address: Arc::new(|host| {
                if host.contains(':') && !host.starts_with('[') {
                    format!("[{host}]:445")
                } else {
                    format!("{host}:445")
                }
            }),
            sessions: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Sets how a server name from a referral becomes the `host:port` to connect to (port 445 by default).
    #[must_use]
    pub fn with_address_resolver(mut self, resolver: impl Fn(&str) -> String + Send + Sync + 'static) -> Self {
        self.address = Arc::new(resolver);
        self
    }

    /// The session to `unc`'s server, connecting and authenticating once per server.
    async fn session(&self, unc: &UncPath) -> Result<Session> {
        let key = unc.server.to_ascii_lowercase();
        let mut sessions = self.sessions.lock().await;
        if let Some(session) = sessions.get(&key) {
            return Ok(session.clone());
        }
        let address = match unc.port {
            Some(_) => unc.address(),
            None => (self.address)(&unc.server),
        };
        let client = Client::connect(address.as_str(), &unc.server, self.config.clone()).await?;
        let session = client.authenticate(&self.credentials).await?;
        sessions.insert(key, session.clone());
        Ok(session)
    }

    /// Follows the DFS links of `unc` (`\\server\share\path` or `smb://server/share/path`) and connects to the
    /// share that holds it. Paths of shares that are not DFS resolve to themselves.
    pub async fn resolve(&self, unc: &str) -> Result<ResolvedPath> {
        let mut current: UncPath = unc.parse()?;
        for _ in 0..MAX_HOPS {
            let session = self.session(&current).await?;
            let tree = session.tree_connect(&current.share_path()).await?;
            let request = request_path(&current);
            if !tree.is_dfs() {
                return Ok(resolved(tree, current));
            }
            let referral = match session.dfs_referral(&request).await {
                Ok(referral) => referral,
                // Not a DFS path after all: the share holds it.
                Err(error)
                    if matches!(
                        error.status(),
                        Some(NtStatus::NOT_FOUND | NtStatus::FS_DRIVER_REQUIRED | NtStatus::NOT_SUPPORTED)
                    ) =>
                {
                    return Ok(resolved(tree, current));
                }
                Err(error) => return Err(error),
            };
            let Some(target) = referral.referrals.first() else {
                return Ok(resolved(tree, current));
            };
            let remaining = referral.remaining_path(&request);
            let next: UncPath = format!(
                "\\\\{}{remaining}",
                target.network_address.trim_start_matches('\\').trim_end_matches('\\')
            )
            .parse()?;
            tracing::debug!(from = %request, to = %request_path(&next), "DFS referral");
            if same_path(&next, &current) {
                // A root referral to the share itself: the root holds the path.
                return Ok(resolved(tree, current));
            }
            if let Err(error) = tree.disconnect().await {
                tracing::debug!(%error, "tree disconnect failed");
            }
            current = next;
        }
        Err(Error::protocol("too many DFS referrals"))
    }
}

/// `\server\share\path`, as in referral requests.
fn request_path(unc: &UncPath) -> String {
    if unc.path.is_empty() {
        format!("\\{}\\{}", unc.server, unc.share)
    } else {
        format!("\\{}\\{}\\{}", unc.server, unc.share, unc.path)
    }
}

fn same_path(a: &UncPath, b: &UncPath) -> bool {
    a.server.eq_ignore_ascii_case(&b.server)
        && a.share.eq_ignore_ascii_case(&b.share)
        && a.path.eq_ignore_ascii_case(&b.path)
}

fn resolved(tree: Tree, unc: UncPath) -> ResolvedPath {
    ResolvedPath {
        unc: format!("\\{}", request_path(&unc)),
        tree,
        path: unc.path,
    }
}
