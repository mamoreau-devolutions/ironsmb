#![doc = include_str!("../README.md")]

mod client;
mod connection;
mod dfs;
mod error;
mod file;
mod oplock;
mod rpc;
mod transport;
mod tree;

pub use client::{Client, Session};
pub use dfs::{DfsResolver, ResolvedPath};
pub use error::{Error, Result};
pub use file::{DirectoryChanges, DirectoryEntry, File, Metadata};
pub use ironsmb_connector as connector;
pub use ironsmb_connector::{ClientConfig, ConnectionInfo, Credentials, EncryptionMode, SessionInfo, UncPath};
pub use ironsmb_pdu as pdu;
pub use ironsmb_pdu::network::NetworkInterfaceInfo;
pub use ironsmb_pdu::rpc::ShareInfo1;
pub use oplock::{Break, Caching};
pub use tree::{DurableHandle, OpenOptions, Tree, Watcher};

/// Connects to `\\server\share` (or `smb://server/share`), authenticates and connects to the share.
pub async fn connect_share(unc: &str, credentials: &Credentials, config: ClientConfig) -> Result<Tree> {
    let path: UncPath = unc.parse()?;
    let client = Client::connect(path.address(), &path.server, config).await?;
    let session = client.authenticate(credentials).await?;
    session.tree_connect(&path.share_path()).await
}
