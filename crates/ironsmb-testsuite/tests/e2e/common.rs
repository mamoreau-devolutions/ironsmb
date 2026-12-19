//! Fixtures: a test server on an ephemeral port backed by a temporary directory.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Once;

use ironsmb_server::{Server, ServerConfig, ServerHandle, Share, User};
use ironsmb_tokio::connector::{SspiBackend, SspiPackage};
use ironsmb_tokio::{Client, ClientConfig, Credentials, Session, Tree};
use tempfile::TempDir;
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::task::JoinHandle;

pub(crate) const USER: &str = "alice";
pub(crate) const PASSWORD: &str = "Wonderland-2026";
pub(crate) const SHARE: &str = "data";

pub(crate) fn init_tracing() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

/// A running test server and the directory its `data` share exposes.
pub(crate) struct Fixture {
    dir: TempDir,
    handle: Option<ServerHandle>,
}

impl Fixture {
    pub(crate) async fn start() -> Self {
        Self::with_config(|config| config).await
    }

    /// Starts a server whose configuration (one user, one share) `customize` adjusts.
    pub(crate) async fn with_config(customize: impl FnOnce(ServerConfig) -> ServerConfig) -> Self {
        init_tracing();
        let dir = tempfile::tempdir().expect("temporary directory");
        let config = ServerConfig::default()
            .with_user(User::new(USER, PASSWORD))
            .with_share(Share::new(SHARE, dir.path()));
        let server = Server::bind("127.0.0.1:0", customize(config)).await.expect("bind");
        Self {
            dir,
            handle: Some(server.spawn()),
        }
    }

    pub(crate) fn addr(&self) -> SocketAddr {
        self.handle
            .as_ref()
            .map(ServerHandle::local_addr)
            .expect("server running")
    }

    pub(crate) fn root(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    pub(crate) async fn client(&self, config: ClientConfig) -> Client {
        Client::connect(self.addr(), "localhost", config)
            .await
            .expect("connect")
    }

    /// A client whose connection the test can cut, as a network failure would.
    pub(crate) async fn severable_client(&self, config: ClientConfig) -> (Client, Severable) {
        severable_client(self.addr(), "localhost", config).await
    }

    pub(crate) async fn session(&self, config: ClientConfig) -> Session {
        self.client(config)
            .await
            .authenticate(&credentials())
            .await
            .expect("authenticate")
    }

    pub(crate) async fn tree(&self, config: ClientConfig) -> Tree {
        self.tree_named(config, SHARE).await
    }

    pub(crate) async fn tree_named(&self, config: ClientConfig, share: &str) -> Tree {
        self.session(config)
            .await
            .tree_connect(share)
            .await
            .expect("tree connect")
    }

    pub(crate) async fn shutdown(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown().await;
        }
    }
}

pub(crate) fn credentials() -> Credentials {
    credentials_for(USER, PASSWORD)
}

pub(crate) fn credentials_for(user: &str, password: &str) -> Credentials {
    let mut credentials = Credentials::new(user, password).with_package(SspiPackage::Ntlm);
    credentials.backend = SspiBackend::Portable;
    credentials
}

/// Deterministic test data.
pub(crate) fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[1] ^ seed)
        .collect()
}

/// Connects a client through a relay that [`Severable::sever`] cuts.
pub(crate) async fn severable_client(
    addr: impl ToSocketAddrs,
    server_name: &str,
    config: ClientConfig,
) -> (Client, Severable) {
    let mut server = TcpStream::connect(addr).await.expect("connect");
    let (client_end, mut relay_end) = tokio::io::duplex(1 << 20);
    let relay = tokio::spawn(async move {
        let _ = tokio::io::copy_bidirectional(&mut relay_end, &mut server).await;
    });
    let client = Client::connect_stream(client_end, server_name, config)
        .await
        .expect("connect");
    (client, Severable { relay })
}

/// The relay of a [`severable_client`].
pub(crate) struct Severable {
    relay: JoinHandle<()>,
}

impl Severable {
    /// Drops both ends of the connection without a word to the server.
    pub(crate) fn sever(self) {
        self.relay.abort();
    }
}
