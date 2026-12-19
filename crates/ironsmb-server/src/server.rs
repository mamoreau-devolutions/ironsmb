//! Listener and connection tasks.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::MissedTickBehavior;
use tracing::{debug, warn};

use crate::config::ServerConfig;
use crate::connection::{SessionTable, Shared, serve};
use crate::durable::DurableTable;
use crate::handlers::finish_open;
use crate::locks::LockTable;
use crate::notify::ChangeHub;
use crate::oplocks::OplockTable;

/// An SMB server bound to a TCP address.
pub struct Server {
    listener: TcpListener,
    config: Arc<ServerConfig>,
}

impl Server {
    /// Binds to `addr` (use port 0 for an ephemeral port).
    pub async fn bind(addr: impl ToSocketAddrs, config: ServerConfig) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.listener
            .local_addr()
            .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    /// Accepts connections until the future is dropped.
    pub async fn run(self) -> io::Result<()> {
        let (_tx, rx) = oneshot::channel();
        self.run_until(rx).await
    }

    /// Runs the server in a background task.
    pub fn spawn(self) -> ServerHandle {
        let local_addr = self.local_addr();
        let (tx, rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            if let Err(error) = self.run_until(rx).await {
                warn!(%error, "server stopped");
            }
        });
        ServerHandle {
            local_addr,
            shutdown: Some(tx),
            task,
        }
    }

    async fn run_until(self, mut shutdown: oneshot::Receiver<()>) -> io::Result<()> {
        // Dropping the set aborts the connections when the server stops.
        let mut connections = JoinSet::new();
        let shared = Shared {
            config: Arc::clone(&self.config),
            locks: Arc::new(LockTable::default()),
            changes: ChangeHub::default(),
            oplocks: Arc::new(OplockTable::default()),
            durable: Arc::new(DurableTable::default()),
            sessions: Arc::new(SessionTable::default()),
        };
        let Shared {
            locks,
            changes,
            oplocks,
            durable,
            ..
        } = shared.clone();
        let mut scavenger = tokio::time::interval(Duration::from_millis(250));
        scavenger.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut next_connection = 0u64;
        loop {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                // Durable opens nobody reclaimed in time ([MS-SMB2] 3.3.6.2).
                now = scavenger.tick() => {
                    for parked in durable.expired(now.into_std()) {
                        debug!(path = %parked.open.path.display(), "durable open expired");
                        finish_open(&locks, &changes, &oplocks, parked.owner.file, parked.open);
                    }
                }
                accepted = self.listener.accept() => {
                    let (stream, peer) = accepted?;
                    let _ = stream.set_nodelay(true);
                    debug!(%peer, "connection accepted");
                    let shared = shared.clone();
                    next_connection += 1;
                    let id = next_connection;
                    connections.spawn(async move {
                        if let Err(error) = serve(stream, shared, id).await {
                            debug!(%peer, %error, "connection ended");
                        }
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    }
}

/// A server running in the background; stops it when dropped.
pub struct ServerHandle {
    local_addr: SocketAddr,
    shutdown: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl ServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stops accepting connections and closes the open ones.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = (&mut self.task).await;
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}
