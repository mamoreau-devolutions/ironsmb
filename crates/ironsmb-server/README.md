# ironsmb-server

A minimal SMB2/SMB3 file server on top of Tokio, backed by local directories.

It exists to test SMB clients end to end (the `ironsmb` client is tested against it), not to serve files in
production: it authenticates users with NTLM through [sspi-rs](https://github.com/Devolutions/sspi-rs), and
implements the commands a file client needs.

- Dialects 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1, with preauthentication integrity for 3.1.1.
- Signing (HMAC-SHA256, AES-CMAC, AES-GMAC) and encryption (AES-128/256-CCM/GCM), per session or per share.
- NEGOTIATE, SESSION_SETUP (with reauthentication), LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE,
  FLUSH, READ, WRITE, LOCK, CANCEL, IOCTL (`FSCTL_VALIDATE_NEGOTIATE_INFO`, `FSCTL_DFS_GET_REFERRALS`,
  `FSCTL_PIPE_TRANSCEIVE`), ECHO, QUERY_DIRECTORY, QUERY_INFO, SET_INFO, and compound requests.
- Session expiry (`ServerConfig::session_lifetime`): requests on an expired session get
  `STATUS_NETWORK_SESSION_EXPIRED` until the client reauthenticates.
- Byte-range locks shared by every connection: a blocked LOCK gets an interim response and completes when the
  range is released, or with `STATUS_CANCELLED` on CANCEL; reads and writes respect the locks.
- DFS roots (`Share::with_dfs_link`): paths under a link get `STATUS_PATH_NOT_COVERED`, and referrals point to
  the link targets.
- The `srvsvc` named pipe on `IPC$`, with DCE/RPC `NetrShareEnum` at level 1.
- CHANGE_NOTIFY: changes made through the server, by any connection, reach the watching directory handles.
- Oplocks and leases (versions 1 and 2), shared by every connection: an open of a cached file breaks the
  holders' write caching and waits for their acknowledgment (`ServerConfig::oplock_break_timeout`), and a
  write breaks the other opens' read caching. The rules are a simplified version of [MS-FSA]'s: share modes
  do not break handle caching, and directories get no leases.
- Durable handles (versions 1 and 2) for opens holding a batch oplock or a lease with handle caching: when
  the connection breaks they wait `ServerConfig::durable_handle_timeout` for a reconnection by the same user
  (and, with a lease, the same client), and a break that leaves them without that caching closes them. Their
  byte-range locks are released with the connection, and replayed CREATEs are not detected.
- Multichannel (SMB 3.x, `ServerConfig::multichannel`): sessions are shared by the connections, a binding
  SESSION_SETUP adds a channel with its own signing key, and `FSCTL_QUERY_NETWORK_INTERFACE_INFO` reports the
  address the client connected to. When a channel goes, another channel of the session takes over its opens,
  locks, oplocks and leases.
- No persistent handles or security descriptors.

[MS-FSA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/

```rust,no_run
use ironsmb_server::{Server, ServerConfig, Share, User};

# async fn run() -> std::io::Result<()> {
let config = ServerConfig::default()
    .with_user(User::new("alice", "password"))
    .with_share(Share::new("data", "/srv/data"));
let server = Server::bind("127.0.0.1:0", config).await?;
println!("listening on {}", server.local_addr());
let handle = server.spawn();
// ...
handle.shutdown().await;
# Ok(())
# }
```

## Limits

- Users log in with NTLM (in SPNEGO), as `user`, or as `DOMAIN\user` when the user has a domain; Kerberos and
  guest or anonymous sessions are not supported.
- Requests of a connection are processed one at a time; file I/O is blocking.
- Paths are confined to the share directory (`..`, stream names and drive letters are rejected), but symbolic
  links inside a share are followed.
