# ironsmb-server

A minimal SMB2/SMB3 file server on top of Tokio, backed by local directories.

It exists to test SMB clients end to end (the `ironsmb` client is tested against it), not to serve files in
production: it authenticates users with NTLM through [sspi-rs](https://github.com/Devolutions/sspi-rs), and
implements the commands a file client needs.

- Dialects 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1, with preauthentication integrity for 3.1.1.
- Signing (HMAC-SHA256, AES-CMAC, AES-GMAC) and encryption (AES-128/256-CCM/GCM), per session or per share.
- NEGOTIATE, SESSION_SETUP, LOGOFF, TREE_CONNECT, TREE_DISCONNECT, CREATE, CLOSE, FLUSH, READ, WRITE, LOCK
  (always granted), IOCTL (`FSCTL_VALIDATE_NEGOTIATE_INFO`), ECHO, QUERY_DIRECTORY, QUERY_INFO, SET_INFO,
  and compound requests.
- No oplocks, leases, durable handles, change notifications, named pipes or security descriptors.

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
