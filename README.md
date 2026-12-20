# ironsmb

A Rust implementation of [MS-SMB2], the SMB 2 and SMB 3 file sharing protocol spoken by Windows, Samba and
most NAS devices, following the architecture of [IronRDP]: message encoding, cryptography and the connection
sequence are sans-I/O, and the I/O layer is a thin Tokio driver on top.

## Features

- **Dialects**: SMB 2.0.2, 2.1, 3.0, 3.0.2 and 3.1.1, with negotiate contexts and preauthentication
  integrity (3.1.1) and `FSCTL_VALIDATE_NEGOTIATE_INFO` (3.0, 3.0.2)
- **Signing**: HMAC-SHA256 (2.x), AES-128-CMAC (3.x), AES-128-GMAC (3.1.1); signing is used whenever a session
  key exists, and required when the client, the server or the session asks for it
- **Encryption**: AES-128-CCM, AES-128-GCM, AES-256-CCM, AES-256-GCM, per session or per share, with a policy
  of `disabled`, `auto` (when the server asks) or `required`
- **Authentication**: NTLM, Kerberos and Negotiate (SPNEGO). The security library is chosen for each session:
  [sspi-rs] (portable, explicit credentials) or the system's (Windows SSPI, which can also log in as the
  current user)
- **Kerberos through a KDC proxy** ([MS-KKDCP]): a `https://` KDC URL (`Credentials::kdc_url`, or `--kdc` in
  the CLI) sends the Kerberos exchanges over HTTPS, as through a Devolutions Gateway or a Windows KDC proxy.
  TLS is rustls with the aws-lc-rs provider, which negotiates the post-quantum hybrid key exchange
  X25519MLKEM768 when the proxy offers it; the proxy's certificate is checked against the system's roots
  (or the PEM file named by `SSL_CERT_FILE`). The `kdc-proxy` feature, on by default, brings this in; without
  it the crates have no TLS or HTTP dependency, and ring is never one.
- **Client**: concurrent requests on one connection, credit management, multi-credit (large MTU) reads and
  writes, pipelined transfers, compound responses, interim `STATUS_PENDING` responses; open, read, write,
  list (with wildcards), stat, rename, delete, truncate, flush, query and set information, FSCTLs
- **Sessions**: reauthentication when the server reports `STATUS_NETWORK_SESSION_EXPIRED` (the failed request
  is sent again), or on demand with the same or new credentials
- **Locks and cancel**: byte-range locks (shared or exclusive, blocking or not); dropping a request future,
  or a request timeout, sends SMB2 CANCEL
- **DFS**: DFS shares (`SMB2_FLAGS_DFS_OPERATIONS` paths), referrals (`FSCTL_DFS_GET_REFERRALS`, versions 1
  to 4) and a resolver that follows links across shares and servers
- **Share enumeration**: srvsvc `NetrShareEnum` over DCE/RPC on the `\PIPE\srvsvc` named pipe
- **Change notifications**: `Tree::watch` reports what changes in a directory (and its subdirectories)
- **Oplocks and leases**: opens can ask for an oplock or a lease (version 1 or 2, shared by opens with the
  same key); the client acknowledges breaks, `File::caching` shows the current state and `Client::breaks`
  reports each break
- **Durable handles**: `OpenOptions::durable` asks for one (version 1, or version 2 on SMB 3.x); after a lost
  connection, `Tree::reconnect` reopens the file on a new connection with its oplock or lease
- **Multichannel** (SMB 3.x): `Session::network_interfaces` lists the server's interfaces
  (`FSCTL_QUERY_NETWORK_INTERFACE_INFO`), `Session::add_channel` binds another connection to the session with
  its own signing key, requests take turns on the channels, and the session goes on when one of them is lost
- **Test server**: a small SMB2/SMB3 server backed by local directories, used for end-to-end tests of every
  dialect, signing algorithm and cipher, and of session expiry, locks, DFS namespaces, share enumeration,
  change notifications, oplocks, leases, durable handles and multichannel

## Crates

| Crate | Description |
|---|---|
| [`ironsmb-core`](crates/ironsmb-core) | Cursors and `Encode`/`Decode` traits |
| [`ironsmb-pdu`](crates/ironsmb-pdu) | SMB2 header, commands, negotiate contexts, transform header, file information classes |
| [`ironsmb-crypto`](crates/ironsmb-crypto) | Key derivation, signing, encryption and the preauthentication hash |
| [`ironsmb-connector`](crates/ironsmb-connector) | Sans-I/O NEGOTIATE and SESSION_SETUP state machines, configuration, SSPI |
| [`ironsmb-tokio`](crates/ironsmb-tokio) | Asynchronous client |
| [`ironsmb`](crates/ironsmb) | Meta crate re-exporting the above |
| [`ironsmb-server`](crates/ironsmb-server) | Directory-backed SMB2/SMB3 server for end-to-end testing |
| [`ironsmb-cli`](crates/ironsmb-cli) | Command-line client |
| [`ironsmb-testsuite`](crates/ironsmb-testsuite) | End-to-end tests against the test server and real servers |

See [ARCHITECTURE.md](ARCHITECTURE.md) for the design.

## Example

```rust,no_run
use ironsmb::tokio::{ClientConfig, Credentials, EncryptionMode, connect_share};

# async fn example() -> ironsmb::tokio::Result<()> {
let config = ClientConfig {
    encryption: EncryptionMode::Required,
    ..ClientConfig::default()
};
let share = connect_share(r"\\fs.example.com\data", &Credentials::new(r"EXAMPLE\alice", "..."), config).await?;

for entry in share.list_directory("reports").await? {
    println!("{} {}", entry.file_name, entry.end_of_file);
}
let bytes = share.read_file(r"reports\q3.csv").await?;
share.write_file(r"reports\copy.csv", &bytes).await?;
# Ok(())
# }
```

Command line:

```sh
cargo run -p ironsmb-cli -- ls '\\fs.example.com\data\reports' -u 'EXAMPLE\alice' -p '...'
cargo run -p ironsmb-cli -- info '\\localhost\IPC$' --sspi system   # Windows: as the current user
cargo run -p ironsmb-cli -- shares '\\localhost' --sspi system
cargo run -p ironsmb-cli -- watch '\\localhost\D$\projects' --sspi system
cargo run -p ironsmb-cli -- resolve '\\example.com\namespace\link\file.txt' -u 'EXAMPLE\alice' -p '...'
```

Following DFS links in code:

```rust,no_run
use ironsmb::tokio::{ClientConfig, Credentials, DfsResolver};

# async fn example() -> ironsmb::tokio::Result<()> {
let resolver = DfsResolver::new(Credentials::new(r"EXAMPLE\alice", "..."), ClientConfig::default());
let resolved = resolver.resolve(r"\\example.com\namespace\reports\q3.csv").await?;
let bytes = resolved.tree.read_file(&resolved.path).await?;
# Ok(())
# }
```

## Testing

`cargo test --workspace` runs the unit tests and the end-to-end tests, in which the client talks to the
in-process `ironsmb-server` with every dialect, signing algorithm and cipher.

The same suite runs against a real server when `IRONSMB_TEST_SERVER` is set, for example Samba in Docker:

```sh
docker compose -f testsuite/docker-compose.yml up -d --build --wait
IRONSMB_TEST_SERVER=localhost:4445 IRONSMB_TEST_SHARE=data IRONSMB_TEST_USER=alice \
  IRONSMB_TEST_PASSWORD=Wonderland-2026 cargo test -p ironsmb-testsuite remote
```

## Known limitations

- Persistent handles, SMB Direct (RDMA), QUIC transport, compression and directory leases are not
  implemented.
- Multichannel: the client adds the channels it is asked to (it picks no interfaces on its own), spreads
  requests round robin without regard to link speed, and does not replay a request lost with its channel.
- Durable handles are not reclaimed by the client on its own: the application calls `Tree::reconnect` on a
  new connection made with the same `ClientConfig` (a lease is tied to its `ClientGuid`).
- The client caches no data or handles: it holds oplocks and leases for the application to use, and
  acknowledges breaks at once.
- DFS: domain-based namespaces need the domain and DC referrals of [MS-DFSC], which are not implemented
  (namespace servers can be named directly); referrals are not cached, and the first target is used.
- DCE/RPC is limited to share enumeration, without RPC-level authentication.
- Logging in as the current user needs the system security library, which is Windows SSPI only: GSSAPI is not
  supported yet, so elsewhere sspi-rs with explicit credentials is used.
- The test server is meant for tests: NTLM only, simplified oplock and lease rules, and blocking file I/O.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your
option.

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[IronRDP]: https://github.com/Devolutions/IronRDP
[sspi-rs]: https://github.com/Devolutions/sspi-rs
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
