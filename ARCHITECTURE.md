# Architecture

ironsmb follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver.

```text
ironsmb-cli ──► ironsmb (meta) ──► ironsmb-tokio ──► ironsmb-connector ──► ironsmb-crypto ──► ironsmb-pdu ──► ironsmb-core
                                                            │                    │
                                                            └──► sspi-rs         └──► picky, RustCrypto

ironsmb-server ──► ironsmb-crypto, ironsmb-pdu, sspi-rs        (test server)
ironsmb-testsuite ──► ironsmb-tokio + ironsmb-server
```

## ironsmb-core

`ReadCursor` / `WriteBuf` and the `Encode` / `Decode` traits, plus the UTF-16LE and offset helpers that SMB2
bodies need (buffer offsets are relative to the start of the SMB2 header).

## ironsmb-pdu

Wire formats of [MS-SMB2] section 2 and [MS-FSCC]:

- `header`: the 64-byte SMB2 header (sync and async forms), Direct TCP framing, compound chains
- `negotiate`, `session`, `tree`, `create`, `io`, `ioctl`, `query`, `error`: request and response bodies
- `message`: `RequestBody` / `ResponseBody` and `Message`, which pick the body from the command, the status and
  the direction (an error status carries an ERROR body, except the documented cases such as
  `STATUS_MORE_PROCESSING_REQUIRED` for SESSION_SETUP or `STATUS_BUFFER_OVERFLOW` for READ)
- `transform`: the TRANSFORM_HEADER of encrypted messages
- `fscc`: file information classes, directory entries, file system information, FSCTL codes
- `dfs`: DFS referral requests and responses ([MS-DFSC] 2.2)
- `rpc`: connection-oriented DCE/RPC PDUs (bind, request, response, fault) and the NDR of srvsvc
  `NetrShareEnum`
- `oplock`: lease create contexts and OPLOCK_BREAK notifications, acknowledgments and responses
- `durable`: durable handle request, response and reconnect create contexts (versions 1 and 2)
- `network`: NETWORK_INTERFACE_INFO, the output of `FSCTL_QUERY_NETWORK_INTERFACE_INFO`

## ironsmb-crypto

- `kdf`: SP800-108 counter-mode KDF with HMAC-SHA256, with the 3.0 and 3.1.1 labels
- `PreauthHash`: the SHA-512 preauthentication integrity hash (SHA-512 from [picky])
- `Signer`: HMAC-SHA256, AES-CMAC and AES-GMAC signatures (GMAC nonces from the message id and direction)
- `EncryptionKey`: AES-CCM and AES-GCM encryption of whole messages behind a TRANSFORM_HEADER
- `SessionKeys::derive`: the signing, encryption, decryption and application keys of a session, for each
  dialect and cipher (AES-256 ciphers use the full session key)

picky exposes hashing but no MAC or AEAD primitives, so those come from the RustCrypto crates (`hmac`, `cmac`,
`aes`, `aes-gcm`, `ccm`) at the versions picky itself depends on.

## ironsmb-connector

Sans-I/O state machines for the parts of the connection that are a sequence of messages:

| Type | Role |
|---|---|
| `Negotiator` | builds the NEGOTIATE request, validates the response, records the preauth hash |
| `SessionSetup` | runs SPNEGO through SSPI (`SessionStep::Send` / `Established`), derives and checks session keys |
| `ClientConfig`, `Credentials` | dialects, signing and encryption policy, ciphers, security package and library |
| `UncPath` | `\\server\share\path`, `//server/share` and `smb://` parsing |

The SSPI layer wraps sspi-rs (`Negotiate`, with NTLM and Kerberos, and a blocking KDC client) and, on Windows,
the system SSPI (`AcquireCredentialsHandleW` / `InitializeSecurityContextW`, including the current user's
credentials). Kerberos steps may block on the KDC, so the driver runs them on a blocking thread. `KdcClient`
reaches the KDC over TCP or UDP itself and, with the `kdc-proxy` feature, hands `https://` KDC URLs to sspi's
reqwest client (KDC proxy messages over HTTPS, rustls with aws-lc-rs).

## ironsmb-tokio

- `Connection`: one TCP connection, a reader task and a fair writer lock. Requests get message ids in order
  and wait for credits; responses (single or compound, plain or encrypted) are verified, matched to their
  request by message id and delivered through a oneshot channel. Interim `STATUS_PENDING` responses are
  skipped, unsolicited oplock breaks are ignored. The client asks for credits up to a target balance, and
  fails a request that needs more credits than the server will ever grant instead of waiting forever.
- `Client` (connection + negotiation), `Session` (keys, signing and encryption policy), `Tree` (share,
  encryption, VALIDATE_NEGOTIATE_INFO), `File` (handle; pipelined reads and writes in negotiated-size chunks).
- Reauthentication: a `Session` keeps its credentials. A request that fails with
  `STATUS_NETWORK_SESSION_EXPIRED` reauthenticates (once, however many requests failed at the same time; new
  requests wait meanwhile) and is sent again. The session keys do not change.
- Cancel: a request whose future is dropped before its response arrives is cancelled with SMB2 CANCEL, using
  the `AsyncId` of its interim response when it got one.
- `DfsResolver`: referral requests over `IPC$` and one session per server, following links until a share
  that is not DFS, or the DFS root itself, holds the path.
- `rpc`: DCE/RPC over a named pipe with `FSCTL_PIPE_TRANSCEIVE` and reads, for `Session::list_shares`.
- Oplocks and leases: opens granted one are registered with their connection. The reader task matches break
  notifications (`MessageId` 0xFFFFFFFFFFFFFFFF) to them by `FileId` or lease key, updates their state and
  sends the acknowledgment from a spawned task; a break that arrives before its CREATE response reached the
  caller is kept for a moment.
- Durable handles: a durable `File` keeps what its CREATE asked for (path, options, `FileId`, `CreateGuid`);
  `Tree::reconnect` sends it back with a reconnect context and the lease key.
- Multichannel: a `Session` keeps its channels, each a `Client` with its own signing key (the encryption keys
  are the session's), and picks the next open one for each request. Binding runs a SESSION_SETUP with the
  BINDING flag through the connector's `SessionSetup::bind`, signed with the session's key; the channel key
  comes from the new authentication (and, on 3.1.1, the new connection's preauthentication hash). The
  channels share one break registry, so a break reaches the open whatever connection it arrives on.
- Cancel ordering: the CANCEL of a dropped request is queued and written before the next request, so a
  cancelled CHANGE_NOTIFY cannot be completed by what a later request changes.

## ironsmb-server

A test server: a Tokio listener, one task per connection processing its requests in order, plus a lock
table shared by the connections. A blocked LOCK stays pending in its connection, which tries it again each
time a lock is released. Two more shared tables work the same way: change notifications (a broadcast of the
changes made through the server, buffered by each watching handle) and oplocks and leases (a CREATE that has
to wait for breaks stays pending; break notifications reach the holder's connection through a channel). Durable opens of a connection that ends move to a fourth table until they are
reclaimed, broken or expired. Sessions live in a fifth table, as multichannel binds them to more than one
connection: a connection works on them while it handles a frame, and each open records the connection that
holds its locks and oplock, which another channel takes over when that connection ends. It negotiates
every dialect (with configurable signing algorithms and ciphers), authenticates users with the sspi-rs
Negotiate acceptor (NTLM), signs and encrypts per session or per share, and serves directories with
`std::fs`, confining paths to the share. It exists so the client can be tested end to end in CI without a
Windows or Samba server; `ironsmb-testsuite` drives both against each other, and against real servers.

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[MS-FSCC]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/
[IronRDP]: https://github.com/Devolutions/IronRDP
[picky]: https://github.com/Devolutions/picky-rs
