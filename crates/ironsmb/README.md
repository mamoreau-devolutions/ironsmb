# ironsmb

Meta crate of [IronSMB](https://github.com/mamoreau-devolutions/ironsmb), a Rust implementation of SMB2 and
SMB3 ([MS-SMB2]). It re-exports:

| Module | Crate |
|---|---|
| `core` | `ironsmb-core`: cursors and `Encode`/`Decode` traits |
| `pdu` | `ironsmb-pdu`: SMB2 messages and FSCC information classes |
| `crypto` | `ironsmb-crypto`: key derivation, signing, encryption, preauthentication integrity |
| `connector` | `ironsmb-connector`: sans-I/O negotiation and session setup, SSPI |
| `tokio` | `ironsmb-tokio`: asynchronous client (feature `tokio`, on by default) |

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
