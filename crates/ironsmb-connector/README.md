# ironsmb-connector

Sans-I/O state machines for the start of an [MS-SMB2] connection:

- `Negotiator`: builds the NEGOTIATE request (dialects, negotiate contexts) and validates the response,
  keeping the 3.1.1 preauthentication integrity hash
- `SessionSetup`: runs the SPNEGO exchange through SSPI ([sspi-rs] or the Windows security library) in
  SESSION_SETUP requests, verifies the signed final response and derives the session keys

The driver (such as `ironsmb-tokio`) assigns message ids, writes and reads the messages.

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
[sspi-rs]: https://github.com/Devolutions/sspi-rs
