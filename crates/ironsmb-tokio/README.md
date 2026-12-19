# ironsmb-tokio

Asynchronous [MS-SMB2] client on top of Tokio.

- One connection carries many concurrent requests: responses are matched by message id, credits are tracked
  and multi-credit (large MTU) requests are used for big reads and writes
- Signing (HMAC-SHA256, AES-CMAC, AES-GMAC) and encryption (AES-CCM, AES-GCM) follow the negotiated dialect,
  the session and the share; FSCTL_VALIDATE_NEGOTIATE_INFO protects SMB 3.0 and 3.0.2 against downgrades
- `Client` → `Session` → `Tree` → `File`, with helpers to read, write, list, stat, rename and delete

```rust,no_run
use ironsmb_tokio::{Client, Credentials};

# async fn example() -> ironsmb_tokio::Result<()> {
let client = Client::connect("fs.example.com:445", "fs.example.com", Default::default()).await?;
let session = client.authenticate(&Credentials::new("EXAMPLE\\alice", "password")).await?;
let share = session.tree_connect("data").await?;
for entry in share.list_directory("reports").await? {
    println!("{} {}", entry.file_name, entry.end_of_file);
}
let bytes = share.read_file("reports\\q3.csv").await?;
share.write_file("reports\\copy.csv", &bytes).await?;
# Ok(())
# }
```

[MS-SMB2]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/
