# SMB

Enable the `smb` feature. Use one `cloudset::smb::SmbClient` per authenticated session.
The optional client uses Smolder for SMB negotiation, NTLMv2, signing, encryption and RPC.
It uses system randomness and Tokio timers. Default HTTP builds do not depend on the SMB stack.

## Choose the root

| Configuration | What `list(RemotePath::root())` returns | Example file path |
| --- | --- | --- |
| Omit `with_root` or pass `""` | Disk shares returned by the server | `Media/music/song.flac` |
| `with_root("Media")` | Children of the Media share | `music/song.flac` |
| `with_root("Media/music")` | Children of the music directory | `song.flac` |

Use forward slashes. Supply the host separately. Share discovery needs access to IPC$ and the
server's SRVSVC service. A known share can be opened directly even when discovery is disabled.
The client resolves the root on first use. It rejects traversal segments, alternate data streams,
wildcards and mutations of the configured root or a share itself. Use server ACLs to enforce
access restrictions, including on links and reparse points.

## Async example

Use a Tokio runtime with I/O and time enabled. Supply credentials from secure storage.

```rust
use cloudset::{RemotePath, smb::{SmbClient, SmbConnection, TokioTcpTransport}};

async fn browse(password: String) -> Result<(), Box<dyn std::error::Error>> {
    let config = SmbConnection::new("nas.local", "alice", password, "WORKGROUP")?
        .with_port(445)
        .with_root("Media/music")?
        .require_encryption();
    let transport = TokioTcpTransport::connect(config.endpoint()).await?;
    let mut client = SmbClient::connect(config, transport).await?;
    for item in client.list(RemotePath::root()).await? {
        println!("{}", item.path);
    }
    client.revoke().await?;
    Ok(())
}
```

Pass an empty domain for accounts without one. By default the client offers SMB 2.1, 3.0, 3.0.2
and 3.1.1, requires signing, rejects guest fallback and uses encryption when required by the
server or share. Use `require_encryption()` to require SMB 3 encryption for all post-login traffic.
Only connect to trusted servers. Never log SMB messages or credentials.

## Caller-owned I/O

The [blocking executor](../examples/smb_executor.rs) uses `SmbDriver` outside an async runtime.
It polls a single workflow with a private Tokio timer context and opens no sockets itself.
Only await SMB calls inside the workflow. Pass `None` to start, then one complete SMB message
for each `Send` or `Receive`. On TCP, add or remove a four-byte big-endian length with a zero
high byte. Bound the read before allocating, enforce deadlines and discard the driver on I/O failure.
For an existing async runtime use `SmbTransport` directly. The transport carries unframed messages.

## File behavior

- `stat`, `read` and `open` return `None` for missing files. Listings are paged. Configure
  `Limits` with `with_limits` for entry counts and read sizes.
- `open` returns a session-bound locator. `read_range` reopens the path, checks size and modification
  time, and reads only the requested range in blocks. Same-size changes with identical timestamps
  can go undetected. No revision is exposed.
- `write` uses exclusive creation for `Absent` and truncates for `None`. `Matches` returns
  `UnsupportedPrecondition` before I/O. Transfers use blocks of at most 65,535 bytes. The API
  accepts a whole input vector. Failed writes can leave partial files.
- `create_dir` accepts existing directories. `delete` accepts missing paths and removes files or
  empty directories. `rename` only moves within one share and refuses replacement.
- The client reuses the current tree. After an interrupted operation, failed tree connection or
  failed RPC bind, call `reconnect` with a fresh transport and reopen handles. Check the remote
  state before retrying mutations. `revoke` disconnects and logs off. Passwords remain valid.

## Verification

Set `SMB_HOST`, `SMB_USER`, `SMB_PASSWORD` and optionally `SMB_DOMAIN`, `SMB_PORT` and `SMB_ROOT`.
Run `cargo run --features smb --example smb_executor` to list the root. For live tests, set
`SMB_ROOT` to a writable disposable directory including its share and set `SMB_SHARE` to the
share name alone. Set `SMB_ENCRYPT=1` to require encryption in the file test.

```sh
cargo test --all-features --test smb -- --include-ignored
```

With both `testing` and `smb`, `testing::smb::MemorySmb` serves scripted messages and transport
failures. Use the live tests for signed sessions and file operations.
