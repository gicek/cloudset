# SMB

Enable the `smb` feature, or `smb-tokio` for the Tokio TCP transport as well. Use one
`cloudset::smb::SmbClient` per authenticated session. The client is built on
[simsmb](https://github.com/gicek/simsmb), a sans-IO SMB 2/3 client that handles negotiation, NTLMv2,
signing, encryption and share enumeration. It uses system randomness and the system clock for
authentication, and no runtime, timers or threads. Default HTTP builds do not depend on the SMB stack.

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

With `smb-tokio`, use a Tokio runtime with I/O and time enabled. Supply credentials from secure storage.

```rust
use cloudset::{RemotePath, smb::{SmbClient, SmbConnection, TokioTcpTransport}};
use std::time::Duration;
use tokio::time::timeout;

async fn browse(password: String) -> Result<(), Box<dyn std::error::Error>> {
    let config = SmbConnection::new("nas.local", "alice", password, "WORKGROUP")?
        .with_port(445)
        .with_root("Media/music")?
        .require_encryption();
    let transport = TokioTcpTransport::connect_with_timeout(config.endpoint(), Duration::from_secs(10)).await?;
    let mut client = timeout(Duration::from_secs(30), SmbClient::connect(config, transport)).await??;
    for item in timeout(Duration::from_secs(60), client.list(RemotePath::root())).await?? {
        println!("{}", item.path);
    }
    client.revoke().await?;
    Ok(())
}
```

## Timeouts

The SMB client has no timers: a server that stops answering stalls a call until the transport fails.
Enforce deadlines yourself, on the socket (as the blocking executor does) or around each call (as
above). A call cancelled mid-request leaves the session unusable: every later call returns
`InvalidConnection` until `reconnect`. `TokioTcpTransport::connect` gives up after 30 seconds; use
`connect_with_timeout` for another limit.

Pass an empty domain for accounts without one. By default the client offers SMB 2.1, 3.0, 3.0.2
and 3.1.1, requires signing, rejects guest fallback and uses encryption when required by the
server or share. Use `require_encryption()` to require SMB 3 encryption for all post-login traffic.
Only connect to trusted servers. Never log SMB messages or credentials.

## Caller-owned I/O

The [blocking executor](../examples/smb_executor.rs) uses `SmbDriver` outside an async runtime.
It polls a single workflow without a runtime and opens no sockets itself.
Only await SMB calls inside the workflow. Pass `None` to start, then one complete SMB message
for each `Send` or `Receive`. On TCP, add or remove a four-byte big-endian length with a zero
high byte. Bound the read before allocating, enforce deadlines and discard the driver on I/O failure.
For another async runtime, implement `SmbTransport` (`simsmb::Transport`): `send` and `receive`
carry one unframed message each, and `simsmb::framing` adds and strips the TCP header.

## File behavior

- `stat`, `read` and `open` return `None` for missing files. Listings are paged. Configure
  `Limits` with `with_limits` for entry counts and read sizes.
- `open` returns a session-bound locator. `read_range` reopens the path, checks size and modification
  time, and reads only the requested range in blocks. Same-size changes with identical timestamps
  can go undetected. No revision is exposed.
- `write` is atomic. It uploads to a new hidden file next to the target
  (`.cloudset-<32 hex digits>.tmp`), flushes it and renames it over the target: replacing it for
  `None`, refusing to for `Absent` (`PreconditionFailed`). Until the rename the target keeps its
  previous content, so an interrupted write never truncates or half-writes it, and a failure
  before the rename is an ordinary error, not `CommitUnconfirmed`. A refused write deletes its
  temporary file; one cut off by a lost connection leaves it behind, recognizable with
  `smb::is_temporary` and safe to delete once no write that may own it is running. Replacing
  makes a new file, so the old file's attributes, security descriptor and alternate data streams
  are not kept, and a target that another client holds open without delete sharing cannot be
  replaced (`Forbidden`). `Matches` returns `UnsupportedPrecondition` before I/O. Writes send at
  most `Limits::upload_chunk_bytes` per request, and reads and writes at most what the server
  negotiated (up to 1 MiB). The API accepts a whole input vector.
- `create_dir` accepts existing directories. `delete` accepts missing paths and removes a file, or
  a directory with everything in it, like the other providers. A directory is emptied depth first,
  one item at a time, so a failure can leave part of it behind; deleting again finishes. Items are
  opened as themselves (`FILE_OPEN_REPARSE_POINT`), so symbolic links and junctions are removed,
  never followed, even where the server lists them as ordinary directories. Samba 4.25 confirms
  deleting a link without removing it, so a directory holding one fails with
  `DIRECTORY_NOT_EMPTY`; what the link points to is untouched. Read-only items, more entries than
  `Limits::max_entries` in one directory, and items added while it is emptied stop the delete.
  `rename` only moves within one share and refuses replacement; a link is renamed itself.
- The client keeps one session and the most recently used share connected; addressing another
  share disconnects it and connects the new one. Share enumeration uses IPC$ alongside it.
- A transport failure, a tampered or malformed response or a cancelled call makes every later
  call return `InvalidConnection`: call `reconnect` with a fresh transport and reopen handles.
  A mutation whose request may have reached the server without a verified answer returns
  `CommitUnconfirmed`. Check the remote state before retrying it. `revoke` disconnects and logs
  off. Passwords remain valid.
- Servers drop idle connections (Windows after 15 minutes without open files), and so do NAT
  routers, sleep and network changes. Before reusing a session that has been idle, call `check`
  (an SMB ECHO) under a short deadline and reconnect if it fails, so that a dropped connection
  does not fail the next real request. `is_usable` tells whether a session can still send.

## Verification

With both `testing` and `smb`, `testing::smb::MemoryServer` (from `simsmb::testing`) is a strict
in-memory SMB server: it authenticates, signs and encrypts like a real one, serves disk shares from
an in-memory tree, enumerates them, and injects transport failures, error statuses and tampered
responses (`Fault`). Connect a client with `SmbClient::connect(config, MemoryServer::connect(&server))`.
`tests/smb.rs` runs every operation against it.

`scripts/samba-test.sh` starts two throw-away user-mode Samba servers on 127.0.0.1 (Homebrew
`samba` or the Debian package) and runs the live tests and the blocking executor against every
combination of a plain and an encryption-only server, a plain and an encrypted share, and
`SMB_ENCRYPT`.

For another server, set `SMB_HOST`, `SMB_USER`, `SMB_PASSWORD` and optionally `SMB_DOMAIN`,
`SMB_PORT` and `SMB_ROOT`. Run `cargo run --features smb --example smb_executor` to list the root.
For live tests, set `SMB_ROOT` to a writable disposable directory including its share and set
`SMB_SHARE` to the share name alone. Set `SMB_ENCRYPT=1` to require encryption in the file test.

```sh
cargo test --all-features --test smb -- live:: --include-ignored
```
