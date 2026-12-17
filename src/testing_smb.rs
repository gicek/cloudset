//! In-memory SMB server ([`simsmb::testing`]) for testing [`crate::smb::SmbClient`] without a network.
//!
//! [`MemoryServer`] authenticates with NTLMv2, signs and encrypts like a real server, serves disk shares from an
//! in-memory file tree and enumerates them over `srvsvc`. [`MemoryTransport`] implements
//! [`SmbTransport`](crate::smb::SmbTransport); [`Fault`] injects transport failures, error statuses and hostile
//! responses.
//!
//! ```
//! use cloudset::{RemotePath, smb::{SmbClient, SmbConnection}, testing::smb::{Credentials, MemoryServer, ShareConfig}};
//!
//! # async fn example() -> Result<(), cloudset::CloudError> {
//! let server = MemoryServer::new()
//!     .with_user(Credentials::new("alice", "secret"))
//!     .with_share(ShareConfig::disk("public"))
//!     .with_file("public", "docs/readme.txt", b"hello")
//!     .into_shared();
//! let config = SmbConnection::new("nas", "alice", "secret", "")?.with_root("public")?;
//! let mut client = SmbClient::connect(config, MemoryServer::connect(&server)).await?;
//! let file = client.read(RemotePath::parse("docs/readme.txt")?).await?;
//! assert_eq!(file.map(|f| f.data).as_deref(), Some(&b"hello"[..]));
//! assert_eq!(server.lock().unwrap().file("public", "docs/readme.txt").as_deref(), Some(&b"hello"[..]));
//! # Ok(()) }
//! # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(example()).unwrap();
//! ```
//!
//! Memory transports complete every call immediately, so any executor (or a single poll) drives them.

pub use simsmb::testing::*;
pub use simsmb::{Command, Dialect, NtStatus};
