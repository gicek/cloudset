//! SMB 2.1 and 3.x over a caller-provided message transport, built on [simsmb](https://docs.rs/simsmb).
//!
//! The client opens no sockets and starts no timers: enforce deadlines in the transport or around each call.
//! Keep one client per authenticated session. Before reusing an idle session, [`SmbClient::check`] it. After a
//! transport failure, reconnect with a fresh transport and reopen file handles. Never automatically replay a mutation
//! whose outcome is unknown. Writes are atomic: see [`SmbClient::write`].
use crate::{CloudError, Entry, File, FileHandle, FileRange, Limits, Precondition, RemotePath, entry::Locator};
use simsmb::{ClientConfig, Credentials, Dialect, EncryptionPolicy, NtStatus, SystemEnvironment, TreeId};
use std::sync::Arc;

mod driver;
mod files;
#[cfg(feature = "smb-tokio")]
mod tcp;
pub use driver::{MessageTransport, SmbDriver, SmbStep};
pub use files::is_temporary;
/// A message transport: one complete, unframed SMB message per `send` or `receive`.
///
/// This is [`simsmb::Transport`]. Over TCP port 445, add and strip the four-byte Direct TCP header, for example with
/// [`simsmb::framing`]. The client sends one request and then receives until its final response arrives.
pub use simsmb::Transport as SmbTransport;
#[cfg(feature = "smb-tokio")]
#[cfg_attr(docsrs, doc(cfg(feature = "smb-tokio")))]
pub use tcp::TokioTcpTransport;
type Result<T> = std::result::Result<T, CloudError>;
type Client<T> = simsmb::Client<T, SystemEnvironment>;

/// Server credentials and optional root, expressed as `share/subdirectory`.
#[derive(Clone)]
pub struct SmbConnection {
    server: String,
    port: u16,
    credentials: Credentials,
    encrypt: bool,
    root: RemotePath,
    limits: Limits,
}

impl std::fmt::Debug for SmbConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmbConnection").finish_non_exhaustive()
    }
}

fn validate(path: &RemotePath) -> Result<()> {
    if path
        .segments()
        .iter()
        .any(|s| s.contains([':', '*', '?', '"', '<', '>', '|']) || s.ends_with([' ', '.']) || s.encode_utf16().count() > 255)
        || path.segments().iter().map(|s| s.encode_utf16().count() + 1).sum::<usize>() > 32767
    {
        return Err(CloudError::InvalidPath);
    }
    Ok(())
}

impl SmbConnection {
    /// Start at the server share list. Pass a host name or IP without a scheme.
    ///
    /// # Errors
    /// An empty username or malformed server returns `InvalidConnection`.
    pub fn new(server: &str, user: &str, password: impl Into<String>, domain: &str) -> Result<Self> {
        if server.is_empty()
            || server.encode_utf16().count() > 255
            || (server.contains(':') && server.parse::<std::net::Ipv6Addr>().is_err())
            || server.contains(['/', '\\', '@', '#', '?'])
            || server.chars().any(|c| c.is_control() || c.is_whitespace())
            || user.is_empty()
        {
            return Err(CloudError::InvalidConnection);
        }
        Ok(Self {
            server: server.to_owned(),
            port: 445,
            credentials: Credentials::new(user, password).with_domain(domain),
            encrypt: false,
            root: RemotePath::root(),
            limits: Limits::default(),
        })
    }

    /// Restrict paths to a share, optionally followed by a directory. Empty resets to server mode.
    ///
    /// # Errors
    /// Returns `InvalidPath` for unsafe or malformed SMB paths.
    pub fn with_root(mut self, root: &str) -> Result<Self> {
        self.root = RemotePath::parse(root)?;
        validate(&self.root)?;
        Ok(self)
    }

    /// Set the endpoint port (default 445).
    #[must_use]
    pub fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    /// Target for the caller's TCP connection.
    #[must_use]
    pub fn endpoint(&self) -> (&str, u16) {
        (&self.server, self.port)
    }

    /// Require SMB 3 encryption even when the server permits signed plaintext.
    #[must_use]
    pub fn require_encryption(mut self) -> Self {
        self.encrypt = true;
        self
    }

    /// Bound whole reads, ranged reads, directory sizes and upload chunk sizes.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    fn client_config(&self) -> ClientConfig {
        // Share enumeration decodes IPC$, printers and other non-disk shares before they are filtered out;
        // directory listings count `.` and `..`.
        let limits = simsmb::Limits::default()
            .with_max_directory_entries(self.limits.max_entries.saturating_add(2))
            .with_max_shares(self.limits.max_entries.saturating_add(64));
        let config = ClientConfig::new(self.server.clone(), self.credentials.clone()).with_limits(limits);
        if self.encrypt {
            config.with_dialects([Dialect::Smb300, Dialect::Smb302, Dialect::Smb311]).with_encryption(EncryptionPolicy::Required)
        } else {
            config.with_dialects(Dialect::DEFAULT)
        }
    }

    fn resolve(&self, path: &RemotePath, mutation: bool) -> Result<(String, String)> {
        let full = RemotePath::from_segments(self.root.segments().iter().chain(path.segments()).cloned())?;
        validate(&full)?;
        let (share, rest) = full.segments().split_first().ok_or(CloudError::InvalidPath)?;
        if share.eq_ignore_ascii_case("IPC$") || (mutation && (path.is_root() || rest.is_empty())) {
            return Err(CloudError::InvalidPath);
        }
        Ok((share.clone(), rest.join("\\")))
    }
}

/// One authenticated session. Keeps the most recently used share connected and reconnects the tree only when an
/// operation addresses another share.
pub struct SmbClient<T> {
    config: SmbConnection,
    // `None` after a failed reconnect: every operation then returns `InvalidConnection`.
    client: Option<Client<T>>,
    tree: Option<(String, TreeId)>,
    identity: Arc<()>,
}

impl<T> std::fmt::Debug for SmbClient<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmbClient").finish_non_exhaustive()
    }
}

impl<T: SmbTransport> SmbClient<T> {
    /// Negotiate and authenticate over an already connected transport.
    ///
    /// # Errors
    /// Returns an error on transport, negotiation or authentication failure.
    pub async fn connect(config: SmbConnection, transport: T) -> Result<Self> {
        let client = Client::connect(config.client_config(), transport, SystemEnvironment).await?;
        Ok(Self { config, client: Some(client), tree: None, identity: Arc::new(()) })
    }

    /// Replace a lost connection without retrying any outstanding request.
    ///
    /// # Errors
    /// Returns the new session’s connection or authentication error.
    pub async fn reconnect(&mut self, transport: T) -> Result<()> {
        self.client = None;
        self.tree = None;
        *self = Self::connect(self.config.clone(), transport).await?;
        Ok(())
    }

    /// Whether this session can still send requests. `false` after a transport failure, a response that failed
    /// verification, a cancelled request or a failed [`Self::reconnect`]: reconnect with a fresh transport.
    #[must_use]
    pub fn is_usable(&self) -> bool {
        self.client.as_ref().is_some_and(Client::is_usable)
    }

    /// Send an SMB ECHO and wait for its answer, to find out whether a session that has been idle still works.
    /// Servers drop idle connections (Windows after 15 minutes without open files), and so do NAT routers and
    /// network changes; checking first keeps a dropped connection from failing the next real request.
    ///
    /// # Errors
    /// `InvalidConnection` when the connection no longer works.
    pub async fn check(&mut self) -> Result<()> {
        Ok(self.client()?.echo().await?)
    }

    fn client(&mut self) -> Result<&mut Client<T>> {
        self.client.as_mut().ok_or(CloudError::InvalidConnection)
    }

    async fn tree(&mut self, share: &str) -> Result<TreeId> {
        if let Some((name, tree)) = &self.tree
            && name == share
        {
            return Ok(*tree);
        }
        let previous = self.tree.take();
        let client = self.client()?;
        if let Some((_, tree)) = previous {
            // A server that refuses to disconnect the old tree only keeps it connected until logoff.
            match client.tree_disconnect(tree).await {
                Ok(()) | Err(simsmb::Error::Status { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        let tree = client.tree_connect(share).await?;
        self.tree = Some((share.to_owned(), tree));
        Ok(tree)
    }

    async fn shares(&mut self) -> Result<Vec<Entry>> {
        let max = self.config.limits.max_entries;
        let shares = self.client()?.list_shares().await?;
        let mut result = Vec::new();
        for share in shares.into_iter().filter(simsmb::Share::is_disk) {
            if result.len() >= max {
                return Err(CloudError::TooLarge);
            }
            let path = RemotePath::root().join(&share.name)?;
            validate(&path)?;
            result.push(files::directory(path));
        }
        Ok(result)
    }

    /// Disconnect the current share and log off.
    ///
    /// # Errors
    /// Returns an error if disconnection or logoff fails.
    pub async fn revoke(mut self) -> Result<()> {
        let tree = self.tree.take();
        let mut client = self.client.take().ok_or(CloudError::InvalidConnection)?;
        if let Some((_, tree)) = tree {
            client.tree_disconnect(tree).await?;
        }
        client.logoff().await?;
        Ok(())
    }
}

/// Maps simsmb failures: server statuses by meaning, transport failures and poisoned sessions to
/// `InvalidConnection`, protocol and security failures to `InvalidResponse`.
impl From<simsmb::Error> for CloudError {
    fn from(e: simsmb::Error) -> Self {
        use simsmb::Error;
        match e {
            Error::Status { status, .. } => match status {
                NtStatus::OBJECT_NAME_NOT_FOUND | NtStatus::OBJECT_PATH_NOT_FOUND | NtStatus::NO_SUCH_FILE | NtStatus::BAD_NETWORK_NAME => {
                    Self::NotFound
                }
                NtStatus::ACCESS_DENIED | NtStatus::NOT_A_DIRECTORY | NtStatus::FILE_IS_A_DIRECTORY => Self::Forbidden,
                NtStatus::LOGON_FAILURE | NtStatus::ACCOUNT_DISABLED | NtStatus::PASSWORD_EXPIRED | NtStatus::ACCOUNT_LOCKED_OUT => {
                    Self::ReauthRequired
                }
                NtStatus::OBJECT_NAME_COLLISION => Self::PreconditionFailed,
                NtStatus::DISK_FULL | NtStatus::QUOTA_EXCEEDED => Self::QuotaExceeded,
                NtStatus(code) => Self::Provider { code: code.into() },
            },
            Error::Auth(_) => Self::ReauthRequired,
            Error::LimitExceeded(_) => Self::TooLarge,
            // Local failures: no usable connection could be configured or used.
            Error::Transport(_) | Error::Poisoned | Error::Random | Error::InvalidArgument(_) => Self::InvalidConnection,
            _ => Self::InvalidResponse("SMB protocol or security negotiation failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roots_and_boundaries() -> Result<()> {
        let server = SmbConnection::new("nas", "user", "secret", "domain")?;
        assert_eq!(server.endpoint(), ("nas", 445));
        assert_eq!(server.clone().with_port(1445).endpoint(), ("nas", 1445));
        let path = RemotePath::parse("音楽/file")?;
        let root = RemotePath::root();
        for (prefix, relative) in [("", "Files/sub/音楽/file"), ("Files", "sub/音楽/file"), ("Files/sub", "音楽/file")] {
            let c = server.clone().with_root(prefix)?;
            assert_eq!(c.resolve(&RemotePath::parse(relative)?, false)?, ("Files".into(), "sub\\音楽\\file".into()));
            assert_eq!(c.resolve(&root, true), Err(CloudError::InvalidPath));
        }
        assert_eq!(server.resolve(&path, true)?, ("音楽".into(), "file".into()));
        assert!(server.resolve(&RemotePath::parse("Files")?, true).is_err());
        for bad in ["IPC$/srvsvc", "ipc$", "Files/data:stream", "Files/*", "Files/foo.", "Files/a ", "Files/a?/name"] {
            assert_eq!(server.resolve(&RemotePath::parse(bad)?, false), Err(CloudError::InvalidPath));
        }
        assert!(server.clone().with_root("Files/../other").is_err());
        assert!(server.with_root(&"a".repeat(256)).is_err());
        for (host, user) in [("", "u"), ("nas", ""), ("a/b", "u"), ("a b", "u"), ("nas:445", "u"), ("u@nas", "u")] {
            assert_eq!(SmbConnection::new(host, user, "p", "").unwrap_err(), CloudError::InvalidConnection);
        }
        assert!(SmbConnection::new("fe80::1", "u", "p", "").is_ok());
        Ok(())
    }

    #[test]
    fn client_configuration() -> Result<()> {
        let plain = SmbConnection::new("nas", "user", "secret", "").unwrap().with_limits(Limits::default().with_max_entries(0));
        let config = plain.client_config();
        assert_eq!(config.dialects(), &Dialect::DEFAULT);
        assert_eq!(config.encryption(), EncryptionPolicy::IfRequired);
        assert_eq!((config.limits().max_directory_entries, config.limits().max_shares), (2, 64));
        let encrypted = plain.require_encryption().client_config();
        assert_eq!(encrypted.dialects(), &[Dialect::Smb300, Dialect::Smb302, Dialect::Smb311]);
        assert_eq!(encrypted.encryption(), EncryptionPolicy::Required);
        Ok(())
    }

    #[test]
    fn status_mapping() {
        use simsmb::{Command, Error};
        let status = |status: u32| Error::Status { command: Command::Create, status: NtStatus(status) };
        for (error, expected) in [
            (status(0xc0000034), CloudError::NotFound),
            (status(0xc000003a), CloudError::NotFound),
            (status(0xc00000cc), CloudError::NotFound),
            (status(0xc0000022), CloudError::Forbidden),
            (status(0xc0000035), CloudError::PreconditionFailed),
            (status(0xc000006d), CloudError::ReauthRequired),
            (status(0xc000007f), CloudError::QuotaExceeded),
            (status(0xc0000044), CloudError::QuotaExceeded),
            (status(0xc0000101), CloudError::Provider { code: 0xc0000101 }),
            (Error::Auth("guest"), CloudError::ReauthRequired),
            (Error::LimitExceeded("entries"), CloudError::TooLarge),
            (Error::Poisoned, CloudError::InvalidConnection),
            (Error::Transport(std::io::ErrorKind::BrokenPipe.into()), CloudError::InvalidConnection),
            (Error::Security("signature"), CloudError::InvalidResponse("SMB protocol or security negotiation failed")),
            (Error::Malformed("header"), CloudError::InvalidResponse("SMB protocol or security negotiation failed")),
            (Error::Unsupported("cipher"), CloudError::InvalidResponse("SMB protocol or security negotiation failed")),
        ] {
            assert_eq!(CloudError::from(error), expected);
        }
    }
}
