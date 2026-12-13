//! SMB 2.1 and 3.x over a caller-provided message transport.
//!
//! Operations need a Tokio timer context. Keep one client per authenticated session.
//! After transport failure, reconnect with a fresh transport and reopen file handles.
//! Never automatically replay a mutation whose outcome is unknown.
use crate::{CloudError, Entry, File, FileHandle, FileRange, Limits, Precondition, RemotePath, entry::Locator};
pub use smolder_core::transport::{SmbTransport, TokioTcpTransport};
use smolder_core::{
    auth::NtlmCredentials,
    client::{Authenticated, Connection, TreeConnected},
    error::CoreError,
    pipe::{NamedPipe, PipeAccess, SmbSessionConfig, connect_session_with_transport},
    policy::{ConfidentialityPolicy, SecurityPolicy},
    rpc::PipeRpcClient,
    srvsvc::SrvsvcClient,
};
use smolder_proto::smb::smb2::*;
use std::sync::Arc;

mod driver;
mod files;
pub use driver::{MessageTransport, SmbDriver, SmbStep};
type Result<T> = std::result::Result<T, CloudError>;

/// Server credentials and optional root, expressed as `share/subdirectory`.
#[derive(Clone)]
pub struct SmbConnection {
    config: SmbSessionConfig,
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
        let auth = NtlmCredentials::new(user, password).with_domain(domain);
        Ok(Self {
            config: SmbSessionConfig::new(server, auth).with_dialects(vec![
                Dialect::Smb210,
                Dialect::Smb300,
                Dialect::Smb302,
                Dialect::Smb311,
            ]),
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
        self.config = self.config.with_port(port);
        self
    }

    /// Target for the caller's TCP connection.
    #[must_use]
    pub fn endpoint(&self) -> (&str, u16) {
        (self.config.server(), self.config.port())
    }

    /// Require SMB 3 encryption even when the server permits signed plaintext.
    #[must_use]
    pub fn require_encryption(mut self) -> Self {
        self.config = self.config.with_dialects(vec![Dialect::Smb300, Dialect::Smb302, Dialect::Smb311]).with_security_policy(
            SecurityPolicy::credentialed()
                .with_minimum_dialect(Dialect::Smb300)
                .with_confidentiality(ConfidentialityPolicy::RequireSmbEncryption),
        );
        self
    }

    /// Bound whole reads, ranged reads, directory sizes and upload chunk sizes.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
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

type Tree<T> = Connection<T, TreeConnected>;
enum State<T> {
    Session(Connection<T, Authenticated>),
    Share(String, Tree<T>),
}

/// Reuses the authenticated connection and the last connected share.
pub struct SmbClient<T> {
    config: SmbConnection,
    state: Option<State<T>>,
    identity: Arc<()>,
}

impl<T> std::fmt::Debug for SmbClient<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmbClient").finish_non_exhaustive()
    }
}

impl<T: SmbTransport + Send> SmbClient<T> {
    /// Negotiate and authenticate over an already connected transport.
    ///
    /// # Errors
    /// Returns an error on transport, negotiation or authentication failure.
    pub async fn connect(config: SmbConnection, transport: T) -> Result<Self> {
        let mut limits = config.config.resource_limits();
        // RPC decodes non-disk and system shares before we filter the result.
        limits.max_ndr_entries = limits.max_ndr_entries.min(config.limits.max_entries.saturating_add(64));
        let session_config = config.config.clone().with_resource_limits(limits);
        let session = connect_session_with_transport(transport, &session_config).await?;
        Ok(Self { config, state: Some(State::Session(session)), identity: Arc::new(()) })
    }

    /// Replace a lost connection without retrying any outstanding request.
    ///
    /// # Errors
    /// Returns the new session’s connection or authentication error.
    pub async fn reconnect(&mut self, transport: T) -> Result<()> {
        self.state = None;
        *self = Self::connect(self.config.clone(), transport).await?;
        Ok(())
    }

    async fn session(&mut self) -> Result<Connection<T, Authenticated>> {
        match self.state.take().ok_or(CloudError::InvalidConnection)? {
            State::Session(s) => Ok(s),
            State::Share(_, t) => Ok(t.tree_disconnect().await?),
        }
    }

    async fn tree(&mut self, name: &str) -> Result<&mut Tree<T>> {
        if !matches!(&self.state, Some(State::Share(n, _)) if n == name) {
            let unc = format!(r"\\{}\{}", self.config.config.server(), name);
            let tree = self.session().await?.tree_connect(&TreeConnectRequest::from_unc(&unc)).await?;
            self.state = Some(State::Share(name.to_owned(), tree));
        }
        match &mut self.state {
            Some(State::Share(_, tree)) => Ok(tree),
            _ => Err(CloudError::InvalidConnection),
        }
    }

    async fn shares(&mut self) -> Result<Vec<Entry>> {
        self.tree("IPC$").await?;
        let Some(State::Share(name, tree)) = self.state.take() else { return Err(CloudError::InvalidConnection) };
        let pipe = NamedPipe::open(tree, "srvsvc", PipeAccess::ReadWrite).await?;
        let mut rpc = SrvsvcClient::bind(PipeRpcClient::new(pipe)).await?;
        let shares = rpc.share_enum_level1().await;
        let tree = rpc.into_rpc().into_pipe().close().await?;
        self.state = Some(State::Share(name, tree));
        let mut result = Vec::new();
        for s in shares?.into_iter().filter(|s| s.share_type & 0xffff == 0) {
            if result.len() >= self.config.limits.max_entries {
                return Err(CloudError::TooLarge);
            }
            let path = RemotePath::root().join(&s.name)?;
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
        self.session().await?.logoff().await?;
        Ok(())
    }
}

impl From<CoreError> for CloudError {
    fn from(e: CoreError) -> Self {
        match e {
            CoreError::UnexpectedStatus { status, .. } => match status {
                0xc0000034 | 0xc000003a | 0xc000000f | 0xc00000cc => Self::NotFound,
                0xc0000022 | 0xc0000103 | 0xc00000ba => Self::Forbidden,
                0xc000006d | 0xc0000072 | 0xc0000071 | 0xc0000234 => Self::ReauthRequired,
                0xc0000035 => Self::PreconditionFailed,
                0xc000007f | 0xc0000044 => Self::QuotaExceeded,
                code => Self::Provider { code: code.into() },
            },
            CoreError::Auth(_) => Self::ReauthRequired,
            CoreError::Io(_) | CoreError::Timeout(_) | CoreError::ConnectionPoisoned => Self::InvalidConnection,
            CoreError::ResourceLimit { .. } | CoreError::AllocationFailed(_) => Self::TooLarge,
            CoreError::RemoteOperation { code, .. } => Self::Provider { code: code.into() },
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
        let path = RemotePath::parse("音楽/file")?;
        let root = RemotePath::root();
        for (prefix, relative) in [("", "Files/sub/音楽/file"), ("Files", "sub/音楽/file"), ("Files/sub", "音楽/file")] {
            let c = server.clone().with_root(prefix)?;
            assert_eq!(c.resolve(&RemotePath::parse(relative)?, false)?, ("Files".into(), "sub\\音楽\\file".into()));
            assert_eq!(c.resolve(&root, true), Err(CloudError::InvalidPath));
        }
        assert_eq!(server.resolve(&path, true)?, ("音楽".into(), "file".into()));
        assert!(server.resolve(&RemotePath::parse("Files")?, true).is_err());
        for bad in ["IPC$/srvsvc", "Files/data:stream", "Files/*", "Files/foo.", "Files/a ", "Files/a?/name"] {
            assert_eq!(server.resolve(&RemotePath::parse(bad)?, false), Err(CloudError::InvalidPath));
        }
        assert!(server.with_root("Files/../other").is_err());
        Ok(())
    }

    #[test]
    fn status_mapping() {
        for (status, expected) in [
            (0xc0000034, CloudError::NotFound),
            (0xc0000035, CloudError::PreconditionFailed),
            (0xc000006d, CloudError::ReauthRequired),
            (0xc000007f, CloudError::QuotaExceeded),
        ] {
            assert_eq!(CloudError::from(CoreError::UnexpectedStatus { command: Command::Create, status }), expected);
        }
    }
}
