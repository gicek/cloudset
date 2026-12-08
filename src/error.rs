use std::time::Duration;

/// Why a cloud storage operation failed. Transport failures (offline, timeout, TLS) are reported by the caller's
/// executor, not here.
///
/// New variants may be added in minor versions; match the ones you handle and keep a fallback arm.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CloudError {
    /// Credentials are invalid or revoked: the user must sign in again.
    #[error("authentication required")]
    ReauthRequired,
    /// Authenticated but not allowed to access this location.
    #[error("access denied")]
    Forbidden,
    /// The file or directory does not exist, or its parent directory is missing.
    #[error("not found")]
    NotFound,
    /// A conditional write was rejected: the remote changed since it was last read (or it exists although "absent" was
    /// required).
    #[error("remote changed since it was last read")]
    PreconditionFailed,
    /// This provider cannot enforce the requested write precondition atomically. No write was started.
    #[error("atomic write precondition is unsupported")]
    UnsupportedPrecondition,
    /// A mutation may have committed, but its outcome could not be verified. Reconcile before retrying.
    #[error("remote commit could not be confirmed")]
    CommitUnconfirmed,
    /// A [`crate::FileHandle`] no longer reads the file it was opened for: the file was replaced or changed. Open it
    /// again and start over with what was read from it.
    #[error("file handle is stale")]
    StaleHandle,
    /// The server ignored the byte range and answered with the whole file. Nothing was returned.
    #[error("byte ranges are unsupported")]
    UnsupportedRange,
    /// The storage is full.
    #[error("storage quota exceeded")]
    QuotaExceeded,
    /// Too many requests. Retry later.
    #[error("rate limited")]
    RateLimited {
        /// How long the server asked to wait, when it said so in seconds.
        retry_after: Option<Duration>,
    },
    /// Any other unexpected status code.
    #[error("server returned HTTP {status}")]
    Server {
        /// The status code.
        status: u16,
    },
    /// The provider's API reported an error of its own that has no closer match (a Synology Web API error code, which
    /// is not an HTTP status even where the numbers overlap).
    #[error("provider error code {code}")]
    Provider {
        /// The provider's error code.
        code: i64,
    },
    /// The response does not follow the protocol; carries a short reason that contains no remote data.
    #[error("invalid response: {0}")]
    InvalidResponse(&'static str),
    /// The response body exceeds [`crate::Limits`].
    #[error("response too large")]
    TooLarge,
    /// A redirect to another origin, or a downgrade from HTTPS to HTTP.
    #[error("redirect to another origin refused")]
    InsecureRedirect,
    /// More redirects than [`crate::Limits::max_redirects`].
    #[error("too many redirects")]
    TooManyRedirects,
    /// The URL is plain HTTP and the caller did not allow it ([`crate::Transport::RequireHttps`]).
    #[error("plain http is not allowed for this server")]
    InsecureEndpoint,
    /// The server address is invalid (scheme, host, user info, query string).
    #[error("invalid server address: {0}")]
    InvalidEndpoint(&'static str),
    /// The remote path is invalid (empty segment, `.` / `..`, control characters).
    #[error("invalid remote path")]
    InvalidPath,
    /// The OAuth callback `state` does not match the one sent (or is missing): possibly a forged callback, so it is
    /// discarded.
    #[error("authorization state mismatch")]
    StateMismatch,
    /// The user denied or cancelled on the authorization page, or the provider returned an error.
    #[error("authorization denied")]
    AuthorizationDenied,
    /// The Synology account uses two-step verification: sign in again with the one-time code from the authenticator app.
    /// Also reported when the code was wrong or expired.
    #[error("one-time code required")]
    OtpRequired,
    /// Persisted connection data cannot be read.
    #[error("invalid stored connection")]
    InvalidConnection,
    /// The operation was advanced after it finished, or given a response on its first advance: the caller's drive loop
    /// is wrong.
    #[error("operation driven out of order")]
    OutOfOrder,
}
