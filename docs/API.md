# Interface overview

Every public item of cloudset on one page: its signature and what it is for. The [API
reference](https://docs.rs/cloudset) has the full documentation of each item, the [Usage guide](GUIDE.md) shows how
they fit together, and [Provider notes](PROVIDERS.md) describe what each provider does with them.

## Client

### `Client` (struct)

File operations on one connection. Each method returns an independent `Operation`; nothing is sent until you advance
it.

- `fn new(connection: Connection, config: ClientConfig) -> Self`: A client for one connection.
- `fn connection(&self) -> &Connection`: The connection this client uses.
- `fn config(&self) -> &ClientConfig`: The configuration this client uses.
- `fn with_connection(&self, connection: Connection) -> Self`: The same configuration with another connection, such as
  the refreshed one from `Done::connection`.
- `fn with_config(&self, config: ClientConfig) -> Self`: The same connection with another configuration, such as one
  with a newer `ClientConfig::now`.
- `fn stat(&self, path: RemotePath) -> BoxOperation<Option<Entry>>`: Metadata of a file or directory; `None` if it
  does not exist.
- `fn list(&self, dir: RemotePath) -> BoxOperation<Vec<Entry>>`: Direct children of a directory, sorted by path; a
  missing directory reports `NotFound`.
- `fn read(&self, path: RemotePath) -> BoxOperation<Option<File>>`: File contents with the metadata of the same
  version; `None` if it does not exist. The file must fit in `Limits::max_body_bytes`, otherwise the read fails with
  `CloudError::TooLarge`.
- `fn open(&self, path: RemotePath) -> BoxOperation<Option<FileHandle>>`: Locates a file for `read_range`; `None` if
  it does not exist. A directory reports `CloudError::InvalidResponse`, and the connection root
  `CloudError::InvalidPath`.
- `fn read_range(&self, file: &FileHandle, offset: u64, len: usize) -> BoxOperation<FileRange>`: Up to `len` bytes of
  an open file, starting at `offset`: fewer only at the end of the file, and none at or past it. One request, which
  downloads the range and nothing else. `len` is bound by `Limits::max_body_bytes`; a longer range reports
  `CloudError::TooLarge` before anything is sent.
- `fn supports_write_precondition(&self, size: usize, precondition: &Precondition) -> bool`: Whether this backend can
  enforce the requested condition for this payload. The server can still reject a supported write due to a conflict or
  permissions.
- `fn write(&self, path: RemotePath, data: Vec<u8>, precondition: Precondition) -> BoxOperation<Entry>`: Writes a
  file. An unavailable guarantee returns `CloudError::UnsupportedPrecondition` before mutation. A rejected condition
  returns `CloudError::PreconditionFailed`. If confirmation fails after submission, reconcile the remote content
  before retrying. Use `supports_write_precondition` for capability discovery. A missing parent directory reports
  `CloudError::NotFound` on WebDAV; Dropbox, OneDrive and Google Drive create it.
- `fn create_dir(&self, path: RemotePath) -> BoxOperation<()>`: Creates a directory; an existing one counts as
  success, a file with the same name reports `Forbidden`, and a missing parent reports `NotFound`.
- `fn delete(&self, path: RemotePath) -> BoxOperation<()>`: Deletes a file or directory; a missing one counts as
  success. Deleting the connection root returns `InvalidPath`.
- `fn rename(&self, from: RemotePath, to: RemotePath) -> BoxOperation<Entry>`: Moves or renames a file or directory.
  The destination must not exist and its parent directory must; on success the result is the entry at its new path.
- `fn revoke(&self) -> BoxOperation<()>`: Best-effort revocation of the server-side authorization: Nextcloud deletes
  the app password, Dropbox and Google revoke the token (on Google, the whole grant), and Synology ends the session
  and hands back the connection without it; the stored password could still sign in again, so delete the stored
  connection to forget it. WebDAV and OneDrive have no revocation endpoint (on OneDrive the user removes the app under
  "App access" at account.live.com).

### `ClientConfig` (struct)

Settings shared by every request of a `Client`.

- `user_agent: String`: The `User-Agent` header. Nextcloud also shows it as the device name under "Devices &
  sessions".
- `limits: Limits`: Resource limits.
- `now: Option<SystemTime>`: The current time; the crate never reads the clock. When set, OAuth tokens are refreshed
  shortly before they expire; otherwise only after a 401. Set it again for long-lived clients.
- `fn new(user_agent: impl Into<String>) -> Self`: Default limits and no current time.
- `fn with_now(self, now: SystemTime) -> Self`: Sets `ClientConfig::now`.
- `fn with_limits(self, limits: Limits) -> Self`: Sets `ClientConfig::limits`.

## Connections

### `Connection` (struct)

Everything needed to access one storage. `Debug` does not print passwords or tokens.

- `fn webdav(endpoint: Endpoint, username: impl Into<String>, password: impl Into<String>) -> Self`: A WebDAV
  connection. `endpoint` is the collection used as the root; the user name and password are sent with HTTP Basic
  authentication. For Nextcloud, prefer an app password (see `nextcloud`).
- `fn with_pinned_certificate(self, pinned: PinnedCertificate) -> Result<Self, CloudError>`: Pins a server certificate
  the user confirmed. Only WebDAV, Nextcloud and Synology connections whose addresses are all `https://` can do this.
- `fn certificate_pin(&self) -> Option<CertificatePin>`: The pinned certificate and its origin (the origin of the
  WebDAV or DSM address; for Nextcloud, the server's origin, which the WebDAV address shares).
- `fn with_endpoint(self, endpoint: Endpoint) -> Result<Self, CloudError>`: Moves a Synology connection to another
  address of the same device, such as a QuickConnect route that `Resolution::probe` found. The password goes to the
  new address from then on, protected by its certificate. When the origin changes, the pinned certificate (which
  belongs to the old origin) and the session (DSM ties it to the client's IP) are dropped; the next operation signs in
  again. The old session is not signed out: DSM ends it after its idle timeout.
- `fn with_root_folder(self, root: RemotePath) -> Result<Self, CloudError>`: Moves a Synology connection to another
  root folder on the same device, such as one the user picked from a listing of a connection without a root folder.
  The session and the trusted-device token stay, so no new sign-in or one-time code is needed. The folder is not
  checked here: list or stat it first. `RemotePath::root` makes paths relative to the device itself, whose top level
  lists the shared folders.
- `fn quickconnect(&self) -> Option<(&QuickConnectId, Region)>`: The QuickConnect ID a Synology connection was
  resolved from and the region of its control host; resolve it again when the stored address stops answering (the
  device moved, or the client left the local network).
- `fn provider(&self) -> ProviderKind`: The provider.
- `fn endpoint(&self) -> Option<&Endpoint>`: WebDAV root address (`…/remote.php/dav/files/<user>/` on Nextcloud), or
  the DSM address on Synology; `None` for OAuth providers.
- `fn root_folder(&self) -> Option<&RemotePath>`: The Synology root folder (`shared folder/path`) that paths are
  relative to, `RemotePath::root` for the whole device; `None` for everything else.
- `fn server(&self) -> Option<&Endpoint>`: Nextcloud server root address; `None` for everything else.
- `fn account(&self) -> &str`: The account to show the user: the WebDAV or DSM user name, the Nextcloud login name, or
  the email address (or, when the provider has none, the display name) of an OAuth account.
- `fn host(&self) -> &str`: Host name for display.
- `fn is_secure(&self) -> bool`: Whether the transport is encrypted: false only for plain-HTTP WebDAV / Nextcloud /
  Synology the user confirmed.
- `fn access_scope(&self) -> Option<AccessScope>`: Access scope of an OAuth provider; `None` for everything else
  (WebDAV reaches the whole account anyway).
- `fn to_bytes(&self) -> Zeroizing<Vec<u8>>`: The connection, credentials included, as an opaque versioned blob. Store
  it in the system keychain or credential manager as is.
- `fn from_bytes(bytes: &[u8]) -> Result<Self, CloudError>`: Restores a connection from `Connection::to_bytes`. Stored
  addresses were already confirmed by the user, so plain HTTP is accepted.

### `ProviderKind` (enum)

A storage provider.

- `WebDav`: Any WebDAV server (RFC 4918).
- `Nextcloud`: Nextcloud, signed in with Login Flow v2 and accessed over WebDAV.
- `Dropbox`: Dropbox (API v2).
- `OneDrive`: OneDrive (Microsoft Graph).
- `GoogleDrive`: Google Drive (Drive API v3).
- `Synology`: Synology DSM 7 through the File Station API, reached directly or through QuickConnect (see `synology`).
- `fn access_scopes(self) -> &'static [AccessScope]`: Supported access scopes, in order of preference. Providers with
  an app-specific folder list `AppFolder` first: callers use it by default and treat it directly as the working
  directory, so users need not browse remote directories. WebDAV, Nextcloud and Synology have no app folder and their
  credentials reach the whole account, so they only offer `Full`.

### `Transport` (enum)

Whether plain HTTP is allowed. Pass `AllowInsecureHttp` only for self-hosted servers the user explicitly confirmed.

- `RequireHttps`: Only `https://` addresses.
- `AllowInsecureHttp`: `http://` addresses too.

### `Endpoint` (struct)

A validated server address: `http(s)://host[:port]/path/`, without user info, query string, or fragment; the path ends
with `/`.

- `fn complete_address(input: &str) -> String`: Completes the scheme of a server address typed by the user. Input that
  already has `scheme://` is returned as is (trimmed). Otherwise, an IP address host (IPv4, or IPv6 in brackets) gets
  `http://`, since LAN NAS devices rarely have certificates, and anything else (a domain name) gets `https://`. The
  platform uses the completed address to decide whether plain HTTP must be confirmed first, then passes it to
  `Endpoint::parse`.
- `fn parse(text: &str, transport: Transport) -> Result<Self, CloudError>`: Parses and validates a server address. A
  trailing `/` is added to the path.
- `fn as_str(&self) -> &str`: The normalized address.
- `fn is_secure(&self) -> bool`: Whether the address is `https://`.
- `fn host(&self) -> &str`: The host name.

### `AccessScope` (enum)

Access scope of an OAuth provider: read and write only the app-specific folder, or the whole drive (directory chosen
by the user).

- `AppFolder`: Only the app's own folder; paths are relative to it.
- `Full`: The whole drive; paths are relative to its root.

### `PinnedCertificate` (struct)

A server certificate the user confirmed: SHA-256 of the leaf certificate DER. When system validation fails, the
executor accepts only a certificate that matches it exactly. Fingerprints are not secret, so `Debug` prints it.

- `fn from_slice(bytes: &[u8]) -> Result<Self, CloudError>`: A fingerprint from the 32 bytes of a SHA-256 digest.
- `fn as_bytes(&self) -> &[u8; 32]`: The digest.

### `CertificatePin` (struct)

A pinned certificate and the origin it applies to: only requests to this origin (same scheme, host, and port) carry
it; all other requests use system validation alone.

- `fn new(endpoint: &Endpoint, certificate: PinnedCertificate) -> Result<Self, CloudError>`: A pin for the origin of
  `endpoint`.
- `fn certificate(&self) -> PinnedCertificate`: The pinned fingerprint.
- `fn applies_to(&self, url: &str) -> bool`: Whether requests to `url` carry this pinned certificate.

## Paths and entries

### `RemotePath` (struct)

A path relative to the storage root, stored as segments. The root is the empty path.

- `fn root() -> Self`: The root of the connection.
- `fn parse(text: &str) -> Result<Self, CloudError>`: Parses `a/b/c`. Leading and trailing `/` are ignored; empty
  inner segments (`a//b`) are rejected.
- `fn from_segments(segments: impl IntoIterator<Item = String>) -> Result<Self, CloudError>`: A path from already
  split segments, such as names from a listing.
- `fn join(&self, name: &str) -> Result<Self, CloudError>`: This path with one more segment.
- `fn parent(&self) -> Option<Self>`: The path without its last segment; `None` for the root.
- `fn name(&self) -> Option<&str>`: The last segment; `None` for the root.
- `fn segments(&self) -> &[String]`: The segments, from the root down.
- `fn is_root(&self) -> bool`: Whether this is the root.
- `fn starts_with(&self, ancestor: &RemotePath) -> bool`: Whether `ancestor` is this path or one of its parents.

### `Entry` (struct)

Metadata of a file or directory.

- `path: RemotePath`: The path relative to the connection's root.
- `is_dir: bool`: Whether it is a directory.
- `size: Option<u64>`: Size in bytes, for files whose provider reports one.
- `modified_at: Option<SystemTime>`: Last modification time reported by the server.
- `revision: Option<Revision>`: The file's version, for `Precondition::Matches`. Directories usually have none.

### `Revision` (struct)

A version identifier from the remote (ETag / rev), stored and sent back verbatim and only compared for equality.

- `fn new(value: impl Into<String>) -> Self`: Wraps a version string, such as one stored after an earlier read.
- `fn as_str(&self) -> &str`: The version string, for storing it.

### `File` (struct)

File contents together with the metadata of the same version.

- `data: Vec<u8>`: The contents.
- `entry: Entry`: Metadata of the version that was read.

### `FileHandle` (struct)

A file located for ranged reads: what `Client::open` returns and `Client::read_range` takes.

- `fn entry(&self) -> &Entry`: Metadata of the file when it was opened.

### `FileRange` (struct)

The bytes `Client::read_range` returns.

- `data: Vec<u8>`: The bytes: as many as asked for, fewer only at the end of the file.
- `handle: Option<FileHandle>`: A renewed handle for the same version of the file, when the provider's download link
  had expired and the read fetched a new one (OneDrive). Use it for further reads; the old handle would renew its link
  on every read.

### `Precondition` (enum)

Precondition for a write; if it does not hold, the write fails with `CloudError::PreconditionFailed` and the remote is
unchanged.

- `None`: Overwrite unconditionally.
- `Absent`: Create only if the file does not exist.
- `Matches(Revision)`: Overwrite only if the remote version is still this one.

## Operations

### `Operation` (trait)

A sans-IO state machine for one unit of work, such as reading a file.

- `type Output`: The result type.
- `fn take_connection(&mut self) -> Option<Connection>`: Takes a newly refreshed connection. Call after every advance,
  including an error, before sending the next request. Persist it immediately so cancelling an operation or losing
  transport cannot discard a rotated credential. For drivers that do not take updates early, a successful operation
  returns the update in `Done::connection`.
- `fn advance(&mut self, response: Option<HttpResponse>) -> Result<Step<Self::Output>, CloudError>`: Advances the
  operation. Pass `None` on the first call, then the response to the previous request. Calling it again after it
  returned `Step::Done` or an error reports `CloudError::OutOfOrder`.

### `BoxOperation` (type)

```rust
type BoxOperation<T> = Box<dyn Operation<Output = T>>
```

A boxed operation, as returned by `Client`.

### `Step` (enum)

What an operation wants next: a request to execute, or its result.

- `Send(HttpRequest)`: Execute this request and pass the response to the next `Operation::advance`.
- `Done(Done<T>)`: The operation finished.

### `Done` (struct)

The result of a finished operation.

- `value: T`: The operation's result.
- `connection: Option<Connection>`: A changed connection, such as one with a refreshed OAuth token. When it is set,
  replace the stored connection with it; the old one may no longer work.
- `fn new(value: T) -> Self`: A result without a connection change.
- `fn with_connection(self, connection: Option<Connection>) -> Self`: Attaches a changed connection.

### `run` (fn)

```rust
fn run<T>(
    operation: &mut dyn Operation<Output = T>,
    mut transport: impl FnMut(HttpRequest) -> HttpResponse,
) -> Result<Done<T>, CloudError>
```

Runs an operation to completion with a synchronous transport function that cannot fail, such as an in-memory test
server. For a real network, write the loop yourself so the transport can report its own errors (see the README).

### `run_with_updates` (fn)

```rust
fn run_with_updates<T>(
    operation: &mut dyn Operation<Output = T>,
    mut transport: impl FnMut(HttpRequest) -> HttpResponse,
    mut store: impl FnMut(Connection),
) -> Result<T, CloudError>
```

Like `run`, but hands every connection update to `store` as soon as it exists and before the next request is sent, so
a rotated credential survives an operation that fails afterwards. The update never comes back a second time in the
result.

### `Progress` (enum)

What a `Subtask` wants next.

- `Send(HttpRequest)`: Return this request from the composite operation's `advance`.
- `Finished(Result<T, CloudError>)`: The sub-operation finished, successfully or not.

### `map` (fn)

```rust
fn map<T: 'static, U: 'static>(operation: BoxOperation<T>, transform: impl FnMut(T) -> U + Send + 'static) -> BoxOperation<U>
```

Maps an operation's result to another type, leaving its requests and connection changes as they are.

### `Subtask` (struct)

One sub-operation inside a composite operation.

- `fn start(operation: BoxOperation<T>, connection: &mut Option<Connection>) -> (Self, Progress<T>)`: Starts the
  sub-operation and returns its first step.
- `fn advance(&mut self, response: Option<HttpResponse>, connection: &mut Option<Connection>) -> Progress<T>`:
  Advances the sub-operation; if it finishes with a new connection, writes it to `connection`.

## HTTP

### `HttpRequest` (struct)

A request built by the crate for the caller to execute. Send it as is: do not follow redirects, store cookies or use a
cache.

- `method: Method`: The request method.
- `url: String`: The absolute URL, including the query string.
- `headers: Vec<(String, String)>`: Header names and values, in order. Names may repeat.
- `body: Vec<u8>`: The request body; empty when there is none.
- `fn new(method: Method, url: impl Into<String>) -> Self`: A request without headers or body.
- `fn with_header(self, name: impl Into<String>, value: impl Into<String>) -> Self`: Adds a header.
- `fn with_body(self, body: impl Into<Vec<u8>>) -> Self`: Sets the body.
- `fn header(&self, name: &str) -> Option<&str>`: The value of the first header with this name, compared
  case-insensitively, with surrounding whitespace trimmed.

### `HttpResponse` (struct)

The response the caller builds after executing a request. Header names are case-insensitive.

- `status: u16`: The status code, including 1xx–5xx codes as received (redirects are not followed by the executor).
- `headers: Vec<(String, String)>`: Header names and values, in order.
- `body: Vec<u8>`: The body, read up to `Limits::max_body_bytes` + 1 bytes.
- `fn new(status: u16) -> Self`: A response with this status, no headers and an empty body.
- `fn with_header(self, name: impl Into<String>, value: impl Into<String>) -> Self`: Adds a header.
- `fn with_headers<N: Into<String>, V: Into<String>>(self, headers: impl IntoIterator<Item = (N, V)>) -> Self`: Adds
  several headers.
- `fn with_body(self, body: impl Into<Vec<u8>>) -> Self`: Sets the body.
- `fn header(&self, name: &str) -> Option<&str>`: The value of the first header with this name, compared
  case-insensitively, with surrounding whitespace trimmed.
- `fn is_success(&self) -> bool`: Whether the status is 2xx.

### `Method` (enum)

An HTTP method. Executors should send `Method::as_str` rather than match on the variants, so new methods need no
change on their side.

- `Get`: `GET`.
- `Put`: `PUT`.
- `Patch`: `PATCH`.
- `Post`: `POST`.
- `Delete`: `DELETE`.
- `Propfind`: WebDAV `PROPFIND` (RFC 4918).
- `Mkcol`: WebDAV `MKCOL` (RFC 4918).
- `Move`: WebDAV `MOVE` (RFC 4918).
- `fn as_str(self) -> &'static str`: The method name as sent on the wire, such as `"PROPFIND"`.

### `Limits` (struct)

Resource limits. Data from the remote is checked against them before it is parsed.

- `max_body_bytes: usize`: Maximum bytes in one response body, and so the largest file `Client::read` returns. The
  executor reads at most this many bytes plus one; anything longer is reported as `CloudError::TooLarge`. Default: 16
  MiB.
- `max_entries: usize`: Maximum entries accepted from one directory listing. Default: 10,000.
- `max_redirects: u8`: Maximum redirects followed for one request. Default: 5.
- `upload_chunk_bytes: usize`: Size of one request body in a chunked upload. Dropbox, OneDrive and Google Drive upload
  a file larger than this (on Google Drive, larger than 5 MiB) through an upload session in pieces of this size,
  rounded down to what the provider accepts (a multiple of 4 MiB on Dropbox, 320 KiB on OneDrive and 256 KiB on Google
  Drive), but at least one such unit. Default: 10 MiB.
- `fn with_max_body_bytes(self, bytes: usize) -> Self`: Sets `Limits::max_body_bytes`.
- `fn with_max_entries(self, entries: usize) -> Self`: Sets `Limits::max_entries`.
- `fn with_max_redirects(self, redirects: u8) -> Self`: Sets `Limits::max_redirects`.
- `fn with_upload_chunk_bytes(self, bytes: usize) -> Self`: Sets `Limits::upload_chunk_bytes`.

## Errors

### `CloudError` (enum)

Why a cloud storage operation failed. Transport failures (offline, timeout, TLS) are reported by the caller's
executor, not here.

- `ReauthRequired`: Credentials are invalid or revoked: the user must sign in again.
- `Forbidden`: Authenticated but not allowed to access this location.
- `NotFound`: The file or directory does not exist, or its parent directory is missing.
- `PreconditionFailed`: A conditional write was rejected: the remote changed since it was last read (or it exists
  although "absent" was required).
- `UnsupportedPrecondition`: This provider cannot enforce the requested write precondition atomically. No write was
  started.
- `CommitUnconfirmed`: A mutation may have committed, but its outcome could not be verified. Reconcile before
  retrying.
- `StaleHandle`: A `FileHandle` no longer reads the file it was opened for: the file was replaced or changed. Open it
  again and start over with what was read from it.
- `UnsupportedRange`: The server ignored the byte range and answered with the whole file. Nothing was returned.
- `QuotaExceeded`: The storage is full.
- `RateLimited`: Too many requests. Retry later.
- `Server`: Any other unexpected status code.
- `Provider`: The provider's API reported an error of its own that has no closer match (a Synology Web API error code,
  which is not an HTTP status even where the numbers overlap).
- `InvalidResponse(&'static str)`: The response does not follow the protocol; carries a short reason that contains no
  remote data.
- `TooLarge`: The response body exceeds `Limits`.
- `InsecureRedirect`: A redirect to another origin, or a downgrade from HTTPS to HTTP.
- `TooManyRedirects`: More redirects than `Limits::max_redirects`.
- `InsecureEndpoint`: The URL is plain HTTP and the caller did not allow it (`Transport::RequireHttps`).
- `InvalidEndpoint(&'static str)`: The server address is invalid (scheme, host, user info, query string).
- `InvalidPath`: The remote path is invalid (empty segment, `.` / `..`, control characters).
- `StateMismatch`: The OAuth callback `state` does not match the one sent (or is missing): possibly a forged callback,
  so it is discarded.
- `AuthorizationDenied`: The user denied or cancelled on the authorization page, or the provider returned an error.
- `OtpRequired`: The Synology account uses two-step verification: sign in again with the one-time code from the
  authenticator app. Also reported when the code was wrong or expired.
- `InvalidConnection`: Persisted connection data cannot be read.
- `OutOfOrder`: The operation was advanced after it finished, or given a response on its first advance: the caller's
  drive loop is wrong.

## OAuth sign-in (`cloudset::oauth`)

OAuth 2.0 authorization code flow (public client + PKCE, RFC 6749 / 7636 / 8252).

`OAuthClient`, `Authorization` and `DropboxAppRequest` are also exported from the crate root.

### `OAuthClient` (struct)

The caller's OAuth app configuration: a public client, with the client secret Google issues to desktop apps when there
is one.

- `client_id: String`: The client ID (Dropbox: the app key) from the provider's developer console.
- `redirect_uri: String`: Callback URL: a custom scheme registered in the provider's console, such as
  `com.example.app.oauth://callback`, or the loopback address the app listens on for this sign-in, such as
  `http://127.0.0.1:49152/`.
- `client_secret: Option<Zeroizing<String>>`: The client secret of a Google "Desktop app" client, which Google expects
  with every token request although it ships inside the app and protects nothing (PKCE does that). `None` for every
  client type registered without one: Google's iOS clients, Microsoft public clients and Dropbox with PKCE.
- `folder_name: Option<String>`: Name of the app folder on providers that have none of their own: Google Drive with
  `AccessScope::AppFolder` uses a visible folder with this name in the drive root, created on first access. Required
  there (otherwise `begin` reports `CloudError::InvalidConnection`); ignored by every other provider and scope, whose
  app folder is named by the app registration.
- `fn new(client_id: impl Into<String>, redirect_uri: impl Into<String>) -> Self`: A client without an app folder
  name.
- `fn with_client_secret(self, secret: impl Into<String>) -> Self`: Sets `OAuthClient::client_secret`. It is sent in
  the body of token requests and stored with the connection, because refreshing needs it too.
- `fn with_folder_name(self, name: impl Into<String>) -> Self`: Sets `OAuthClient::folder_name`.
- `fn callback_scheme(&self) -> String`: The redirect's URL scheme, which the app claims to receive the callback;
  empty for an unparsable redirect.

### `DropboxAppRequest` (struct)

Authorization parameters handed to the official Dropbox Android app (the same protocol as `AuthActivity` in the
official `dropbox-sdk-java` SDK). The platform puts them into a `com.dropbox.android.AUTHENTICATE_V2` intent; the app
returns the authorization code and `auth_state` unchanged.

- `app_key: String`: The app key.
- `auth_state: String`: `oauth2code:<code_challenge>:S256:offline`: tells the app to run the PKCE authorization code
  flow, and comes back unchanged as `state`.
- `query_params: String`: Query parameters read by older app versions; same content as `auth_state`.

### `DROPBOX_APP_CODE_TOKEN_TYPE` (const)

```rust
const DROPBOX_APP_CODE_TOKEN_TYPE: &str = "oauth2code:"
```

Token type returned by the app for the PKCE authorization code flow: `oauth2code:` in the `ACCESS_TOKEN` field (with
the colon, matching `TokenType.OAUTH2CODE` in the official SDK; verified on a device), with the authorization code in
the `ACCESS_SECRET` field.

### `Authorization` (struct)

An authorization in progress: holds the verifier and `state`; `Debug` does not print them.

- `fn url(&self) -> &str`: Authorization page to open in the system browser.
- `fn callback_scheme(&self) -> String`: Scheme of the callback URL (required by `ASWebAuthenticationSession`).
- `fn accepts(&self, callback_url: &str) -> bool`: Whether a callback belongs to this authorization (URL matches the
  registered one, `state` matches), without consuming it. Android's callback activity uses this to forward only the
  callback it is waiting for.
- `fn complete(&self, callback_url: &str, config: &ClientConfig) -> Result<BoxOperation<Connection>, CloudError>`:
  Validates the callback, exchanges the authorization code for tokens, and looks up the account name. A callback that
  does not match the registered URL, a mismatched `state`, or an `error` fails immediately without any request.
- `fn dropbox_app_request(&self) -> Option<DropboxAppRequest>`: Parameters for authorizing through the official
  Dropbox Android app; `None` if the provider is not Dropbox.
- `fn accepts_dropbox_app(&self, state: &str) -> bool`: Whether a result returned by the app belongs to this
  authorization (`state` compared in constant time), without consuming it.
- `fn complete_dropbox_app(&self, token_type: &str, code: &str, state: &str, config: &ClientConfig) ->
  Result<BoxOperation<Connection>, CloudError>`: Validates the result returned by the Dropbox app, exchanges the
  authorization code for tokens, and looks up the account name. A mismatched `state` reports `StateMismatch`; a token
  type other than the authorization code, or an empty code (the user cancelled), reports `AuthorizationDenied`;
  neither sends a request. The app opens the authorization page and there is no callback URL, so the token exchange
  omits `redirect_uri` (RFC 6749 §4.1.3: it is only required when the authorization request included it).
- `fn dropbox_app_url(&self, scheme: &str) -> Option<String>`: iOS: URL that launches the Dropbox app (the same
  protocol as `DropboxMobileOAuthManager` in the official SwiftyDropbox SDK). `scheme` is `dbapi-2` (App Store build)
  or `dbapi-8-emm` (enterprise build), chosen by the platform based on which one can be opened; `None` if the provider
  is not Dropbox.
- `fn accepts_dropbox_app_callback(&self, callback_url: &str) -> bool`: iOS: whether the app's return URL (`db-<app
  key>://1/connect?...`) belongs to this authorization, without consuming it. A path other than `/connect` means the
  user cancelled in the app; it is still accepted (and reported as denied by `complete_dropbox_app_callback`),
  otherwise the user would be stuck on "Signing in" forever.
- `fn complete_dropbox_app_callback(&self, callback_url: &str, config: &ClientConfig) ->
  Result<BoxOperation<Connection>, CloudError>`: iOS: validates the app's return URL and exchanges tokens. Newer app
  versions send `oauth_code`, older ones `oauth_token=oauth2code:` and `oauth_token_secret`; the rules are the same as
  `complete_dropbox_app`.

### `begin` (fn)

```rust
fn begin(provider: ProviderKind, access: AccessScope, client: OAuthClient, random: &[u8; 64]) -> Result<Authorization, CloudError>
```

Starts authorization. `random` must come from the system CSPRNG: the first 32 bytes become the PKCE verifier, the last
32 bytes the `state`.

## Nextcloud sign-in (`cloudset::nextcloud`)

Nextcloud Login Flow v2: trades a browser sign-in for an app-specific password, then accesses files over WebDAV.

### `LoginFlow` (struct)

A login flow: open `login_url` in the system browser and pass `poll` to `poll_login`.

- `login_url: String`: The login page to open in the system browser.
- `poll: LoginPoll`: What `poll_login` needs.

### `LoginPoll` (struct)

Data needed for polling. `Debug` does not print the token.

### `begin_login` (fn)

```rust
fn begin_login(server: &Endpoint, config: &ClientConfig) -> BoxOperation<LoginFlow>
```

Starts Login Flow v2 on the server the user entered.

### `poll_login` (fn)

```rust
fn poll_login(poll: &LoginPoll, config: &ClientConfig) -> BoxOperation<Option<Connection>>
```

Yields `None` while the user has not finished authorizing; the caller polls again a few seconds later.

## Synology sign-in (`cloudset::synology`)

Synology DSM 7 through the File Station API, reached directly or through QuickConnect.

### `SignIn` (struct)

What `sign_in` needs. `Debug` does not print the password or the one-time code.

- `fn new(endpoint: Endpoint, root: RemotePath, username: impl Into<String>, password: impl Into<String>) -> Self`:
  Signs in to DSM at `endpoint` as `username`; `root` is the folder that paths are relative to (a shared folder,
  optionally followed by a path inside it).
- `fn with_otp_code(self, code: impl Into<String>) -> Self`: The one-time code from the authenticator app, after a
  sign-in reported `CloudError::OtpRequired`. DSM then trusts this device (named after `ClientConfig::user_agent`), so
  later sign-ins need no code.
- `fn with_quickconnect(self, id: QuickConnectId, region: Region) -> Self`: Remembers the QuickConnect ID the address
  came from, so the connection can be resolved again later (`Connection::quickconnect`).

### `sign_in` (fn)

```rust
fn sign_in(request: SignIn, config: &ClientConfig) -> BoxOperation<Connection>
```

Signs in, checks that the root folder exists, and yields the connection.

## QuickConnect (`cloudset::synology::quickconnect`)

QuickConnect: finds a Synology device by its QuickConnect ID, on the local network, over the internet or through
Synology's relay.

### `Region` (enum)

Where QuickConnect's control and relay servers are: everywhere else, or mainland China.

- `Global`: `quickconnect.to`.
- `ChinaMainland`: `quickconnect.cn`, Synology's separate infrastructure for mainland China.
- `fn control_host(self) -> &'static str`: The control host a resolution starts with.
- `fn other(self) -> Self`: The other region, to resolve again after the first region's control host could not be
  reached.
- `fn from_address(input: &str) -> Option<Self>`: The region an address typed by the user names, such as
  `quickconnect.cn/my-nas` or `https://my-nas.quickconnect.to`; `None` for a bare ID.

### `QuickConnectId` (struct)

A validated QuickConnect ID: letters, digits and hyphens, starting with a letter, at most 63 characters (it becomes a
DNS label). Stored in lowercase.

- `fn parse(input: &str) -> Result<Self, CloudError>`: Reads an ID typed by the user: `my-nas`,
  `quickconnect.to/my-nas`, `https://my-nas.quickconnect.cn` or a relay address such as
  `https://my-nas.de3.quickconnect.to/`.
- `fn as_str(&self) -> &str`: The ID.

### `Route` (enum)

How a candidate reaches the device.

- `LocalNetwork`: An address on the device's local network; only reachable from inside it.
- `Internet`: A public address: DDNS, Synology's SmartDNS name, or the router's public IP with a forwarded port.
- `Relay`: Synology's relay. Always reachable while the device is online, but slower; use it last.

### `Candidate` (struct)

A DSM address to probe, and how it reaches the device.

- `endpoint: Endpoint`: The DSM address; pass it to `synology::SignIn::new` or `Connection::with_endpoint` once a
  probe confirmed it.
- `route: Route`: How it reaches the device.

### `Resolution` (struct)

What a control host knows about a device.

- `fn id(&self) -> &QuickConnectId`: The QuickConnect ID.
- `fn region(&self) -> Region`: The region of the control host that knew the device. Store it with the connection, so
  the next resolution starts there.
- `fn candidates(&self) -> &[Candidate]`: Direct addresses, most preferred first: local network names and IPs, then
  public names and IPs.
- `fn probe(&self, endpoint: &Endpoint, config: &ClientConfig) -> BoxOperation<bool>`: Checks that `endpoint` answers
  as this device. Resolves to `false` for any other answer: another device, an error status, something that is not
  DSM. Transport failures stay with your executor; treat them as `false`. This tells reachable addresses apart; it
  does not authenticate the device (see the module documentation).
- `fn request_relay(&self, config: &ClientConfig) -> BoxOperation<Vec<Candidate>>`: Asks the control host to open a
  relay tunnel and returns the relay's addresses, the control host's own domain first. Probe them like any other
  candidate: the tunnel can take a moment to come up.

### `resolve` (fn)

```rust
fn resolve(id: &QuickConnectId, region: Region, config: &ClientConfig) -> BoxOperation<Resolution>
```

Looks the device up, following regional redirects; see the module documentation.

## In-memory servers (`cloudset::testing`, feature `testing`)

In-memory WebDAV server for tests (`testing` feature): implements the methods and conditional-request semantics the
crate uses, and can simulate concurrent modification, weak ETags, and directory redirects. Callers' tests use it to
drive the real operation state machines without a network.

### `BASE` (const)

```rust
const BASE: &str = "https://dav.example.com/dav/"
```

WebDAV root URL of the server; use it for the connection's `Endpoint`.

### `MemoryDav` (struct)

In-memory WebDAV server. Paths are split on `/`; the root directory always exists.

- `authorization: String`: The exact `Authorization` header it accepts; anything else gets a 401.
- `weak_etags: bool`: Whether ETags are weak (`W/"…"`), as on some servers, so conditional requests cannot use them.
- `modify_before_get: u8`: Before each of the next N GETs, "another device" modifies the target file first.
- `ignore_ranges: bool`: Whether GET ignores `Range` and answers with the whole file, as servers without range support
  do.
- `sabre_ranges: bool`: Whether `Range: bytes=0-0` is answered with the whole file as partial content, as sabre/dav
  (Nextcloud, ownCloud) does.
- `requests: Vec<HttpRequest>`: Every request received, in order.
- `mkcol_forbidden_in: Vec<String>`: MKCOL under these directories always returns 405 (simulates servers such as
  Synology that also return 405 when permission is denied).
- `fn new(authorization: &str) -> Self`: `authorization` is the exact expected `Authorization` header; anything else
  gets a 401.
- `fn put_external(&mut self, path: &str, data: &[u8])`: Writes directly as "another device" (bypassing the crate).
- `fn mkdir_external(&mut self, path: &str)`: Creates a directory directly as "another device".
- `fn data(&self, path: &str) -> Option<Vec<u8>>`: The contents of the file at `path`, if there is one.
- `fn is_dir(&self, path: &str) -> bool`: Whether a directory exists at `path` (the empty path is the root).
- `fn handle(&mut self, request: HttpRequest) -> HttpResponse`: Handles one request; every request is recorded in
  order in `requests`.

### `cloudset::testing::oauth`

In-memory Dropbox / OneDrive with their authorization pages and token endpoints. In-memory Dropbox / OneDrive / Google
Drive for tests (`testing` feature): implements the endpoints the crate uses with the request and response shapes of
the official APIs, plus authorization pages and token endpoints. The authorization page records the PKCE challenge and
the token exchange checks the verifier, so sign-in can be tested end to end.

#### `GOOGLE_APP_FOLDER` (const)

```rust
const GOOGLE_APP_FOLDER: &str = "cloudset-test"
```

Name of the app folder in My Drive used by the tests (the caller's `OAuthClient::folder_name`).

#### `Races` (struct)

Concurrent "other device" actions, each fired once before the matching request.

- `before_update: bool`: Before the next media update, another device uploads `changed elsewhere` to the same file.
- `before_create: bool`: Before the next create (file or folder), another device creates the same name in the same
  folder.
- `before_move: bool`: Before the next move, a file with the destination name shows up in the destination folder,
  older than the moved item (another device created it first, and the listing had not shown it yet).
- `after_move: bool`: Right after the next move, another device creates a file with the destination name (newer than
  the moved item).

#### `FakeProvider` (enum)

Which provider a `MemoryCloud` imitates.

- `Dropbox`: Dropbox API v2.
- `OneDrive`: OneDrive through Microsoft Graph.
- `GoogleDrive`: Google Drive API v3.

#### `APP_FOLDER` (const)

```rust
const APP_FOLDER: &str = "Apps/cloudset-test"
```

Location of the app-specific folder within the whole drive (the root of a Dropbox App folder app, and OneDrive's
`special/approot`).

#### `DROPBOX_FULL_APP_KEY` (const)

```rust
const DROPBOX_FULL_APP_KEY: &str = "full-app-key"
```

Dropbox sets the permission type per app: authorizing with this app key grants the whole drive, any other key the app
folder.

#### `MemoryCloud` (struct)

In-memory cloud drive: one tree represents the whole drive; the root always exists.

- `provider: FakeProvider`: The provider it imitates.
- `granted: Option<AccessScope>`: Access scope from the most recent authorization; every token issued afterwards has
  this scope.
- `requests: Vec<HttpRequest>`: Every request received, in order.
- `access_token: String`: The currently valid access token; anything else gets a 401.
- `refresh_token: String`: The currently valid refresh token.
- `rotate_refresh_token: bool`: Whether refreshing rotates the refresh token (Microsoft does).
- `revoked: bool`: The refresh token was revoked: refreshing returns 400 invalid_grant.
- `page_size: usize`: Maximum children per page (for testing paging).
- `client_secret: Option<String>`: The client secret the token endpoint requires with every code exchange and refresh,
  as Google does for desktop clients. `None`: a public client, which must not send one.
- `bare_etags: bool`: OneDrive file `eTag`s are bare tokens, as on personal accounts, instead of quoted entity-tags.
- `modify_before_download: u8`: Before each of the next N downloads, "another device" modifies the target file first.
- `ignore_ranges: bool`: Whether downloads ignore `Range` and answer with the whole file.
- `fn new(provider: FakeProvider) -> Self`: An empty drive with no authorization yet.
- `fn app_folder(&self) -> &'static str`: Where the provider keeps the app folder within the whole drive.
- `fn races(&mut self) -> &mut Races`: Concurrent writes by another device (Google Drive), fired once before the
  matching request.
- `fn copies(&self, path: &str) -> usize`: Google Drive: how many items with the last segment's name are in that
  folder (names are not unique there).
- `fn authorize(&mut self, authorization_url: &str) -> String`: Simulates the user clicking "Allow" on the
  authorization page: records the challenge and returns the callback URL with the authorization code and the original
  `state`.
- `fn expire_access_token(&mut self)`: Invalidates the current access token (simulating expiry); the next request
  carrying it gets a 401.
- `fn expire_download_urls(&mut self)`: Expires every pre-signed OneDrive download URL handed out so far; they answer
  401 from now on.
- `fn storage_path(&self, path: &str) -> String`: Location in the whole drive of a path as the caller sees it
  (relative to its root), for the current scope.
- `fn put_external(&mut self, path: &str, data: &[u8])`: Writes a file directly as "another device" (bypassing the
  crate). `path` is within the whole drive.
- `fn data(&self, path: &str) -> Option<Vec<u8>>`: The contents of the file at `path` within the whole drive, if there
  is one.
- `fn exists(&self, path: &str) -> bool`: Whether anything exists at `path` within the whole drive.
- `fn handle(&mut self, request: HttpRequest) -> HttpResponse`: Handles one request; every request is recorded in
  order in `requests`.

#### `ONEDRIVE_DOWNLOAD_HOST` (const)

```rust
const ONEDRIVE_DOWNLOAD_HOST: &str = "public.dl.example.net"
```

Origin of OneDrive's pre-signed download URLs (a different origin from Graph, without credentials).

#### `ONEDRIVE_UPLOAD_HOST` (const)

```rust
const ONEDRIVE_UPLOAD_HOST: &str = "upload.example.net"
```

Origin of OneDrive's pre-signed upload session URLs (a different origin from Graph, without credentials).

### `cloudset::testing::synology`

In-memory Synology device with its QuickConnect control hosts, relay and File Station API. In-memory Synology for
tests (`testing` feature): QuickConnect control hosts for both regions (`quickconnect.to` and `quickconnect.cn`) with
regional redirects and relay tunnels, DSM's `pingpong.cgi`, and the File Station API the crate uses, with the request
and response shapes of Synology's API guides.

#### `QUICKCONNECT_ID` (const)

```rust
const QUICKCONNECT_ID: &str = "cloudset-nas"
```

The device's QuickConnect ID.

#### `SERVER_ID` (const)

```rust
const SERVER_ID: &str = "0123456789"
```

The device's server ID, whose MD5 `pingpong.cgi` answers with.

#### `SHARE` (const)

```rust
const SHARE: &str = "home"
```

The shared folder that exists from the start.

#### `LAN_ADDRESS` (const)

```rust
const LAN_ADDRESS: &str = "https://192-168-1-20.cloudset-nas.direct.quickconnect.to:5001/"
```

The device's address on its local network (a SmartDNS name).

#### `PUBLIC_ADDRESS` (const)

```rust
const PUBLIC_ADDRESS: &str = "https://cloudset-nas.direct.quickconnect.to:15001/"
```

The device's public address (SmartDNS name with the forwarded port).

#### `relay_region` (fn)

```rust
fn relay_region(region: Region) -> &'static str
```

The relay region the device's tunnels open in.

#### `relay_address` (fn)

```rust
fn relay_address(region: Region) -> String
```

The relay address of the device in `region`.

#### `MemorySynology` (struct)

In-memory Synology device with its QuickConnect registration.

- `region: Region`: Where the device is registered.
- `reachable: Vec<String>`: DSM addresses that answer (as given to `Endpoint::parse`); the local network address by
  default.
- `other_device: Vec<String>`: DSM addresses that answer `pingpong.cgi` as another Synology device.
- `failing_hosts: Vec<String>`: Control hosts that answer 503.
- `tunnel_open: bool`: Whether a relay tunnel was requested.
- `username: String`: The DSM account.
- `password: String`: Its password.
- `otp_code: Option<String>`: The one-time code two-step verification expects; `None` when the account does not use
  it.
- `move_polls: u16`: Status polls a move takes before it finishes.
- `modify_before_download: u8`: Before each of the next N downloads, "another device" modifies the target file first.
- `ignore_ranges: bool`: Whether downloads ignore `Range` and answer with the whole file.
- `expire_before_download: bool`: The next download finds its session expired.
- `lose_uploads: bool`: Uploads report success but store nothing.
- `fail_renames: bool`: `Rename` calls fail with File Station's generic rename error.
- `refuse_sessions: bool`: Every session is refused right after sign-in, as when another client keeps replacing it.
- `race_moves: bool`: Moves find their destination taken by the time the task runs, as when another device got there
  first.
- `expire_during_move: bool`: The session expires during the next move's status poll, and DSM forgets the session's
  tasks with it.
- `requests: Vec<HttpRequest>`: Every request received, in order.
- `fn new(region: Region) -> Self`: A device registered in `region` with the shared folder `SHARE`, user `alice` and
  password `secret`.
- `fn expire_sessions(&mut self)`: Ends every session, as DSM does after its idle timeout.
- `fn change_client_address(&mut self)`: The client's IP changes (a phone switching networks): existing sessions are
  refused with 150 from now on.
- `fn put_external(&mut self, path: &str, data: &[u8])`: Writes a file directly as "another device"; `path` is
  absolute on the device (`home/a.txt`).
- `fn mkdir_external(&mut self, path: &str)`: Creates a folder directly as "another device".
- `fn data(&self, path: &str) -> Option<Vec<u8>>`: The contents of the file at `path`, if there is one.
- `fn is_dir(&self, path: &str) -> bool`: Whether a folder exists at `path`.
- `fn handle(&mut self, request: HttpRequest) -> HttpResponse`: Handles one request; every request is recorded in
  order in `requests`.
