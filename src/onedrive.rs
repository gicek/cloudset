//! OneDrive (Microsoft Graph v1.0, <https://learn.microsoft.com/graph/api/resources/onedrive>).
//!
//! The root depends on the access scope: `Files.ReadWrite.AppFolder` uses the app folder `special/approot` (shown in
//! OneDrive as "Apps › &lt;app name&gt;", created on first access); `Files.ReadWrite` uses the drive root. Items are addressed
//! by path: `{root}:/a/b:`.
//!
//! The version is the item's `eTag`. Reading downloads from `@microsoft.graph.downloadUrl` in the metadata (a pre-signed
//! HTTPS URL without credentials), then fetches the metadata again to check the `eTag`, retrying if it changed in between
//! (at most 3 times). Writing uploads small files with `PUT …:/content`, using `If-Match` (412 on a version mismatch) or
//! `conflictBehavior=fail` (409 if it already exists). Larger uploads send chunks to a pre-signed session URL.
//! A session cannot enforce a matching revision at commit; these writes report `UnsupportedPrecondition` before opening it.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::authorized::{Authorized, Next, Outgoing, Steps};
use crate::client::ClientConfig;
use crate::connection::{AccessScope, Connection};
use crate::entry::{Entry, File, FileHandle, FileRange, Locator, Precondition, Revision};
use crate::error::CloudError;
use crate::http::{HttpRequest, HttpResponse, Method, status_error};
use crate::operation::{BoxOperation, Ready};
use crate::path::RemotePath;
use crate::providers::{json_request, parse_utc};
use crate::range::Span;

const GRAPH: &str = "https://graph.microsoft.com/v1.0/me/drive";
const SELECT: &str = "$select=name,size,eTag,lastModifiedDateTime,folder,file";
const READ_ATTEMPTS: u8 = 3;
/// Percent-encodes everything in a path segment except unreserved characters (including `:`, which separates Graph
/// path addressing).
const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

#[derive(Clone)]
struct Drive {
    root: &'static str,
}

impl Drive {
    fn of(connection: &Connection) -> Result<Self, CloudError> {
        let root = match connection.access_scope().ok_or(CloudError::InvalidConnection)? {
            AccessScope::AppFolder => "special/approot",
            AccessScope::Full => "root",
        };
        Ok(Self { root })
    }

    /// Item URL; `suffix` is a sub-resource (`children`, `content`), and an empty string means the item itself.
    fn url(&self, path: &RemotePath, suffix: &str) -> String {
        let mut url = format!("{GRAPH}/{}", self.root);
        if !path.is_root() {
            let encoded: Vec<String> = path.segments().iter().map(|segment| utf8_percent_encode(segment, SEGMENT).to_string()).collect();
            url.push_str(":/");
            url.push_str(&encoded.join("/"));
            if !suffix.is_empty() {
                url.push(':');
            }
        }
        if !suffix.is_empty() {
            url.push('/');
            url.push_str(suffix);
        }
        url
    }
}

fn get(url: String) -> Outgoing {
    Outgoing::authorized(json_request(Method::Get, &url, None))
}

fn json_body(response: &HttpResponse) -> Result<Value, CloudError> {
    serde_json::from_slice(&response.body).map_err(|_| CloudError::InvalidResponse("json"))
}

fn error_code(response: &HttpResponse) -> String {
    serde_json::from_slice::<Value>(&response.body)
        .ok()
        .and_then(|json| json.pointer("/error/code").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default()
}

fn error_for(response: &HttpResponse) -> CloudError {
    match response.status {
        409 => CloudError::PreconditionFailed,
        // Graph reports insufficient storage as 403 + quotaLimitReached or as 507.
        403 if error_code(response) == "quotaLimitReached" => CloudError::QuotaExceeded,
        400 if error_code(response) == "invalidRequest" => CloudError::InvalidPath,
        _ => status_error(response),
    }
}

/// The error for a pre-signed download or upload URL. It carries no token, so a refusal says nothing about the
/// sign-in or the user's permissions, and a 400 nothing about the path.
fn presigned_error(response: &HttpResponse) -> CloudError {
    match response.status {
        400 | 401 | 403 => CloudError::Server { status: response.status },
        _ => error_for(response),
    }
}

fn entry(item: &Value, path: RemotePath) -> Entry {
    Entry {
        path,
        is_dir: item.get("folder").is_some(),
        size: item.get("size").and_then(Value::as_u64),
        modified_at: item.get("lastModifiedDateTime").and_then(Value::as_str).and_then(parse_utc),
        revision: item.get("eTag").and_then(Value::as_str).map(Revision::new),
    }
}

fn op<S: Steps + 'static>(steps: Result<S, CloudError>, connection: &Connection, config: &ClientConfig) -> BoxOperation<S::Output> {
    match steps.and_then(|steps| Authorized::new(steps, connection, config)) {
        Ok(operation) => Box::new(operation),
        Err(error) => Box::new(Ready::err(error)),
    }
}

// MARK: - Metadata and listing

struct Stat {
    drive: Drive,
    path: RemotePath,
}

impl Steps for Stat {
    type Output = Option<Entry>;

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        Ok(get(format!("{}?{SELECT}", self.drive.url(&self.path, ""))))
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<Option<Entry>>, CloudError> {
        match response.status {
            200 => Ok(Next::Done(Some(entry(&json_body(&response)?, self.path.clone())))),
            404 => Ok(Next::Done(None)),
            _ => Err(error_for(&response)),
        }
    }
}

pub(crate) fn stat(connection: &Connection, config: &ClientConfig, path: RemotePath) -> BoxOperation<Option<Entry>> {
    op(Drive::of(connection).map(|drive| Stat { drive, path }), connection, config)
}

struct List {
    drive: Drive,
    dir: RemotePath,
    entries: Vec<Entry>,
    max_entries: usize,
}

impl Steps for List {
    type Output = Vec<Entry>;

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        Ok(get(format!("{}?{SELECT}&$top=200", self.drive.url(&self.dir, "children"))))
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<Vec<Entry>>, CloudError> {
        if response.status == 422 && error_code(&response) == "notSupported" {
            // Children of a file.
            return Err(CloudError::NotFound);
        }
        if response.status != 200 {
            return Err(error_for(&response));
        }
        let json = json_body(&response)?;
        for item in json.get("value").and_then(Value::as_array).ok_or(CloudError::InvalidResponse("children"))? {
            let name = item.get("name").and_then(Value::as_str).ok_or(CloudError::InvalidResponse("name"))?;
            let Ok(path) = self.dir.join(name) else { continue };
            if self.entries.len() >= self.max_entries {
                return Err(CloudError::TooLarge);
            }
            self.entries.push(entry(item, path));
        }
        // The next page is a full URL; the driver checks that it is still on the Graph origin before sending credentials.
        if let Some(next) = json.get("@odata.nextLink").and_then(Value::as_str) {
            return Ok(Next::Request(get(next.to_owned())));
        }
        let mut entries = std::mem::take(&mut self.entries);
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Next::Done(entries))
    }
}

pub(crate) fn list(connection: &Connection, config: &ClientConfig, dir: RemotePath) -> BoxOperation<Vec<Entry>> {
    op(
        Drive::of(connection).map(|drive| List { drive, dir, entries: Vec::new(), max_entries: config.limits.max_entries }),
        connection,
        config,
    )
}

// MARK: - Reading

enum ReadState {
    Metadata,
    Download(Entry),
    Verify(Entry, Vec<u8>),
}

struct Read {
    drive: Drive,
    path: RemotePath,
    attempts: u8,
    state: ReadState,
}

impl Read {
    /// No `$select`: only the default response includes `@microsoft.graph.downloadUrl`, and naming it in `$select` still
    /// omits it (verified against the live API).
    fn metadata_request(&self) -> Outgoing {
        get(self.drive.url(&self.path, ""))
    }
}

impl Steps for Read {
    type Output = Option<File>;

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        self.attempts = 1;
        Ok(self.metadata_request())
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<Option<File>>, CloudError> {
        match std::mem::replace(&mut self.state, ReadState::Metadata) {
            ReadState::Metadata => {
                match response.status {
                    200 => {}
                    404 => return Ok(Next::Done(None)),
                    _ => return Err(error_for(&response)),
                }
                let item = json_body(&response)?;
                let entry = entry(&item, self.path.clone());
                if entry.is_dir {
                    return Err(CloudError::InvalidResponse("expected a file"));
                }
                let url =
                    item.get("@microsoft.graph.downloadUrl").and_then(Value::as_str).ok_or(CloudError::InvalidResponse("download url"))?;
                self.state = ReadState::Download(entry);
                // The pre-signed URL is the credential itself: no Authorization header, and the driver only allows HTTPS.
                Ok(Next::Request(Outgoing::anonymous(HttpRequest::new(Method::Get, url))))
            }
            ReadState::Download(entry) => match response.status {
                200 => {
                    self.state = ReadState::Verify(entry, response.body);
                    Ok(Next::Request(get(format!("{}?{SELECT}", self.drive.url(&self.path, "")))))
                }
                404 => Ok(Next::Done(None)),
                _ => Err(presigned_error(&response)),
            },
            ReadState::Verify(entry, data) => {
                match response.status {
                    200 => {}
                    404 => return Ok(Next::Done(None)),
                    _ => return Err(error_for(&response)),
                }
                let current = self::entry(&json_body(&response)?, self.path.clone());
                if current.revision.is_some() && current.revision == entry.revision {
                    return Ok(Next::Done(Some(File { data, entry })));
                }
                if self.attempts >= READ_ATTEMPTS {
                    return Err(CloudError::PreconditionFailed);
                }
                self.attempts += 1;
                Ok(Next::Request(self.metadata_request()))
            }
        }
    }
}

pub(crate) fn read(connection: &Connection, config: &ClientConfig, path: RemotePath) -> BoxOperation<Option<File>> {
    if path.is_root() {
        return Box::new(Ready::err(CloudError::InvalidPath));
    }
    op(Drive::of(connection).map(|drive| Read { drive, path, attempts: 0, state: ReadState::Metadata }), connection, config)
}

struct Open {
    drive: Drive,
    path: RemotePath,
}

impl Steps for Open {
    type Output = Option<FileHandle>;

    /// No `$select`, as in [`Read::metadata_request`]: the download URL only comes with the default response.
    fn first(&mut self) -> Result<Outgoing, CloudError> {
        Ok(get(self.drive.url(&self.path, "")))
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<Option<FileHandle>>, CloudError> {
        match response.status {
            200 => {}
            404 => return Ok(Next::Done(None)),
            _ => return Err(error_for(&response)),
        }
        let item = json_body(&response)?;
        let entry = entry(&item, self.path.clone());
        if entry.is_dir {
            return Err(CloudError::InvalidResponse("expected a file"));
        }
        let url = item.get("@microsoft.graph.downloadUrl").and_then(Value::as_str).ok_or(CloudError::InvalidResponse("download url"))?;
        Ok(Next::Done(Some(FileHandle { entry, locator: Locator::OneDrive(Zeroizing::new(url.to_owned())) })))
    }
}

pub(crate) fn open(connection: &Connection, config: &ClientConfig, path: RemotePath) -> BoxOperation<Option<FileHandle>> {
    op(Drive::of(connection).map(|drive| Open { drive, path }), connection, config)
}

enum RangeState {
    /// The ranged `GET` is out; `renewed` once the link was fetched again.
    Download { renewed: bool },
    /// The link was refused: the metadata is out again for a new one.
    Renew,
}

/// One `GET` of the handle's pre-signed URL with `Range`, as Graph documents for partial downloads. The URL is the
/// credential, and Graph promises it for a short time only ("might expire within minutes", an hour at most). What an
/// expired one answers is not documented, so any refusal has the metadata fetched again: the same `eTag` gives a new
/// URL for the same version, which is tried once and handed back in a renewed handle.
struct ReadRange {
    drive: Drive,
    file: FileHandle,
    url: Zeroizing<String>,
    span: Span,
    state: RangeState,
    renewed: Option<FileHandle>,
}

impl ReadRange {
    fn download(&self) -> Outgoing {
        let mut request = HttpRequest::new(Method::Get, self.url.as_str());
        request.headers.extend(self.span.headers());
        Outgoing::anonymous(request)
    }
}

impl Steps for ReadRange {
    type Output = FileRange;

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        Ok(self.download())
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<FileRange>, CloudError> {
        match std::mem::replace(&mut self.state, RangeState::Renew) {
            RangeState::Download { renewed } => match response.status {
                status if Span::answers(status) => {
                    let data = self.span.extract(response)?;
                    Ok(Next::Done(FileRange { data, handle: self.renewed.take() }))
                }
                400 | 401 | 403 | 404 | 410 if !renewed => Ok(Next::Request(get(self.drive.url(&self.file.entry.path, "")))),
                _ => Err(presigned_error(&response)),
            },
            RangeState::Renew => {
                match response.status {
                    200 => {}
                    404 => return Err(CloudError::NotFound),
                    _ => return Err(error_for(&response)),
                }
                let item = json_body(&response)?;
                let current = entry(&item, self.file.entry.path.clone());
                if current.is_dir || current.revision.is_none() || current.revision != self.file.entry.revision {
                    return Err(CloudError::StaleHandle);
                }
                let url =
                    item.get("@microsoft.graph.downloadUrl").and_then(Value::as_str).ok_or(CloudError::InvalidResponse("download url"))?;
                self.url = Zeroizing::new(url.to_owned());
                self.renewed = Some(FileHandle { entry: self.file.entry.clone(), locator: Locator::OneDrive(self.url.clone()) });
                self.state = RangeState::Download { renewed: true };
                Ok(Next::Request(self.download()))
            }
        }
    }
}

pub(crate) fn read_range(connection: &Connection, config: &ClientConfig, file: &FileHandle, span: Span) -> BoxOperation<FileRange> {
    let Locator::OneDrive(url) = &file.locator else { return Box::new(Ready::err(CloudError::StaleHandle)) };
    let state = RangeState::Download { renewed: false };
    op(
        Drive::of(connection).map(|drive| ReadRange { drive, file: file.clone(), url: url.clone(), span, state, renewed: None }),
        connection,
        config,
    )
}

// MARK: - Writing

/// Upload session chunks must be multiples of 320 KiB and strictly smaller than 60 MiB.
const CHUNK_UNIT: usize = 320 * 1024;
const MAX_CHUNK: usize = 60 * 1024 * 1024 - CHUNK_UNIT;
const MAX_SIMPLE_UPLOAD: usize = 250_000_000;

enum WriteState {
    Start,
    /// `PUT …:/content`, the whole file in one request.
    Simple,
    /// `createUploadSession` sent.
    Session,
    /// A chunk sent to the session's upload URL.
    Uploading {
        url: String,
    },
    /// `If-Match` was ignored because there was no file, and one was created: deleting it again.
    Discard,
}

struct Write {
    drive: Drive,
    path: RemotePath,
    data: Zeroizing<Vec<u8>>,
    precondition: Precondition,
    chunk: usize,
    simple_limit: usize,
    offset: usize,
    state: WriteState,
}

impl Write {
    fn behavior(&self) -> &'static str {
        match self.precondition {
            Precondition::Absent => "fail",
            _ => "replace",
        }
    }

    fn if_match(&self, mut request: HttpRequest) -> HttpRequest {
        if let Precondition::Matches(revision) = &self.precondition {
            request.headers.push(("If-Match".into(), revision.as_str().to_owned()));
        }
        request
    }

    /// The next chunk, sent to the pre-signed upload URL without credentials.
    fn chunk_request(&mut self, url: String) -> Outgoing {
        let end = (self.offset + self.chunk).min(self.data.len());
        let range = format!("bytes {}-{}/{}", self.offset, end - 1, self.data.len());
        let request =
            HttpRequest::new(Method::Put, url.clone()).with_header("Content-Range", range).with_body(self.data[self.offset..end].to_vec());
        self.state = WriteState::Uploading { url };
        Outgoing::anonymous(request)
    }

    fn written(&mut self, response: &HttpResponse, presigned: bool) -> Result<Next<Entry>, CloudError> {
        match response.status {
            // Graph ignores `If-Match` when the file is gone and creates it. The file that was to be replaced no
            // longer exists, so the write failed its condition: take the new file away again, that exact version only.
            201 if matches!(self.precondition, Precondition::Matches(_)) => {
                let item = json_body(response).map_err(|_| CloudError::CommitUnconfirmed)?;
                let id = item.get("id").and_then(Value::as_str).ok_or(CloudError::CommitUnconfirmed)?;
                let tag = item.get("eTag").and_then(Value::as_str).map(Revision::new).filter(Revision::is_single_match_tag);
                let tag = tag.ok_or(CloudError::CommitUnconfirmed)?;
                let url = format!("{GRAPH}/items/{}", utf8_percent_encode(id, SEGMENT));
                self.state = WriteState::Discard;
                Ok(Next::Request(Outgoing::authorized(json_request(Method::Delete, &url, None).with_header("If-Match", tag.as_str()))))
            }
            // A folder is in the way.
            501 if !presigned && error_code(response) == "notSupported" => Err(match self.precondition {
                Precondition::Absent => CloudError::PreconditionFailed,
                _ => CloudError::Forbidden,
            }),
            200 | 201 => {
                json_body(response).map(|item| Next::Done(entry(&item, self.path.clone()))).map_err(|_| CloudError::CommitUnconfirmed)
            }
            // With If-Match, the file no longer exists: it was deleted since the last read, which also counts as "changed".
            404 if matches!(self.precondition, Precondition::Matches(_)) => Err(CloudError::PreconditionFailed),
            _ if presigned => Err(presigned_error(response)),
            _ => Err(error_for(response)),
        }
    }
}

impl Steps for Write {
    type Output = Entry;

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        if !matches!(self.state, WriteState::Start) {
            return Err(CloudError::OutOfOrder);
        }
        if self.data.len() <= self.simple_limit {
            let url = format!("{}?@microsoft.graph.conflictBehavior={}", self.drive.url(&self.path, "content"), self.behavior());
            let request =
                HttpRequest::new(Method::Put, url).with_header("Content-Type", "application/octet-stream").with_body(self.data.to_vec());
            self.state = WriteState::Simple;
            return Ok(Outgoing::authorized(self.if_match(request)));
        }
        let body = json!({ "item": { "@microsoft.graph.conflictBehavior": self.behavior() } });
        let request = json_request(Method::Post, &self.drive.url(&self.path, "createUploadSession"), Some(&body));
        self.state = WriteState::Session;
        Ok(Outgoing::authorized(self.if_match(request)))
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<Entry>, CloudError> {
        match std::mem::replace(&mut self.state, WriteState::Start) {
            WriteState::Simple => self.written(&response, false),
            WriteState::Session => match response.status {
                200 => {
                    let json = json_body(&response)?;
                    let url = json.get("uploadUrl").and_then(Value::as_str).ok_or(CloudError::InvalidResponse("upload url"))?;
                    Ok(Next::Request(self.chunk_request(url.to_owned())))
                }
                _ => self.written(&response, false),
            },
            WriteState::Uploading { url } => match response.status {
                202 => {
                    // Continue where the server says it is missing data, which is normally right after our chunk.
                    let json = json_body(&response)?;
                    let next = json
                        .pointer("/nextExpectedRanges/0")
                        .and_then(Value::as_str)
                        .and_then(|range| range.split('-').next())
                        .and_then(|start| start.parse::<usize>().ok())
                        // Never past what was sent: skipping bytes would commit a file with a hole in it.
                        .filter(|start| *start > self.offset && *start <= (self.offset + self.chunk).min(self.data.len() - 1))
                        .ok_or(CloudError::InvalidResponse("upload session range"))?;
                    self.offset = next;
                    Ok(Next::Request(self.chunk_request(url)))
                }
                // The session expired or was removed.
                404 => Err(CloudError::InvalidResponse("upload session")),
                _ => self.written(&response, true),
            },
            // Gone again, or someone already replaced or removed it: either way the condition did not hold.
            WriteState::Discard => match response.status {
                200 | 204 | 404 | 412 => Err(CloudError::PreconditionFailed),
                _ => Err(CloudError::CommitUnconfirmed),
            },
            WriteState::Start => Err(CloudError::OutOfOrder),
        }
    }
}

fn simple_upload_limit(config: &ClientConfig) -> usize {
    config.limits.upload_chunk_bytes.clamp(CHUNK_UNIT, MAX_SIMPLE_UPLOAD)
}

pub(crate) fn supports_write_precondition(config: &ClientConfig, size: usize, precondition: &Precondition) -> bool {
    match precondition {
        Precondition::Matches(revision) => size <= simple_upload_limit(config) && revision.is_single_match_tag(),
        _ => true,
    }
}

pub(crate) fn write(
    connection: &Connection,
    config: &ClientConfig,
    path: RemotePath,
    data: Vec<u8>,
    precondition: Precondition,
) -> BoxOperation<Entry> {
    if path.is_root() {
        return Box::new(Ready::err(CloudError::InvalidPath));
    }
    let chunk = config.limits.chunk_size(CHUNK_UNIT, MAX_CHUNK);
    let simple_limit = simple_upload_limit(config);
    if !supports_write_precondition(config, data.len(), &precondition) {
        return Box::new(Ready::err(CloudError::UnsupportedPrecondition));
    }
    op(
        Drive::of(connection).map(|drive| Write {
            drive,
            path,
            data: Zeroizing::new(data),
            precondition,
            chunk,
            simple_limit,
            offset: 0,
            state: WriteState::Start,
        }),
        connection,
        config,
    )
}

// MARK: - Moving

enum RenameState {
    /// Looking up the destination's parent folder for its ID.
    Parent,
    Moving,
    /// The move was refused as an invalid request, which is also what a missing source gets: looking at the source.
    Source,
}

struct Rename {
    drive: Drive,
    from: RemotePath,
    to: RemotePath,
    state: RenameState,
}

impl Steps for Rename {
    type Output = Entry;

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        let parent = self.to.parent().unwrap_or_else(RemotePath::root);
        Ok(get(format!("{}?$select=id,folder", self.drive.url(&parent, ""))))
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<Entry>, CloudError> {
        match self.state {
            RenameState::Parent => {
                match response.status {
                    200 => {}
                    404 => return Err(CloudError::NotFound),
                    _ => return Err(error_for(&response)),
                }
                let parent = json_body(&response)?;
                if parent.get("folder").is_none() {
                    return Err(CloudError::NotFound);
                }
                let id = parent.get("id").and_then(Value::as_str).ok_or(CloudError::InvalidResponse("item id"))?;
                let name = self.to.name().ok_or(CloudError::InvalidPath)?;
                let body = json!({ "name": name, "parentReference": { "id": id } });
                let url = format!("{}?@microsoft.graph.conflictBehavior=fail", self.drive.url(&self.from, ""));
                self.state = RenameState::Moving;
                Ok(Next::Request(Outgoing::authorized(json_request(Method::Patch, &url, Some(&body)))))
            }
            RenameState::Moving => match response.status {
                200 => Ok(Next::Done(entry(&json_body(&response)?, self.to.clone()))),
                400 if error_code(&response) == "invalidRequest" => {
                    self.state = RenameState::Source;
                    Ok(Next::Request(get(format!("{}?$select=id", self.drive.url(&self.from, "")))))
                }
                _ => Err(error_for(&response)),
            },
            RenameState::Source => match response.status {
                404 => Err(CloudError::NotFound),
                200 => Err(CloudError::InvalidPath),
                _ => Err(error_for(&response)),
            },
        }
    }
}

pub(crate) fn rename(connection: &Connection, config: &ClientConfig, from: RemotePath, to: RemotePath) -> BoxOperation<Entry> {
    op(Drive::of(connection).map(|drive| Rename { drive, from, to, state: RenameState::Parent }), connection, config)
}

// MARK: - Directories and deletion

enum CreateState {
    /// Looking up the parent folder for its ID: the app folder takes new children by ID only, not by path.
    Parent,
    Create,
    /// The name is taken: succeed only if the existing item is a folder.
    Check,
}

struct CreateDir {
    drive: Drive,
    path: RemotePath,
    state: CreateState,
}

impl Steps for CreateDir {
    type Output = ();

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        let parent = self.path.parent().unwrap_or_else(RemotePath::root);
        Ok(get(format!("{}?$select=id,folder", self.drive.url(&parent, ""))))
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<()>, CloudError> {
        match self.state {
            CreateState::Parent => {
                match response.status {
                    200 => {}
                    404 => return Err(CloudError::NotFound),
                    _ => return Err(error_for(&response)),
                }
                let parent = json_body(&response)?;
                if parent.get("folder").is_none() {
                    return Err(CloudError::NotFound);
                }
                let id = parent.get("id").and_then(Value::as_str).ok_or(CloudError::InvalidResponse("item id"))?;
                let name = self.path.name().ok_or(CloudError::InvalidPath)?;
                let body = json!({ "name": name, "folder": {}, "@microsoft.graph.conflictBehavior": "fail" });
                let url = format!("{GRAPH}/items/{}/children", utf8_percent_encode(id, SEGMENT));
                self.state = CreateState::Create;
                Ok(Next::Request(Outgoing::authorized(json_request(Method::Post, &url, Some(&body)))))
            }
            CreateState::Create => match response.status {
                200 | 201 => Ok(Next::Done(())),
                409 => {
                    self.state = CreateState::Check;
                    Ok(Next::Request(get(format!("{}?{SELECT}", self.drive.url(&self.path, "")))))
                }
                _ => Err(error_for(&response)),
            },
            CreateState::Check => match response.status {
                200 if json_body(&response)?.get("folder").is_some() => Ok(Next::Done(())),
                200 => Err(CloudError::Forbidden),
                _ => Err(error_for(&response)),
            },
        }
    }
}

pub(crate) fn create_dir(connection: &Connection, config: &ClientConfig, path: RemotePath) -> BoxOperation<()> {
    if path.is_root() {
        return Box::new(Ready::ok(()));
    }
    op(Drive::of(connection).map(|drive| CreateDir { drive, path, state: CreateState::Parent }), connection, config)
}

struct Delete {
    drive: Drive,
    path: RemotePath,
}

impl Steps for Delete {
    type Output = ();

    fn first(&mut self) -> Result<Outgoing, CloudError> {
        Ok(Outgoing::authorized(json_request(Method::Delete, &self.drive.url(&self.path, ""), None)))
    }

    fn next(&mut self, response: HttpResponse) -> Result<Next<()>, CloudError> {
        match response.status {
            200 | 204 | 404 => Ok(Next::Done(())),
            _ => Err(error_for(&response)),
        }
    }
}

pub(crate) fn delete(connection: &Connection, config: &ClientConfig, path: RemotePath) -> BoxOperation<()> {
    if path.is_root() {
        return Box::new(Ready::err(CloudError::InvalidPath));
    }
    op(Drive::of(connection).map(|drive| Delete { drive, path }), connection, config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_items_by_path() {
        let app = Drive { root: "special/approot" };
        let path = RemotePath::parse("Backups/a b:c#.bin").unwrap();
        assert_eq!(app.url(&RemotePath::root(), ""), "https://graph.microsoft.com/v1.0/me/drive/special/approot");
        assert_eq!(app.url(&RemotePath::root(), "children"), "https://graph.microsoft.com/v1.0/me/drive/special/approot/children");
        assert_eq!(app.url(&path, ""), "https://graph.microsoft.com/v1.0/me/drive/special/approot:/Backups/a%20b%3Ac%23.bin");
        assert_eq!(
            app.url(&path, "content"),
            "https://graph.microsoft.com/v1.0/me/drive/special/approot:/Backups/a%20b%3Ac%23.bin:/content"
        );
        let full = Drive { root: "root" };
        assert_eq!(
            full.url(&RemotePath::parse("备份").unwrap(), "children"),
            "https://graph.microsoft.com/v1.0/me/drive/root:/%E5%A4%87%E4%BB%BD:/children"
        );
    }
}
