//! WebDAV (RFC 4918). Nextcloud also goes through here after sign-in.
//!
//! Strong `getetag` values bind a GET to its PROPFIND metadata. A write obtains its revision by
//! reading back the committed bytes. Reads without a strong validator return only metadata known
//! from the GET itself; weak validators cannot authorize conditional overwrites.

use percent_encoding::percent_decode_str;
use sha2::{Digest, Sha256};
use url::Url;

use crate::client::ClientConfig;
use crate::connection::{Connection, Endpoint};
use crate::entry::{Entry, File, FileHandle, Locator, Precondition, Revision};
use crate::error::CloudError;
use crate::http::{HttpRequest, HttpResponse, Method, status_error};
use crate::multistatus::{self, DavEntry};
use crate::operation::{BoxOperation, Call, CallStep, Done, Operation, Ready, Single, Step};
use crate::path::RemotePath;
use crate::range::Span;

const PROPFIND_BODY: &str = r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/><d:getetag/><d:getlastmodified/><d:getcontentlength/></d:prop></d:propfind>"#;
/// Maximum retries when the file changes during a read.
const READ_ATTEMPTS: u8 = 3;

#[derive(Clone)]
pub(crate) struct Dav {
    connection: Connection,
    endpoint: Endpoint,
    config: ClientConfig,
}

impl Dav {
    /// Only for connections with a WebDAV URL (WebDAV, Nextcloud); [`crate::Client`] dispatches other connections to
    /// their own providers.
    pub(crate) fn new(connection: Connection, config: ClientConfig) -> Result<Self, CloudError> {
        let endpoint = connection.endpoint().cloned().ok_or(CloudError::InvalidConnection)?;
        Ok(Self { connection, endpoint, config })
    }

    fn request(
        &self,
        method: Method,
        path: &RemotePath,
        is_dir: bool,
        mut headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpRequest, CloudError> {
        let url = self.endpoint.resolve(path, is_dir)?;
        headers.push(("Authorization".into(), self.connection.basic_authorization().to_string()));
        headers.push(("User-Agent".into(), self.config.user_agent.clone()));
        Ok(HttpRequest { method, url: url.into(), headers, body })
    }

    fn call(&self, request: HttpRequest) -> Call {
        Call::new(request, self.endpoint.origin(), self.config.limits)
    }

    fn propfind(&self, path: &RemotePath, depth: &str, is_dir: bool) -> Result<Call, CloudError> {
        let headers = vec![("Depth".into(), depth.into()), ("Content-Type".into(), "application/xml; charset=utf-8".into())];
        Ok(self.call(self.request(Method::Propfind, path, is_dir, headers, PROPFIND_BODY.as_bytes().to_vec())?))
    }

    /// Converts an `href` (absolute URL or absolute path) to a path relative to the root; `None` if it is outside the
    /// root or has an invalid segment.
    fn path_of(&self, href: &str) -> Option<RemotePath> {
        let base = self.endpoint.url();
        let url = base.join(href).ok()?;
        let segments = decoded_segments(&url)?;
        let base_segments = decoded_segments(base)?;
        let rest = segments.strip_prefix(base_segments.as_slice())?;
        RemotePath::from_segments(rest.iter().cloned()).ok()
    }

    /// The entries of a multistatus, and the paths it reports as missing (a 404 status of their own).
    fn entries(&self, response: &HttpResponse) -> Result<(Vec<Entry>, Vec<RemotePath>), CloudError> {
        let parsed = multistatus::parse(&response.body, self.config.limits.max_entries)?;
        let missing = parsed.missing.iter().filter_map(|href| self.path_of(href)).collect();
        Ok((parsed.entries.into_iter().filter_map(|entry| self.entry(entry)).collect(), missing))
    }

    fn entry(&self, dav: DavEntry) -> Option<Entry> {
        Some(Entry {
            path: self.path_of(&dav.href)?,
            is_dir: dav.is_dir,
            size: dav.size,
            modified_at: dav.modified_at,
            revision: dav.etag.map(Revision::new),
        })
    }

    /// Final response of `PROPFIND Depth: 0` -> the entry at that path; 404 yields `None`.
    fn stat_result(&self, path: &RemotePath, response: &HttpResponse) -> Result<Option<Entry>, CloudError> {
        match response.status {
            207 => {
                let (entries, missing) = self.entries(response)?;
                match entries.into_iter().find(|entry| &entry.path == path) {
                    Some(entry) => Ok(Some(entry)),
                    // The multistatus names the path with a 404 of its own.
                    None if missing.iter().any(|missing| missing == path) => Ok(None),
                    None => Err(CloudError::InvalidResponse("missing entry")),
                }
            }
            404 => Ok(None),
            _ => Err(status_error(response)),
        }
    }

    pub(crate) fn stat(&self, path: RemotePath) -> BoxOperation<Option<Entry>> {
        let call = match self.propfind(&path, "0", false) {
            Ok(call) => call,
            Err(error) => return Box::new(Ready::err(error)),
        };
        let dav = self.clone();
        Box::new(Single::new(call, move |response| dav.stat_result(&path, &response)))
    }

    pub(crate) fn list(&self, dir: RemotePath) -> BoxOperation<Vec<Entry>> {
        let call = match self.propfind(&dir, "1", true) {
            Ok(call) => call,
            Err(error) => return Box::new(Ready::err(error)),
        };
        let dav = self.clone();
        Box::new(Single::new(call, move |response| match response.status {
            207 => {
                let (entries, missing) = dav.entries(&response)?;
                // The directory itself is always part of the answer. Without it the hrefs do not map onto this
                // endpoint (a rewriting proxy, say), and an empty listing would read as "no files".
                match entries.iter().find(|entry| entry.path == dir) {
                    Some(entry) if entry.is_dir => {}
                    Some(_) => return Err(CloudError::InvalidResponse("not a directory")),
                    None if missing.contains(&dir) => return Err(CloudError::NotFound),
                    None => return Err(CloudError::InvalidResponse("missing entry")),
                }
                // Direct children only, also from a server that ignores `Depth: 1`.
                let mut entries: Vec<Entry> = entries.into_iter().filter(|entry| entry.path.parent().as_ref() == Some(&dir)).collect();
                entries.sort_by(|a, b| a.path.cmp(&b.path));
                Ok(entries)
            }
            _ => Err(status_error(&response)),
        }))
    }

    pub(crate) fn create_dir(&self, path: RemotePath) -> BoxOperation<()> {
        Box::new(CreateDir { dav: self.clone(), path, state: CreateDirState::Start })
    }

    pub(crate) fn delete(&self, path: RemotePath) -> BoxOperation<()> {
        let request = match self.request(Method::Delete, &path, false, Vec::new(), Vec::new()) {
            Ok(request) => request,
            Err(error) => return Box::new(Ready::err(error)),
        };
        Box::new(Single::new(self.call(request), |response| match response.status {
            200 | 202 | 204 | 404 => Ok(()),
            _ => Err(status_error(&response)),
        }))
    }

    pub(crate) fn read(&self, path: RemotePath) -> BoxOperation<Option<File>> {
        Box::new(Read { dav: self.clone(), path, attempts: 0, state: ReadState::Start })
    }

    pub(crate) fn open(&self, path: RemotePath) -> BoxOperation<Option<FileHandle>> {
        let call = match self.propfind(&path, "0", false) {
            Ok(call) => call,
            Err(error) => return Box::new(Ready::err(error)),
        };
        let dav = self.clone();
        Box::new(Single::new(call, move |response| match dav.stat_result(&path, &response)? {
            Some(entry) if entry.is_dir => Err(CloudError::InvalidResponse("expected a file")),
            entry => Ok(entry.map(|entry| FileHandle { entry, locator: Locator::Path })),
        }))
    }

    /// One `GET` with `Range`. A strong ETag goes into `If-Match`, so the server refuses to mix versions; without
    /// one, only a changed size gives another version away.
    pub(crate) fn read_range(&self, file: &FileHandle, span: Span) -> BoxOperation<Vec<u8>> {
        let mut headers = Vec::from(span.headers());
        if let Some(revision) = file.entry.revision.as_ref().filter(|revision| revision.is_strong_etag()) {
            headers.push(("If-Match".into(), revision.as_str().to_owned()));
        }
        let request = match self.request(Method::Get, &file.entry.path, false, headers, Vec::new()) {
            Ok(request) => request,
            Err(error) => return Box::new(Ready::err(error)),
        };
        Box::new(Single::new(self.call(request), move |response| match response.status {
            status if Span::answers(status) => span.extract(response),
            412 => Err(CloudError::StaleHandle),
            _ => Err(status_error(&response)),
        }))
    }

    pub(crate) fn write(&self, path: RemotePath, data: Vec<u8>, precondition: Precondition) -> BoxOperation<Entry> {
        if path.is_root() {
            return Box::new(Ready::err(CloudError::InvalidPath));
        }
        Box::new(Write { dav: self.clone(), path, state: WriteState::Start(data, precondition) })
    }

    pub(crate) fn rename(&self, from: RemotePath, to: RemotePath) -> BoxOperation<Entry> {
        Box::new(Rename { dav: self.clone(), from, to, state: RenameState::Start })
    }
}

fn decoded_segments(url: &Url) -> Option<Vec<String>> {
    url.path_segments()?
        .filter(|segment| !segment.is_empty())
        .map(|segment| percent_decode_str(segment).decode_utf8().ok().map(|decoded| decoded.into_owned()))
        .collect()
}

enum CreateDirState {
    Start,
    Mkcol(Call),
    /// MKCOL returned 405: in RFC 4918 that means "already exists", but quite a few servers (Synology, for example) also
    /// return 405 when permission is denied, so one lookup tells which it is.
    Verify(Call),
    Finished,
}

struct CreateDir {
    dav: Dav,
    path: RemotePath,
    state: CreateDirState,
}

impl Operation for CreateDir {
    type Output = ();

    fn advance(&mut self, response: Option<HttpResponse>) -> Result<Step<()>, CloudError> {
        match std::mem::replace(&mut self.state, CreateDirState::Finished) {
            CreateDirState::Start if response.is_none() => {
                let mut call = self.dav.call(self.dav.request(Method::Mkcol, &self.path, true, Vec::new(), Vec::new())?);
                let step = call.advance(None)?;
                self.state = CreateDirState::Mkcol(call);
                send(step)
            }
            CreateDirState::Mkcol(mut call) => match call.advance(response)? {
                CallStep::Send(request) => {
                    self.state = CreateDirState::Mkcol(call);
                    Ok(Step::Send(request))
                }
                CallStep::Response(response) => match response.status {
                    200 | 201 | 204 => Ok(Step::Done(Done::new(()))),
                    405 => {
                        let mut call = self.dav.propfind(&self.path, "0", true)?;
                        let step = call.advance(None)?;
                        self.state = CreateDirState::Verify(call);
                        send(step)
                    }
                    409 => Err(CloudError::NotFound),
                    _ => Err(status_error(&response)),
                },
            },
            CreateDirState::Verify(mut call) => match call.advance(response)? {
                CallStep::Send(request) => {
                    self.state = CreateDirState::Verify(call);
                    Ok(Step::Send(request))
                }
                CallStep::Response(response) => match response.status {
                    207 if self.dav.stat_result(&self.path, &response)?.is_some_and(|entry| entry.is_dir) => Ok(Step::Done(Done::new(()))),
                    // Missing (or a file is there, or the lookup itself was refused): creating the directory is not allowed here.
                    207 | 403 | 404 | 405 => Err(CloudError::Forbidden),
                    _ => Err(status_error(&response)),
                },
            },
            CreateDirState::Start | CreateDirState::Finished => Err(CloudError::OutOfOrder),
        }
    }
}

enum ReadState {
    Start,
    Stat(Call),
    Get(Call, Entry),
    Finished,
}

struct Read {
    dav: Dav,
    path: RemotePath,
    attempts: u8,
    state: ReadState,
}

impl Read {
    fn start_stat(&mut self) -> Result<Step<Option<File>>, CloudError> {
        self.attempts += 1;
        let mut call = self.dav.propfind(&self.path, "0", false)?;
        let step = call.advance(None)?;
        self.state = ReadState::Stat(call);
        send(step)
    }
}

impl Operation for Read {
    type Output = Option<File>;

    fn advance(&mut self, response: Option<HttpResponse>) -> Result<Step<Option<File>>, CloudError> {
        match std::mem::replace(&mut self.state, ReadState::Finished) {
            ReadState::Start if response.is_none() => self.start_stat(),
            ReadState::Stat(mut call) => match call.advance(response)? {
                CallStep::Send(request) => {
                    self.state = ReadState::Stat(call);
                    Ok(Step::Send(request))
                }
                CallStep::Response(response) => {
                    let Some(entry) = self.dav.stat_result(&self.path, &response)? else {
                        return Ok(Step::Done(Done::new(None)));
                    };
                    if entry.is_dir {
                        return Err(CloudError::InvalidResponse("expected a file"));
                    }
                    let mut headers = Vec::new();
                    if let Some(revision) = entry.revision.as_ref().filter(|revision| revision.is_strong_etag()) {
                        headers.push(("If-Match".into(), revision.as_str().to_owned()));
                    }
                    let mut call = self.dav.call(self.dav.request(Method::Get, &self.path, false, headers, Vec::new())?);
                    let step = call.advance(None)?;
                    self.state = ReadState::Get(call, entry);
                    send(step)
                }
            },
            ReadState::Get(mut call, entry) => match call.advance(response)? {
                CallStep::Send(request) => {
                    self.state = ReadState::Get(call, entry);
                    Ok(Step::Send(request))
                }
                CallStep::Response(response) => match response.status {
                    200 => {
                        let entry = if entry.revision.as_ref().is_some_and(Revision::is_strong_etag) {
                            entry
                        } else {
                            content_entry(self.path.clone(), response.body.len())
                        };
                        Ok(Step::Done(Done::new(Some(File { data: response.body, entry }))))
                    }
                    404 => Ok(Step::Done(Done::new(None))),
                    412 if self.attempts < READ_ATTEMPTS => self.start_stat(),
                    _ => Err(status_error(&response)),
                },
            },
            ReadState::Start | ReadState::Finished => Err(CloudError::OutOfOrder),
        }
    }
}

fn content_entry(path: RemotePath, size: usize) -> Entry {
    Entry { path, size: Some(size as u64), is_dir: false, modified_at: None, revision: None }
}

enum WriteState {
    Start(Vec<u8>, Precondition),
    Put { call: Call, size: usize, digest: Option<[u8; 32]> },
    Verify { read: BoxOperation<Option<File>>, digest: [u8; 32] },
    Finished,
}

struct Write {
    dav: Dav,
    path: RemotePath,
    state: WriteState,
}

impl Write {
    fn verify(
        &mut self,
        mut read: BoxOperation<Option<File>>,
        digest: [u8; 32],
        response: Option<HttpResponse>,
    ) -> Result<Step<Entry>, CloudError> {
        // The PUT is already acknowledged. Whatever stops the read-back (rate limit, expired sign-in, a changed file),
        // reporting it as its own error would read as "nothing was written" and invite a blind retry.
        match read.advance(response).map_err(|_| CloudError::CommitUnconfirmed)? {
            Step::Send(request) => {
                self.state = WriteState::Verify { read, digest };
                Ok(Step::Send(request))
            }
            Step::Done(done) => {
                let file = done.value.ok_or(CloudError::CommitUnconfirmed)?;
                if <[u8; 32]>::from(Sha256::digest(&file.data)) != digest {
                    return Err(CloudError::CommitUnconfirmed);
                }
                Ok(Step::Done(Done::new(file.entry)))
            }
        }
    }
}

impl Operation for Write {
    type Output = Entry;

    fn advance(&mut self, response: Option<HttpResponse>) -> Result<Step<Entry>, CloudError> {
        match std::mem::replace(&mut self.state, WriteState::Finished) {
            WriteState::Start(data, precondition) if response.is_none() => {
                let mut headers = vec![("Content-Type".into(), "application/octet-stream".into())];
                match precondition {
                    Precondition::None => {}
                    Precondition::Absent => headers.push(("If-None-Match".into(), "*".into())),
                    Precondition::Matches(revision) if revision.is_strong_etag() => {
                        headers.push(("If-Match".into(), revision.as_str().to_owned()))
                    }
                    Precondition::Matches(_) => return Err(CloudError::UnsupportedPrecondition),
                }
                let size = data.len();
                let digest = (size <= self.dav.config.limits.max_body_bytes).then(|| Sha256::digest(&data).into());
                let mut call = self.dav.call(self.dav.request(Method::Put, &self.path, false, headers, data)?);
                let step = call.advance(None)?;
                self.state = WriteState::Put { call, size, digest };
                send(step)
            }
            WriteState::Put { mut call, size, digest } => match call.advance(response)? {
                CallStep::Send(request) => {
                    self.state = WriteState::Put { call, size, digest };
                    Ok(Step::Send(request))
                }
                CallStep::Response(response) => match response.status {
                    200 | 201 | 204 => match digest {
                        Some(digest) => self.verify(self.dav.read(self.path.clone()), digest, None),
                        None => Ok(Step::Done(Done::new(content_entry(self.path.clone(), size)))),
                    },
                    409 => Err(CloudError::NotFound),
                    _ => Err(status_error(&response)),
                },
            },
            WriteState::Verify { read, digest } => self.verify(read, digest, response),
            _ => Err(CloudError::OutOfOrder),
        }
    }
}

enum RenameState {
    Start,
    Move(Call),
    Stat(Call),
    Finished,
}

/// `MOVE` with `Overwrite: F`, then `PROPFIND` for the entry at its new path.
struct Rename {
    dav: Dav,
    from: RemotePath,
    to: RemotePath,
    state: RenameState,
}

impl Operation for Rename {
    type Output = Entry;

    fn advance(&mut self, response: Option<HttpResponse>) -> Result<Step<Entry>, CloudError> {
        match std::mem::replace(&mut self.state, RenameState::Finished) {
            RenameState::Start if response.is_none() => {
                let destination = self.dav.endpoint.resolve(&self.to, false)?;
                let headers = vec![("Destination".into(), destination.to_string()), ("Overwrite".into(), "F".into())];
                let mut call = self.dav.call(self.dav.request(Method::Move, &self.from, false, headers, Vec::new())?);
                let step = call.advance(None)?;
                self.state = RenameState::Move(call);
                send(step)
            }
            RenameState::Move(mut call) => match call.advance(response)? {
                CallStep::Send(request) => {
                    self.state = RenameState::Move(call);
                    Ok(Step::Send(request))
                }
                CallStep::Response(response) => match response.status {
                    201 | 204 => {
                        let mut call = self.dav.propfind(&self.to, "0", false)?;
                        let step = call.advance(None)?;
                        self.state = RenameState::Stat(call);
                        send(step)
                    }
                    // RFC 4918 §9.9.4: 412 when the destination exists and Overwrite is F; 409 when its parent is missing.
                    412 => Err(CloudError::PreconditionFailed),
                    404 | 409 => Err(CloudError::NotFound),
                    _ => Err(status_error(&response)),
                },
            },
            RenameState::Stat(mut call) => match call.advance(response).map_err(|_| CloudError::CommitUnconfirmed)? {
                CallStep::Send(request) => {
                    self.state = RenameState::Stat(call);
                    Ok(Step::Send(request))
                }
                CallStep::Response(response) => {
                    let entry = self.dav.stat_result(&self.to, &response).ok().flatten().ok_or(CloudError::CommitUnconfirmed)?;
                    Ok(Step::Done(Done::new(entry)))
                }
            },
            RenameState::Start | RenameState::Finished => Err(CloudError::OutOfOrder),
        }
    }
}

fn send<T>(step: CallStep) -> Result<Step<T>, CloudError> {
    match step {
        CallStep::Send(request) => Ok(Step::Send(request)),
        CallStep::Response(_) => Err(CloudError::OutOfOrder),
    }
}
