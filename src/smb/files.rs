use super::*;
use std::time::{Duration, UNIX_EPOCH};

// Windows FILETIME counts 100 ns intervals since 1601-01-01.
const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: u64 = 10_000_000;

const FILE_READ_ATTRIBUTES: u32 = 0x80;
const FILE_READ_DATA: u32 = 1;
const FILE_WRITE_DATA: u32 = 2;
const DELETE: u32 = 0x10000;
const MAX_BLOCK_BYTES: usize = 65_535;

pub(super) fn directory(path: RemotePath) -> Entry {
    Entry { path, is_dir: true, size: None, modified_at: None, revision: None }
}

fn metadata(path: RemotePath, attrs: FileAttributes, size: u64, ticks: u64) -> Entry {
    let is_dir = attrs.contains(FileAttributes::DIRECTORY);
    let modified_at = ticks
        .checked_sub(UNIX_EPOCH_FILETIME)
        .and_then(|v| UNIX_EPOCH.checked_add(Duration::new(v / TICKS_PER_SECOND, (v % TICKS_PER_SECOND) as u32 * 100)));
    Entry { path, is_dir, size: (!is_dir).then_some(size), modified_at, revision: None }
}

fn request(path: &str, access: u32, options: CreateOptions, disposition: CreateDisposition) -> CreateRequest {
    let mut r = CreateRequest::from_path(path);
    r.desired_access = access | FILE_READ_ATTRIBUTES;
    r.share_access = ShareAccess::READ | ShareAccess::WRITE | ShareAccess::DELETE;
    r.create_options = options;
    if options == CreateOptions::DIRECTORY_FILE {
        r.file_attributes = FileAttributes::DIRECTORY;
    }
    r.create_disposition = disposition;
    r
}

fn optional<V>(result: Result<V>) -> Result<Option<V>> {
    match result {
        Err(CloudError::NotFound) => Ok(None),
        other => other.map(Some),
    }
}

async fn info<T: SmbTransport + Send>(tree: &mut Tree<T>, open: &CreateResponse, path: RemotePath) -> Result<Entry> {
    let basic = tree.query_info(&QueryInfoRequest::for_file_info(open.file_id, FileInfoClass::BasicInformation)).await?;
    let basic = FileBasicInformation::decode(&basic.output_buffer).map_err(CoreError::from)?;
    Ok(metadata(path, open.file_attributes, open.end_of_file, basic.last_write_time))
}

impl<T: SmbTransport + Send> SmbClient<T> {
    // Always attempt CLOSE, including after a failed query or a partial transfer.
    async fn with_open_handle<V>(
        &mut self,
        path: &RemotePath,
        access: u32,
        options: CreateOptions,
        disposition: CreateDisposition,
        action: impl AsyncFnOnce(&mut Tree<T>, &CreateResponse) -> Result<V>,
    ) -> Result<V> {
        let mutation = access & (FILE_WRITE_DATA | DELETE) != 0 || disposition != CreateDisposition::Open;
        let (share, name) = self.config.resolve(path, mutation)?;
        let tree = self.tree(&share).await?;
        let mut req = request(&name, access, options, disposition);
        if access == FILE_READ_DATA && options == CreateOptions::NON_DIRECTORY_FILE {
            req.share_access = ShareAccess::READ
        }
        let open = tree.create(&req).await.map_err(|e| {
            let err = CloudError::from(e);
            if mutation && err == CloudError::InvalidConnection { CloudError::CommitUnconfirmed } else { err }
        })?;
        let result = action(tree, &open).await;
        let close = tree.close(&CloseRequest { flags: 0, file_id: open.file_id }).await;
        if mutation && (close.is_err() || matches!(result, Err(CloudError::InvalidConnection))) {
            return Err(CloudError::CommitUnconfirmed);
        }
        let value = result?;
        close?;
        Ok(value)
    }

    /// Look up a file or directory.
    ///
    /// # Errors
    /// Returns an error for invalid paths, denied access or protocol failures.
    pub async fn stat(&mut self, path: RemotePath) -> Result<Option<Entry>> {
        if self.config.root.is_root() && path.is_root() {
            return Ok(Some(directory(path)));
        }
        optional(
            self.with_open_handle(&path, 0, CreateOptions::empty(), CreateDisposition::Open, async |t, o| info(t, o, path.clone()).await)
                .await,
        )
    }

    /// Enumerate disk shares at the server root, otherwise enumerate children.
    ///
    /// # Errors
    /// Returns an error for failed enumeration or if the entry limit is exceeded.
    pub async fn list(&mut self, path: RemotePath) -> Result<Vec<Entry>> {
        if self.config.root.is_root() && path.is_root() {
            return self.shares().await;
        }
        let max = self.config.limits.max_entries;
        self.with_open_handle(&path, FILE_READ_DATA, CreateOptions::DIRECTORY_FILE, CreateDisposition::Open, async |tree, open| {
            let mut query = QueryDirectoryRequest::for_pattern(open.file_id, "*", 65536);
            let mut entries = Vec::new();
            for _ in 0..tree.resource_limits().max_directory_pages {
                let page = tree.query_directory(&query).await?.directory_entries().map_err(CoreError::from)?;
                if page.is_empty() {
                    return Ok(entries);
                }
                for item in page {
                    if matches!(item.file_name.as_str(), "." | "..") {
                        continue;
                    }
                    if entries.len() >= max {
                        return Err(CloudError::TooLarge);
                    }
                    let child = path.join(&item.file_name)?;
                    validate(&child)?;
                    entries.push(metadata(child, item.file_attributes, item.end_of_file, item.last_write_time));
                }
                query.flags = QueryDirectoryFlags::empty();
                // Keep the pattern on continuation pages. Samba requires a variable buffer.
            }
            Err(CloudError::TooLarge)
        })
        .await
    }

    /// Locate a file for ranged reads.
    ///
    /// # Errors
    /// Returns an error for directories, invalid paths or failed metadata queries.
    pub async fn open(&mut self, path: RemotePath) -> Result<Option<FileHandle>> {
        if path.is_root() {
            return Err(CloudError::InvalidPath);
        }
        let Some(entry) = self.stat(path).await? else { return Ok(None) };
        if entry.is_dir {
            return Err(CloudError::InvalidPath);
        }
        Ok(Some(FileHandle { entry, locator: Locator::Smb(self.identity.clone()) }))
    }

    async fn fetch(&mut self, path: &RemotePath, span: Option<(&Entry, u64, usize)>) -> Result<File> {
        let max = self.config.limits.max_body_bytes;
        self.with_open_handle(path, FILE_READ_DATA, CreateOptions::NON_DIRECTORY_FILE, CreateDisposition::Open, async |tree, open| {
            let entry = info(tree, open, path.clone()).await?;
            let (offset, len) = if let Some((old, offset, len)) = span {
                if old != &entry {
                    return Err(CloudError::StaleHandle);
                }
                (offset, open.end_of_file.saturating_sub(offset).min(len as u64))
            } else {
                (0, open.end_of_file)
            };
            if len > max as u64 {
                return Err(CloudError::TooLarge);
            }
            let mut data = Vec::new();
            data.try_reserve_exact(len as usize).map_err(|_| CloudError::TooLarge)?;
            while data.len() < len as usize {
                let count = MAX_BLOCK_BYTES.min(len as usize - data.len());
                let r = tree.read(&ReadRequest::for_file(open.file_id, offset + data.len() as u64, count as u32)).await?;
                if r.data.is_empty() || r.data.len() > count {
                    return Err(CloudError::InvalidResponse("invalid SMB read length"));
                }
                data.extend_from_slice(&r.data);
            }
            Ok(File { entry, data })
        })
        .await
    }

    /// Read a whole file within the configured body limit.
    ///
    /// # Errors
    /// Returns an error on transfer failure or if the file exceeds the body limit.
    pub async fn read(&mut self, path: RemotePath) -> Result<Option<File>> {
        if path.is_root() {
            return Err(CloudError::InvalidPath);
        }
        optional(self.fetch(&path, None).await)
    }

    /// Read at an offset. Size and modification time are best-effort stale checks.
    ///
    /// # Errors
    /// Returns `StaleHandle` for changed files or another session, or a transfer or size error.
    pub async fn read_range(&mut self, file: &FileHandle, offset: u64, len: usize) -> Result<FileRange> {
        if !matches!(&file.locator, Locator::Smb(id) if Arc::ptr_eq(id, &self.identity)) {
            return Err(CloudError::StaleHandle);
        }
        if len > self.config.limits.max_body_bytes {
            return Err(CloudError::TooLarge);
        }
        if len == 0 || file.entry.size.is_some_and(|size| offset >= size) {
            return Ok(FileRange { data: Vec::new(), handle: None });
        }
        let file = self
            .fetch(&file.entry.path, Some((&file.entry, offset, len)))
            .await
            .map_err(|e| if e == CloudError::NotFound { CloudError::StaleHandle } else { e })?;
        Ok(FileRange { data: file.data, handle: None })
    }

    /// Whether the server can enforce the condition in CREATE.
    #[must_use]
    pub fn supports_write_precondition(&self, _size: usize, p: &Precondition) -> bool {
        !matches!(p, Precondition::Matches(_))
    }

    /// Write in bounded chunks. A failed transfer can leave an incomplete file.
    ///
    /// # Errors
    /// Returns an error on conflict, unsupported preconditions or transfer failure.
    pub async fn write(&mut self, path: RemotePath, data: Vec<u8>, condition: Precondition) -> Result<Entry> {
        let mode = match condition {
            Precondition::Matches(_) => return Err(CloudError::UnsupportedPrecondition),
            Precondition::Absent => CreateDisposition::Create,
            Precondition::None => CreateDisposition::OverwriteIf,
        };
        let chunk = self.config.limits.upload_chunk_bytes.clamp(1, MAX_BLOCK_BYTES);
        self.with_open_handle(&path, FILE_WRITE_DATA, CreateOptions::NON_DIRECTORY_FILE, mode, async |tree, open| {
            let mut pos = 0;
            while pos < data.len() {
                let end = pos.saturating_add(chunk).min(data.len());
                let written = tree.write(&WriteRequest::for_file(open.file_id, pos as u64, data[pos..end].to_vec())).await?.count as usize;
                if written == 0 || written > end - pos {
                    return Err(CloudError::CommitUnconfirmed);
                }
                pos += written;
            }
            tree.flush(&FlushRequest::for_file(open.file_id)).await?;
            Ok(())
        })
        .await?;
        self.stat(path).await.ok().flatten().filter(|e| e.size == Some(data.len() as u64)).ok_or(CloudError::CommitUnconfirmed)
    }

    /// Create a directory without creating missing parents.
    ///
    /// # Errors
    /// Returns an error if the parent is missing, the name is a file or access is denied.
    pub async fn create_dir(&mut self, path: RemotePath) -> Result<()> {
        self.with_open_handle(&path, 0, CreateOptions::DIRECTORY_FILE, CreateDisposition::OpenIf, async |_, _| Ok(())).await
    }

    async fn change(&mut self, path: &RemotePath, class: FileInfoClass, data: Vec<u8>) -> Result<()> {
        self.with_open_handle(path, DELETE, CreateOptions::empty(), CreateDisposition::Open, async move |tree, open| {
            tree.set_info(&SetInfoRequest::for_file_info(open.file_id, class, data)).await?;
            Ok(())
        })
        .await
    }

    /// Remove a file or empty directory.
    ///
    /// # Errors
    /// Returns an error for protected roots, nonempty directories or server failures.
    pub async fn delete(&mut self, path: RemotePath) -> Result<()> {
        optional(self.change(&path, FileInfoClass::DispositionInformation, DispositionInformation { delete_pending: true }.encode()).await)
            .map(|_| ())
    }

    /// Move within a share without replacing the destination.
    ///
    /// # Errors
    /// Returns an error on cross-share moves, conflicts or unconfirmed changes.
    pub async fn rename(&mut self, from: RemotePath, to: RemotePath) -> Result<Entry> {
        let (share, dest) = self.config.resolve(&to, true)?;
        if self.config.resolve(&from, true)?.0 != share {
            return Err(CloudError::InvalidPath);
        }
        self.change(&from, FileInfoClass::RenameInformation, RenameInformation::from_path(&dest, false).encode()).await?;
        self.stat(to).await.ok().flatten().ok_or(CloudError::CommitUnconfirmed)
    }
}
