use super::*;
use simsmb::{CreateOptions, Disposition, FileAttributes, FileTime, Open};

pub(super) fn directory(path: RemotePath) -> Entry {
    Entry { path, is_dir: true, size: None, modified_at: None, revision: None }
}

fn metadata(path: RemotePath, attributes: FileAttributes, size: u64, written: FileTime) -> Entry {
    let is_dir = attributes.is_directory();
    Entry { path, is_dir, size: (!is_dir).then_some(size), modified_at: written.to_system_time(), revision: None }
}

fn entry(path: RemotePath, open: &Open) -> Entry {
    metadata(path, open.info.attributes, open.info.size, open.info.written)
}

fn optional<V>(result: Result<V>) -> Result<Option<V>> {
    match result {
        Err(CloudError::NotFound) => Ok(None),
        other => other.map(Some),
    }
}

/// A failure inside an open handle, keeping simsmb's error so that an unknown mutation outcome can be told apart
/// from one the server or the client refused.
enum Failure {
    Smb(simsmb::Error),
    Cloud(CloudError),
}

impl From<simsmb::Error> for Failure {
    fn from(e: simsmb::Error) -> Self {
        Self::Smb(e)
    }
}

impl From<CloudError> for Failure {
    fn from(e: CloudError) -> Self {
        Self::Cloud(e)
    }
}

impl Failure {
    /// A request may have reached the server without its response being verified. A poisoned client sends nothing.
    fn uncertain(&self) -> bool {
        matches!(self, Self::Smb(e) if !matches!(e, simsmb::Error::Status { .. } | simsmb::Error::Poisoned | simsmb::Error::InvalidArgument(_)))
    }

    fn into_cloud(self) -> CloudError {
        match self {
            Self::Smb(e) => e.into(),
            Self::Cloud(e) => e,
        }
    }
}

/// How a path is opened. Every mutation either creates, writes or deletes.
struct Access {
    options: CreateOptions,
    mutation: bool,
}

impl Access {
    fn inspect() -> Self {
        Self { options: CreateOptions::new().read(false), mutation: false }
    }

    fn list() -> Self {
        Self { options: CreateOptions::new().directory(), mutation: false }
    }

    /// Readers exclude concurrent writers while the file is open.
    fn read() -> Self {
        Self { options: CreateOptions::new().file().share(true, false, false), mutation: false }
    }

    fn write(disposition: Disposition) -> Self {
        Self { options: CreateOptions::new().read(false).write(true).file().disposition(disposition), mutation: true }
    }

    fn create_dir() -> Self {
        Self { options: CreateOptions::new().read(false).directory().disposition(Disposition::OpenIf), mutation: true }
    }

    fn change() -> Self {
        Self { options: CreateOptions::new().read(false).delete(true), mutation: true }
    }
}

impl<T: SmbTransport> SmbClient<T> {
    // Always attempt CLOSE, including after a failed query or a partial transfer.
    async fn with_open_handle<V>(
        &mut self,
        path: &RemotePath,
        access: Access,
        action: impl AsyncFnOnce(&mut Client<T>, TreeId, &Open) -> std::result::Result<V, Failure>,
    ) -> Result<V> {
        let mutation = access.mutation;
        let unconfirmed = |e: Failure| if mutation && e.uncertain() { CloudError::CommitUnconfirmed } else { e.into_cloud() };
        let (share, name) = self.config.resolve(path, mutation)?;
        let tree = self.tree(&share).await?;
        let client = self.client()?;
        let open = client.create(tree, &name, &access.options).await.map_err(|e| unconfirmed(e.into()))?;
        let result = action(client, tree, &open).await;
        let close = client.close(tree, open.file_id).await;
        if mutation && (close.is_err() || result.as_ref().is_err_and(Failure::uncertain)) {
            return Err(CloudError::CommitUnconfirmed);
        }
        let value = result.map_err(Failure::into_cloud)?;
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
        optional(self.with_open_handle(&path, Access::inspect(), async |_, _, open| Ok(entry(path.clone(), open))).await)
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
        self.with_open_handle(&path, Access::list(), async |client, tree, open| {
            let items = client.query_directory(tree, open.file_id, "*").await?;
            if items.len() > max {
                return Err(CloudError::TooLarge.into());
            }
            let mut entries = Vec::with_capacity(items.len());
            for item in items {
                let child = path.join(&item.name)?;
                validate(&child)?;
                entries.push(metadata(child, item.attributes, item.size, item.written));
            }
            Ok(entries)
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
        self.with_open_handle(path, Access::read(), async |client, tree, open| {
            let entry = entry(path.clone(), open);
            let size = open.info.size;
            let (offset, len) = if let Some((old, offset, len)) = span {
                if old != &entry {
                    return Err(CloudError::StaleHandle.into());
                }
                (offset, size.saturating_sub(offset).min(len as u64))
            } else {
                (0, size)
            };
            if len > max as u64 {
                return Err(CloudError::TooLarge.into());
            }
            let data = client.read_range(tree, open.file_id, offset, len as usize).await?;
            if data.len() as u64 != len {
                return Err(CloudError::InvalidResponse("SMB file shorter than its reported size").into());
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
        let disposition = match condition {
            Precondition::Matches(_) => return Err(CloudError::UnsupportedPrecondition),
            Precondition::Absent => Disposition::Create,
            Precondition::None => Disposition::OverwriteIf,
        };
        let chunk = self.config.limits.upload_chunk_bytes.max(1);
        self.with_open_handle(&path, Access::write(disposition), async |client, tree, open| {
            let mut pos = 0;
            while pos < data.len() {
                let end = pos.saturating_add(chunk).min(data.len());
                // simsmb bounds each request by the negotiated maximum and the credits held.
                let written = client.write(tree, open.file_id, pos as u64, &data[pos..end]).await? as usize;
                if written == 0 {
                    return Err(CloudError::CommitUnconfirmed.into());
                }
                pos += written;
            }
            client.flush(tree, open.file_id).await?;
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
        self.with_open_handle(&path, Access::create_dir(), async |_, _, _| Ok(())).await
    }

    /// Remove a file or empty directory.
    ///
    /// # Errors
    /// Returns an error for protected roots, nonempty directories or server failures.
    pub async fn delete(&mut self, path: RemotePath) -> Result<()> {
        optional(
            self.with_open_handle(&path, Access::change(), async |client, tree, open| Ok(client.delete(tree, open.file_id).await?)).await,
        )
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
        self.with_open_handle(&from, Access::change(), async |client, tree, open| {
            Ok(client.rename(tree, open.file_id, &dest, false).await?)
        })
        .await?;
        self.stat(to).await.ok().flatten().ok_or(CloudError::CommitUnconfirmed)
    }
}
