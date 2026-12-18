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

/// What [`SmbClient::delete`] found when it removed one item.
enum Removed {
    /// Removed, or already missing.
    Gone,
    /// A directory (not a link) that still has entries.
    NotEmpty,
}

/// Where an atomic write failed: before the rename (`path` is unchanged) or in it.
enum Stage {
    Upload(Failure),
    Rename(Failure),
}

const TEMPORARY_PREFIX: &str = ".cloudset-";
const TEMPORARY_SUFFIX: &str = ".tmp";

/// A fresh name for [`SmbClient::write`]'s temporary file: 128 random bits, so no other writer picks it.
fn temporary_name() -> Result<String> {
    use simsmb::Environment;
    let mut random = [0u8; 16];
    SystemEnvironment.fill_random(&mut random)?;
    Ok(format!("{TEMPORARY_PREFIX}{}{TEMPORARY_SUFFIX}", random.iter().map(|b| format!("{b:02x}")).collect::<String>()))
}

/// Whether `name` is the name of a temporary file that [`SmbClient::write`] creates next to its target. Such a file
/// is left behind only when a write was interrupted and could not clean up; it can be deleted once no write that
/// may have created it is still running.
#[must_use]
pub fn is_temporary(name: &str) -> bool {
    name.strip_prefix(TEMPORARY_PREFIX)
        .and_then(|rest| rest.strip_suffix(TEMPORARY_SUFFIX))
        .is_some_and(|hex| hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// Write `data` through the open temporary file, flush it, then rename it to `target`.
async fn upload_and_rename<T: SmbTransport>(
    client: &mut Client<T>,
    tree: TreeId,
    file: simsmb::FileId,
    data: &[u8],
    chunk: usize,
    target: &str,
    replace: bool,
) -> std::result::Result<(), Stage> {
    let mut pos = 0;
    while pos < data.len() {
        let end = pos.saturating_add(chunk).min(data.len());
        // simsmb bounds each request by the negotiated maximum and the credits held.
        let written = client.write(tree, file, pos as u64, &data[pos..end]).await.map_err(|e| Stage::Upload(e.into()))? as usize;
        if written == 0 {
            return Err(Stage::Upload(CloudError::InvalidResponse("SMB server accepted no data").into()));
        }
        pos += written;
    }
    client.flush(tree, file).await.map_err(|e| Stage::Upload(e.into()))?;
    client.rename(tree, file, target, replace).await.map_err(|e| Stage::Rename(e.into()))
}

/// How a path is opened. Every mutation either creates, writes or deletes.
struct Access {
    options: CreateOptions,
    /// What runs on the handle (or its CLOSE) may change the server.
    mutation: bool,
    /// The CREATE itself may change the server. Opening an existing item to delete or rename it does not, so a lost
    /// answer to that CREATE leaves the outcome known: nothing happened.
    creates: bool,
}

impl Access {
    fn inspect() -> Self {
        Self { options: CreateOptions::new().read(false), mutation: false, creates: false }
    }

    fn list() -> Self {
        Self { options: CreateOptions::new().directory(), mutation: false, creates: false }
    }

    /// Readers exclude concurrent writers while the file is open.
    fn read() -> Self {
        Self { options: CreateOptions::new().file().share(true, false, false), mutation: false, creates: false }
    }

    fn create_dir() -> Self {
        Self { options: CreateOptions::new().read(false).directory().disposition(Disposition::OpenIf), mutation: true, creates: true }
    }

    /// Opens a symbolic link or junction as itself, so that deleting or renaming it never touches its target.
    fn change() -> Self {
        Self { options: CreateOptions::new().read(false).delete(true).open_reparse_point(), mutation: true, creates: false }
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
        let creates = access.creates;
        let open = client
            .create(tree, &name, &access.options)
            .await
            .map_err(|e| if creates { unconfirmed(e.into()) } else { CloudError::from(e) })?;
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

    /// Write atomically: the data goes to a new hidden file next to `path` (`.cloudset-<random>.tmp`), which is then
    /// renamed over `path` (replacing it for [`Precondition::None`], refusing to for [`Precondition::Absent`]). Until
    /// the rename, `path` keeps its previous content, so an interrupted write never leaves it truncated or partial.
    /// A temporary file the client could not remove (for example after a lost connection) stays behind; its name
    /// matches [`is_temporary`]. Replacing creates a new file, so the old file's attributes, security descriptor and
    /// alternate data streams are not kept.
    ///
    /// # Errors
    /// Returns an error on conflict, unsupported preconditions or transfer failure. `CommitUnconfirmed` only when
    /// the rename itself, or the confirmation after it, could not be verified.
    pub async fn write(&mut self, path: RemotePath, data: Vec<u8>, condition: Precondition) -> Result<Entry> {
        let replace = match condition {
            Precondition::Matches(_) => return Err(CloudError::UnsupportedPrecondition),
            Precondition::Absent => false,
            Precondition::None => true,
        };
        let (share, target) = self.config.resolve(&path, true)?;
        let temporary = path.parent().ok_or(CloudError::InvalidPath)?.join(&temporary_name()?)?;
        let (_, temporary) = self.config.resolve(&temporary, true)?;
        let chunk = self.config.limits.upload_chunk_bytes.max(1);
        let tree = self.tree(&share).await?;
        let client = self.client()?;
        let options = CreateOptions::new().read(false).write(true).delete(true).share(false, false, false).file();
        // A new name: nothing else can have it open, and nothing at `path` changes before the rename.
        let open = client.create(tree, &temporary, &options.disposition(Disposition::Create)).await?;
        let result = upload_and_rename(client, tree, open.file_id, &data, chunk, &target, replace).await;
        // Unless the rename may have happened, the handle still names the temporary file: delete it (best effort;
        // a broken connection sends nothing). After an unverified rename it may name `path`, so it is left alone.
        if matches!(&result, Err(Stage::Upload(_))) || matches!(&result, Err(Stage::Rename(e)) if !e.uncertain()) {
            let _ = client.delete(tree, open.file_id).await;
        }
        // After a confirmed rename, a failed CLOSE only leaks the handle until logoff.
        let _ = client.close(tree, open.file_id).await;
        match result {
            Ok(()) => {}
            Err(Stage::Rename(e)) if e.uncertain() => return Err(CloudError::CommitUnconfirmed),
            // Replacing refuses only a name it cannot replace: a directory (Samba reports a collision, Windows
            // denies access). Before atomic writes, CREATE reported `FILE_IS_A_DIRECTORY` here.
            Err(Stage::Rename(Failure::Smb(simsmb::Error::Status { status: NtStatus::OBJECT_NAME_COLLISION, .. }))) if replace => {
                return Err(CloudError::Forbidden);
            }
            Err(Stage::Upload(e) | Stage::Rename(e)) => return Err(e.into_cloud()),
        }
        self.stat(path).await.ok().flatten().filter(|e| e.size == Some(data.len() as u64)).ok_or(CloudError::CommitUnconfirmed)
    }

    /// Create a directory without creating missing parents.
    ///
    /// # Errors
    /// Returns an error if the parent is missing, the name is a file or access is denied.
    pub async fn create_dir(&mut self, path: RemotePath) -> Result<()> {
        self.with_open_handle(&path, Access::create_dir(), async |_, _, _| Ok(())).await
    }

    /// Remove a file, or a directory with everything in it, like the other providers. A missing path counts as
    /// removed.
    ///
    /// A directory is emptied depth first, one item at a time, then removed; this is not atomic, so a failure can leave
    /// part of it behind, and deleting again finishes the job. Every item is opened as itself
    /// (`FILE_OPEN_REPARSE_POINT`), so a symbolic link or junction is removed, never followed: what it points to is
    /// left alone, even where the server lists the link as an ordinary directory, as Samba does. Samba 4.25 confirms
    /// deleting such a link without removing it; the directory holding it then fails with `DIRECTORY_NOT_EMPTY`.
    ///
    /// # Errors
    /// Returns an error for protected roots, read-only items, directories with more entries than
    /// [`Limits::max_entries`], names that are invalid here, items appearing while a directory is emptied, or server
    /// failures.
    pub async fn delete(&mut self, path: RemotePath) -> Result<()> {
        // Depth first without recursion: a directory comes back on the stack, marked, after its children.
        let mut pending = vec![(path, false)];
        while let Some((item, emptied)) = pending.pop() {
            match self.remove(&item).await? {
                Removed::Gone => {}
                Removed::NotEmpty if !emptied => {
                    let children = self.list(item.clone()).await;
                    pending.push((item, true));
                    match children {
                        Ok(children) => pending.extend(children.into_iter().map(|child| (child.path, false))),
                        // Removed meanwhile: the next attempt finds it gone.
                        Err(CloudError::NotFound) => {}
                        Err(e) => return Err(e),
                    }
                }
                // Something was added while the directory was being emptied.
                Removed::NotEmpty => return Err(CloudError::Provider { code: NtStatus::DIRECTORY_NOT_EMPTY.0.into() }),
            }
        }
        Ok(())
    }

    /// Remove one item: a file, a link or an empty directory.
    async fn remove(&mut self, path: &RemotePath) -> Result<Removed> {
        let result = self
            .with_open_handle(path, Access::change(), async |client, tree, open| {
                let attributes = open.info.attributes;
                match client.delete(tree, open.file_id).await {
                    Ok(()) => Ok(Removed::Gone),
                    // Only a real directory is emptied; a link is never entered.
                    Err(simsmb::Error::Status { status: NtStatus::DIRECTORY_NOT_EMPTY, .. })
                        if attributes.is_directory() && !attributes.is_reparse_point() =>
                    {
                        Ok(Removed::NotEmpty)
                    }
                    Err(e) => Err(e.into()),
                }
            })
            .await;
        Ok(optional(result)?.unwrap_or(Removed::Gone))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temporary_names() -> Result<()> {
        let (a, b) = (temporary_name()?, temporary_name()?);
        assert!(is_temporary(&a) && is_temporary(&b) && a != b);
        assert_eq!(a.len(), ".cloudset-.tmp".len() + 32);
        RemotePath::root().join(&a)?;
        validate(&RemotePath::root().join(&a)?)?;
        for other in [
            ".cloudset-.tmp",
            ".cloudset-0123456789abcdef0123456789abcde.tmp",
            ".cloudset-0123456789abcdef0123456789abcdef0.tmp",
            ".cloudset-0123456789ABCDEF0123456789abcdef.tmp",
            ".cloudset-0123456789abcdef0123456789abcdeg.tmp",
            "cloudset-0123456789abcdef0123456789abcdef.tmp",
            ".cloudset-0123456789abcdef0123456789abcdef.tmp.c9r",
            ".crymodrive-0123456789abcdef0123456789abcdef.tmp",
            "file.tmp",
        ] {
            assert!(!is_temporary(other), "{other}");
        }
        assert!(is_temporary(".cloudset-0123456789abcdef0123456789abcdef.tmp"));
        Ok(())
    }
}
