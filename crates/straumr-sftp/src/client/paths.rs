use super::*;

/// One entry of a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// The entry's name.
    pub name: RemoteName,
    /// Its attributes, without following a symbolic link.
    pub attrs: Attrs,
}

impl DirEntry {
    /// Retained storage excluding spare capacity, allocator overhead and the decoded batch.
    pub(crate) fn retained_bytes(&self) -> usize {
        let Self { name, attrs } = self;
        size_of::<Self>() + name.as_bytes().len() + attrs.extended_bytes()
    }
}

enum Directory {
    Present,
    Missing,
    Other,
}

impl<T: Transport> Client<T> {
    // Requests on paths.

    async fn simple(&mut self, prepared: Prepared<'_>) -> Res<()> {
        self.settle().await?;
        self.change(prepared).await
    }

    async fn attrs(&mut self, path: &RemotePath, request: Call<'_, Attrs>) -> Res<Attrs> {
        self.settle().await?;
        match self.call(request).await? {
            (_, Ok(attrs)) => Ok(attrs),
            (op, Err(status)) => Err(refused(op, status, path)),
        }
    }

    async fn name<R>(&mut self, path: &RemotePath, request: Call<'_, R>) -> Res<R> {
        self.settle().await?;
        match self.call(request).await? {
            (_, Ok(name)) => Ok(name),
            (op, Err(status)) => Err(refused(op, status, path)),
        }
    }

    pub(crate) async fn stat(&mut self, path: &RemotePath) -> Res<Attrs> {
        self.attrs(path, calls::stat(path)).await
    }

    pub(crate) async fn lstat(&mut self, path: &RemotePath) -> Res<Attrs> {
        self.attrs(path, calls::lstat(path)).await
    }

    pub(crate) async fn exists(&mut self, path: &RemotePath) -> Res<bool> {
        match self.stat(path).await {
            Ok(_) => Ok(true),
            Err(Fault::Call(error)) if error.is_not_found() => Ok(false),
            Err(fault) => Err(fault),
        }
    }

    pub(crate) async fn real_path(&mut self, path: &RemotePath) -> Res<RemotePath> {
        self.name(path, calls::real_path(path)).await
    }

    pub(crate) async fn read_link(&mut self, path: &RemotePath) -> Res<SymlinkTarget> {
        self.name(path, calls::read_link(path)).await
    }

    pub(crate) async fn set_attrs(&mut self, path: &RemotePath, attrs: &AttrPatch) -> Res<()> {
        self.simple(Prepared::set_stat(path, attrs)).await
    }

    pub(crate) async fn remove_file(&mut self, path: &RemotePath) -> Res<()> {
        self.simple(Prepared::remove(path)).await
    }

    pub(crate) async fn remove_dir(&mut self, path: &RemotePath) -> Res<()> {
        self.simple(Prepared::rmdir(path)).await
    }

    pub(crate) async fn create_dir(&mut self, path: &RemotePath, mode: Option<Mode>) -> Res<()> {
        let attrs = mode.map(AttrPatch::with_permissions).unwrap_or_default();
        self.simple(Prepared::mkdir(path, &attrs)).await
    }

    pub(crate) async fn create_dir_all(&mut self, path: &RemotePath) -> Res<()> {
        // Look for the deepest directory that exists before making any: a
        // server may hide the upper levels or refuse to make them.
        let mut missing = Vec::new();
        let mut traffic = crate::limits::MISSING_DIR_BYTES;
        for dir in path.ancestors() {
            // The root itself is never a missing intermediate directory.
            if dir.is_root() && &dir != path {
                break;
            }
            if missing.len() >= crate::limits::MISSING_DIRS {
                return Err(Error::LimitExceeded(Limit::DirectoryDepth(
                    crate::limits::MISSING_DIRS,
                ))
                .into());
            }
            if dir.as_bytes().len() > traffic {
                return Err(Error::LimitExceeded(Limit::DirectoryBytes(
                    crate::limits::MISSING_DIR_BYTES,
                ))
                .into());
            }
            traffic -= dir.as_bytes().len();
            match self.directory(&dir).await? {
                Directory::Present => break,
                Directory::Missing => missing.push(dir),
                Directory::Other => {
                    return Err(Error::NotADirectory { path: dir }.into());
                }
            }
        }
        for dir in missing.into_iter().rev() {
            if let Err(fault) = self.create_dir(&dir, None).await {
                // Somebody else may have made it in the meantime.
                let Fault::Call(creation) = fault else {
                    return Err(fault);
                };
                if creation.status().is_none() {
                    return Err(creation.into());
                }
                match self.directory(&dir).await {
                    Ok(Directory::Present) => {}
                    Ok(Directory::Other | Directory::Missing) => return Err(creation.into()),
                    Err(check) => {
                        return Err(check.within(Frame::DirectoryCheck(Box::new(creation))));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn rename(&mut self, paths: PathPair<'_>) -> Res<()> {
        self.simple(Prepared::rename(paths)).await
    }

    pub(crate) async fn posix_rename(&mut self, paths: PathPair<'_>) -> Res<()> {
        self.simple(Prepared::posix_rename(paths)).await
    }

    pub(crate) async fn hard_link(&mut self, paths: PathPair<'_>) -> Res<()> {
        self.simple(Prepared::hard_link(paths)).await
    }

    pub(crate) async fn symlink(&mut self, target: &SymlinkTarget, link: &RemotePath) -> Res<()> {
        self.simple(Prepared::symlink(target, link)).await
    }

    pub(crate) async fn stat_vfs(&mut self, path: &RemotePath) -> Res<StatVfs> {
        self.settle().await?;
        match self.call(calls::stat_vfs(path)).await? {
            (_, Ok(stats)) => Ok(stats),
            (op, Err(status)) => Err(refused(op, status, path)),
        }
    }

    // Directories.

    pub(crate) async fn read_dir(&mut self, path: &RemotePath) -> Res<Vec<DirEntry>> {
        self.settle().await?;
        let result = self.read_dir_inner(path).await;
        self.finish(result).await
    }

    async fn directory(&mut self, path: &RemotePath) -> Res<Directory> {
        let result = match self.stat(path).await {
            // The draft asks for permission bits only, so none for the type say
            // nothing about it.
            Ok(attrs) => match attrs.file_type {
                None => self.probe_directory(path).await,
                Some(_) => {
                    return Ok(if attrs.is_dir() {
                        Directory::Present
                    } else {
                        Directory::Other
                    });
                }
            },
            Err(fault) => Err(fault),
        };
        match result {
            Ok(()) => Ok(Directory::Present),
            Err(Fault::Call(error)) if error.is_not_found() => Ok(Directory::Missing),
            Err(fault) => Err(fault),
        }
    }

    async fn probe_directory(&mut self, path: &RemotePath) -> Res<()> {
        self.settle().await?;
        self.open_directory(path).await?;
        self.finish(Ok(())).await
    }

    async fn open_directory(&mut self, path: &RemotePath) -> Res<crate::session::DirHandle> {
        let handle = match self.call(calls::open_dir(path)).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, status, path)),
        };
        self.changes.directories.push(handle.clone());
        Ok(handle)
    }

    async fn read_dir_inner(&mut self, path: &RemotePath) -> Res<Vec<DirEntry>> {
        let handle = self.open_directory(path).await?;
        let mut entries = Vec::new();
        // Dot entries retain no bytes. Bound them independently even when
        // the caller allows usize::MAX ordinary entries.
        let mut dots = 2_usize;
        let limit = self.options.max_listing_bytes;
        let mut remaining = limit.get();
        loop {
            let names = match self.call(calls::read_dir(&handle)).await? {
                (_, Ok(Some(names))) => names,
                (_, Ok(None)) => return Ok(entries),
                (op, Err(status)) => return Err(refused(op, status, path)),
            };
            for name in names {
                if name.filename == b"." || name.filename == b".." {
                    let Some(left) = dots.checked_sub(1) else {
                        return Err(Error::UnsafeName(
                            path.clone(),
                            crate::text::ForeignText::new(name.filename),
                            crate::model::PathFault::ExcessDotEntries,
                        )
                        .into());
                    };
                    dots = left;
                    continue;
                }
                let entry = DirEntry {
                    name: RemoteName::from_server(name.filename).map_err(|(fault, name)| {
                        Error::UnsafeName(path.clone(), ForeignText::new(name), fault)
                    })?,
                    attrs: name.attrs,
                };
                remaining =
                    remaining
                        .checked_sub(entry.retained_bytes())
                        .ok_or(Error::LimitExceeded(Limit::ListingBytes {
                            path: path.clone(),
                            limit,
                        }))?;
                if entries.len() >= self.options.max_entries.get() {
                    return Err(self.too_many_entries(path));
                }
                crate::local::reserve(&mut entries, 1)
                    .map_err(|_| Error::LimitExceeded(Limit::Collection(path.clone())))?;
                entries.push(entry);
            }
        }
    }

    fn too_many_entries(&self, path: &RemotePath) -> Fault {
        let limit = self.options.max_entries;
        Error::LimitExceeded(Limit::MaxEntries {
            path: path.clone(),
            limit,
        })
        .into()
    }
}
