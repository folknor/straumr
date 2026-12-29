use super::*;
/// An open remote file. It belongs to the session that opened it.
///
/// Use `close_file` to receive the server's close status. A file that is dropped
/// is closed by the next operation of its session that asks the server something,
/// or by the session's `close`. If it was open for writing and the server refuses
/// to close it, or the session ends before, `take_dropped_changes` tells of it,
/// or else `close` fails with [`Error::Unsettled`]: some servers store the last of
/// the data only then. A file that is still held when the session closes is not
/// in that account.
#[derive(Debug)]
#[must_use = "dropping this file schedules it for cleanup"]
pub struct RemoteFile {
    pub(crate) handle: Handle,
    pub(crate) dropped_files: Option<std::sync::Weak<DroppedFiles>>,
    pub(crate) path: RemotePath,
    pub(crate) options: OpenOptions,
}

impl Drop for RemoteFile {
    fn drop(&mut self) {
        if let Some(queue) = self
            .dropped_files
            .as_ref()
            .and_then(std::sync::Weak::upgrade)
        {
            queue.lock().push(DroppedFile {
                handle: self.handle.clone(),
                path: self.path.clone(),
                writes: self.options.writes(),
            });
        }
    }
}

impl<T: Transport> Client<T> {
    // Even an OPEN without CREATE or TRUNCATE can return a writable
    // handle after its caller is gone. Its CLOSE still needs a receipt.
    pub(super) async fn open_existing(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &AttrPatch,
    ) -> Res<()> {
        let prepared = Prepared::open(path, options, attrs);
        let ticket = self.admit(prepared.call()).await?;
        let id = self.changes.push(
            prepared.receipt(),
            Purpose::Internal,
            State::Waiting(ticket),
        );
        self.accepted(id).await
    }

    // Open files.

    pub(crate) async fn open(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &AttrPatch,
    ) -> Res<RemoteFile> {
        self.settle().await?;
        // Settlement above drains previously surrendered permits before
        // another open can use one. A concurrent drop stays charged until adoption.
        if self.issued >= crate::session::MAX_OPEN_FILES {
            return Err(Error::LimitExceeded(Limit::OpenFiles).into());
        }
        let handle = if options.changes() {
            self.open_changing(path, options, attrs, None).await?;
            // From here on it is the caller's, in the poll that returns it.
            self.transient.pop().ok_or(NO_HANDLE)?.handle
        } else if options.writes() {
            self.open_existing(path, options, attrs).await?;
            self.transient.pop().ok_or(NO_HANDLE)?.handle
        } else {
            match self.call(calls::open(path, options, attrs)).await? {
                (_, Ok(handle)) => handle,
                (op, Err(status)) => return Err(refused(op, status, path)),
            }
        };
        self.issued += 1;
        Ok(RemoteFile {
            handle,
            dropped_files: Some(Arc::downgrade(&self.dropped_files)),
            path: path.clone(),
            options,
        })
    }

    /// Open a file and create or empty it. The handle is then the last in
    /// `transient`. An upload that wants a new file shares the outcome with its
    /// checkpoint from the moment the request is queued.
    pub(super) async fn open_changing(
        &mut self,
        path: &RemotePath,
        options: OpenOptions,
        attrs: &AttrPatch,
        creates_for: Option<&mut UploadCheckpoint>,
    ) -> Res<()> {
        let cell = creates_for.as_deref().map(UploadCheckpoint::witness);
        let id = self
            .ask(Prepared::open(path, options, attrs), cell.clone())
            .await?;
        if let (Some(checkpoint), Some(cell)) = (creates_for, cell) {
            checkpoint.asked(cell);
        }
        self.accepted(id).await
    }

    fn check_file(&self, file: &RemoteFile) -> Result<()> {
        if file
            .dropped_files
            .as_ref()
            .is_some_and(|owner| owner.as_ptr() == Arc::as_ptr(&self.dropped_files))
        {
            Ok(())
        } else {
            Err(Error::ForeignHandle)
        }
    }

    pub(crate) async fn file_attrs(&mut self, file: &RemoteFile) -> Res<Attrs> {
        self.settle().await?;
        self.check_file(file)?;
        let handle = &file.handle;
        match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => Ok(attrs),
            (op, Err(status)) => Err(refused(op, status, &file.path)),
        }
    }

    async fn simple_file(&mut self, file: &RemoteFile, prepared: Prepared<'_>) -> Res<()> {
        self.settle().await?;
        self.check_file(file)?;
        self.change(prepared).await
    }

    pub(crate) async fn set_file_attrs(&mut self, file: &RemoteFile, attrs: &AttrPatch) -> Res<()> {
        self.simple_file(file, Prepared::fset_stat(&file.path, &file.handle, attrs))
            .await
    }

    pub(crate) async fn sync_file(&mut self, file: &RemoteFile) -> Res<()> {
        self.simple_file(file, Prepared::fsync(&file.path, &file.handle))
            .await
    }

    /// Take over the close of a file, before there is a future that could be
    /// dropped. The next operation makes up for one that is. This begins the
    /// public call.
    pub(crate) fn begin_close(&mut self, mut file: RemoteFile) -> Result<u64> {
        self.check_file(&file)?;
        file.dropped_files = None;
        self.issued -= 1;
        let change = Mutation::CloseFile {
            path: file.path.clone(),
        };
        // Nothing depends on the close of a file that was only read.
        let listed = file.options.writes();
        let state = if self.is_usable() {
            State::Queued(file.handle.clone())
        } else {
            State::Final(Fate::NotSent)
        };
        Ok(self.changes.push(
            change,
            if listed {
                Purpose::Report
            } else {
                Purpose::Internal
            },
            state,
        ))
    }

    pub(crate) async fn finish_close(&mut self, id: Result<u64>) -> Res<()> {
        self.settle_before(id.as_ref().ok().copied()).await?;
        self.check_deadline().await?;
        let id = id?;
        // Others can be queued behind it by now, of files dropped meanwhile.
        let session = &mut self.connection.session;
        self.changes
            .send_one(id, |handle| session.request(calls::close(handle).erase()))?;
        self.accepted(id).await
    }

    pub(crate) async fn read_at(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        buf: &mut [u8],
    ) -> Res<usize> {
        self.settle().await?;
        self.check_file(file)?;
        let mut filled = 0;
        let mut next = offset;
        let result: Res<()> = async {
            while filled < buf.len() {
                // At the largest file size we can still ask for EOF, but no
                // returned byte could fit. Check even the reply that fills buf.
                let wanted = u32::try_from(buf.len() - filled)
                    .unwrap_or(u32::MAX)
                    .min(self.read_chunk());
                let range = ReadRange::new(next, wanted, u64::MAX);
                let request = calls::read(&file.handle, next, range.len);
                match self.call(request).await? {
                    (_, Ok(Some(data))) => {
                        next = advance(next, data.len() as u64)?;
                        buf[filled..filled + data.len()].copy_from_slice(&data);
                        filled += data.len();
                        self.connection.session.recycle(data);
                    }
                    (_, Ok(None)) => break,
                    (op, Err(status)) => return Err(refused(op, status, &file.path)),
                }
            }
            Ok(())
        }
        .await;
        result.map_err(|fault| {
            if filled == 0 {
                fault
            } else {
                fault.within(|source| Error::PartialRead {
                    delivered: filled,
                    source,
                })
            }
        })?;
        Ok(filled)
    }

    pub(crate) async fn write_at(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        data: &[u8],
    ) -> Res<()> {
        self.settle().await?;
        self.check_file(file)?;
        // Append leaves placement entirely to the server. Use a representable
        // range for chunk arithmetic even if the caller passed u64::MAX.
        let offset = if file.options.appends() { 0 } else { offset };
        advance(offset, data.len() as u64)?;
        // One entry for the whole call. Between the answer to one chunk and the
        // request for the next nothing waits.
        let mut entry = None;
        if data.is_empty() {
            return Ok(());
        }
        for chunk in data.chunks(self.write_chunk(&file.handle)?) {
            let confirmed = match entry {
                None => 0,
                Some(id) => match self.changes.get(id).map(|entry| &entry.change) {
                    Some(Mutation::Write { progress, .. }) => progress.confirmed(),
                    _ => return Err(Error::Internal(crate::InternalFault::MissingEntry).into()),
                },
            };
            let result = self
                .write_part(file, offset, data.len(), confirmed, chunk, &mut entry)
                .await;
            match result {
                Ok(()) => {}
                Err(fault)
                    if confirmed == 0 || matches!(fault.error, Error::Unconfirmed { .. }) =>
                {
                    return Err(fault);
                }
                Err(fault) => {
                    return Err(fault.within(|source| Error::PartialWrite { confirmed, source }));
                }
            }
        }
        Ok(())
    }

    async fn write_part(
        &mut self,
        file: &RemoteFile,
        offset: u64,
        length: usize,
        confirmed: u64,
        chunk: &[u8],
        entry: &mut Option<u64>,
    ) -> Res<()> {
        let id = if let Some(id) = *entry {
            let request = calls::write(&file.handle, offset + confirmed, chunk);
            let ticket = self.admit(request.erase()).await?;
            self.changes
                .write_on(id, confirmed + chunk.len() as u64, ticket)?;
            id
        } else {
            *entry.insert(
                self.ask(Prepared::write(file, offset, length, chunk), None)
                    .await?,
            )
        };
        self.accepted(id).await
    }
}
