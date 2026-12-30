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
    pub(crate) dropped_files: std::sync::Weak<DroppedFiles>,
    permit: Option<std::sync::Weak<()>>,
    pub(crate) path: RemotePath,
    pub(crate) options: OpenOptions,
}

impl Drop for RemoteFile {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take()
            && let Some(queue) = self.dropped_files.upgrade()
        {
            queue.lock().push((
                DroppedFile {
                    handle: self.handle.clone(),
                    path: self.path.clone(),
                    duty: CloseDuty::for_file(self.options),
                },
                permit,
            ));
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
        if Arc::weak_count(&self.file_permits) >= crate::session::MAX_OPEN_FILES {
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
        Ok(RemoteFile {
            handle,
            dropped_files: Arc::downgrade(&self.dropped_files),
            permit: Some(Arc::downgrade(&self.file_permits)),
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
        creates_for: Option<&mut transfer::Witness>,
    ) -> Res<()> {
        let cell = creates_for.as_deref().map(transfer::Witness::cell);
        let id = self
            .ask(Prepared::open(path, options, attrs), cell.clone())
            .await?;
        if let (Some(checkpoint), Some(cell)) = (creates_for, cell) {
            checkpoint.asked(cell);
        }
        self.accepted(id).await
    }

    fn check_file(&self, file: &RemoteFile) -> Result<()> {
        file.handle.check(self.id(), None)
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
    pub(crate) fn begin_close(&mut self, mut file: RemoteFile) -> Result<crate::ChangeId> {
        self.check_file(&file)?;
        file.permit = None;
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

    pub(crate) async fn finish_close(&mut self, id: Result<crate::ChangeId>) -> Res<()> {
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
        offset: crate::Offset,
        buf: &mut [u8],
    ) -> Res<crate::model::Delivered> {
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
                    .min(self.read_chunk().get());
                let range = ReadRange::new(
                    next,
                    crate::ReadLength::new(wanted),
                    crate::ByteCount::new(u64::MAX),
                );
                let request = calls::read(&file.handle, next, range.length());
                match self.call(request).await? {
                    (_, Ok(Some(data))) => {
                        next = next.advance(crate::ByteCount::new(data.len() as u64))?;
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
                    delivered: crate::model::Delivered::new(filled),
                    source,
                })
            }
        })?;
        Ok(crate::model::Delivered::new(filled))
    }

    pub(crate) async fn write_at(
        &mut self,
        file: &RemoteFile,
        offset: crate::Offset,
        data: &[u8],
    ) -> Res<()> {
        self.settle().await?;
        self.check_file(file)?;
        // Append leaves placement entirely to the server. Use a representable
        // range for chunk arithmetic even if the caller passed u64::MAX.
        let offset = if file.options.appends() {
            crate::Offset::default()
        } else {
            offset
        };
        offset.advance(crate::ByteCount::new(data.len() as u64))?;
        // One entry for the whole call. Between the answer to one chunk and the
        // request for the next nothing waits.
        let mut entry = None;
        if data.is_empty() {
            return Ok(());
        }
        for chunk in data.chunks(self.write_chunk(&file.handle)?.get()) {
            let confirmed = match entry {
                None => crate::Confirmed::new(0),
                Some(id) => match self.changes.get(id).map(|entry| &entry.change) {
                    Some(Mutation::Write { progress, .. }) => progress.confirmed(),
                    _ => return Err(Error::Internal(crate::InternalFault::MissingEntry).into()),
                },
            };
            let result = self
                .write_part(
                    file,
                    offset,
                    crate::ByteCount::new(data.len() as u64),
                    confirmed,
                    chunk,
                    &mut entry,
                )
                .await;
            match result {
                Ok(()) => {}
                Err(fault)
                    if confirmed.get() == 0 || matches!(fault.error, Error::Unconfirmed { .. }) =>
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
        offset: crate::Offset,
        length: crate::ByteCount,
        confirmed: crate::Confirmed,
        chunk: &[u8],
        entry: &mut Option<crate::ChangeId>,
    ) -> Res<()> {
        let id = if let Some(id) = *entry {
            let request = calls::write(
                &file.handle,
                offset.advance(crate::ByteCount::new(confirmed.get()))?,
                chunk,
            );
            let ticket = self.admit(request.erase()).await?;
            self.changes.write_on(
                id,
                crate::Submitted::new(confirmed.get() + chunk.len() as u64),
                ticket,
            )?;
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
