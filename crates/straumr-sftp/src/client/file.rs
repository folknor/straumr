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
    pub(crate) handle: FileHandle,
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
            queue.lock().push((DroppedFile::from_file(self), permit));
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
        self.change(Prepared::open(path, options, attrs)).await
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
        self.changes.check_capacity()?;
        let handle = if options.changes() {
            self.open_changing(path, options, attrs, None).await?;
            // From here on it is the caller's, in the poll that returns it.
            self.changes.transfer()?
        } else if options.writes() {
            self.open_existing(path, options, attrs).await?;
            self.changes.transfer()?
        } else {
            match self.call(calls::open_read(path, attrs)).await? {
                (_, Ok(handle)) => handle,
                (op, Err(status)) => return Err(refused(op, status, path)),
            }
        };
        let (dropped_files, permit) = self.changes.register();
        Ok(RemoteFile {
            handle,
            dropped_files,
            permit: Some(permit),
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
        file.handle.check(self.id()).map_err(Error::of_session)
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
    pub(crate) fn begin_close(&mut self, mut file: RemoteFile) -> Result<crate::model::ChangeId> {
        self.check_file(&file)?;
        file.permit = None;
        Ok(self.changes.queue_close(&file, self.is_usable()))
    }

    pub(crate) async fn finish_close(&mut self, id: Result<crate::model::ChangeId>) -> Res<()> {
        self.settle_before(id.as_ref().ok().copied()).await?;
        self.check_deadline().await?;
        let id = id?;
        // Others can be queued behind it by now, of files dropped meanwhile.
        let session = &mut self.connection.session;
        self.changes.send_one(id, session)?;
        self.accepted(id).await
    }

    pub(crate) async fn read_at(
        &mut self,
        file: &RemoteFile,
        offset: crate::model::Offset,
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
                    .min(self.transfer.read_bytes.get());
                let range = ReadRange::new(
                    next,
                    crate::model::ReadLength::new(wanted),
                    crate::model::ByteCount::new(u64::MAX),
                );
                let request = calls::read(&file.handle, next, range.length());
                match self.call(request).await? {
                    (_, Ok(Some(data))) => {
                        next = advanced(next, data.len())?;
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
                fault.within(Frame::PartialRead(crate::model::Delivered::new(filled)))
            }
        })?;
        Ok(crate::model::Delivered::new(filled))
    }

    pub(crate) async fn write_at(
        &mut self,
        file: &RemoteFile,
        offset: crate::model::Offset,
        data: &[u8],
    ) -> Res<()> {
        self.settle().await?;
        self.check_file(file)?;
        // Append leaves placement entirely to the server. Use a representable
        // range for chunk arithmetic even if the caller passed u64::MAX.
        let offset = if file.options.appends() {
            crate::model::Offset::default()
        } else {
            offset
        };
        advanced(offset, data.len())?;
        // One entry for the whole call. Between the answer to one chunk and the
        // request for the next nothing waits.
        if data.is_empty() {
            return Ok(());
        }
        let mut write = crate::client::ledger::Writing::new(
            file,
            offset,
            crate::model::ByteCount::new(data.len() as u64),
        );
        for chunk in data.chunks(self.write_chunk(&file.handle)?.get()) {
            let confirmed = write.confirmed(&self.changes)?;
            let result: Res<()> = async {
                let id = write.submit(&mut self.changes, self.connection.active().await?, chunk)?;
                self.accepted(id).await
            }
            .await;
            match result {
                Ok(()) => {}
                Err(fault) if confirmed.get() == 0 || fault.unconfirmed() => {
                    return Err(fault);
                }
                Err(fault) => {
                    return Err(fault.within(Frame::PartialWrite(confirmed)));
                }
            }
        }
        Ok(())
    }
}
