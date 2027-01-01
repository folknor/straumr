//! Read window and in-order delivery.
use super::super::*;
use std::collections::VecDeque;

impl Snapshot {
    pub(in crate::client) fn reported(attrs: &Attrs) -> Self {
        Self {
            size: attrs.size,
            mtime: attrs.mtime(),
        }
    }

    fn learn(&mut self, now: Self) {
        self.size = self.size.or(now.size);
        self.mtime = self.mtime.or(now.mtime);
    }

    fn differs(self, now: Self) -> bool {
        self.size.zip(now.size).is_some_and(|(a, b)| a != b)
            || self.mtime.zip(now.mtime).is_some_and(|(a, b)| a != b)
    }
}

struct Slot {
    offset: crate::model::Offset,
    range: ReadRange,
    id: Ticket<Option<Vec<u8>>>,
}

struct Reads {
    // Keep slots in file order so early replies still count against the window.
    slots: VecDeque<Slot>,
    // None after the EOF probe at the last representable position.
    next: Option<crate::model::Offset>,
    end: Option<crate::model::ByteCount>,
    window: usize,
    maximum_window: crate::settings::TransferWindow,
    chunk: crate::model::ReadLength,
}

impl Reads {
    /// The next part of the file to ask for, while there is room for it.
    fn next_part(
        &self,
        limit: crate::model::ByteCount,
    ) -> Option<(crate::model::Offset, ReadRange)> {
        let offset = self.next?;
        if self.slots.len() >= self.window || offset.prefix() > limit {
            return None;
        }
        let mut wanted = self.chunk;
        if let Some(end) = self.end {
            let left = end.get().checked_sub(offset.get())?;
            if left == 0 {
                return None;
            }
            wanted = wanted.min(crate::model::ReadLength::new(
                u32::try_from(left).unwrap_or(u32::MAX),
            ));
        }
        Some((offset, ReadRange::new(offset, wanted, limit)))
    }
}

impl<T: Transport> Client<T> {
    pub(in crate::client) async fn download_inner<S: Sink>(
        &mut self,
        path: &RemotePath,
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut super::DownloadState,
    ) -> Res<Transferred> {
        let attrs = AttrPatch::default();
        let request = calls::open_read(path, &attrs);
        let handle = match self.call(request).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, status, path)),
        };
        self.changes.remember_download(handle.clone(), path.clone());
        let resumed =
            checkpoint.offset.get() > 0 && options.changes == crate::client::ChangePolicy::Verify;
        let known = checkpoint.snapshot;
        let (now, evidence) = if resumed && known != Snapshot::default() {
            let now = self
                .compare(path, &handle, known, checkpoint, Change::CheckpointMismatch)
                .await?;
            (now, FileEvidence::Reported(now))
        } else {
            let (attrs, evidence) = self.observe(&handle, path).await?;
            (Snapshot::reported(&attrs), evidence)
        };
        if checkpoint.offset.get() == 0 {
            checkpoint.snapshot = now;
        } else {
            checkpoint.snapshot.learn(now);
        }
        let end = match options.length {
            Length::Stat => now.size,
            Length::UntilEof => None,
        };
        let limit = options
            .max_size
            .unwrap_or(crate::model::ByteCount::new(u64::MAX));
        if end.unwrap_or(checkpoint.offset.prefix()) > limit {
            return Err(Error::LimitExceeded(Limit::MaxSize {
                limit,
                reported: now.size,
            })
            .into());
        }
        if end.is_some_and(|end| checkpoint.offset.prefix() > end) {
            return Err(Error::Changed(path.clone(), Change::ShorterThanCheckpoint).into());
        }

        let mut reads = Reads {
            slots: VecDeque::new(),
            next: Some(checkpoint.offset),
            end,
            window: if end.is_some() {
                self.transfer.requests.get()
            } else {
                crate::limits::FIRST_READS
            },
            maximum_window: self.transfer.requests,
            chunk: self.transfer.read_bytes,
        };
        loop {
            // What was asked for and has arrived is delivered even if the
            // session has ended.
            while self.is_usable()
                && let Some((offset, range)) = reads.next_part(limit)
            {
                let len = range.length();
                let id = self.admit(calls::read(&handle, offset, len)).await?;
                reads.slots.push_back(Slot { offset, range, id });
                reads.next = offset
                    .get()
                    .checked_add(u64::from(len.get()))
                    .map(crate::model::Offset::new);
            }
            let Some(slot) = reads.slots.pop_front() else {
                if reads.next_part(limit).is_some() {
                    return Err(self.connection.ended().await);
                }
                break;
            };
            let data = match self.wait(slot.id).await? {
                (_, Ok(Some(data))) => data,
                (_, Ok(None)) => {
                    if end.is_some() && options.changes == crate::client::ChangePolicy::Verify {
                        return Err(Error::Changed(path.clone(), Change::EarlyEof).into());
                    }
                    break;
                }
                (op, Err(status)) => return Err(refused(op, status, path)),
            };
            // Ask for what is missing now, but deliver what there is before
            // telling that it cannot be had.
            let ReadRange::Data(asked) = slot.range else {
                let exceeded = match options.max_size {
                    Some(limit) => Limit::MaxSize {
                        limit,
                        reported: now.size,
                    },
                    None => Limit::Offset,
                };
                return Err(Error::LimitExceeded(exceeded).into());
            };
            let received = u32::try_from(data.len()).unwrap_or(u32::MAX);
            let short = received < asked.get();
            let gap = short && !self.is_usable();
            if short && !gap {
                let (offset, len) = (
                    advanced(slot.offset, data.len())?,
                    crate::model::ReadLength::new(asked.get() - received),
                );
                let id = self.admit(calls::read(&handle, offset, len)).await?;
                reads.slots.push_front(Slot {
                    offset,
                    range: ReadRange::Data(len),
                    id,
                });
            }
            self.deliver_to(path, sink, &data, &mut checkpoint.offset)
                .await?;
            if gap {
                return Err(self.connection.ended().await);
            }
            self.connection.session.recycle(data);
            reads.window = crate::limits::ramp(reads.window, reads.maximum_window.get());
        }
        if end.is_some() && options.changes == crate::client::ChangePolicy::Verify {
            self.compare(path, &handle, now, checkpoint, Change::DuringTransfer)
                .await?;
        }
        // Last, because for an empty file this is what creates the local one.
        self.connection
            .deliver_locally(&mut self.changes, |cx| sink.poll_flush(cx))
            .await?
            .map_err(local)?;
        Ok(Transferred {
            end: checkpoint.offset,
            evidence,
        })
    }

    /// Look whether the file still has this size and modification time, as far
    /// as they are known. A server that does not say has not shown that it
    /// changed.
    async fn compare(
        &mut self,
        path: &RemotePath,
        handle: &FileHandle,
        known: Snapshot,
        checkpoint: &mut super::DownloadState,
        change: Change,
    ) -> Res<Snapshot> {
        let attrs = match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => attrs,
            (op, Err(status)) => return Err(refused(op, status, path)),
        };
        let now = Snapshot::reported(&attrs);
        if known.differs(now) {
            return Err(Error::Changed(path.clone(), change).into());
        }
        // It can say one thing for the first time and leave out another.
        checkpoint.snapshot.learn(now);
        if known.size.is_some() && now.size.is_none() {
            return Err(Error::Unsupported(Capability::OpenFileSize).into());
        }
        if known.mtime.is_some() && now.mtime.is_none() {
            return Err(Error::Unsupported(Capability::OpenFileTimes).into());
        }
        Ok(now)
    }
}
