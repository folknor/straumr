//! Read window and in-order delivery.
use super::super::*;
use crate::types::Snapshot;
use std::collections::VecDeque;

impl Snapshot {
    fn reported(attrs: &Attrs) -> Self {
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

enum ReadEnd {
    Known(u64),
    Unstated,
    RequestedEof,
}

impl ReadEnd {
    fn size(&self) -> Option<u64> {
        match self {
            Self::Known(size) => Some(*size),
            Self::Unstated | Self::RequestedEof => None,
        }
    }
}

struct Slot {
    offset: u64,
    len: u32,
    id: Ticket<Option<Vec<u8>>>,
}

struct Reads {
    // Keep slots in file order so early replies still count against the window.
    slots: VecDeque<Slot>,
    // An EOF probe at u64::MAX has an exclusive end one past the
    // representable offsets. Only the start goes on the wire.
    next: u128,
    last: u128,
    window: usize,
    maximum_window: usize,
    chunk: u32,
}

impl Reads {
    /// The next part of the file to ask for, while there is room for it.
    fn next_part(&self, limit: u64) -> Option<(u64, u32)> {
        if self.slots.len() >= self.window || self.next >= self.last {
            return None;
        }
        let left = u32::try_from(self.last - self.next).unwrap_or(u32::MAX);
        let offset = u64::try_from(self.next).ok()?;
        let range = ReadRange::new(offset, self.chunk.min(left), limit);
        Some((offset, range.len))
    }
}

impl<T: Transport> Client<T> {
    pub(in crate::client) async fn download_inner<S: Sink>(
        &mut self,
        path: &RemotePath,
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Res<u64> {
        let attrs = AttrPatch::default();
        let request = calls::open(path, OpenOptions::read(), &attrs);
        let handle = match self.call(request).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, status, path)),
        };
        self.transient.push(DroppedFile {
            handle: handle.clone(),
            path: path.clone(),
            writes: false,
        });

        let resumed = checkpoint.offset > 0 && options.changes == crate::ChangePolicy::Verify;
        let known = checkpoint.snapshot;
        let attrs = if resumed && known != Snapshot::default() {
            self.compare(path, &handle, known, checkpoint, Change::CheckpointMismatch)
                .await?
        } else {
            self.fstat_if_possible(&handle, path).await?
        };
        let now = Snapshot::reported(&attrs);
        if checkpoint.offset == 0 {
            checkpoint.snapshot = now;
        } else {
            checkpoint.snapshot.learn(now);
        }
        let end = match options.length {
            Length::Stat => attrs.size.map_or(ReadEnd::Unstated, ReadEnd::Known),
            Length::UntilEof => ReadEnd::RequestedEof,
        }
        .size();
        let limit = options.max_size.unwrap_or(u64::MAX);
        if end.unwrap_or(checkpoint.offset) > limit {
            return Err(Error::LimitExceeded(Limit::MaxSize { limit }).into());
        }
        if end.is_some_and(|end| checkpoint.offset > end) {
            return Err(Error::Changed(path.clone(), Change::ShorterThanCheckpoint).into());
        }

        let mut reads = Reads {
            slots: VecDeque::new(),
            next: u128::from(checkpoint.offset),
            last: end.map_or(u128::from(limit) + 1, u128::from),
            window: if end.is_some() {
                self.window()
            } else {
                crate::limits::FIRST_READS
            },
            maximum_window: self.window(),
            chunk: self.read_chunk(),
        };
        loop {
            // What was asked for and has arrived is delivered even if the
            // session has ended.
            while self.is_usable()
                && let Some((offset, len)) = reads.next_part(limit)
            {
                let id = self.admit(calls::read(&handle, offset, len)).await?;
                reads.slots.push_back(Slot { offset, len, id });
                reads.next += u128::from(len);
            }
            let Some(slot) = reads.slots.pop_front() else {
                if reads.next < reads.last {
                    return Err(self.ended().await);
                }
                break;
            };
            let data = match self.wait(slot.id).await? {
                (_, Ok(Some(data))) => data,
                (_, Ok(None)) => {
                    if end.is_some() && options.changes == crate::ChangePolicy::Verify {
                        return Err(Error::Changed(path.clone(), Change::EarlyEof).into());
                    }
                    break;
                }
                (op, Err(status)) => return Err(refused(op, status, path)),
            };
            // Ask for what is missing now, but deliver what there is before
            // telling that it cannot be had.
            let received = u32::try_from(data.len()).unwrap_or(u32::MAX);
            let short = received < slot.len;
            let gap = short && !self.is_usable();
            if short && !gap {
                let (offset, len) = (slot.offset + u64::from(received), slot.len - received);
                let id = self.admit(calls::read(&handle, offset, len)).await?;
                reads.slots.push_front(Slot { offset, len, id });
            }
            let range = ReadRange::new(slot.offset, slot.len, limit);
            let deliver = data.len().min(range.deliverable as usize);
            self.deliver_to(sink, &data[..deliver], &mut checkpoint.offset)
                .await?;
            if deliver < data.len() {
                let exceeded = match options.max_size {
                    Some(limit) => Limit::MaxSize { limit },
                    None => Limit::Offset,
                };
                return Err(Error::LimitExceeded(exceeded).into());
            }
            if gap {
                return Err(self.ended().await);
            }
            self.connection.session.recycle(data);
            reads.window = crate::limits::ramp(reads.window, reads.maximum_window);
        }
        if end.is_some() && options.changes == crate::ChangePolicy::Verify {
            self.compare(path, &handle, now, checkpoint, Change::DuringTransfer)
                .await?;
        }
        // Last, because for an empty file this is what creates the local one.
        self.local(LocalOp::FlushSink, |_| false, |cx| sink.poll_flush(cx))
            .await?;
        Ok(checkpoint.offset)
    }

    /// Look whether the file still has this size and modification time, as far
    /// as they are known. A server that does not say has not shown that it
    /// changed.
    async fn compare(
        &mut self,
        path: &RemotePath,
        handle: &Handle,
        known: Snapshot,
        checkpoint: &mut DownloadCheckpoint,
        change: Change,
    ) -> Res<Attrs> {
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
        Ok(attrs)
    }
}
