//! Read window and in-order delivery.
use super::super::*;
use std::collections::VecDeque;

struct Slot {
    offset: u64,
    len: u32,
    id: Ticket<Vec<u8>>,
}

struct Reads {
    // Keep slots in file order so early replies still count against the window.
    slots: VecDeque<Slot>,
    next: u64,
    last: u64,
    window: usize,
    maximum_window: usize,
    chunk: u32,
}

impl Reads {
    /// The next part of the file to ask for, while there is room for it.
    fn next_part(&self) -> Option<(u64, u32)> {
        (self.slots.len() < self.window && self.next < self.last).then(|| {
            let left = u32::try_from(self.last - self.next).unwrap_or(u32::MAX);
            (self.next, self.chunk.min(left))
        })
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
        let attrs = Attrs::default();
        let request = calls::open(path, OpenOptions::read(), &attrs);
        let handle = match self.call(request).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, &status, path)),
        };
        self.transient.push(handle.clone());

        let resumed = checkpoint.offset > 0 && !options.allow_changes;
        let known = (checkpoint.size, checkpoint.mtime);
        let attrs = if resumed && known != (None, None) {
            self.compare(path, &handle, known, checkpoint, Change::CheckpointMismatch)
                .await?
        } else {
            self.fstat_if_possible(&handle, path).await?
        };
        let now = (attrs.size, attrs.mtime());
        if checkpoint.offset == 0 {
            (checkpoint.size, checkpoint.mtime) = now;
        } else {
            learn(checkpoint, &attrs);
        }
        let end = match options.length {
            Length::Stat => attrs.size,
            Length::UntilEof => None,
        };
        let limit = options.max_size.unwrap_or(u64::MAX);
        if end.unwrap_or(checkpoint.offset) > limit {
            return Err(Error::LimitExceeded(Limit::MaxSize { limit }).into());
        }
        if end.is_some_and(|end| checkpoint.offset > end) {
            return Err(Error::Changed(Change::ShorterThanCheckpoint).into());
        }

        let mut reads = Reads {
            slots: VecDeque::new(),
            next: checkpoint.offset,
            last: end.unwrap_or_else(|| limit.saturating_add(1)),
            window: if end.is_some() { self.window() } else { 1 },
            maximum_window: self.window(),
            chunk: self.read_chunk(),
        };
        loop {
            // What was asked for and has arrived is delivered even if the
            // session has ended.
            while self.is_usable()
                && let Some((offset, len)) = reads.next_part()
            {
                let id = self.admit(calls::read(&handle, offset, len)).await?;
                reads.slots.push_back(Slot { offset, len, id });
                reads.next += u64::from(len);
            }
            let Some(slot) = reads.slots.pop_front() else {
                if reads.next < reads.last {
                    return Err(self.ended().await);
                }
                break;
            };
            let data = match self.wait(slot.id).await? {
                (_, Ok(data)) => data,
                (_, Err(s)) if s.code == StatusCode::Eof => {
                    if end.is_some() && !options.allow_changes {
                        return Err(Error::Changed(Change::EarlyEof).into());
                    }
                    break;
                }
                (op, Err(status)) => return Err(refused(op, &status, path)),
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
            let room = limit.saturating_sub(slot.offset);
            let deliver = data.len().min(usize::try_from(room).unwrap_or(usize::MAX));
            self.deliver_to(sink, &data[..deliver], &mut checkpoint.offset)
                .await?;
            if deliver < data.len() {
                return Err(Error::LimitExceeded(Limit::MaxSize { limit }).into());
            }
            if gap {
                return Err(self.ended().await);
            }
            self.session.recycle(data);
            reads.window = (reads.window * 2).min(reads.maximum_window);
        }
        if end.is_some() && !options.allow_changes {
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
        known: (Option<u64>, Option<u32>),
        checkpoint: &mut DownloadCheckpoint,
        change: Change,
    ) -> Res<Attrs> {
        let attrs = match self.call(calls::fstat(handle)).await? {
            (_, Ok(attrs)) => attrs,
            (op, Err(status)) => return Err(refused(op, &status, path)),
        };
        let differs = |a: Option<u64>, b: Option<u64>| a.zip(b).is_some_and(|(a, b)| a != b);
        let (size, mtime) = (known.0, known.1.map(u64::from));
        let now = attrs.mtime().map(u64::from);
        if differs(size, attrs.size) || differs(mtime, now) {
            return Err(Error::Changed(change).into());
        }
        // It can say one thing for the first time and leave out another.
        learn(checkpoint, &attrs);
        if size.is_some() && attrs.size.is_none() {
            return Err(Error::Unsupported(Capability::OpenFileSize).into());
        }
        if mtime.is_some() && now.is_none() {
            return Err(Error::Unsupported(Capability::OpenFileTimes).into());
        }
        Ok(attrs)
    }
}

/// What the server says only now is compared from the next time on.
fn learn(checkpoint: &mut DownloadCheckpoint, attrs: &Attrs) {
    checkpoint.size = checkpoint.size.or(attrs.size);
    checkpoint.mtime = checkpoint.mtime.or(attrs.mtime());
}
