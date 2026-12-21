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
    fn fill(&mut self, session: &mut Session, handle: &Handle) -> Result<()> {
        while self.slots.len() < self.window && self.next < self.last {
            let offset = self.next;
            let len = self
                .chunk
                .min(u32::try_from(self.last - offset).unwrap_or(u32::MAX));
            let id = session.request(calls::read(handle, offset, len))?;
            self.slots.push_back(Slot { offset, len, id });
            self.next += u64::from(len);
        }
        Ok(())
    }

    fn retry_short(
        &mut self,
        session: &mut Session,
        handle: &Handle,
        slot: &Slot,
        received: u32,
    ) -> Result<()> {
        if received < slot.len {
            let offset = slot.offset + u64::from(received);
            let len = slot.len - received;
            let id = session.request(calls::read(handle, offset, len))?;
            self.slots.push_front(Slot { offset, len, id });
        }
        Ok(())
    }
}

impl<T: Transport> Client<T> {
    pub(in crate::client) async fn download_inner<S: Sink>(
        &mut self,
        path: &RemotePath,
        sink: &mut S,
        options: &DownloadOptions,
        checkpoint: &mut DownloadCheckpoint,
    ) -> Result<u64> {
        let attrs = Attrs::default();
        let request = calls::open(path, OpenOptions::read(), &attrs);
        let handle = match self.call(request).await? {
            (_, Ok(handle)) => handle,
            (op, Err(status)) => return Err(refused(op, &status, path)),
        };
        self.transient.push(handle.clone());

        let attrs = self.fstat_if_possible(&handle, path).await?;
        let now = (attrs.size, attrs.mtime());
        if checkpoint.offset > 0 {
            if (checkpoint.size, checkpoint.mtime) != now && !options.allow_changes {
                return Err(Error::Changed(Change::CheckpointMismatch));
            }
        } else {
            (checkpoint.size, checkpoint.mtime) = now;
        }
        let end = match options.length {
            Length::Stat => attrs.size,
            Length::UntilEof => None,
        };
        let limit = options.max_size.unwrap_or(u64::MAX);
        if end.unwrap_or(checkpoint.offset) > limit {
            return Err(Error::LimitExceeded(Limit::MaxSize { limit }));
        }
        if end.is_some_and(|end| checkpoint.offset > end) {
            return Err(Error::Changed(Change::ShorterThanCheckpoint));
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
            reads.fill(&mut self.session, &handle)?;
            let Some(slot) = reads.slots.pop_front() else {
                break;
            };
            let data = match self.wait(slot.id).await? {
                (_, Ok(data)) => data,
                (_, Err(s)) if s.code == StatusCode::Eof => {
                    if end.is_some() && !options.allow_changes {
                        return Err(Error::Changed(Change::EarlyEof));
                    }
                    break;
                }
                (op, Err(status)) => return Err(refused(op, &status, path)),
            };
            reads.retry_short(
                &mut self.session,
                &handle,
                &slot,
                u32::try_from(data.len()).unwrap_or(u32::MAX),
            )?;
            let room = limit.saturating_sub(slot.offset);
            let deliver = data.len().min(usize::try_from(room).unwrap_or(usize::MAX));
            self.deliver(sink, &data[..deliver], &mut checkpoint.offset)
                .await?;
            if deliver < data.len() {
                return Err(Error::LimitExceeded(Limit::MaxSize { limit }));
            }
            self.session.recycle(data);
            reads.window = (reads.window * 2).min(reads.maximum_window);
        }
        if end.is_some() && !options.allow_changes {
            let after = self.fstat_if_possible(&handle, path).await?;
            if (after.size, after.mtime()) != now {
                return Err(Error::Changed(Change::DuringTransfer));
            }
        }
        // Last, because for an empty file this is what creates the local one.
        self.local("flushing the download sink", |cx| sink.poll_flush(cx))
            .await?;
        Ok(checkpoint.offset)
    }
}
