use super::*;
/// The worker's side of a pipe. One block at most is on its way to the reader:
/// from `free` giving its message until the reader gives that back. `ready`
/// lets the reader take the block, and the lock decides what is in it by then.
struct PipeWriter {
    block: Arc<BlockLock<Vec<u8>>>,
    ready: async_channel::Sender<()>,
    free: async_channel::Receiver<()>,
    buf: Vec<u8>,
    /// Set if pieces may join a block the reader has not taken: what is still to
    /// come of them. So a reader's do, which come as they please and must all be
    /// there for the taking before it is asked again. What a writer flushes stays
    /// a block of its own.
    joins: Option<Owed>,
    /// Why the reader has gone, once it has.
    writing: Writing,
}
impl PipeWriter {
    /// Whether all of `buf` could go into the block that waits. The piece that
    /// completes the body never does: the driver holds it back until the source
    /// has ended, which may be waiting for somebody to see what came before. Nor
    /// does one that is too much, which the driver refuses. See
    /// [`blocks`](crate::streaming::blocks).
    fn join(&mut self) -> bool {
        let n = self.buf.len();
        if n == BLOCK || self.joins.is_none_or(|owed| owed.ends_within(n)) {
            return false;
        }
        let mut block = self.block.lock();
        if block.is_empty() || block.len() + n > BLOCK {
            return false;
        }
        block.append(&mut self.buf);
        true
    }
    /// Wait until the last block has been taken, and make `buf` the next.
    fn publish(&mut self) -> io::Result<()> {
        let free = self.free.recv_blocking();
        free.map_err(|_| self.writing.error())?;
        std::mem::swap(&mut *self.block.lock(), &mut self.buf);
        // The message that there is room outlives the reader that sent it.
        self.ready.try_send(()).map_err(|refused| {
            debug_assert!(refused.is_closed(), "two blocks under way");
            self.writing.error()
        })
    }
}
impl Write for PipeWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len() == BLOCK {
            self.flush()?;
        }
        if self.buf.capacity() < BLOCK {
            self.buf.reserve_exact(BLOCK - self.buf.len());
        }
        let n = data.len().min(BLOCK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        let n = self.buf.len();
        if n == 0 {
            return self.alive();
        }
        let sent = if self.join() {
            self.alive()
        } else {
            self.publish()
        };
        // The driver is the one to refuse too much. Until it does, every later
        // piece stays apart: a failed count has left what is owed as it was.
        if let Some(owed) = &mut self.joins
            && owed.take(n).is_err()
        {
            self.joins = None;
        }
        sent
    }
}
impl BodySink for PipeWriter {
    fn alive(&mut self) -> io::Result<()> {
        if self.ready.is_closed() {
            return Err(self.writing.error());
        }
        Ok(())
    }
}
/// Reads the blocks of a [`PipeWriter`], and then how its producer ended.
struct Piped {
    /// First, see there.
    _reading: Reading,
    block: Arc<BlockLock<Vec<u8>>>,
    ready: Pin<Box<async_channel::Receiver<()>>>,
    free: async_channel::Sender<()>,
    current: Held,
    end: Checked,
}
impl AsyncRead for Piped {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let n = self.current.take(out);
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
            if ready!(self.ready.as_mut().poll_next(cx)).is_none() {
                return Pin::new(&mut self.end).poll_read(cx, out);
            }
            // The spent block goes back to be filled again.
            let mut spent = std::mem::take(&mut self.current).recycle();
            std::mem::swap(&mut *self.block.lock(), &mut spent);
            self.current = Held::new(spent);
            // A worker that is done wants no answer to its last block.
            let told = self.free.try_send(());
            debug_assert!(!told.is_err_and(|e| e.is_full()), "two blocks under way");
        }
    }
}
/// The two ends of a pipe.
fn ends(
    joins: Option<Owed>,
    (reading, writing): (Reading, Writing),
    end: async_channel::Receiver<Checking>,
) -> (PipeWriter, Piped) {
    let block = Arc::<BlockLock<_>>::default();
    let (ready_tx, ready_rx) = async_channel::bounded(1);
    let (free_tx, free_rx) = async_channel::bounded(1);
    let told = free_tx.try_send(());
    debug_assert!(told.is_ok(), "a new channel has room");
    let writer = PipeWriter {
        block: Arc::clone(&block),
        ready: ready_tx,
        free: free_rx,
        buf: Vec::new(),
        joins,
        writing,
    };
    let reader = Piped {
        _reading: reading,
        block,
        ready: Box::pin(ready_rx),
        free: free_tx,
        current: Held::default(),
        end: Checked::new(None, end),
    };
    (writer, reader)
}
/// Run a source on a pooled thread, one block ahead of the reader. Its filters
/// belong to the job, whose panics are caught, also while it is dropped. The
/// `length` is that of what comes out of them.
pub(in crate::streaming) fn pipe(
    source: filter::Work,
    chain: Option<Box<Chain>>,
    length: Option<u64>,
    admitted: Admitted,
) -> Reader {
    let Admitted {
        thread,
        permit,
        whose,
        ambient,
    } = admitted;
    let two = Reading::new(whose.reports.clone());
    let owing = whose.owing();
    let joins = matches!(source, filter::Work::Read(_)).then(|| Owed::new(length));
    let (ended, end) = async_channel::bounded(1);
    let (out, reader) = ends(joins, two, end);
    let job = move || {
        // The outcome is there before the writer goes, so whoever has read
        // the last block finds it.
        perform(
            ended,
            permit,
            owing,
            Phase::Response,
            out,
            move |out: &mut PipeWriter| {
                let done = source.run(chain, out).and_then(|()| out.flush());
                // An error of its own is nobody else's then.
                out.writing = Writing::default();
                done
            },
        );
    };
    thread.run(Box::new(move || ambient.run(job)));
    Reader::plain(reader)
}

#[cfg(test)]
mod tests;
