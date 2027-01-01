//! Response delivery, credit and release before publication.
use super::*;
/// The way back to the caller, and the lease that ends with it.
///
/// A caller that sees the end can send again at once, so the lease goes
/// first: every last word is said by a [`Reply`] taken out with
/// `release`. Whatever keeps the connection from being used again must be
/// recorded in its [`Capacity`] before that. A delivery that is dropped
/// runs the same release operation before dropping its reply.
pub(in crate::session) struct Delivery {
    pub(super) lease: Option<Lease>,
    pub(super) reply: Reply,
}
pub(super) struct Reply(pub(super) Arc<Pipe>);
impl Drop for Reply {
    fn drop(&mut self) {
        // Only the pump writes it.
        let finished = self.0.data.lock().done.is_some();
        if !finished {
            let gone = Error::new(crate::Reason::Local(LocalKind::Task));
            self.0.publish(|data| data.done = Some(Err(gone)));
        }
    }
}
/// What the caller has not taken yet: the head, the body, and how it all ended. An end can
/// be there beside a head, which then comes first.
#[derive(Default)]
struct Buffer {
    /// Bytes removed by the reader since the last pump tick.
    released: usize,
    head: Option<Head>,
    bytes: VecDeque<u8>,
    /// Without a head before it, an error here is the answer to the request.
    done: Option<Result<()>>,
    /// The task of the caller, while that waits for the head or for more of the body.
    reader: Option<CallerWaker>,
}
pub(in crate::session) struct Pipe {
    pub(crate) progress: Arc<Progress>,
    /// Partial data never passes for a whole body: only [`Delivery::finish`] says that all
    /// is there, and a pump that panics drops the [`Reply`], which says that it is not. No
    /// code of the caller's runs under this lock, and its waker is some.
    data: PipeLock<Buffer>,
    pub(in crate::session) cancel: AtomicBool,
}
impl Pipe {
    pub(super) fn take_reader(&self) -> Option<CallerWaker> {
        self.data.lock().reader.take()
    }
    pub(super) fn new(connection: ClientConnection, reused: bool) -> Self {
        Self {
            progress: Arc::new(Progress::reserved(connection, reused)),
            data: PipeLock::default(),
            cancel: AtomicBool::default(),
        }
    }
    pub(in crate::session) fn buffered(&self) -> usize {
        self.data.lock().bytes.len()
    }

    pub(in crate::session) fn take_credit(&self) -> usize {
        std::mem::take(&mut self.data.lock().released)
    }

    /// Removing the last byte must also publish credit. Until the pump drains
    /// it and refreshes the idle deadline, the previous deadline cannot win.
    pub(in crate::session) fn idle_eligible(&self) -> bool {
        let data = self.data.lock();
        data.bytes.is_empty() && data.released == 0
    }

    /// The pump has something for the caller.
    fn publish(&self, change: impl FnOnce(&mut Buffer)) {
        let mut data = self.data.lock();
        change(&mut data);
        let reader = data.reader.take();
        drop(data);
        if let Some(reader) = reader {
            wake(reader);
        }
    }
    /// Waits until `look` finds something. It is called under the lock.
    fn poll_for<T>(
        &self,
        cx: &Context<'_>,
        mut look: impl FnMut(&mut Buffer) -> Option<T>,
    ) -> Poll<T> {
        let mut waker = None;
        let (found, left) = loop {
            let mut data = self.data.lock();
            let found = look(&mut data);
            if found.is_some() {
                break (found, [waker, data.reader.take()]);
            }
            let same = |last: &CallerWaker| last.will_wake(cx.waker());
            if data.reader.as_ref().is_some_and(same) {
                break (None, [waker, None]);
            }
            if waker.is_some() {
                break (None, [std::mem::replace(&mut data.reader, waker), None]);
            }
            drop(data);
            waker = Some(CallerWaker::new(cx.waker()));
        };
        left.into_iter().for_each(discard);
        found.map_or(Poll::Pending, Poll::Ready)
    }
    pub(super) fn poll_head(&self, cx: &Context<'_>) -> Poll<Result<Head>> {
        let found = self.poll_for(cx, |data| match (data.head.take(), &data.done) {
            (Some(head), _) => Some(Some(Ok(head))),
            (None, Some(Err(error))) => Some(Some(Err(error.clone()))),
            (None, Some(Ok(()))) => Some(None),
            (None, None) => None,
        });
        // That is reported, so not in there.
        found.map(|found| found.unwrap_or_else(|| Err(Error::invariant())))
    }
}
#[cfg(test)]
impl Pipe {
    pub(in crate::session) fn finished(&self) -> bool {
        self.data.lock().done.is_some()
    }
    /// Somebody has panicked with the data of this one.
    #[cfg(feature = "h2")]
    pub(in crate::session) fn poison(&self) {
        let panics = std::panic::AssertUnwindSafe(|| {
            let _data = self.data.lock();
            panic!("with the lock");
        });
        assert!(std::panic::catch_unwind(panics).is_err());
    }
}
impl crate::body::BodySource for Hold {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let Place { cap, pipe: p, .. } = &*self.0;
        let (read, live) = std::task::ready!(p.poll_for(cx, |b| {
            if b.bytes.is_empty() {
                let end = b.done.clone()?;
                return Some((end.map(|()| 0), false));
            }
            let (front, _) = b.bytes.as_slices();
            let n = front.len().min(out.len());
            out[..n].copy_from_slice(&front[..n]);
            b.bytes.drain(..n);
            b.released += n;
            Some((Ok(n), b.done.is_none()))
        }));
        // The pump only wants to know of an exchange it still has.
        if live {
            cap.wake.wake();
        }
        Poll::Ready(read)
    }
}

impl Delivery {
    fn release(&mut self) {
        drop(self.lease.take());
    }
    /// `head` is one the caller has not been given yet: the response ended
    /// with it. An error without any is the answer.
    pub(in crate::session) fn finish(mut self, head: Option<Head>, result: Result<()>) {
        self.release();
        self.reply.0.publish(|data| {
            if head.is_some() {
                data.head = head;
            }
            data.done = Some(result);
        });
    }
    /// The head of a response that goes on.
    pub(in crate::session) fn head(&self, head: Head) {
        self.reply.0.publish(|data| data.head = Some(head));
    }
    pub(in crate::session) fn data(&self, bytes: &[u8]) {
        let pipe = &self.reply.0;
        pipe.publish(|data| {
            data.bytes.extend(bytes);
        });
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.release();
    }
}
