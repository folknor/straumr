use super::*;
/// A wait for the peer that has begun, with a read that found nothing.
#[derive(Clone, Copy)]
pub(super) struct ReadWait {
    pub(super) start: straumr_base::time::Reading,
    pub(super) end: Deadline,
    pub(super) limit: crate::UploadLimit,
}
/// What a read that does not wait has come to.
pub(super) enum Arrived {
    /// The next [`read`](Upload::read) finds that, or the failure.
    Something,
    /// The peer has to be waited for, since then if it is late already.
    Nothing(Option<ReadWait>),
}
/// A connection in the middle of a request body.
pub(super) struct Upload {
    pub(super) link: Link<Transport>,
    pub(super) conn: ServerConn,
    pub(super) pump: UploadPump,
    pub(super) state: Arc<UploadState>,
    /// What the last read had no room for.
    pub(super) rest: Vec<u8>,
    pub(super) at: usize,
    pub(super) ended: bool,
    /// The transport failed, or this server lost track, so there is no answer.
    pub(super) broken: Option<Failed>,
}
impl Upload {
    fn fail(&self, failure: crate::ReceiveError) -> BodyError {
        self.state.fail(failure.into())
    }
    /// The connection failed. The body says so too, to whoever still has it.
    fn lost(&mut self, phase: Phase, error: Failed) {
        self.broken = Some(self.state.lose_wire(phase, error));
    }
    /// It cannot be told any more what the parser has seen. The connection ends
    /// over that, unless the application panics first.
    fn astray(&mut self, failed: Failed) {
        self.state.lose_track();
        self.broken = Some(failed);
    }
    /// None if the parser needs more, which [`arrived`](Self::arrived) and
    /// [`wait`](Self::wait) get it.
    fn read(&mut self, out: &mut [u8]) -> Option<Result<usize, BodyError>> {
        if self.ended || out.is_empty() {
            return Some(Ok(0));
        }
        if self.state.closed() || self.broken.is_some() || self.state.failure().is_some() {
            return Some(Err(self.state.gone()));
        }
        if self.at < self.rest.len() {
            let n = out.len().min(self.rest.len() - self.at);
            out[..n].copy_from_slice(&self.rest[self.at..self.at + n]);
            self.at += n;
            return Some(Ok(n));
        }
        loop {
            match self.pump.poll(&mut self.conn, self.link.now()) {
                Err(e) => return Some(Err(self.fail(e))),
                Ok(UploadStep::Data([])) => {}
                Ok(UploadStep::Data(bytes)) => {
                    let n = out.len().min(bytes.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    self.rest.clear();
                    self.rest.extend_from_slice(&bytes[n..]);
                    self.at = 0;
                    return Some(Ok(n));
                }
                Ok(UploadStep::End) => {
                    self.ended = true;
                    return Some(Ok(0));
                }
                Ok(UploadStep::Need(_)) => return None,
            }
        }
    }
    /// Look whether the client is still there. If not, the body says so too,
    /// before anybody else has the connection.
    pub(super) fn look(&mut self) -> Result<Option<Interest>, Failed> {
        if let Some(failed) = self.broken.take() {
            return Err(failed);
        }
        // Whatever else follows, nobody will ask for the rest then.
        let owes = if self.ended || self.state.is_unwanted() {
            Some(0)
        } else {
            self.pump.owes(&self.conn)
        };
        let found = look(&mut self.link, owes);
        found.map_err(|failed| self.state.lose_wire(Phase::Handler, failed))
    }
    /// Get the parser what is there for it. That does not wait, so it may be
    /// on anybody's thread, and it costs the peer none of its time.
    pub(super) fn arrived(&mut self) -> Arrived {
        let start = self.link.now();
        let (end, limit) = match self.pump.need(start, self.conn.continue_due()) {
            Err(e) => {
                drop(self.fail(e));
                return Arrived::Something;
            }
            // There may be no room for it.
            Ok(UploadNeed::Continue(_)) => {
                self.state.fetching(Some(Phase::Continue));
                return Arrived::Nothing(None);
            }
            Ok(UploadNeed::Read(end, limit)) => (end, limit),
        };
        let buf = self.conn.read_buf();
        if !buf.is_empty() {
            let offered = buf.len();
            let write = self.link.write_timeout();
            match self
                .link
                .try_read(buf, Wait(end, Budget::Body(limit)), write)
            {
                Ok(Probe::Interrupted | Probe::Blocked) => {
                    self.state.fetching(Some(Phase::Body));
                    return Arrived::Nothing(Some(ReadWait { start, end, limit }));
                }
                Ok(Probe::Done(n)) => self.received(ReadOrigin::Probed, offered, Ok(n)),
                Err(e) => self.received(ReadOrigin::Probed, offered, Err(e)),
            }
        } else {
            self.full();
        }
        Arrived::Something
    }
    /// Get the parser more input, blocking. The next [`read`](Self::read)
    /// finds that, or the failure. What this takes is counted from here, not
    /// from when it was found necessary, unless the wait has `begun` elsewhere.
    fn wait(&mut self, begun: Option<ReadWait>) {
        self.wait_for_peer(begun);
        self.state.fetching(None);
    }
    fn wait_for_peer(&mut self, begun: Option<ReadWait>) {
        while !self.state.closed() {
            if let Some(begun) = begun {
                return self.receive(begun);
            }
            let start = self.link.now();
            match self.pump.need(start, self.conn.continue_due()) {
                Err(e) => drop(self.fail(e)),
                Ok(UploadNeed::Continue(d)) => {
                    self.state.fetching(Some(Phase::Continue));
                    let Some(sent) = self.state.interim(&mut self.pump, &mut self.conn) else {
                        return;
                    };
                    let out = match sent {
                        Ok(out) => out,
                        Err(failed) => return self.astray(failed.at(Phase::Continue)),
                    };
                    if let Err(e) = self
                        .link
                        .write(&out, &mut crate::blocking::WriteLimit::Until(d))
                    {
                        self.lost(Phase::Continue, e.into());
                    } else {
                        continue;
                    }
                }
                Ok(UploadNeed::Read(end, limit)) => {
                    self.state.fetching(Some(Phase::Body));
                    self.receive(ReadWait { start, end, limit });
                }
            }
            return;
        }
    }
    fn full(&mut self) {
        let full = Failed::internal(io::Error::other(crate::DriverFault::ParserFull));
        self.astray(full.at(Phase::Body));
    }
    fn receive(&mut self, ReadWait { start, end, limit }: ReadWait) {
        let buf = self.conn.read_buf();
        if buf.is_empty() {
            return self.full();
        }
        let result = self
            .link
            .read_unless(buf, Wait(end, Budget::Body(limit)), &|| self.state.closed());
        // The handler withdrew its demand. The connection can still send a reply.
        if matches!(result, Err(Halt::CalledBack)) {
            return;
        }
        let offered = buf.len();
        self.received(ReadOrigin::Waited(start), offered, result);
    }
    fn received(&mut self, origin: ReadOrigin, offered: usize, result: Transfer<usize>) {
        use crate::exchange::ReadFailure;
        let input = crate::exchange::Input::checked(offered, result);
        let read = UploadPump::feed(&mut self.conn, input);
        let Err(failure) = self.pump.received(origin, read) else {
            return;
        };
        match failure {
            ReadFailure::Fault(failed) => self.astray(failed.at(Phase::Body)),
            ReadFailure::Body(error) => drop(self.fail(error)),
            ReadFailure::Wire(failed) => self.lost(Phase::Body, failed),
        }
    }
}

// unranked: it is held for a read, which asks the application's clock.
// poison: is what tells `Lent::recover` of a read that has panicked.
pub(super) use std::sync::Mutex as TellingMutex;
pub(super) struct Lent {
    pub(super) upload: TellingMutex<Option<Upload>>,
    pub(super) state: Arc<UploadState>,
    /// How many reads for the body have begun of which the application has yet to see what
    /// came of them, and how many of those are done: every [`Fetching`], and what
    /// [`defer`](Self::defer) says.
    pub(super) begun: AtomicUsize,
    pub(super) done: AtomicUsize,
}
type Held<'a> = MutexGuard<'a, Option<Upload>>;
impl Lent {
    pub(super) fn lock(&self) -> Held<'_> {
        let locked = self.upload.lock();
        locked.unwrap_or_else(|poisoned| self.recover(poisoned.into_inner()))
    }
    /// Of a lock whose holder has panicked.
    pub(super) fn recover<'a>(&'a self, mut upload: Held<'a>) -> Held<'a> {
        // Bytes may be gone from the socket that never got to the parser,
        // so nothing that follows them can be trusted.
        self.upload.clear_poison();
        if let Some(upload) = &mut *upload {
            let panicked = io::Error::other(crate::DriverFault::UploadPanic);
            upload.astray(Failed::internal(panicked).at(Phase::Body));
        }
        upload
    }
    /// For whoever reads the body. The connection hears when that is done with
    /// it.
    pub(super) fn borrow(&self) -> Reading<'_> {
        Reading {
            upload: self.lock(),
            _told: Told(&self.state),
        }
    }
    /// The body has something, and its reader gets it only with its next turn, to leave
    /// others theirs. Until then no look may find that the client has left. Say so
    /// before the connection is given back.
    pub(super) fn defer(&self) {
        self.begun.fetch_add(1, Ordering::Release);
        self.done.fetch_add(1, Ordering::Release);
    }
    /// Before the application's turn. Nobody needs to tell the connection of what
    /// happens in there: it has a look right after. What was read for the body by
    /// now is there for the application to find.
    pub(super) fn turn(&self) -> usize {
        self.state.stop_waiting(Waiting::Driver);
        self.done.load(Ordering::Acquire)
    }
    /// What a look has to say if a read for the body comes before it. None if there is none.
    pub(super) fn reads(&self, turn: usize) -> Option<Option<Interest>> {
        // In this order, or one that ends in between would seem never to have
        // been under way.
        let begun = self.begun.load(Ordering::Acquire);
        let done = self.done.load(Ordering::Acquire);
        if done != turn {
            // The application may have the rest of the body by now, or hear why
            // not, and answer. It comes first, whatever became of the client.
            return Some(None);
        }
        (begun != done).then_some(Some(Interest::Called))
    }
    /// Look whether the client is still there, after the application's turn. The
    /// connection is not waited for: whoever has it, or takes it from here on, has
    /// this one come back. That also counts if there was nothing to see, since
    /// others can read the goodbye of TLS, and the socket never tells of it again.
    pub(super) fn look(&self, cx: &Context<'_>, turn: usize) -> Result<Option<Interest>, Failed> {
        self.state.listen(cx);
        if let Some(first) = self.reads(turn) {
            return Ok(first);
        }
        let mut upload = match self.upload.try_lock() {
            Ok(upload) => upload,
            Err(TryLockError::Poisoned(poisoned)) => self.recover(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => return Ok(Some(Interest::Called)),
        };
        // Somebody may have read, or begun to, before the lock was free for this. Whoever
        // does so says it with the lock, so from here on this is the last of it.
        if let Some(first) = self.reads(turn) {
            return Ok(first);
        }
        upload
            .as_mut()
            .map_or(Ok(Some(Interest::Called)), Upload::look)
    }
}
/// Has the connection come back once this is dropped.
struct Told<'a>(&'a UploadState);
impl Drop for Told<'_> {
    fn drop(&mut self) {
        self.0.stir();
    }
}
/// The connection while the body is read. It is given back first.
pub(super) struct Reading<'a> {
    pub(super) upload: Held<'a>,
    _told: Told<'a>,
}
/// A thread that waits for the peer, for a body that is read elsewhere.
pub(super) struct Fetching {
    /// Closed first, for whoever reads the body.
    pub(super) _done: async_channel::Sender<()>,
    pub(super) fetched: Fetched,
}
pub(super) struct Fetched(Arc<Lent>);
impl Fetching {
    pub(super) fn new(lent: &Arc<Lent>) -> (Self, async_channel::Receiver<()>) {
        lent.begun.fetch_add(1, Ordering::Release);
        let (done, waiting) = async_channel::bounded(1);
        let fetching = Self {
            _done: done,
            fetched: Fetched(Arc::clone(lent)),
        };
        (fetching, waiting)
    }
    pub(super) fn run(self, begun: Option<ReadWait>) {
        // The lock is free again before anybody is woken.
        if let Some(upload) = &mut *self.fetched.0.lock() {
            upload.wait(begun);
        }
    }
}
impl Drop for Fetched {
    fn drop(&mut self) {
        self.0.done.fetch_add(1, Ordering::Release);
        self.0.state.stir();
    }
}
/// Takes the connection back when the handler is done or unwinds. A body that
/// outlives its handler then fails, also in the middle of a read.
pub(super) struct Lease(pub(super) Arc<Lent>);
impl Lease {
    /// Whoever waits for the peer notices within a read slice that the state
    /// is closed. Output that has begun is finished first, within its own
    /// time: half a Continue or half a TLS record would end the connection.
    pub(super) fn recall(&self) -> Option<Upload> {
        self.0.state.close();
        self.0.lock().take()
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.recall();
    }
}
/// The body's side of a [`Lent`] connection. Whoever polls it may be the
/// thread of a runtime, or drive something else besides, a timeout for one,
/// so a poll never waits for the peer. It takes what has arrived, which is
/// most of a large upload, and has a thread of the server wait for the rest.
/// The connection's own would not do: a synchronous handler may be holding it
/// until this very body has been read somewhere else. That the body was polled
/// with the waker of the connection says nothing of that. The read may have been
/// given up by then, and the time of the peer runs on.
///
/// That thread takes no place under the app's worker limit, as the
/// connection's takes none. At most one waits for each connection, which
/// admission bounds, and a refusal would break off an upload half way.
pub(super) struct Borrowed {
    pub(super) lent: Arc<Lent>,
    pub(super) threads: Threads,
    /// Closed as soon as a thread that waits for the peer is done. Nobody
    /// else touches the connection until then, the lock would block.
    pub(super) waiting: Option<Pin<Box<async_channel::Receiver<()>>>>,
    /// So many reads in a row may find something before others get a turn.
    pub(super) yield_every: usize,
    /// How many have since the last wait, in any number of polls.
    pub(super) reads: usize,
}
impl Feed for Borrowed {
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        mode: crate::streaming::body::ReadMode,
    ) -> Poll<Result<usize, BodyError>> {
        loop {
            if let Some(waiting) = &mut self.waiting {
                ready!(waiting.as_mut().poll_next(cx));
                self.waiting = None;
            }
            let begun = if let Some(upload) = &mut *self.lent.borrow().upload {
                if let Some(result) = upload.read(buf) {
                    return Poll::Ready(result);
                }
                if mode == crate::streaming::body::ReadMode::Blocking {
                    upload.wait(None);
                    continue;
                }
                match upload.arrived() {
                    // Before the connection is given back, or a look could take what comes.
                    Arrived::Nothing(begun) => Some((begun, Fetching::new(&self.lent))),
                    Arrived::Something => {
                        self.reads += 1;
                        if self.reads < self.yield_every {
                            continue;
                        }
                        self.lent.defer();
                        None
                    }
                }
            } else {
                return Poll::Ready(Err(BodyError::Unavailable));
            };
            self.reads = 0;
            let Some((begun, (fetching, waiting))) = begun else {
                straumr_base::time::repoll(cx.waker());
                return Poll::Pending;
            };
            // The driver reports it, as it does any failure of an upload.
            let thread = self.threads.reserve().map_err(|error| {
                let failure = BodyError::NoThread(error.into());
                self.lent.state.fail(failure)
            })?;
            thread.run(Box::new(move || fetching.run(begun)));
            self.waiting = Some(Box::pin(waiting));
        }
    }
}
