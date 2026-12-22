//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::{
    body::Reader,
    client::Settings,
    limits::{BODY_BLOCK, PUMP_STEPS_PER_POLL},
};
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll},
};
use straumr_diagnostics::HttpRetirement as Retirement;
use straumr_http_core::h2::frame::StreamId;

mod home;
mod http1;
mod http2;
mod slots;

pub(crate) use home::Home;

use pipe::{Capacity, Expiry, IdleSince, Job, Line, Next};
pub(crate) use pipe::{Entry, Head, Progress, Reservation};
pub(crate) use slots::{Slot, Slots};

mod pipe {
    //! Admission to a connection, and a single-producer, single-reader
    //! response pipe.
    use super::*;
    use crate::error::Evidence;
    use async_channel::Sender;
    use futures_util::task::AtomicWaker;
    use std::{
        collections::VecDeque,
        sync::{Mutex, PoisonError, atomic::AtomicUsize},
    };

    #[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
    enum ConnState {
        #[default]
        Open,
        // The initial reservation is the only job that may be admitted.
        SingleUse(Retirement),
        Draining(Retirement),
        Closed(Retirement),
    }

    /// One lock over everything that a reservation, an admission, an abandoned
    /// exchange, a retirement and an expiry decide from, so that each of them
    /// is a single step to the others.
    #[derive(Default)]
    struct Shared {
        state: ConnState,
        /// Requests the pump has not taken yet. They own this capacity through
        /// their places. [`Line`] belongs to the pump alone and empties the
        /// queue for good when that goes away, which breaks the cycle.
        queue: VecDeque<Job>,
        /// What an admitted exchange does to the connection when its caller
        /// gives it up, if it cannot be ended on its own.
        abandoned: Option<Retirement>,
        /// Such an exchange still waits for the pump to end it.
        reap: bool,
        /// Places that are not free: what admission counts, which also bounds
        /// the bodies callers hold on to.
        used: usize,
        max: usize,
        /// Places that need the wire. A complete body still waiting for its
        /// reader does not.
        leases: usize,
        /// Reservations ever made, wrapping. An idle period is known by the
        /// count it began at, so one that ended and began again between two
        /// looks is not taken for the first.
        made: u64,
    }
    impl Shared {
        /// Returns what stage the place was at.
        fn settle(&mut self, place: &Place, to: Stage) -> Stage {
            let mut stage = place.stage.lock().unwrap_or_else(PoisonError::into_inner);
            let from = std::mem::replace(&mut *stage, to);
            self.used -= usize::from(from != Stage::Free && to == Stage::Free);
            self.leases -= usize::from(from.on_wire() && !to.on_wire());
            from
        }
        /// Settled here and not when the pump gets to answer it, so that a
        /// caller giving up in between cannot cost the connection.
        fn refuse(&mut self, job: &Job) {
            job.place().pipe.progress.finish(Dispatch::NotSent);
            self.settle(job.place(), Stage::Free);
        }
        /// The pump has nothing left to wait for and only has to run to its
        /// end. This is for good: no place can be reserved any more.
        fn leaving(&self) -> bool {
            match self.state {
                ConnState::Open => false,
                ConnState::SingleUse(_) | ConnState::Draining(_) => self.leases == 0,
                ConnState::Closed(_) => true,
            }
        }
        fn idle(&self) -> bool {
            self.state == ConnState::Open && self.used == 0
        }
    }

    /// When the pump saw the wire fall idle, and at which reservation count.
    pub(super) struct IdleSince {
        at: Instant,
        made: u64,
    }

    /// The answer to whether an idle connection's time is up.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Expiry {
        /// Somebody holds the wire, or is about to use it.
        Leased,
        At(Deadline),
        /// The connection now drains: no reservation can be made any more.
        Expired,
    }

    #[derive(Default)]
    pub(super) struct Capacity {
        shared: Mutex<Shared>,
        pub(super) wake: AtomicWaker,
    }
    impl Capacity {
        fn lock(&self) -> std::sync::MutexGuard<'_, Shared> {
            self.shared.lock().unwrap_or_else(PoisonError::into_inner)
        }
        pub(super) fn set_max(&self, max: usize) {
            self.lock().max = max;
        }
        /// Takes the next request out of the queue. `room`: another head may be
        /// encoded. A request that can never go out does not wait for that.
        ///
        /// Whoever gives up a request before this admits it can be sure that
        /// nothing of it is sent, and the connection does not suffer.
        pub(super) fn next(&self, now: Instant, room: bool) -> Next {
            let mut shared = self.lock();
            if shared.reap {
                return Next::Reap;
            }
            let Some(first) = shared.queue.front() else {
                return Next::Idle;
            };
            let refusal = if first.end.passed(now) {
                Some(ErrorKind::TotalTimeout)
            } else if !shared.state.admits() {
                Some(ErrorKind::ConnectionClosed)
            } else {
                None
            };
            if refusal.is_none() && !room {
                return Next::Idle;
            }
            let Some(job) = shared.queue.pop_front() else {
                return Next::Idle;
            };
            if let ConnState::SingleUse(reason) = shared.state {
                shared.state = ConnState::Draining(reason);
            }
            if let Some(kind) = refusal {
                shared.refuse(&job);
                return Next::Refused(job, Error::new(kind));
            }
            shared.settle(job.place(), Stage::Admitted);
            Next::Admitted(job)
        }
        /// Whether callers have given up exchanges since this was last asked.
        /// Look for them after this, and [`Pipe::cancel`] shows every one.
        pub(super) fn take_reap(&self) -> bool {
            std::mem::take(&mut self.lock().reap)
        }
        /// Gives the request back if it can no longer go out.
        fn push(&self, job: Job) -> Option<Job> {
            let mut shared = self.lock();
            if !shared.state.admits() {
                shared.refuse(&job);
                return Some(job);
            }
            shared.queue.push_back(job);
            drop(shared);
            self.wake.wake();
            None
        }
        pub(super) fn leaving(&self) -> bool {
            self.lock().leaving()
        }
        pub(super) fn drain(&self, reason: Retirement) {
            self.lock().state.drain(reason);
        }
        /// Whether the pump is done once no exchange is active. Unlike for
        /// `leaving`, requests may be queued: they are refused.
        pub(super) fn drained(&self) -> bool {
            let shared = self.lock();
            match shared.state {
                ConnState::Open => false,
                ConnState::SingleUse(_) => shared.leases == 0,
                ConnState::Draining(_) | ConnState::Closed(_) => true,
            }
        }
        /// Retire the connection if nobody has leased it for `timeout`. The
        /// time runs from when the pump first saw it idle, which the wake of
        /// the last lease asks it to do at once.
        pub(super) fn expire(
            &self,
            since: &mut Option<IdleSince>,
            now: Instant,
            timeout: Duration,
        ) -> Expiry {
            let mut shared = self.lock();
            if shared.leases != 0 {
                *since = None;
                return Expiry::Leased;
            }
            let made = shared.made;
            let idle = match since.take() {
                Some(idle) if idle.made == made => idle,
                _ => IdleSince { at: now, made },
            };
            let end = Deadline::after(idle.at, timeout);
            *since = Some(idle);
            if !end.passed(now) {
                return Expiry::At(end);
            }
            shared.state.drain(Retirement::IdleTimeout);
            Expiry::Expired
        }
        /// The reason, the first time only, and the requests that are left.
        pub(super) fn close(&self, fallback: Retirement) -> (Option<Retirement>, VecDeque<Job>) {
            let mut shared = self.lock();
            let reason = match shared.state {
                ConnState::Open => fallback,
                ConnState::SingleUse(reason) | ConnState::Draining(reason) => reason,
                ConnState::Closed(_) => return (None, VecDeque::new()),
            };
            shared.state = ConnState::Closed(reason);
            let left = std::mem::take(&mut shared.queue);
            for job in &left {
                shared.refuse(job);
            }
            (Some(reason), left)
        }
    }
    impl ConnState {
        /// Whether a request that has a reservation may still go out.
        fn admits(self) -> bool {
            matches!(self, Self::Open | Self::SingleUse(_))
        }
        fn drain(&mut self, reason: Retirement) {
            match *self {
                Self::Open => *self = Self::Draining(reason),
                Self::SingleUse(first) => *self = Self::Draining(first),
                Self::Draining(_) | Self::Closed(_) => {}
            }
        }
    }
    /// How far an exchange has come, as far as its connection is concerned.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(super) enum Stage {
        /// Reserved, or queued. Nothing of it has been encoded.
        Waiting,
        Admitted,
        /// Done with the wire. The caller still holds the response.
        Read,
        Free,
    }
    impl Stage {
        fn on_wire(self) -> bool {
            matches!(self, Self::Waiting | Self::Admitted)
        }
    }
    /// One exchange's place in the capacity of its connection. The caller has
    /// it through a [`Hold`] and the pump through a [`Lease`].
    pub(super) struct Place {
        cap: Arc<Capacity>,
        pipe: Arc<Pipe>,
        /// Changed only by [`Shared::settle`], under the capacity's lock.
        stage: Mutex<Stage>,
    }
    #[cfg(test)]
    impl Place {
        pub(super) fn stage(&self) -> Stage {
            *self.stage.lock().unwrap()
        }
    }
    /// The pump's side of a place: the claim on the wire.
    struct Lease(Arc<Place>);
    impl Drop for Lease {
        fn drop(&mut self) {
            let cap = &self.0.cap;
            let last = {
                let mut shared = cap.lock();
                let on_wire = self.0.stage.lock().is_ok_and(|stage| stage.on_wire());
                on_wire && {
                    shared.settle(&self.0, Stage::Read);
                    shared.leases == 0
                }
            };
            if last {
                cap.wake.wake();
            }
        }
    }
    /// The caller's side of a place, from the reservation until the response
    /// has been read. Dropping it gives up the exchange, and that takes effect
    /// here and not when the pump gets to it: a caller that goes on to send
    /// again finds the place free, or the connection out of its way.
    struct Hold(Arc<Place>);
    impl Drop for Hold {
        fn drop(&mut self) {
            let Place { cap, pipe, .. } = &*self.0;
            let mut withdrawn = None;
            {
                let mut shared = cap.lock();
                match shared.settle(&self.0, Stage::Free) {
                    Stage::Waiting => {
                        pipe.progress.finish(Dispatch::NotSent);
                        let mut jobs = shared.queue.iter();
                        let at = jobs.position(|job| Arc::ptr_eq(job.place(), &self.0));
                        withdrawn = at.and_then(|at| shared.queue.remove(at));
                    }
                    Stage::Admitted => {
                        // Whoever gets the place next must not reach the peer
                        // before the pump has ended this exchange.
                        pipe.cancel.store(true, SeqCst);
                        if let Some(reason) = shared.abandoned {
                            shared.state.drain(reason);
                        }
                        shared.reap = true;
                    }
                    Stage::Read | Stage::Free => return,
                }
            }
            cap.wake.wake();
            // Last: a reader of the caller's can take its time to drop, or
            // panic.
            drop(withdrawn);
        }
    }

    /// The pool's side of a connection. Dropping it retires the connection,
    /// which ends once the exchanges under way are over.
    pub(crate) struct Entry {
        cap: Arc<Capacity>,
    }
    impl Entry {
        pub(super) fn open(
            limit: usize,
            single: Option<Retirement>,
            abandoned: Option<Retirement>,
        ) -> (Self, Reservation, Line) {
            let cap = Arc::new(Capacity::default());
            cap.set_max(limit);
            cap.lock().abandoned = abandoned;
            let entry = Entry { cap };
            let line = Line {
                cap: entry.capacity(),
            };
            // The request it was opened for, whatever the limit.
            let reservation = entry.place(&mut entry.cap.lock());
            if let Some(reason) = single {
                entry.cap.lock().state = ConnState::SingleUse(reason);
            }
            (entry, reservation, line)
        }
        pub(super) fn capacity(&self) -> Arc<Capacity> {
            Arc::clone(&self.cap)
        }

        /// The connection takes no more requests and has none under way.
        pub fn leaving(&self) -> bool {
            self.cap.leaving()
        }
        pub fn idle(&self) -> bool {
            self.cap.lock().idle()
        }
        #[cfg(test)]
        pub fn counts(&self) -> (usize, usize) {
            let shared = self.cap.lock();
            (shared.used, shared.leases)
        }
        /// Neither idle nor leaving.
        pub fn busy(&self) -> bool {
            let shared = self.cap.lock();
            !shared.idle() && !shared.leaving()
        }
        pub fn reserve(&self) -> Option<Reservation> {
            let mut shared = self.cap.lock();
            if shared.state != ConnState::Open || shared.used >= shared.max {
                return None;
            }
            Some(self.place(&mut shared))
        }
        fn place(&self, shared: &mut Shared) -> Reservation {
            shared.used += 1;
            shared.leases += 1;
            shared.made = shared.made.wrapping_add(1);
            Reservation(Hold(Arc::new(Place {
                cap: self.capacity(),
                pipe: Arc::default(),
                stage: Mutex::new(Stage::Waiting),
            })))
        }
    }
    impl Drop for Entry {
        fn drop(&mut self) {
            self.cap.drain(Retirement::PoolDropped);
            self.cap.wake.wake();
        }
    }

    /// The pump's end of the job queue.
    pub(super) struct Line {
        cap: Arc<Capacity>,
    }
    impl Line {
        /// Admit no more, then answer what is still queued.
        pub(super) fn close(&mut self, fallback: Retirement) {
            let (reason, left) = self.cap.close(fallback);
            if let Some(reason) = reason {
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpConnectionRetired {
                    reason
                });
            }
            // The requests own readers of the caller's, whose drop can panic.
            // Nobody may be left without an answer then.
            let requests: Vec<Request> = left
                .into_iter()
                .map(|job| job.reject(Error::new(ErrorKind::ConnectionClosed)))
                .collect();
            drop(requests);
        }
    }
    impl Drop for Line {
        fn drop(&mut self) {
            // The task can disappear during runtime shutdown or an unwinding reader.
            self.close(Retirement::Failure);
        }
    }

    pub(crate) struct Reservation(Hold);
    pub(crate) struct Head {
        pub status: straumr_http_core::Status,
        pub headers: HeaderMap,
        pub request_headers: HeaderMap,
        pub protocol: Protocol,
    }
    impl Reservation {
        #[cfg(test)]
        pub(super) fn place(&self) -> Arc<Place> {
            Arc::clone(&self.0.0)
        }
        /// What tells the caller how far the request came if it fails.
        pub fn progress(&self) -> Arc<Progress> {
            Arc::clone(&self.0.0.pipe.progress)
        }
        #[cfg(test)]
        pub(super) fn pipe(&self) -> Arc<Pipe> {
            Arc::clone(&self.0.0.pipe)
        }
        pub async fn start(
            self,
            req: Request,
            host: OriginHost,
            end: Deadline,
        ) -> Result<(Head, Reader)> {
            let Self(hold) = self;
            let (tx, rx) = async_channel::bounded(1);
            let place = Arc::clone(&hold.0);
            let job = Job {
                delivery: Delivery {
                    reply: Reply {
                        tx,
                        pipe: Arc::clone(&place.pipe),
                    },
                    lease: Lease(place),
                },
                req,
                host,
                end,
            };
            if hold.0.cap.push(job).is_some() {
                return Err(Error::new(ErrorKind::ConnectionClosed));
            }
            let head = rx
                .recv()
                .await
                .map_err(|_| Error::new(ErrorKind::Transport))??;
            Ok((head, Box::new(hold)))
        }
    }
    /// What the pump can do about the queue.
    pub(super) enum Next {
        Idle,
        /// Exchanges have been given up. End them first: the next request may
        /// have the place of one, and a peer that counts streams must see the
        /// old one end before the new one begins. The request stays queued,
        /// since dropping what an exchange owns can panic.
        Reap,
        Refused(Job, Error),
        Admitted(Job),
    }
    /// The caller is answered before the request, with any reader in it, drops.
    pub(super) struct Job {
        pub(super) delivery: Delivery,
        pub(super) req: Request,
        pub(super) host: OriginHost,
        pub(super) end: Deadline,
    }
    impl Job {
        fn place(&self) -> &Arc<Place> {
            &self.delivery.lease.0
        }
        pub(super) fn pipe(&self) -> &Arc<Pipe> {
            &self.delivery.reply.pipe
        }
        pub(super) fn reject(self, error: Error) -> Request {
            self.pipe().progress.finish(Dispatch::NotSent);
            let reply = self.delivery.release();
            drop(reply.tx.try_send(Err(error)));
            self.req
        }
    }

    /// The way back to the caller, and the lease that ends with it.
    ///
    /// A caller that sees the end can send again at once, so the lease goes
    /// first: every last word is said by a [`Reply`] taken out with
    /// `release`. Whatever keeps the connection from being used again must be
    /// recorded in its [`Capacity`] before that. A delivery that is dropped
    /// keeps the same order by the order of its fields.
    pub(super) struct Delivery {
        lease: Lease,
        reply: Reply,
    }
    struct Reply {
        tx: Sender<Result<Head>>,
        pipe: Arc<Pipe>,
    }
    impl Drop for Reply {
        fn drop(&mut self) {
            // Nobody finished this exchange, or it was rejected, in which case
            // the caller has its answer and never gets a body to read.
            let Ok(mut data) = self.pipe.data.lock() else {
                self.pipe.reader.wake();
                return;
            };
            if data.done.is_none() {
                data.done = Some(Err(Error::new(ErrorKind::Transport)));
                drop(data);
                self.pipe.reader.wake();
            }
        }
    }
    #[derive(Default)]
    struct Buffer {
        bytes: VecDeque<u8>,
        done: Option<Result<()>>,
    }
    /// What is known of one exchange. The pump writes it down before it tells
    /// the caller of a failure, or lets code of others run that can fail. So the
    /// caller finds it here also if it gave up first, and no error has to be
    /// believed about what it says of a request.
    #[derive(Default)]
    pub(crate) struct Progress {
        pub(crate) upload_complete: AtomicBool,
        /// One lock: facts from two moments could together say something that
        /// never was so.
        record: Mutex<Record>,
    }
    #[derive(Clone, Copy, Default)]
    struct Record {
        /// Set as soon as it is certain. That nothing was sent is recorded
        /// wherever a request is refused or withdrawn from the queue.
        dispatch: Option<Dispatch>,
        begun: Option<Begun>,
        /// A response head came, an interim one included.
        answered: bool,
        /// The peer gave its word that it did nothing with the request.
        refused: bool,
    }
    #[derive(Clone, Copy)]
    struct Begun {
        stream: Option<StreamId>,
        reused: bool,
    }
    impl Record {
        /// Without a certain answer some of it may have been sent.
        fn dispatch(&self) -> Dispatch {
            self.dispatch.unwrap_or(Dispatch::MaybeSent)
        }
    }
    impl Progress {
        fn lock(&self) -> std::sync::MutexGuard<'_, Record> {
            // Nothing under the lock can panic halfway.
            self.record.lock().unwrap_or_else(PoisonError::into_inner)
        }
        /// The first answer stays.
        pub(crate) fn finish(&self, dispatch: Dispatch) {
            self.lock().dispatch.get_or_insert(dispatch);
        }
        /// The transport took the last byte of the request.
        pub(super) fn complete(&self) {
            self.finish(Dispatch::Sent);
            self.upload_complete.store(true, SeqCst);
        }
        /// Whoever waits for the head can give up before it comes, and still
        /// learns the stream.
        pub(super) fn begun(&self, stream: Option<StreamId>, reused: bool) {
            self.lock().begun = Some(Begun { stream, reused });
        }
        pub(super) fn answered(&self) {
            self.lock().answered = true;
        }
        #[cfg(test)]
        pub(super) fn is_answered(&self) -> bool {
            self.lock().answered
        }
        pub(super) fn refused(&self) {
            self.lock().refused = true;
        }
        pub(crate) fn dispatch(&self) -> Dispatch {
            self.lock().dispatch()
        }
        /// What an error of the call says that failed at the exchange `last`,
        /// or before it had a connection, behind the redirects that `earlier`
        /// ones gave.
        pub(crate) fn evidence(
            last: Option<&Self>,
            earlier: &[Arc<Self>],
        ) -> (Option<StreamId>, Evidence) {
            let record = last.map_or_else(
                || Record {
                    dispatch: Some(Dispatch::NotSent),
                    ..Record::default()
                },
                |progress| *progress.lock(),
            );
            let own = record.dispatch();
            let redirected = !earlier.is_empty();
            // An exchange that was answered was not without effect, whatever
            // was seen of its last bytes.
            let furthest = earlier
                .iter()
                .map(|progress| progress.dispatch().max(Dispatch::MaybeSent))
                .fold(own, Dispatch::max);
            let evidence = Evidence {
                dispatch: furthest,
                unprocessed: !redirected
                    && !record.answered
                    && (record.refused || own == Dispatch::NotSent),
                reused: record.begun.map(|begun| begun.reused),
                redirected,
            };
            (record.begun.and_then(|begun| begun.stream), evidence)
        }
    }

    #[derive(Default)]
    pub(super) struct Pipe {
        pub(crate) progress: Arc<Progress>,
        // Updated under data's lock. The pump only reads this as a snapshot.
        pub(super) buffered: AtomicUsize,
        pub(super) released: AtomicUsize,
        // A poisoned buffer fails the exchange instead of returning partial data.
        data: Mutex<Buffer>,
        pub(super) cancel: AtomicBool,
        reader: AtomicWaker,
    }
    #[cfg(test)]
    impl Pipe {
        pub(super) fn finished(&self) -> bool {
            self.data.lock().unwrap().done.is_some()
        }
    }
    impl AsyncRead for Hold {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if out.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let Place { cap, pipe: p, .. } = &*self.0;
            p.reader.register(cx.waker());
            let mut b = p
                .data
                .lock()
                .map_err(|_| io::Error::other(Error::new(ErrorKind::Transport)))?;
            if b.bytes.is_empty() {
                return match b.done.clone() {
                    Some(r) => Poll::Ready(r.map(|_| 0).map_err(io::Error::other)),
                    None => Poll::Pending,
                };
            }
            let n = io::Read::read(&mut b.bytes, out)?;
            p.released.fetch_add(n, SeqCst);
            p.buffered.store(b.bytes.len(), SeqCst);
            // The pump only wants to know of an exchange it still has.
            let live = b.done.is_none();
            drop(b);
            if live {
                cap.wake.wake();
            }
            Poll::Ready(Ok(n))
        }
    }

    impl Delivery {
        fn release(self) -> Reply {
            drop(self.lease);
            self.reply
        }
        /// `head` is one the caller has not been given yet: the response ended
        /// with it. Without one, `answered` says whether it had a head before.
        pub(super) fn finish(self, head: Option<Head>, answered: bool, result: Result<()>) {
            let reply = self.release();
            let answer = match head {
                Some(head) => Some(Ok(head)),
                None if answered => None,
                None => Some(Err(result
                    .as_ref()
                    .err()
                    .cloned()
                    .unwrap_or_else(|| Error::new(ErrorKind::Protocol)))),
            };
            if let Ok(mut data) = reply.pipe.data.lock() {
                data.done = Some(result);
            }
            if let Some(answer) = answer {
                drop(reply.tx.try_send(answer));
            }
            reply.pipe.reader.wake();
        }
        /// The head of a response that goes on.
        pub(super) fn head(&self, head: Head) {
            drop(self.reply.tx.try_send(Ok(head)));
        }
        pub(super) fn data(&self, bytes: &[u8]) -> Result<()> {
            let pipe = &self.reply.pipe;
            let mut data = pipe
                .data
                .lock()
                .map_err(|_| Error::new(ErrorKind::Transport))?;
            data.bytes.extend(bytes);
            pipe.buffered.store(data.bytes.len(), SeqCst);
            drop(data);
            pipe.reader.wake();
            Ok(())
        }
    }
}

// Byte positions relative to the shared output queue. Bytes preceding
// this request (including HTTP/2 control frames) never count for it.
struct WriteSpan {
    ahead: usize,
    end: Option<usize>,
    started: bool,
}

impl WriteSpan {
    fn advance(&mut self, n: usize) -> bool {
        self.started |= n > self.ahead;
        self.ahead = self.ahead.saturating_sub(n);
        if let Some(end) = &mut self.end {
            *end = end.saturating_sub(n);
            if *end == 0 {
                self.end = None;
                return true;
            }
        }
        false
    }
}

struct Exchange<Upload> {
    span: WriteSpan,
    job: Job,
    upload: Option<(Upload, Reader)>,
    left: Option<u64>,
    // What the shared output queue holds up to the last byte of this body
    // that is in it, or nothing.
    tail: usize,
    success: bool,
    chunk: Vec<u8>,
    pos: usize,
    /// The reader has given its end, and is not asked again.
    read: bool,
    /// The upload is held back until this passes or the peer says to go on.
    waiting: Option<Deadline>,
    head_end: Deadline,
    idle_end: Deadline,
    answered: bool,
    stopped: bool,
    /// The upload was going on when the connection stopped taking bytes.
    cut: bool,
}
impl<Upload: Copy> Exchange<Upload> {
    fn new(
        mut job: Job,
        upload: Option<Upload>,
        now: Instant,
        cfg: &Config,
        span: WriteSpan,
    ) -> Self {
        // With no upload the body is already complete, even while the head
        // waits to be written. Otherwise only the write that reaches the
        // end of this request can mark it complete alongside Dispatch::Sent.
        // The shared queue can empty between chunks or after a refusal.
        job.pipe()
            .progress
            .upload_complete
            .store(upload.is_none(), SeqCst);
        let left = job.req.body.length;
        let upload = upload.map(|id| {
            (
                id,
                std::mem::replace(&mut job.req.body, Body::empty()).open(),
            )
        });
        let waiting = (upload.is_some() && job.req.expect_continue)
            .then(|| Deadline::after(now, cfg.continue_timeout));
        let head_end = Deadline::after(now, job.req.head_timeout.unwrap_or(cfg.head_timeout));
        Self {
            job,
            span,
            left,
            tail: 0,
            success: false,
            upload,
            chunk: Vec::new(),
            pos: 0,
            read: false,
            waiting,
            head_end,
            idle_end: Deadline::after(now, cfg.idle_timeout),
            answered: false,
            stopped: false,
            cut: false,
        }
    }

    /// Some of the upload has not gone out: it is not all read, or its last
    /// bytes still wait in the output queue.
    fn uploading(&self) -> bool {
        self.upload.is_some() || self.tail > 0
    }

    // A blocked window is Pending, and so is a request that is about to fail:
    // it does not get any further then, or even complete. Past the head
    // timeout its answer can still lie ready, and past that of a ping the sign
    // of life. The reader is the caller's and can take a while, so what it
    // gives is held to the same.
    fn poll_upload<E: Engine<Upload = Upload>>(
        &mut self,
        cx: &mut Context<'_>,
        wire: &mut E,
        time: &dyn Fn() -> Instant,
    ) -> Poll<Result<usize>> {
        let Some((upload, reader)) = &mut self.upload else {
            return Poll::Pending;
        };
        if self.waiting.is_some() || wire.output().len() >= BODY_BLOCK {
            return Poll::Pending;
        }
        let end = if self.answered {
            self.job.end
        } else {
            self.job.end.min(self.head_end)
        };
        let too_late = |wire: &E| {
            let now = time();
            end.passed(now) || wire.overdue(now)
        };
        if too_late(wire) {
            return Poll::Pending;
        }
        if self.pos == self.chunk.len() && !self.read {
            self.chunk.resize(BODY_BLOCK, 0);
            self.pos = 0;
            match Pin::new(reader).poll_read(cx, &mut self.chunk) {
                Poll::Ready(Ok(n)) => {
                    self.chunk.truncate(n);
                    self.read = n == 0;
                }
                Poll::Pending => {
                    self.chunk.clear();
                    return Poll::Pending;
                }
                Poll::Ready(Err(_)) => return Poll::Ready(Err(Error::new(ErrorKind::Upload))),
            }
            if too_late(wire) {
                return Poll::Pending;
            }
        }
        // The end goes with the last byte of a known length: a reader gives
        // that byte only once it has seen its own end. A response to a request
        // that is complete on the wire must not find its upload still open,
        // which would cost the connection.
        let rest = &self.chunk[self.pos..];
        let len = rest.len();
        let last = len == 0 || self.left == Some(len as u64);
        let n = wire.send(*upload, rest, last)?;
        if n == 0 && len != 0 {
            return Poll::Pending;
        }
        self.pos += n;
        if let Some(left) = &mut self.left {
            *left -= n as u64;
        }
        self.tail = wire.output().len();
        if last && n == len {
            self.upload = None;
            self.span.end = Some(self.tail);
        }
        Poll::Ready(Ok(n))
    }

    fn written(&mut self, n: usize, idle_end: Deadline) {
        if self.span.advance(n) {
            self.job.pipe().progress.complete();
        }
        // Other streams may have bytes before that last one. Only this upload
        // moves it back, so their traffic cannot hide a stall for long.
        if self.tail > 0 {
            self.idle_end = idle_end;
            self.tail = self.tail.saturating_sub(n);
        }
    }

    fn head(
        &mut self,
        protocol: Protocol,
        status: straumr_http_core::Status,
        headers: HeaderMap,
        head_waits: bool,
    ) -> Result<Head> {
        // At most one head per exchange, so its channel always has room.
        if status.is_informational() || self.answered {
            return Err(Error::new(ErrorKind::Protocol));
        }
        self.answered = true;
        self.success = status.class() == straumr_http_core::StatusClass::Success;
        // A request that is answered before its head is out stays unsent, body
        // and all.
        if head_waits || self.uploading() && (self.waiting.is_some() || !self.success) {
            self.upload = None;
            self.stopped = true;
            self.waiting = None;
        }
        Ok(Head {
            status,
            headers,
            protocol,
            request_headers: std::mem::take(&mut self.job.req.headers),
        })
    }
    /// How long the exchange may go on without progress.
    fn patience(&self) -> (Deadline, ErrorKind) {
        let mut t = (Deadline::NEVER, ErrorKind::HeadTimeout);
        if !self.answered {
            t.0 = self.head_end;
        }
        // The reader counts what it took before it shows that nothing is
        // left. What it took since the last tick starts the time again there.
        let pipe = self.job.pipe();
        if (self.answered || self.uploading())
            && self.idle_end < t.0
            && pipe.buffered.load(SeqCst) == 0
            && pipe.released.load(SeqCst) == 0
        {
            t = (self.idle_end, ErrorKind::IdleTimeout);
        }
        t
    }
}

/// What came of [`Session::judge`].
struct Verdict {
    /// The next deadline it looks at.
    next: Deadline,
    /// An exchange was failed, or there is something new to write.
    acted: bool,
}

// An adapter owns protocol state and reports only exchange-level events.
// DATA borrows the engine buffer until the pipe has taken its copy.
enum ExchangeEvent<'a> {
    Interim(straumr_http_core::Status),
    Head {
        status: straumr_http_core::Status,
        headers: HeaderMap,
        end: bool,
    },
    Data {
        bytes: &'a [u8],
        end: bool,
    },
    End,
    Failed {
        error: Error,
        /// The peer gave its word that it did nothing with the request.
        refused: bool,
    },
}

enum Step<'a, K> {
    NeedInput,
    Control,
    Retire(Retirement),
    Exchange(K, ExchangeEvent<'a>),
}

trait Engine: Send + 'static {
    type Key: Copy + Ord + Send;
    type Upload: Copy + Send;
    const PROTOCOL: Protocol;
    /// Why a reset of one exchange retires the connection, if it does.
    const RESET: Option<Retirement>;
    fn limit(&self) -> usize;
    // On an exclusive wire every read or write advances the same exchange.
    // Its unread pipe also bounds how far the pump may read ahead.
    fn exclusive(&self) -> Option<(Self::Key, usize)> {
        None
    }
    fn stream(_key: Self::Key) -> Option<StreamId> {
        None
    }
    fn begin(
        &mut self,
        request: &Request,
        authority: straumr_http_core::Authority<'_>,
    ) -> Result<(Self::Key, Option<Self::Upload>)>;
    // `last`: the upload ends with these bytes, once all of them are taken.
    fn send(&mut self, upload: Self::Upload, bytes: &[u8], last: bool) -> Result<usize>;
    fn reset(&mut self, key: Self::Key);
    /// Whether `begin` can ever succeed again.
    fn can_begin(&self) -> bool {
        true
    }
    /// Some of the head of the one request on the wire has not gone out, and can
    /// still be taken back.
    fn head_waits(&self) -> bool {
        false
    }
    fn stop_upload(&mut self) {}
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Instant) -> Result<usize>;
    /// `seen` hears of every response head, before anything is done with it that
    /// can fail or take its time.
    fn poll<'a>(
        &'a mut self,
        idle: bool,
        seen: &mut dyn FnMut(Self::Key),
    ) -> Result<Step<'a, Self::Key>>;
    // `excess`: the last read holds bytes `feed` has not taken yet.
    fn response_end(&mut self, _excess: bool) -> Result<Option<Retirement>> {
        Ok(None)
    }
    /// As [`Session::judge`].
    fn tick(&mut self, _asked: Instant, _now: Instant) -> Result<Deadline> {
        Ok(Deadline::NEVER)
    }
    /// The peer owes a sign of life, and is about to be given up without it.
    fn overdue(&self, _now: Instant) -> bool {
        false
    }
    fn output(&self) -> &[u8];
    fn before_write(&mut self) -> Result<()> {
        Ok(())
    }
    fn consume(&mut self, n: usize, now: Instant);
}

pub(crate) fn request_path(url: &Url) -> &str {
    &url[url::Position::BeforePath..url::Position::AfterQuery]
}

fn header_error(error: straumr_http_core::HeaderMapError) -> Error {
    use straumr_http_core::HeaderMapError;
    match error {
        HeaderMapError::Name(e) => Error::with_source(ErrorKind::Protocol, e),
        HeaderMapError::Value(e) => Error::with_source(ErrorKind::Protocol, e),
        HeaderMapError::Capacity => Error::new(ErrorKind::Limit),
    }
}

struct Session<E: Engine> {
    wire: Box<E>,
    active: BTreeMap<E::Key, Exchange<E::Upload>>,
    cfg: Arc<Settings>,
    cap: Arc<Capacity>,
    idle_since: Option<IdleSince>,
    turn: Option<E::Key>,
    /// A request has begun here before.
    served: bool,
    /// Requests whose exchange is over while their last bytes still wait in the
    /// output queue.
    departed: Vec<(WriteSpan, Arc<Progress>)>,
    /// Why the connection takes no more bytes. An answer can have arrived
    /// before that: a server may refuse an upload and close. So what lies ready
    /// is still read, and nothing is written any more.
    dead: Option<Error>,
}

impl<E: Engine> Session<E> {
    fn new(wire: E, cfg: Arc<Settings>, cap: Arc<Capacity>) -> Self {
        Self {
            wire: Box::new(wire),
            active: BTreeMap::new(),
            cfg,
            cap,
            idle_since: None,
            turn: None,
            served: false,
            departed: Vec::new(),
            dead: None,
        }
    }
    fn update_capacity(&self) {
        self.cap.set_max(self.wire.limit());
    }
    /// Take one request from the queue. Returns whether anything was done.
    fn take(&mut self, now: Instant) -> bool {
        // A request that waits here can still be sent elsewhere.
        let room = self.wire.output().len() < BODY_BLOCK && !self.wire.overdue(now);
        match self.cap.next(now, room) {
            Next::Idle => return false,
            // `tick` does it, before the queue is looked at again.
            Next::Reap => {}
            Next::Refused(job, error) => drop(job.reject(error)),
            Next::Admitted(job) => self.admit(job, now),
        }
        true
    }
    fn admit(&mut self, job: Job, now: Instant) {
        let ahead = self.wire.output().len();
        let begun = self.wire.begin(&job.req, job.host.authority());
        // Also after a success, which can be the last one.
        if !self.wire.can_begin() {
            self.cap.drain(Retirement::StreamsExhausted);
        }
        let (key, upload) = match begun {
            Ok(k) => k,
            Err(e) => {
                self.update_capacity();
                drop(job.reject(e));
                return;
            }
        };
        let reused = std::mem::replace(&mut self.served, true);
        job.pipe().progress.begun(E::stream(key), reused);
        let span = WriteSpan {
            ahead,
            end: upload.is_none().then(|| self.wire.output().len()),
            started: false,
        };
        self.active
            .insert(key, Exchange::new(job, upload, now, &self.cfg, span));
    }
    /// The response is over, with its head if that is all there was.
    fn complete(&mut self, key: E::Key, head: Option<Head>, excess: bool) -> Result<()> {
        match self.wire.response_end(excess) {
            Ok(reason) => {
                if let Some(reason) = reason {
                    self.cap.drain(reason);
                }
                self.end(key, head, Ok(()));
                Ok(())
            }
            Err(e) => {
                self.cap.drain(Retirement::Failure);
                self.end(key, head, Err(e.clone()));
                Err(e)
            }
        }
    }
    /// Retires the connection if it cannot be used again, before the caller
    /// learns of the end.
    fn end(&mut self, key: E::Key, head: Option<Head>, result: Result<()>) {
        if let Some(x) = self.active.remove(&key) {
            let result = if result.is_ok()
                && x.success
                && !x.job.pipe().progress.upload_complete.load(SeqCst)
            {
                Err(match &self.dead {
                    Some(dead) if x.cut => Error::with_source(ErrorKind::Upload, dead.clone()),
                    _ => Error::new(ErrorKind::Upload),
                })
            } else {
                result
            };
            if result.is_err() || x.stopped || x.upload.is_some() {
                self.wire.reset(key);
                if let Some(reason) = E::RESET {
                    self.cap.drain(reason);
                }
            }
            self.update_capacity();
            // A local HTTP/2 reset appends to the queue. Its HEADERS can
            // still go out, even when no byte of this stream has gone yet.
            if !x.span.started && self.wire.output().is_empty() {
                x.job.pipe().progress.finish(Dispatch::NotSent);
            }
            // The next exchange shares the queue, so these bytes still go out.
            let shared = self.wire.exclusive().is_none();
            if shared && x.span.end.is_some() && !self.wire.output().is_empty() {
                let progress = Arc::clone(&x.job.pipe().progress);
                self.departed.push((x.span, progress));
            }
            x.job.delivery.finish(head, x.answered, result);
        }
    }
    fn received(&mut self, mut bytes: &[u8], now: Instant) -> Result<()> {
        self.io_progress(now);
        loop {
            let n = self.wire.feed(bytes, self.active.is_empty(), now)?;
            self.drain(now, n < bytes.len())?;
            if n == bytes.len() {
                return Ok(());
            }
            if n == 0 {
                return Err(Error::new(ErrorKind::Protocol));
            }
            bytes = &bytes[n..];
        }
    }

    fn drain(&mut self, now: Instant, excess: bool) -> Result<()> {
        loop {
            let active = &self.active;
            let mut seen = |key: E::Key| {
                if let Some(x) = active.get(&key) {
                    x.job.pipe().progress.answered();
                }
            };
            let (key, event) = match self.wire.poll(active.is_empty(), &mut seen)? {
                Step::NeedInput => break,
                Step::Retire(reason) => {
                    self.cap.drain(reason);
                    continue;
                }
                Step::Control => {
                    self.update_capacity();
                    continue;
                }
                Step::Exchange(key, event) => (key, event),
            };
            let Some(x) = self.active.get_mut(&key) else {
                continue;
            };
            x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            let head = match event {
                ExchangeEvent::Interim(status) => {
                    if status == 100 {
                        x.waiting = None;
                    }
                    continue;
                }
                ExchangeEvent::Head {
                    status,
                    headers,
                    end,
                } => {
                    let waits = self.wire.head_waits();
                    let head = x.head(E::PROTOCOL, status, headers, waits)?;
                    if x.stopped {
                        self.wire.stop_upload();
                    }
                    if !end {
                        x.job.delivery.head(head);
                        continue;
                    }
                    // A caller may drop such a response on its head alone and
                    // send again, so this head is also an end.
                    Some(head)
                }
                ExchangeEvent::Data { bytes, end } => {
                    x.job.delivery.data(bytes)?;
                    if !end {
                        continue;
                    }
                    None
                }
                ExchangeEvent::End => None,
                ExchangeEvent::Failed { error, refused } => {
                    if refused {
                        x.job.pipe().progress.refused();
                    }
                    self.end(key, None, Err(error));
                    continue;
                }
            };
            self.complete(key, head, excess)?;
        }
        self.update_capacity();
        Ok(())
    }
    /// What comes before any I/O, with the limits that hold whatever the peer
    /// does. None once the session is done; otherwise the next deadline. When
    /// that and the one of [`Self::judge`] are never, nothing wakes the pump
    /// but its wakers: every input read in either that changes from outside
    /// (cancel, release, capacity, jobs) wakes it, and every time-driven one
    /// is a deadline.
    fn tick(&mut self, now: Instant) -> Result<Option<Deadline>> {
        let mut next = Deadline::NEVER;
        let mut failed = Vec::new();
        if self.cap.take_reap() {
            let given_up = |(&key, x): (&E::Key, &Exchange<E::Upload>)| {
                x.job.pipe().cancel.load(SeqCst).then_some(key)
            };
            let given_up: Vec<E::Key> = self.active.iter().filter_map(given_up).collect();
            for key in given_up {
                self.end(key, None, Err(Error::new(ErrorKind::Transport)));
            }
        }
        for (&key, x) in &mut self.active {
            let pipe = x.job.pipe();
            let n = pipe.released.swap(0, SeqCst);
            if n > 0 {
                self.wire.release(key, n);
                x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            }
            if x.job.end.passed(now) {
                failed.push(key);
                continue;
            }
            next = next.min(x.job.end);
            if let Some(wait) = x.waiting {
                if wait.passed(now) {
                    x.waiting = None;
                } else {
                    next = next.min(wait);
                }
            }
        }
        for key in failed {
            self.end(key, None, Err(Error::new(ErrorKind::TotalTimeout)));
        }
        if self.active.is_empty() {
            if self.cap.drained() {
                return Ok(None);
            }
            if let Some(pool) = self.cfg.idle_pool {
                match self
                    .cap
                    .expire(&mut self.idle_since, now, pool.timeout.get())
                {
                    // Its job is on the way, or its drop wakes the pump.
                    Expiry::Leased => {}
                    Expiry::At(end) => next = next.min(end),
                    Expiry::Expired => return Ok(None),
                }
            }
        }
        Ok(Some(next))
    }

    /// The limits on a peer that makes no progress: the head timeout, the idle
    /// timeout and the pings. A pump that was held up may find them over while
    /// what the peer did lies in the socket. So this comes after the work that
    /// was ready, and judges as of `asked`, from before the socket was asked.
    /// What begins here begins `now`.
    fn judge(&mut self, asked: Instant, now: Instant) -> Result<Verdict> {
        let queued = self.wire.output().len();
        // No ping can go out on a dead connection, and none be answered.
        let mut next = match self.dead {
            Some(_) => Deadline::NEVER,
            None => self.wire.tick(asked, now)?,
        };
        let mut failed = Vec::new();
        for (&key, x) in &self.active {
            let (end, kind) = x.patience();
            if end.passed(asked) {
                failed.push((key, kind));
            } else {
                next = next.min(end);
            }
        }
        let acted = !failed.is_empty();
        for (key, kind) in failed {
            self.end(key, None, Err(Error::new(kind)));
        }
        Ok(Verdict {
            next,
            acted: acted || self.wire.output().len() != queued,
        })
    }

    fn uploads(&mut self, cx: &mut Context<'_>, time: &dyn Fn() -> Instant) -> bool {
        let mut changed = false;
        let mut failed = Vec::new();
        // Start after the last writer. A continuously ready first stream
        // must not monopolize the connection window or output budget.
        use std::ops::Bound::{Excluded, Unbounded};
        let start = self.turn;
        let mut visit = |(&key, x): (&E::Key, &mut Exchange<E::Upload>)| {
            if x.job.pipe().cancel.load(SeqCst) {
                changed = true;
                return;
            }
            match x.poll_upload(cx, &mut *self.wire, time) {
                Poll::Ready(Ok(n)) => {
                    changed = true;
                    if n > 0 {
                        self.turn = Some(key);
                        x.idle_end = Deadline::after(time(), self.cfg.idle_timeout);
                    }
                }
                Poll::Ready(Err(e)) => failed.push((key, e)),
                Poll::Pending => {}
            }
        };
        if let Some(turn) = start {
            self.active
                .range_mut((Excluded(turn), Unbounded))
                .for_each(&mut visit);
            self.active.range_mut(..=turn).for_each(visit);
        } else {
            self.active.iter_mut().for_each(visit);
        }
        for (key, error) in failed {
            self.end(key, None, Err(error));
            changed = true;
        }
        changed
    }

    /// The transport took `n` bytes of the output queue.
    fn written(&mut self, n: usize, now: Instant) {
        let idle_end = Deadline::after(now, self.cfg.idle_timeout);
        for x in self.active.values_mut() {
            x.written(n, idle_end);
        }
        self.departed.retain_mut(|(span, progress)| {
            let complete = span.advance(n);
            if complete {
                progress.complete();
            }
            !complete
        });
        self.wire.consume(n, now);
        self.io_progress(now);
    }

    /// The hook of a forward proxy, before the head goes out.
    fn before_write(&mut self) -> Result<()> {
        self.wire.before_write().map_err(|e| {
            let started = self
                .wire
                .exclusive()
                .and_then(|(key, _)| self.active.get(&key))
                .is_some_and(|x| x.span.started);
            if started {
                Error::with_source(ErrorKind::Transport, e)
            } else {
                e
            }
        })
    }

    /// The request that has the wire to itself is answered, out of time or given
    /// up, and no more of it may go out. Several requests share the output queue of
    /// HTTP/2, where what is in it cannot be taken back.
    fn withdrawn(&self, now: Instant) -> bool {
        self.wire.exclusive().is_some_and(|(key, _)| {
            self.active
                .get(&key)
                .is_none_or(|x| x.job.end.passed(now) || x.job.pipe().cancel.load(SeqCst))
        })
    }

    fn die(&mut self, error: io::Error) {
        for x in self.active.values_mut() {
            x.cut = x.uploading() && !x.stopped && x.waiting.is_none();
        }
        self.cap.drain(Retirement::Failure);
        self.dead = Some(Error::with_source(ErrorKind::Transport, error));
    }

    /// The peer sends no more: an idle close, the end of a body that goes on
    /// until then, or something is missing.
    fn ended(&mut self, now: Instant) -> Result<()> {
        let fed = self.received(&[], now);
        if fed.is_ok() {
            self.cap.drain(Retirement::PeerClosed);
        }
        match (fed, self.dead.take()) {
            (Err(e), Some(_)) if e.kind() != ErrorKind::Truncated => Err(e),
            (_, Some(_)) | (Ok(()), None) if self.active.is_empty() => Ok(()),
            (_, Some(dead)) => Err(dead),
            (Ok(()), None) => Err(Error::new(ErrorKind::Truncated)),
            (Err(e), None) => Err(e),
        }
    }

    fn readable(&self) -> bool {
        self.wire.exclusive().is_none_or(|(key, limit)| {
            self.active
                .get(&key)
                .is_none_or(|x| x.job.pipe().buffered.load(SeqCst) < limit)
        })
    }

    fn io_progress(&mut self, now: Instant) {
        if let Some((key, _)) = self.wire.exclusive()
            && let Some(x) = self.active.get_mut(&key)
        {
            x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
        }
    }
}

/// `slot` comes first, to be dropped last: it counts the socket, also of a
/// connection that cannot be used.
pub(super) fn spawn(
    slot: Slot,
    transport: Transport,
    cfg: Arc<Settings>,
    home: &Home,
    clock: Arc<dyn Clock>,
) -> Result<(Entry, Reservation)> {
    let single = if transport.forward.is_some() {
        Some(Retirement::ForwardProxy)
    } else if cfg.idle_pool.is_none() {
        Some(Retirement::ReuseDisabled)
    } else {
        None
    };
    match transport.protocol {
        Protocol::Http1 => {
            let wire = http1::H1Engine::new(&cfg, transport.forward);
            launch(slot, wire, transport.io, cfg, home, clock, single)
        }
        Protocol::Http2 if transport.forward.is_some() => Err(Error::new(ErrorKind::Invalid)),
        Protocol::Http2 => {
            let wire = http2::H2Engine::new(&cfg, clock.now());
            launch(slot, wire, transport.io, cfg, home, clock, single)
        }
    }
}

fn launch<E: Engine>(
    slot: Slot,
    wire: E,
    io: Box<dyn Duplex>,
    cfg: Arc<Settings>,
    home: &Home,
    clock: Arc<dyn Clock>,
    single: Option<Retirement>,
) -> Result<(Entry, Reservation)> {
    let (entry, reservation, line) = Entry::open(wire.limit(), single, E::RESET);
    slot.serve(entry.capacity());
    let session = Session::new(wire, cfg, entry.capacity());
    let work = Pump {
        line,
        session,
        io,
        _slot: slot,
    };
    home.spawn(pump(work, clock))?;
    Ok((entry, reservation))
}

/// Dropped as one when the task goes away: the line closes the connection to
/// new requests before the session gives up the exchanges under way, and the
/// slot goes back once the socket is gone.
struct Pump<E: Engine> {
    line: Line,
    session: Session<E>,
    io: Box<dyn Duplex>,
    _slot: Slot,
}

/// `clock` is that of every request it is given, whose ends it judges.
async fn pump<E: Engine>(mut work: Pump<E>, clock: Arc<dyn Clock>) {
    let Pump {
        line,
        session: s,
        io,
        ..
    } = &mut work;
    let mut alarm = Cutoff::after(Arc::clone(&clock), Duration::MAX).alarm();
    let mut buf = vec![0; BODY_BLOCK];
    let mut flush = false;
    let result: Result<()> = std::future::poll_fn(|cx| {
        s.cap.wake.register(cx.waker());
        // Limit work per wake even when both ends are continuously ready.
        for left in (0..PUMP_STEPS_PER_POLL).rev() {
            // The verdict on the peer is as of here: what it did by now is
            // there for the read. The transport and the caller's readers can
            // each hold this step up, so whatever comes behind one of them
            // reads the time again. Or a request could go out that is too
            // late, or progress count from before it was made.
            let begun = clock.now();
            let mut progress = false;
            let Some(next) = s.tick(begun)? else {
                return Poll::Ready(Ok(()));
            };
            let read = s
                .readable()
                .then(|| Pin::new(&mut *io).poll_read(cx, &mut buf));
            let now = clock.now();
            match read {
                Some(Poll::Ready(Ok(0))) => return Poll::Ready(s.ended(now)),
                Some(Poll::Ready(Ok(n))) => {
                    s.received(&buf[..n], now)?;
                    progress = true;
                }
                Some(Poll::Ready(Err(e))) => {
                    let broken = s.dead.take();
                    return Poll::Ready(Err(
                        broken.unwrap_or_else(|| Error::with_source(ErrorKind::Transport, e))
                    ));
                }
                Some(Poll::Pending) => {
                    if let Some(dead) = s.dead.take() {
                        return Poll::Ready(Err(dead));
                    }
                }
                // The caller has to read first, which wakes the pump.
                None => {}
            }
            // An upload that was refused dropped its reader, which is one of
            // the caller's too.
            progress |= s.take(clock.now());
            if s.dead.is_none() {
                progress |= s.uploads(cx, &|| clock.now());
                if !s.wire.output().is_empty() {
                    s.before_write()?;
                    // The caller's reader and the hook can take their time.
                    if s.withdrawn(clock.now()) {
                        continue;
                    }
                    match Pin::new(&mut *io).poll_write(cx, s.wire.output()) {
                        Poll::Ready(Ok(0)) => {
                            s.die(io::ErrorKind::WriteZero.into());
                            continue;
                        }
                        Poll::Ready(Err(e)) => {
                            // A layered transport can accept plaintext and then
                            // fail flushing the record within this same call.
                            let offered = s.wire.output().len();
                            for x in s.active.values() {
                                if x.span.ahead < offered {
                                    x.job.pipe().progress.finish(Dispatch::MaybeSent);
                                }
                            }
                            s.die(e);
                            continue;
                        }
                        Poll::Ready(Ok(n)) => {
                            s.written(n, clock.now());
                            flush = true;
                            progress = true;
                        }
                        Poll::Pending => {}
                    }
                }
                if flush && s.wire.output().is_empty() {
                    match Pin::new(&mut *io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => {
                            flush = false;
                            // The answer to it can be ready to read.
                            progress = true;
                        }
                        Poll::Ready(Err(e)) => {
                            s.die(e);
                            continue;
                        }
                        Poll::Pending => {}
                    }
                }
            }
            // Not before everything that was ready is done, but once in every
            // poll: others on the connection may always have more.
            if !progress || left == 0 {
                let verdict = s.judge(begun, clock.now())?;
                if progress || verdict.acted {
                    continue;
                }
                // Never arms no timer: the wakers registered above are all
                // that can change anything.
                alarm.set(next.min(verdict.next));
                std::task::ready!(alarm.poll(cx));
            }
        }
        // Whatever was ready last has left no waker behind.
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
    line.close(if result.is_err() {
        Retirement::Failure
    } else {
        Retirement::PoolDropped
    });
    for x in std::mem::take(&mut s.active).into_values() {
        if !x.span.started {
            x.job.pipe().progress.finish(Dispatch::NotSent);
        }
        x.job.delivery.finish(None, x.answered, result.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        pipe::{Pipe, Place, Stage},
        *,
    };
    use crate::error::Evidence;

    #[test]
    fn retirement_blocks_reservations_and_preserves_the_first_reason() {
        for reason in [Retirement::ForwardProxy, Retirement::ReuseDisabled] {
            let (entry, reservation, _line) = Entry::open(3, Some(reason), None);
            let cap = entry.capacity();
            assert!(entry.reserve().is_none());
            // Looking at an empty queue does not use up the one request.
            assert!(matches!(cap.next(Instant::now(), true), Next::Idle));
            assert!(!cap.drained() && !cap.leaving() && entry.busy());
            drop(reservation);
            assert!(cap.drained() && cap.leaving() && !entry.busy());
            assert!(entry.reserve().is_none());
            cap.drain(Retirement::Http1NonPersistent);
            assert_eq!(cap.close(Retirement::Failure).0, Some(reason));
            assert_eq!(cap.close(Retirement::Failure).0, None);
        }
        let (entry, reservation, _line) = Entry::open(2, None, None);
        let cap = entry.capacity();
        assert!(entry.reserve().is_some());
        cap.drain(Retirement::GoAway);
        assert!(entry.reserve().is_none());
        assert!(cap.drained() && !cap.leaving(), "a request is on its way");
        drop(reservation);
        assert!(cap.leaving());
        let reason = cap.close(Retirement::PeerClosed).0;
        assert_eq!(reason, Some(Retirement::GoAway));
    }

    #[derive(Default)]
    struct Woken(AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, SeqCst);
        }
    }

    type Sending = Pin<Box<dyn Future<Output = Result<(Head, Reader)>> + Send>>;

    /// A connection without a socket, with room for one exchange.
    struct Wired<E: Engine> {
        entry: Entry,
        work: Pump<E>,
        now: Instant,
    }
    fn wired<E: Engine>(engine: impl FnOnce(&Settings, Instant) -> E) -> (Wired<E>, Reservation) {
        let now = Instant::now();
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 1;
        let cfg = Settings::new(cfg).unwrap();
        let wire = engine(&cfg, now);
        let (entry, first, line) = Entry::open(wire.limit(), None, E::RESET);
        let session = Session::new(wire, Arc::new(cfg), entry.capacity());
        let slot = Slots::new(1).claim().unwrap();
        slot.serve(entry.capacity());
        let work = Pump {
            line,
            session,
            io: Box::new(futures_lite::io::Cursor::new(Vec::new())),
            _slot: slot,
        };
        (Wired { entry, work, now }, first)
    }
    fn h1(cfg: &Settings, _: Instant) -> http1::H1Engine {
        http1::H1Engine::new(cfg, None)
    }
    fn h2(cfg: &Settings, now: Instant) -> http2::H2Engine {
        http2::H2Engine::new(cfg, now)
    }
    fn poll(sending: &mut Sending) -> Poll<Result<(Head, Reader)>> {
        sending
            .as_mut()
            .poll(&mut Context::from_waker(std::task::Waker::noop()))
    }
    /// The caller's side of one exchange.
    struct Call {
        pipe: Arc<Pipe>,
        sending: Sending,
        place: Arc<Place>,
    }
    impl Call {
        fn answer(&mut self) -> Result<(Head, Reader)> {
            let Poll::Ready(answer) = poll(&mut self.sending) else {
                panic!("no answer")
            };
            self.sending = Box::pin(std::future::pending());
            answer
        }
        fn refusal(&mut self) -> ErrorKind {
            self.answer().err().expect("an error").kind()
        }
    }
    fn body_bomb() -> Body {
        struct Bomb;
        impl AsyncRead for Bomb {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
        }
        impl Drop for Bomb {
            fn drop(&mut self) {
                panic!("a reader that panics when it is dropped");
            }
        }
        Body::stream(Bomb, None)
    }
    fn read(mut reader: Reader) -> (Vec<u8>, io::Result<usize>) {
        use futures_lite::AsyncReadExt;
        let mut out = Vec::new();
        let end = futures_lite::future::block_on(reader.read_to_end(&mut out));
        (out, end)
    }
    fn queued(r: Reservation, end: Deadline, body: Body) -> Call {
        let url = "http://example.test/";
        let request = Request::new(Method::POST, url).unwrap().body(body);
        let host = OriginHost::from_url(Url::parse(url).unwrap()).unwrap();
        let (pipe, place) = (r.pipe(), r.place());
        let mut sending: Sending = Box::pin(r.start(request, host, end));
        assert!(poll(&mut sending).is_pending());
        Call {
            pipe,
            sending,
            place,
        }
    }
    impl<E: Engine> Wired<E> {
        fn queue(&self, r: Reservation, end: Deadline, body: Body) -> Call {
            queued(r, end, body)
        }
        /// One step of the pump, without the reading.
        fn step(&mut self) {
            let s = &mut self.work.session;
            assert!(s.take(self.now));
            let now = self.now;
            s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| now);
            let n = s.wire.output().len();
            for x in s.active.values_mut() {
                x.written(n, Deadline::after(self.now, s.cfg.idle_timeout));
            }
            s.wire.consume(n, self.now);
        }
        fn sent(&mut self, r: Reservation, body: Body) -> Call {
            let call = self.queue(r, Deadline::NEVER, body);
            self.step();
            call
        }
        fn received(&mut self, bytes: &[u8]) -> Result<()> {
            self.work.session.received(bytes, self.now)
        }
        /// Runs `act`, in which the pump ends the exchange, and requires that it had
        /// let go of its place, and told the caller nothing, by the time the
        /// lease went. Returns whether the connection was retired by then.
        fn released_first(&mut self, call: &mut Call, act: impl FnOnce(&mut Self)) -> bool {
            struct Seen {
                told: bool,
                stage: Stage,
                retired: bool,
            }
            struct Witness {
                call: std::sync::Mutex<Call>,
                cap: Arc<Capacity>,
                seen: std::sync::OnceLock<Seen>,
            }
            impl std::task::Wake for Witness {
                fn wake(self: Arc<Self>) {
                    let mut call = self.call.lock().unwrap();
                    let seen = Seen {
                        told: call.pipe.finished() || poll(&mut call.sending).is_ready(),
                        stage: call.place.stage(),
                        retired: self.cap.drained(),
                    };
                    assert!(self.seen.set(seen).is_ok(), "released twice");
                }
            }
            let away = Call {
                pipe: Arc::clone(&call.pipe),
                sending: Box::pin(std::future::pending()),
                place: Arc::clone(&call.place),
            };
            let witness = Arc::new(Witness {
                call: std::sync::Mutex::new(std::mem::replace(call, away)),
                cap: self.entry.capacity(),
                seen: std::sync::OnceLock::new(),
            });
            witness.cap.wake.register(&Arc::clone(&witness).into());
            act(self);
            std::mem::swap(call, &mut witness.call.lock().unwrap());
            let seen = witness.seen.get().expect("the lease is still held");
            assert!(!seen.told, "told before the release");
            assert_eq!(seen.stage, Stage::Read, "only the caller holds the place");
            assert!(call.pipe.finished());
            seen.retired
        }
    }

    #[test]
    fn the_connection_is_free_before_its_reader_sees_the_end() {
        let (mut w, mut reservation) = wired(h1);
        for _ in 0..2 {
            let mut call = w.sent(reservation, Body::empty());
            w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n")
                .unwrap();
            let (_, reader) = call.answer().unwrap();
            assert!(!w.released_first(&mut call, |w| w.received(b"a").unwrap()));
            assert!(w.entry.reserve().is_none(), "the response is still held");
            let (body, end) = read(reader);
            assert_eq!((&body[..], end.unwrap()), (&b"a"[..], 1));
            reservation = w.entry.reserve().unwrap();
        }
    }

    /// The caller may drop such a response unread and send again at once, as
    /// the client itself does when it follows a redirect.
    #[test]
    fn the_connection_is_free_before_a_head_without_content_is_told() {
        fn check<E: Engine>(engine: impl FnOnce(&Settings, Instant) -> E, responses: &[&[u8]]) {
            let (mut w, mut reservation) = wired(engine);
            for response in responses {
                let mut call = w.sent(reservation, Body::empty());
                assert!(!w.released_first(&mut call, |w| w.received(response).unwrap()));
                let (_, reader) = call.answer().unwrap();
                assert!(w.entry.reserve().is_none(), "the response is still held");
                drop(reader);
                reservation = w.entry.reserve().unwrap();
            }
        }
        check(
            h1,
            &[
                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                b"HTTP/1.1 204 No Content\r\n\r\n",
                b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n",
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
            ],
        );
        // SETTINGS, then HEADERS with END_STREAM and `:status: 204`.
        check(
            h2,
            &[
                &[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89],
                &[0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89],
            ],
        );
    }

    /// Even a 204 can leave the peer's half of the stream open. Releasing
    /// it on the status alone would let the reader see EOF before END_STREAM.
    #[test]
    fn an_h2_head_without_content_can_still_leave_the_stream_open() {
        let (mut w, first) = wired(h2);
        let mut call = w.sent(first, Body::empty());
        // SETTINGS, then HEADERS with END_HEADERS and `:status: 204`.
        w.received(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).unwrap();
        w.received(&[0, 0, 1, 1, 4, 0, 0, 0, 1, 0x89]).unwrap();
        let (_, reader) = call.answer().unwrap();
        assert_eq!(call.place.stage(), Stage::Admitted);
        assert!(!call.pipe.finished());
        // Empty DATA with END_STREAM.
        w.received(&[0, 0, 0, 0, 1, 0, 0, 0, 1]).unwrap();
        assert_eq!(call.place.stage(), Stage::Read);
        assert_eq!(read(reader).1.unwrap(), 0);
        assert!(w.entry.reserve().is_some());
    }

    /// The response can arrive before the pump looks at the upload again.
    #[test]
    fn a_body_of_known_length_ends_with_its_last_byte() {
        let long = vec![b'x'; BODY_BLOCK];
        let (mut w, mut reservation) = wired(h1);
        for body in [
            Body::bytes(b"abc"),
            Body::bytes(long),
            Body::stream(futures_lite::io::Cursor::new(b"a"), Some(1)),
        ] {
            let mut call = w.sent(reservation, body);
            assert!(call.pipe.progress.upload_complete.load(SeqCst));
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::Sent);
            assert!(!w.released_first(&mut call, |w| {
                w.received(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
            }));
            let (_, reader) = call.answer().unwrap();
            assert_eq!(read(reader).1.unwrap(), 0);
            reservation = w.entry.reserve().unwrap();
        }
        // Without a length only the reader's end is the end.
        let body = Body::stream(futures_lite::io::Cursor::new(b"a"), None);
        let call = w.sent(reservation, body);
        assert!(!call.pipe.progress.upload_complete.load(SeqCst));
    }

    /// The reader is done before the transport is. Until then the upload can
    /// still be refused, and still be idle for too long.
    #[test]
    fn an_upload_goes_on_until_its_last_byte_is_written() {
        let stuck = || {
            let (mut w, first) = wired(h1);
            let call = w.queue(first, Deadline::NEVER, Body::bytes(vec![b'x'; BODY_BLOCK]));
            let s = &mut w.work.session;
            assert!(s.take(w.now));
            let head = s.wire.output().len();
            s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
                w.now
            });
            let x = s.active.get_mut(&()).unwrap();
            assert!(x.upload.is_none());
            x.written(head, Deadline::after(w.now, s.cfg.idle_timeout));
            x.head_end = Deadline::NEVER;
            s.wire.consume(head, w.now);
            assert_eq!(s.wire.output().len(), BODY_BLOCK);
            (w, call)
        };
        let (mut w, mut call) = stuck();
        let late = w.now + w.work.session.cfg.idle_timeout;
        assert!(w.work.session.judge(late, late).unwrap().acted);
        assert_eq!(call.refusal(), ErrorKind::IdleTimeout);

        let (mut w, mut call) = stuck();
        assert!(w.released_first(&mut call, |w| {
            w.received(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }));
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
        assert!(w.work.session.wire.output().is_empty());
        assert!(!call.pipe.progress.upload_complete.load(SeqCst));
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    #[test]
    fn an_h2_upload_ends_with_its_last_byte_past_a_small_window() {
        let (mut w, first) = wired(h2);
        // SETTINGS_INITIAL_WINDOW_SIZE = 3, before the stream is opened.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
            .unwrap();
        let call = w.queue(first, Deadline::NEVER, Body::bytes(b"abcdefg"));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.wire.consume(s.wire.output().len(), w.now);
        assert!(s.uploads(&mut cx, &|| w.now));
        assert_eq!(s.wire.output(), b"\0\0\x03\0\0\0\0\0\x01abc");
        assert!(!s.uploads(&mut cx, &|| w.now), "the window is used up");
        s.wire.consume(s.wire.output().len(), w.now);
        w.received(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9])
            .unwrap();
        let s = &mut w.work.session;
        assert!(s.uploads(&mut cx, &|| w.now));
        assert_eq!(s.wire.output(), b"\0\0\x04\0\x01\0\0\0\x01defg");
        // One byte short of the end is not the end.
        let progress = Arc::clone(&call.pipe.progress);
        let x = s.active.values_mut().next().unwrap();
        x.head_end = Deadline::NEVER;
        x.span.ahead = 0;
        let idle = s.cfg.idle_timeout;
        assert_eq!(x.patience().0, Deadline::after(w.now, idle));
        let later = Deadline::after(w.now, idle * 2);
        x.written(12, later);
        assert_eq!(x.patience().0, later, "the write is progress");
        assert!(!progress.upload_complete.load(SeqCst));
        assert!(x.span.end.is_some());
        x.written(1, Deadline::NEVER);
        assert!(progress.upload_complete.load(SeqCst));
        assert_eq!(progress.dispatch(), Dispatch::Sent);
    }

    #[test]
    fn a_refused_h2_upload_is_not_complete_when_its_queue_empties() {
        let (mut w, first) = wired(h2);
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
            .unwrap();
        let call = w.queue(first, Deadline::NEVER, Body::bytes(b"abcdefg"));
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            w.now
        });
        // `:status: 413`, and a body to come.
        let refusal = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03413";
        w.received(refusal).unwrap();
        let s = &mut w.work.session;
        let n = s.wire.output().len();
        let x = s.active.values_mut().next().unwrap();
        assert!(x.stopped && x.tail > 0);
        x.written(n, Deadline::NEVER);
        assert!(!x.uploading());
        assert!(!call.pipe.progress.upload_complete.load(SeqCst));
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    #[test]
    fn a_failed_connection_is_retired_before_its_exchange_is_released() {
        // Refused before it was admitted: the connection itself is fine, and
        // the caller cannot harm it either by giving up just then.
        let (w, first) = wired(h1);
        let mut call = w.queue(first, w.now.into(), Body::empty());
        let Next::Refused(job, error) = w.entry.capacity().next(w.now, true) else {
            panic!("an expired request")
        };
        assert_eq!(call.place.stage(), Stage::Free);
        assert!(poll(&mut call.sending).is_pending(), "told too early");
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
        assert!(w.entry.idle());
        drop(job.reject(error));
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        assert!(w.entry.idle());

        // The pump is out of time for it.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        assert!(w.released_first(&mut call, |w| {
            let late = w.now + w.work.session.cfg.head_timeout;
            assert!(w.work.session.judge(late, late).unwrap().acted);
        }));
        assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
        assert!(w.entry.reserve().is_none());

        // The response says that it is the last one.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        assert!(w.released_first(&mut call, |w| {
            w.received(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .unwrap();
        }));
        drop(call.answer().unwrap());
        assert!(w.entry.reserve().is_none());

        // The pump is gone.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        let (spare, _) = wired(h1);
        assert!(w.released_first(&mut call, |w| {
            drop(std::mem::replace(&mut w.work, spare.work));
        }));
        assert_eq!(call.refusal(), ErrorKind::Transport);
        assert_eq!(w.entry.capacity().close(Retirement::GoAway).0, None);
    }

    /// Bytes behind the end condemn the connection, also when the core had no
    /// room for them. The response keeps its head and does not end well.
    #[test]
    fn excess_behind_the_end_is_never_a_clean_end() {
        let room = {
            let (mut w, _first) = wired(h1);
            let much = vec![b'a'; 1 << 22];
            w.work.session.wire.feed(&much, false, w.now).unwrap()
        };
        assert!(room < 1 << 22);
        let head = |n: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {n:07}\r\n\r\n");
        for n in [0, 1, room - head(0).len()] {
            let (mut w, first) = wired(h1);
            let mut call = w.sent(first, Body::empty());
            let mut answer = None;
            if n > 0 {
                w.received(head(n).as_bytes()).unwrap();
                answer = Some(call.answer().unwrap());
            }
            let mut input = if n > 0 {
                Vec::new()
            } else {
                head(n).into_bytes()
            };
            input.resize(input.len() + n + 1, b'a');
            assert!(w.released_first(&mut call, |w| {
                assert_eq!(w.received(&input).unwrap_err().kind(), ErrorKind::Protocol);
            }));
            let (head, reader) = answer.unwrap_or_else(|| call.answer().unwrap());
            assert_eq!(head.status.as_u16(), 200);
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::Sent);
            let (body, end) = read(reader);
            assert_eq!(body.len(), n);
            assert_eq!(Error::from(end.unwrap_err()).kind(), ErrorKind::Protocol);
            assert!(w.entry.reserve().is_none());
            let retired = w.entry.capacity().close(Retirement::PoolDropped).0;
            assert_eq!(retired, Some(Retirement::Failure));
        }
    }

    /// The channel would keep these requests, and their callers waiting, for
    /// as long as the pool has the entry.
    #[test]
    fn a_lost_pump_answers_every_queued_request() {
        let (w, first) = wired(h1);
        w.entry.capacity().set_max(3);
        let others = [(); 2].map(|()| w.entry.reserve().unwrap());
        let mut waiting = vec![w.queue(first, Deadline::NEVER, body_bomb())];
        for r in others {
            waiting.push(w.queue(r, Deadline::NEVER, Body::empty()));
        }
        let Wired { entry, work, .. } = w;
        let lost = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(work)));
        assert!(lost.is_err());
        for mut call in waiting {
            assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
        }
        assert_eq!(entry.capacity().close(Retirement::GoAway).0, None);
        assert_eq!(entry.counts(), (0, 0));
        // Reserved in time and sent too late: nobody would ever answer it.
        let (w, first) = wired(h1);
        let Wired {
            entry: _entry,
            work,
            now,
        } = w;
        drop(work);
        let request = Request::get("http://example.test/").unwrap();
        let host = OriginHost::from_url(request.url.clone()).unwrap();
        let pipe = first.pipe();
        let mut late: Sending = Box::pin(first.start(request, host, Deadline::at(now)));
        let Poll::Ready(Err(error)) = poll(&mut late) else {
            panic!("an answer")
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
        assert_eq!(pipe.progress.dispatch(), Dispatch::NotSent);
    }

    /// Otherwise a reader that panics as it drops would free the place while
    /// the connection still looks open.
    #[test]
    fn a_withdrawn_request_drops_after_its_place_is_free() {
        struct Calm(std::sync::OnceLock<bool>);
        impl std::task::Wake for Calm {
            fn wake(self: Arc<Self>) {
                self.0.get_or_init(|| !std::thread::panicking());
            }
        }
        let (w, first) = wired(h1);
        let call = w.queue(first, Deadline::NEVER, body_bomb());
        let calm = Arc::new(Calm(std::sync::OnceLock::new()));
        w.work.session.cap.wake.register(&Arc::clone(&calm).into());
        let drop = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(call)));
        assert!(drop.is_err());
        assert_eq!(calm.0.get(), Some(&true));
        assert!(w.entry.idle());
    }

    #[test]
    fn a_request_given_up_before_it_is_admitted_leaves_no_trace() {
        let (mut w, mut reservation) = wired(h1);
        for unsent in [true, false] {
            let pipe = reservation.pipe();
            if unsent {
                drop(reservation);
            } else {
                drop(w.queue(reservation, Deadline::NEVER, Body::empty()));
            }
            assert_eq!(pipe.progress.dispatch(), Dispatch::NotSent);
            assert!(w.entry.idle());
            assert!(!w.work.session.take(w.now), "the queue is empty");
            reservation = w.entry.reserve().unwrap();
        }
        let _call = w.sent(reservation, Body::empty());
        assert_eq!(w.work.session.active.len(), 1);
    }

    /// Nothing here waits for the pump: the caller can send again at once.
    #[test]
    fn an_abandoned_h1_exchange_retires_its_connection_there_and_then() {
        for answered in [false, true] {
            let (mut w, first) = wired(h1);
            let mut call = w.sent(first, Body::empty());
            let mut reader = None;
            if answered {
                w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
                    .unwrap();
                reader = Some(call.answer().unwrap());
            }
            assert!(w.entry.busy());
            let pipe = Arc::clone(&call.pipe);
            drop((reader, call));
            assert!(w.entry.leaving());
            assert_eq!(pipe.progress.dispatch(), Dispatch::Sent);
            assert_eq!(w.work.session.tick(w.now).unwrap(), None);
            let reason = w.entry.capacity().close(Retirement::PoolDropped).0;
            assert_eq!(reason, Some(Retirement::Http1Reset));
        }
        // Told in time that this was all, the caller costs nobody anything.
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na")
            .unwrap();
        drop(call.answer().unwrap());
        assert!(w.entry.idle());
    }

    /// The place is free at once. Whoever gets it goes out only after the old
    /// stream has ended, for a peer that allows no more than one.
    #[test]
    fn an_abandoned_h2_stream_ends_before_the_next_begins() {
        let (mut w, first) = wired(h2);
        // SETTINGS_MAX_CONCURRENT_STREAMS = 1.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
            .unwrap();
        drop(w.sent(first, Body::empty()));
        assert!(w.entry.idle());
        let second = w.entry.reserve().unwrap();
        assert!(w.entry.reserve().is_none());
        let call = w.queue(second, Deadline::NEVER, Body::empty());
        let quiet = w.work.session.wire.output().len();
        // The pump is past its tick when all of this happens.
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        assert_eq!(call.place.stage(), Stage::Waiting);
        s.tick(w.now).unwrap();
        assert!(s.active.is_empty());
        assert!(s.take(w.now));
        assert_eq!(call.place.stage(), Stage::Admitted);
        let x = s.active.values().next().unwrap();
        let out = &s.wire.output()[quiet..];
        assert_eq!(&out[..13], b"\0\0\x04\x03\0\0\0\0\x01\0\0\0\x08");
        assert_eq!((out[13 + 3], &out[13 + 5..13 + 9]), (1, &[0, 0, 0, 3][..]));
        assert_eq!(x.span.ahead, quiet + 13);
        assert!(w.entry.reserve().is_none(), "one place, given out once");
    }

    /// The reader of the exchange that is given up panics as it drops. The
    /// request that has its place is still in the queue then.
    #[test]
    fn a_panic_ending_an_abandoned_exchange_loses_no_queued_request() {
        let (mut w, first) = wired(h2);
        drop(w.sent(first, body_bomb()));
        let second = w.entry.reserve().unwrap();
        let mut call = w.queue(second, Deadline::NEVER, Body::empty());
        let Wired { entry, work, now } = w;
        let lost = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            // All of it, so that the unwinding drops the line too.
            let mut work = { work };
            assert!(work.session.take(now));
            drop(work.session.tick(now));
        }));
        assert!(lost.is_err());
        assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
        assert!(entry.leaving());
    }

    /// The connection still has an exchange, and a peer that does not read.
    #[test]
    fn a_request_that_cannot_go_out_is_refused_behind_a_full_queue() {
        let (mut w, first) = wired(h2);
        w.entry.capacity().set_max(2);
        let _busy = w.queue(first, Deadline::NEVER, Body::bytes(vec![b'x'; BODY_BLOCK]));
        let second = w.entry.reserve().unwrap();
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            w.now
        });
        assert!(s.wire.output().len() >= BODY_BLOCK);
        let mut call = w.queue(second, Deadline::NEVER, Body::empty());
        let s = &mut w.work.session;
        assert!(!s.take(w.now), "there is no room for it yet");
        s.cap.drain(Retirement::GoAway);
        assert!(s.take(w.now));
        assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
        assert_eq!(s.active.len(), 1);
    }

    #[test]
    fn a_connection_that_can_open_no_more_streams_is_retired() {
        // The request that finds out is not told before the pool can know.
        let (mut w, first) = wired(h2);
        w.work.session.wire.use_up();
        let mut call = w.queue(first, Deadline::NEVER, Body::empty());
        assert!(w.released_first(&mut call, |w| assert!(w.work.session.take(w.now))));
        assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
        assert!(w.entry.leaving());
        let reason = w.entry.capacity().close(Retirement::PoolDropped).0;
        assert_eq!(reason, Some(Retirement::StreamsExhausted));

        // The last request that can go out does, and is the last.
        let (mut w, first) = wired(|_, _| Last(false));
        let call = w.sent(first, Body::empty());
        assert_eq!(call.place.stage(), Stage::Admitted);
        assert!(w.entry.reserve().is_none() && w.entry.busy());
        drop(call);
        assert!(w.entry.leaving());
    }

    /// Takes one request and can never take another.
    struct Last(bool);
    impl Engine for Last {
        type Key = ();
        type Upload = ();
        const PROTOCOL: Protocol = Protocol::Http2;
        const RESET: Option<Retirement> = None;
        fn limit(&self) -> usize {
            2
        }
        fn begin(
            &mut self,
            _: &Request,
            _: straumr_http_core::Authority<'_>,
        ) -> Result<((), Option<()>)> {
            self.0 = true;
            Ok(((), None))
        }
        fn can_begin(&self) -> bool {
            !self.0
        }
        fn send(&mut self, (): (), _: &[u8], _: bool) -> Result<usize> {
            Ok(0)
        }
        fn reset(&mut self, (): ()) {}
        fn feed(&mut self, bytes: &[u8], _: bool, _: Instant) -> Result<usize> {
            Ok(bytes.len())
        }
        fn poll<'a>(&'a mut self, _: bool, _: &mut dyn FnMut(())) -> Result<Step<'a, ()>> {
            Ok(Step::NeedInput)
        }
        fn output(&self) -> &[u8] {
            &[]
        }
        fn consume(&mut self, _: usize, _: Instant) {}
    }

    #[test]
    fn idle_expiry_never_retires_a_reserved_connection() {
        let cfg = Arc::new(Settings::new(Config::default()).unwrap());
        let timeout = cfg.idle_pool.unwrap().timeout.get();
        let start = Instant::now();
        let step = Duration::from_secs(1);
        let wire = http1::H1Engine::new(&cfg, None);
        let (entry, first, _line) = Entry::open(wire.limit(), None, None);
        let mut s = Session::new(wire, cfg, entry.capacity());
        // Nothing to expire while the first caller holds the connection. Its
        // reservation is dropped unused, and only then does the time run.
        let until = |at: Instant| Some(Deadline::at(at));
        let never = Some(Deadline::NEVER);
        assert_eq!(s.tick(start + timeout * 2).unwrap(), never);
        // The pump now sleeps without a timer. Only the last lease's drop can
        // wake it to start one.
        let woken = Arc::new(Woken::default());
        s.cap.wake.register(&Arc::clone(&woken).into());
        drop(first);
        assert!(woken.0.load(SeqCst));
        let idle = start + timeout * 2;
        assert_eq!(s.tick(idle).unwrap(), until(idle + timeout));

        // Reserved and dropped between two looks: a new idle period.
        drop(entry.reserve().unwrap());
        let idle = idle + step;
        assert_eq!(s.tick(idle).unwrap(), until(idle + timeout));
        assert_eq!(s.tick(idle + step).unwrap(), until(idle + timeout));

        // The time is up just as a caller has the connection, and still when
        // its request is queued. The request is served.
        let late = idle + timeout;
        let reservation = entry.reserve().unwrap();
        assert_eq!(s.tick(late).unwrap(), never);
        let mut send = std::pin::pin!(reservation.start(
            Request::get("http://example.test/").unwrap(),
            OriginHost::from_url(Url::parse("http://example.test/").unwrap()).unwrap(),
            Deadline::at(late + timeout),
        ));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(s.tick(late).unwrap(), never);
        assert!(s.take(late));
        assert_eq!(s.active.len(), 1);

        // The response is complete and unread. Its body still counts against
        // the capacity, but the wire is idle and expires without its reader.
        s.wire.consume(s.wire.output().len(), late);
        s.received(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", late)
            .unwrap();
        assert!(s.active.is_empty());
        let Poll::Ready(Ok((_, body))) = send.as_mut().poll(&mut cx) else {
            panic!("no response head")
        };
        assert!(!entry.idle());
        assert!(entry.reserve().is_none());
        assert_eq!(s.tick(late).unwrap(), until(late + timeout));
        assert_eq!(s.tick(late + timeout).unwrap(), None);
        drop(body);
        assert!(entry.reserve().is_none());
    }

    /// A socket and a clock moved by hand, for a whole pump on this thread.
    #[derive(Clone)]
    struct Script(Arc<std::sync::Mutex<Scripted>>);
    struct Scripted {
        now: Instant,
        /// Each is one read, or more if it is larger than that.
        input: std::collections::VecDeque<Vec<u8>>,
        output: Vec<u8>,
        /// How long the next read holds the pump up, in seconds.
        stall: u64,
        /// The same for the next write.
        stall_write: u64,
        writes: bool,
        flushes: bool,
        /// Becomes input with the next flush.
        behind_flush: Option<Vec<u8>>,
        /// The next write or flush fails for good, and these are input by then.
        breaks: Option<Vec<Vec<u8>>>,
        broke: bool,
    }
    impl Scripted {
        fn broken(&mut self) -> io::Result<()> {
            assert!(!self.broke, "written to after a failure");
            let Some(parts) = self.breaks.take() else {
                return Ok(());
            };
            self.input.extend(parts);
            self.broke = true;
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }
    impl Clock for Script {
        fn now(&self) -> Instant {
            self.0.lock().unwrap().now
        }
        /// Wakes nobody: the test runs the pump when the time has moved.
        fn sleep_until(&self, at: Instant) -> Sleep {
            let script = self.clone();
            Box::pin(std::future::poll_fn(move |_| {
                if script.now() < at {
                    return Poll::Pending;
                }
                Poll::Ready(())
            }))
        }
    }
    impl AsyncRead for Script {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.0.lock().unwrap();
            let stall = Duration::from_secs(std::mem::take(&mut s.stall));
            s.now += stall;
            let Some(mut part) = s.input.pop_front() else {
                return Poll::Pending;
            };
            let n = part.len().min(out.len());
            out[..n].copy_from_slice(&part[..n]);
            part.drain(..n);
            if !part.is_empty() {
                s.input.push_front(part);
            }
            Poll::Ready(Ok(n))
        }
    }
    impl AsyncWrite for Script {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut s = self.0.lock().unwrap();
            let stall = Duration::from_secs(std::mem::take(&mut s.stall_write));
            s.now += stall;
            if !s.writes {
                return Poll::Pending;
            }
            s.broken()?;
            s.output.extend_from_slice(bytes);
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut s = self.0.lock().unwrap();
            if !s.flushes {
                return Poll::Pending;
            }
            s.broken()?;
            let behind = s.behind_flush.take();
            s.input.extend(behind);
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    struct Pumped {
        entry: Entry,
        pump: Pin<Box<dyn Future<Output = ()> + Send>>,
        script: Script,
        done: bool,
        /// Whether anything has woken the pump since its last turn began.
        woken: Arc<Woken>,
    }
    impl Pumped {
        /// One poll. Returns whether the pump asked for another by itself.
        fn turn(&mut self) -> bool {
            if self.done {
                return false;
            }
            self.woken = Arc::default();
            let waker = Arc::clone(&self.woken).into();
            let pump = self.pump.as_mut();
            self.done = pump.poll(&mut Context::from_waker(&waker)).is_ready();
            !self.done && self.woken.0.load(SeqCst)
        }
        fn run(&mut self) {
            while self.turn() {}
        }
        fn push(&self, part: &[u8]) {
            self.script.0.lock().unwrap().input.push_back(part.to_vec());
        }
        fn pass(&self, seconds: u64) {
            self.script.0.lock().unwrap().now += Duration::from_secs(seconds);
        }
        fn output(&self) -> Vec<u8> {
            self.script.0.lock().unwrap().output.clone()
        }
    }
    /// A pump that has not run yet, with one request in its queue. The times
    /// are those of the default configuration, in seconds.
    fn pumped<E: Engine>(
        engine: impl FnOnce(&Settings, Instant) -> E,
        total: Duration,
        body: Body,
    ) -> (Pumped, Call) {
        let (w, first) = wired(engine);
        let call = w.queue(first, Deadline::after(w.now, total), body);
        let Wired {
            entry,
            mut work,
            now,
        } = w;
        let script = Script(Arc::new(std::sync::Mutex::new(Scripted {
            now,
            input: std::collections::VecDeque::new(),
            output: Vec::new(),
            stall: 0,
            stall_write: 0,
            writes: true,
            flushes: true,
            behind_flush: None,
            breaks: None,
            broke: false,
        })));
        work.io = Box::new(script.clone());
        let pump = Box::pin(pump(work, Arc::new(script.clone())));
        let pumped = Pumped {
            entry,
            pump,
            script,
            done: false,
            woken: Arc::default(),
        };
        (pumped, call)
    }
    const HEAD: u64 = 120;
    const IDLE: u64 = 30;
    const PING: u64 = 10;
    const SETTINGS: [u8; 9] = [0, 0, 0, 4, 0, 0, 0, 0, 0];
    const H2_HEAD: [u8; 10] = [0, 0, 1, 1, 4, 0, 0, 0, 1, 0x88];
    fn take(reader: &mut Reader, n: usize) -> Result<Vec<u8>> {
        use futures_lite::AsyncReadExt;
        let mut out = vec![0; n];
        futures_lite::future::block_on(reader.read_exact(&mut out))
            .map_err(Error::from)
            .map(|()| out)
    }

    /// The pump was held up for as long as the peer may take, by a blocked
    /// runtime for example. What the peer did in time counts.
    #[test]
    fn what_lies_ready_comes_before_the_verdict_on_the_peer() {
        for ready in [true, false] {
            let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
            p.run();
            p.pass(HEAD);
            if ready {
                p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na");
            }
            p.run();
            if !ready {
                assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
                continue;
            }
            let (_, mut reader) = call.answer().unwrap();
            assert_eq!(take(&mut reader, 1).unwrap(), b"a");
            p.run();
            p.pass(IDLE);
            p.push(b"b");
            p.run();
            assert_eq!(take(&mut reader, 1).unwrap(), b"b");
            p.run();
            p.pass(IDLE);
            p.run();
            let error = take(&mut reader, 1).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::IdleTimeout);
        }
    }

    /// The time does not run while the caller has bytes to read. It takes the
    /// last of them while the pump is between its tick and its verdict.
    #[test]
    fn a_read_during_a_step_starts_the_idle_time_again() {
        let (mut w, first) = wired(h1);
        let mut call = w.sent(first, Body::empty());
        w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
            .unwrap();
        let (_, mut reader) = call.answer().unwrap();
        let idle = Duration::from_secs(IDLE);
        let late = w.now + idle * 2;
        let s = &mut w.work.session;
        s.tick(late).unwrap();
        assert!(!s.judge(late, late).unwrap().acted, "not read yet");
        assert_eq!(take(&mut reader, 1).unwrap(), b"a");
        assert!(!s.judge(late, late).unwrap().acted, "read just now");
        s.tick(late).unwrap();
        let verdict = s.judge(late, late).unwrap();
        assert_eq!(verdict.next, Deadline::after(late, idle));
        assert!(!verdict.acted);
        let late = late + idle;
        assert!(s.judge(late, late).unwrap().acted);
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IdleTimeout);
    }

    /// The total is no verdict on the peer.
    #[test]
    fn a_total_that_has_passed_is_the_reason_whatever_lies_ready() {
        for ready in [true, false] {
            let total = Duration::from_secs(HEAD * 2);
            let (mut p, mut call) = pumped(h1, total, Body::empty());
            p.run();
            p.pass(HEAD * 2);
            if ready {
                p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
            }
            p.run();
            assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        }
    }

    /// The largest DATA frame every peer may send does not fit in one read.
    #[test]
    fn a_frame_that_takes_two_reads_is_ready_too() {
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.push(&H2_HEAD);
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        let mut frame = vec![0, 0x40, 0, 0, 0, 0, 0, 0, 1];
        frame.resize(9 + 16_384, b'x');
        assert!(frame.len() > BODY_BLOCK);
        p.pass(IDLE);
        p.push(&frame);
        p.run();
        assert_eq!(take(&mut reader, 16_384).unwrap(), frame[9..]);
        p.run();
        p.pass(IDLE);
        p.run();
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IdleTimeout);
    }

    #[test]
    fn a_window_that_lies_ready_lets_the_upload_go_on() {
        for ready in [true, false] {
            let body = Body::bytes(b"abcdefg");
            let (mut p, mut call) = pumped(h2, Duration::MAX, body);
            // SETTINGS_INITIAL_WINDOW_SIZE = 3.
            p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
            p.run();
            assert!(p.output().ends_with(b"abc"));
            p.pass(IDLE);
            if ready {
                p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
            }
            p.run();
            assert_eq!(p.output().windows(4).any(|w| w == b"defg"), ready);
            if ready {
                assert!(!call.pipe.finished());
            } else {
                assert_eq!(call.refusal(), ErrorKind::IdleTimeout);
            }
        }
    }

    /// The request may not become complete, and be acted on, after its caller
    /// is told that it took too long.
    #[test]
    fn a_request_without_an_answer_in_time_sends_no_more_of_its_body() {
        let body = Body::bytes(b"abcdefg");
        let (mut p, mut call) = pumped(h2, Duration::MAX, body);
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
        p.run();
        p.pass(HEAD);
        p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
        p.run();
        assert!(!p.output().windows(4).any(|w| w == b"defg"));
        assert!(call.answer().is_err());
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    #[test]
    fn an_answer_to_a_ping_that_lies_ready_counts() {
        for ready in [true, false] {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.push(&SETTINGS);
            p.run();
            p.pass(IDLE);
            p.run();
            let output = p.output();
            let mut ping = output[output.len() - 17..].to_vec();
            assert_eq!(ping[..5], [0, 0, 8, 6, 0]);
            ping[4] = 1;
            p.pass(PING);
            if ready {
                p.push(&ping[..5]);
                p.push(&ping[5..]);
            }
            p.run();
            if ready {
                assert!(!call.pipe.finished());
            } else {
                assert_eq!(call.refusal(), ErrorKind::PingTimeout);
            }
        }
    }

    /// The pump is held up in the very read that frees the window.
    #[test]
    fn an_upload_does_not_go_on_past_the_total() {
        let body = Body::bytes(b"abcdefg");
        let (mut p, mut call) = pumped(h2, Duration::from_secs(5), body);
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
        p.run();
        assert!(p.output().ends_with(b"abc"));
        p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
        p.script.0.lock().unwrap().stall = 6;
        p.run();
        assert!(!p.output().windows(4).any(|w| w == b"defg"));
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
    }

    /// The total runs out while the caller's own reader is asked.
    #[test]
    fn what_a_reader_gives_after_the_total_is_not_sent() {
        struct Slow(Arc<std::sync::OnceLock<Script>>, bool);
        impl AsyncRead for Slow {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if std::mem::replace(&mut self.1, true) {
                    return Poll::Ready(Ok(0));
                }
                self.0.get().unwrap().0.lock().unwrap().now += Duration::from_secs(6);
                out[0] = b'~';
                Poll::Ready(Ok(1))
            }
        }
        let script = Arc::default();
        let body = Body::stream(Slow(Arc::clone(&script), false), Some(1));
        let (mut p, mut call) = pumped(h1, Duration::from_secs(5), body);
        assert!(script.set(p.script.clone()).is_ok());
        p.run();
        assert_eq!(p.output(), b"", "nor is the head before it");
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
    }

    /// The time for the answer runs from when the ping is made, and again from
    /// when it is written, also if the step that does it was held up.
    #[test]
    fn a_new_ping_has_all_of_its_time() {
        for written in [false, true] {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.push(&SETTINGS);
            p.run();
            p.pass(IDLE);
            {
                let mut script = p.script.0.lock().unwrap();
                script.writes = written;
                if written {
                    script.stall_write = PING + 1;
                } else {
                    script.stall = PING + 1;
                }
            }
            p.run();
            p.pass(PING - 1);
            p.run();
            assert!(!call.pipe.finished());
            p.pass(1);
            p.run();
            assert_eq!(call.refusal(), ErrorKind::PingTimeout);
        }
    }

    /// Nobody knows yet whether the peer is still there. The request waits for
    /// that, and stays unsent if it is not. The time can also run out during
    /// the step that finds the request.
    #[test]
    fn no_request_goes_out_behind_an_overdue_ping() {
        for (ready, stall) in [(true, 0), (false, 0), (true, 2), (false, 2)] {
            let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
            p.push(&SETTINGS);
            p.run();
            // `:status: 204`, and the end of the stream.
            p.push(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
            p.run();
            drop(call.answer().unwrap());
            p.pass(IDLE);
            p.run();
            let output = p.output();
            let mut ping = output[output.len() - 17..].to_vec();
            assert_eq!(ping[..5], [0, 0, 8, 6, 0]);
            ping[4] = 1;
            p.pass(PING - stall / 2);
            p.script.0.lock().unwrap().stall = stall;
            let second = p.entry.reserve().unwrap();
            let mut call = queued(second, Deadline::NEVER, Body::empty());
            if ready {
                p.push(&ping);
            }
            p.run();
            assert_eq!(p.output().len() > output.len(), ready);
            if ready {
                assert_eq!(call.place.stage(), Stage::Admitted);
            } else {
                assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
                assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
            }
        }
    }

    /// The flush was still owed when the pump was held up.
    #[test]
    fn what_a_flush_makes_ready_comes_before_the_verdict() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.script.0.lock().unwrap().flushes = false;
        p.run();
        p.pass(HEAD);
        {
            let mut script = p.script.0.lock().unwrap();
            script.flushes = true;
            script.behind_flush = Some(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
        }
        p.run();
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);
    }

    /// Others on the connection cannot keep a stream that stands still.
    #[test]
    fn the_verdict_comes_even_if_there_is_always_more_to_read() {
        let (mut p, mut call) = pumped(h2, Duration::MAX, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.push(&H2_HEAD);
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        p.pass(IDLE);
        for _ in 0..=PUMP_STEPS_PER_POLL {
            p.push(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
        }
        p.turn();
        assert!(!p.script.0.lock().unwrap().input.is_empty());
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IdleTimeout);
    }

    /// The last read was ready, so the socket will not wake the pump.
    #[test]
    fn a_pump_that_stops_with_work_left_comes_back_by_itself() {
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        p.run();
        let n = PUMP_STEPS_PER_POLL + 1;
        p.push(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").as_bytes());
        for _ in 0..n {
            p.push(b"x");
        }
        assert!(p.turn());
        assert!(!p.script.0.lock().unwrap().input.is_empty());
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        assert_eq!(take(&mut reader, n).unwrap(), vec![b'x'; n]);
    }

    fn evidence(call: &Call) -> Evidence {
        Progress::evidence(Some(&call.pipe.progress), &[]).1
    }

    /// A server that refuses an upload may answer and close. The write that
    /// finds out comes after the read that found nothing yet.
    #[test]
    fn an_answer_that_came_before_the_connection_broke_is_read() {
        let refusal: &[&[u8]] = &[
            b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nn",
            b"o",
        ];
        let ending: &[&[u8]] = &[b"HTTP/1.1 413 Content Too Large\r\n\r\nno", b""];
        let torn: &[&[u8]] = &[refusal[0], b""];
        for (parts, whole) in [
            (refusal, true),
            (ending, true),
            (&refusal[..1], false),
            (torn, false),
        ] {
            let body = Body::bytes(vec![b'x'; BODY_BLOCK * 4]);
            let (mut p, mut call) = pumped(h1, Duration::MAX, body);
            p.script.0.lock().unwrap().breaks =
                Some(parts.iter().map(|part| part.to_vec()).collect());
            p.run();
            let (head, mut reader) = call.answer().unwrap();
            assert_eq!(head.status.as_u16(), 413);
            if whole {
                assert_eq!(take(&mut reader, 2).unwrap(), b"no");
                assert_eq!(read(reader).1.unwrap(), 0);
            } else {
                assert_eq!(take(&mut reader, 1).unwrap(), b"n");
                let error = take(&mut reader, 1).unwrap_err();
                assert_eq!(error.kind(), ErrorKind::Transport);
                let cause = std::error::Error::source(&error).unwrap();
                let cause = cause.downcast_ref::<io::Error>().unwrap();
                assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
            }
            assert!(p.output().is_empty(), "nothing is written after a failure");
            assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
            assert!(p.entry.reserve().is_none());
        }
    }

    /// With more of an answer than there is room for, the rest waits for the
    /// caller, and each read of it wakes the pump.
    #[test]
    fn an_answer_on_a_broken_connection_waits_for_its_reader() {
        let n = crate::limits::H1_READ_AHEAD * 2;
        let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
        answer.resize(answer.len() + n, b'a');
        let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
        {
            let mut script = p.script.0.lock().unwrap();
            // The request is out, and only the flush fails.
            script.flushes = false;
        }
        p.run();
        {
            let mut script = p.script.0.lock().unwrap();
            script.flushes = true;
            script.breaks = Some(vec![answer]);
        }
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        assert!(!p.script.0.lock().unwrap().input.is_empty());
        for _ in 0..n / 1024 {
            assert_eq!(take(&mut reader, 1024).unwrap(), [b'a'; 1024]);
            assert!(p.done || p.woken.0.load(SeqCst));
            p.run();
        }
        let (rest, end) = read(reader);
        assert_eq!((rest.len(), end.unwrap()), (n % 1024, n % 1024));
        assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
    }

    /// Every stream gets what arrived for it.
    #[test]
    fn each_stream_of_a_broken_connection_ends_for_itself() {
        let (mut p, mut first) = pumped(h2, Duration::MAX, Body::bytes(b"abcdefg"));
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
        p.run();
        p.entry.capacity().set_max(3);
        let others = [(); 2].map(|()| p.entry.reserve().unwrap());
        let [mut second, mut late] =
            others.map(|place| queued(place, Deadline::NEVER, Body::empty()));
        // `:status: 200` for the first and no more, `:status: 204` for the
        // second, whose own HEADERS were in the write that failed.
        p.script.0.lock().unwrap().breaks = Some(vec![
            [&H2_HEAD[..], &[0, 0, 0, 0, 1, 0, 0, 0, 1]].concat(),
            vec![0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89],
        ]);
        p.run();
        let (_, reader) = first.answer().unwrap();
        let error = Error::from(read(reader).1.unwrap_err());
        assert_eq!(error.kind(), ErrorKind::Upload);
        let cause = std::error::Error::source(&error).unwrap();
        let cause = cause.downcast_ref::<Error>().unwrap();
        assert_eq!(cause.kind(), ErrorKind::Transport);
        assert_eq!(second.answer().unwrap().0.status.as_u16(), 204);
        assert_eq!(late.refusal(), ErrorKind::ConnectionClosed);
        assert!(evidence(&late).unprocessed);
        assert!(!evidence(&second).unprocessed);
        assert_eq!(evidence(&second).reused, Some(true));
        assert_eq!(evidence(&first).reused, Some(false));
    }

    /// The caller has the answer and goes on, to the target of a redirect for
    /// one. The request was sent all the same.
    #[test]
    fn a_request_is_sent_with_its_last_byte_also_when_its_exchange_is_over() {
        let (mut w, first) = wired(h2);
        w.received(&SETTINGS).unwrap();
        let mut call = w.queue(first, Deadline::NEVER, Body::bytes(b"abc"));
        let s = &mut w.work.session;
        assert!(s.take(w.now));
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
            w.now
        });
        let n = s.wire.output().len();
        s.written(n - 1, w.now);
        // `:status: 303`, and the end of the stream.
        w.received(b"\0\0\x05\x01\x05\0\0\0\x01\x08\x03303")
            .unwrap();
        drop(call.answer().unwrap());
        assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
        w.work.session.written(1, w.now);
        assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
        assert!(w.work.session.departed.is_empty());
        let earlier = [Arc::clone(&call.pipe.progress)];
        let (stream, behind) = Progress::evidence(None, &earlier);
        assert_eq!((stream, behind.dispatch), (None, Dispatch::Sent));
        assert!(behind.redirected && !behind.unprocessed);
    }

    /// Whoever gave up on the answer still learns that the peer refused, or
    /// that there was a response, even if nothing of the request had gone out.
    #[test]
    fn what_is_known_of_a_request_does_not_wait_for_its_end() {
        // RST_STREAM with REFUSED_STREAM, and an interim head before it.
        let refusal = [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7];
        let hints = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03103";
        for hinted in [false, true] {
            let (mut w, first) = wired(h2);
            w.received(&SETTINGS).unwrap();
            let call = w.sent(first, Body::empty());
            assert!(!evidence(&call).unprocessed);
            if hinted {
                w.received(hints).unwrap();
            }
            w.received(&refusal).unwrap();
            assert_eq!(evidence(&call).unprocessed, !hinted);
            assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
        }

        /// Looks at what the caller could see while it runs.
        struct Hook(Arc<std::sync::OnceLock<Arc<Pipe>>>);
        impl ForwardProxy for Hook {
            fn authorization(&self, _: &http::Method, _: &str) -> Option<HeaderValue> {
                None
            }
            fn before_write(&mut self) -> Result<()> {
                Ok(())
            }
            fn response(&mut self, _: straumr_http_core::Status, _: &[&[u8]]) -> Result<()> {
                let progress = &self.0.get().unwrap().progress;
                assert!(progress.is_answered(), "known before the hook runs");
                Err(Error::with_connect_source(
                    ErrorKind::Proxy,
                    ConnectStage::Resolve,
                    io::Error::other("elsewhere"),
                ))
            }
        }
        // Answers to a request that has not gone out: a final one, an interim one
        // over the limit of their number or of their bytes, and a switch that
        // nobody asked for.
        for (status, interim) in [(200, 9), (103, 0), (103, 9), (101, 9)] {
            let pipe = Arc::default();
            let hook = Box::new(Hook(Arc::clone(&pipe)));
            let (mut w, first) = wired(|_, _| {
                let mut cfg = Config::default();
                cfg.limits.interim = interim;
                cfg.limits.h1_response_head_bytes = 16;
                http1::H1Engine::new(&Settings::new(cfg).unwrap(), Some(hook))
            });
            let mut call = w.queue(first, Deadline::NEVER, Body::empty());
            assert!(pipe.set(Arc::clone(&call.pipe)).is_ok());
            assert!(w.work.session.take(w.now));
            let error = w
                .received(format!("HTTP/1.1 {status} X\r\n\r\n").as_bytes())
                .unwrap_err();
            assert_eq!(error.connect_stage(), None);
            call.pipe.progress.finish(Dispatch::NotSent);
            assert!(!evidence(&call).unprocessed);
            drop(w);
            assert!(call.answer().is_err());
        }
    }

    /// What it asked for is settled, so the peer must not get it any more.
    #[test]
    fn a_request_that_was_answered_early_does_not_go_out() {
        for body in [&b""[..], b"abc"] {
            for (status, rest) in [(408, ""), (408, "n"), (200, "y")] {
                let (mut p, mut call) = pumped(h1, Duration::MAX, Body::bytes(body));
                p.script.0.lock().unwrap().writes = false;
                p.run();
                p.script.0.lock().unwrap().writes = true;
                let n = rest.len();
                p.push(format!("HTTP/1.1 {status} X\r\nContent-Length: {n}\r\n\r\n").as_bytes());
                p.run();
                let (head, mut reader) = call.answer().unwrap();
                assert_eq!(head.status.as_u16(), status);
                assert!(p.output().is_empty(), "{status} {rest}");
                assert_eq!(p.done, rest.is_empty(), "the rest is waited for");
                if !rest.is_empty() {
                    p.push(rest.as_bytes());
                    p.run();
                    assert_eq!(take(&mut reader, n).unwrap(), rest.as_bytes());
                }
                assert!(p.done && p.output().is_empty());
                assert!(!evidence(&call).unprocessed);
                assert!(p.entry.reserve().is_none());
            }
        }
    }

    #[test]
    fn a_stream_limit_lowered_after_the_reservation_is_a_full_pool() {
        let (mut w, first) = wired(h2);
        w.received(&SETTINGS).unwrap();
        let _busy = w.sent(first, Body::empty());
        w.entry.capacity().set_max(2);
        let second = w.entry.reserve().unwrap();
        // SETTINGS_MAX_CONCURRENT_STREAMS = 1.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 1])
            .unwrap();
        let mut call = w.queue(second, Deadline::NEVER, Body::empty());
        assert!(w.work.session.take(w.now));
        assert_eq!(call.refusal(), ErrorKind::PoolFull(PoolLimit::Streams));
        assert!(evidence(&call).unprocessed);
        assert_eq!(evidence(&call).reused, None);
    }

    #[test]
    fn multiplexed_uploads_track_each_request_past_the_preface() {
        let now = Instant::now();
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 40;
        let cfg = Settings::new(cfg).unwrap();
        let wire = http2::H2Engine::new(&cfg, now);
        let prefix = wire.output().len();
        let (entry, first, _line) = Entry::open(wire.limit(), None, None);
        let mut pump = Session::new(wire, Arc::new(cfg), entry.capacity());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut readers = Vec::new();
        let reservations = std::iter::once(first).chain((1..40).map(|_| entry.reserve().unwrap()));
        for r in reservations {
            let request = Request::new(Method::POST, "http://example.test/")
                .unwrap()
                .body(Body::bytes(b"x"));
            let mut receive = Box::pin(r.start(
                request,
                OriginHost::from_url(Url::parse("http://example.test/").unwrap()).unwrap(),
                Deadline::after(now, Duration::from_secs(1)),
            ));
            assert!(receive.as_mut().poll(&mut cx).is_pending());
            readers.push(receive);
            assert!(pump.take(now));
        }
        assert_eq!(pump.active.len(), 40);
        assert!(entry.reserve().is_none());
        assert!(pump.uploads(&mut cx, &|| now));
        assert!(!pump.uploads(&mut cx, &|| now));
        assert!(pump.active.values().all(|x| x.upload.is_none()));
        for x in pump.active.values_mut() {
            x.written(prefix, Deadline::NEVER);
            assert!(!x.span.started);
            // Writing even the preface moves every queued upload closer
            // to the socket, so it resets each one's idle timer.
            assert_eq!(x.idle_end, Deadline::NEVER);
            assert!(!x.job.pipe().progress.upload_complete.load(SeqCst));
            x.written(1, Deadline::NEVER);
        }
        assert_eq!(pump.active.values().filter(|x| x.span.started).count(), 1);
        let first_end = pump.active.values().next().unwrap().span.end.unwrap();
        for x in pump.active.values_mut() {
            x.written(first_end, Deadline::NEVER);
        }
        assert_eq!(
            pump.active
                .values()
                .filter(|x| x.job.pipe().progress.dispatch() == Dispatch::Sent)
                .count(),
            1
        );
        for x in pump.active.values_mut() {
            x.written(
                pump.wire.output().len() - prefix - 1 - first_end,
                Deadline::NEVER,
            );
            assert_eq!(x.job.pipe().progress.dispatch(), Dispatch::Sent);
        }
    }
}
