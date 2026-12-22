//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::{
    body::Reader,
    clock::Alarm,
    limits::{BODY_BLOCK, PUMP_STEPS_PER_POLL},
};
use async_channel::Receiver;
use futures_lite::{AsyncRead, AsyncWrite, Stream};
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

mod http1;
mod http2;

use pipe::{Capacity, Expiry, IdleSince, Job, Line};
pub(crate) use pipe::{Entry, Head, Pipe, Progress, Reservation};

mod pipe {
    //! Admission permits and a single-producer, single-reader response pipe.
    use super::*;
    use async_channel::Sender;
    use futures_util::task::AtomicWaker;
    use std::{
        collections::VecDeque,
        sync::{Mutex, atomic::AtomicUsize},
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

    /// One lock over everything a reservation, a retirement and an expiry
    /// decide from, so that each of them is a single step to the others.
    #[derive(Default)]
    struct Shared {
        state: ConnState,
        /// Reservations, exchanges and unread bodies: what admission counts,
        /// which also bounds the bodies callers hold on to.
        used: usize,
        max: usize,
        /// Reservations and exchanges only: what needs the wire. A complete
        /// body still waiting for its reader does not.
        leases: usize,
        /// Reservations ever made, wrapping. An idle period is known by the
        /// count it began at, so one that ended and began again between two
        /// looks is not taken for the first.
        made: u64,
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
            self.shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        }
        pub(super) fn set_max(&self, max: usize) {
            self.lock().max = max;
        }
        pub(super) fn admit(&self) -> bool {
            let state = &mut self.lock().state;
            match *state {
                ConnState::Open => true,
                ConnState::SingleUse(reason) => {
                    *state = ConnState::Draining(reason);
                    true
                }
                ConnState::Draining(_) | ConnState::Closed(_) => false,
            }
        }
        pub(super) fn drain(&self, reason: Retirement) {
            self.lock().state.drain(reason);
        }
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
        /// The reason, the first time only.
        pub(super) fn close(&self, fallback: Retirement) -> Option<Retirement> {
            let state = &mut self.lock().state;
            let reason = match *state {
                ConnState::Open => fallback,
                ConnState::SingleUse(reason) | ConnState::Draining(reason) => reason,
                ConnState::Closed(_) => return None,
            };
            *state = ConnState::Closed(reason);
            Some(reason)
        }
    }
    impl ConnState {
        fn drain(&mut self, reason: Retirement) {
            match *self {
                Self::Open => *self = Self::Draining(reason),
                Self::SingleUse(first) => *self = Self::Draining(first),
                Self::Draining(_) | Self::Closed(_) => {}
            }
        }
    }
    /// A place in the connection's capacity, until the body has been read.
    struct Permit(Arc<Capacity>);
    impl Drop for Permit {
        fn drop(&mut self) {
            self.0.lock().used -= 1;
        }
    }
    /// A claim on the wire, from the reservation to the end of its exchange.
    struct Lease(Arc<Capacity>);
    impl Drop for Lease {
        fn drop(&mut self) {
            let last = {
                let mut shared = self.0.lock();
                shared.leases -= 1;
                shared.leases == 0
            };
            if last {
                self.0.wake.wake();
            }
        }
    }

    #[derive(Clone)]
    pub(crate) struct Entry {
        tx: Sender<Job>,
        cap: Arc<Capacity>,
    }
    impl Entry {
        pub(super) fn open(
            limit: usize,
            single: Option<Retirement>,
        ) -> Result<(Self, Reservation, Line)> {
            // Every queued job already holds a permit. Avoid allocating the
            // configured stream ceiling up front for each new connection.
            let (tx, rx) = async_channel::unbounded();
            let cap = Arc::new(Capacity::default());
            cap.set_max(limit);
            let entry = Entry { tx, cap };
            let reservation = entry.reserve().ok_or(Error::new(ErrorKind::NotSent))?;
            if let Some(reason) = single {
                entry.cap.lock().state = ConnState::SingleUse(reason);
            }
            let line = Line {
                cap: entry.capacity(),
                rx: Box::pin(rx),
            };
            Ok((entry, reservation, line))
        }
        pub(super) fn capacity(&self) -> Arc<Capacity> {
            Arc::clone(&self.cap)
        }

        pub fn closed(&self) -> bool {
            self.tx.is_closed()
        }
        pub fn idle(&self) -> bool {
            self.cap.lock().used == 0
        }
        pub fn reserve(&self) -> Option<Reservation> {
            let mut shared = self.cap.lock();
            if self.tx.is_closed() || shared.state != ConnState::Open || shared.used >= shared.max {
                return None;
            }
            shared.used += 1;
            shared.leases += 1;
            shared.made = shared.made.wrapping_add(1);
            drop(shared);
            Some(Reservation {
                entry: self.clone(),
                claim: Claim {
                    permit: Arc::new(Permit(Arc::clone(&self.cap))),
                    _lease: Lease(Arc::clone(&self.cap)),
                },
            })
        }
    }

    /// The pump's end of the job queue.
    pub(super) struct Line {
        cap: Arc<Capacity>,
        pub(super) rx: Pin<Box<Receiver<Job>>>,
    }
    impl Line {
        /// Admit no more, then answer what is still queued. A closed channel
        /// keeps its messages for as long as a sender lives, and the pool and
        /// the waiting callers hold senders.
        pub(super) fn close(&mut self, fallback: Retirement) {
            if let Some(reason) = self.cap.close(fallback) {
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpConnectionRetired {
                    reason
                });
            }
            self.rx.close();
            // The requests own readers of the caller's, whose drop can panic.
            // Nobody may be left in the queue then, or without an answer.
            let jobs: Vec<Job> = std::iter::from_fn(|| self.rx.try_recv().ok()).collect();
            let requests: Vec<Request> = jobs
                .into_iter()
                .map(|job| job.reject(Error::new(ErrorKind::NotSent)))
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

    pub(crate) struct Reservation {
        entry: Entry,
        claim: Claim,
    }
    /// What an exchange holds of its connection. The permit is shared with
    /// the response body.
    struct Claim {
        permit: Arc<Permit>,
        _lease: Lease,
    }
    pub(crate) struct Head {
        pub progress: Arc<Progress>,
        pub status: straumr_http_core::Status,
        pub headers: HeaderMap,
        pub request_headers: HeaderMap,
        pub protocol: Protocol,
    }
    impl Reservation {
        /// Counts who holds this place, without holding it.
        #[cfg(test)]
        pub(super) fn holders(&self) -> Arc<dyn Fn() -> usize + Send + Sync> {
            let permit = Arc::downgrade(&self.claim.permit);
            Arc::new(move || permit.strong_count())
        }
        pub async fn start(
            self,
            req: Request,
            host: OriginHost,
            end: Deadline,
            pipe: Arc<Pipe>,
        ) -> Result<(Head, Reader)> {
            let (tx, rx) = async_channel::bounded(1);
            let body = Incoming {
                pipe: Arc::clone(&pipe),
                _permit: Arc::clone(&self.claim.permit),
            };
            self.entry
                .tx
                .try_send(Job {
                    req,
                    host,
                    end,
                    delivery: Delivery {
                        claim: self.claim,
                        reply: Reply { tx, pipe },
                    },
                })
                .map_err(|_| Error::new(ErrorKind::NotSent))?;
            let head = rx
                .recv()
                .await
                .map_err(|_| Error::new(ErrorKind::Transport))??;
            Ok((head, Box::new(body)))
        }
    }
    pub(super) struct Job {
        pub(super) req: Request,
        pub(super) host: OriginHost,
        pub(super) end: Deadline,
        pub(super) delivery: Delivery,
    }
    impl Job {
        pub(super) fn pipe(&self) -> &Arc<Pipe> {
            &self.delivery.reply.pipe
        }
        pub(super) fn abandoned(&self) -> bool {
            self.delivery.reply.tx.is_closed()
        }
        /// The caller is gone. The connection comes first here too: dropping
        /// the request can take time, or panic.
        pub(super) fn dismiss(self) -> Request {
            drop(self.delivery);
            self.req
        }
        /// Answer the caller before the request, with any reader in it, drops.
        pub(super) fn reject(self, error: Error) -> Request {
            self.pipe().dispatch.finish(Dispatch::NotSent);
            let reply = self.delivery.release();
            drop(reply.tx.try_send(Err(error)));
            self.req
        }
    }

    /// The way back to the caller, and the claim that ends with it.
    ///
    /// A caller that sees the end can send again at once, so the claim goes
    /// first: every last word is said by a [`Reply`] taken out with
    /// `release`. Whatever keeps the connection from being used again must be
    /// recorded in its [`Capacity`] before that. A delivery that is dropped
    /// keeps the same order by the order of its fields.
    pub(super) struct Delivery {
        claim: Claim,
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
    // Claim admission before encoding. A caller timing out while still
    // waiting can claim it instead, preventing a later request write.
    #[derive(Default)]
    pub(crate) struct Progress {
        pub(crate) upload_complete: AtomicBool,
        claimed: AtomicBool,
        outcome: std::sync::OnceLock<Dispatch>,
    }
    impl Progress {
        pub(super) fn claim(&self) -> bool {
            !self.claimed.swap(true, SeqCst)
        }
        pub(super) fn finish(&self, dispatch: Dispatch) {
            self.outcome.get_or_init(|| dispatch);
        }
        pub(crate) fn failure(&self) -> Dispatch {
            if self.claim() {
                self.finish(Dispatch::NotSent);
            }
            self.outcome.get().copied().unwrap_or(Dispatch::MaybeSent)
        }
    }

    #[derive(Default)]
    pub(crate) struct Pipe {
        pub(crate) dispatch: Arc<Progress>,
        // Publish the stream to the caller as soon as it is assigned. The
        // caller's total deadline can win before the response head arrives.
        pub(crate) stream: std::sync::OnceLock<StreamId>,
        // Updated under data's lock. The pump only reads this as a snapshot.
        pub(super) buffered: AtomicUsize,
        pub(super) released: AtomicUsize,
        // A poisoned buffer fails the exchange instead of returning partial data.
        data: Mutex<Buffer>,
        pub(super) cancel: AtomicBool,
        reader: AtomicWaker,
        pub(super) pump: AtomicWaker,
    }
    #[cfg(test)]
    impl Pipe {
        pub(super) fn finished(&self) -> bool {
            self.data.lock().unwrap().done.is_some()
        }
    }
    struct Incoming {
        pipe: Arc<Pipe>,
        _permit: Arc<Permit>,
    }
    impl Drop for Incoming {
        fn drop(&mut self) {
            self.pipe.cancel.store(true, SeqCst);
            self.pipe.pump.wake();
        }
    }
    impl AsyncRead for Incoming {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if out.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let p = &self.pipe;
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
            drop(b);
            p.pump.wake();
            Poll::Ready(Ok(n))
        }
    }

    impl Delivery {
        fn release(self) -> Reply {
            drop(self.claim);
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
    /// The upload is held back until this passes or the peer says to go on.
    waiting: Option<Deadline>,
    head_end: Deadline,
    idle_end: Deadline,
    answered: bool,
    stopped: bool,
}
impl<Upload: Copy> Exchange<Upload> {
    fn new(
        mut job: Job,
        upload: Option<Upload>,
        now: Instant,
        cfg: &Config,
        span: WriteSpan,
    ) -> Self {
        job.pipe()
            .dispatch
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
            waiting,
            head_end,
            idle_end: Deadline::after(now, cfg.idle_timeout),
            answered: false,
            stopped: false,
        }
    }

    /// Some of the upload has not gone out: it is not all read, or its last
    /// bytes still wait in the output queue.
    fn uploading(&self) -> bool {
        self.upload.is_some() || self.tail > 0
    }

    // A blocked window is Pending.
    fn poll_upload<E: Engine<Upload = Upload>>(
        &mut self,
        cx: &mut Context<'_>,
        wire: &mut E,
    ) -> Poll<Result<usize>> {
        let Some((upload, reader)) = &mut self.upload else {
            return Poll::Pending;
        };
        if self.waiting.is_some() || wire.output().len() >= BODY_BLOCK {
            return Poll::Pending;
        }
        if self.pos == self.chunk.len() {
            self.chunk.resize(BODY_BLOCK, 0);
            self.pos = 0;
            match Pin::new(reader).poll_read(cx, &mut self.chunk) {
                Poll::Ready(Ok(n)) => self.chunk.truncate(n),
                Poll::Pending => {
                    self.chunk.clear();
                    return Poll::Pending;
                }
                Poll::Ready(Err(_)) => return Poll::Ready(Err(Error::new(ErrorKind::Upload))),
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
            let progress = &self.job.pipe().dispatch;
            progress.finish(Dispatch::Sent);
            progress.upload_complete.store(true, SeqCst);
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
    ) -> Result<Head> {
        // At most one head per exchange, so its channel always has room.
        if status.is_informational() || self.answered {
            return Err(Error::new(ErrorKind::Protocol));
        }
        self.answered = true;
        self.success = status.class() == straumr_http_core::StatusClass::Success;
        if self.uploading() && (self.waiting.is_some() || !self.success) {
            self.upload = None;
            self.stopped = true;
            self.waiting = None;
        }
        Ok(Head {
            progress: Arc::clone(&self.job.pipe().dispatch),
            status,
            headers,
            protocol,
            request_headers: std::mem::take(&mut self.job.req.headers),
        })
    }
    fn deadline(&self) -> (Deadline, ErrorKind) {
        let mut t = (self.job.end, ErrorKind::TotalTimeout);
        if !self.answered && self.head_end < t.0 {
            t = (self.head_end, ErrorKind::HeadTimeout);
        }
        if (self.answered || self.uploading())
            && self.idle_end < t.0
            && self.job.pipe().buffered.load(SeqCst) == 0
        {
            t = (self.idle_end, ErrorKind::IdleTimeout);
        }
        t
    }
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
    Failed(Error),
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
    fn reset(&mut self, key: Self::Key) -> Option<Retirement>;
    fn stop_upload(&mut self) {}
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Instant) -> Result<usize>;
    fn poll(&mut self, idle: bool) -> Result<Step<'_, Self::Key>>;
    // `excess`: the last read holds bytes `feed` has not taken yet.
    fn response_end(&mut self, _excess: bool) -> Result<Option<Retirement>> {
        Ok(None)
    }
    fn tick(&mut self, _now: Instant) -> Result<Deadline> {
        Ok(Deadline::NEVER)
    }
    fn output(&self) -> &[u8];
    fn before_write(&mut self) -> Result<()> {
        Ok(())
    }
    fn consume(&mut self, n: usize, now: Instant);
}

fn request_path(request: &Request) -> &str {
    &request.url[url::Position::BeforePath..url::Position::AfterQuery]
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
    cfg: Arc<Config>,
    cap: Arc<Capacity>,
    idle_since: Option<IdleSince>,
    turn: Option<E::Key>,
}

impl<E: Engine> Session<E> {
    fn update_capacity(&self) {
        self.cap.set_max(self.wire.limit());
    }
    fn admit(&mut self, job: Job, now: Instant) {
        let admitted = self.cap.admit();
        if job.abandoned() || !job.pipe().dispatch.claim() {
            drop(job.dismiss());
            return;
        }
        let expired = job.end.passed(now);
        if expired || !admitted {
            let error = if expired {
                Error::new(ErrorKind::TotalTimeout)
            } else {
                Error::new(ErrorKind::NotSent)
            };
            drop(job.reject(error));
            return;
        }
        let ahead = self.wire.output().len();
        let (key, upload) = match self.wire.begin(&job.req, job.host.authority()) {
            Ok(k) => k,
            Err(e) => {
                self.update_capacity();
                drop(job.reject(e));
                return;
            }
        };
        if let Some(stream) = E::stream(key) {
            job.pipe().stream.get_or_init(|| stream);
        }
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
                && !x.job.pipe().dispatch.upload_complete.load(SeqCst)
            {
                Err(Error::new(ErrorKind::Upload))
            } else {
                result
            };
            if (result.is_err() || x.stopped || x.upload.is_some())
                && let Some(reason) = self.wire.reset(key)
            {
                self.cap.drain(reason);
            }
            self.update_capacity();
            // A local HTTP/2 reset appends to the queue. Its HEADERS can
            // still go out, even when no byte of this stream has gone yet.
            if !x.span.started && self.wire.output().is_empty() {
                x.job.pipe().dispatch.finish(Dispatch::NotSent);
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
            let (key, event) = match self.wire.poll(self.active.is_empty())? {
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
                    let head = x.head(E::PROTOCOL, status, headers)?;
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
                ExchangeEvent::Failed(error) => {
                    self.end(key, None, Err(error));
                    continue;
                }
            };
            self.complete(key, head, excess)?;
        }
        self.update_capacity();
        Ok(())
    }
    /// None once the session is done; otherwise the next deadline. When that
    /// is never, nothing wakes the pump but its wakers: every input read
    /// here that changes from outside (cancel, release, capacity, jobs)
    /// wakes it, and every time-driven one is a deadline below.
    fn tick(&mut self, now: Instant) -> Result<Option<Deadline>> {
        let mut next = self.wire.tick(now)?;
        let mut failed = Vec::new();
        for (&key, x) in &mut self.active {
            let pipe = x.job.pipe();
            let n = pipe.released.swap(0, SeqCst);
            if n > 0 {
                self.wire.release(key, n);
                x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            }
            let (deadline, error) = x.deadline();
            if pipe.cancel.load(SeqCst) || deadline.passed(now) {
                failed.push((key, Error::new(error)));
                continue;
            }
            next = next.min(deadline);
            if let Some(wait) = x.waiting {
                if wait.passed(now) {
                    x.waiting = None;
                } else {
                    next = next.min(wait);
                }
            }
        }
        for (k, e) in failed {
            self.end(k, None, Err(e));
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

    fn uploads(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let mut changed = false;
        let mut failed = Vec::new();
        // Start after the last writer. A continuously ready first stream
        // must not monopolize the connection window or output budget.
        use std::ops::Bound::{Excluded, Unbounded};
        let start = self.turn;
        let mut visit = |(&key, x): (&E::Key, &mut Exchange<E::Upload>)| {
            x.job.pipe().pump.register(cx.waker());
            if x.job.pipe().cancel.load(SeqCst) {
                changed = true;
                return;
            }
            match x.poll_upload(cx, &mut *self.wire) {
                Poll::Ready(Ok(n)) => {
                    changed = true;
                    if n > 0 {
                        self.turn = Some(key);
                        x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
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

pub(super) fn spawn(
    transport: Transport,
    cfg: Arc<Config>,
    driver: Driver,
    admission: async_lock::SemaphoreGuardArc,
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
            let wire = http1::H1Engine::new(&cfg, transport.forward)?;
            launch(wire, transport.io, cfg, driver, admission, single)
        }
        Protocol::Http2 if transport.forward.is_some() => Err(Error::new(ErrorKind::Invalid)),
        Protocol::Http2 => {
            let wire = http2::H2Engine::new(&cfg, cfg.clock.now_on(driver));
            launch(wire, transport.io, cfg, driver, admission, single)
        }
    }
}

fn launch<E: Engine>(
    wire: E,
    io: Box<dyn Duplex>,
    cfg: Arc<Config>,
    driver: Driver,
    admission: async_lock::SemaphoreGuardArc,
    single: Option<Retirement>,
) -> Result<(Entry, Reservation)> {
    let (entry, reservation, line) = Entry::open(wire.limit(), single)?;
    let session = Session {
        wire: Box::new(wire),
        active: BTreeMap::new(),
        cfg,
        cap: entry.capacity(),
        idle_since: None,
        turn: None,
    };
    let work = Pump { line, session };
    let task = async move {
        let _admission = admission;
        pump(work, io, driver).await;
    };
    match driver {
        #[cfg(feature = "blocking")]
        Driver::Blocking => {
            std::thread::Builder::new()
                .name("straumr-http".into())
                .spawn(move || futures_lite::future::block_on(task))
                .map_err(|e| Error::with_source(crate::ErrorKind::Spawn, e))?;
        }
        #[cfg(feature = "tokio")]
        Driver::Tokio => {
            tokio::spawn(task);
        }
    }
    Ok((entry, reservation))
}

/// Dropped as one when the task goes away: the line closes the connection to
/// new requests before the session gives up the exchanges under way.
struct Pump<E: Engine> {
    line: Line,
    session: Session<E>,
}

async fn pump<E: Engine>(mut work: Pump<E>, mut io: Box<dyn Duplex>, driver: Driver) {
    let Pump { line, session: s } = &mut work;
    // The timer, and the deadline it is for.
    let mut alarm = Alarm::default();
    let mut awaited = Deadline::NEVER;
    let mut buf = vec![0; BODY_BLOCK];
    let mut flush = false;
    let result: Result<()> = std::future::poll_fn(|cx| {
        s.cap.wake.register(cx.waker());
        // Limit work per wake even when both ends are continuously ready.
        for _ in 0..PUMP_STEPS_PER_POLL {
            let now = s.cfg.clock.now_on(driver);
            let mut progress = false;
            let Some(next) = s.tick(now)? else {
                return Poll::Ready(Ok(()));
            };
            if s.readable() {
                match Pin::new(&mut io).poll_read(cx, &mut buf) {
                    Poll::Ready(Ok(n)) => {
                        s.received(&buf[..n], now)?;
                        if n == 0 {
                            s.cap.drain(Retirement::PeerClosed);
                            // An idle close or the end of a close-delimited body.
                            return Poll::Ready(if s.active.is_empty() {
                                Ok(())
                            } else {
                                Err(Error::new(ErrorKind::Truncated))
                            });
                        }
                        progress = true;
                    }
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(Error::with_source(
                            crate::ErrorKind::Transport,
                            e,
                        )));
                    }
                    Poll::Pending => {}
                }
            }
            if s.wire.output().len() < BODY_BLOCK {
                match line.rx.as_mut().poll_next(cx) {
                    Poll::Ready(Some(job)) => {
                        s.admit(job, now);
                        progress = true;
                    }
                    Poll::Ready(None) if s.active.is_empty() => return Poll::Ready(Ok(())),
                    _ => {}
                }
            }
            progress |= s.uploads(cx, now);
            if !s.wire.output().is_empty() {
                s.wire.before_write().map_err(|e| {
                    if s.wire
                        .exclusive()
                        .and_then(|(key, _)| s.active.get(&key))
                        .is_some_and(|x| x.span.started)
                    {
                        Error::with_source(ErrorKind::Transport, e)
                    } else {
                        e
                    }
                })?;
                match Pin::new(&mut io).poll_write(cx, s.wire.output()) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()));
                    }
                    Poll::Ready(Err(e)) => {
                        // A layered transport can accept plaintext and then
                        // fail flushing the record within this same call.
                        let offered = s.wire.output().len();
                        for x in s.active.values() {
                            if x.span.ahead < offered {
                                x.job.pipe().dispatch.finish(Dispatch::MaybeSent);
                            }
                        }
                        return Poll::Ready(Err(Error::with_source(
                            crate::ErrorKind::Transport,
                            e,
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        let idle_end = Deadline::after(now, s.cfg.idle_timeout);
                        for x in s.active.values_mut() {
                            x.written(n, idle_end);
                        }
                        s.wire.consume(n, now);
                        flush = true;
                        progress = true;
                        s.io_progress(now);
                    }
                    Poll::Pending => {}
                }
            }
            if flush && s.wire.output().is_empty() {
                match Pin::new(&mut io).poll_flush(cx) {
                    Poll::Ready(Ok(())) => flush = false,
                    Poll::Ready(Err(e)) => {
                        return Poll::Ready(Err(Error::with_source(
                            crate::ErrorKind::Transport,
                            e,
                        )));
                    }
                    Poll::Pending => {}
                }
            }
            if !progress {
                // Never arms no timer: the wakers registered above are all
                // that can change anything.
                if awaited != next {
                    awaited = next;
                    alarm = Alarm::default();
                }
                // The time of this step will do: the next one reads the clock
                // and judges every deadline again.
                let clock = &s.cfg.clock;
                std::task::ready!(alarm.poll(cx, next, || now, |at| clock.sleep_on(at, driver)));
            }
        }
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
            x.job.pipe().dispatch.finish(Dispatch::NotSent);
        }
        x.job.delivery.finish(None, x.answered, result.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_blocks_reservations_and_preserves_the_first_reason() {
        for reason in [Retirement::ForwardProxy, Retirement::ReuseDisabled] {
            let (entry, reservation, _line) = Entry::open(3, Some(reason)).unwrap();
            let cap = entry.capacity();
            assert!(entry.reserve().is_none());
            assert!(!cap.drained());
            assert!(cap.admit());
            assert!(!cap.admit());
            drop(reservation);
            assert!(cap.drained());
            assert!(entry.reserve().is_none());
            cap.drain(Retirement::Http1NonPersistent);
            assert_eq!(cap.close(Retirement::Failure), Some(reason));
            assert_eq!(cap.close(Retirement::Failure), None);
        }
        let (entry, reservation, _line) = Entry::open(2, None).unwrap();
        let cap = entry.capacity();
        assert!(entry.reserve().is_some());
        cap.drain(Retirement::GoAway);
        assert!(entry.reserve().is_none());
        assert!(!cap.admit());
        drop(reservation);
        assert_eq!(cap.close(Retirement::PeerClosed), Some(Retirement::GoAway));
    }

    #[test]
    fn cancelled_before_admission_prevents_writes() {
        let progress = Progress::default();
        assert_eq!(progress.failure(), Dispatch::NotSent);
        assert!(!progress.claim());
        let admitted = Progress::default();
        assert!(admitted.claim());
        assert_eq!(admitted.failure(), Dispatch::MaybeSent);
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
    fn wired<E: Engine>(engine: impl FnOnce(&Config, Instant) -> E) -> (Wired<E>, Reservation) {
        let now = Instant::now();
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 1;
        let wire = Box::new(engine(&cfg, now));
        let (entry, first, line) = Entry::open(wire.limit(), None).unwrap();
        let session = Session {
            wire,
            cfg: Arc::new(cfg),
            cap: entry.capacity(),
            active: BTreeMap::new(),
            turn: None,
            idle_since: None,
        };
        let work = Pump { line, session };
        (Wired { entry, work, now }, first)
    }
    fn h1(cfg: &Config, _: Instant) -> http1::H1Engine {
        http1::H1Engine::new(cfg, None).unwrap()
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
        holders: Arc<dyn Fn() -> usize + Send + Sync>,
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
    impl<E: Engine> Wired<E> {
        fn queue(&self, r: Reservation, end: Deadline, body: Body) -> Call {
            let url = "http://example.test/";
            let request = Request::new(Method::POST, url).unwrap().body(body);
            let host = OriginHost::from_url(Url::parse(url).unwrap()).unwrap();
            let pipe = Arc::<Pipe>::default();
            let holders = r.holders();
            let mut sending: Sending = Box::pin(r.start(request, host, end, Arc::clone(&pipe)));
            assert!(poll(&mut sending).is_pending());
            Call {
                pipe,
                sending,
                holders,
            }
        }
        /// One step of the pump, without the reading.
        fn step(&mut self) {
            let job = self.work.line.rx.try_recv().unwrap();
            let s = &mut self.work.session;
            s.admit(job, self.now);
            s.uploads(&mut Context::from_waker(std::task::Waker::noop()), self.now);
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
        /// Runs `act`, which ends the exchange, and requires that the pump had
        /// let go of its place, and told the caller nothing, by the time the
        /// lease went. Returns whether the connection was retired by then.
        fn released_first(&mut self, call: &mut Call, act: impl FnOnce(&mut Self)) -> bool {
            struct Seen {
                told: bool,
                holders: usize,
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
                        holders: (call.holders)(),
                        retired: self.cap.drained(),
                    };
                    assert!(self.seen.set(seen).is_ok(), "released twice");
                }
            }
            let away = Call {
                pipe: Arc::clone(&call.pipe),
                sending: Box::pin(std::future::pending()),
                holders: Arc::clone(&call.holders),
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
            assert_eq!(seen.holders, 1, "only the caller holds the place");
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
        fn check<E: Engine>(engine: impl FnOnce(&Config, Instant) -> E, responses: &[&[u8]]) {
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
            http2::H2Engine::new,
            &[
                &[0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89],
                &[0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89],
            ],
        );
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
            assert!(call.pipe.dispatch.upload_complete.load(SeqCst));
            assert_eq!(call.pipe.dispatch.failure(), Dispatch::Sent);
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
        assert!(!call.pipe.dispatch.upload_complete.load(SeqCst));
    }

    /// The reader is done before the transport is. Until then the upload can
    /// still be refused, and still be idle for too long.
    #[test]
    fn an_upload_goes_on_until_its_last_byte_is_written() {
        let stuck = || {
            let (mut w, first) = wired(h1);
            let call = w.queue(first, Deadline::NEVER, Body::bytes(vec![b'x'; BODY_BLOCK]));
            let job = w.work.line.rx.try_recv().unwrap();
            let s = &mut w.work.session;
            s.admit(job, w.now);
            let head = s.wire.output().len();
            s.uploads(&mut Context::from_waker(std::task::Waker::noop()), w.now);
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
        w.work.session.tick(late).unwrap();
        assert_eq!(call.refusal(), ErrorKind::IdleTimeout);

        let (mut w, mut call) = stuck();
        assert!(w.released_first(&mut call, |w| {
            w.received(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        }));
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
        assert!(w.work.session.wire.output().is_empty());
        assert!(!call.pipe.dispatch.upload_complete.load(SeqCst));
        assert_eq!(call.pipe.dispatch.failure(), Dispatch::MaybeSent);
    }

    #[test]
    fn an_h2_upload_ends_with_its_last_byte_past_a_small_window() {
        let (mut w, first) = wired(http2::H2Engine::new);
        // SETTINGS_INITIAL_WINDOW_SIZE = 3, before the stream is opened.
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
            .unwrap();
        let call = w.queue(first, Deadline::NEVER, Body::bytes(b"abcdefg"));
        let job = w.work.line.rx.try_recv().unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let s = &mut w.work.session;
        s.admit(job, w.now);
        s.wire.consume(s.wire.output().len(), w.now);
        assert!(s.uploads(&mut cx, w.now));
        assert_eq!(s.wire.output(), b"\0\0\x03\0\0\0\0\0\x01abc");
        assert!(!s.uploads(&mut cx, w.now), "the window is used up");
        s.wire.consume(s.wire.output().len(), w.now);
        w.received(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9])
            .unwrap();
        let s = &mut w.work.session;
        assert!(s.uploads(&mut cx, w.now));
        assert_eq!(s.wire.output(), b"\0\0\x04\0\x01\0\0\0\x01defg");
        // One byte short of the end is not the end.
        let progress = Arc::clone(&call.pipe.dispatch);
        let x = s.active.values_mut().next().unwrap();
        x.head_end = Deadline::NEVER;
        x.span.ahead = 0;
        let idle = s.cfg.idle_timeout;
        assert_eq!(x.deadline().0, Deadline::after(w.now, idle));
        let later = Deadline::after(w.now, idle * 2);
        x.written(12, later);
        assert_eq!(x.deadline().0, later, "the write is progress");
        assert!(!progress.upload_complete.load(SeqCst));
        assert!(x.span.end.is_some());
        x.written(1, Deadline::NEVER);
        assert!(progress.upload_complete.load(SeqCst));
        assert_eq!(progress.failure(), Dispatch::Sent);
    }

    #[test]
    fn a_refused_h2_upload_is_not_complete_when_its_queue_empties() {
        let (mut w, first) = wired(http2::H2Engine::new);
        w.received(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3])
            .unwrap();
        let call = w.queue(first, Deadline::NEVER, Body::bytes(b"abcdefg"));
        let job = w.work.line.rx.try_recv().unwrap();
        let s = &mut w.work.session;
        s.admit(job, w.now);
        s.uploads(&mut Context::from_waker(std::task::Waker::noop()), w.now);
        // `:status: 413`, and a body to come.
        let refusal = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03413";
        w.received(refusal).unwrap();
        let s = &mut w.work.session;
        let n = s.wire.output().len();
        let x = s.active.values_mut().next().unwrap();
        assert!(x.stopped && x.tail > 0);
        x.written(n, Deadline::NEVER);
        assert!(!x.uploading());
        assert!(!call.pipe.dispatch.upload_complete.load(SeqCst));
        assert_eq!(call.pipe.dispatch.failure(), Dispatch::MaybeSent);
    }

    #[test]
    fn a_failed_connection_is_retired_before_its_exchange_is_released() {
        // Refused before it was admitted: the connection itself is fine.
        let (mut w, first) = wired(h1);
        let mut call = w.queue(first, w.now.into(), Body::empty());
        assert!(!w.released_first(&mut call, Wired::step));
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
        assert_eq!(call.pipe.dispatch.failure(), Dispatch::NotSent);

        // Given up by the caller.
        let reservation = w.entry.reserve().unwrap();
        let mut call = w.sent(reservation, Body::empty());
        call.pipe.cancel.store(true, SeqCst);
        assert!(w.released_first(&mut call, |w| {
            w.work.session.tick(w.now).unwrap();
        }));
        assert!(call.answer().is_err());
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
        assert!(w.entry.closed());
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
            assert_eq!(call.pipe.dispatch.failure(), Dispatch::Sent);
            let (body, end) = read(reader);
            assert_eq!(body.len(), n);
            assert_eq!(Error::from(end.unwrap_err()).kind(), ErrorKind::Protocol);
            assert!(w.entry.reserve().is_none());
            let retired = w.entry.capacity().close(Retirement::PoolDropped);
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
            assert_eq!(call.refusal(), ErrorKind::NotSent);
            assert_eq!(call.pipe.dispatch.failure(), Dispatch::NotSent);
        }
        assert!(entry.closed() && entry.idle());
    }

    /// Otherwise a reader that panics as it drops would free the place while
    /// the connection still looks open.
    #[test]
    fn a_dismissed_request_drops_after_its_place_is_free() {
        struct Calm(std::sync::OnceLock<bool>);
        impl std::task::Wake for Calm {
            fn wake(self: Arc<Self>) {
                self.0.get_or_init(|| !std::thread::panicking());
            }
        }
        let (mut w, first) = wired(h1);
        drop(w.queue(first, Deadline::NEVER, body_bomb()));
        let calm = Arc::new(Calm(std::sync::OnceLock::new()));
        w.work.session.cap.wake.register(&Arc::clone(&calm).into());
        let step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.step()));
        assert!(step.is_err());
        assert_eq!(calm.0.get(), Some(&true));
    }

    #[test]
    fn idle_expiry_never_retires_a_reserved_connection() {
        let cfg = Arc::new(Config::default());
        let timeout = cfg.idle_pool.unwrap().timeout.get();
        let start = Instant::now();
        let step = Duration::from_secs(1);
        let wire = Box::new(http1::H1Engine::new(&cfg, None).unwrap());
        let (entry, first, line) = Entry::open(wire.limit(), None).unwrap();
        let mut s = Session {
            wire,
            cfg,
            cap: entry.capacity(),
            active: BTreeMap::new(),
            turn: None,
            idle_since: None,
        };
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
            Arc::default(),
        ));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(s.tick(late).unwrap(), never);
        s.admit(line.rx.try_recv().unwrap(), late);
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

    #[test]
    fn multiplexed_uploads_track_each_request_past_the_preface() {
        let now = Instant::now();
        let mut cfg = Config::default();
        cfg.limits.h2_streams = 40;
        cfg.validate().unwrap();
        let wire = Box::new(http2::H2Engine::new(&cfg, now));
        let prefix = wire.output().len();
        let (entry, first, line) = Entry::open(wire.limit(), None).unwrap();
        let mut pump = Session {
            wire,
            cfg: Arc::new(cfg),
            cap: entry.capacity(),
            active: BTreeMap::new(),
            turn: None,
            idle_since: None,
        };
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
                Arc::default(),
            ));
            assert!(receive.as_mut().poll(&mut cx).is_pending());
            readers.push(receive);
            pump.admit(line.rx.try_recv().unwrap(), now);
        }
        assert_eq!(pump.active.len(), 40);
        assert!(entry.reserve().is_none());
        assert!(pump.uploads(&mut cx, now));
        assert!(!pump.uploads(&mut cx, now));
        assert!(pump.active.values().all(|x| x.upload.is_none()));
        for x in pump.active.values_mut() {
            x.written(prefix, Deadline::NEVER);
            assert!(!x.span.started);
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
                .filter(|x| x.job.pipe().dispatch.failure() == Dispatch::Sent)
                .count(),
            1
        );
        for x in pump.active.values_mut() {
            x.written(
                pump.wire.output().len() - prefix - 1 - first_end,
                Deadline::NEVER,
            );
            assert_eq!(x.job.pipe().dispatch.failure(), Dispatch::Sent);
        }
    }
}
