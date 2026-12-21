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

use pipe::{Capacity, Expiry, IdleSince, Job};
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
        pub(super) fn close(&self, fallback: Retirement) -> Retirement {
            let state = &mut self.lock().state;
            let reason = match *state {
                ConnState::Open => fallback,
                ConnState::SingleUse(reason)
                | ConnState::Draining(reason)
                | ConnState::Closed(reason) => reason,
            };
            *state = ConnState::Closed(reason);
            reason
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
        ) -> Result<(Self, Reservation, Receiver<Job>)> {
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
            Ok((entry, reservation, rx))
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
                permit: Arc::new(Permit(Arc::clone(&self.cap))),
                lease: Lease(Arc::clone(&self.cap)),
            })
        }
    }
    pub(crate) struct Reservation {
        entry: Entry,
        permit: Arc<Permit>,
        lease: Lease,
    }
    pub(crate) struct Head {
        pub progress: Arc<Progress>,
        pub status: straumr_http_core::Status,
        pub headers: HeaderMap,
        pub request_headers: HeaderMap,
        pub protocol: Protocol,
    }
    impl Reservation {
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
                _permit: Arc::clone(&self.permit),
            };
            self.entry
                .tx
                .try_send(Job {
                    req,
                    host,
                    end,
                    tx,
                    pipe,
                    _permit: self.permit,
                    _lease: self.lease,
                })
                .map_err(|_| Error::new(ErrorKind::NotSent))?;
            let head = rx
                .recv()
                .await
                .map_err(|_| Error::new(ErrorKind::Transport))??;
            Ok((head, Box::new(body)))
        }
    }
    impl Job {
        pub(super) fn reject(self, error: Error) {
            self.pipe.dispatch.finish(Dispatch::NotSent);
            drop(self.tx.try_send(Err(error)));
        }
    }
    impl Drop for Job {
        fn drop(&mut self) {
            // The task can disappear during runtime shutdown or an unwinding reader.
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
    pub(super) struct Job {
        pub(super) req: Request,
        pub(super) host: OriginHost,
        pub(super) end: Deadline,
        pub(super) tx: Sender<Result<Head>>,
        pub(super) pipe: Arc<Pipe>,
        _permit: Arc<Permit>,
        _lease: Lease,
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

    impl Job {
        pub(super) fn finish(self, answered: bool, result: Result<()>) {
            let pipe = Arc::clone(&self.pipe);
            if !answered {
                let error = result
                    .as_ref()
                    .err()
                    .cloned()
                    .unwrap_or_else(|| Error::new(ErrorKind::Protocol));
                drop(self.tx.try_send(Err(error)));
            }
            if let Ok(mut data) = pipe.data.lock() {
                data.done = Some(result);
            }
            drop(self);
            pipe.reader.wake();
        }
        pub(super) fn data(&self, bytes: &[u8]) -> Result<()> {
            let pipe = &self.pipe;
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
    // Bytes ahead of the end of this body in the shared output queue.
    queued: Option<usize>,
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
        job.pipe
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
            queued: None,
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

    // Ready(Ok(0)) means the upload finished. A blocked window is Pending.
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
        let n = wire.send(*upload, &self.chunk[self.pos..])?;
        if n == 0 && !self.chunk.is_empty() {
            return Poll::Pending;
        }
        self.pos += n;
        if let Some(left) = &mut self.left {
            *left -= n as u64;
        }
        if (self.left == Some(0) || self.chunk.is_empty())
            && self.queued.is_none()
            && !self.job.pipe.dispatch.upload_complete.load(SeqCst)
        {
            self.queued = Some(wire.output().len());
            // A fixed-length HTTP/1 request ends at its last body byte.
            // HTTP/2 still owes the END_STREAM frame.
            if E::PROTOCOL == Protocol::Http1 {
                self.span.end = self.queued;
            }
        }
        if self.chunk.is_empty() {
            self.upload = None;
            if E::PROTOCOL == Protocol::Http2 {
                self.span.end = Some(wire.output().len());
            }
        }
        Poll::Ready(Ok(n))
    }

    fn written(&mut self, n: usize) {
        if self.span.advance(n) {
            self.job.pipe.dispatch.finish(Dispatch::Sent);
        }
        if let Some(queued) = &mut self.queued {
            *queued = queued.saturating_sub(n);
            if *queued == 0 {
                self.job.pipe.dispatch.upload_complete.store(true, SeqCst);
                self.queued = None;
            }
        }
    }

    fn head(
        &mut self,
        protocol: Protocol,
        status: straumr_http_core::Status,
        headers: HeaderMap,
    ) -> Result<()> {
        if status.is_informational() || self.answered {
            return Err(Error::new(ErrorKind::Protocol));
        }
        self.answered = true;
        self.success = status.class() == straumr_http_core::StatusClass::Success;
        if self.upload.is_some() && (self.waiting.is_some() || !self.success) {
            self.upload = None;
            self.stopped = true;
            self.waiting = None;
        }
        let sent = self.job.tx.try_send(Ok(Head {
            progress: Arc::clone(&self.job.pipe.dispatch),
            status,
            headers,
            protocol,
            request_headers: std::mem::take(&mut self.job.req.headers),
        }));
        if matches!(sent, Err(async_channel::TrySendError::Full(_))) {
            return Err(Error::new(ErrorKind::Protocol));
        }
        Ok(())
    }
    fn deadline(&self) -> (Deadline, ErrorKind) {
        let mut t = (self.job.end, ErrorKind::TotalTimeout);
        if !self.answered && self.head_end < t.0 {
            t = (self.head_end, ErrorKind::HeadTimeout);
        }
        if (self.answered || self.upload.is_some())
            && self.idle_end < t.0
            && self.job.pipe.buffered.load(SeqCst) == 0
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
    fn send(&mut self, upload: Self::Upload, bytes: &[u8]) -> Result<usize>;
    fn reset(&mut self, key: Self::Key) -> Option<Retirement>;
    fn stop_upload(&mut self) {}
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Instant) -> Result<usize>;
    fn poll(&mut self, idle: bool) -> Result<Step<'_, Self::Key>>;
    fn response_end(&mut self) -> Result<Option<Retirement>> {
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
        if job.tx.is_closed() || !job.pipe.dispatch.claim() {
            return;
        }
        let expired = job.end.passed(now);
        if expired || !admitted {
            let error = if expired {
                Error::new(ErrorKind::TotalTimeout)
            } else {
                Error::new(ErrorKind::NotSent)
            };
            job.reject(error);
            return;
        }
        let ahead = self.wire.output().len();
        let (key, upload) = match self.wire.begin(&job.req, job.host.authority()) {
            Ok(k) => k,
            Err(e) => {
                self.update_capacity();
                job.reject(e);
                return;
            }
        };
        if let Some(stream) = E::stream(key) {
            job.pipe.stream.get_or_init(|| stream);
        }
        let span = WriteSpan {
            ahead,
            end: upload.is_none().then(|| self.wire.output().len()),
            started: false,
        };
        self.active
            .insert(key, Exchange::new(job, upload, now, &self.cfg, span));
    }
    fn end(&mut self, key: E::Key, result: Result<()>) {
        if let Some(x) = self.active.remove(&key) {
            let result =
                if result.is_ok() && x.success && !x.job.pipe.dispatch.upload_complete.load(SeqCst)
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
                x.job.pipe.dispatch.finish(Dispatch::NotSent);
            }
            x.job.finish(x.answered, result);
        }
    }
    fn received(&mut self, mut bytes: &[u8], now: Instant) -> Result<()> {
        self.io_progress(now);
        loop {
            let n = self.wire.feed(bytes, self.active.is_empty(), now)?;
            self.drain(now)?;
            if n == bytes.len() {
                return Ok(());
            }
            if n == 0 {
                return Err(Error::new(ErrorKind::Protocol));
            }
            bytes = &bytes[n..];
        }
    }

    fn drain(&mut self, now: Instant) -> Result<()> {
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
            let end = match event {
                ExchangeEvent::Interim(status) => {
                    if status == 100 {
                        x.waiting = None;
                    }
                    false
                }
                ExchangeEvent::Head {
                    status,
                    headers,
                    end,
                } => {
                    x.head(E::PROTOCOL, status, headers)?;
                    if x.stopped {
                        self.wire.stop_upload();
                    }
                    end
                }
                ExchangeEvent::Data { bytes, end } => {
                    x.job.data(bytes)?;
                    end
                }
                ExchangeEvent::End => true,
                ExchangeEvent::Failed(error) => {
                    self.end(key, Err(error));
                    continue;
                }
            };
            if end {
                if let Some(reason) = self.wire.response_end()? {
                    self.cap.drain(reason);
                }
                self.end(key, Ok(()));
            }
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
            let pipe = &x.job.pipe;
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
            self.end(k, Err(e));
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
            x.job.pipe.pump.register(cx.waker());
            if x.job.pipe.cancel.load(SeqCst) {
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
            self.end(key, Err(error));
            changed = true;
        }
        changed
    }

    fn readable(&self) -> bool {
        self.wire.exclusive().is_none_or(|(key, limit)| {
            self.active
                .get(&key)
                .is_none_or(|x| x.job.pipe.buffered.load(SeqCst) < limit)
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
    let (entry, reservation, rx) = Entry::open(wire.limit(), single)?;
    let session = Session {
        wire: Box::new(wire),
        active: BTreeMap::new(),
        cfg,
        cap: entry.capacity(),
        idle_since: None,
        turn: None,
    };
    let task = async move {
        let _admission = admission;
        pump(session, io, rx, driver).await;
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

async fn pump<E: Engine>(
    mut s: Session<E>,
    mut io: Box<dyn Duplex>,
    rx: Receiver<Job>,
    driver: Driver,
) {
    let mut rx = Box::pin(rx);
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
                match rx.as_mut().poll_next(cx) {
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
                                x.job.pipe.dispatch.finish(Dispatch::MaybeSent);
                            }
                        }
                        return Poll::Ready(Err(Error::with_source(
                            crate::ErrorKind::Transport,
                            e,
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        for x in s.active.values_mut() {
                            x.written(n);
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
    let reason = s.cap.close(if result.is_err() {
        Retirement::Failure
    } else {
        Retirement::PoolDropped
    });
    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpConnectionRetired { reason });
    rx.close();
    while let Ok(job) = rx.try_recv() {
        job.reject(Error::new(ErrorKind::NotSent));
    }
    for x in s.active.into_values() {
        if !x.span.started {
            x.job.pipe.dispatch.finish(Dispatch::NotSent);
        }
        x.job.finish(x.answered, result.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retirement_blocks_reservations_and_preserves_the_first_reason() {
        for reason in [Retirement::ForwardProxy, Retirement::ReuseDisabled] {
            let (entry, reservation, _rx) = Entry::open(3, Some(reason)).unwrap();
            let cap = entry.capacity();
            assert!(entry.reserve().is_none());
            assert!(!cap.drained());
            assert!(cap.admit());
            assert!(!cap.admit());
            drop(reservation);
            assert!(cap.drained());
            assert!(entry.reserve().is_none());
            cap.drain(Retirement::Http1NonPersistent);
            assert_eq!(cap.close(Retirement::Failure), reason);
        }
        let (entry, reservation, _rx) = Entry::open(2, None).unwrap();
        let cap = entry.capacity();
        assert!(entry.reserve().is_some());
        cap.drain(Retirement::GoAway);
        assert!(entry.reserve().is_none());
        assert!(!cap.admit());
        drop(reservation);
        assert_eq!(cap.close(Retirement::PeerClosed), Retirement::GoAway);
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

    #[test]
    fn idle_expiry_never_retires_a_reserved_connection() {
        let cfg = Arc::new(Config::default());
        let timeout = cfg.idle_pool.unwrap().timeout.get();
        let start = Instant::now();
        let step = Duration::from_secs(1);
        let wire = Box::new(http1::H1Engine::new(&cfg, None).unwrap());
        let (entry, first, rx) = Entry::open(wire.limit(), None).unwrap();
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
        #[derive(Default)]
        struct Woken(AtomicBool);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, SeqCst);
            }
        }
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
        s.admit(rx.try_recv().unwrap(), late);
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
        let (entry, first, rx) = Entry::open(wire.limit(), None).unwrap();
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
            pump.admit(rx.try_recv().unwrap(), now);
        }
        assert_eq!(pump.active.len(), 40);
        assert!(entry.reserve().is_none());
        assert!(pump.uploads(&mut cx, now));
        assert!(pump.uploads(&mut cx, now));
        assert!(pump.active.values().all(|x| x.upload.is_none()));
        for x in pump.active.values_mut() {
            x.written(prefix);
            assert!(!x.span.started);
            x.written(1);
        }
        assert_eq!(pump.active.values().filter(|x| x.span.started).count(), 1);
        let first_end = pump.active.values().next().unwrap().span.end.unwrap();
        for x in pump.active.values_mut() {
            x.written(first_end);
        }
        assert_eq!(
            pump.active
                .values()
                .filter(|x| x.job.pipe.dispatch.failure() == Dispatch::Sent)
                .count(),
            1
        );
        for x in pump.active.values_mut() {
            x.written(pump.wire.output().len() - prefix - 1 - first_end);
            assert_eq!(x.job.pipe.dispatch.failure(), Dispatch::Sent);
        }
    }
}
