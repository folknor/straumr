//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::{
    body::Reader,
    h2::frame::StreamId,
    limits::{BODY_BLOCK, PUMP_STEPS_PER_POLL, STREAMS},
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

#[path = "h1/engine.rs"]
mod http1;
#[path = "h2/engine.rs"]
mod http2;

use pipe::{Capacity, Job};
pub(crate) use pipe::{Entry, Head, Pipe, Reservation};

mod pipe {
    //! Admission permits and a single-producer, single-reader response pipe.
    use super::*;
    use async_channel::Sender;
    use futures_util::task::AtomicWaker;
    use std::{
        collections::VecDeque,
        sync::{Mutex, atomic::AtomicUsize},
    };

    #[derive(Default)]
    pub(super) struct Capacity {
        pub(super) used: AtomicUsize,
        pub(super) max: AtomicUsize,
        pub(super) retired: AtomicBool,
    }
    struct Permit(Arc<Capacity>);
    impl Drop for Permit {
        fn drop(&mut self) {
            self.0.used.fetch_sub(1, SeqCst);
        }
    }

    #[derive(Clone)]
    pub(crate) struct Entry {
        tx: Sender<Job>,
        cap: Arc<Capacity>,
        reusable: bool,
    }
    impl Entry {
        pub(super) fn open(
            limit: usize,
            reusable: bool,
        ) -> Result<(Self, Reservation, Receiver<Job>)> {
            let (tx, rx) = async_channel::bounded(limit);
            let cap = Arc::new(Capacity::default());
            cap.max.store(limit, SeqCst);
            let entry = Entry { tx, cap, reusable };
            let reservation = entry
                .reserve_initial()
                .ok_or(Error::new(ErrorKind::NotSent))?;
            Ok((entry, reservation, rx))
        }
        pub(super) fn capacity(&self) -> Arc<Capacity> {
            Arc::clone(&self.cap)
        }

        pub fn closed(&self) -> bool {
            self.tx.is_closed()
        }
        fn available(&self) -> bool {
            !self.tx.is_closed() && !self.cap.retired.load(SeqCst)
        }
        pub fn idle(&self) -> bool {
            self.cap.used.load(SeqCst) == 0
        }
        pub fn reserve(&self) -> Option<Reservation> {
            if !self.reusable {
                return None;
            }
            self.reserve_initial()
        }
        fn reserve_initial(&self) -> Option<Reservation> {
            if !self.available() {
                return None;
            }
            let mut n = self.cap.used.load(SeqCst);
            loop {
                if n >= self.cap.max.load(SeqCst) {
                    return None;
                }
                match self
                    .cap
                    .used
                    .compare_exchange_weak(n, n + 1, SeqCst, SeqCst)
                {
                    Ok(_) => break,
                    Err(current) => n = current,
                }
            }
            Some(Reservation(
                self.clone(),
                Arc::new(Permit(Arc::clone(&self.cap))),
            ))
        }
    }
    pub(crate) struct Reservation(Entry, Arc<Permit>);
    pub(crate) struct Head {
        pub upload_complete: Arc<AtomicBool>,
        pub status: StatusCode,
        pub headers: HeaderMap,
        pub request_headers: HeaderMap,
        pub protocol: Protocol,
    }
    impl Reservation {
        pub async fn start(
            self,
            req: Request,
            end: Instant,
            pipe: Arc<Pipe>,
        ) -> Result<(Head, Reader)> {
            let (tx, rx) = async_channel::bounded(1);
            let body = Incoming {
                pipe: Arc::clone(&pipe),
                _permit: Arc::clone(&self.1),
            };
            self.0
                .tx
                .try_send(Job {
                    req,
                    end,
                    tx,
                    pipe,
                    _permit: self.1,
                })
                .map_err(|_| Error::new(ErrorKind::NotSent).unprocessed())?;
            let head = rx
                .recv()
                .await
                .map_err(|_| Error::new(ErrorKind::Transport))??;
            Ok((head, Box::new(body)))
        }
    }
    impl Job {
        pub(super) fn reject(self, error: Error) {
            drop(self.tx.try_send(Err(error.unprocessed())));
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
        pub(super) end: Instant,
        pub(super) tx: Sender<Result<Head>>,
        pub(super) pipe: Arc<Pipe>,
        _permit: Arc<Permit>,
    }
    #[derive(Default)]
    struct Buffer {
        bytes: VecDeque<u8>,
        done: Option<Result<()>>,
    }
    #[derive(Default)]
    pub(crate) struct Pipe {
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

struct Exchange<Upload> {
    job: Job,
    upload: Option<(Upload, Reader)>,
    left: Option<u64>,
    // Bytes ahead of the end of this body in the shared output queue.
    queued: Option<usize>,
    complete: Arc<AtomicBool>,
    success: bool,
    chunk: Vec<u8>,
    pos: usize,
    waiting: Option<Instant>,
    head_end: Instant,
    idle_end: Instant,
    answered: bool,
    stopped: bool,
}
impl<Upload: Copy> Exchange<Upload> {
    fn new(mut job: Job, upload: Option<Upload>, now: Instant, cfg: &Config) -> Self {
        let left = job.req.body.length;
        let upload = upload.map(|id| {
            (
                id,
                std::mem::replace(&mut job.req.body, Body::empty()).open(),
            )
        });
        let waiting =
            (upload.is_some() && job.req.expect_continue).then(|| after(now, cfg.continue_timeout));
        let head_end = after(now, job.req.head_timeout.unwrap_or(cfg.head_timeout));
        Self {
            job,
            left,
            queued: None,
            success: false,
            complete: Arc::new(AtomicBool::new(upload.is_none())),
            upload,
            chunk: Vec::new(),
            pos: 0,
            waiting,
            head_end,
            idle_end: after(now, cfg.idle_timeout),
            answered: false,
            stopped: false,
        }
    }

    // Ready(Ok(0)) means the upload finished. A blocked window is Pending.
    fn poll_upload(
        &mut self,
        cx: &mut Context<'_>,
        wire: &mut impl Engine<Upload = Upload>,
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
            && !self.complete.load(SeqCst)
        {
            self.queued = Some(wire.output().len());
        }
        if self.chunk.is_empty() {
            self.upload = None;
        }
        Poll::Ready(Ok(n))
    }

    fn written(&mut self, n: usize) {
        if let Some(queued) = &mut self.queued {
            *queued = queued.saturating_sub(n);
            if *queued == 0 {
                self.complete.store(true, SeqCst);
                self.queued = None;
            }
        }
    }

    fn head(&mut self, protocol: Protocol, status: u16, headers: HeaderMap) -> Result<()> {
        let status = StatusCode::from_u16(status).map_err(|_| Error::new(ErrorKind::Protocol))?;
        if matches!(
            straumr_http_core::status_class(status.as_u16()),
            None | Some(straumr_http_core::StatusClass::Informational)
        ) || self.answered
        {
            return Err(Error::new(ErrorKind::Protocol));
        }
        self.answered = true;
        self.success = status.is_success();
        if self.upload.is_some() && (self.waiting.is_some() || !status.is_success()) {
            self.upload = None;
            self.stopped = true;
            self.waiting = None;
        }
        let sent = self.job.tx.try_send(Ok(Head {
            upload_complete: Arc::clone(&self.complete),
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
    fn deadline(&self) -> (Instant, ErrorKind) {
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
    Interim(u16),
    Head {
        status: u16,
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
    Exchange(K, ExchangeEvent<'a>),
}

trait Engine: Send + 'static {
    type Key: Copy + Ord + Send;
    type Upload: Copy + Send;
    const PROTOCOL: Protocol;
    fn limit(&self) -> usize;
    fn retired(&self) -> bool;
    fn reusable(&self) -> bool {
        true
    }
    // On an exclusive wire every read or write advances the same exchange.
    // Its unread pipe also bounds how far the pump may read ahead.
    fn exclusive(&self) -> Option<(Self::Key, usize)> {
        None
    }
    fn stream(_key: Self::Key) -> Option<StreamId> {
        None
    }
    fn begin(&mut self, request: &Request) -> Result<(Self::Key, Option<Self::Upload>)>;
    fn send(&mut self, upload: Self::Upload, bytes: &[u8]) -> Result<usize>;
    fn reset(&mut self, key: Self::Key);
    fn stop_upload(&mut self) {}
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Instant) -> Result<usize>;
    fn poll(&mut self, idle: bool) -> Result<Step<'_, Self::Key>>;
    fn response_end(&mut self) -> Result<()> {
        Ok(())
    }
    fn tick(&mut self, _now: Instant) -> Result<Option<Instant>> {
        Ok(None)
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

// HTTP/1 and HeaderValue accept the same field-value bytes. HTTP/2's
// field-section validation is separate from conversion into the public
// HeaderMap, which also enforces representational limits.
fn headers<'a>(items: impl Iterator<Item = (&'a [u8], &'a [u8])>) -> Result<HeaderMap> {
    let mut h = HeaderMap::new();
    for (k, v) in items {
        h.try_append(
            HeaderName::from_bytes(k)
                .map_err(|e| Error::with_source(crate::ErrorKind::Protocol, e))?,
            HeaderValue::from_bytes(v)
                .map_err(|e| Error::with_source(crate::ErrorKind::Protocol, e))?,
        )
        .map_err(|_| Error::new(ErrorKind::Limit))?;
    }
    Ok(h)
}

struct Session<E: Engine> {
    wire: Box<E>,
    active: BTreeMap<E::Key, Exchange<E::Upload>>,
    cfg: Arc<Config>,
    cap: Arc<Capacity>,
    empty_since: Option<Instant>,
    turn: Option<E::Key>,
}

impl<E: Engine> Session<E> {
    fn update_capacity(&self) {
        if self.wire.retired() {
            self.cap.retired.store(true, SeqCst);
        }
        self.cap.max.store(self.wire.limit(), SeqCst);
    }
    fn admit(&mut self, job: Job, now: Instant) {
        if job.tx.is_closed() {
            if self.active.is_empty() {
                self.empty_since = Some(now);
            }
            return;
        }
        if now >= job.end || self.cap.retired.load(SeqCst) {
            if self.active.is_empty() {
                self.empty_since = Some(now);
            }
            let error = if now >= job.end {
                Error::new(ErrorKind::TotalTimeout)
            } else {
                Error::new(ErrorKind::NotSent)
            };
            job.reject(error);
            return;
        }
        let (key, upload) = match self.wire.begin(&job.req) {
            Ok(k) => k,
            Err(e) => {
                if self.active.is_empty() {
                    self.empty_since = Some(now);
                }
                self.update_capacity();
                job.reject(e);
                return;
            }
        };
        if let Some(stream) = E::stream(key) {
            job.pipe.stream.get_or_init(|| stream);
        }
        self.active
            .insert(key, Exchange::new(job, upload, now, &self.cfg));
    }
    fn end(&mut self, key: E::Key, result: Result<()>, now: Instant) {
        if let Some(x) = self.active.remove(&key) {
            let result = if result.is_ok() && x.success && !x.complete.load(SeqCst) {
                Err(Error::new(ErrorKind::Upload))
            } else {
                result
            };
            if result.is_err() || x.stopped || x.upload.is_some() {
                self.wire.reset(key);
            }
            if self.active.is_empty() {
                self.empty_since = Some(now);
                if self.cfg.idle_pool.is_none() {
                    self.cap.retired.store(true, SeqCst);
                }
            }
            self.update_capacity();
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
                Step::Control => {
                    self.update_capacity();
                    continue;
                }
                Step::Exchange(key, event) => (key, event),
            };
            let Some(x) = self.active.get_mut(&key) else {
                continue;
            };
            x.idle_end = after(now, self.cfg.idle_timeout);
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
                    self.end(key, Err(error), now);
                    continue;
                }
            };
            if end {
                self.wire.response_end()?;
                self.end(key, Ok(()), now);
            }
        }
        self.update_capacity();
        Ok(())
    }
    fn tick(&mut self, now: Instant) -> Result<Option<Instant>> {
        let mut next = after(now, self.cfg.total_timeout.max(Duration::from_secs(1)));
        if let Some(deadline) = self.wire.tick(now)? {
            next = next.min(deadline);
        }
        let mut failed = Vec::new();
        for (&key, x) in &mut self.active {
            let pipe = &x.job.pipe;
            let n = pipe.released.swap(0, SeqCst);
            if n > 0 {
                self.wire.release(key, n);
                x.idle_end = after(now, self.cfg.idle_timeout);
            }
            let (deadline, error) = x.deadline();
            if pipe.cancel.load(SeqCst) || now >= deadline {
                failed.push((key, Error::new(error)));
                continue;
            }
            next = next.min(deadline);
            if let Some(wait) = x.waiting {
                if now >= wait {
                    x.waiting = None;
                } else {
                    next = next.min(wait);
                }
            }
        }
        for (k, e) in failed {
            self.end(k, Err(e), now);
        }
        if self.active.is_empty() {
            if self.cap.retired.load(SeqCst)
                || !self.wire.reusable() && self.cap.used.load(SeqCst) == 0
            {
                return Ok(None);
            }
            if let (Some(start), Some(pool)) = (self.empty_since, self.cfg.idle_pool) {
                let expiry = after(start, pool.timeout.get());
                if now >= expiry {
                    return Ok(None);
                }
                next = next.min(expiry);
            }
        }
        Ok(Some(next))
    }

    fn uploads(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let mut changed = false;
        let mut failed = Vec::new();
        // Start after the last writer. A continuously ready first stream
        // must not monopolize the connection window or output budget.
        // Each active exchange owns a permit, and the permit cap is at most
        // STREAMS. Keep the snapshot on the stack for the upload hot path.
        let Some(&start) = self.active.keys().next() else {
            return false;
        };
        let mut order = [start; STREAMS];
        let mut count = 0;
        for &key in self.active.keys() {
            order[count] = key;
            count += 1;
        }
        let keys = &mut order[..count];
        if let Some(turn) = self.turn {
            let first = keys.partition_point(|k| *k <= turn);
            keys.rotate_left(first);
        }
        for &key in keys.iter() {
            let x = self.active.get_mut(&key).unwrap();
            x.job.pipe.pump.register(cx.waker());
            if x.job.pipe.cancel.load(SeqCst) {
                changed = true;
                continue;
            }
            match x.poll_upload(cx, &mut *self.wire) {
                Poll::Ready(Ok(n)) => {
                    changed = true;
                    if n > 0 {
                        self.turn = Some(key);
                        x.idle_end = after(now, self.cfg.idle_timeout);
                    }
                }
                Poll::Ready(Err(e)) => failed.push((key, e)),
                Poll::Pending => {}
            }
        }
        for (key, error) in failed {
            self.end(key, Err(error), now);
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
            x.idle_end = after(now, self.cfg.idle_timeout);
        }
    }
}

pub(super) fn spawn(
    transport: Transport,
    cfg: Arc<Config>,
    driver: Driver,
    admission: async_lock::SemaphoreGuardArc,
) -> Result<(Entry, Reservation)> {
    match transport.protocol {
        Protocol::Http1 => {
            let wire = http1::H1Engine::new(&cfg, transport.forward)?;
            launch(wire, transport.io, cfg, driver, admission)
        }
        Protocol::Http2 if transport.forward.is_some() => Err(Error::new(ErrorKind::Invalid)),
        Protocol::Http2 => {
            let wire = http2::H2Engine::new(&cfg, cfg.clock.now_on(driver));
            launch(wire, transport.io, cfg, driver, admission)
        }
    }
}

fn launch<E: Engine>(
    wire: E,
    io: Box<dyn Duplex>,
    cfg: Arc<Config>,
    driver: Driver,
    admission: async_lock::SemaphoreGuardArc,
) -> Result<(Entry, Reservation)> {
    let (entry, reservation, rx) = Entry::open(wire.limit(), wire.reusable())?;
    let session = Session {
        wire: Box::new(wire),
        active: BTreeMap::new(),
        cfg,
        cap: entry.capacity(),
        empty_since: None,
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
    let mut timer = None;
    let mut buf = vec![0; BODY_BLOCK];
    let mut flush = false;
    let result: Result<()> = std::future::poll_fn(|cx| {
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
                s.wire.before_write()?;
                match Pin::new(&mut io).poll_write(cx, s.wire.output()) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero).into()));
                    }
                    Poll::Ready(Err(e)) => {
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
                let (deadline, sleep) =
                    timer.get_or_insert_with(|| (next, s.cfg.clock.sleep_on(next, driver)));
                if *deadline != next {
                    *deadline = next;
                    *sleep = s.cfg.clock.sleep_on(next, driver);
                }
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                timer = None;
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
    s.cap.retired.store(true, SeqCst);
    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpConnectionRetired);
    rx.close();
    while let Ok(job) = rx.try_recv() {
        job.reject(Error::new(ErrorKind::NotSent));
    }
    for x in s.active.into_values() {
        x.job.finish(x.answered, result.clone());
    }
}
