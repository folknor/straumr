//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::{
    body::Reader,
    h2::{
        ErrorCode,
        conn::{self, Event},
        frame::StreamId,
    },
};
use async_channel::{Receiver, Sender};
use futures_lite::{AsyncRead, AsyncWrite, Stream};
use futures_util::task::AtomicWaker;
use std::{
    collections::{BTreeMap, VecDeque},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll},
};

use crate::limits::{BODY_BLOCK, PUMP_STEPS_PER_POLL, STREAMS};
const H1: StreamId = StreamId::ZERO;

#[derive(Default)]
struct Capacity {
    used: AtomicUsize,
    max: AtomicUsize,
    retired: AtomicBool,
}
struct Permit(Arc<Capacity>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, SeqCst);
    }
}

#[derive(Clone)]
pub(super) struct Entry {
    tx: Sender<Job>,
    cap: Arc<Capacity>,
    protocol: Protocol,
    reusable: bool,
}
impl Entry {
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
            Arc::new(Permit(std::sync::Arc::<_>::clone(&self.cap))),
        ))
    }
}
pub(super) struct Reservation(Entry, Arc<Permit>);
pub(super) struct Head {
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
            pipe: std::sync::Arc::<_>::clone(&pipe),
            _permit: std::sync::Arc::<_>::clone(&self.1),
        };
        self.0
            .tx
            .try_send(Job {
                req,
                end,
                tx,
                pipe,
                _permit: self.1,
                protocol: self.0.protocol,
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
    fn reject(self, error: Error) {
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
struct Job {
    req: Request,
    end: Instant,
    tx: Sender<Result<Head>>,
    pipe: Arc<Pipe>,
    _permit: Arc<Permit>,
    protocol: Protocol,
}
#[derive(Default)]
struct Buffer {
    bytes: VecDeque<u8>,
    done: Option<Result<()>>,
}
#[derive(Default)]
pub(super) struct Pipe {
    // Publish the stream to the caller as soon as it is assigned. The
    // caller's total deadline can win before the response head arrives.
    pub(super) stream: std::sync::OnceLock<StreamId>,
    // Updated under data's lock. The pump only reads this as a snapshot.
    buffered: std::sync::atomic::AtomicUsize,
    released: std::sync::atomic::AtomicUsize,
    // A poisoned buffer fails the exchange instead of returning partial data.
    data: Mutex<Buffer>,
    cancel: AtomicBool,
    reader: AtomicWaker,
    pump: AtomicWaker,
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

#[derive(Clone, Copy)]
enum Upload {
    One(h1::BodyToken),
    Two(StreamId),
}

struct Exchange {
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
    saw_informational: bool,
    answered: bool,
    stopped: bool,
}
impl Exchange {
    fn finish(self, result: Result<()>) {
        let pipe = std::sync::Arc::<_>::clone(&self.job.pipe);
        if !self.answered {
            let error = result
                .as_ref()
                .err()
                .cloned()
                .unwrap_or_else(|| Error::new(ErrorKind::Protocol));
            drop(self.job.tx.try_send(Err(error)));
        }
        if let Ok(mut data) = pipe.data.lock() {
            data.done = Some(result);
        }
        drop(self);
        pipe.reader.wake();
    }
    fn head(&mut self, status: u16, headers: HeaderMap) -> Result<()> {
        let status = StatusCode::from_u16(status).map_err(|_| Error::new(ErrorKind::Protocol))?;
        if matches!(
            h1::status_class(status.as_u16()),
            None | Some(h1::StatusClass::Informational)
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
            upload_complete: std::sync::Arc::<_>::clone(&self.complete),
            status,
            headers,
            protocol: self.job.protocol,
            request_headers: std::mem::take(&mut self.job.req.headers),
        }));
        if matches!(sent, Err(async_channel::TrySendError::Full(_))) {
            return Err(Error::new(ErrorKind::Protocol));
        }
        Ok(())
    }
    fn data(&mut self, bytes: &[u8]) -> Result<()> {
        let pipe = &self.job.pipe;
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

enum Wire {
    One(Box<h1::ClientConn>, Vec<u8>, usize),
    Two(Box<conn::ClientConn>),
}
impl Wire {
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Instant) -> Result<usize> {
        match self {
            // The peer may close a keep-alive connection between requests.
            // Any actual response bytes still require an active exchange.
            Self::One(..) if idle && !bytes.is_empty() => Err(Error::new(ErrorKind::Protocol)),
            Self::One(c, _, _) if bytes.is_empty() => {
                if !idle {
                    c.feed_eof();
                }
                Ok(0)
            }
            Self::One(c, _, _) => Ok(c.feed(bytes)),
            Self::Two(_) if bytes.is_empty() => Err(Error::new(ErrorKind::Truncated)),
            Self::Two(c) => {
                c.set_time(now);
                Ok(c.feed(bytes))
            }
        }
    }
    fn output(&self) -> &[u8] {
        match self {
            Self::One(_, out, sent) => &out[*sent..],
            Self::Two(c) => c.output(),
        }
    }
    fn consume(&mut self, n: usize) {
        match self {
            Self::One(_, out, sent) => {
                *sent += n;
                if *sent == out.len() {
                    out.clear();
                    *sent = 0;
                } else if *sent >= out.len() - *sent {
                    out.drain(..*sent);
                    *sent = 0;
                }
            }
            Self::Two(c) => c.consume_output(n),
        }
    }
    fn reset(&mut self, key: StreamId) {
        if let Self::Two(c) = self {
            c.reset(key, ErrorCode::CANCEL);
        }
    }
    fn begin(
        &mut self,
        r: &Request,
        forward: Option<&dyn ForwardProxy>,
    ) -> Result<(StreamId, Option<Upload>)> {
        let host = crate::transport::authority(&r.url);
        let path = &r.url[url::Position::BeforePath..url::Position::AfterQuery];
        let empty = r.body.is_empty();
        let length = r
            .body
            .length
            .filter(|_| !empty || matches!(r.method, Method::POST | Method::PUT | Method::PATCH));
        match self {
            Self::One(c, out, _) => {
                let target = if forward.is_some() {
                    r.url.as_str()
                } else {
                    path
                };
                let mut head = h1::Request::new(r.method.as_str(), target).header("host", host);
                if let Some(proxy) = forward {
                    head = head.close();
                    if let Some(value) = proxy.try_authorization(r.method.as_str(), target)? {
                        head = head.header("proxy-authorization", value.as_bytes());
                    }
                }
                for (k, v) in &r.headers {
                    head = head.header(k.as_str(), v.as_bytes());
                }
                if !empty {
                    // HTTP/1 can omit framing for an empty request body.
                    head = match length {
                        Some(n) => head.content_length(n),
                        None => head.chunked(),
                    };
                    if r.expect_continue {
                        head = head.expect_continue();
                    }
                }
                let token = c
                    .send_request(&head, out)
                    .map_err(|e| Error::with_source(crate::ErrorKind::Invalid, e))?;
                Ok((H1, token.map(Upload::One)))
            }
            Self::Two(c) => {
                let mut fields: Vec<_> = r
                    .headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_bytes()))
                    .collect();
                let len;
                if let Some(n) = length {
                    len = n.to_string();
                    fields.push(("content-length", len.as_bytes()));
                }
                if !empty && r.expect_continue {
                    fields.push(("expect", b"100-continue"));
                }
                let sensitive: Vec<_> = r.headers.iter().map(|(_, v)| v.is_sensitive()).collect();
                let key = c
                    .send_request_sensitive(
                        &conn::RequestParts {
                            method: r.method.as_str(),
                            scheme: if r.url.scheme() == "https" {
                                conn::Scheme::Https
                            } else {
                                conn::Scheme::Http
                            },
                            authority: host,
                            path,
                            fields: &fields,
                        },
                        empty,
                        &sensitive,
                    )
                    .map_err(|e| {
                        let kind = match e {
                            conn::SendError::Busy
                            | conn::SendError::GoingAway
                            | conn::SendError::Closed => crate::ErrorKind::NotSent,
                            _ => crate::ErrorKind::Invalid,
                        };
                        Error::with_source(kind, e)
                    })?;
                Ok((key, (!empty).then_some(Upload::Two(key))))
            }
        }
    }
    fn send(&mut self, upload: Upload, bytes: &[u8]) -> Result<usize> {
        match (self, upload) {
            (Self::One(c, out, _), Upload::One(token)) => {
                if bytes.is_empty() {
                    c.end_body(token, out)
                } else {
                    c.send_body(token, bytes, out)
                }
                .map_err(|_| Error::new(ErrorKind::Upload))?;
                Ok(bytes.len())
            }
            (Self::Two(c), Upload::Two(key)) => c
                .send_data(key, bytes, bytes.is_empty())
                .map_err(|_| Error::new(ErrorKind::Upload)),
            _ => Err(Error::new(ErrorKind::Upload)),
        }
    }
}

struct Session {
    wire: Wire,
    forward: Option<Box<dyn ForwardProxy>>,
    forward_head: usize,
    wrote_head: bool,
    active: BTreeMap<StreamId, Exchange>,
    cfg: Arc<Config>,
    cap: Arc<Capacity>,
    quiet: Instant,
    empty_since: Option<Instant>,
    ping_end: Option<Instant>,
    sequence: u64,
    probe_bytes: usize,
    turn: StreamId,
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
impl Session {
    fn admit(&mut self, mut job: Job, now: Instant) {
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
        if self.forward.is_some() && job.req.url.scheme() != "http" {
            job.reject(Error::new(ErrorKind::Invalid));
            self.cap.retired.store(true, SeqCst);
            return;
        }
        let (key, upload) = match self.wire.begin(&job.req, self.forward.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                if self.active.is_empty() {
                    self.empty_since = Some(now);
                }
                job.reject(e);
                return;
            }
        };
        if job.protocol == Protocol::Http2 {
            job.pipe.stream.get_or_init(|| key);
        }
        if self.forward.is_some() {
            self.forward_head = self.wire.output().len();
        }
        let left = job.req.body.length;
        let upload = upload.map(|id| {
            (
                id,
                std::mem::replace(&mut job.req.body, Body::empty()).open(),
            )
        });
        let waiting = (upload.is_some() && job.req.expect_continue)
            .then(|| after(now, self.cfg.continue_timeout));
        let head_end = after(now, job.req.head_timeout.unwrap_or(self.cfg.head_timeout));
        self.active.insert(
            key,
            Exchange {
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
                idle_end: after(now, self.cfg.idle_timeout),
                saw_informational: false,
                answered: false,
                stopped: false,
            },
        );
    }
    fn end(&mut self, key: StreamId, result: Result<()>, now: Instant) {
        if let Some(x) = self.active.remove(&key) {
            let result = if result.is_ok() && x.success && !x.complete.load(SeqCst) {
                Err(Error::new(ErrorKind::Upload))
            } else {
                result
            };
            if result.is_err() || x.stopped || x.upload.is_some() {
                self.wire.reset(key);
                if key == H1 {
                    self.cap.retired.store(true, SeqCst);
                }
            }
            if self.active.is_empty() {
                self.empty_since = Some(now);
                if self.cfg.idle_pool.is_none() {
                    self.cap.retired.store(true, SeqCst);
                }
            }
            x.finish(result);
        }
    }
    fn received(&mut self, mut bytes: &[u8], now: Instant) -> Result<()> {
        self.quiet = now;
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
            let mut done = None;
            let mut failure = None;
            match &mut self.wire {
                Wire::One(c, out, sent) => {
                    let Some(x) = self.active.get_mut(&H1) else {
                        return Ok(());
                    };
                    x.idle_end = after(now, self.cfg.idle_timeout);
                    match c.poll().map_err(|e| {
                        let kind = match e {
                            h1::HttpError::UnexpectedEof => crate::ErrorKind::Truncated,
                            h1::HttpError::TooManyInterim => crate::ErrorKind::Limit,
                            _ => crate::ErrorKind::Protocol,
                        };
                        Error::with_source(kind, e)
                    })? {
                        h1::ClientEvent::NeedInput => break,
                        h1::ClientEvent::Continue => x.waiting = None,
                        h1::ClientEvent::Response(r) => {
                            if let Some(mut proxy) = self.forward.take() {
                                self.cap.retired.store(true, SeqCst);
                                let challenges: Vec<&[u8]> = r
                                    .headers()
                                    .filter(|(k, _)| k.eq_ignore_ascii_case("proxy-authenticate"))
                                    .map(|(_, v)| v)
                                    .collect();
                                proxy.response(
                                    StatusCode::from_u16(r.status())
                                        .map_err(|_| Error::new(ErrorKind::Protocol))?,
                                    &challenges,
                                )?;
                            }
                            x.head(
                                r.status(),
                                headers(r.headers().map(|(k, v)| (k.as_bytes(), v)))?,
                            )?;
                            if x.stopped {
                                out.clear();
                                *sent = 0;
                            }
                        }
                        h1::ClientEvent::Body(b) => x.data(b)?,
                        h1::ClientEvent::ResponseEnd => {
                            if !c.remaining_input().is_empty() {
                                return Err(Error::new(ErrorKind::Protocol));
                            }
                            if !c.is_reusable() || !out.is_empty() {
                                self.cap.retired.store(true, SeqCst);
                            }
                            done = Some(H1);
                        }
                        _ => return Err(Error::new(ErrorKind::Protocol)),
                    }
                }
                Wire::Two(c) => {
                    let Some(event) = c
                        .poll()
                        .map_err(|e| Error::with_source(crate::ErrorKind::Protocol, e))?
                    else {
                        break;
                    };
                    let key = match event {
                        Event::Response { stream, .. }
                        | Event::Data { stream, .. }
                        | Event::Trailers { stream, .. }
                        | Event::Informational { stream, .. }
                        | Event::Rejected { stream, .. }
                        | Event::Reset { stream, .. } => stream,
                        Event::GoAway { .. } => {
                            straumr_diagnostics::report!(straumr_diagnostics::Event::HttpGoAway);
                            self.cap.retired.store(true, SeqCst);
                            continue;
                        }
                        _ => continue,
                    };
                    let Some(x) = self.active.get_mut(&key) else {
                        continue;
                    };
                    x.idle_end = after(now, self.cfg.idle_timeout);
                    match event {
                        Event::Response {
                            status,
                            fields,
                            end_stream,
                            ..
                        } => {
                            x.head(
                                status,
                                // The engine validates a single leading :status
                                // before emitting Event::Response.
                                headers(fields.iter().skip(1).map(|f| (f.name, f.value)))?,
                            )?;
                            if end_stream {
                                done = Some(key);
                            }
                        }
                        Event::Informational { status, .. } => {
                            x.saw_informational = true;
                            if status == 100 {
                                x.waiting = None;
                            }
                        }
                        Event::Data {
                            data, end_stream, ..
                        } => {
                            x.data(data)?;
                            if end_stream {
                                done = Some(key);
                            }
                        }
                        Event::Trailers { .. } => done = Some(key),
                        Event::Rejected { reason, .. } => {
                            let kind = match reason {
                                conn::Rejection::TooManyInterim => crate::ErrorKind::Limit,
                                _ => crate::ErrorKind::Protocol,
                            };
                            failure = Some((key, Error::with_source(kind, reason)));
                        }
                        Event::Reset { code, remote, .. } => {
                            failure = Some((
                                key,
                                if remote
                                    && !x.answered
                                    && !x.saw_informational
                                    && code == ErrorCode::REFUSED_STREAM
                                {
                                    Error::new(ErrorKind::Refused).unprocessed()
                                } else {
                                    Error::new(ErrorKind::Reset(code))
                                },
                            ));
                        }
                        _ => {}
                    }
                }
            }
            if let Some((key, e)) = failure {
                self.end(key, Err(e), now);
            }
            if let Some(key) = done {
                self.end(key, Ok(()), now);
            }
        }
        if let Wire::Two(c) = &self.wire {
            if !c.awaiting_ping() {
                self.ping_end = None;
            }
            self.cap.max.store(
                self.cfg.limits.h2_streams.min(c.stream_limit() as usize),
                SeqCst,
            );
        }
        Ok(())
    }
    fn tick(&mut self, now: Instant) -> Result<Option<Instant>> {
        let mut next = after(now, self.cfg.total_timeout.max(Duration::from_secs(1)));
        if let Wire::Two(c) = &mut self.wire
            && let Some(interval) = self.cfg.ping_interval
        {
            if self.ping_end.is_none() && now >= after(self.quiet, interval.get()) {
                self.sequence = self.sequence.wrapping_add(1);
                if c.ping(self.sequence.to_be_bytes()) {
                    self.probe_bytes = c.output().len();
                    self.ping_end = Some(after(now, self.cfg.ping_timeout));
                }
            }
            if self.ping_end.is_some_and(|t| now >= t) {
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpPingTimeout);
                return Err(Error::new(ErrorKind::PingTimeout));
            }
            next = next.min(
                self.ping_end
                    .unwrap_or_else(|| after(self.quiet, interval.get())),
            );
        }
        let mut failed = Vec::new();
        for (&key, x) in &mut self.active {
            let pipe = &x.job.pipe;
            let n = pipe.released.swap(0, SeqCst);
            if n > 0 {
                if let Wire::Two(c) = &mut self.wire {
                    c.release(key, n);
                }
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
                || self.forward.is_some() && self.cap.used.load(SeqCst) == 0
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
}

impl Session {
    fn uploads(&mut self, cx: &mut Context<'_>, now: Instant) -> bool {
        let mut changed = false;
        let mut failed = Vec::new();
        // Start after the last writer. A continuously ready first stream
        // must not monopolize the connection window or output budget.
        // Each active exchange owns a permit, and the permit cap is at most
        // STREAMS. Keep the snapshot on the stack for the upload hot path.
        let mut order = [H1; STREAMS];
        let mut count = 0;
        for &key in self.active.keys() {
            order[count] = key;
            count += 1;
        }
        let keys = &mut order[..count];
        let first = keys.partition_point(|k| *k <= self.turn);
        keys.rotate_left(first);
        for &key in keys.iter() {
            let x = self.active.get_mut(&key).unwrap();
            x.job.pipe.pump.register(cx.waker());
            if x.job.pipe.cancel.load(SeqCst) {
                changed = true;
                continue;
            }
            let Some((upload, r)) = &mut x.upload else {
                continue;
            };
            if x.waiting.is_some() || self.wire.output().len() >= BODY_BLOCK {
                continue;
            }
            if x.pos == x.chunk.len() {
                x.chunk.resize(BODY_BLOCK, 0);
                match Pin::new(r).poll_read(cx, &mut x.chunk) {
                    Poll::Ready(Ok(n)) => {
                        x.chunk.truncate(n);
                        x.pos = 0;
                    }
                    Poll::Pending => {
                        x.chunk.clear();
                        x.pos = 0;
                        continue;
                    }
                    Poll::Ready(Err(_)) => {
                        failed.push(key);
                        continue;
                    }
                }
            }
            match self.wire.send(*upload, &x.chunk[x.pos..]) {
                Ok(n) => {
                    if let Some(left) = &mut x.left {
                        *left -= n as u64;
                    }
                    if (x.left == Some(0) || x.chunk.is_empty())
                        && x.queued.is_none()
                        && !x.complete.load(SeqCst)
                    {
                        x.queued = Some(self.wire.output().len());
                    }
                    if x.chunk.is_empty() {
                        x.upload = None;
                        changed = true;
                    }
                    if n > 0 {
                        self.turn = key;
                        x.pos += n;
                        changed = true;
                        x.idle_end = after(now, self.cfg.idle_timeout);
                    }
                }
                Err(_) => failed.push(key),
            }
        }
        for key in failed {
            self.end(key, Err(Error::new(ErrorKind::Upload)), now);
            changed = true;
        }
        changed
    }
    fn readable(&self) -> bool {
        self.active
            .get(&H1)
            .is_none_or(|x| x.job.pipe.buffered.load(SeqCst) < self.cfg.limits.h1_read_ahead)
    }
}

pub(super) fn spawn(
    transport: Transport,
    cfg: Arc<Config>,
    driver: Driver,
    admission: async_lock::SemaphoreGuardArc,
) -> Result<(Entry, Reservation)> {
    if transport.forward.is_some() && transport.protocol != Protocol::Http1 {
        return Err(Error::new(ErrorKind::Invalid));
    }
    let protocol = transport.protocol;
    let (tx, rx) = async_channel::bounded(cfg.limits.h2_streams);
    let cap = Arc::new(Capacity::default());
    cap.max.store(
        if protocol == Protocol::Http1 {
            1
        } else {
            cfg.limits.h2_streams
        },
        SeqCst,
    );
    let wire = match protocol {
        Protocol::Http1 => Wire::One(
            Box::new(h1::ClientConn::with_limits(
                h1::Limits::new()
                    .with_max_body(u64::MAX)
                    .try_with_max_header_bytes(cfg.limits.h1_response_head_bytes)
                    .map_err(|_| Error::new(ErrorKind::Invalid))?
                    .try_with_max_headers(cfg.limits.h1_response_fields)
                    .map_err(|_| Error::new(ErrorKind::Invalid))?
                    .with_max_interim(cfg.limits.interim),
            )),
            Vec::new(),
            0,
        ),
        Protocol::Http2 => Wire::Two(Box::new(conn::ClientConn::new(
            conn::Config::new()
                .stream_window(65535)
                .connection_window(1 << 23)
                .adaptive_window(true)
                .max_interim(cfg.limits.interim)
                .max_header_list_size(cfg.limits.h2_response_header_list_size),
        ))),
    };
    let now = cfg.clock.now_on(driver);
    let entry = Entry {
        tx,
        cap: std::sync::Arc::<_>::clone(&cap),
        protocol,
        reusable: transport.forward.is_none(),
    };
    let reservation = entry
        .reserve_initial()
        .ok_or(Error::new(ErrorKind::NotSent))?;
    let session = Session {
        forward: transport.forward,
        forward_head: 0,
        wrote_head: false,
        wire,
        active: BTreeMap::new(),
        cfg,
        cap: std::sync::Arc::<_>::clone(&cap),
        quiet: now,
        empty_since: None,
        ping_end: None,
        sequence: 0,
        probe_bytes: 0,
        turn: H1,
    };
    let task = async move {
        let _admission = admission;
        pump(session, transport.io, rx, driver).await;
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

async fn pump(mut s: Session, mut io: Box<dyn Duplex>, rx: Receiver<Job>, driver: Driver) {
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
                if s.forward_head > 0
                    && let Some(proxy) = &mut s.forward
                {
                    proxy.before_write().map_err(|e| {
                        if s.wrote_head {
                            Error::with_source(ErrorKind::Transport, e)
                        } else {
                            e.unprocessed()
                        }
                    })?;
                }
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
                        // Time queued behind a blocked upload counts, but a
                        // partial write toward the probe is still progress.
                        if s.probe_bytes != 0 && s.ping_end.is_some() {
                            s.probe_bytes = s.probe_bytes.saturating_sub(n);
                            s.ping_end = Some(after(now, s.cfg.ping_timeout));
                        }
                        s.wrote_head = true;
                        s.forward_head = s.forward_head.saturating_sub(n);
                        for x in s.active.values_mut() {
                            if let Some(queued) = &mut x.queued {
                                *queued = queued.saturating_sub(n);
                                if *queued == 0 {
                                    x.complete.store(true, SeqCst);
                                    x.queued = None;
                                }
                            }
                        }
                        s.wire.consume(n);
                        flush = true;
                        progress = true;
                        if let Some(x) = s.active.get_mut(&H1) {
                            x.idle_end = after(now, s.cfg.idle_timeout);
                        }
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
        x.finish(result.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_http1_accepts_eof_but_rejects_unsolicited_bytes() {
        let mut wire = Wire::One(Box::default(), Vec::new(), 0);
        let now = Instant::now();
        assert_eq!(
            wire.feed(b"x", true, now).unwrap_err().kind(),
            ErrorKind::Protocol
        );
        assert_eq!(wire.feed(b"", true, now).unwrap(), 0);
    }
}
