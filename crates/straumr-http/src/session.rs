//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::{
    body::Reader,
    client::Settings,
    limits::{
        EXCESS_TIME, FAREWELL_BYTES, FAREWELL_TIME, OFFER_TIME, OUTPUT_HIGH_WATER,
        PUMP_STEPS_PER_POLL, READ_BLOCK, UPLOAD_BLOCK,
    },
};
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll, Waker},
};
use straumr_base::{
    panics::{Contained, discard, to_each},
    wakers::wake,
};
use straumr_diagnostics::{HttpConnectionEnd, HttpFailure, HttpRetirement as Retirement};
use straumr_http_core::h2::{conn::PeerGoAway, frame::StreamId};
use straumr_time::{Asked, LAST_ANSWER_TIME, ask_past_loss};

mod home;
mod http1;
mod http2;
mod order;
pub(crate) use order::{Sequence, Stamp};
mod slots;
mod waiting;

pub(crate) use home::{Home, HomeId};

use pipe::{Bin, Capacity, Ending, Expiry, Job, JobId, Line, Next, Queued, Ready};
pub(crate) use pipe::{Entry, Head, Loss, Progress, Reservation};
pub(crate) use slots::{Slot, Slots};
use waiting::Calls;
pub(crate) use waiting::{Claim, Waiter, Waiting};

mod pipe;
mod submission;
pub(crate) use submission::{Prepared, Submission};

enum FinalByte {
    Producing,
    HeadOnly(usize),
    Queued(usize),
    Written,
}
impl FinalByte {
    fn pending(&self) -> Option<usize> {
        match self {
            Self::HeadOnly(n) | Self::Queued(n) => Some(*n),
            _ => None,
        }
    }
}

/// How much of one request the transport took, and the record that hears of it.
///
/// Byte positions relative to the shared output queue. Bytes preceding
/// this request (including HTTP/2 control frames) never count for it.
struct WriteSpan {
    ahead: usize,
    end: FinalByte,
    started: bool,
    progress: Arc<Progress>,
}

impl WriteSpan {
    fn advance(&mut self, n: usize) {
        self.started |= n > self.ahead;
        self.ahead = self.ahead.saturating_sub(n);
        if let FinalByte::HeadOnly(end) | FinalByte::Queued(end) = &mut self.end {
            *end = end.saturating_sub(n);
            if *end == 0 {
                self.end = FinalByte::Written;
                self.progress.complete();
            }
        }
    }
    /// Whether the next bytes to go out can tell more of the request.
    fn open(&self) -> bool {
        !self.started || self.end.pending().is_some()
    }
}

use straumr_http_core::ContinueState;

#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadStop {
    Active,
    WriterFailed,
    Declined,
    EarlyResponse,
    EarlyAfterFailure,
}
impl UploadStop {
    fn stopped(self) -> bool {
        matches!(
            self,
            Self::Declined | Self::EarlyResponse | Self::EarlyAfterFailure
        )
    }
    fn cut(self) -> bool {
        matches!(self, Self::WriterFailed | Self::EarlyAfterFailure)
    }
}

struct Exchange<Upload> {
    span: WriteSpan,
    job: Job,
    upload: Option<(Upload, crate::body::Producer)>,
    // Distance through the shared queue to the last pending byte of an
    // upload, including its head while the reader or window holds up DATA.
    tail: usize,
    final_status: Option<straumr_http_core::StatusClass>,
    chunk: Vec<u8>,
    pos: usize,
    /// The reader has given its end, and is not asked again.
    final_block: bool,
    expect: ContinueState,
    wait_until: Option<Deadline>,
    head_end: Deadline,
    idle_end: Deadline,
    /// Once the connection takes no more bytes: how long the answer is still waited for.
    /// See [`Session::die`].
    last_wait: Deadline,
    stop: UploadStop,
}
impl<Upload: Copy> Exchange<Upload> {
    fn new(
        mut job: Job,
        upload: Option<Upload>,
        now: Instant,
        cfg: &Config,
        head: std::ops::Range<usize>,
    ) -> Self {
        let span = WriteSpan {
            ahead: head.start,
            end: if upload.is_none() {
                FinalByte::HeadOnly(head.end)
            } else {
                FinalByte::Producing
            },
            started: false,
            progress: Arc::clone(&job.pipe().progress),
        };
        // With no upload the body is already complete, even while the head
        // waits to be written. Otherwise only the write that reaches the
        // end of this request can mark it complete alongside Dispatch::Sent.
        // The shared queue can empty between chunks or after a refusal.
        if upload.is_none() {
            job.pipe().progress.no_body();
        }
        let plan = job.req.head.upload;
        let upload = upload.zip(job.req.body.take());
        let expect = plan.map_or(ContinueState::Open, |plan| plan.expect);
        let wait_until =
            (expect == ContinueState::Waiting).then(|| Deadline::after(now, cfg.continue_timeout));
        let head_end = Deadline::after(now, job.req.head.head_timeout.unwrap_or(cfg.head_timeout));
        Self {
            job,
            span,
            tail: if upload.is_some() { head.end } else { 0 },
            final_status: None,
            upload,
            chunk: Vec::new(),
            pos: 0,
            final_block: false,
            expect,
            wait_until,
            head_end,
            idle_end: Deadline::after(now, cfg.idle_timeout),
            last_wait: Deadline::NEVER,
            stop: UploadStop::Active,
        }
    }

    fn success(&self) -> bool {
        self.final_status == Some(straumr_http_core::StatusClass::Success)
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
        if self.wait_until.is_some() || wire.output().len() >= OUTPUT_HIGH_WATER {
            return Poll::Pending;
        }
        let end = if self.final_status.is_some() {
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
        if self.pos == self.chunk.len() && !self.final_block {
            self.chunk.resize(UPLOAD_BLOCK, 0);
            self.pos = 0;
            // The reader is one caller's, and all others would go down with this task. After an
            // error it is not asked again.
            let chunk = &mut self.chunk;
            let poll = AssertUnwindSafe(|| reader.poll_block(cx, chunk));
            // panic: is dropped here, and its request fails.
            let read = catch_unwind(poll).unwrap_or_else(|panic| {
                discard(panic);
                Poll::Ready(Err(io::Error::other(crate::body::Panicked)))
            });
            match read {
                Poll::Ready(Ok(block)) => {
                    self.chunk.truncate(block.size);
                    self.final_block = block.last;
                }
                Poll::Pending => {
                    self.chunk.clear();
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(Error::request_body(e))),
            }
            // The caller can give up while its reader runs. Once HTTP/2
            // queues DATA, even a reset cannot take those bytes back.
            if too_late(wire) || self.job.pipe().cancel.load(SeqCst) {
                return Poll::Pending;
            }
        }
        // The end goes with the last byte of a known length: a reader gives
        // that byte only once it has seen its own end. A response to a request
        // that is complete on the wire must not find its upload still open,
        // which would cost the connection.
        let rest = &self.chunk[self.pos..];
        let len = rest.len();
        let last = self.final_block;
        let n = wire.send(*upload, rest, last)?;
        if n == 0 && len != 0 {
            return Poll::Pending;
        }
        self.expect.started();
        self.pos += n;
        self.tail = wire.output().len();
        if last && n == len {
            self.upload = None;
            self.span.end = FinalByte::Queued(self.tail);
        }
        Poll::Ready(Ok(n))
    }

    fn written(&mut self, n: usize, idle_end: Deadline) {
        self.span.advance(n);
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
        // At most one head per exchange.
        if status.is_informational() || self.final_status.is_some() {
            return Err(Error::invariant());
        }
        self.final_status = Some(status.class());
        // The peer has decided without the body, and is not sent one that it did
        // not ask for, however late the reader is with it.
        let unasked = self.expect.final_response();
        // A request that is answered before its head is out stays unsent, body
        // and all.
        if head_waits || self.uploading() && (unasked || !self.success()) {
            self.upload = None;
            self.stop = if unasked {
                UploadStop::Declined
            } else if self.stop.cut() {
                UploadStop::EarlyAfterFailure
            } else {
                UploadStop::EarlyResponse
            };
            self.wait_until = None;
        }
        Ok(Head {
            status,
            headers,
            protocol,
            // The session knows it.
            handshake: None,
        })
    }
    /// Something of its answer came. With `searching` the connection takes no more bytes. The
    /// time to find the final head is fixed then, or a peer could put off the word of the
    /// failure with interim responses or a few bytes. An answer that has begun has as long again
    /// each time that it goes on.
    fn heard(&mut self, now: Instant, idle: Duration, searching: bool) {
        self.idle_end = Deadline::after(now, idle);
        if searching && self.final_status.is_some() {
            self.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
        }
    }
    /// How long the exchange may go on without progress.
    fn patience(&self) -> Timed {
        let head = Timed {
            end: if self.final_status.is_some() {
                Deadline::NEVER
            } else {
                self.head_end
            },
            kind: ErrorKind::HeadTimeout,
        };
        // Credit since the last tick starts the idle time again there.
        if (self.final_status.is_some() || self.uploading()) && self.job.pipe().idle_eligible() {
            head.earlier(Timed {
                end: self.idle_end,
                kind: ErrorKind::IdleTimeout,
            })
        } else {
            head
        }
    }
}

/// The output queue of a shared connection has no room for another head. The
/// requests that wait for some have no time of their own but the total, and the
/// peer decides how long the queue stands. It can keep up the pings all the
/// while, or send anything else that puts them off.
#[derive(Clone, Copy)]
struct Backlog {
    /// The transport has to take something by then.
    byte: Deadline,
    /// There has to be room by then, however steadily it takes a little.
    room: Deadline,
}

#[derive(Clone, Copy)]
struct PollInterval {
    asked: Instant,
    now: Instant,
}
#[cfg(test)]
impl PollInterval {
    fn at(now: Instant) -> Self {
        Self { asked: now, now }
    }
}

pub(crate) struct Deadlines {
    pub connect: Deadline,
    pub total: Deadline,
}

struct Timed {
    end: Deadline,
    kind: ErrorKind,
}
impl Timed {
    fn earlier(self, other: Self) -> Self {
        if self.end <= other.end { self } else { other }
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
    Rejected(Error),
    Reset(Error),
    /// Only a peer reset or GOAWAY can give this assurance.
    Unprocessed(Error),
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
    fn begin_prepared(
        &mut self,
        job: JobId,
        request: &Prepared,
    ) -> Result<(Self::Key, Option<Self::Upload>)>;
    #[cfg(test)]
    fn begin(
        &mut self,
        request: &Request,
        host: &OriginHost,
    ) -> Result<(Self::Key, Option<Self::Upload>)> {
        self.begin_prepared(JobId::FIRST, &Prepared::for_engine(request, host))
    }
    /// Notification of a successful start before input can be processed.
    /// The capacity owns the count, so rejected requests do not consume it.
    fn committed(&mut self, _reused: bool) {}
    // `last`: the upload ends with these bytes, once all of them are taken.
    fn send(&mut self, upload: Self::Upload, bytes: &[u8], last: bool) -> Result<usize>;
    fn reset(&mut self, key: Self::Key);
    /// Whether `begin` can ever succeed again.
    fn can_begin(&self) -> bool {
        true
    }
    /// Whether this request, which is the next, can begin.
    fn poll_ready(
        &mut self,
        _cx: &mut Context<'_>,
        _next: &Queued,
        _clock: &Arc<dyn Clock>,
    ) -> Poll<()> {
        Poll::Ready(())
    }
    /// The number of the request that something was made ready for, or is being. No other can
    /// begin with that.
    fn prepared(&self) -> Option<JobId> {
        None
    }
    /// That request does not begin here. What others may wait for is let go of. This is not about
    /// one that has begun.
    fn forget(&mut self) {}
    /// Some of the head of the one request on the wire has not gone out, and can
    /// still be taken back.
    fn head_waits(&self) -> bool {
        false
    }
    fn stop_upload(&mut self) {}
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Instant) -> Result<usize>;
    /// The last `GOAWAY` of the peer, if the engine still has it.
    fn goaway(&self) -> Option<PeerGoAway> {
        None
    }
    /// An exchange that some input belongs to which is still too short to produce an
    /// event. Asked once `poll` needs input.
    fn receiving(&self) -> Option<Self::Key> {
        None
    }
    /// `seen` hears of every response head, before anything is done with it that
    /// can fail or take its time.
    fn poll<'a>(
        &'a mut self,
        idle: bool,
        now: Instant,
        seen: &mut dyn FnMut(Self::Key),
    ) -> Result<Step<'a, Self::Key>>;
    // `excess`: the last read holds bytes `feed` has not taken yet.
    fn response_end(&mut self, _excess: bool) -> Result<Option<Retirement>> {
        Ok(None)
    }
    /// As [`Session::judge`].
    fn tick(&mut self, _interval: PollInterval) -> Result<Deadline> {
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
    /// A write of the output failed, and may have taken some of it all the same.
    fn write_failed(&mut self) {}
    /// The connection ends over `error`, which this side has found. Whether there
    /// is something in the output to tell the peer. All else that has not begun to
    /// go out is gone from there: those requests are told that they were not sent.
    fn farewell(&mut self, _error: &Error) -> bool {
        false
    }
    /// Nothing more is written, and what others may wait for is let go of. Whether
    /// some of that has to stay until the transport is gone, which can still have
    /// bytes in a buffer that belong to it.
    fn let_go(&mut self) -> bool {
        false
    }
}

pub(crate) fn request_path(url: &Url) -> &str {
    &url[url::Position::BeforePath..url::Position::AfterQuery]
}

fn header_error(error: straumr_http_core::HeaderMapError) -> Error {
    use straumr_http_core::HeaderMapError;
    let full = ErrorKind::Limit(LimitKind::HeaderMap);
    match error {
        // The engines have checked the characters, so it can only be too long.
        HeaderMapError::Name(e) => Error::with_source(full, e),
        HeaderMapError::Value(e) => Error::with_source(ErrorKind::Protocol, e),
        HeaderMapError::Capacity => Error::new(full),
        error => Error::with_source(full, error),
    }
}

struct Session<E: Engine> {
    wire: Box<E>,
    active: BTreeMap<E::Key, Exchange<E::Upload>>,
    cfg: Arc<Settings>,
    cap: Arc<Capacity>,
    turn: Option<E::Key>,
    /// Requests whose exchange is over while their first or last bytes still wait in
    /// the output queue.
    departed: Vec<WriteSpan>,
    /// The transport has been given the output queue and has not said what it took.
    /// That stays so after a write that failed: a layered transport can accept
    /// plaintext and then fail flushing the record within the same call.
    offered: bool,
    /// Since requests cannot go out. It ends in [`Self::written`].
    backlog: Option<Backlog>,
    /// Why the connection takes no more bytes. A server may refuse an upload with an answer
    /// that is there already or still on its way. So the pump reads on, for
    /// [`LAST_ANSWER_TIME`], and writes nothing any more.
    dead: Option<Error>,
    /// Until when it does that if no request has begun, for the alert of a peer.
    search_end: Deadline,
    /// The last step of the pump did not read, since the caller has to do that first.
    held: bool,
    /// The transport itself has failed, in either direction, so there is no more to
    /// be had from it. Unlike `dead` this stays.
    broken: bool,
    /// HTTP has got a byte, or a write failed in a way that does not say that the peer has gone.
    /// An end that comes after this is not one without a word: see
    /// [`Error::connection_ended_without_input`].
    silence_ruled_out: bool,
    /// Whose TLS the errors are that come directly from the transport.
    tls_peer: Option<TlsPeer>,
    /// That of the origin, which every response here came over.
    handshake: Option<straumr_tls::tls::HandshakeInfo>,
    bin: Arc<Bin>,
}

impl<E: Engine> Session<E> {
    fn new(wire: E, cfg: Arc<Settings>, cap: Arc<Capacity>) -> Self {
        Self {
            wire: Box::new(wire),
            active: BTreeMap::new(),
            cfg,
            cap,
            turn: None,
            departed: Vec::new(),
            offered: false,
            backlog: None,
            dead: None,
            search_end: Deadline::NEVER,
            held: false,
            broken: false,
            silence_ruled_out: false,
            tls_peer: None,
            handshake: None,
            bin: Arc::default(),
        }
    }
    /// What a request is told that can no longer begin here because of `error`.
    ///
    /// The peer checks our side of a TLS 1.3 handshake after we are done with it,
    /// and may refuse the certificate then. On a connection that nothing has begun
    /// on, a failure of TLS is one of the handshake still.
    fn refusal(&self, error: &Error) -> Error {
        if !self.cap.served() && error.tls().is_some() && error.kind() != ErrorKind::Truncated {
            return error.clone();
        }
        Error::with_source(ErrorKind::ConnectionClosed, error.clone())
    }
    fn update_capacity(&self) {
        self.refresh(None);
    }
    fn refresh(&self, retire: Option<Retirement>) {
        let wire = &self.wire;
        self.cap.update(wire.limit(), wire.goaway(), retire);
    }
    /// What was made ready for a request that is not the next any more is let go of. Its caller
    /// can have given it up at any time, and another can have taken its place.
    fn tidy(&mut self) {
        if let Some(number) = self.wire.prepared()
            && self.cap.queued().is_none_or(|next| next.number != number)
        {
            self.wire.forget();
        }
    }
    /// Which request can begin, and until when the next can wait if it cannot. The proxy that it
    /// waits for can run code of others, so nothing is locked, and a request can come right
    /// behind this, also in place of the one that this has seen. The proxy was not asked for that
    /// one, which has to wait for the next step. It has woken the pump for it.
    fn poll_next(&mut self, cx: &mut Context<'_>, clock: &Arc<dyn Clock>) -> (Ready, Deadline) {
        let Some(next) = self.cap.queued() else {
            return (Ready::Nobody, Deadline::NEVER);
        };
        if self.wire.poll_ready(cx, &next, clock).is_pending() {
            return (Ready::Nobody, next.end);
        }
        let ready = self.wire.prepared().map_or(Ready::Anybody, Ready::Only);
        (ready, Deadline::NEVER)
    }
    /// Take one request from the queue, if it is `ready`. Returns whether anything was done.
    fn begin_next(&mut self, now: Instant, ready: Ready) -> bool {
        // A request that waits here can still be sent elsewhere.
        let full = self.wire.output().len() >= OUTPUT_HIGH_WATER;
        // A request with the wire to itself has times that cover this.
        if full && self.backlog.is_none() && self.wire.exclusive().is_none() {
            self.backlog = Some(Backlog {
                byte: Deadline::after(now, self.cfg.idle_timeout),
                room: Deadline::after(now, self.cfg.head_timeout),
            });
        }
        let room = !full && !self.wire.overdue(now);
        let ready = if room { ready } else { Ready::Nobody };
        match self.cap.next(now, ready) {
            Next::Idle => return false,
            // `tick` does it, before the queue is looked at again.
            Next::Reap => {}
            Next::Refused(job, error) => {
                // Before its caller hears of it, whose waker can run any code. It can be for
                // another, whose place this one had just taken.
                self.wire.forget();
                drop(job.reject(error));
            }
            Next::Admitted(job) => self.admit(job, now),
        }
        true
    }
    #[cfg(test)]
    fn take(&mut self, now: Instant) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let (ready, _) = self.poll_next(&mut cx, straumr_time::SystemClock::shared());
        self.begin_next(now, ready)
    }
    fn admit(&mut self, job: Job, now: Instant) {
        let ahead = self.wire.output().len();
        let begun = self.wire.begin_prepared(job.number, &job.req.head);
        // Also after a success, which can be the last one.
        if !self.wire.can_begin() {
            self.cap.drain(Retirement::StreamsExhausted);
        }
        let (key, upload) = match begun {
            Ok(k) => k,
            Err(e) => {
                self.wire.forget();
                self.update_capacity();
                // The queue has already admitted this job, but the engine refused it.
                job.pipe().progress.finish(Dispatch::NotSent);
                drop(job.reject(e));
                return;
            }
        };
        let ordinal = self.cap.begun();
        self.wire.committed(ordinal > 1);
        job.pipe().progress.begun(E::stream(key), ordinal);
        let head = ahead..self.wire.output().len();
        self.active
            .insert(key, Exchange::new(job, upload, now, &self.cfg, head));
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
                // After a failed write that is the failure to tell.
                let e = self.dead.clone().unwrap_or(e);
                self.cap.fail(None, self.refusal(&e), false);
                self.end(key, head, Err(e.clone()));
                Err(e)
            }
        }
    }
    /// Retires the connection if it cannot be used again, before the caller
    /// learns of the end.
    fn end(&mut self, key: E::Key, head: Option<Head>, result: Result<()>) {
        if let Some(x) = self.active.remove(&key) {
            let result =
                if result.is_ok() && x.success() && !x.job.pipe().progress.upload_complete() {
                    Err(Error::cut_short(
                        self.dead.as_ref().filter(|_| x.stop.cut()),
                    ))
                } else {
                    result
                };
            if result.is_err() || x.stop.stopped() || x.upload.is_some() {
                self.wire.reset(key);
                if let Some(reason) = E::RESET {
                    self.cap.drain(reason);
                }
            }
            // What is in the queue still goes out, also the HEADERS of a stream that
            // was reset here: that only appends to it.
            if self.wire.output().is_empty() || self.dead.is_some() {
                self.unsent(&x.span);
            } else if x.span.open() {
                self.departed.push(x.span);
            }
            // This wakes callers, which can run any code, so the span is in its place.
            self.update_capacity();
            x.job.delivery.finish(head, result);
        }
    }
    /// No more of this request goes out.
    fn unsent(&self, span: &WriteSpan) {
        if !span.started && !self.offered {
            span.progress.finish(Dispatch::NotSent);
        }
    }
    /// The output queue is not written any more, or only what has begun to go out.
    fn settle(&mut self) {
        for span in std::mem::take(&mut self.departed) {
            self.unsent(&span);
        }
        for x in self.active.values() {
            self.unsent(&x.span);
        }
    }
    fn received(&mut self, mut bytes: &[u8], now: Instant) -> Result<()> {
        self.io_progress(now);
        loop {
            let n = self.wire.feed(bytes, self.active.is_empty(), now)?;
            self.drain(now, n < bytes.len())?;
            if n > 0
                && let Some(key) = self.wire.receiving()
                && let Some(x) = self.active.get_mut(&key)
            {
                x.heard(now, self.cfg.idle_timeout, self.dead.is_some());
                x.job.pipe().progress.partial_input();
            }
            if n == bytes.len() {
                return Ok(());
            }
            if n == 0 {
                return Err(Error::invariant());
            }
            bytes = &bytes[n..];
        }
    }

    fn drain(&mut self, now: Instant, excess: bool) -> Result<()> {
        loop {
            let active = &self.active;
            let mut seen = |key: E::Key| {
                if let Some(x) = active.get(&key) {
                    x.job.pipe().progress.observed_head();
                }
            };
            let (key, event) = match self.wire.poll(active.is_empty(), now, &mut seen)? {
                Step::NeedInput => break,
                Step::Retire(reason) => {
                    self.refresh(Some(reason));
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
            x.heard(now, self.cfg.idle_timeout, self.dead.is_some());
            let head = match event {
                ExchangeEvent::Interim(status) => {
                    if status == straumr_http_core::status::CONTINUE {
                        x.expect.continued();
                        x.wait_until = None;
                    }
                    continue;
                }
                ExchangeEvent::Head {
                    status,
                    headers,
                    end,
                } => {
                    let waits = self.wire.head_waits();
                    let mut head = x.head(E::PROTOCOL, status, headers, waits)?;
                    x.heard(now, self.cfg.idle_timeout, self.dead.is_some());
                    head.handshake = self.handshake;
                    if x.stop.stopped() {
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
                    x.job.delivery.data(bytes);
                    if !end {
                        continue;
                    }
                    None
                }
                ExchangeEvent::End => None,
                ExchangeEvent::Rejected(error) | ExchangeEvent::Reset(error) => {
                    self.end(key, None, Err(error));
                    continue;
                }
                ExchangeEvent::Unprocessed(error) => {
                    x.job.pipe().progress.refused();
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
                // Nobody is left to hear it.
                self.end(key, None, Err(Error::new(ErrorKind::Transport)));
            }
        }
        for (&key, x) in &mut self.active {
            let pipe = x.job.pipe();
            let n = pipe.take_credit();
            if n > 0 {
                self.wire.release(key, n);
                x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            }
            if x.job.end.passed(now) {
                failed.push(key);
                continue;
            }
            next = next.min(x.job.end);
            if let Some(wait) = x.wait_until {
                if wait.passed(now) {
                    x.wait_until = None;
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
                match self.cap.expire(now, pool.timeout.get()) {
                    // Its job is on the way, or its drop wakes the pump.
                    Expiry::Leased => {}
                    Expiry::At(end) => next = next.min(end),
                    Expiry::Expired => return Ok(None),
                }
            }
        }
        // Last, since what is done above can free a place.
        Ok(Some(next.min(self.cap.lapse(now))))
    }

    /// The limits on a peer that makes no progress: the head timeout, the idle
    /// timeout, those of a [`Backlog`] and the pings. A pump that was held up
    /// may find them over while what the peer did lies in the socket. So this
    /// comes after the work that was ready, and judges as of `asked`, from
    /// before the socket was asked. What begins here begins `now`.
    ///
    /// After a failed write the time for the answer is up here too. What has failed then is the
    /// write, whichever limit comes first. That time is the peer's: it does not run while
    /// the pump cannot read because the caller does not.
    fn judge(&mut self, interval: PollInterval) -> Result<Verdict> {
        let asked = interval.asked;
        let queued = self.wire.output().len();
        // No ping can go out on a dead connection, and none be answered.
        let mut next = match self.dead {
            Some(_) => Deadline::NEVER,
            None => self.wire.tick(interval)?,
        };
        let mut failed = Vec::new();
        for (&key, x) in &self.active {
            let timed = x.patience();
            let end = if self.held {
                timed.end
            } else {
                timed.end.min(x.last_wait)
            };
            if end.passed(asked) {
                // A dead writer owns any expiry while waiting for its last response.
                let error = self.dead.clone().unwrap_or_else(|| Error::new(timed.kind));
                failed.push((key, error));
            } else {
                next = next.min(end);
            }
        }
        if self.active.is_empty() {
            if self.search_end.passed(asked)
                && let Some(dead) = self.dead.take()
            {
                return Err(dead);
            }
            next = next.min(self.search_end);
        }
        let mut acted = !failed.is_empty();
        // Whoever waits for room is refused and can be sent elsewhere, and
        // nobody is put behind them. What is under way has its own times: a
        // response can still come in while the peer reads nothing.
        if self.dead.is_none()
            && let Some(backlog) = &mut self.backlog
        {
            let Timed { end, kind } = Timed {
                end: backlog.byte,
                kind: ErrorKind::IdleTimeout,
            }
            .earlier(Timed {
                end: backlog.room,
                kind: ErrorKind::HeadTimeout,
            });
            if end.passed(asked) {
                // Once is enough: the connection takes no more requests.
                *backlog = Backlog {
                    byte: Deadline::NEVER,
                    room: Deadline::NEVER,
                };
                let refusal = self.refusal(&Error::new(kind));
                self.cap
                    .fail(Some(Retirement::OutputStalled), refusal, false);
                acted = true;
            } else {
                next = next.min(end);
            }
        }
        for (key, error) in failed {
            self.end(key, None, Err(error));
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

    /// Offers the output queue to the transport.
    fn write(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut Box<dyn Duplex>,
        time: &dyn Fn() -> Instant,
    ) -> Poll<Offer> {
        self.offered = true;
        let bytes = self.wire.output();
        match Pin::new(io)
            .poll_write(cx, bytes)
            .map(|result| straumr_base::Transfer::Write.count(bytes.len(), result))
        {
            Poll::Pending => {
                self.offered = false;
                Poll::Pending
            }
            Poll::Ready(Ok(0)) => {
                self.offered = false;
                self.die(io::ErrorKind::WriteZero.into(), time());
                Poll::Ready(Offer::Failed)
            }
            Poll::Ready(Ok(n)) => {
                self.written(n, time());
                self.offered = false;
                Poll::Ready(Offer::Taken)
            }
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted => {
                discard(e);
                self.offered = false;
                Poll::Ready(Offer::Interrupted)
            }
            Poll::Ready(Err(e)) => {
                self.wire.write_failed();
                self.die(e, time());
                Poll::Ready(Offer::Failed)
            }
        }
    }

    /// Has the transport send what it took.
    fn flush(
        &mut self,
        cx: &mut Context<'_>,
        io: &mut Box<dyn Duplex>,
        time: &dyn Fn() -> Instant,
    ) -> Poll<Offer> {
        match std::task::ready!(Pin::new(io).poll_flush(cx)) {
            Ok(()) => Poll::Ready(Offer::Taken),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                discard(e);
                Poll::Ready(Offer::Interrupted)
            }
            Err(e) => {
                self.die(e, time());
                Poll::Ready(Offer::Failed)
            }
        }
    }

    /// The transport took `n` bytes of the output queue.
    fn written(&mut self, n: usize, now: Instant) {
        let idle_end = Deadline::after(now, self.cfg.idle_timeout);
        for x in self.active.values_mut() {
            x.written(n, idle_end);
        }
        self.departed.retain_mut(|span| {
            span.advance(n);
            span.open()
        });
        self.wire.consume(n, now);
        if self.wire.output().len() < OUTPUT_HIGH_WATER {
            self.backlog = None;
        } else if let Some(backlog) = &mut self.backlog {
            backlog.byte = idle_end;
        }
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

    /// The transport has given its last, before anybody hears of it. `reset`: with a failure of
    /// the peer's, and not with an end.
    ///
    /// Only a read says so. A failed write leaves it open whether something can still be read, and
    /// so does a search for an answer that ends because nothing came in time. TLS gives a failed write
    /// as the error of a read that has reached the end, so over TLS a failure is no end either. That leaves the goodbye of the peer.
    fn input_ended(&self, reset: bool) {
        if !self.silence_ruled_out && !(reset && self.tls_peer.is_some()) {
            self.cap.ended_without_input();
        }
    }

    /// Nothing more goes out. An answer is still waited for: a fixed time for its head, and as
    /// long again whenever the rest of it goes on. That holds for every failed write alike.
    /// Which of them leave the other direction open, nobody can tell from the error.
    fn die(&mut self, error: io::Error, now: Instant) {
        self.broken = true;
        self.silence_ruled_out |= !is_reset(&error);
        for x in self.active.values_mut() {
            if x.uploading() && !x.stop.stopped() {
                x.stop = UploadStop::WriterFailed;
            }
            x.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
        }
        self.search_end = Deadline::after(now, LAST_ANSWER_TIME);
        // Before anybody is told.
        self.settle();
        let error = Error::broken(self.tls_peer, false, error);
        self.bin.keep(error.clone());
        self.cap
            .fail(None, self.refusal(&error), !self.cap.served());
        self.dead = Some(error);
    }

    /// The peer sends no more: an idle close, the end of a body that goes on
    /// until then, or something is missing.
    fn ended(&mut self, now: Instant) -> Result<()> {
        let fed = self.received(&[], now);
        if fed.is_ok() {
            self.cap.drain(Retirement::PeerClosed);
        }
        match (self.dead.take(), fed) {
            (Some(dead), _) => Err(dead),
            (None, Ok(())) if self.active.is_empty() => Ok(()),
            (None, Ok(())) => Err(Error::new(ErrorKind::Truncated)),
            (None, Err(e)) => Err(e),
        }
    }

    /// The next read can contain both the head and the body. Only the
    /// reader can reduce the buffered count while the pump is reading.
    fn read_room(&self) -> usize {
        let Some((key, limit)) = self.wire.exclusive() else {
            return READ_BLOCK;
        };
        let Some(x) = self.active.get(&key) else {
            return READ_BLOCK;
        };
        let buffered = x.job.pipe().buffered();
        let room = limit.saturating_sub(buffered);
        // Small application reads must not turn into equally small socket
        // reads. Wait for half the pipe or a full block, whichever is less.
        // Only a nonempty pipe can be held back, so its reader can progress.
        if room < crate::limits::refill(limit) {
            return 0;
        }
        room.min(READ_BLOCK)
    }

    /// [`Self::read_room`] for this step. Whoever could not be read for has all of its time
    /// again when that goes on.
    fn room(&mut self, now: Instant) -> usize {
        let room = self.read_room();
        if std::mem::replace(&mut self.held, room == 0) && room > 0 && self.dead.is_some() {
            for x in self.active.values_mut() {
                x.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
            }
        }
        room
    }

    fn io_progress(&mut self, now: Instant) {
        if let Some((key, _)) = self.wire.exclusive()
            && let Some(x) = self.active.get_mut(&key)
        {
            x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
        }
    }
}
/// Whether a socket says with this that the peer has gone. After a time without an answer, for one,
/// it says something else. An error with a payload is no socket's, but one of what lies over it.
fn is_reset(error: &io::Error) -> bool {
    use io::ErrorKind::{BrokenPipe, ConnectionReset};
    error.get_ref().is_none() && matches!(error.kind(), ConnectionReset | BrokenPipe)
}
/// What became of output that the transport was offered.
enum Offer {
    Taken,
    /// It took nothing, and can be asked again at once.
    Interrupted,
    /// It takes no more bytes from now on.
    Failed,
}
/// Also if the task goes away in the middle. The exchanges under way go after this,
/// and with them their callers are told.
impl<E: Engine> Drop for Session<E> {
    fn drop(&mut self) {
        self.settle();
    }
}

/// `slot` comes first, to be dropped last: it counts the socket, also of a
/// connection that cannot be used.
pub(super) fn spawn(
    slot: slots::Granted,
    transport: Transport,
    preferred: Protocol,
    cfg: Arc<Settings>,
    home: &Home,
    clock: Arc<dyn Clock>,
) -> Result<(Entry, Reservation)> {
    let single = cfg.idle_pool.is_none().then_some(Retirement::ReuseDisabled);
    let laid = Laid {
        io: transport.io,
        tls_peer: transport.tls_peer,
        handshake: transport.origin_handshake,
        preferred,
    };
    let forward = match transport.route {
        TransportRoute::Origin(Protocol::Http2) => {
            let wire =
                http2::H2Engine::new(&cfg, slot.connection(), straumr_time::now(clock.as_ref()));
            return launch(slot, wire, laid, cfg, home, clock, single);
        }
        TransportRoute::Origin(Protocol::Http1) => None,
        TransportRoute::Forward(proxy) => Some(proxy),
    };
    let wire = http1::H1Engine::new(&cfg, forward);
    launch(slot, wire, laid, cfg, home, clock, single)
}

/// One more, for the tests here.
#[cfg(test)]
fn connection() -> ClientConnection {
    ClientConnection::next(ClientPurpose::Application)
}

/// The stream of a new connection and what its connector said of it.
struct Laid {
    io: Box<dyn Duplex>,
    tls_peer: Option<TlsPeer>,
    handshake: Option<straumr_tls::tls::HandshakeInfo>,
    /// What it was asked for.
    preferred: Protocol,
}

fn launch<E: Engine>(
    slot: slots::Granted,
    wire: E,
    laid: Laid,
    cfg: Arc<Settings>,
    home: &Home,
    clock: Arc<dyn Clock>,
    single: Option<Retirement>,
) -> Result<(Entry, Reservation)> {
    let (entry, reservation, line) = Entry::open(
        slot.connection(),
        E::PROTOCOL,
        wire.limit(),
        single,
        E::RESET,
    );
    let slot = slot.serve(entry.capacity());
    let mut session = Session::new(wire, cfg, entry.capacity());
    session.tls_peer = laid.tls_peer;
    session.handshake = laid.handshake;
    #[cfg(feature = "blocking")]
    let id = slot.connection().id.get();
    // The line tells the end from here on, whatever becomes of the task, and that can be
    // before this thread goes on.
    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpConnectionOpened {
        connection: slot.connection(),
        preferred: laid.preferred.diagnostic(),
        protocol: E::PROTOCOL.diagnostic(),
    });
    #[cfg(feature = "blocking")]
    let line = {
        let mut line = line;
        line.starting_thread = matches!(home, Home::Thread);
        line
    };
    let work = Pump::new(line, session, laid.io, slot);
    home.spawn(
        #[cfg(feature = "blocking")]
        id,
        pump(work, clock),
    )?;
    Ok((entry, reservation))
}

/// Dropped as one when the task goes away: the line closes the connection to
/// new requests before the session gives up the exchanges under way. The socket
/// goes before the session, whose [`ForwardExchange`] lets another connection try
/// the same password: nothing of the head may go out after that. Nor may anything of
/// a request that the session then says was not sent. The slot goes back once the
/// socket is gone. What others made comes after that.
struct Pump<E: Engine>(Option<Running<E>>);
impl<E: Engine> std::ops::Deref for Pump<E> {
    type Target = Running<E>;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref().unwrap()
    }
}
impl<E: Engine> std::ops::DerefMut for Pump<E> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.0.as_mut().unwrap()
    }
}
struct Running<E: Engine> {
    line: Line,
    /// It can be an application's, and be dropped after a panic of its own.
    io: Contained<Box<dyn Duplex>>,
    session: Session<E>,
    slot: slots::Serving,
    bin: Arc<Bin>,
}
impl<E: Engine> Pump<E> {
    fn new(line: Line, mut session: Session<E>, io: Box<dyn Duplex>, slot: slots::Serving) -> Self {
        let bin = line.bin();
        session.bin = Arc::clone(&bin);
        Self(Some(Running {
            line,
            io: Contained::new(io),
            session,
            slot,
            bin,
        }))
    }
}
/// The line answers what is still queued, and a request there can have the turn with a password.
/// So that goes before, also if the task is taken down in the middle. What is of a request that
/// has begun stays for the order above.
impl<E: Engine> Drop for Pump<E> {
    fn drop(&mut self) {
        let Running {
            line,
            io,
            session,
            slot,
            bin,
        } = self.0.take().unwrap();
        // Own the cleanup sequence before invoking any application hook. Tuple
        // drop runs the remaining steps even if one of them unwinds.
        let mut teardown = (line, io, session, slot, bin);
        teardown.2.wire.forget();
        drop(teardown);
    }
}

/// `clock` is that of every request it is given, whose ends it judges.
async fn pump<E: Engine>(mut work: Pump<E>, clock: Arc<dyn Clock>) {
    work.line.starting_thread = false;
    let Running {
        line,
        io,
        session: s,
        slot,
        bin,
    } = &mut *work;
    let io = &mut **io;
    let mut alarm = Cutoff::after(Arc::clone(&clock), Duration::MAX).alarm();
    let mut buf = vec![0; READ_BLOCK];
    let mut flush = false;
    // Steps since the peer was judged. They count across polls, or a transport that puts
    // reads off, and so ends polls early, could put off every limit too.
    let mut unjudged = 0;
    // The error is one that this side has found in what the peer did.
    let mut fault = false;
    let result: Result<()> = std::future::poll_fn(|cx| {
        s.cap.wake.register(cx.waker());
        // Limit work per wake even when both ends are continuously ready.
        for _ in 0..PUMP_STEPS_PER_POLL {
            // The verdict on the peer is as of here: what it did by now is
            // there for the read. The transport and the caller's readers can
            // each hold this step up, so whatever comes behind one of them
            // reads the time again. Or a request could go out that is too
            // late, or progress count from before it was made.
            let begun = straumr_time::now(clock.as_ref());
            // Another step can lead to something, though this one need not have.
            let mut again = false;
            // The read was interrupted or put off. Nothing is known then: not that the wire is
            // clear for the next request, nor that the peer is silent. So it is asked again,
            // and only a verdict that is due comes all the same, or a transport that never
            // says anything would put off every limit. A request that waits for a clear wire
            // waits on, for as long as its caller does.
            let mut unheard = false;
            // The transport has put the read off, and has this task polled again.
            let mut put_off = false;
            let mut nothing = false;
            unjudged += 1;
            let due = unjudged >= PUMP_STEPS_PER_POLL;
            let Some(next) = s.tick(begun)? else {
                // Nobody waits for an answer, so nothing more is read, but a write can have failed.
                return Poll::Ready(s.dead.take().map_or(Ok(()), Err));
            };
            // Whether or not the wire is clear for the next.
            s.tidy();
            let room = s.room(begun);
            // TLS can find out in a read that it can send nothing any more. It goes on to give
            // what comes, and the times here are what ends the wait for that.
            let (read, lost) = (room > 0)
                .then(|| {
                    ask_past_loss(cx, |cx| {
                        Pin::new(&mut *io)
                            .poll_read(cx, &mut buf[..room])
                            .map(|result| straumr_base::Transfer::Read.count(room, result))
                    })
                })
                .unzip();
            let lost = lost.flatten();
            let now = straumr_time::now(clock.as_ref());
            // Before anything is done with what was read. That can end exchanges, which are told of
            // this, and give the connection back.
            if s.dead.is_none()
                && let Some(loss) = lost
            {
                s.die(loss, now);
                // Perhaps nobody waits for anything any more.
                again = true;
            }
            match read {
                Some(Asked::Ready(Ok(0))) => {
                    s.input_ended(false);
                    return Poll::Ready(s.ended(now));
                }
                Some(Asked::Ready(Ok(n))) => {
                    s.silence_ruled_out = true;
                    if let Err(error) = s.received(&buf[..n], now) {
                        // What failed first is what the exchanges are told, and
                        // the other can be from a hook of a forward proxy.
                        bin.keep(error.clone());
                        fault = true;
                        return Poll::Ready(Err(s.dead.take().unwrap_or(error)));
                    }
                    again = true;
                }
                // The transport of a connector may say so.
                Some(Asked::Ready(Err(e))) if e.kind() == io::ErrorKind::Interrupted => {
                    discard(e);
                    (again, unheard) = (true, true);
                }
                Some(Asked::PutOff) => (put_off, unheard) = (true, true),
                Some(Asked::Ready(Err(e))) => {
                    s.broken = true;
                    if is_reset(&e) {
                        s.input_ended(true);
                    }
                    let error = Error::broken(s.tls_peer, true, e);
                    bin.keep(error.clone());
                    // A failed write came of the end that the alert explains.
                    let first = s
                        .dead
                        .take()
                        .filter(|dead| !error.is_peer_alert() || dead.tls().is_some());
                    return Poll::Ready(Err(first.unwrap_or(error)));
                }
                // After a failed write too. The transport wakes the pump if an answer comes, and
                // the alarm if none does.
                Some(Asked::Nothing) => nothing = true,
                // The caller has to read first, which wakes the pump.
                None => {}
            }
            // A caller can send again as soon as it has its answer, and more
            // than that answer may have arrived: a read takes no more than
            // there is room for. On a wire that is used in turns those bytes
            // would pass for the answer to the next request. So that begins
            // only when a read has found nothing. Once a write has failed nothing begins, and
            // who waits is told so.
            let clear = s.wire.exclusive().is_none() || nothing || s.dead.is_some();
            // An upload that was refused dropped its reader, which is one of
            // the caller's too.
            let mut waits = Deadline::NEVER;
            if clear {
                let ready;
                // Its caller need not be there to see that it is too late.
                (ready, waits) = s.poll_next(cx, &clock);
                again |= s.begin_next(straumr_time::now(clock.as_ref()), ready);
            }
            if s.dead.is_none() {
                // The answer can lie there that makes a body needless whose time to wait for
                // a 100 is up. When the verdict is due it goes on all the same, or a transport that
                // never says anything would hold back every upload.
                if !unheard || due {
                    again |= s.uploads(cx, &|| straumr_time::now(clock.as_ref()));
                }
                if !s.wire.output().is_empty() {
                    s.before_write()?;
                    // The caller's reader and the hook can take their time.
                    if s.withdrawn(straumr_time::now(clock.as_ref())) {
                        continue;
                    }
                    match s.write(cx, io, &|| straumr_time::now(clock.as_ref())) {
                        Poll::Ready(Offer::Failed) => continue,
                        Poll::Ready(Offer::Taken) => {
                            flush = true;
                            again = true;
                        }
                        Poll::Ready(Offer::Interrupted) => again = true,
                        Poll::Pending => {}
                    }
                }
                if flush && s.wire.output().is_empty() {
                    match s.flush(cx, io, &|| straumr_time::now(clock.as_ref())) {
                        Poll::Ready(Offer::Failed) => continue,
                        Poll::Ready(Offer::Taken) => {
                            flush = false;
                            // The answer to it can be ready to read.
                            again = true;
                        }
                        Poll::Ready(Offer::Interrupted) => again = true,
                        Poll::Pending => {}
                    }
                }
            }
            // Nothing moved, and the transport wants others to have their turn first.
            if put_off && !again && !due {
                return Poll::Pending;
            }
            // Not before everything that was ready is done, but once in so many
            // steps: others on the connection may always have more.
            if !again || due {
                unjudged = 0;
                let verdict = s
                    .judge(PollInterval {
                        asked: begun,
                        now: straumr_time::now(clock.as_ref()),
                    })
                    .inspect_err(|_| fault = true)?;
                if again || verdict.acted {
                    continue;
                }
                // Never arms no timer: the wakers registered above are all
                // that can change anything.
                alarm.set(next.min(verdict.next).min(waits));
                std::task::ready!(alarm.poll(cx));
            }
        }
        // Whatever was ready last has left no waker behind.
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
    // It can be from a hook of a forward proxy.
    bin.keep(result.clone());
    // The last frames can have ended in a failure.
    s.update_capacity();
    let ending = result.as_ref().err().map(|error| Ending {
        failure: error.diagnostic(),
        refusal: s.refusal(error),
        explained: error.is_peer_alert(),
    });
    s.wire.forget();
    line.close(ending);
    // `farewell` still writes, but nothing of a request that had not begun.
    s.settle();
    for x in std::mem::take(&mut s.active).into_values() {
        // One reader that panics as it goes must not cost the next its answer.
        x.job.delivery.finish(None, result.clone());
        bin.keep((x.upload, x.job.req));
    }
    // Everybody has an answer, so what follows holds up nobody but who waits for the
    // slot. A transport that has failed is just dropped.
    if s.broken {
        return;
    }
    if fault
        && let Err(error) = &result
        && s.wire.farewell(error)
    {
        farewell(&mut *s.wire, io, &mut buf, &clock).await;
    } else {
        // A client takes no streams, so a `GOAWAY` without an error would say no
        // more than the end does.
        let hurry = s.wire.let_go();
        goodbye(io, slot, &s.cap, hurry, &clock).await;
    }
}

/// For whoever looks at no more than the kind of an error. What a connector has put into it can
/// panic when it is dropped.
fn plain<T>(result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    result.map_err(|error| {
        let kind = error.kind();
        discard(error);
        kind.into()
    })
}

fn interrupted<T>(result: &Poll<io::Result<T>>) -> bool {
    matches!(result, Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::Interrupted)
}

/// Closes the transport, which over TLS tells the peer that this end was meant. A
/// transport that is dropped says nothing. What the engine still has to write stays
/// where it is: there is nobody left whom it is for. What the transport had taken
/// before can still go out.
///
/// There is one attempt in any case, which is all it takes unless the peer does not
/// read. It goes on after that only if nobody is held up: not in a `hurry`, nor when
/// a caller waits for the `slot`.
async fn goodbye(
    io: &mut Box<dyn Duplex>,
    slot: &slots::Serving,
    cap: &Capacity,
    hurry: bool,
    clock: &Arc<dyn Clock>,
) {
    let mut alarm = Cutoff::after(Arc::clone(clock), FAREWELL_TIME).alarm();
    let mut tried = false;
    std::future::poll_fn(|cx| {
        // Before the look at the queue: who comes to wait there wakes this.
        cap.wake.register(cx.waker());
        if std::mem::replace(&mut tried, true) && (slot.wanted() || alarm.cutoff().expired()) {
            return Poll::Ready(());
        }
        // It can fail only by not closing, which its drop does as well. An interruption is no
        // attempt.
        let mut closed = plain(Pin::new(&mut *io).poll_close(cx));
        for _ in 1..crate::limits::SHUTDOWN_STEPS {
            if !interrupted(&closed) || alarm.cutoff().expired() {
                break;
            }
            closed = plain(Pin::new(&mut *io).poll_close(cx));
        }
        if hurry || slot.wanted() || straumr_time::poll_again(closed, cx).is_ready() {
            return Poll::Ready(());
        }
        alarm.poll(cx)
    })
    .await;
}

/// Writes what the engine has left to say and closes. What the peer still sends is
/// read until it ends too: a system that gets anything for a closed socket answers
/// with a reset, and the peer may lose what it has not read yet. The peer can also
/// be one that reads only once it has written.
async fn farewell<E: Engine>(
    wire: &mut E,
    io: &mut Box<dyn Duplex>,
    buf: &mut [u8],
    clock: &Arc<dyn Clock>,
) {
    let mut alarm = Cutoff::after(Arc::clone(clock), FAREWELL_TIME).alarm();
    let (mut writing, mut flushed, mut reading) = (true, false, true);
    let mut left = FAREWELL_BYTES;
    std::future::poll_fn(|cx| {
        for _ in 0..crate::limits::SHUTDOWN_STEPS {
            if alarm.cutoff().expired() {
                return Poll::Ready(());
            }
            let mut progress = false;
            if writing {
                let mut io = Pin::new(&mut *io);
                let output = wire.output();
                let step =
                    if !output.is_empty() {
                        match plain(io.as_mut().poll_write(cx, output).map(|result| {
                            straumr_base::Transfer::Write.count(output.len(), result)
                        })) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(()),
                            Poll::Ready(Ok(n)) => {
                                // No request counts these bytes: all were answered.
                                wire.consume(n, straumr_time::now(clock.as_ref()));
                                Poll::Ready(Ok(()))
                            }
                            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                            Poll::Pending => Poll::Pending,
                        }
                    } else if !flushed {
                        let step = plain(io.as_mut().poll_flush(cx));
                        flushed = step.is_ready() && !interrupted(&step);
                        step
                    } else {
                        let step = plain(io.as_mut().poll_close(cx));
                        writing = step.is_pending() || interrupted(&step);
                        step
                    };
                match step {
                    Poll::Ready(Ok(())) => progress = true,
                    step if interrupted(&step) => progress = true,
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
            }
            if reading {
                if alarm.cutoff().expired() {
                    return Poll::Ready(());
                }
                let room = left.min(buf.len());
                match plain(
                    Pin::new(&mut *io)
                        .poll_read(cx, &mut buf[..room])
                        .map(|result| straumr_base::Transfer::Read.count(room, result)),
                ) {
                    read if interrupted(&read) => progress = true,
                    Poll::Ready(Ok(n)) => {
                        reading = n > 0;
                        left = left.saturating_sub(n);
                        if left == 0 {
                            return Poll::Ready(());
                        }
                        progress = true;
                    }
                    Poll::Ready(Err(_)) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
            }
            if !writing && !reading {
                return Poll::Ready(());
            }
            if !progress {
                return alarm.poll(cx);
            }
        }
        // Whatever was ready last has left no waker behind.
        cx.waker().wake_by_ref();
        alarm.poll(cx)
    })
    .await;
}

#[cfg(test)]
mod tests;
