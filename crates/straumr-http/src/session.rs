//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::model::{HttpConnectionEnd, HttpFailure};
use crate::{
    body::Reader,
    limits::{OUTPUT_HIGH_WATER, READ_BLOCK, UPLOAD_BLOCK},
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
    task::{Context, Poll},
};
use straumr_base::{
    panics::{Contained, discard, to_each},
    wakers::wake,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retirement {
    ReuseDisabled,
    Http1Reset,
    Http1NonPersistent,
    #[cfg(any(test, feature = "h2"))]
    GoAway,
    StreamsExhausted,
    #[cfg(feature = "h2")]
    ResetsSpent,
    OutputStalled,
    IdleTimeout,
    IdleLimit,
    EvictedForHost,
    EvictedForClient,
    EvictedForOriginLimit,
    PoolClosed,
    AdmissionAbandoned,
    PeerClosed,
}
impl From<Retirement> for crate::model::HttpRetirement {
    fn from(reason: Retirement) -> Self {
        match reason {
            Retirement::ReuseDisabled => Self::ReuseDisabled,
            Retirement::Http1Reset => Self::Http1Reset,
            Retirement::Http1NonPersistent => Self::Http1NonPersistent,
            #[cfg(any(test, feature = "h2"))]
            Retirement::GoAway => Self::GoAway,
            Retirement::StreamsExhausted => Self::StreamsExhausted,
            #[cfg(feature = "h2")]
            Retirement::ResetsSpent => Self::ResetsSpent,
            Retirement::OutputStalled => Self::OutputStalled,
            Retirement::IdleTimeout => Self::IdleTimeout,
            Retirement::IdleLimit => Self::IdleLimit,
            Retirement::EvictedForHost => Self::EvictedForHost,
            Retirement::EvictedForClient => Self::EvictedForClient,
            Retirement::EvictedForOriginLimit => Self::EvictedForOriginLimit,
            Retirement::PoolClosed => Self::PoolClosed,
            Retirement::AdmissionAbandoned => Self::AdmissionAbandoned,
            Retirement::PeerClosed => Self::PeerClosed,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Retired(Retirement),
    Failure,
    AwaitAlert,
}
impl From<Retirement> for Stop {
    fn from(reason: Retirement) -> Self {
        Self::Retired(reason)
    }
}

use crate::goaway::PeerGoAway;
use straumr_base::{StreamId, time::Reading};
use straumr_host::stream::{Asked, LAST_ANSWER_TIME, ask_past_loss};

use crate::tuning::{FAREWELL_BYTES, FAREWELL_TIME, PUMP_STEPS_PER_POLL};
mod home;
mod http1;
#[cfg(feature = "h2")]
mod http2;

mod shutdown;
use crate::scheduler::{self as waiting, Calls, Claim, Permits, Sequence, Stamp, Waiting, slots};

pub(crate) use home::{Home, HomeId};

#[cfg(test)]
pub(crate) use pipe::Line as TestLine;
pub(crate) use pipe::Room;
use pipe::{Bin, Capacity, Ending, Expiry, Job, JobId, Line, Next, Queued, Ready};
pub(crate) use pipe::{Entry, Head, Loss, Progress, Reservation};
#[cfg(test)]
use {crate::limits::EXCESS_TIME, slots::Slots, std::task::Waker};

mod pipe;
mod submission;
pub(crate) use submission::{Prepared, Submission};

pub(crate) struct SessionConfig {
    pub h1: straumr_http_core::Limits,
    #[cfg(feature = "h2")]
    pub h2: straumr_http_core::h2::conn::ClientConfig,
    pub h1_read_ahead: crate::ReadAheadBytes,
    #[cfg(feature = "h2")]
    pub ping_timeout: straumr_base::time::Timeout<NonZeroDuration>,
    #[cfg(feature = "h2")]
    pub ping_interval: straumr_base::time::Timeout<NonZeroDuration>,
    pub head_timeout: straumr_base::time::Timeout,
    pub idle_timeout: straumr_base::time::Timeout,
    pub continue_timeout: straumr_base::time::Timeout,
    pub idle_pool: Option<straumr_base::time::Timeout>,
}
/// The HTTP/1 driver owns a single, withdrawable request. Multiplexed
/// writes, including those for retired streams, belong to the H2 engine.
enum Transmission {
    Serial {
        head: usize,
        tail: usize,
        started: bool,
        last: bool,
    },
    #[cfg(feature = "h2")]
    Multiplexed(straumr_http_core::h2::conn::RequestOutput),
}
struct WriteSpan {
    wire: Transmission,
    progress: Option<Arc<Progress>>,
    body: bool,
}
impl WriteSpan {
    fn started(&self) -> bool {
        match &self.wire {
            Transmission::Serial { started, .. } => *started,
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.started(),
        }
    }
    fn head(&self, uncertain: bool) -> Dispatch {
        if matches!(self.wire, Transmission::Serial { head: 0, .. }) {
            Dispatch::Sent
        } else if self.started() || uncertain {
            Dispatch::MaybeSent
        } else {
            Dispatch::NotSent
        }
    }
    /// How long the head is if all of it is still in the queue of so many bytes, with nothing
    /// before it and only its own body behind it.
    fn unsent_head(&self, queued: usize) -> Option<usize> {
        match self.wire {
            Transmission::Serial {
                head,
                tail,
                started: false,
                ..
            } if head > 0 && head <= tail && tail == queued => Some(head),
            _ => None,
        }
    }
    /// The head in the queue is another one now. The body behind it is the same.
    fn replace_head(&mut self, new: usize, queued: usize) {
        match &mut self.wire {
            Transmission::Serial { head, tail, .. } => (*head, *tail) = (new, queued),
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(_) => {}
        }
    }
    fn pending(&self) -> bool {
        match &self.wire {
            Transmission::Serial { tail, .. } => *tail > 0,
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.pending(),
        }
    }
    fn unsettled(&self) -> bool {
        match &self.wire {
            Transmission::Serial {
                started,
                last,
                tail,
                ..
            } => !started || *last && *tail > 0,
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.unsettled(),
        }
    }
    fn advance(&mut self, n: usize) {
        let complete = match &mut self.wire {
            Transmission::Serial {
                started,
                head,
                tail,
                last,
            } => {
                *started |= n != 0;
                *head = head.saturating_sub(n);
                *tail = tail.saturating_sub(n);
                *last && *tail == 0
            }
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(receipt) => receipt.complete(),
        };
        if complete && let Some(progress) = self.progress.take() {
            progress.complete();
        }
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
        now: Reading,
        cfg: &SessionConfig,
        wire: Transmission,
    ) -> Self {
        let span = WriteSpan {
            wire,
            progress: Some(Arc::clone(&job.pipe().progress)),
            body: upload.is_some(),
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
            final_status: None,
            upload,
            chunk: Vec::new(),
            pos: 0,
            final_block: false,
            expect,
            wait_until,
            head_end,
            idle_end: Deadline::after(now, cfg.idle_timeout),
            last_wait: Deadline::Never,
            stop: UploadStop::Active,
        }
    }

    fn success(&self) -> bool {
        self.final_status == Some(straumr_http_core::StatusClass::Success)
    }

    /// Some of the upload has not gone out: it is not all read, or its last
    /// bytes still wait in the output queue.
    fn uploading(&self) -> bool {
        self.upload.is_some() || self.span.body && self.span.pending()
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
        time: &dyn Fn() -> Reading,
    ) -> Poll<Result<usize>> {
        let Some((upload, reader)) = &mut self.upload else {
            return Poll::Pending;
        };
        if self.wait_until.is_some() || wire.output_full() {
            return Poll::Pending;
        }
        let end = if self.final_status.is_some() {
            self.job.end
        } else {
            self.job
                .end
                .earlier(self.head_end)
                .expect("one session clock")
        };
        let too_late = |wire: &E| {
            let now = time();
            end.passed(now).expect("one request clock") || wire.overdue(now)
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
                Poll::Ready(Err(Error::request_body(
                    crate::RequestBodyFailure::Panicked,
                )))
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
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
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
        match &mut self.span.wire {
            #[cfg(feature = "h2")]
            Transmission::Multiplexed(_) => {}
            Transmission::Serial {
                tail, last: queued, ..
            } => {
                *tail = wire.output().len();
                *queued = last && n == len;
            }
        }
        if last && n == len {
            self.upload = None;
        }
        Poll::Ready(Ok(n))
    }

    fn head(
        &mut self,
        protocol: HttpProtocol,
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
    fn heard(&mut self, now: Reading, idle: straumr_base::time::Timeout, searching: bool) {
        self.idle_end = Deadline::after(now, idle);
        if searching && self.final_status.is_some() {
            self.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
        }
    }
    /// How long the exchange may go on without progress.
    fn patience(&self) -> Timed {
        let head = Timed {
            end: if self.final_status.is_some() {
                Deadline::Never
            } else {
                self.head_end
            },
            kind: Reason::HeadTimeout,
        };
        // Credit since the last tick starts the idle time again there.
        if (self.final_status.is_some() || self.uploading()) && self.job.pipe().idle_eligible() {
            head.earlier(Timed {
                end: self.idle_end,
                kind: Reason::IdleTimeout,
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
    asked: Reading,
    now: Reading,
}
#[cfg(test)]
impl PollInterval {
    fn at(now: Reading) -> Self {
        Self { asked: now, now }
    }
}

pub(crate) struct Deadlines {
    pub connect: Deadline,
    pub total: Deadline,
}

struct Timed {
    end: Deadline,
    kind: Reason,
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
    #[cfg(feature = "h2")]
    Rejected(Error),
    #[cfg(feature = "h2")]
    Reset(Error),
    /// Only a peer reset or GOAWAY can give this assurance.
    #[cfg(feature = "h2")]
    Unprocessed(Error),
}

enum Step<'a, K> {
    NeedInput,
    #[cfg(feature = "h2")]
    Control,
    #[cfg(feature = "h2")]
    Retire(Retirement),
    Exchange(K, ExchangeEvent<'a>),
}

trait Engine: Send + 'static {
    type Key: Copy + Ord + Send;
    type Upload: Copy + Send;
    const PROTOCOL: HttpProtocol;
    /// Why a reset of one exchange retires the connection, if it does.
    const RESET: Option<Retirement>;
    fn limit(&self) -> usize;
    /// A serial exchange owns progress and can withdraw pending output.
    fn serial(&mut self) -> Option<(Self::Key, &mut http1::H1Engine)> {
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
    // `last`: the upload ends with these bytes, once all of them are taken.
    fn send(&mut self, upload: Self::Upload, bytes: &[u8], last: bool) -> Result<usize>;
    fn reset(&mut self, key: Self::Key);
    /// Whether `begin` can ever succeed again.
    fn can_begin(&self) -> bool {
        true
    }
    fn release(&mut self, _key: Self::Key, _n: usize) {}
    /// Nonempty input, including control frames between requests.
    fn feed(&mut self, bytes: &[u8], idle: bool, now: Reading) -> Result<usize>;
    /// EOF with exchanges still active. Only a close-delimited response
    /// can complete this way.
    fn feed_eof(&mut self) -> Result<()> {
        Err(Error::new(crate::Reason::Truncated))
    }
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
        now: Reading,
        seen: &mut dyn FnMut(Self::Key),
    ) -> Result<Step<'a, Self::Key>>;
    /// As [`Session::judge`].
    fn tick(&mut self, _asked: Reading, _now: Reading) -> Result<Deadline> {
        Ok(Deadline::Never)
    }
    /// The peer owes a sign of life, and is about to be given up without it.
    fn overdue(&self, _now: Reading) -> bool {
        false
    }
    fn output(&self) -> &[u8];
    fn output_full(&self) -> bool {
        self.output().len() >= OUTPUT_HIGH_WATER
    }
    fn transmission(&self, _: Self::Key, body: bool) -> Transmission {
        let head = self.output().len();
        Transmission::Serial {
            head,
            tail: head,
            started: false,
            last: !body,
        }
    }
    /// Whoever wrote has checked `n` against the output. More than that is a bug here, and panics.
    fn consume(&mut self, n: usize, now: Reading);
    /// The connection ends over `error`, which this side has found. Whether there
    /// is something in the output to tell the peer. All else that has not begun to
    /// go out is gone from there: those requests are told that they were not sent.
    fn farewell(&mut self, _error: &Error) -> bool {
        false
    }
}

fn header_error(error: straumr_http_core::HeaderMapError) -> Error {
    Error::wire(WireFailure::Header(error))
}

struct Session<E: Engine> {
    wire: Box<E>,
    active: BTreeMap<E::Key, Exchange<E::Upload>>,
    cfg: Arc<SessionConfig>,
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
    recovery: Recovery,
    cycle: Cycle,
    /// HTTP has got a byte, or a write failed in a way that does not say that the peer has gone.
    /// An end that comes after this is not one without a word: see
    /// [`Error::connection_ended_without_input`].
    silence_ruled_out: bool,
    security: Security,
    bin: Arc<Bin>,
}

enum Recovery {
    Open,
    Searching {
        error: Error,
        until: Deadline,
        held: bool,
    },
    Broken,
}
impl Recovery {
    fn loss(&self) -> Option<&Error> {
        match self {
            Self::Searching { error, .. } => Some(error),
            _ => None,
        }
    }
    /// A peer alert can explain a bare transport failure, but cannot
    /// supersede a TLS failure already seen on output.
    fn reason(&self, found: Error) -> Error {
        match self.loss() {
            Some(first) if !found.is_peer_alert() || first.tls().is_some() => first.clone(),
            _ => found,
        }
    }
    fn finish(&self, result: Result<()>) -> Result<()> {
        match result {
            Ok(()) => self.loss().cloned().map_or(Ok(()), Err),
            Err(e) => Err(self.reason(e)),
        }
    }
}
mod cycle;
use cycle::{Action, Cycle};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadTurn {
    Held,
    Bytes,
    Clear,
    Interrupted,
    PutOff,
}
impl ReadTurn {
    fn uncertain(self) -> bool {
        matches!(self, Self::Interrupted | Self::PutOff)
    }
}

impl<E: Engine> Session<E> {
    fn new(wire: E, cfg: Arc<SessionConfig>, cap: Arc<Capacity>, security: Security) -> Self {
        Self {
            wire: Box::new(wire),
            active: BTreeMap::new(),
            cfg,
            cap,
            turn: None,
            departed: Vec::new(),
            offered: false,
            backlog: None,
            recovery: Recovery::Open,
            cycle: Cycle::default(),
            silence_ruled_out: false,
            security,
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
        Error::closed(error.clone())
    }
    fn update_capacity(&self) {
        self.refresh(None);
    }
    fn refresh(&self, retire: Option<Retirement>) {
        let wire = &self.wire;
        self.cap.update(wire.limit(), wire.goaway(), retire);
    }
    /// The request that something was made ready for does not begin here. What others may wait
    /// for is let go of. This is not about one that has begun.
    fn forget(&mut self) {
        if let Some((_, wire)) = self.wire.serial() {
            wire.forget();
        }
    }
    /// What was made ready for a request that is not the next any more is let go of. Its caller
    /// can have given it up at any time, and another can have taken its place.
    fn tidy(&mut self) {
        if let Some(number) = self.wire.serial().and_then(|(_, wire)| wire.prepared())
            && self.cap.queued().is_none_or(|next| next.number != number)
        {
            self.forget();
        }
    }
    /// Which request can begin, and until when the next can wait if it cannot. The proxy that it
    /// waits for can run code of others, so nothing is locked, and a request can come right
    /// behind this, also in place of the one that this has seen. The proxy was not asked for that
    /// one, which has to wait for the next step. It has woken the pump for it.
    fn poll_next(&mut self, cx: &mut Context<'_>, clock: &Arc<dyn Clock>) -> (Ready, Deadline) {
        let Some((_, wire)) = self.wire.serial() else {
            return (Ready::Anybody, Deadline::Never);
        };
        let Some(next) = self.cap.queued() else {
            return (Ready::Nobody, Deadline::Never);
        };
        if wire.poll_ready(cx, &next, clock).is_pending() {
            return (Ready::Nobody, next.end);
        }
        let ready = wire.prepared().map_or(Ready::Anybody, Ready::Only);
        (ready, Deadline::Never)
    }
    /// Take one request from the queue, if it is `ready`. Returns whether anything was done.
    fn begin_next(&mut self, now: Reading, ready: Ready) -> bool {
        // A request that waits here can still be sent elsewhere.
        let full = self.wire.output_full();
        // A request with the wire to itself has times that cover this.
        if full && self.backlog.is_none() && self.wire.serial().is_none() {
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
                self.forget();
                drop(job.reject(error));
            }
            Next::Admitted(job) => self.admit(job, now),
        }
        true
    }
    fn admit(&mut self, job: Job, now: Reading) {
        let begun = self.wire.begin_prepared(job.number, &job.req.head);
        // Also after a success, which can be the last one.
        if !self.wire.can_begin() {
            self.cap.drain(Retirement::StreamsExhausted);
        }
        let (key, upload) = match begun {
            Ok(k) => k,
            Err(e) => {
                self.forget();
                self.update_capacity();
                // The queue has already admitted this job, but the engine refused it.
                job.pipe().progress.finish(Dispatch::NotSent);
                drop(job.reject(e));
                return;
            }
        };
        let ordinal = self.cap.begun();
        if let Some((_, wire)) = self.wire.serial() {
            wire.committed(job.pipe().progress.reused());
        }
        job.pipe().progress.begun(E::stream(key), ordinal);
        let head = self.wire.transmission(key, upload.is_some());
        self.active
            .insert(key, Exchange::new(job, upload, now, &self.cfg, head));
    }
    /// The response is over, with its head if that is all there was.
    fn complete(&mut self, key: E::Key, head: Option<Head>, excess: bool) -> Result<()> {
        match self.wire.serial().map_or(Ok(None), |(_, wire)| {
            wire.response_end(head.is_some(), excess)
        }) {
            Ok(reason) => {
                if let Some(reason) = reason {
                    self.cap.drain(reason);
                }
                self.end(key, head, Ok(()));
                Ok(())
            }
            Err(e) => {
                // After a failed write that is the failure to tell.
                let e = self.recovery.reason(e);
                self.cap.fail(Stop::Failure, self.refusal(&e));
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
                        self.recovery.loss().filter(|_| x.stop.cut()),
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
            if self.wire.output().is_empty() || self.recovery.loss().is_some() {
                self.unsent(&x.span);
            } else if x.span.unsettled() {
                self.departed.push(x.span);
            }
            // This wakes callers, which can run any code, so the span is in its place.
            self.update_capacity();
            x.job.delivery.finish(head, result);
        }
    }
    /// No more of this request goes out.
    fn unsent(&self, span: &WriteSpan) {
        if !span.started()
            && !self.offered
            && let Some(progress) = &span.progress
        {
            progress.finish(Dispatch::NotSent);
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
    fn received(&mut self, mut bytes: &[u8], now: Reading) -> Result<()> {
        self.io_progress(now);
        loop {
            let n = self.wire.feed(bytes, self.active.is_empty(), now)?;
            self.drain(now, n < bytes.len())?;
            if n > 0
                && let Some(key) = self.wire.receiving()
                && let Some(x) = self.active.get_mut(&key)
            {
                x.heard(now, self.cfg.idle_timeout, self.recovery.loss().is_some());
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

    fn drain(&mut self, now: Reading, excess: bool) -> Result<()> {
        loop {
            let active = &self.active;
            let mut seen = |key: E::Key| {
                if let Some(x) = active.get(&key) {
                    x.job.pipe().progress.observed_head();
                }
            };
            let (key, event) = match self.wire.poll(active.is_empty(), now, &mut seen)? {
                Step::NeedInput => break,
                #[cfg(feature = "h2")]
                Step::Retire(reason) => {
                    self.refresh(Some(reason));
                    continue;
                }
                #[cfg(feature = "h2")]
                Step::Control => {
                    self.update_capacity();
                    continue;
                }
                Step::Exchange(key, event) => (key, event),
            };
            let Some(x) = self.active.get_mut(&key) else {
                continue;
            };
            x.heard(now, self.cfg.idle_timeout, self.recovery.loss().is_some());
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
                    let waits =
                        self.wire.serial().is_some() && x.span.head(false) != Dispatch::Sent;
                    let mut head = x.head(E::PROTOCOL, status, headers, waits)?;
                    x.heard(now, self.cfg.idle_timeout, self.recovery.loss().is_some());
                    head.handshake = self.security.origin_handshake();
                    if x.stop.stopped()
                        && let Some((_, wire)) = self.wire.serial()
                    {
                        wire.stop_upload();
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
                #[cfg(feature = "h2")]
                ExchangeEvent::Rejected(error) | ExchangeEvent::Reset(error) => {
                    self.end(key, None, Err(error));
                    continue;
                }
                #[cfg(feature = "h2")]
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
    fn tick(&mut self, now: Reading) -> Result<Option<Deadline>> {
        let mut next = Deadline::Never;
        let mut failed = Vec::new();
        if self.cap.take_reap() {
            let given_up = |(&key, x): (&E::Key, &Exchange<E::Upload>)| {
                x.job.pipe().cancel.load(SeqCst).then_some(key)
            };
            let given_up: Vec<E::Key> = self.active.iter().filter_map(given_up).collect();
            for key in given_up {
                // Nobody is left to hear it.
                self.end(key, None, Err(Error::new(crate::Reason::Transport)));
            }
        }
        for (&key, x) in &mut self.active {
            let pipe = x.job.pipe();
            let n = pipe.take_credit();
            if n > 0 {
                self.wire.release(key, n);
                x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
            }
            if x.job.end.passed(now).expect("one request clock") {
                failed.push(key);
                continue;
            }
            next = next.earlier(x.job.end).expect("one session clock");
            if let Some(wait) = x.wait_until {
                if wait.passed(now).expect("one request clock") {
                    x.wait_until = None;
                } else {
                    next = next.earlier(wait).expect("one session clock");
                }
            }
        }
        for key in failed {
            self.end(
                key,
                None,
                Err(Error::new(crate::Reason::TotalTimeout { waiting: None })),
            );
        }
        if self.active.is_empty() {
            if self.cap.drained() {
                return Ok(None);
            }
            if let Some(pool) = self.cfg.idle_pool {
                match self.cap.expire(now, pool) {
                    // Its job is on the way, or its drop wakes the pump.
                    Expiry::Leased => {}
                    Expiry::At(end) => next = next.earlier(end).expect("one session clock"),
                    Expiry::Expired => return Ok(None),
                }
            }
        }
        // Last, since what is done above can free a place.
        Ok(Some(
            next.earlier(self.cap.lapse(now))
                .expect("one session clock"),
        ))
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
    fn judge(&mut self, PollInterval { asked, now }: PollInterval) -> Result<Verdict> {
        let queued = self.wire.output().len();
        // No ping can go out on a dead connection, and none be answered.
        let mut next = match self.recovery.loss() {
            Some(_) => Deadline::Never,
            None => self.wire.tick(asked, now)?,
        };
        let mut failed = Vec::new();
        for (&key, x) in &self.active {
            let timed = x.patience();
            let end = if matches!(self.recovery, Recovery::Searching { held: true, .. }) {
                timed.end
            } else {
                timed.end.earlier(x.last_wait).expect("one session clock")
            };
            if end.passed(asked).expect("one request clock") {
                // A dead writer owns any expiry while waiting for its last response.
                let error = self.recovery.reason(Error::new(timed.kind));
                failed.push((key, error));
            } else {
                next = next.earlier(end).expect("one session clock");
            }
        }
        if self.active.is_empty()
            && let Recovery::Searching { until, error, .. } = &self.recovery
        {
            if until.passed(asked).expect("one request clock") {
                return Err(error.clone());
            }
            next = next.earlier(*until).expect("one session clock");
        }
        let mut acted = !failed.is_empty();
        // Whoever waits for room is refused and can be sent elsewhere, and
        // nobody is put behind them. What is under way has its own times: a
        // response can still come in while the peer reads nothing.
        if self.recovery.loss().is_none()
            && let Some(backlog) = &mut self.backlog
        {
            let Timed { end, kind } = Timed {
                end: backlog.byte,
                kind: Reason::IdleTimeout,
            }
            .earlier(Timed {
                end: backlog.room,
                kind: Reason::HeadTimeout,
            });
            if end.passed(asked).expect("one request clock") {
                // Once is enough: the connection takes no more requests.
                *backlog = Backlog {
                    byte: Deadline::Never,
                    room: Deadline::Never,
                };
                let refusal = self.refusal(&Error::new(kind));
                self.cap
                    .fail(Stop::Retired(Retirement::OutputStalled), refusal);
                acted = true;
            } else {
                next = next.earlier(end).expect("one session clock");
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

    fn poll_source(
        &mut self,
        round: cycle::Round,
        source: cycle::Source,
        cx: &mut Context<'_>,
        clock: &Arc<dyn Clock>,
        time: &dyn Fn() -> Reading,
    ) -> Result<Action> {
        Ok(match source {
            cycle::Source::Prepare => {
                let ready = self.poll_next(cx, clock);
                self.prepared(round, ready, time())
            }
            cycle::Source::Upload => {
                let changed = self.uploads(cx, time);
                self.uploaded(round, changed)
            }
            cycle::Source::BeforeWrite => {
                self.before_write()?;
                self.approved(round, time())
            }
        })
    }

    fn uploads(&mut self, cx: &mut Context<'_>, time: &dyn Fn() -> Reading) -> bool {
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

    fn wrote(&mut self, result: Poll<io::Result<usize>>, now: Reading) -> Poll<Offer> {
        // From the offer until the result even a panic must leave dispatch
        // uncertain. Only an explicit rejection rules out consumption.
        self.offered = match &result {
            Poll::Ready(Ok(n)) => *n != 0,
            Poll::Ready(Err(e)) => !was_interrupted(e),
            Poll::Pending => false,
        };
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(0)) => {
                self.die(io::ErrorKind::WriteZero.into(), now);
                Poll::Ready(Offer::Failed)
            }
            Poll::Ready(Ok(n)) => {
                self.written(n, now);
                self.offered = false;
                Poll::Ready(Offer::Taken)
            }
            Poll::Ready(Err(e)) if was_interrupted(&e) => {
                discard(e);
                Poll::Ready(Offer::Interrupted)
            }
            Poll::Ready(Err(e)) => {
                self.tell_head(true);
                self.die(e, now);
                Poll::Ready(Offer::Failed)
            }
        }
    }

    fn flushed(&mut self, result: Poll<io::Result<()>>, now: Reading) -> Poll<Offer> {
        match std::task::ready!(result) {
            Ok(()) => Poll::Ready(Offer::Taken),
            Err(e) if was_interrupted(&e) => {
                discard(e);
                Poll::Ready(Offer::Interrupted)
            }
            Err(e) => {
                self.die(e, now);
                Poll::Ready(Offer::Failed)
            }
        }
    }

    /// The transport took `n` bytes of the output queue.
    fn written(&mut self, n: usize, now: Reading) {
        let idle_end = Deadline::after(now, self.cfg.idle_timeout);
        for x in self.active.values_mut() {
            if x.span.body && x.span.pending() {
                x.idle_end = idle_end;
            }
            if matches!(x.span.wire, Transmission::Serial { .. }) {
                x.span.advance(n);
            }
        }
        self.tell_head(false);
        self.wire.consume(n, now);
        #[cfg(feature = "h2")]
        for x in self.active.values_mut() {
            if matches!(x.span.wire, Transmission::Multiplexed(_)) {
                x.span.advance(n);
            }
        }
        self.departed.retain_mut(|span| {
            span.advance(n);
            span.unsettled()
        });
        if !self.wire.output_full() {
            self.backlog = None;
        } else if let Some(backlog) = &mut self.backlog {
            backlog.byte = idle_end;
        }
        self.io_progress(now);
    }

    fn tell_head(&mut self, uncertain: bool) {
        if let Some((key, wire)) = self.wire.serial()
            && let Some(x) = self.active.get(&key)
        {
            wire.head = x.span.head(uncertain);
        }
    }
    /// The hook of a forward proxy, before the head goes out.
    fn before_write(&mut self) -> Result<()> {
        let Some((key, wire)) = self.wire.serial() else {
            return Ok(());
        };
        // What is left of a request that is over does not go out: see `withdrawn`.
        let Some(x) = self.active.get_mut(&key) else {
            return Ok(());
        };
        wire.before_write(&x.job.req.head, &mut x.span)
            .map_err(|e| {
                if x.span.started() {
                    Error::interrupted_write(e)
                } else {
                    e
                }
            })
    }

    /// The request that has the wire to itself is answered, out of time or given
    /// up, and no more of it may go out. Several requests share the output queue of
    /// HTTP/2, where what is in it cannot be taken back.
    fn withdrawn(&mut self, now: Reading) -> bool {
        self.wire.serial().is_some_and(|(key, _)| {
            self.active.get(&key).is_none_or(|x| {
                x.job.end.passed(now).expect("one request clock")
                    || x.job.pipe().cancel.load(SeqCst)
            })
        })
    }

    /// The transport has given its last, before anybody hears of it. `reset`: with a failure of
    /// the peer's, and not with an end.
    ///
    /// Only a read says so. A failed write leaves it open whether something can still be read, and
    /// so does a search for an answer that ends because nothing came in time. TLS gives a failed write
    /// as the error of a read that has reached the end, so over TLS a failure is no end either. That leaves the goodbye of the peer.
    fn input_ended(&self, reset: bool) {
        if !self.silence_ruled_out && (!reset || self.security.is_plain()) {
            self.cap.ended_without_input();
        }
    }

    /// Nothing more goes out. An answer is still waited for: a fixed time for its head, and as
    /// long again whenever the rest of it goes on. That holds for every failed write alike.
    /// Which of them leave the other direction open, nobody can tell from the error.
    fn die(&mut self, error: io::Error, now: Reading) {
        self.silence_ruled_out |= !is_reset(&error);
        for x in self.active.values_mut() {
            if x.uploading() && !x.stop.stopped() {
                x.stop = UploadStop::WriterFailed;
            }
            x.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
        }

        // Before anybody is told.
        self.settle();
        let error = Error::broken(self.security.tls_peer(), false, error);
        self.bin.keep(error.clone());
        self.cap.fail(
            if self.cap.served() {
                Stop::Failure
            } else {
                Stop::AwaitAlert
            },
            self.refusal(&error),
        );
        self.recovery = Recovery::Searching {
            error,
            until: Deadline::after(now, LAST_ANSWER_TIME),
            held: false,
        };
    }

    /// The peer sends no more: an idle close, the end of a body that goes on
    /// until then, or something is missing.
    fn ended(&mut self, now: Reading) -> Result<()> {
        let fed = if self.active.is_empty() {
            Ok(())
        } else {
            self.io_progress(now);
            self.wire.feed_eof().and_then(|()| self.drain(now, false))
        };
        if fed.is_ok() {
            self.cap.drain(Retirement::PeerClosed);
        }
        self.recovery.finish(fed.and_then(|()| {
            if self.active.is_empty() {
                Ok(())
            } else {
                Err(Error::new(crate::Reason::Truncated))
            }
        }))
    }

    /// The next read can contain both the head and the body. Only the
    /// reader can reduce the buffered count while the pump is reading.
    fn read_room(&mut self) -> usize {
        let Some((key, _)) = self.wire.serial() else {
            return READ_BLOCK;
        };
        let Some(x) = self.active.get(&key) else {
            return READ_BLOCK;
        };
        let limit = self.cfg.h1_read_ahead.get();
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
    fn room(&mut self, now: Reading) -> usize {
        let room = self.read_room();
        if let Recovery::Searching { held, .. } = &mut self.recovery
            && std::mem::replace(held, room == 0)
            && room > 0
        {
            for x in self.active.values_mut() {
                x.last_wait = Deadline::after(now, LAST_ANSWER_TIME);
            }
        }
        room
    }

    fn io_progress(&mut self, now: Reading) {
        if let Some((key, _)) = self.wire.serial()
            && let Some(x) = self.active.get_mut(&key)
        {
            x.idle_end = Deadline::after(now, self.cfg.idle_timeout);
        }
    }
}
/// Whether a socket says with this that the peer has gone. After a time without an answer, for one,
/// it says something else. An error with a payload is no socket's, but one of what lies over it.
fn is_reset(error: &io::Error) -> bool {
    error.get_ref().is_none() && straumr_host::failure::departed(error)
}
fn was_interrupted(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::Interrupted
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
    preferred: HttpProtocol,
    handed_over: bool,
    cfg: Arc<SessionConfig>,
    home: &Home,
    clock: Arc<dyn Clock>,
) -> Result<(Entry, Reservation)> {
    let single = cfg.idle_pool.is_none().then_some(Retirement::ReuseDisabled);
    let transport = transport.into_parts();
    let laid = Laid {
        io: transport.io,
        security: transport.security,
        preferred,
        handed_over,
    };
    let forward = match transport.route {
        #[cfg(feature = "h2")]
        TransportRoute::Origin(HttpProtocol::Http2) => {
            let wire = http2::H2Engine::new(
                &cfg,
                slot.connection(),
                straumr_base::time::now(clock.as_ref()),
            );
            return launch(slot, wire, laid, cfg, home, clock, single);
        }
        TransportRoute::Origin(HttpProtocol::Http1) => None,
        TransportRoute::Forward(proxy) => Some(proxy),
        TransportRoute::Origin(_) => {
            return Err(ConnectError::new(ConnectReason::InvalidRoute).into());
        }
    };
    let wire = http1::H1Engine::new(&cfg, forward);
    launch(slot, wire, laid, cfg, home, clock, single)
}

/// One more, for the tests here.
#[cfg(test)]
pub(crate) fn connection() -> ClientConnection {
    ClientConnection::next(ClientPurpose::Application)
}

/// The stream of a new connection and what its connector said of it.
struct Laid {
    io: Box<dyn Duplex>,
    security: Security,
    /// What it was asked for.
    preferred: HttpProtocol,
    handed_over: bool,
}

fn launch<E: Engine>(
    slot: slots::Granted,
    wire: E,
    laid: Laid,
    cfg: Arc<SessionConfig>,
    home: &Home,
    clock: Arc<dyn Clock>,
    single: Option<Retirement>,
) -> Result<(Entry, Reservation)> {
    let (entry, reservation, line) = Entry::opened(
        slot.connection(),
        E::PROTOCOL,
        wire.limit(),
        single,
        E::RESET,
        laid.handed_over,
    );
    let slot = slot.serve(entry.capacity());
    let session = Session::new(wire, cfg, entry.capacity(), laid.security);
    #[cfg(feature = "blocking")]
    let id = slot.connection().id;
    // The line tells the end from here on, whatever becomes of the task, and that can be
    // before this thread goes on.
    straumr_diagnostics::report!(crate::telemetry::Event::HttpConnectionOpened {
        connection: slot.connection(),
        preferred: laid.preferred,
        protocol: E::PROTOCOL,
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
struct Pump<E: Engine> {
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
        Self {
            line,
            io: Contained::new(io),
            session,
            slot,
            bin,
        }
    }
}
/// The line answers what is still queued, and a request there can have the turn with a password.
/// So that goes before, also if the task is taken down in the middle. What is of a request that
/// has begun stays for the order above.
impl<E: Engine> Drop for Pump<E> {
    fn drop(&mut self) {
        // Rust drops every field in declaration order even if this unwinds.
        self.session.forget();
    }
}

/// `clock` is that of every request it is given, whose ends it judges.
async fn pump<E: Engine>(mut work: Pump<E>, clock: Arc<dyn Clock>) {
    work.line.starting_thread = false;
    let Pump {
        line,
        io,
        session: s,
        slot,
        bin,
    } = &mut work;
    let io = &mut **io;
    let mut alarm = straumr_base::time::Alarm::off(Arc::clone(&clock));
    let mut buf = vec![0; READ_BLOCK];
    let time = || straumr_base::time::now(clock.as_ref());
    let result: Result<()> = std::future::poll_fn(|cx| {
        s.cap.wake.register(cx.waker());
        for _ in 0..PUMP_STEPS_PER_POLL {
            let mut action = s.start(time())?;
            loop {
                action = match action {
                    Action::Read(round, room) => {
                        let (read, lost) = (room > 0)
                            .then(|| {
                                ask_past_loss(cx, |cx| {
                                    Pin::new(&mut *io)
                                        .poll_read(cx, &mut buf[..room])
                                        .map(|r| straumr_base::Transfer::Read.count(room, r))
                                })
                            })
                            .unzip();
                        s.read_result(round, (read, lost.flatten()), &buf, time())?
                    }
                    Action::Source(round, source) => {
                        s.poll_source(round, source, cx, &clock, &time)?
                    }
                    Action::Write(round) => {
                        let bytes = s.wire.output();
                        let result = Pin::new(&mut *io)
                            .poll_write(cx, bytes)
                            .map(|r| straumr_base::Transfer::Write.count(bytes.len(), r));
                        s.write_result(round, result, time())
                    }
                    Action::Flush(round) => {
                        s.flush_result(round, Pin::new(&mut *io).poll_flush(cx), time())
                    }
                    Action::Judge(round) => s.verdict(&round, time())?,
                    Action::Again => break,
                    Action::Wait(end) => {
                        alarm.set(end);
                        std::task::ready!(alarm.poll(cx));
                        break;
                    }
                    Action::Done => return Poll::Ready(Ok(())),
                }
            }
        }
        straumr_base::time::repoll(cx.waker());
        Poll::Pending
    })
    .await;
    let close = s.finish(line, bin, &result);
    close.run(s, io, slot, &mut buf, &clock).await;
}

#[cfg(test)]
trait BeginTest: Engine {
    fn begin(
        &mut self,
        request: &Request,
        host: &OriginHost,
    ) -> Result<(Self::Key, Option<Self::Upload>)> {
        self.begin_prepared(JobId::FIRST, &Prepared::for_engine(request, host))
    }
}
#[cfg(test)]
impl<E: Engine> BeginTest for E {}
#[cfg(test)]
mod tests;
