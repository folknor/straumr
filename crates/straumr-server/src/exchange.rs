//! Per-request decisions shared by the server drivers.
#[cfg(feature = "web")]
use crate::failure::Kept;
use crate::{
    BodyError, ExchangeConfig, RequestHead, ServerEvent, UploadLimit,
    failure::Failed,
    goodbye::Goodbye,
    pace::{self, Pace},
    time::Deadline,
};
use crate::{
    BodyFraming, BodyLimit, BodyPlan, HttpDate, PeerError, PreparedResponse, Progress, Response,
    ServerConn,
};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};
#[cfg(feature = "web")]
use std::{
    sync::{
        OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};
#[cfg(feature = "web")]
use straumr_base::{
    panics::let_go,
    wakers::{CallerWaker, wake_all},
};
use straumr_http_core::{CloseReason, Persistence};
use straumr_time::Clock;

/// A connection cancellation must escape the exchange, and so must a
/// connection that timed out by itself. Only a budget of the driver's is
/// eligible for a 408 response.
pub(crate) fn phase_timeout(error: &io::Error) -> bool {
    crate::time::is_expired(error)
}

/// A handler answered with a 101, or a 2xx to CONNECT, that this driver
/// cannot follow up. The client got a 500.
#[derive(Clone, Copy, Debug)]
pub struct HandoffRefused;

impl std::fmt::Display for HandoffRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nobody can take the connection over from this driver")
    }
}
impl std::error::Error for HandoffRefused where Self: Send + Sync + 'static {}
impl From<HandoffRefused> for io::Error {
    fn from(error: HandoffRefused) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}

/// How much of one body may be read, counted from its first byte whoever reads
/// it. `consumed` exceeds `ceiling` only after a refusal.
pub(crate) struct BodyBudget {
    ceiling: u64,
    consumed: u64,
}

#[derive(Debug)]
pub(crate) struct TooLarge;

/// The most that one Vec can hold, also on a narrow target.
pub(crate) struct CollectionCapacity(u64);
impl CollectionCapacity {
    pub(crate) fn new(limit: BodyLimit) -> Self {
        Self(limit.0.min(isize::MAX as u64))
    }
    #[cfg(feature = "multipart")]
    pub(crate) fn remaining(self, used: usize) -> usize {
        usize::try_from(self.0)
            .unwrap_or(usize::MAX)
            .saturating_sub(used)
    }
}

impl BodyBudget {
    pub(crate) fn collection(limit: BodyLimit) -> BodyBudget {
        BodyBudget {
            ceiling: CollectionCapacity::new(limit).0,
            consumed: 0,
        }
    }
    #[cfg(feature = "web")]
    pub(crate) fn unlimited() -> BodyBudget {
        BodyBudget {
            ceiling: u64::MAX,
            consumed: 0,
        }
    }

    /// Refuse a body that is known to be too long. This spends nothing.
    pub(crate) fn admit(&self, length: Option<u64>) -> Result<(), TooLarge> {
        if length.is_some_and(|n| n > self.ceiling) {
            Err(TooLarge)
        } else {
            Ok(())
        }
    }

    /// Hold the body to one more limit, or refuse it if it is known to be, or
    /// has already been, longer. A second time changes nothing, and a body that
    /// was refused stays so under a wider limit.
    #[cfg(feature = "web")]
    pub(crate) fn restrict(
        &mut self,
        limit: BodyLimit,
        length: Option<u64>,
    ) -> Result<(), TooLarge> {
        self.ceiling = self.ceiling.min(limit.0);
        self.admit(Some(self.consumed))?;
        self.admit(length)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<(), TooLarge> {
        let consumed = self.consumed.checked_add(n as u64);
        self.consumed = consumed.filter(|n| *n <= self.ceiling).ok_or(TooLarge)?;
        Ok(())
    }

    /// The cap is on what is still to be read.
    #[cfg(feature = "web")]
    pub(crate) fn restrict_collection(&mut self, cap: BodyLimit) {
        let end = self.consumed.saturating_add(CollectionCapacity::new(cap).0);
        self.ceiling = self.ceiling.min(end);
    }

    /// Bytes that can still be delivered into the caller's buffer.
    #[cfg(feature = "web")]
    pub(crate) fn read_size(&self, available: usize) -> usize {
        let left = self.ceiling.saturating_sub(self.consumed);
        available.min(usize::try_from(left).unwrap_or(usize::MAX))
    }
}

pub(crate) fn declared_length(framing: BodyFraming) -> Option<u64> {
    match framing {
        BodyFraming::Length(n) => Some(n),
        _ => None,
    }
}

/// Handling of invalid heads, before the application sees a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadErrors {
    /// Include parser detail and answer partial head timeouts with 408.
    Detailed,
    /// Close on timeout, incomplete EOF or HTTP/2 preface. Empty error
    /// responses, with unsupported versions and transfer codings mapped to 400.
    Empty,
}

/// Whether it is one is only settled when the connection leaves the stage in
/// which it waits for a head, and the server may have called it back by then.
/// What the client sent is told all the same.
#[derive(Clone, Copy)]
pub(crate) enum HeadFailure {
    Parse(PeerError),
    /// No failure if the place is lost by then: the server waited no longer.
    Timeout,
}

/// Which protocols a driver can actually serve.
#[derive(Clone, Copy)]
pub(crate) enum Protocols {
    Http1,
    #[cfg(any(feature = "web", all(feature = "tls", feature = "tokio")))]
    Both,
}
#[cfg(feature = "web")]
impl Protocols {
    pub fn web(http2: Option<crate::web::Http2>) -> Self {
        if http2.is_some() {
            Self::Both
        } else {
            Self::Http1
        }
    }
}

impl HeadErrors {
    pub(crate) fn refusal(self, error: PeerError) -> Response {
        match self {
            Self::Detailed => Response::from_error(&error),
            Self::Empty => Response::new(error.status().into()),
        }
    }

    pub(crate) fn response(self, conn: &mut ServerConn, failure: HeadFailure) -> Option<Response> {
        use HeadFailure::{Parse, Timeout};
        use PeerError::{
            Http2Preface, UnexpectedEof, UnsupportedTransferEncoding, UnsupportedVersion,
        };
        let response = match (self, failure) {
            (_, Timeout) if matches!(conn.progress(), Progress::Idle | Progress::Closed) => {
                return None;
            }
            (Self::Detailed, Timeout) => Response::new(crate::FinalStatus::REQUEST_TIMEOUT),
            (Self::Empty, Timeout | Parse(UnexpectedEof | Http2Preface)) => return None,
            (Self::Empty, Parse(UnsupportedVersion | UnsupportedTransferEncoding)) => {
                Response::new(crate::FinalStatus::BAD_REQUEST)
            }
            (_, Parse(error)) => self.refusal(error),
        };
        // A partial head must become a failed request before it can be answered.
        if conn.progress() == Progress::Head {
            conn.feed_eof();
            drop(conn.poll());
        }
        Some(response.close())
    }
}

/// Validate a response before anything is done for it or written. One that
/// cannot be sent is the application's mistake.
pub(crate) fn prepare<'a>(
    conn: &'a mut ServerConn,
    response: &'a Response,
) -> Result<PreparedResponse<'a>, Failed> {
    conn.prepare_response(response)
        .map_err(|e| Failed::application(io::Error::new(io::ErrorKind::InvalidInput, e)))
}

/// Write the head of an answer that the server has made itself, in place of one
/// that cannot be sent. There is nothing to put in the place of this one.
pub(crate) fn instead(
    conn: &mut ServerConn,
    response: Response,
    date: Option<&HttpDate>,
    out: &mut Vec<u8>,
) -> Result<(BodyPlan, Response), Failed> {
    out.clear();
    let prepared = prepare(conn, &response).map_err(|failed| Failed::internal(failed.error))?;
    let plan = prepared.commit(date, out);
    Ok((plan, response))
}

/// Driver preflight and engine validation share one recovery point. Report the
/// original error once, then propagate any failure of the fallback itself. For
/// drivers without a policy of their own for the fallback.
pub(crate) fn head_out(
    conn: &mut ServerConn,
    candidate: Result<Response, Failed>,
    date: Option<&HttpDate>,
    out: &mut Vec<u8>,
    report: impl FnOnce(Failed),
) -> Result<(BodyPlan, Response), Failed> {
    out.clear();
    let sent = candidate.and_then(|response| {
        let plan = prepare(conn, &response)?.commit(date, out);
        Ok((plan, response))
    });
    sent.or_else(|error| {
        report(error);
        instead(conn, crate::invalid_response(), date, out)
    })
}

/// Sans-IO policy over ServerConn. The application can borrow a head for
/// synchronous dispatch or own it while streaming through an async handler.
pub(crate) struct Exchange {
    cfg: ExchangeConfig,
    /// Read here alone, so that no driver has its own idea of when the time
    /// for a head starts.
    clock: Arc<dyn Clock>,
    deadline: Deadline,
    /// The deadline is that of the wait between requests, and gives way to
    /// one for the head as soon as a request begins.
    idle: bool,
    /// When the last request was done with, since when the connection may
    /// have been idle. Set whether or not that has a budget of its own.
    since: Option<Instant>,
}

pub(crate) enum Head<'a> {
    Read(Deadline),
    Call(RequestHead<'a>),
    Again,
    Close,
    Failed(HeadFailure),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum UploadDisposition {
    Complete,
    Skipped,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextInput {
    Idle,
    Begun,
}
impl From<bool> for NextInput {
    fn from(begun: bool) -> Self {
        if begun { Self::Begun } else { Self::Idle }
    }
}

pub(crate) enum Turn<H> {
    Dispatch(H),
    Refuse(HeadFailure),
    Close,
}

impl Exchange {
    /// The parser has the first word even if the connection has since expired.
    /// A recalled place silences a timeout, never a parse failure. Claim and
    /// publish the new phase before sampling time or calling application code.
    pub fn decide<H, D>(
        driver: &mut D,
        head: Result<H, HeadFailure>,
        claim: impl FnOnce(&mut D, crate::Phase) -> bool,
        alive: impl Fn(&D) -> Result<(), crate::Cancelled>,
        report: impl FnOnce(Failed),
    ) -> Result<Turn<H>, Failed> {
        let phase = if head.is_ok() {
            crate::Phase::Handler
        } else {
            crate::Phase::Response
        };
        if !claim(driver, phase) {
            if let Err(parse @ HeadFailure::Parse(_)) = head {
                report(parse.failed());
            }
            return Ok(Turn::Close);
        }
        if let Err(failure) = head {
            if matches!(failure, HeadFailure::Timeout) {
                alive(driver)?;
            }
            report(failure.failed());
        }
        alive(driver)?;
        Ok(match head {
            Ok(head) => Turn::Dispatch(head),
            Err(failure) => Turn::Refuse(failure),
        })
    }

    /// A cut-short read still owes the peer a goodbye. Only a phase timeout
    /// may turn into an HTTP answer.
    pub fn after_read(error: Failed) -> Result<Option<HeadFailure>, Failed> {
        if error.cut_short() {
            Ok(None)
        } else if phase_timeout(&error.error) {
            Ok(Some(HeadFailure::Timeout))
        } else {
            Err(error)
        }
    }

    pub fn resumed(since: Option<Instant>, read: &Result<(), Failed>, conn: &ServerConn) -> bool {
        since.is_some() && read.is_ok() && conn.progress() != Progress::Idle
    }

    /// Call it when the connection is ready to be served: the time for its
    /// first head starts here.
    pub fn new(cfg: ExchangeConfig, clock: &Arc<dyn Clock>) -> (Self, ServerConn) {
        let mut conn = ServerConn::with_limits(cfg.limits);
        conn.set_keep_alive(cfg.keep_alive);
        (
            Self {
                cfg,
                clock: Arc::clone(clock),
                deadline: Deadline::after(
                    straumr_time::now(clock.as_ref()),
                    cfg.head_timeouts.head,
                ),
                idle: false,
                since: None,
            },
            conn,
        )
    }

    pub fn poll<'a>(&mut self, conn: &'a mut ServerConn) -> io::Result<Head<'a>> {
        // Not at the first byte: empty lines are no request, and extend
        // nothing.
        if self.idle && conn.progress() != Progress::Idle {
            self.idle = false;
            self.deadline = Deadline::after(
                straumr_time::now(self.clock.as_ref()),
                self.cfg.head_timeouts.head,
            );
        }
        let event = conn.poll();
        // What is malformed is that however late it is found.
        if event.is_ok() && self.deadline.passed(straumr_time::now(self.clock.as_ref())) {
            return Ok(Head::Failed(HeadFailure::Timeout));
        }
        Ok(match event {
            Ok(ServerEvent::Request(head)) => Head::Call(head),
            Ok(ServerEvent::NeedInput) => Head::Read(self.deadline),
            Ok(ServerEvent::RequestEnd) => Head::Again,
            Ok(ServerEvent::Closed) => Head::Close,
            Err(e) => Head::Failed(HeadFailure::Parse(e)),
            _ => return Err(io::Error::other("unexpected HTTP head state")),
        })
    }

    /// Bound read-ahead while leaving room to recognize the HTTP/2 preface.
    /// Only the scanner can enforce the head limit because it also counts
    /// leading empty lines already removed from the input.
    pub fn capacity(&self, conn: &ServerConn) -> usize {
        self.cfg
            .limits
            .max_head_bytes()
            .max(straumr_http_core::H2_PREFACE.len())
            .saturating_sub(conn.remaining_input().len())
    }

    /// Since when a connection that waits for its next request has done so.
    /// Another peer may have its place meanwhile. None before the first
    /// request, and once one has begun.
    pub fn idle_since(&self, conn: &ServerConn) -> Option<Instant> {
        self.since.filter(|_| conn.progress() == Progress::Idle)
    }

    pub fn before_reply(conn: &mut ServerConn, upload: UploadDisposition, stopping: bool) -> bool {
        let unread = upload != UploadDisposition::Complete || conn.progress() == Progress::Body;
        if unread || stopping {
            conn.set_keep_alive(false);
        }
        unread
    }

    /// Return how to close, if that is next. The transition callback
    /// arbitrates reuse against listener shutdown under its admission lock.
    /// `begun` says that the next request has, in input that the engine has
    /// not been given yet.
    pub fn finish(
        &mut self,
        conn: &ServerConn,
        unread: bool,
        begun: NextInput,
        transition: impl FnOnce() -> bool,
    ) -> Option<Goodbye> {
        let now = straumr_time::now(self.clock.as_ref());
        let buffered = !conn.remaining_input().is_empty();
        let persistence = conn.persistence();
        if !persistence.is_keep_alive() || conn.is_upgraded() || !transition() {
            return Some(Goodbye {
                unread: unread || buffered,
                purpose: if persistence == Persistence::CloseAfter(CloseReason::UntilClose) {
                    crate::goodbye::Purpose::CompleteReply
                } else {
                    crate::goodbye::Purpose::Cleanup
                },
            });
        }
        let timeouts = self.cfg.head_timeouts;
        let idle = timeouts
            .idle
            .filter(|_| begun == NextInput::Idle && conn.progress() == Progress::Idle);
        self.since = Some(now);
        self.idle = idle.is_some();
        self.deadline = Deadline::after(now, idle.unwrap_or(timeouts.head));
        None
    }
}

pub(crate) fn expectation_refusal(head: &RequestHead<'_>, route_unknown: bool) -> Option<Response> {
    (!route_unknown && head.has_unknown_expectation())
        .then(|| Response::new(crate::FinalStatus::EXPECTATION_FAILED))
}

impl HeadFailure {
    pub fn failed(&self) -> Failed {
        use crate::FailureCause;
        match self {
            Self::Parse(e) => Failed::new(
                FailureCause::from(*e),
                io::Error::new(io::ErrorKind::InvalidData, *e),
            ),
            Self::Timeout => Failed::new(FailureCause::Timeout, crate::time::expired()),
        }
    }
}

/// What the application did with the body of one request, shared by the body
/// it holds and the driver that feeds it. Also what has ended the exchange, for
/// the workers that make its [reply](Reading).
///
/// The parser runs ahead of the application by whatever happened to arrive
/// together, so its own progress must not decide whether a connection can be
/// reused or handed over: the answer would depend on packet boundaries.
#[cfg(feature = "web")]
#[derive(Default)]
pub(crate) struct UploadState {
    failure: std::sync::OnceLock<UploadFailure>,
    flow: crate::locks::UploadLock<UploadFlow>,
    /// The upload's total deadline, for bytes and an end the driver had
    /// already read when it passed.
    total: Option<(Deadline, Arc<dyn Clock>)>,
    /// The peer can go on sending it while the answer is under way.
    duplex: bool,
    /// The first loss of the connection or stream, whatever the upload was at.
    loss: OnceLock<Kept>,
    /// The workers that write for a reader of the reply. One that is done is gone.
    workers: crate::locks::WritersLock<Vec<Weak<Fate>>>,
    /// It has been told that there was no room for the request.
    refused: AtomicBool,
}
/// What a worker is told once its reader has gone: why, or None if whoever had
/// that did not want the rest.
#[cfg(feature = "web")]
type Fate = OnceLock<Option<Kept>>;
/// The worker's side of a [`Reading`]. Let go of it before the outcome of the work
/// is told: an error is only shared with those that still have one.
#[cfg(feature = "web")]
#[derive(Default)]
pub(crate) struct Writing(Arc<Fate>);
#[cfg(feature = "web")]
impl Writing {
    /// The error of a write once nobody reads any more. Without a reason that says
    /// nothing of the client.
    pub fn error(&self) -> io::Error {
        match self.0.get() {
            Some(Some(end)) => end.told(),
            _ => io::ErrorKind::BrokenPipe.into(),
        }
    }
}
/// Held by whoever reads what a worker writes for a reply, and dropped before the
/// channels between the two. The reason is settled then: what ends the exchange
/// later has not ended this.
#[cfg(feature = "web")]
pub(crate) struct Reading {
    /// None if no server drives this.
    exchange: Option<Arc<UploadState>>,
    fate: Weak<Fate>,
}
#[cfg(feature = "web")]
impl Reading {
    pub fn new(exchange: Option<Arc<UploadState>>) -> (Self, Writing) {
        let writing = Writing::default();
        let fate = Arc::downgrade(&writing.0);
        if let Some(exchange) = &exchange {
            let mut workers = exchange.workers();
            workers.retain(|fate| fate.strong_count() > 0);
            workers.push(Weak::clone(&fate));
        }
        (Self { exchange, fate }, writing)
    }
}
#[cfg(feature = "web")]
impl Drop for Reading {
    fn drop(&mut self) {
        if let Some(fate) = self.fate.upgrade() {
            let loss = self.exchange.as_ref().and_then(|e| e.loss.get().cloned());
            let _first = fate.set(loss);
        }
    }
}
/// Record who reports the first failure together with the error. Losing the
/// connection later cannot change whose failure the reader saw.
#[cfg(feature = "web")]
pub(crate) enum UploadFailure {
    Body(BodyError),
    Connection(BodyError),
}
#[cfg(feature = "web")]
impl UploadFailure {
    fn error(&self) -> &BodyError {
        match self {
            Self::Body(error) | Self::Connection(error) => error,
        }
    }
}
/// Who waits for an upload, and has to hear that nobody wants the rest.
#[cfg(feature = "web")]
#[derive(Clone, Copy)]
pub(crate) enum Waiting {
    /// The application, in a read.
    Reader,
    /// The driver, for the peer.
    Driver,
}
#[cfg(feature = "web")]
#[derive(Default)]
struct UploadFlow {
    /// Declared bytes not delivered yet. None without a declared length.
    left: Option<u64>,
    /// Every declared byte was delivered, or the end was seen.
    read: bool,
    /// The exchange has moved on to its reply, or the application has dropped
    /// the body. In-process bodies stay open.
    closed: bool,
    /// The application has answered.
    answered: bool,
    /// The connection is lost, so no answer goes out, whatever is made of the
    /// failure.
    lost: bool,
    /// Whoever reports a failure of the upload has done so.
    told: bool,
    /// One per side to avoid allocating a channel per upload just for
    /// closure. Clone, drop and wake outside the lock since all three can
    /// run the executor's code.
    /// A reader can stop waiting from Body's destructor, before it closes
    /// the upload. A panic dropping the waker must leave that close to run.
    wakers: [Option<CallerWaker>; 2],
}

#[cfg(feature = "web")]
impl UploadState {
    /// Whether whoever asks is the first to have a refusal of this request to tell. A
    /// layer can answer one refusal with a call that is refused as well.
    pub fn claim_refusal(&self) -> bool {
        !self.refused.swap(true, Ordering::Relaxed)
    }
    pub fn wire(framing: BodyFraming, total: Deadline, clock: &Arc<dyn Clock>) -> Self {
        Self {
            flow: crate::locks::UploadLock::new(UploadFlow {
                left: declared_length(framing),
                read: framing == BodyFraming::None,
                ..UploadFlow::default()
            }),
            total: Some((total, Arc::clone(clock))),
            ..Self::default()
        }
    }
    /// For a body that is all there and has nothing to do with a connection. It ends
    /// with its last byte, as one that comes over the wire with its length does.
    pub fn held(length: u64) -> Self {
        Self {
            flow: crate::locks::UploadLock::new(UploadFlow {
                left: Some(length),
                read: length == 0,
                ..UploadFlow::default()
            }),
            ..Self::default()
        }
    }
    /// For an exchange whose two directions have nothing to do with each other:
    /// whoever has the body can go on reading while the answer is sent.
    pub fn duplex(framing: BodyFraming, total: Deadline, clock: &Arc<dyn Clock>) -> Self {
        Self {
            duplex: true,
            ..Self::wire(framing, total, clock)
        }
    }
    /// The declared bytes that are still to be delivered. Before the first
    /// read that is the declared length.
    pub fn left(&self) -> Option<u64> {
        self.flow().left
    }
    pub fn total(&self) -> Deadline {
        self.total.as_ref().map_or(Deadline::NEVER, |(end, _)| *end)
    }
    /// Without a limit the clock is not asked.
    fn is_late(&self) -> bool {
        let total = self.total.as_ref();
        total.is_some_and(|(end, clock)| {
            *end != Deadline::NEVER && end.passed(straumr_time::now(clock.as_ref()))
        })
    }
    fn flow(&self) -> straumr_base::RankedGuard<'_, UploadFlow> {
        self.flow.lock()
    }
    pub fn failure(&self) -> Option<&BodyError> {
        self.first_failure().map(UploadFailure::error)
    }
    pub fn first_failure(&self) -> Option<&UploadFailure> {
        self.failure.get()
    }
    /// Record the first failure, unless the exchange no longer waits for one,
    /// and return what a reader is told from here on.
    pub fn fail(&self, failure: BodyError) -> BodyError {
        self.record(UploadFailure::Body(failure))
    }
    /// The failure of the upload itself, for whoever is the first to ask. That one
    /// reports it. An upload that the client has cut short by leaving is none
    /// once it is told that the exchange has ended over that.
    pub fn untold(&self) -> Option<&BodyError> {
        let mut flow = self.flow();
        let UploadFailure::Body(error) = self.first_failure()? else {
            return None;
        };
        let short = matches!(error, BodyError::Peer(PeerError::UnexpectedEof));
        let left = self.loss.get().is_some_and(Kept::is_input_end);
        if short && left {
            return None;
        }
        (!std::mem::replace(&mut flow.told, true)).then_some(error)
    }
    fn workers(&self) -> straumr_base::RankedGuard<'_, Vec<Weak<Fate>>> {
        self.workers.lock()
    }
    /// The exchange has lost its client, also if no upload fails with that. Tell
    /// this before a reader of the reply is dropped.
    pub fn end(&self, loss: &BodyError) {
        let kept = || match loss {
            BodyError::Io(error) => Kept::shared(Arc::clone(error)),
            other => Kept::new(other.clone().into()),
        };
        self.loss.get_or_init(kept);
    }
    /// This side breaks the reply off, over an error that it reports. Tell this
    /// before a reader of the reply is dropped. The workers of this exchange get the
    /// same error once their readers go. If there are none it stays as it is, and nobody else has any of it: the
    /// request may get another reply, or its body be read on.
    pub fn break_off(&self, failed: Failed) -> Failed {
        let fates: Vec<_> = std::mem::take(&mut *self.workers())
            .iter()
            .filter_map(Weak::upgrade)
            .filter(|fate| fate.get().is_none())
            .collect();
        if fates.is_empty() || self.loss.get().is_some() {
            return failed;
        }
        failed.kept(|kept| {
            for fate in &fates {
                let _first = fate.set(Some(kept.clone()));
            }
        })
    }
    fn record(&self, failure: UploadFailure) -> BodyError {
        let mut flow = self.flow();
        flow.lost |= matches!(failure, UploadFailure::Connection(_));
        // Whoever has all of the body has lost nothing with the connection.
        let whole = flow.read && matches!(failure, UploadFailure::Connection(_));
        if flow.closed || whole {
            return self.gone();
        }
        let late = self.failure.set(failure);
        let first = self.gone();
        Self::unwanted(flow);
        // With its cause, which can be code of others.
        let_go(late);
        first
    }
    /// The last thing under the lock when the application has got all it can
    /// from the upload: the driver hears of it, which may hold back other
    /// input for as long as that is not so.
    fn unwanted(mut flow: straumr_base::RankedGuard<'_, UploadFlow>) {
        let waker = flow.wakers[Waiting::Driver as usize].take();
        drop(flow);
        wake_all(waker);
    }
    /// The same for a failure that nobody is left to be told of over there.
    pub fn lose(&self, failure: BodyError) {
        self.end(&failure);
        let _told = self.record(UploadFailure::Connection(failure));
    }
    /// This server does not know any more what the parser has seen, by a fault of its
    /// own. That is for the reader of the body. Whoever ends the exchange over it
    /// says so to the workers of the reply, with [`end`](Self::end): it may
    /// still end by a panic before that.
    pub fn lose_track(&self) {
        let _told = self.record(UploadFailure::Connection(BodyError::Invariant));
    }
    /// The connection failed with `error` while the body was wanted: the
    /// driver returns this, and who still reads the body is told as well.
    pub fn lose_wire(&self, phase: crate::Phase, error: io::Error) -> Failed {
        let failed = Failed::wire(error).shared(|lost| self.lose(lost.clone()));
        failed.during(phase)
    }
    pub fn lost(&self) -> bool {
        self.flow().lost
    }
    /// What there is to say of a body that gives nothing any more. How it
    /// failed stays true after the exchange has moved on.
    pub fn gone(&self) -> BodyError {
        self.failure().cloned().unwrap_or(BodyError::Unavailable)
    }
    /// Before a read: false if there is nothing to ask the source for, since
    /// the body has ended or the caller has no room (`wanted`).
    pub fn open(&self, wanted: bool) -> Result<bool, BodyError> {
        let flow = self.flow();
        if flow.closed || self.failure().is_some() {
            return Err(self.gone());
        }
        if flow.read || !wanted {
            return Ok(false);
        }
        drop(flow);
        if self.is_late() {
            return Err(self.fail(BodyError::Timeout(UploadLimit::Total)));
        }
        Ok(true)
    }
    /// After a read into a nonempty buffer. Bytes that lost the race against
    /// the end of the exchange are not delivered. True if there are no more after
    /// these.
    pub fn delivered(&self, n: usize) -> Result<bool, BodyError> {
        // The source can block after open(), including on the final read.
        // Sample the caller's clock outside the lock, then settle delivery,
        // failure and close under the same lock.
        let expired = self.is_late();
        let mut flow = self.flow();
        if flow.closed || self.failure().is_some() {
            return Err(self.gone());
        }
        if expired {
            let failure = || UploadFailure::Body(BodyError::Timeout(UploadLimit::Total));
            let failure = self.failure.get_or_init(failure).error().clone();
            Self::unwanted(flow);
            return Err(failure);
        }
        if let Some(left) = &mut flow.left {
            *left = left.saturating_sub(n as u64);
        }
        flow.read |= n == 0 || flow.left == Some(0);
        let ended = flow.read;
        if ended {
            Self::unwanted(flow);
        }
        Ok(ended)
    }
    /// The application has answered. How the upload had failed by then is what
    /// the answer is judged by. That is the end of it, unless the exchange is a
    /// [`duplex`](Self::duplex) one: whatever fails later concerns the reader
    /// alone.
    pub fn answer(&self) -> Option<BodyError> {
        if !self.duplex {
            self.close();
            return self.failure().cloned();
        }
        let mut flow = self.flow();
        flow.answered = true;
        let failure = self.failure().cloned();
        drop(flow);
        failure
    }
    pub fn answered(&self) -> bool {
        self.flow().answered
    }
    /// The exchange is over, or the application has let go of the body. What it did not
    /// read, it cannot read any more, and the state no longer changes: what
    /// the peer does from here on is not held against the request.
    pub fn close(&self) {
        if self.total.is_none() {
            return;
        }
        let mut flow = self.flow();
        flow.closed = true;
        let wakers = std::mem::take(&mut flow.wakers);
        drop(flow);
        wake_all(wakers.into_iter().flatten());
    }
    /// Wait until the state is closed. Each side has one task that does.
    pub fn poll_closed(&self, who: Waiting, cx: &Context<'_>) -> Poll<()> {
        self.poll_until(who, cx, |flow| flow.closed)
    }
    /// Wait, as the driver, until the application takes no more of the upload:
    /// it has all of it, or a failure, or has let go of it.
    pub fn poll_unwanted(&self, cx: &Context<'_>) -> Poll<()> {
        self.poll_until(Waiting::Driver, cx, |flow| self.takes_no_more(flow))
    }
    fn takes_no_more(&self, flow: &UploadFlow) -> bool {
        flow.closed || flow.read || self.failure().is_some()
    }
    /// The same, without a wait for it.
    pub fn is_unwanted(&self) -> bool {
        self.takes_no_more(&self.flow())
    }
    /// Have the driver come back once the application takes no more, and with
    /// every [`stir`](Self::stir), whatever has happened by now.
    pub fn listen(&self, cx: &Context<'_>) {
        let _pending = self.poll_until(Waiting::Driver, cx, |_| false);
    }
    /// Whoever had the connection for a while is done with it, and the driver may
    /// wait to have a look at it.
    pub fn stir(&self) {
        Self::unwanted(self.flow());
    }
    fn poll_until(
        &self,
        who: Waiting,
        cx: &Context<'_>,
        done: impl FnOnce(&UploadFlow) -> bool,
    ) -> Poll<()> {
        let waker = CallerWaker::new(cx.waker());
        let mut flow = self.flow();
        if done(&flow) {
            return Poll::Ready(());
        }
        let old = flow.wakers[who as usize].replace(waker);
        drop(flow);
        drop(old);
        Poll::Pending
    }
    /// The wait is over for another reason, and nobody is to be woken.
    pub fn stop_waiting(&self, who: Waiting) {
        let old = self.flow().wakers[who as usize].take();
        drop(old);
    }
    /// Decide under the same lock as close so a cancelled read cannot
    /// request more input after the upload closes. Once granted, send the
    /// whole response even if the reader leaves during the write.
    pub fn interim(
        &self,
        pump: &mut UploadPump,
        conn: &mut ServerConn,
    ) -> Option<Result<Vec<u8>, Failed>> {
        let flow = self.flow();
        (!flow.closed).then(|| pump.interim(conn))
    }
    /// Whether anybody can still want the rest.
    pub fn closed(&self) -> bool {
        self.flow().closed
    }
    pub fn finished(&self) -> bool {
        self.failure().is_none() && self.flow().read
    }
}

pub use crate::tuning::BLOCK;

/// The parser and the upload timer advance together. Continue is asked for
/// only once input is needed: content that came with the head answers the
/// expectation by itself (RFC 9110 section 10.1.1).
pub(crate) struct UploadPump {
    pace: Pace,
    total: Deadline,
    write: Duration,
    expect: bool,
}
pub(crate) enum UploadStep<'a> {
    Need(UploadNeed),
    Data(&'a [u8]),
    End,
}
/// What has to happen before the parser can go on.
pub(crate) enum UploadNeed {
    Continue(Deadline),
    Read(Deadline, UploadLimit),
}

impl UploadPump {
    pub fn new(total: Deadline, window: Duration, write: Duration, expect: bool) -> Self {
        Self {
            pace: Pace::new(window),
            total,
            write,
            expect,
        }
    }
    pub fn poll<'a>(
        &mut self,
        conn: &'a mut ServerConn,
        now: Instant,
    ) -> Result<UploadStep<'a>, BodyError> {
        if self.total.passed(now) {
            return Err(BodyError::Timeout(UploadLimit::Total));
        }
        match conn.poll().map_err(BodyError::from)? {
            ServerEvent::Body(bytes) => {
                self.expect = false;
                self.pace.moved(bytes.len());
                Ok(UploadStep::Data(bytes))
            }
            ServerEvent::NeedInput => self.need(now).map(UploadStep::Need),
            ServerEvent::RequestEnd => Ok(UploadStep::End),
            _ => Err(BodyError::Invariant),
        }
    }
    /// What to do for the parser once it has asked for input, with its time
    /// counted from now. Asking changes nothing, so whoever may not wait can
    /// leave it to somebody else.
    pub fn need(&self, now: Instant) -> Result<UploadNeed, BodyError> {
        if self.total.passed(now) {
            return Err(BodyError::Timeout(UploadLimit::Total));
        }
        Ok(if self.expect {
            UploadNeed::Continue(Deadline::after(now, self.write).min(self.total))
        } else {
            let (end, limit) = pace::first(self.pace.from(now), self.total);
            UploadNeed::Read(end, limit)
        })
    }
    /// The interim response, to be sent now. It is asked for no more. That the engine
    /// refuses it is no failure of the connection.
    pub fn interim(&mut self, conn: &mut ServerConn) -> Result<Vec<u8>, Failed> {
        self.expect = false;
        let mut out = Vec::new();
        let made = conn.send_continue(&mut out);
        made.map_err(|error| Failed::internal(io::Error::other(error)))?;
        Ok(out)
    }
    /// The client was waited for, from `start` until `now`.
    #[cfg(feature = "web")]
    pub fn waited(&mut self, start: Instant, now: Instant) {
        self.pace.watch(true, start);
        self.pace.watch(false, now);
    }
}

#[cfg(all(test, feature = "web"))]
mod tests {
    use super::*;
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        task::{Wake, Waker},
    };

    #[test]
    fn only_a_report_of_input_end_suppresses_a_short_upload() {
        use crate::Cancelled;
        for reason in [
            Cancelled::InputEnded,
            Cancelled::PeerDisconnected(io::ErrorKind::ConnectionAborted),
            Cancelled::MailboxClosed,
            Cancelled::PeerReset(straumr_http_core::h2::ErrorCode::CANCEL),
            Cancelled::Forced,
        ] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::NEVER,
                &crate::clock::system(),
            );
            drop(state.fail(BodyError::Peer(PeerError::UnexpectedEof)));
            state.lose(BodyError::Io(Arc::new(reason.into())));
            assert_eq!(state.untold().is_none(), reason == Cancelled::InputEnded);
            assert!(state.untold().is_none());
        }
    }

    #[test]
    fn an_upload_never_delivers_after_its_budget_or_first_failure() {
        for n in [0, 1] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::NEVER,
                &crate::clock::system(),
            );
            assert!(state.open(true).unwrap());
            drop(state.fail(BodyError::TooLarge));
            assert!(matches!(state.delivered(n), Err(BodyError::TooLarge)));

            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::at(Instant::now()),
                &crate::clock::system(),
            );
            assert!(matches!(
                state.delivered(n),
                Err(BodyError::Timeout(UploadLimit::Total))
            ));
            assert!(matches!(
                state.failure(),
                Some(BodyError::Timeout(UploadLimit::Total))
            ));
        }
    }

    /// What ended it when its reader went is what a worker is told, and nothing
    /// that came later or was not about it.
    #[test]
    fn a_worker_hears_why_its_own_reader_has_gone() {
        use crate::Cancelled;
        #[derive(Debug)]
        struct Own;
        let state = || {
            Arc::new(UploadState::wire(
                BodyFraming::None,
                Deadline::NEVER,
                &crate::clock::system(),
            ))
        };
        let lost = || BodyError::Io(Arc::new(Cancelled::DrainExpired.into()));
        let own = || Failed::application(io::Error::other(Own));
        let bare = |writing: &Writing| {
            let error = writing.error();
            error.kind() == io::ErrorKind::BrokenPipe && error.get_ref().is_none()
        };
        impl std::fmt::Display for Own {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("test")
            }
        }
        impl std::error::Error for Own {}

        // The application has dropped the first reader.
        let one = state();
        let (dropped, first) = Reading::new(Some(Arc::clone(&one)));
        let (held, second) = Reading::new(Some(Arc::clone(&one)));
        drop(dropped);
        one.lose(lost());
        drop(held);
        assert!(bare(&first));
        let reason = |writing: &Writing| crate::time::cancelled(&writing.error());
        assert_eq!(reason(&second), Some(Cancelled::DrainExpired));
        // The upload had not failed with that, and a late worker hears it too.
        assert!(one.failure().is_none());
        let (late, third) = Reading::new(Some(Arc::clone(&one)));
        drop(late);
        assert_eq!(reason(&third), Some(Cancelled::DrainExpired));

        // Nobody else has the error, so it is the original.
        let two = state();
        let (done, writing) = Reading::new(Some(Arc::clone(&two)));
        drop(writing);
        let failed = two.break_off(own());
        assert!(failed.error.get_ref().unwrap().is::<Own>());
        drop(done);
        // A reply that is refused has nothing to do with the one after it.
        let (refused, first) = Reading::new(Some(Arc::clone(&two)));
        let failed = two.break_off(own());
        assert!(failed.error.get_ref().unwrap().is::<Kept>());
        let (between, third) = Reading::new(Some(Arc::clone(&two)));
        drop(between);
        assert!(bare(&third));
        let (next, second) = Reading::new(Some(Arc::clone(&two)));
        two.lose(lost());
        drop((refused, next));
        assert!(first.error().get_ref().unwrap().is::<Kept>());
        assert_eq!(reason(&second), Some(Cancelled::DrainExpired));
    }

    /// It is lost all the same for whoever sends the reply.
    #[test]
    fn an_upload_that_was_read_does_not_fail_with_its_connection() {
        for whole in [false, true] {
            let state = UploadState::wire(
                BodyFraming::Length(2),
                Deadline::NEVER,
                &crate::clock::system(),
            );
            state.delivered(if whole { 2 } else { 1 }).unwrap();
            state.lose(BodyError::Invariant);
            assert!(state.lost());
            assert_eq!(state.failure().is_none(), whole);
        }
    }

    /// The cause of a failure can be the application's, and so what its drop does.
    #[test]
    fn a_failure_that_does_not_count_is_dropped_without_the_lock() {
        #[derive(Debug)]
        struct Own(Arc<AtomicUsize>);
        impl std::fmt::Display for Own {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("own")
            }
        }
        impl std::error::Error for Own {}
        impl Drop for Own {
            fn drop(&mut self) {
                straumr_base::nothing_locked();
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let dropped = Arc::new(AtomicUsize::new(0));
        let own = || BodyError::Io(Arc::new(io::Error::other(Own(Arc::clone(&dropped)))));
        for closed in [false, true] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::NEVER,
                &crate::clock::system(),
            );
            if closed {
                state.close();
            } else {
                drop(state.fail(BodyError::TooLarge));
            }
            let before = dropped.load(Ordering::Relaxed);
            drop(state.fail(own()));
            assert_eq!(dropped.load(Ordering::Relaxed), before + 1);
        }
    }

    /// However it comes to that, and from whatever thread.
    #[test]
    fn a_driver_hears_that_an_upload_is_wanted_no_more() {
        type End = fn(&UploadState);
        let ends: [(Deadline, End); 4] = [
            (Deadline::NEVER, UploadState::close),
            (Deadline::NEVER, |s| drop(s.fail(BodyError::TooLarge))),
            (Deadline::NEVER, |s| assert!(s.delivered(1).unwrap())),
            (Deadline::at(Instant::now()), |s| {
                assert!(s.delivered(1).is_err());
            }),
        ];
        for (total, end) in ends {
            let state = UploadState::wire(BodyFraming::Length(1), total, &crate::clock::system());
            let task = Arc::new(Count::default());
            let waker = Waker::from(Arc::clone(&task));
            let cx = Context::from_waker(&waker);
            assert!(state.poll_unwanted(&cx).is_pending());
            end(&state);
            assert_eq!(task.0.load(Ordering::Relaxed), 1);
            assert!(state.poll_unwanted(&cx).is_ready());
        }
    }

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Each side is woken on its own, once, and only the task that waited
    /// last. Whoever stopped waiting is let go of.
    #[test]
    fn closing_an_upload_wakes_both_sides() {
        let state = || {
            UploadState::wire(
                BodyFraming::Chunked,
                Deadline::NEVER,
                &crate::clock::system(),
            )
        };
        let poll = |state: &UploadState, who, task: &Arc<Count>| {
            let waker = Waker::from(Arc::clone(task));
            state.poll_closed(who, &Context::from_waker(&waker))
        };
        let tasks: [Arc<Count>; 3] = Default::default();
        let [first, reader, driver] = &tasks;
        let woken = || tasks.each_ref().map(|task| task.0.load(Ordering::Relaxed));

        let one = state();
        assert!(poll(&one, Waiting::Reader, first).is_pending());
        assert!(poll(&one, Waiting::Reader, reader).is_pending());
        assert!(poll(&one, Waiting::Driver, driver).is_pending());
        assert_eq!(Arc::strong_count(first), 1);
        one.close();
        one.close();
        assert_eq!(woken(), [0, 1, 1]);
        assert!(poll(&one, Waiting::Reader, first).is_ready());
        assert!(poll(&one, Waiting::Driver, first).is_ready());

        let two = state();
        assert!(poll(&two, Waiting::Reader, reader).is_pending());
        assert!(poll(&two, Waiting::Driver, driver).is_pending());
        two.stop_waiting(Waiting::Reader);
        assert_eq!(Arc::strong_count(reader), 1);
        two.close();
        assert_eq!(woken(), [0, 1, 2]);
    }

    #[test]
    fn dropping_a_reader_waker_cannot_prevent_upload_closure() {
        struct BadDrop;
        #[expect(clippy::manual_noop_waker, reason = "it is there for its drop")]
        impl Wake for BadDrop {
            fn wake(self: Arc<Self>) {}
        }
        impl Drop for BadDrop {
            fn drop(&mut self) {
                panic!("reader task dropped");
            }
        }
        let state = UploadState::wire(
            BodyFraming::Chunked,
            Deadline::NEVER,
            &crate::clock::system(),
        );
        let driver = Arc::new(Count::default());
        let waker = Waker::from(Arc::clone(&driver));
        assert!(
            state
                .poll_unwanted(&Context::from_waker(&waker))
                .is_pending()
        );
        let reader = Waker::from(Arc::new(BadDrop));
        let cx = Context::from_waker(&reader);
        assert!(state.poll_closed(Waiting::Reader, &cx).is_pending());
        drop(reader);

        // As in Body::drop, withdraw the read before closing the upload.
        state.stop_waiting(Waiting::Reader);
        state.close();
        assert_eq!(driver.0.load(Ordering::Relaxed), 1);
    }

    /// A reader waits on whatever polls it, and the connection must hear of the end all the same.
    #[test]
    fn a_waker_that_panics_keeps_the_other_side_no_longer() {
        struct Bad;
        impl Wake for Bad {
            fn wake(self: Arc<Self>) {
                panic!("a waker that panics");
            }
        }
        let state = UploadState::wire(
            BodyFraming::Chunked,
            Deadline::NEVER,
            &crate::clock::system(),
        );
        let driver = Arc::new(Count::default());
        for (who, waker) in [
            (Waiting::Reader, Arc::new(Bad).into()),
            (Waiting::Driver, Waker::from(Arc::clone(&driver))),
        ] {
            let poll = state.poll_closed(who, &Context::from_waker(&waker));
            assert!(poll.is_pending());
        }
        state.close();
        assert_eq!(driver.0.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn a_claimed_head_checks_time_before_dispatch_and_reports_parse_errors_first() {
    use crate::{Cancelled, Phase};
    for (head, phase, report) in [
        (Ok(()), Phase::Handler, false),
        (Err(HeadFailure::Timeout), Phase::Response, false),
        (
            Err(HeadFailure::Parse(PeerError::ObsFold)),
            Phase::Response,
            true,
        ),
    ] {
        for kept in [true, false] {
            let mut told = false;
            let result = Exchange::decide(
                &mut None,
                head,
                |current, entering| {
                    *current = Some(entering);
                    kept
                },
                |current| {
                    assert_eq!(*current, Some(phase));
                    Err(Cancelled::ConnectionDeadline)
                },
                |_| told = true,
            );
            assert_eq!(report, told);
            assert_eq!(matches!(result, Ok(Turn::Close)), !kept);
            assert_eq!(result.is_err(), kept);
        }
    }
}
