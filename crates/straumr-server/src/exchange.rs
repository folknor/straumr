//! Per-request decisions shared by the server drivers.
#[cfg(feature = "web")]
#[cfg(test)]
use crate::BodyFraming;
use crate::life::{Claim, Life};
use crate::time::{Budget, Halt, Wait};
#[cfg(feature = "web")]
use crate::{BodyError, UploadLimit, failure::Loss};
use crate::{BodyPlan, HttpDate, HttpRule, PreparedResponse, Progress, Response, ServerConn};
use crate::{
    ExchangeConfig, RequestHead, ServerEvent, failure::Failed, goodbye::Goodbye, time::Deadline,
};
use std::io;
#[cfg(feature = "web")]
use std::sync::Arc;
#[cfg(feature = "web")]
use std::{
    sync::{
        OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};
#[cfg(feature = "web")]
use straumr_base::time::Clock;
#[cfg(feature = "web")]
use straumr_base::{
    panics::let_go,
    wakers::{CallerWaker, wake_all},
};
use straumr_http_core::{CloseReason, Persistence};

/// A bounded look behind queued bytes for the end of input. TLS can use
/// several socket reads for one block, or exhaust them without a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    Quiet,
    More,
    Full,
}

pub(crate) fn probe<S, E: From<Halt>>(
    state: &mut S,
    room: impl Fn(&S) -> usize,
    mut read: impl FnMut(&mut S, &mut [u8], &mut usize) -> Result<crate::time::Attempt<usize>, E>,
    mut keep: impl FnMut(&mut S, &[u8]),
) -> Result<Found, E> {
    use crate::{
        time::Attempt,
        tuning::{DISCARD_BLOCK, PROBE_READS},
    };
    let mut block = [0; DISCARD_BLOCK];
    let mut reads = PROBE_READS;
    for _ in 0..PROBE_READS {
        let n = room(state).min(block.len());
        if n == 0 {
            return Ok(Found::Full);
        }
        match read(state, &mut block[..n], &mut reads)? {
            Attempt::Blocked if reads == 0 => return Ok(Found::More),
            Attempt::Blocked => return Ok(Found::Quiet),
            Attempt::Interrupted => continue,
            Attempt::Done(0) => return Err(Halt::Over(crate::Cancelled::InputEnded).into()),
            Attempt::Done(received) => {
                let count = straumr_base::Transfer::Read
                    .check(n, received)
                    .map_err(|error| Halt::Lost(error.into()))?;
                keep(state, &block[..count]);
            }
        }
    }
    Ok(Found::More)
}

/// Why the driver refused a connection handoff and answered with a 500.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum HandoffRefused {
    /// A switching response lacked a takeover.
    Missing,
    /// A takeover accompanied a response that keeps speaking HTTP.
    Unexpected,
    /// The takeover requires a different driver.
    WrongDriver,
    /// The request body was still open.
    UnreadBody,
    /// HTTP/2 does not hand off the connection.
    #[cfg(feature = "h2")]
    Http2,
}

/// All HTTP/1 drivers agree on where a different protocol can begin.
pub(crate) fn handoff(
    conn: &ServerConn,
    status: straumr_http_core::AnswerStatus,
    offered: bool,
    unread: bool,
) -> Result<(), HandoffRefused> {
    match (conn.would_hand_off(status), offered) {
        (false, true) => Err(HandoffRefused::Unexpected),
        (true, false) => Err(HandoffRefused::Missing),
        (true, true) if unread => Err(HandoffRefused::UnreadBody),
        _ => Ok(()),
    }
}
impl std::fmt::Display for HandoffRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Missing => "switching response requires a connection takeover",
            Self::Unexpected => "connection takeover requires a switching response",
            Self::WrongDriver => "connection takeover requires another driver",
            Self::UnreadBody => "connection takeover requires a fully read request",
            #[cfg(feature = "h2")]
            Self::Http2 => "HTTP/2 does not support connection takeover",
        })
    }
}
impl std::error::Error for HandoffRefused where Self: Send + Sync + 'static {}
impl From<HandoffRefused> for io::Error {
    fn from(error: HandoffRefused) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}

mod upload;
pub(crate) use upload::*;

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
    Parse(HttpRule),
    /// It has begun and did not come in time. No failure if the place is lost by then: the
    /// server waited no longer. A connection that is over its time without a head is none of
    /// these. It is idle, and that it ends is ordinary.
    Stalled,
}

/// Which protocols a driver can actually serve.
#[derive(Clone, Copy)]
pub(crate) enum Protocols {
    Http1,
    #[cfg(feature = "h2")]
    Both,
}
#[cfg(feature = "web")]
impl Protocols {
    #[cfg(feature = "h2")]
    pub fn web(config: &crate::web::Config) -> Self {
        if config.http2.is_some() {
            Self::Both
        } else {
            Self::Http1
        }
    }
    #[cfg(not(feature = "h2"))]
    pub fn web(_: &crate::web::Config) -> Self {
        Self::Http1
    }
}

impl HeadErrors {
    pub(crate) fn refusal(self, error: HttpRule) -> Response {
        match self {
            Self::Detailed => Response::from_error(&error),
            Self::Empty => Response::new(crate::RefusalStatus::for_request(error).into()),
        }
    }

    pub(crate) fn response(self, conn: &mut ServerConn, failure: HeadFailure) -> Option<Response> {
        use HeadFailure::{Parse, Stalled};
        use HttpRule::{
            Http2Preface, UnexpectedEof, UnsupportedTransferEncoding, UnsupportedVersion,
        };
        let response = match (self, failure) {
            (Self::Detailed, Stalled) => Response::new(crate::FinalStatus::REQUEST_TIMEOUT),
            (Self::Empty, Stalled | Parse(UnexpectedEof | Http2Preface)) => return None,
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
    response: impl Into<straumr_http_core::ResponseSource<'a>>,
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
    let prepared =
        prepare(conn, &response).map_err(|failed| Failed::internal(failed.into_error()))?;
    let plan = prepared.commit(date, out);
    Ok((plan, response))
}

/// Driver preflight and engine validation share one recovery point. Report the
/// original error once, then propagate any failure of the fallback itself. For
/// drivers without a policy of their own for the fallback.
pub(crate) fn head_out(
    conn: &mut ServerConn,
    candidate: Result<Response<straumr_http_core::Wire>, Failed>,
    date: Option<&HttpDate>,
    out: &mut Vec<u8>,
    report: impl FnOnce(Failed),
) -> Result<(BodyPlan, Response<straumr_http_core::Wire>), Failed> {
    out.clear();
    let sent = candidate.and_then(|response| {
        let plan = prepare(conn, &response)?.commit(date, out);
        Ok((plan, response))
    });
    sent.or_else(|error| {
        report(error);
        instead(conn, crate::invalid_response(), date, out).map(|(plan, r)| (plan, r.into_wire()))
    })
}

/// A committed raw body must be present in full. A discrepancy here
/// would otherwise leave the peer waiting for bytes on a reusable connection.
pub(crate) fn raw_body(bytes: Option<&[u8]>, length: u64) -> Result<&[u8], Failed> {
    bytes
        .filter(|body| body.len() as u64 == length)
        .ok_or_else(|| Failed::internal(io::Error::other(crate::blocking::BufferedFinalRequired)))
}

#[test]
fn a_raw_body_must_match_its_committed_plan() {
    let ok = || Response::new(crate::FinalStatus::OK);
    assert!(raw_body(None, 0).is_err());
    assert!(raw_body(ok().body("abc").body_bytes(), 4).is_err());
    assert_eq!(raw_body(ok().body("abc").body_bytes(), 3).unwrap(), b"abc");
}

/// Sans-IO policy over ServerConn. The application can borrow a head for
/// synchronous dispatch or own it while streaming through an async handler.
pub(crate) struct Exchange {
    cfg: ExchangeConfig,
    life: Life,
    wait: Wait,
    /// When the last request was done with, since when the connection may
    /// have been idle. Set whether or not that has a budget of its own.
    since: Option<straumr_base::time::Reading>,
}

pub(crate) enum Head<'a> {
    Read(crate::time::Wait),
    Call(RequestHead<'a>),
    Again,
    /// The input has ended, or the time of an idle connection.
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
    Lost,
    Idle,
    Begun,
}
impl From<bool> for NextInput {
    fn from(begun: bool) -> Self {
        if begun { Self::Begun } else { Self::Idle }
    }
}

/// What the driver does with a request. The exchange alone decides when
/// to read, refuse, take another request, or close. A web driver can move
/// the stream into the request, then return it or hand it to the application.
pub(crate) trait Serving: Sized {
    type End;
    type Protocol: Copy;
    fn life(&self) -> &Life;
    fn preface(self, protocol: Self::Protocol, conn: &ServerConn) -> Self::End;
    async fn close(self, goodbye: Goodbye) -> Result<Self::End, Failed>;
    async fn refuse(&mut self, conn: &mut ServerConn, response: Response) -> Result<(), Failed>;
    async fn respond(
        self,
        conn: &mut ServerConn,
        request: Self::Request,
    ) -> Result<std::ops::ControlFlow<Self::End, (Self, bool)>, Failed>;
    fn pending(&mut self, conn: &ServerConn) -> NextInput;
    type Request;
    fn dispatch(&mut self, head: RequestHead<'_>) -> Result<Self::Request, Failed>;
    fn buffered(&mut self, conn: &mut ServerConn, cap: usize) -> bool;
    async fn read(&mut self, conn: &mut ServerConn, d: Wait, cap: usize) -> Result<(), Failed>;
}

impl crate::HeadTimeouts {
    /// A separate idle budget yields to a fresh head budget. Otherwise
    /// beginning a head cannot extend the wait. A field block may already
    /// be in progress when the previous request finishes.
    pub(crate) fn wait(
        self,
        served: bool,
        since: Option<straumr_base::time::Reading>,
        begun: Option<straumr_base::time::Reading>,
    ) -> Wait {
        let head = |start| Deadline::after(start, self.head);
        let block = begun.map_or(Deadline::Never, head);
        match (since, self.idle) {
            (Some(start), Some(idle)) if served && begun.is_none() => {
                Wait(Deadline::after(start, idle), Budget::Idle)
            }
            (Some(_), Some(_)) if served => Wait(block, Budget::Head),
            (Some(start), _) => Wait(
                block.earlier(head(start)).expect("one server clock"),
                Budget::Head,
            ),
            (None, _) => Wait(block, Budget::Head),
        }
    }
}

pub(crate) enum Turn<H, P = std::convert::Infallible> {
    Preface(P),
    Dispatch(H),
    Refuse(HeadFailure),
    Close,
}

impl Exchange {
    /// Capture the parser and the driver once. Both live in the future
    /// for as long as the connection waits for another request.
    pub fn drive<I: Serving>(
        cfg: ExchangeConfig,
        mut io: I,
        prior: Option<I::Protocol>,
    ) -> impl Future<Output = Result<I::End, Failed>> {
        let (mut exchange, mut conn) = Self::new(cfg, io.life());
        async move {
            use std::ops::ControlFlow;
            loop {
                let request = match exchange.next(&mut conn, &mut io, prior).await? {
                    Turn::Preface(protocol) => return Ok(io.preface(protocol, &conn)),
                    Turn::Close => return io.close(exchange.farewell()).await,
                    Turn::Refuse(error) => {
                        let response = exchange.cfg.head_errors.response(&mut conn, error);
                        let goodbye = Goodbye::unread(response.is_some());
                        if let Some(response) = response {
                            io.refuse(&mut conn, response).await?;
                        }
                        return io.close(goodbye).await;
                    }
                    Turn::Dispatch(request) => request,
                };
                let unread;
                (io, unread) = match io.respond(&mut conn, request).await? {
                    ControlFlow::Break(end) => return Ok(end),
                    ControlFlow::Continue(next) => next,
                };
                let cap = exchange.capacity(&conn);
                io.buffered(&mut conn, cap);
                if let Some(goodbye) = exchange.finish(&conn, unread, io.pending(&conn)) {
                    return io.close(goodbye).await;
                }
            }
        }
    }

    /// Judge buffered input before checking a recall. Claim under the
    /// admission lock before dispatch, even for a refusal.
    async fn next<I: Serving, P>(
        &mut self,
        conn: &mut ServerConn,
        io: &mut I,
        prior: Option<P>,
    ) -> Result<Turn<I::Request, P>, Failed> {
        let head = loop {
            match self.poll(conn).map_err(Failed::internal)? {
                Head::Call(head) => break Ok(head),
                Head::Failed(HeadFailure::Parse(HttpRule::Http2Preface))
                    if let Some(protocol) = prior =>
                {
                    return Ok(Turn::Preface(protocol));
                }
                Head::Failed(error) => break Err(error),
                Head::Again => continue,
                Head::Close => return Ok(Turn::Close),
                Head::Read(d) => {
                    let cap = self.capacity(conn);
                    if io.buffered(conn, cap) {
                        continue;
                    }
                    let since = self.idle_since(conn);
                    if since.is_some_and(|since| self.life.idle(since) == Claim::Lost) {
                        return Ok(Turn::Close);
                    }
                    // Whoever cuts it off from outside goes by this. One that has asked for nothing
                    // yet is as idle as one between two requests.
                    #[cfg(feature = "web")]
                    self.life.excuse(conn.progress() == Progress::Idle);
                    let read = io.read(conn, d, cap).await;
                    #[cfg(feature = "web")]
                    self.life.excuse(false);
                    if Self::resumed(since, &read, conn) {
                        self.life.resume();
                    }
                    // Nor is there a failure if the time of the whole connection is up while no head
                    // has begun.
                    if conn.progress() == Progress::Idle
                        && matches!(&read, Err(failed) if failed.is_deadline())
                    {
                        return Ok(Turn::Close);
                    }
                    if let Err(error) = read {
                        match Self::after_read(error, conn)? {
                            None => return Ok(Turn::Close),
                            Some(error) => break Err(error),
                        }
                    }
                }
            }
        };
        let turn = Self::claim(&self.life, head)?;
        Ok(match turn {
            Turn::Dispatch(head) => Turn::Dispatch(io.dispatch(head)?),
            Turn::Refuse(error) => Turn::Refuse(error),
            Turn::Close => Turn::Close,
            Turn::Preface(never) => match never {},
        })
    }

    /// The parser has the first word even if the connection has since expired.
    /// A recalled place silences a timeout, never a parse failure. Claim and
    /// publish the new phase before sampling time or calling application code.
    pub fn claim<H>(life: &Life, head: Result<H, HeadFailure>) -> Result<Turn<H>, Failed> {
        let report = |failed| life.whose().failure(crate::Phase::Head, failed);
        let phase = if head.is_ok() {
            crate::Phase::Handler
        } else {
            crate::Phase::Response
        };
        if life.claim(phase) == Claim::Lost {
            if let Err(parse @ HeadFailure::Parse(_)) = head {
                report(parse.failed());
            }
            return Ok(Turn::Close);
        }
        if let Err(failure) = head {
            if matches!(failure, HeadFailure::Stalled) {
                life.alive()?;
            }
            report(failure.failed());
        }
        life.alive()?;
        Ok(match head {
            Ok(head) => Turn::Dispatch(head),
            Err(failure) => Turn::Refuse(failure),
        })
    }

    /// How a connection is closed that has nothing to answer. If all of its time is up
    /// there is none left for a goodbye, and that is no failure either.
    fn farewell(&self) -> Goodbye {
        let over = self.life.budget().err() == Some(crate::Cancelled::ConnectionDeadline);
        let purpose = if over {
            // Whoever has the time of the whole connection may find it up only behind this.
            #[cfg(feature = "web")]
            self.life.excuse(true);
            crate::goodbye::Purpose::ExcusedCleanup
        } else {
            crate::goodbye::Purpose::Cleanup
        };
        Goodbye {
            purpose,
            ..Goodbye::default()
        }
    }

    /// A cut-short read still owes the peer a goodbye, and so does an idle connection whose
    /// time is up. Only a phase timeout may turn into an HTTP answer, and only if a head has
    /// begun, whichever budget covered the wait.
    pub fn after_read(error: Failed, conn: &ServerConn) -> Result<Option<HeadFailure>, Failed> {
        match error.error {
            Halt::CalledBack => Ok(None),
            Halt::Budget(Budget::Head | Budget::Idle) => {
                Ok((conn.progress() != Progress::Idle).then_some(HeadFailure::Stalled))
            }
            Halt::Budget(_) | Halt::Lost(_) | Halt::Over(_) => Err(error),
        }
    }

    pub fn resumed(
        since: Option<straumr_base::time::Reading>,
        read: &Result<(), Failed>,
        conn: &ServerConn,
    ) -> bool {
        since.is_some() && read.is_ok() && conn.progress() != Progress::Idle
    }

    /// Call it when the connection is ready to be served: the time for its
    /// first head starts here.
    pub fn new(cfg: ExchangeConfig, life: &Life) -> (Self, ServerConn) {
        life.phase(crate::Phase::Head);
        let mut conn = ServerConn::with_limits(cfg.limits);
        conn.set_keep_alive(cfg.keep_alive);
        (
            Self {
                cfg,
                life: life.clone(),
                wait: cfg.head_timeouts.wait(false, Some(life.time()), None),
                since: None,
            },
            conn,
        )
    }

    pub fn poll<'a>(&mut self, conn: &'a mut ServerConn) -> io::Result<Head<'a>> {
        // Not at the first byte: empty lines are no request, and extend
        // nothing.
        if self.wait.1 == Budget::Idle && conn.progress() != Progress::Idle {
            self.wait = self
                .cfg
                .head_timeouts
                .wait(true, self.since, Some(self.life.time()));
        }
        let begun = conn.progress() != Progress::Idle;
        let event = conn.poll();
        // What is malformed is that however late it is found, and so is the end of the input.
        if matches!(
            event,
            Ok(ServerEvent::Request(_) | ServerEvent::NeedInput | ServerEvent::RequestEnd)
        ) && self
            .wait
            .0
            .passed(self.life.time())
            .expect("one server clock")
        {
            return Ok(if begun {
                Head::Failed(HeadFailure::Stalled)
            } else {
                Head::Close
            });
        }
        Ok(match event {
            Ok(ServerEvent::Request(head)) => Head::Call(head),
            Ok(ServerEvent::NeedInput) => Head::Read(self.wait),
            Ok(ServerEvent::RequestEnd) => Head::Again,
            Ok(ServerEvent::Closed) => Head::Close,
            Err(e) => Head::Failed(HeadFailure::Parse(e)),
            Ok(
                ServerEvent::Body(_)
                | ServerEvent::Trailers(_)
                | ServerEvent::AwaitingResponse
                | ServerEvent::Upgraded,
            ) => return Err(io::Error::other("unexpected HTTP head state")),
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
    pub fn idle_since(&self, conn: &ServerConn) -> Option<straumr_base::time::Reading> {
        self.since.filter(|_| conn.progress() == Progress::Idle)
    }

    pub fn before_reply(conn: &mut ServerConn, upload: UploadDisposition, life: &Life) -> bool {
        let unread = upload != UploadDisposition::Complete || conn.progress() == Progress::Body;
        if unread || life.woken() {
            conn.set_keep_alive(false);
        }
        unread
    }

    /// Return how to close, if that is next. The connection
    /// arbitrates reuse against listener shutdown under its admission lock.
    /// `begun` says that the next request has, in input that the engine has
    /// not been given yet.
    pub fn finish(&mut self, conn: &ServerConn, unread: bool, begun: NextInput) -> Option<Goodbye> {
        let now = self.life.time();
        let buffered = !conn.remaining_input().is_empty();
        let persistence = conn.persistence();
        if !persistence.is_keep_alive()
            || conn.is_upgraded()
            || begun == NextInput::Lost
            || self.life.begin_head() == Claim::Lost
        {
            return Some(Goodbye {
                unread: unread || buffered,
                purpose: if persistence == Persistence::CloseAfter(CloseReason::UntilClose) {
                    crate::goodbye::Purpose::CompleteReply
                } else {
                    crate::goodbye::Purpose::Cleanup
                },
            });
        }
        let begun = begun == NextInput::Begun || conn.progress() != Progress::Idle;
        let wait = self
            .cfg
            .head_timeouts
            .wait(true, Some(now), begun.then_some(now));
        self.since = Some(now);
        self.wait = wait;
        None
    }
}

pub(crate) fn expectation_refusal(
    head: &crate::RequestMessage<'_>,
    route_unknown: bool,
) -> Option<Response> {
    (!route_unknown && head.has_unknown_expectation())
        .then(|| Response::new(crate::FinalStatus::EXPECTATION_FAILED))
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
    #[cfg(test)]
    pub(crate) duplicate_continue: bool,
    failure: std::sync::OnceLock<UploadFailure>,
    flow: crate::locks::UploadLock<UploadFlow>,
    /// The upload's total deadline, for bytes and an end the driver had
    /// already read when it passed.
    total: Option<UploadTime>,
    /// The peer can go on sending it while the answer is under way.
    duplex: bool,
    /// The first loss of the connection or stream, whatever the upload was at.
    loss: OnceLock<Loss>,
    /// The workers that write for a reader of the reply. One that is done is gone.
    workers: crate::locks::WritersLock<Vec<Weak<Fate>>>,
    /// It has been told that there was no room for the request.
    refused: AtomicBool,
}
/// What a worker is told once its reader has gone: why, or None if whoever had
/// that did not want the rest.
#[cfg(feature = "web")]
type Fate = OnceLock<Option<Loss>>;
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
    pub fn wire(
        framing: impl Into<straumr_http_core::BodySize>,
        total: Deadline,
        clock: &Arc<dyn Clock>,
    ) -> Self {
        let framing = framing.into();
        Self {
            flow: crate::locks::UploadLock::new(UploadFlow {
                left: declared_length(framing),
                read: framing == straumr_http_core::BodySize::Empty,
                ..UploadFlow::default()
            }),
            total: Some(UploadTime::new(total, clock)),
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
    #[cfg(any(feature = "h2", test))]
    pub fn duplex(
        framing: impl Into<straumr_http_core::BodySize>,
        total: Deadline,
        clock: &Arc<dyn Clock>,
    ) -> Self {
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
    #[cfg(feature = "h2")]
    pub fn total(&self) -> Deadline {
        self.total.as_ref().map_or(Deadline::Never, |time| time.end)
    }
    pub fn timer(&self) -> UploadTime {
        self.total.clone().expect("a wire upload")
    }
    fn is_late(&self) -> bool {
        self.total
            .as_ref()
            .is_some_and(|time| time.in_time().is_err())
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
        let short = matches!(error, BodyError::Peer(HttpRule::UnexpectedEof));
        let left = matches!(
            self.loss.get(),
            Some(Halt::Over(crate::Cancelled::InputEnded))
        );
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
    pub fn end(&self, loss: &Loss) {
        self.loss.get_or_init(|| loss.clone());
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
        failed.shared(|kept| {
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
    pub fn lose(&self, failure: &Loss) {
        self.end(failure);
        let _told = self.record(UploadFailure::Connection(failure.body()));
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
    pub fn lose_wire(&self, phase: crate::Phase, error: Failed) -> Failed {
        let failed = error.shared(|lost| self.lose(lost));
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
    #[cfg(feature = "h2")]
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
        #[cfg(test)]
        if self.duplicate_continue {
            conn.send_continue(&mut Vec::new()).unwrap();
        }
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
            #[cfg(feature = "h2")]
            Cancelled::PeerReset(straumr_http_core::h2::ErrorCode::CANCEL),
            Cancelled::Forced,
        ] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::Never,
                &crate::clock::system(),
            );
            drop(state.fail(BodyError::Peer(HttpRule::UnexpectedEof)));
            state.lose(&Halt::Over(reason));
            assert_eq!(state.untold().is_none(), reason == Cancelled::InputEnded);
            assert!(state.untold().is_none());
        }
    }

    #[test]
    fn an_upload_never_delivers_after_its_budget_or_first_failure() {
        for n in [0, 1] {
            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::Never,
                &crate::clock::system(),
            );
            assert!(state.open(true).unwrap());
            drop(state.fail(BodyError::TooLarge));
            assert!(matches!(state.delivered(n), Err(BodyError::TooLarge)));

            let state = UploadState::wire(
                BodyFraming::Chunked,
                Deadline::At(straumr_base::time::Reading::system()),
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
                Deadline::Never,
                &crate::clock::system(),
            ))
        };
        let lost = || Halt::Over(Cancelled::DrainExpired);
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
        one.lose(&lost());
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
        assert!(failed.into_error().get_ref().unwrap().is::<Own>());
        drop(done);
        // A reply that is refused has nothing to do with the one after it.
        let (refused, first) = Reading::new(Some(Arc::clone(&two)));
        let failed = two.break_off(own());
        assert!(
            failed
                .into_error()
                .get_ref()
                .unwrap()
                .is::<crate::failure::Kept>()
        );
        let (between, third) = Reading::new(Some(Arc::clone(&two)));
        drop(between);
        assert!(bare(&third));
        let (next, second) = Reading::new(Some(Arc::clone(&two)));
        two.lose(&lost());
        drop((refused, next));
        assert!(
            first
                .error()
                .get_ref()
                .unwrap()
                .is::<crate::failure::Kept>()
        );
        assert_eq!(reason(&second), Some(Cancelled::DrainExpired));
    }

    /// It is lost all the same for whoever sends the reply.
    #[test]
    fn an_upload_that_was_read_does_not_fail_with_its_connection() {
        for whole in [false, true] {
            let state = UploadState::wire(
                BodyFraming::Length(std::num::NonZeroU64::new(2).unwrap()),
                Deadline::Never,
                &crate::clock::system(),
            );
            state.delivered(if whole { 2 } else { 1 }).unwrap();
            state.lose(&Halt::Lost(crate::failure::Kept::new(
                BodyError::Invariant.into(),
            )));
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
                Deadline::Never,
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
            (Deadline::Never, UploadState::close),
            (Deadline::Never, |s| drop(s.fail(BodyError::TooLarge))),
            (Deadline::Never, |s| assert!(s.delivered(1).unwrap())),
            (Deadline::At(straumr_base::time::Reading::system()), |s| {
                assert!(s.delivered(1).is_err());
            }),
        ];
        for (total, end) in ends {
            let state = UploadState::wire(
                BodyFraming::Length(std::num::NonZeroU64::new(1).unwrap()),
                total,
                &crate::clock::system(),
            );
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
                Deadline::Never,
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
            Deadline::Never,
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
        let state = UploadState::wire(
            BodyFraming::Chunked,
            Deadline::Never,
            &crate::clock::system(),
        );
        let driver = Arc::new(Count::default());
        let (hostile, seen) = straumr_test_support::hostile::waker();
        for (who, waker) in [
            (Waiting::Reader, hostile),
            (Waiting::Driver, Waker::from(Arc::clone(&driver))),
        ] {
            let poll = state.poll_closed(who, &Context::from_waker(&waker));
            assert!(poll.is_pending());
        }
        state.close();
        assert_eq!(seen.counts(), (1, 1));
        assert_eq!(driver.0.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn a_claimed_head_checks_time_before_dispatch_and_reports_parse_errors_first() {
    use crate::{Cancelled, Phase};
    for (head, phase, report) in [
        (Ok(()), Phase::Handler, false),
        (Err(HeadFailure::Stalled), Phase::Response, false),
        (
            Err(HeadFailure::Parse(HttpRule::ObsFold)),
            Phase::Response,
            true,
        ),
    ] {
        for kept in [true, false] {
            let (tx, rx) = std::sync::mpsc::sync_channel(2);
            let events = crate::EventSink::new(tx);
            let source = crate::StopSource::new();
            if !kept {
                source.stop();
            }
            let cfg = crate::TransportConfig {
                connection_timeout: straumr_base::time::Timeout::After(std::time::Duration::ZERO),
                ..Default::default()
            };
            let whose = crate::events::Whose {
                events: events.weak(),
                ..Default::default()
            };
            let life = Life::own(&cfg, cfg.clocks.now(), whose, source.token());
            let result = Exchange::claim(&life, head);
            assert_eq!(life.current(), if kept { phase } else { Phase::Setup });
            assert_eq!(rx.try_iter().count(), usize::from(report));
            if let Err(failed) = &result {
                assert_eq!(
                    failed.cause,
                    crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline)
                );
            }
            assert_eq!(matches!(result, Ok(Turn::Close)), !kept);
            assert_eq!(result.is_err(), kept);
        }
    }
}
