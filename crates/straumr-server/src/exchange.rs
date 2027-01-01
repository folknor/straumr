//! Per-request decisions shared by the server drivers.
use crate::life::{Claim, Life};
use crate::time::{Budget, Halt, Wait};
use crate::{BodyPlan, HttpDate, HttpRule, PreparedResponse, Progress, Response, ServerConn};
use crate::{
    ExchangeConfig, RequestHead, ServerEvent, failure::Failed, goodbye::Goodbye, time::Deadline,
};
use std::io;
use straumr_http_core::h1::{CloseReason, Persistence};

/// A bounded look behind queued bytes for the end of input. TLS can use
/// several socket reads for one block, or exhaust them without a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    Quiet,
    /// No bytes in a full turn of interrupted attempts. Retry even
    /// without readiness, but give other work a chance first.
    Interrupted,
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
    let mut found = Found::Interrupted;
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
                found = Found::More;
            }
        }
    }
    Ok(found)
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
impl std::error::Error for HandoffRefused
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for HandoffRefused {}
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
        conn.give_up_on_head();
        Some(response.close())
    }
}

/// What a driver knows of a takeover when it has a response.
#[derive(Clone, Copy)]
pub(crate) struct Takeover {
    /// Somebody is there for the connection.
    pub(crate) offered: bool,
    /// Part of the request was not read, and would be taken for the new protocol.
    pub(crate) unread: bool,
}
impl Takeover {
    pub(crate) const NONE: Self = Self {
        offered: false,
        unread: false,
    };
}

/// Validate a response before anything is done for it or written. One that
/// cannot be sent is the application's mistake. Every driver of HTTP/1.1 comes
/// through here, so they agree on where another protocol can begin.
pub(crate) fn prepare<'a>(
    conn: &'a mut ServerConn,
    response: impl Into<straumr_http_core::h1::ResponseSource<'a>>,
    takeover: Takeover,
) -> Result<PreparedResponse<'a>, Failed> {
    use straumr_http_core::{InvalidState, UsageError};
    let Takeover { offered, unread } = takeover;
    let refused = |reason: HandoffRefused| Failed::application(reason.into());
    match conn.prepare_response(response) {
        Ok(prepared) => match (prepared.hand_off(), offered) {
            (None, true) => Err(refused(HandoffRefused::Unexpected)),
            (Some(_), false) => Err(refused(HandoffRefused::Missing)),
            (Some(_), true) if unread => Err(refused(HandoffRefused::UnreadBody)),
            _ => Ok(prepared),
        },
        Err(UsageError::InvalidState(InvalidState::IncompleteUpgrade)) if !offered => {
            Err(refused(HandoffRefused::Missing))
        }
        Err(UsageError::InvalidState(InvalidState::IncompleteUpgrade)) if unread => {
            Err(refused(HandoffRefused::UnreadBody))
        }
        Err(error) => Err(Failed::application(io::Error::new(
            io::ErrorKind::InvalidInput,
            error,
        ))),
    }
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
    let prepared = prepare(conn, &response, Takeover::NONE)
        .map_err(|failed| Failed::internal(failed.into_error()))?;
    let plan = prepared.commit(date, out);
    Ok((plan, response))
}

/// Driver preflight and engine validation share one recovery point. Report the
/// original error once, then propagate any failure of the fallback itself. For
/// drivers without a policy of their own for the fallback.
pub(crate) fn head_out(
    conn: &mut ServerConn,
    response: Response<straumr_http_core::Wire>,
    takeover: Takeover,
    date: Option<&HttpDate>,
    out: &mut Vec<u8>,
    report: impl FnOnce(Failed),
) -> Result<(BodyPlan, Response<straumr_http_core::Wire>), Failed> {
    out.clear();
    match prepare(conn, &response, takeover) {
        Ok(prepared) => {
            let plan = prepared.commit(date, out);
            Ok((plan, response))
        }
        Err(error) => {
            report(error);
            instead(conn, invalid_response(), date, out).map(|(plan, r)| (plan, r.into_wire()))
        }
    }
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
                // As on HTTP/2, silence is an idle close. Only a started head can stall.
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
            ) => return Err(io::Error::other(crate::DriverFault::UnexpectedHead)),
        })
    }

    /// Bound read-ahead while leaving room to recognize the HTTP/2 preface.
    /// Only the scanner can enforce the head limit because it also counts
    /// leading empty lines already removed from the input.
    pub fn capacity(&self, conn: &ServerConn) -> usize {
        self.cfg
            .limits
            .max_head_bytes()
            .0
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
        if unread {
            conn.abandon_body();
        }
        if life.woken() {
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
    policy: crate::UnknownExpectations,
) -> Option<Response> {
    (policy == crate::UnknownExpectations::Refuse && head.has_unknown_expectation())
        .then(|| Response::new(crate::FinalStatus::EXPECTATION_FAILED))
}

pub use crate::tuning::BLOCK;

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

/// What is sent in place of a response that cannot be.
pub(crate) fn invalid_response() -> Response {
    Response::text(
        crate::FinalStatus::INTERNAL_SERVER_ERROR,
        "Invalid response",
    )
    .close()
}

#[test]
fn a_deferred_probe_needs_a_later_look_even_without_readiness() {
    let mut calls = 0;
    let result: Result<Found, Halt> = probe(
        &mut (),
        |_| usize::MAX,
        |(), _, _| {
            calls += 1;
            crate::time::attempt(straumr_host::socket::at_once(|| {
                Err(io::ErrorKind::Interrupted.into())
            }))
        },
        |(), _| panic!("no bytes arrived"),
    );
    assert_eq!(result.unwrap(), Found::Interrupted);
    assert_eq!(calls, crate::tuning::PROBE_READS);
}
