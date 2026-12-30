//! Blocking HTTP/1.1 over deadline-aware streams and a TCP listener.
//!
//! Use [Server::serve] for short synchronous callbacks. For queued work use
//! [Server::serve_with_context]. A head handler admits work, then a body
//! callback can move its reservation into a job and use [Context::wait].
//! Keep a guard that withdraws an unclaimed job on drop around that wait.
//! The queue must serialize withdrawal and claim and check expiry at claim.
//! Claimed work owns its reservation until it finishes.
//!
//! ```no_run
//! use std::{sync::mpsc, time::Duration};
//! use straumr_server::{BodyError, BodyLimit, Limits, Response, blocking::*};
//!
//! fn serve(queue: mpsc::SyncSender<(Vec<u8>, ReplySender<Response>)>) -> std::io::Result<straumr_server::DrainReport> {
//!     let config = Config {
//!         exchange: straumr_server::ExchangeConfig {
//!             head_timeouts: straumr_server::HeadTimeouts {
//!                 head: straumr_server::Timeout::After(Duration::from_secs(10)),
//!                 idle: None,
//!             },
//!             limits: Limits::new().with_max_body(BodyLimit(u64::MAX)),
//!             ..Default::default()
//!         },
//!         transport: straumr_server::TransportConfig {
//!             connection_timeout: straumr_time::Timeout::After(Duration::from_secs(300)),
//!             write_timeout: straumr_time::Timeout::After(Duration::from_secs(300)),
//!             ..Default::default()
//!         },
//!         cancel_on_disconnect: true,
//!         body_timeout: straumr_time::Timeout::After(Duration::from_secs(120)),
//!         collection_limit: BodyLimit(1024),
//!         ..Config::default()
//!     };
//!     Server::bind("127.0.0.1:8080", config)?.serve_with_context(move |head, _| {
//!         match head.content_length() {
//!             None => return Decision::Respond(Response::new(straumr_server::FinalStatus::LENGTH_REQUIRED)),
//!             Some(n) if n > 1024 => return Decision::Respond(Response::new(straumr_server::FinalStatus::CONTENT_TOO_LARGE)),
//!             _ => {}
//!         }
//!         let queue = queue.clone();
//!         Decision::ReadBody(move |body: Result<Vec<u8>, BodyError>, ctx: &Context<'_>| {
//!             let bytes = match body {
//!                 Ok(bytes) => bytes,
//!                 Err(error) => return Ok(Response::new(error.status())),
//!             };
//!             ctx.check()?;
//!             let (reply, replied) = reply_channel();
//!             let deadline = ctx.now() + Duration::from_secs(60);
//!             // This example permits jobs to finish after the waiter leaves.
//!             if queue.try_send((bytes, reply)).is_err() {
//!                 return Ok(Response::new(straumr_server::FinalStatus::SERVICE_UNAVAILABLE));
//!             }
//!             Ok(match ctx.wait(&replied, deadline)? {
//!                 Wait::Ready(reply) => reply,
//!                 Wait::Closed => Response::new(straumr_server::FinalStatus::INTERNAL_SERVER_ERROR),
//!                 Wait::Expired => Response::new(straumr_server::FinalStatus::GATEWAY_TIMEOUT),
//!             })
//!         })
//!     })
//! }
//! ```
//!
//! The parser always rejects ambiguous framing and missing HTTP/1.1 Host.
//! [crate::HeadErrors] controls presentation only. Responses use HTTP/1.1 status
//! lines even for HTTP/1.0 requests. A final response abandons any unread
//! body. After flushing, the driver half-closes writes and only lingers for
//! suspected unread data. Delivery is best effort if uploads race close or
//! exceed either linger budget. A lingering socket still occupies a slot.
//!
//! To stop, keep a [ShutdownHandle] before entering the serve loop. Stop
//! and admission share a lock. Once admitted, an exchange may finish until
//! the end of the drain time, forced shutdown or the connection deadline. Callback entry is committed
//! at the last cancellation check. Running code must cooperate. A forced
//! read failure, reset, failed interim write or expired connection can drop
//! a body callback without running it.

use crate::time::Deadline;
use crate::time::{Budget, Wait as Window};

/// The blocking handler returned a streaming response.
#[derive(Clone, Copy, Debug)]
pub struct BufferedFinalRequired;

impl std::fmt::Display for BufferedFinalRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("blocking driver requires a buffered final response")
    }
}
impl std::error::Error for BufferedFinalRequired where Self: Send + Sync + 'static {}

use crate::{
    BodyError, BodyFraming, BodyLimit, Cancelled, ConnectionError, EventSink, InvalidSetting,
    Phase, RequestHead, Response, ServerConn, UploadLimit,
    events::Whose,
    exchange::{
        BodyBudget, Exchange, Head, HeadFailure, UploadNeed, UploadPump, UploadStep,
        declared_length, expectation_refusal, head_out,
    },
    failure::Failed,
    goodbye::Goodbye,
};
mod context;
pub(crate) mod endpoint;
pub(crate) mod listener;
mod reply;
mod rest;
pub use context::{Context, Wait};
use listener::Slot;
pub use reply::{ReplyReceiver, ReplySender, reply_channel};
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) mod taken;
pub(crate) mod transport;
pub use crate::events::ServeFailure;
pub use endpoint::{Socket, WakeError};
pub use listener::{Server, ShutdownHandle};
use std::cell::Cell;
use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};
use straumr_time::Clock;
use transport::{Conn, Transport};

/// Interim output shares the upload deadline. A reply carries one pace
/// across the head, body, trailers and flushes.
pub(crate) enum WriteLimit {
    Until(Deadline),
    Reply(crate::pace::Pace),
}
impl WriteLimit {
    pub(crate) fn end(&mut self, now: straumr_time::Reading) -> Deadline {
        match self {
            Self::Until(end) => *end,
            Self::Reply(pace) => {
                pace.watch(true, now);
                pace.end()
            }
        }
    }
    pub(crate) fn moved(&mut self, n: usize) {
        if let Self::Reply(pace) = self {
            pace.moved(n);
        }
    }
    pub(crate) fn pause(&mut self, now: straumr_time::Reading) {
        if let Self::Reply(pace) = self {
            pace.watch(false, now);
        }
    }
}

/// A stream whose operations can be bounded in time. [`Socket`] makes one of a
/// TCP or Unix socket.
///
/// [`WouldBlock`](io::ErrorKind::WouldBlock) says that the time was not
/// enough, or that the operation came back early, which it may. Nothing was
/// transferred, and the driver looks at its clock and asks again. It does the
/// same after [`Interrupted`](io::ErrorKind::Interrupted). Any other error,
/// `TimedOut` included, ends the stream. A socket with a timeout of its own is
/// therefore no good behind this on Windows, which reports `TimedOut` for it
/// and leaves the socket unusable.
///
/// The driver reads no more from a stream that has ended. It may try to write
/// the answer of a handler that was told of the failure, and a stream that
/// cannot send it says so again.
///
/// A time of [`straumr_time::Remaining::Unlimited`] is no limit.
pub trait Stream {
    /// Wait for input for as long as `wait`, a day at most. What has to be
    /// sent before there is any, by TLS for one, has until `left`.
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        left: straumr_time::Remaining,
    ) -> io::Result<usize>;
    fn write_within(&mut self, data: &[u8], left: straumr_time::Remaining) -> io::Result<usize>;
    fn flush_within(&mut self, left: straumr_time::Remaining) -> io::Result<()>;
    /// Half-close the write side. Called once, so this one waits for all of
    /// `left` if it has to. Reads must remain usable for lingering close.
    fn finish_writing(&mut self, left: straumr_time::Remaining) -> io::Result<()>;
    /// When the next operation has to end, by this clock of the driver's. A stream of this
    /// crate that asks a clock goes on by that one, or an operation could wait for one that
    /// stands still while the driver's runs out.
    #[doc(hidden)]
    fn end_at(&mut self, _clock: &Arc<dyn Clock>, _end: Deadline) {}
    /// Whether the driver may give a write less time than there is, to look at a clock that
    /// cannot wake it. A stream that is broken after a write that ran out of time says no.
    #[doc(hidden)]
    fn steps(&self) -> bool {
        false
    }
}

/// Settings for the collect-then-call server.
///
/// With the defaults, 256 connections can each collect 1 MiB at once,
/// for 256 MiB of body data alone, in addition to one thread per connection.
#[derive(Clone, Debug)]
pub struct Config {
    pub transport: crate::TransportConfig,
    pub exchange: crate::ExchangeConfig,
    pub admission: crate::Admission,
    /// How long an unused connection worker stays available for reuse.
    pub worker_idle_timeout: straumr_time::Timeout,
    /// Independent maximum bytes to collect after admission.
    pub collection_limit: BodyLimit,
    /// Time to collect an admitted body, including interim output.
    pub body_timeout: straumr_time::Timeout,
    /// Treat EOF after successful collection as cancellation. Requires
    /// [Server::serve_with_context] and a single exchange per connection.
    pub cancel_on_disconnect: bool,
    /// How long a waiting handler leaves its client alone after something has come from it that is
    /// not its end, or while TLS has something for it that finds no room. An end that comes in this time is found late by as much.
    /// It is also how often the handler looks for that end if the system gives it nothing to
    /// wait for the client with, for want of descriptors. Apart from these it sleeps until there
    /// is something, whatever this says. Without monitoring it does nothing.
    pub disconnect_poll_interval: crate::NonZeroDuration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            transport: crate::TransportConfig::default(),
            exchange: crate::ExchangeConfig::default(),
            admission: crate::Admission::default(),
            worker_idle_timeout: straumr_time::Timeout::After(
                crate::tuning::DEFAULT_WORKER_IDLE_TIMEOUT,
            ),
            collection_limit: crate::tuning::DEFAULT_COLLECTION,
            body_timeout: straumr_time::Timeout::After(crate::tuning::DEFAULT_BODY_TIMEOUT),
            cancel_on_disconnect: false,
            disconnect_poll_interval: const {
                crate::NonZeroDuration::new(crate::tuning::DEFAULT_DISCONNECT_POLL).unwrap()
            },
        }
    }
}

/// Answer at the head or hand body collection to the driver.
/// The callback driver has no takeover to pair with a switch.
///
/// ```compile_fail
/// use straumr_server::{Response, blocking::Decision};
/// let _: Decision = Decision::Respond(Response::switching_protocols("demo"));
/// ```
pub enum Decision<F = fn(Result<Vec<u8>, BodyError>) -> Response> {
    /// Send a final response immediately, closing if the body is unread.
    Respond(Response),
    /// Collect the body and invoke the callback with its bytes or read error.
    ReadBody(F),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    ContextListener,
    SimpleListener,
    Standalone,
}

impl Config {
    /// Check the settings shared by both listener entry points. Monitoring
    /// also requires [Server::serve_with_context], which receives cancellation.
    /// A zero timeout is an immediate deadline, including for writes and
    /// collection. A request without a body needs no collection time.
    pub fn validate(&self) -> Result<(), InvalidSetting> {
        self.validate_for(Mode::ContextListener)
    }

    // Listener admission and persistence precede handler compatibility.
    // A caller-owned stream has no admission policy or context handler.
    pub(crate) fn validate_for(&self, mode: Mode) -> Result<(), InvalidSetting> {
        self.transport.clocks.check_blocking()?;
        if mode != Mode::Standalone && self.cancel_on_disconnect && self.exchange.keep_alive {
            return Err(InvalidSetting::CancelWithKeepAlive);
        }
        if mode != Mode::ContextListener && self.cancel_on_disconnect {
            return Err(InvalidSetting::CancelWithoutContext);
        }
        Ok(())
    }
}

type Collected = Result<Vec<u8>, BodyError>;
type Reply = Result<Response, Cancelled>;

fn simple<F>(decision: Decision<F>) -> Decision<impl FnOnce(Collected, &Context<'_>) -> Reply>
where
    F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
{
    match decision {
        Decision::Respond(response) => Decision::Respond(response),
        Decision::ReadBody(complete) => {
            Decision::ReadBody(move |body, _: &Context<'_>| Ok(complete(body)))
        }
    }
}

use crate::ConnectionInfo;

/// Drive a blocking stream. A head read can include body bytes. No further
/// reads are made before the handler decides whether to collect the body.
///
/// A failure that was answered goes to `events`, identified by `info`, and
/// the one that ends the connection is returned. That the client has left by the time
/// the connection is closed is none, by the kind of the stream's error:
/// [`NotConnected`](io::ErrorKind::NotConnected), [`BrokenPipe`](io::ErrorKind::BrokenPipe),
/// [`ConnectionReset`](io::ErrorKind::ConnectionReset),
/// [`ConnectionAborted`](io::ErrorKind::ConnectionAborted) or
/// [`UnexpectedEof`](io::ErrorKind::UnexpectedEof).
pub fn serve_connection<S, H, F>(
    mut stream: S,
    config: Config,
    info: ConnectionInfo,
    events: EventSink,
    handler: H,
) -> Result<(), ConnectionError>
where
    S: Stream,
    H: Fn(&RequestHead<'_>) -> Decision<F>,
    F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
{
    let whose = Whose {
        stream: None,
        info,
        events: events.weak(),
        #[cfg(feature = "web")]
        busy: None,
        #[cfg(feature = "web")]
        exchange: None,
    };
    config
        .validate_for(Mode::Standalone)
        .map_err(|error| Failed::from(error).ended(Phase::Setup))?;
    let start = config.transport.clocks.now();
    let driver = Driver::standalone(config, start, whose);
    let served = driver.drive(&mut stream, &|head, _| simple(handler(head)));
    // There is nothing to report any more.
    drop(events);
    served.map_err(|failed| failed.ended(driver.io.current()))
}

/// Applications share the request driver. A scripted final response may
/// deliberately end the transport before normal reuse or lingering close.
pub(crate) trait Final<S>: From<Response> {
    fn send(
        self,
        driver: &Driver,
        stream: &mut S,
        conn: &mut ServerConn,
    ) -> Result<std::ops::ControlFlow<()>, Failed>;
}

impl<S: Stream> Final<S> for Response {
    fn send(
        self,
        driver: &Driver,
        stream: &mut S,
        conn: &mut ServerConn,
    ) -> Result<std::ops::ControlFlow<()>, Failed> {
        driver.send(stream, conn, self)?;
        Ok(std::ops::ControlFlow::Continue(()))
    }
}

pub(crate) struct Driver {
    config: Config,
    pub(crate) io: Conn,
}

impl Driver {
    fn standalone(config: Config, start: straumr_time::Reading, whose: Whose) -> Self {
        Self {
            io: Conn::standalone(config.transport.clone(), start, whose),
            config,
        }
    }

    pub(crate) fn attached(
        config: Config,
        start: straumr_time::Reading,
        slot: &std::sync::Arc<Slot>,
    ) -> Self {
        Self {
            io: Conn::attached(config.transport.clone(), start, slot),
            config,
        }
    }

    // Only after NeedInput. A zero-length destination never indicates EOF.
    fn receive(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        deadline: Window,
        cap: usize,
    ) -> Result<(), Failed> {
        let buf = conn.read_buf();
        let n = buf.len().min(cap);
        if n == 0 {
            return Err(Failed::internal(io::Error::other(
                "HTTP parser requested input without space",
            )));
        }
        let read = self.io.read(stream, deadline, &mut buf[..n]);
        UploadPump::feed(
            conn,
            crate::exchange::Input::checked(n, self.io.settle(read)),
        )
    }

    fn collect(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        deadline: Deadline,
        mut budget: BodyBudget,
    ) -> Result<Collected, Failed> {
        let mut pump = UploadPump::new(
            deadline,
            straumr_time::Timeout::Off,
            self.config.transport.write_timeout,
        );
        let mut body = Vec::new();
        loop {
            self.io.remaining()?;
            match pump.poll(conn, self.io.now()) {
                // Keep a parser failure even if decoding took the last of the
                // budget. Reads and interim writes carry their own deadlines.
                Err(error) => return Ok(Err(error)),
                Ok(UploadStep::Data(_) | UploadStep::End)
                    if deadline.passed(self.io.now()).expect("one server clock") =>
                {
                    return Ok(Err(BodyError::Timeout(UploadLimit::Total)));
                }
                Ok(UploadStep::Data(bytes)) => {
                    if budget.take(bytes.len()).is_err() {
                        return Ok(Err(BodyError::TooLarge));
                    }
                    body.extend_from_slice(bytes);
                }
                Ok(UploadStep::End) => return Ok(Ok(body)),
                Ok(UploadStep::Need(UploadNeed::Read(d, limit))) => {
                    if let Err(e) =
                        self.receive(stream, conn, Window(d, Budget::Body(limit)), usize::MAX)
                    {
                        self.io.remaining()?;
                        return cut_off(e).map(Err);
                    }
                }
                Ok(UploadStep::Need(UploadNeed::Continue(d))) => {
                    self.io.phase(Phase::Continue);
                    // A partial interim response forbids any final response.
                    let interim = pump.interim(conn)?;
                    let sent = self
                        .io
                        .output(stream, &mut WriteLimit::Until(d), &[&interim]);
                    sent.map_err(Failed::from)?;
                    self.io.phase(Phase::Body);
                }
            }
        }
    }

    fn send(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        response: Response,
    ) -> Result<(), Failed> {
        let mut deadline =
            WriteLimit::Reply(crate::pace::Pace::new(self.config.transport.write_timeout));
        let mut out = Vec::new();
        let date = self.io.date();
        let candidate = crate::exchange::handoff(conn, response.status(), false, false)
            .map(|()| response.into_wire())
            .map_err(|e| Failed::application(e.into()));
        let (plan, response) = head_out(conn, candidate, date.as_ref(), &mut out, |failed| {
            self.io.failure(Phase::Response, failed);
        })?;
        let mut body = match plan {
            crate::BodyPlan::None => &[][..],
            crate::BodyPlan::Raw(n) => crate::exchange::raw_body(response.body_bytes(), n)?,
            crate::BodyPlan::Stream(_) => {
                return Err(Failed::internal(io::Error::other(BufferedFinalRequired)));
            }
        };
        // A small one goes out in the same write. More of a large one would
        // save none: the stream is offered all of that at once.
        if out.len() + body.len() <= crate::tuning::COPY_REPLY {
            out.extend_from_slice(std::mem::take(&mut body));
        }
        let sent = self.io.output(stream, &mut deadline, &[&out, body]);
        sent.map_err(Failed::from)
    }

    /// Whether the connection goes on waiting for a head. The time is asked for
    /// first: a stop that has left none is a stop all the same, and no failure.
    fn waits(&self) -> Result<bool, Cancelled> {
        let left = self.io.remaining();
        if self.io.slot().is_some_and(Slot::woken) {
            return Ok(false);
        }
        left.map(|_| true)
    }

    fn decide<H>(&self, head: Result<H, HeadFailure>) -> Result<crate::exchange::Turn<H>, Failed> {
        Exchange::decide(
            &mut &self.io,
            head,
            |io, phase| {
                if io.slot().is_some_and(|slot| !slot.transition(false)) {
                    return false;
                }
                io.phase(phase);
                true
            },
            |io| io.remaining().map(drop),
            |error| self.io.failure(Phase::Head, error),
        )
    }

    fn head_error(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        error: HeadFailure,
    ) -> Result<(), Failed> {
        let crate::exchange::Turn::Refuse(error) = self.decide::<()>(Err(error))? else {
            return self.close(stream, Goodbye::default());
        };
        let Some(response) = self.config.exchange.head_errors.response(conn, error) else {
            return self.close(stream, Goodbye::default());
        };
        self.send(stream, conn, response)?;
        self.close(stream, Goodbye::unread(true))
    }

    fn close(&self, stream: &mut impl Stream, goodbye: Goodbye) -> Result<(), Failed> {
        self.io.close(stream, goodbye)
    }

    fn admitted<S: Stream, F, R>(
        &self,
        stream: &mut S,
        transport: fn(&S) -> Option<&Transport>,
        conn: &mut ServerConn,
        framing: BodyFraming,
        complete: F,
    ) -> Result<(R, crate::exchange::UploadDisposition), Failed>
    where
        F: FnOnce(Collected, &Context<'_>) -> Result<R, Cancelled>,
    {
        let config = &self.config;
        let start = self.io.now();
        let deadline = Deadline::after(start, config.body_timeout);
        self.io.phase(Phase::Body);
        let budget = BodyBudget::collection(config.collection_limit);
        let body = if framing == BodyFraming::None {
            // Nothing to wait for, so no budget can run out.
            Ok(Vec::new())
        } else if budget.admit(declared_length(framing)).is_err() {
            Err(BodyError::TooLarge)
        } else {
            self.collect(stream, conn, deadline, budget)?
        };
        self.io.remaining()?;
        if let Err(e) = &body {
            self.io.upload_failure(e);
        }
        let failed = body.is_err();
        self.io.phase(Phase::Completion);
        let ctx = Context::new(self, transport(stream), !failed);
        let response = ctx.finish(ctx.check().and_then(|()| complete(body, &ctx)))?;
        Ok((
            response,
            if failed {
                crate::exchange::UploadDisposition::Failed
            } else {
                crate::exchange::UploadDisposition::Complete
            },
        ))
    }

    pub(crate) fn drive<S, H, F, R>(&self, stream: &mut S, handler: &H) -> Result<(), Failed>
    where
        S: Stream,
        H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F>,
        F: FnOnce(Collected, &Context<'_>) -> Result<R, Cancelled>,
        R: Final<S>,
    {
        self.drive_with(stream, |_| None, handler)
    }

    // The capability is projected from the very stream being driven. A
    // standalone or scripted stream never grants one.
    fn drive_with<S, H, F, R>(
        &self,
        stream: &mut S,
        transport: fn(&S) -> Option<&Transport>,
        handler: &H,
    ) -> Result<(), Failed>
    where
        S: Stream,
        H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F>,
        F: FnOnce(Collected, &Context<'_>) -> Result<R, Cancelled>,
        R: Final<S>,
    {
        let config = &self.config;
        let (mut exchange, mut conn) =
            Exchange::new(config.exchange, config.transport.clocks.clock());
        loop {
            self.io.phase(Phase::Head);
            let (decision, framing) = loop {
                // What has been read is judged first, whatever became of the
                // connection since. A stop then ends the next read, or keeps
                // the request from the handler.
                let event = exchange.poll(&mut conn).map_err(Failed::internal)?;
                if !matches!(event, Head::Failed(_) | Head::Call(_)) && !self.waits()? {
                    return self.close(stream, Goodbye::default());
                }
                match event {
                    Head::Call(head) => {
                        let crate::exchange::Turn::Dispatch(head) = self.decide(Ok(head))? else {
                            return self.close(stream, Goodbye::default());
                        };
                        let ctx = Context::new(self, transport(stream), false);
                        let decision = if let Some(response) =
                            expectation_refusal(&head, config.exchange.route_unknown_expectations)
                        {
                            Decision::Respond(response)
                        } else {
                            handler(&head, &ctx)
                        };
                        ctx.check()?;
                        break (decision, head.framing());
                    }
                    Head::Read(head_deadline) => {
                        let cap = exchange.capacity(&conn);
                        let idle = exchange.idle_since(&conn);
                        let slot = self.io.slot().zip(idle);
                        if slot.is_some_and(|(slot, since)| !slot.idle(since)) {
                            return self.close(stream, Goodbye::default());
                        }
                        let received = self.receive(stream, &mut conn, head_deadline, cap);
                        // Empty lines are nothing, and leave it as idle as before.
                        if let Some((slot, _)) = slot
                            && Exchange::resumed(idle, &received, &conn)
                        {
                            slot.resume();
                        }
                        if let Err(e) = received {
                            return match Exchange::after_read(e)? {
                                None => self.close(stream, Goodbye::default()),
                                Some(error) => self.head_error(stream, &mut conn, error),
                            };
                        }
                    }
                    Head::Again => continue,
                    Head::Close => return self.close(stream, Goodbye::default()),
                    Head::Failed(error) => {
                        return self.head_error(stream, &mut conn, error);
                    }
                }
            };
            let (response, early) = match decision {
                Decision::Respond(response) => (
                    R::from(response),
                    if framing != BodyFraming::None {
                        crate::exchange::UploadDisposition::Skipped
                    } else {
                        crate::exchange::UploadDisposition::Complete
                    },
                ),
                Decision::ReadBody(complete) => {
                    self.admitted(stream, transport, &mut conn, framing, complete)?
                }
            };
            let unread = Exchange::before_reply(
                &mut conn,
                early,
                self.io.slot().is_some_and(Slot::stopping),
            );
            self.io.remaining()?;
            self.io.phase(Phase::Response);
            if response.send(self, stream, &mut conn)?.is_break() {
                return Ok(());
            }
            if let Some(goodbye) =
                exchange.finish(&conn, unread, crate::exchange::NextInput::Idle, || {
                    self.io.slot().is_none_or(|s| s.transition(true))
                })
            {
                return self.close(stream, goodbye);
            }
        }
    }
}

/// What the application hears of an upload whose `receive` failed, or the failure if
/// that ends the connection.
fn cut_off(failed: Failed) -> Result<BodyError, Failed> {
    use crate::exchange::{ReadFailure, ReadOrigin};
    match UploadPump::failed(ReadOrigin::Callback, failed) {
        ReadFailure::Body(error) => Ok(error),
        ReadFailure::Wire(failed) | ReadFailure::Fault(failed) => Err(failed),
    }
}

#[test]
fn only_what_the_connection_said_is_a_failure_of_the_upload() {
    let cut = cut_off;
    let own = cut(Failed::internal(io::Error::other("no space"))).unwrap_err();
    assert_eq!(own.cause, crate::FailureCause::Internal);
    let gone = cut(Failed::wire(io::ErrorKind::ConnectionReset.into())).unwrap_err();
    assert_eq!(gone.cause, crate::FailureCause::Transport);
    let late = cut(Failed::from(crate::time::Halt::Budget(Budget::Body(
        UploadLimit::Total,
    ))));
    assert!(matches!(late, Ok(BodyError::Timeout(UploadLimit::Total))));
    let other = cut(Failed::wire(io::Error::other("the stream's own")));
    assert!(matches!(other, Ok(BodyError::Io(_))));
}

#[cfg(test)]
mod tests;
