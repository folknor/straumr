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
//! use straumr_server::{ReceiveError, BodyLimit, Limits, Response, blocking::*};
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
//!             connection_timeout: straumr_base::time::Timeout::After(Duration::from_secs(300)),
//!             write_timeout: straumr_base::time::Timeout::After(Duration::from_secs(300)),
//!             ..Default::default()
//!         },
//!         body_timeout: straumr_base::time::Timeout::After(Duration::from_secs(120)),
//!         collection_limit: BodyLimit(1024),
//!         ..Config::default()
//!     };
//!     Server::bind("127.0.0.1:8080", config)?.serve_with_context(Monitoring::Disconnect(Disconnect::default()), move |head, _| {
//!         match head.content_length() {
//!             None => return Decision::Respond(Response::new(straumr_server::FinalStatus::LENGTH_REQUIRED)),
//!             Some(n) if n > 1024 => return Decision::Respond(Response::new(straumr_server::FinalStatus::CONTENT_TOO_LARGE)),
//!             _ => {}
//!         }
//!         let queue = queue.clone();
//!         Decision::ReadBody(move |body: Result<Vec<u8>, ReceiveError>, ctx: &Context<'_>| {
//!             let bytes = match body {
//!                 Ok(bytes) => bytes,
//!                 Err(error) => return Ok(error.response()),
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
//!                 Wait::Closed | Wait::WrongClock => Response::new(straumr_server::FinalStatus::INTERNAL_SERVER_ERROR),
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
impl std::error::Error for BufferedFinalRequired
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for BufferedFinalRequired {}

use crate::{
    BodyFraming, BodyLimit, Cancelled, ConnectionError, EventSink, InvalidSetting, Phase,
    ReceiveError, RequestHead, Response, ServerConn,
    events::Whose,
    exchange::{
        BodyBudget, Exchange, UploadNeed, UploadPump, UploadStep, declared_length,
        expectation_refusal, head_out,
    },
    failure::Failed,
    goodbye::Goodbye,
};
mod bell;
mod context;
pub(crate) mod endpoint;
pub(crate) mod listener;
#[cfg(feature = "web")]
pub(crate) mod outbox;
pub(crate) mod outlet;
#[cfg(feature = "web")]
pub(crate) mod park;
mod reply;
mod rest;
pub(crate) mod source;
pub use bell::{WakeError, WakeOperation};
pub use context::{Context, Wait};
use listener::Slot;
pub use reply::{ReplyReceiver, ReplySender, reply_channel};
#[cfg(any(feature = "tls", feature = "web"))]
pub(crate) mod taken;
pub(crate) mod transport;
pub use crate::events::ServeFailure;
pub use endpoint::Socket;
pub use listener::{Server, ShutdownHandle};
use std::cell::Cell;
use std::io;
use std::net::{Shutdown, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use straumr_base::time::Clock;
use transport::{Conn, Transport};

/// Interim output shares the upload deadline. A reply carries one pace
/// across the head, body, trailers and flushes.
pub(crate) enum WriteLimit {
    Until(Deadline),
    Reply(crate::pace::Pace),
}
impl WriteLimit {
    pub(crate) fn end(&mut self, now: straumr_base::time::Reading) -> Deadline {
        match self {
            Self::Until(end) => *end,
            Self::Reply(pace) => {
                pace.watch(true, now);
                pace.end()
            }
        }
    }
    /// Have `write` count for itself what has moved. None if there is one end for all of it.
    pub(crate) fn lend<T>(
        &mut self,
        write: impl FnOnce(&mut crate::pace::Paced) -> T,
    ) -> Option<T> {
        let Self::Reply(pace) = self else {
            return None;
        };
        let lent = std::mem::replace(
            pace,
            crate::pace::Pace::new(straumr_base::time::Timeout::Off),
        );
        let mut lent = crate::pace::Paced(lent);
        let done = write(&mut lent);
        *pace = lent.0;
        Some(done)
    }
    pub(crate) fn moved(&mut self, n: usize) {
        if let Self::Reply(pace) = self {
            pace.moved(n);
        }
    }
    /// At the start of an output, behind the flush of the last. See
    /// [`Pace::settle`](crate::pace::Pace::settle).
    pub(crate) fn settle(&mut self, taken: impl FnOnce() -> bool) {
        if let Self::Reply(pace) = self {
            pace.settle(taken);
        }
    }
    pub(crate) fn pause(&mut self, now: straumr_base::time::Reading) {
        if let Self::Reply(pace) = self {
            pace.watch(false, now);
        }
    }
}

pub use crate::pace::Paced;
use straumr_base::time::Remaining;

/// A relative cap and, when driven by a server, the absolute end on its clock.
/// Both apply. Forward this value intact through wrappers.
#[derive(Clone, Copy)]
pub struct Bounds<'a> {
    left: Remaining,
    driver: Option<(&'a straumr_base::Shared<dyn Clock>, Deadline)>,
}
impl From<Remaining> for Bounds<'_> {
    fn from(left: Remaining) -> Self {
        Self { left, driver: None }
    }
}
impl<'a> Bounds<'a> {
    pub(crate) fn new(
        clock: &'a straumr_base::Shared<dyn Clock>,
        end: Deadline,
        left: Remaining,
    ) -> Self {
        Self {
            left,
            driver: Some((clock, end)),
        }
    }
    pub fn left(self) -> Remaining {
        self.left
    }
    pub fn driver(self) -> Option<(&'a straumr_base::Shared<dyn Clock>, Deadline)> {
        self.driver
    }
    /// Shorten a wait without losing the absolute end or changing clocks.
    pub fn capped(self, cap: Remaining) -> Self {
        Self {
            left: self.left.min(cap),
            ..self
        }
    }
}

/// How the driver may divide a write. A wrapper must report the inner policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WritePolicy {
    /// The driver may shorten the wait to check its clock. A timeout takes no bytes.
    Sliced,
    /// A short wait could break the stream, for instance in the middle of a record.
    Whole,
    /// Like Whole, but reply writes use Stream::write_paced to count wire bytes.
    Paced,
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
/// A time of [`straumr_base::time::Remaining::Unlimited`] is no limit.
pub trait Stream {
    /// Wait for input for as long as `wait`, a day at most. What has to be
    /// sent before there is any, by TLS for one, has the full bounds.
    fn read_within(
        &mut self,
        buf: &mut [u8],
        wait: Duration,
        bounds: Bounds<'_>,
    ) -> io::Result<usize>;
    fn write_within(&mut self, data: &[u8], bounds: Bounds<'_>) -> io::Result<usize>;
    fn flush_within(&mut self, bounds: Bounds<'_>) -> io::Result<()>;
    /// Half-close the write side. Called once, so this one waits for all of
    /// its budget if it has to. Reads must remain usable for lingering close.
    fn finish_writing(&mut self, bounds: Bounds<'_>) -> io::Result<()>;
    /// What the TLS handshake of this stream has settled, which `web::serve_connection` gives to the
    /// handlers. A stream that wraps a `tls::Stream` passes on what that says. `None` if there was
    /// none, or if nothing is known of it.
    #[cfg(feature = "tls")]
    fn tls(&self) -> Option<&std::sync::Arc<crate::tls::Info>> {
        None
    }
    /// Checked for each write, since a stream may become queued.
    fn write_policy(&self) -> WritePolicy;
    /// Whether all flushed bytes have left for the peer. Forward this through wrappers.
    /// Return true if the flush is all the stream knows about delivery.
    fn has_left(&self) -> bool;
    /// Required for WritePolicy::Paced. Keep to the earlier of the block deadline
    /// and the driver end. Count wire bytes with Paced::moved even on a partial write.
    /// A wrapper forwards both the bounds and the loan. The default fails the write.
    fn write_paced(
        &mut self,
        _data: &[u8],
        _bounds: Bounds<'_>,
        _pace: &mut Paced,
    ) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Settings for the collect-then-call server.
///
/// With the defaults, 256 connections can each collect 1 MiB at once,
/// for 256 MiB of body data alone, in addition to one thread per connection.
#[derive(Clone, Debug)]
pub struct Config {
    /// A stop for a stream driven by [serve_connection]. It ends a wait
    /// for a head and lets a claimed request finish. A listener uses its
    /// [ShutdownHandle] instead.
    pub stop: crate::StopToken,
    pub transport: crate::TransportConfig,
    pub exchange: crate::ExchangeConfig,
    pub admission: crate::Admission,
    /// How long an unused connection worker stays available for reuse.
    pub worker_idle_timeout: straumr_base::time::Timeout,
    /// Independent maximum bytes to collect after admission.
    pub collection_limit: BodyLimit,
    /// Time to collect an admitted body, including interim output.
    pub body_timeout: straumr_base::time::Timeout,
    pub retries: HostRetries,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            stop: Default::default(),
            transport: crate::TransportConfig::default(),
            exchange: crate::ExchangeConfig::default(),
            admission: crate::Admission::default(),
            worker_idle_timeout: straumr_base::time::Timeout::After(
                crate::tuning::DEFAULT_WORKER_IDLE_TIMEOUT,
            ),
            collection_limit: crate::tuning::DEFAULT_COLLECTION,
            body_timeout: straumr_base::time::Timeout::After(crate::tuning::DEFAULT_BODY_TIMEOUT),
            retries: HostRetries::default(),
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
pub enum Decision<F = fn(Result<Vec<u8>, ReceiveError>) -> Response> {
    /// Send a final response immediately, closing if the body is unread.
    Respond(Response),
    /// Collect the body and invoke the callback with its bytes or read error.
    ReadBody(F),
}

/// A successful wait ends both the diagnostic streak and the growing pause.
/// An interrupted wait counts as neither a refusal nor a success.
#[derive(Default)]
struct PollRetry {
    failures: crate::events::Failing,
    delays: crate::admission::Retry,
}
impl PollRetry {
    fn failed(
        &mut self,
        first: Duration,
        waits_for: crate::WaitsFor,
        error: io::Error,
        emit: impl FnOnce(crate::ListenerEvent),
    ) -> Duration {
        if self.failures.failed() {
            emit(crate::ListenerEvent::PollWaitFailed {
                waits_for,
                error: crate::Reported::new(error),
            });
        }
        self.delays.pause(first)
    }
    fn succeeded(&mut self, waited: crate::WaitsFor) -> Option<crate::ListenerEvent> {
        self.delays = Default::default();
        self.failures.succeeded(crate::Streak::Wait(waited))
    }
}

/// Server-wide pauses of a blocking listener. Per-listener accept failures
/// use Admission::accept_retry on every runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostRetries {
    /// First pause after a failed poll of the listening sockets. Doubles until
    /// a poll succeeds, capped at one second or the first pause if longer.
    pub listener_poll_retry: crate::NonZeroDuration,
    /// After a worker could not be reserved.
    pub worker_retry: crate::NonZeroDuration,
}
impl Default for HostRetries {
    fn default() -> Self {
        let pause =
            const { crate::NonZeroDuration::new(crate::tuning::DEFAULT_ACCEPT_RETRY).unwrap() };
        Self {
            listener_poll_retry: pause,
            worker_retry: pause,
        }
    }
}

/// How a context handler watches for a client leaving.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Monitoring {
    #[default]
    Off,
    /// Treat EOF after successful collection as cancellation. Requires a single exchange.
    Disconnect(Disconnect),
}
/// A waiting handler normally sleeps until the socket wakes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Disconnect {
    /// Time between probes after extra input, while TLS output is blocked,
    /// or when there is no wake descriptor. Detection can be this late.
    pub poll_interval: crate::NonZeroDuration,
}
impl Default for Disconnect {
    fn default() -> Self {
        Self {
            poll_interval: const {
                crate::NonZeroDuration::new(crate::tuning::DEFAULT_DISCONNECT_POLL).unwrap()
            },
        }
    }
}

impl Config {
    /// A zero timeout is an immediate deadline, including for writes and
    /// collection. A request without a body needs no collection time.
    pub fn validate(&self) -> Result<(), InvalidSetting> {
        self.transport.clocks.blocking().map(drop)
    }
    /// Check the arguments for Server::serve_with_context before binding.
    pub fn validate_context(&self, monitoring: Monitoring) -> Result<(), InvalidSetting> {
        self.validate()?;
        if matches!(monitoring, Monitoring::Disconnect(_)) && self.exchange.keep_alive {
            return Err(InvalidSetting::CancelWithKeepAlive);
        }
        Ok(())
    }
}

type Collected = Result<Vec<u8>, ReceiveError>;
type Reply = Result<Response, Cancelled>;

fn simple<F>(decision: Decision<F>) -> Decision<impl FnOnce(Collected, &Context<'_>) -> Reply>
where
    F: FnOnce(Result<Vec<u8>, ReceiveError>) -> Response,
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
/// [Config::stop] ends a wait for a head, including a partial one.
/// A request claimed before the stop can finish, including its upload.
/// The connection then closes even if another request has arrived.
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
    F: FnOnce(Result<Vec<u8>, ReceiveError>) -> Response,
{
    let whose = Whose {
        stream: None,
        info,
        events: events.weak(),
        #[cfg(feature = "web")]
        busy: None,
        #[cfg(feature = "web")]
        reports: None,
    };
    let clock = config
        .transport
        .clocks
        .blocking()
        .map_err(|error| Failed::from(error).ended(Phase::Setup))?;
    let start = config.transport.clocks.now();
    let driver = Driver::standalone(clock, config, start, whose);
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
    monitoring: Monitoring,
    config: Config,
    pub(crate) io: Conn,
}

struct Incoming<'a, S, H> {
    driver: &'a Driver,
    stream: &'a mut S,
    transport: fn(&S) -> Option<&Transport>,
    handler: &'a H,
}
impl<S: Stream, H, F, R> crate::exchange::Serving for Incoming<'_, S, H>
where
    H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F>,
    F: FnOnce(Collected, &Context<'_>) -> Result<R, Cancelled>,
    R: Final<S>,
{
    type End = ();
    type Protocol = std::convert::Infallible;
    fn life(&self) -> &crate::life::Life {
        self.driver.io.life()
    }
    type Request = (Decision<F>, BodyFraming);
    fn preface(self, never: Self::Protocol, _: &ServerConn) {
        match never {}
    }
    fn pending(&mut self, _: &ServerConn) -> crate::exchange::NextInput {
        crate::exchange::NextInput::Idle
    }
    async fn close(self, goodbye: Goodbye) -> Result<(), Failed> {
        self.driver.close(self.stream, goodbye)
    }
    async fn refuse(&mut self, conn: &mut ServerConn, response: Response) -> Result<(), Failed> {
        self.driver.send(self.stream, conn, response)
    }
    async fn respond(
        self,
        conn: &mut ServerConn,
        (decision, framing): Self::Request,
    ) -> Result<std::ops::ControlFlow<(), (Self, bool)>, Failed> {
        use std::ops::ControlFlow;
        let driver = self.driver;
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
                driver.admitted(self.stream, self.transport, conn, framing, complete)?
            }
        };
        let unread = Exchange::before_reply(conn, early, driver.io.life());
        driver.io.remaining()?;
        driver.io.phase(Phase::Response);
        if response.send(driver, self.stream, conn)?.is_break() {
            return Ok(ControlFlow::Break(()));
        }
        Ok(ControlFlow::Continue((self, unread)))
    }
    fn dispatch(&mut self, head: RequestHead<'_>) -> Result<Self::Request, Failed> {
        let ctx = Context::new(self.driver, (self.transport)(self.stream), false);
        let decision = if let Some(response) =
            expectation_refusal(&head, self.driver.config.exchange.unknown_expectations)
        {
            Decision::Respond(response)
        } else {
            (self.handler)(&head, &ctx)
        };
        ctx.check()?;
        Ok((decision, head.framing()))
    }
    fn buffered(&mut self, _: &mut ServerConn, _: usize) -> bool {
        false
    }
    async fn read(&mut self, conn: &mut ServerConn, d: Window, cap: usize) -> Result<(), Failed> {
        self.driver.receive(self.stream, conn, d, cap)
    }
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    use std::task::{Context, Poll, Waker};
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => unreachable!("a blocking stream waits within its calls"),
    }
}

impl Driver {
    fn standalone(
        clock: straumr_host::BlockingClock,
        config: Config,
        start: straumr_base::time::Reading,
        whose: Whose,
    ) -> Self {
        Self {
            monitoring: Monitoring::Off,
            io: Conn::standalone(
                clock,
                config.transport.clone(),
                start,
                whose,
                config.stop.clone(),
            ),
            config,
        }
    }

    pub(crate) fn attached(
        config: Config,
        start: straumr_base::time::Reading,
        slot: &std::sync::Arc<Slot>,
    ) -> Self {
        Self {
            monitoring: Monitoring::Off,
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
            crate::exchange::UploadTime::new(deadline, self.io.clock()),
            straumr_base::time::Timeout::Off,
            self.config.transport.write_timeout,
        );
        let mut body = Vec::new();
        loop {
            self.io.remaining()?;
            match pump.poll(conn, self.io.now()) {
                Err(error) => return Ok(Err(error)),
                Ok(UploadStep::Data(bytes)) => {
                    if budget.take(bytes.len()).is_err() {
                        return Ok(Err(ReceiveError::TooLarge));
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
        let (plan, response) = head_out(
            conn,
            response.into_wire(),
            crate::exchange::Takeover::NONE,
            date.as_ref(),
            &mut out,
            |failed| self.io.failure(Phase::Response, failed),
        )?;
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
            Err(ReceiveError::TooLarge)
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
        ready(Exchange::drive(
            self.config.exchange,
            Incoming {
                driver: self,
                stream,
                transport,
                handler,
            },
            None,
        ))
    }
}

/// What the application hears of an upload whose `receive` failed, or the failure if
/// that ends the connection.
fn cut_off(failed: Failed) -> Result<ReceiveError, Failed> {
    use crate::exchange::{ReadFailure, ReadOrigin};
    match UploadPump::failed(ReadOrigin::Callback, failed) {
        ReadFailure::Body(error) => Ok(error),
        ReadFailure::Wire(failed) | ReadFailure::Fault(failed) => Err(failed),
    }
}

#[cfg(test)]
mod tests;
