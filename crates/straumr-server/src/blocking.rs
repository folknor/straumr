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
//! use std::{sync::mpsc, time::{Duration, Instant}};
//! use straumr_server::{Limits, Response, blocking::*};
//!
//! fn serve(queue: mpsc::SyncSender<(Vec<u8>, mpsc::Sender<Response>)>) -> std::io::Result<usize> {
//!     let config = Config {
//!         connection: ConnectionPolicy::CancelOnDisconnect,
//!         connection_timeout: Some(Duration::from_secs(300)),
//!         head_timeouts: straumr_server::HeadTimeouts {
//!             head: Duration::from_secs(10),
//!             idle: None,
//!         },
//!         body_timeout: Duration::from_secs(120),
//!         write_timeout: Duration::from_secs(300),
//!         limits: Limits::new().with_max_body(u64::MAX),
//!         collection_limit: 1024,
//!         ..Config::default()
//!     };
//!     Server::bind("127.0.0.1:8080", config)?.serve_with_context(move |head, _| {
//!         match head.content_length() {
//!             None => return Decision::Respond(Response::new(411)),
//!             Some(n) if n > 1024 => return Decision::Respond(Response::new(413)),
//!             _ => {}
//!         }
//!         let queue = queue.clone();
//!         Decision::ReadBody(move |body: Result<Vec<u8>, BodyError>, ctx: &Context<'_>| {
//!             let bytes = match body {
//!                 Ok(bytes) => bytes,
//!                 Err(BodyError::Timeout) => return Ok(Response::new(408)),
//!                 Err(_) => return Ok(Response::new(400)),
//!             };
//!             ctx.check()?;
//!             let (sender, receiver) = mpsc::channel();
//!             let deadline = Instant::now() + Duration::from_secs(60);
//!             // This example permits jobs to finish after the waiter leaves.
//!             if queue.try_send((bytes, sender)).is_err() {
//!                 return Ok(Response::new(503));
//!             }
//!             Ok(match ctx.wait(&receiver, deadline)? {
//!                 Wait::Ready(reply) => reply,
//!                 Wait::Closed => Response::new(500),
//!                 Wait::Expired => Response::new(504),
//!             })
//!         })
//!     })
//! }
//! ```
//!
//! The parser always rejects ambiguous framing and missing HTTP/1.1 Host.
//! [HeadErrors] controls presentation only. Responses use HTTP/1.1 status
//! lines even for HTTP/1.0 requests. A final response abandons any unread
//! body. After flushing, the driver half-closes writes and only lingers for
//! suspected unread data. Delivery is best effort if uploads race close or
//! exceed either linger budget. A lingering socket still occupies a slot.
//!
//! To stop, keep a [ShutdownHandle] before entering the serve loop. Stop
//! and admission share a lock. Once admitted, an exchange may finish until
//! forced shutdown or the connection deadline. Callback entry is committed
//! at the last cancellation check. Running code must cooperate. A forced
//! read failure, reset, failed interim write or expired connection can drop
//! a body callback without running it.

use crate::{BodyFraming, RequestHead, Response, ServerConn, ServerEvent};
mod context;
pub(crate) mod endpoint;
pub(crate) mod listener;
pub use context::{Cancelled, Context, Wait};
use listener::Slot;
#[cfg(feature = "tls")]
mod secure;
pub use listener::{ListenerEvent, Phase, Server, ShutdownHandle, StopToken};
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

/// A stream whose next blocking operation can be bounded by a timeout.
/// Implementations must apply the timeout to the entire operation, including flush.
pub trait Stream: Read + Write {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()>;
    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()>;
    /// Half-close the write side under the current write timeout. Reads must
    /// remain usable for lingering close.
    fn finish_writing(&mut self) -> io::Result<()>;
}

impl Stream for &TcpStream {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }

    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }

    fn finish_writing(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

impl Stream for TcpStream {
    fn read_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(timeout))
    }

    fn write_timeout(&mut self, timeout: Duration) -> io::Result<()> {
        self.set_write_timeout(Some(timeout))
    }

    fn finish_writing(&mut self) -> io::Result<()> {
        self.shutdown(Shutdown::Write)
    }
}

/// TCP cancellation monitoring is for single-exchange services only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionPolicy {
    Close,
    KeepAlive,
    /// Treat EOF after successful body collection as cancellation, even
    /// if the peer only closed its write side. Requires Server::serve_with_context.
    CancelOnDisconnect,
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

/// Limits for each transport phase. The head budget includes keep-alive idle time.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Monotonic time used by the blocking driver and listener.
    pub clock: fn() -> Instant,
    /// Wall time for the HTTP Date header.
    pub wall_time: fn() -> SystemTime,
    /// Parser budgets, including the maximum permitted request body.
    pub limits: crate::Limits,
    /// Independent maximum bytes to collect after admission. This lets
    /// routing inspect a declared length above the application limit.
    pub collection_limit: usize,
    pub head_errors: HeadErrors,
    /// Let the handler see unknown expectations instead of sending 417.
    pub route_unknown_expectations: bool,
    /// Optional total budget from acceptance across requests and phases.
    pub connection_timeout: Option<Duration>,
    pub head_timeouts: crate::HeadTimeouts,
    /// Maximum wait, in milliseconds, between disconnect probes in a blocking handler.
    pub disconnect_poll_interval: std::num::NonZeroU64,
    /// Upper bound, in milliseconds, on a blocking head read before
    /// rechecking listener shutdown or eviction.
    pub head_read_slice: std::num::NonZeroU64,
    /// Time to collect an admitted body, including interim output.
    pub body_timeout: Duration,
    /// Time to write and flush each interim or final response.
    pub write_timeout: Duration,
    /// Time to discard unread input after half-closing the response side.
    pub linger_timeout: Duration,
    /// Maximum additional transport bytes to discard during lingering close.
    pub linger_bytes: usize,
    pub connection: ConnectionPolicy,
    pub tcp: crate::TcpOptions,
    pub admission: crate::Admission,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            clock: Instant::now,
            wall_time: crate::clock::now,
            limits: crate::Limits::new(),
            connection_timeout: None,
            head_timeouts: crate::HeadTimeouts::default(),
            disconnect_poll_interval: std::num::NonZeroU64::new(5).unwrap(),
            head_read_slice: std::num::NonZeroU64::new(100).unwrap(),
            body_timeout: crate::clock::DEFAULT_UPLOAD_TIMEOUT,
            write_timeout: crate::clock::DEFAULT_WRITE_TIMEOUT,
            linger_timeout: crate::clock::DEFAULT_LINGER_TIMEOUT,
            linger_bytes: crate::clock::DEFAULT_LINGER_BYTES,
            connection: ConnectionPolicy::Close,
            tcp: crate::TcpOptions::default(),
            collection_limit: usize::try_from(crate::Limits::new().max_body())
                .expect("default body limit fits usize"),
            head_errors: HeadErrors::Detailed,
            route_unknown_expectations: false,
            admission: crate::Admission {
                max_pending: 0,
                ..crate::Admission::default()
            },
        }
    }
}

/// Answer at the head or hand body collection to the driver.
pub enum Decision<F = fn(Result<Vec<u8>, BodyError>) -> Response> {
    /// Send a final response immediately, closing if the body is unread.
    Respond(Response),
    /// Collect the body and invoke the callback with its bytes or read error.
    ReadBody(F),
}

/// Failure collecting an admitted body. Its callback may return an application response.
#[derive(Debug)]
pub enum BodyError {
    Timeout,
    TooLarge,
    Malformed(crate::HttpError),
    Io(io::Error),
}

impl std::fmt::Display for BodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge => f.write_str("body exceeds collection limit"),
            Self::Timeout => f.write_str("request body deadline expired"),
            Self::Malformed(error) => std::fmt::Display::fmt(error, f),
            Self::Io(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for BodyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Timeout | Self::TooLarge => None,
            Self::Malformed(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

impl Config {
    fn validate_simple(self) -> io::Result<()> {
        if self.connection == ConnectionPolicy::CancelOnDisconnect {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "disconnect monitoring requires Server::serve_with_context",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Deadline(Option<Instant>);

impl Deadline {
    pub(crate) fn new(start: Instant, budget: Duration) -> Self {
        Self(start.checked_add(budget))
    }

    /// When it passes, if ever.
    #[cfg(feature = "web")]
    pub(crate) fn end(self) -> Option<Instant> {
        self.0
    }

    pub(crate) fn left(self, now: Instant) -> io::Result<Duration> {
        let left = self
            .0
            .map_or(Duration::MAX, |end| end.saturating_duration_since(now));
        if left.is_zero() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(left)
        }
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

/// Drive a blocking stream. A head read can include body bytes. No further
/// reads are made before the handler decides whether to collect the body.
pub fn serve_connection<S, H, F>(mut stream: S, config: Config, handler: H) -> io::Result<()>
where
    S: Stream,
    H: Fn(&RequestHead<'_>) -> Decision<F>,
    F: FnOnce(Result<Vec<u8>, BodyError>) -> Response,
{
    config.validate_simple()?;
    Driver::new(config, (config.clock)(), None, None)
        .drive(&mut stream, &|head, _| simple(handler(head)))
}

struct Driver<'a> {
    config: Config,
    start: Instant,
    total: Deadline,
    clock_override: Option<&'a (dyn Fn() -> Instant + Sync)>,
    slot: Option<std::sync::Arc<Slot>>,
    discarded: Cell<bool>,
    #[cfg(feature = "tls")]
    tls: Option<&'a secure::Session>,
}

impl<'a> Driver<'a> {
    fn new(
        config: Config,
        start: Instant,
        slot: Option<&std::sync::Arc<Slot>>,
        clock_override: Option<&'a (dyn Fn() -> Instant + Sync)>,
    ) -> Self {
        let total = Deadline(config.connection_timeout.and_then(|d| start.checked_add(d)));
        Self {
            config,
            start,
            total,
            clock_override,
            slot: slot.cloned(),
            discarded: Cell::new(false),
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    fn now(&self) -> Instant {
        self.clock_override
            .map_or_else(self.config.clock, |clock| clock())
    }

    fn slot(&self) -> Option<&Slot> {
        self.slot.as_deref()
    }

    fn id(&self) -> u64 {
        self.slot().map_or(0, |s| s.id)
    }
    fn phase(&self, phase: Phase) {
        if let Some(slot) = self.slot() {
            slot.phase(phase);
        }
    }
    fn failure(&self, phase: Phase, error: io::Error) {
        if let Some(slot) = self.slot() {
            slot.failure(phase, error);
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let drain = match self.slot() {
            Some(slot) => slot.remaining(self.config.admission.drain_timeout)?,
            None => Duration::MAX,
        };
        self.total
            .left(self.now())
            .inspect_err(|_| self.phase(Phase::Connection))
            .map(|d| d.min(drain))
    }

    fn left(&self, deadline: Deadline) -> io::Result<Duration> {
        let outer = self.remaining()?;
        Ok(outer.min(deadline.left(self.now())?))
    }

    // Budget every attempt including flush and retries, and recheck after
    // successful I/O. Socket timer rounding may wake us before expiry.
    fn attempt<S: Stream, T>(
        &self,
        stream: &mut S,
        deadline: Deadline,
        reading: bool,
        mut op: impl FnMut(&mut S) -> io::Result<T>,
    ) -> io::Result<T> {
        let head_reader = self.slot().filter(|slot| reading && slot.reading_head());
        crate::clock::socket_attempt(
            || {
                if head_reader.is_some_and(Slot::woken) {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.left(deadline)
            },
            |budget| {
                if reading {
                    let slice = Duration::from_millis(self.config.head_read_slice.get());
                    let budget = if head_reader.is_some() {
                        budget.min(slice)
                    } else {
                        budget
                    };
                    stream.read_timeout(budget)?;
                } else {
                    stream.write_timeout(budget)?;
                }
                let result = op(stream);
                self.left(deadline)?;
                Ok(result)
            },
        )
    }

    // Only after NeedInput. A zero-length destination never indicates EOF.
    fn receive(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        deadline: Deadline,
        cap: usize,
    ) -> io::Result<()> {
        let buf = conn.read_buf();
        let n = buf.len().min(cap);
        if n == 0 {
            return Err(io::Error::other(
                "HTTP parser requested input without space",
            ));
        }
        let n = self.attempt(stream, deadline, true, |s| s.read(&mut buf[..n]))?;
        if n == 0 {
            conn.feed_eof();
        } else {
            conn.commit(n);
        }
        Ok(())
    }

    fn output(
        &self,
        stream: &mut impl Stream,
        deadline: Deadline,
        parts: &[&[u8]],
    ) -> io::Result<()> {
        for mut data in parts.iter().copied() {
            while !data.is_empty() {
                let n = self.attempt(stream, deadline, false, |s| s.write(data))?;
                if n == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                data = &data[n..];
            }
        }
        self.attempt(stream, deadline, false, Write::flush)
    }

    fn collect(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        deadline: Deadline,
    ) -> Result<Vec<u8>, BodyError> {
        let mut body = Vec::new();
        loop {
            self.left(deadline).map_err(|_| BodyError::Timeout)?;
            let event = conn.poll().map_err(BodyError::Malformed)?;
            self.left(deadline).map_err(|_| BodyError::Timeout)?;
            match event {
                ServerEvent::Body(bytes) => {
                    if bytes.len() > self.config.collection_limit - body.len() {
                        return Err(BodyError::TooLarge);
                    }
                    body.extend_from_slice(bytes);
                }
                ServerEvent::RequestEnd => return Ok(body),
                ServerEvent::NeedInput => self
                    .receive(stream, conn, deadline, usize::MAX)
                    .map_err(|e| {
                        if e.kind() == io::ErrorKind::TimedOut {
                            BodyError::Timeout
                        } else {
                            BodyError::Io(e)
                        }
                    })?,
                _ => {
                    return Err(BodyError::Io(io::Error::other(
                        "unexpected HTTP body state",
                    )));
                }
            }
        }
    }

    fn send(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        mut response: Response,
    ) -> io::Result<()> {
        self.phase(Phase::Response);
        let deadline = Deadline::new(self.now(), self.config.write_timeout);
        let mut out = Vec::new();
        let date = crate::clock::date((self.config.wall_time)());
        let result = if response.body_bytes().is_none() || response.status() < 200 {
            Err(crate::HttpError::InvalidState(
                "blocking driver requires a buffered final response",
            ))
        } else {
            conn.respond_head_dated(&response, Some(&date), &mut out)
        };
        let plan = match result {
            Ok(plan) => plan,
            Err(error) => {
                self.failure(Phase::Response, io::Error::other(error));
                out.clear();
                response = crate::invalid_response();
                conn.respond_head_dated(&response, Some(&date), &mut out)
                    .map_err(io::Error::other)?
            }
        };
        let body = if plan == crate::BodyPlan::Raw {
            response.body_bytes().unwrap_or_default()
        } else {
            &[]
        };
        self.output(stream, deadline, &[&out, body])
    }

    // Half-close even with no discard budget. A peer uploading past either
    // cap may still see a reset. Successful flush never proves delivery.
    fn close(&self, stream: &mut impl Stream, unread: bool) -> io::Result<()> {
        self.phase(Phase::Linger);
        let deadline = Deadline::new(self.now(), self.config.linger_timeout);
        let budget = self
            .remaining()?
            .min(self.config.write_timeout)
            .min(self.config.linger_timeout)
            .min(crate::clock::MAX_OS_TIMEOUT);
        let setup = stream.write_timeout(budget.max(Duration::from_nanos(1)));
        let finish = stream.finish_writing();
        setup?;
        finish?;
        if !unread && !self.discarded.get() {
            return Ok(());
        }
        if self.config.linger_timeout.is_zero() {
            return Ok(());
        }
        let mut left = self.config.linger_bytes;
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            match self.attempt(stream, deadline, true, |s| s.read(&mut buf[..n])) {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                // A TLS peer often leaves without close_notify once it has the
                // response. Nothing it sent here is used, so nothing is lost.
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => {
                    self.remaining()?;
                    self.failure(Phase::Linger, e);
                    return Ok(());
                }
            }
        }
        if let Some(slot) = self.slot() {
            slot.emit(ListenerEvent::LingerLimit { id: self.id() });
        }
        Ok(())
    }

    fn head_error(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        error: Option<crate::HttpError>,
    ) -> io::Result<()> {
        self.remaining()?;
        if self.slot().is_some_and(|s| !s.transition(false)) {
            return Ok(());
        }
        let Some(response) = self.config.head_errors.response(error) else {
            return Ok(());
        };
        if matches!(conn.progress(), crate::Progress::Head) {
            conn.feed_eof();
            drop(conn.poll());
        }
        conn.set_keep_alive(false);
        self.send(stream, conn, response)?;
        self.close(stream, true)
    }

    fn admitted<F>(
        &self,
        stream: &mut impl Stream,
        conn: &mut ServerConn,
        framing: BodyFraming,
        expect: bool,
        complete: F,
    ) -> io::Result<(Response, bool)>
    where
        F: FnOnce(Collected, &Context<'_>) -> Reply,
    {
        let config = self.config;
        let start = self.now();
        let deadline = Deadline::new(start, config.body_timeout);
        self.phase(Phase::Body);
        let over_limit =
            matches!(framing, BodyFraming::Length(n) if n > config.collection_limit as u64);
        let body = if over_limit {
            Err(BodyError::TooLarge)
        } else {
            if expect {
                self.phase(Phase::Continue);
                let mut out = Vec::new();
                conn.send_continue(&mut out).map_err(io::Error::other)?;
                // Never append a final response to a partial interim one.
                self.output(
                    stream,
                    Deadline::new(start, config.write_timeout.min(config.body_timeout)),
                    &[&out],
                )?;
                self.phase(Phase::Body);
            }
            self.collect(stream, conn, deadline)
        };
        self.remaining()?;
        match body {
            Err(BodyError::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset => {
                return Err(e);
            }
            Err(BodyError::Timeout) => self.failure(Phase::Body, io::ErrorKind::TimedOut.into()),
            _ => {}
        }
        let failed = body.is_err();
        self.phase(Phase::Completion);
        let ctx = Context::new(self, !failed);
        ctx.check()?;
        let response = complete(body, &ctx)?;
        ctx.check()?;
        Ok((response, failed))
    }

    fn drive<S, H, F>(&self, stream: &mut S, handler: &H) -> io::Result<()>
    where
        S: Stream,
        H: Fn(&RequestHead<'_>, &Context<'_>) -> Decision<F>,
        F: FnOnce(Result<Vec<u8>, BodyError>, &Context<'_>) -> Result<Response, Cancelled>,
    {
        let config = self.config;
        let mut conn = ServerConn::with_limits(config.limits);
        conn.set_keep_alive(config.connection == ConnectionPolicy::KeepAlive);
        let mut start = self.start;
        loop {
            self.phase(Phase::Head);
            let idle = config
                .head_timeouts
                .idle
                .filter(|_| conn.requests_served() != 0 && conn.remaining_input().is_empty());
            let mut head_deadline = Deadline::new(start, idle.unwrap_or(config.head_timeouts.head));
            let mut waiting_for_head = idle.is_some();
            let (decision, expect, framing) = loop {
                if self.slot().is_some_and(Slot::stopping) {
                    return Ok(());
                }
                self.remaining()?;
                let event = conn.poll();
                self.remaining()?;
                if head_deadline.left(self.now()).is_err() {
                    self.failure(Phase::Head, io::ErrorKind::TimedOut.into());
                    if matches!(
                        conn.progress(),
                        crate::Progress::Idle | crate::Progress::Closed
                    ) {
                        return Ok(());
                    }
                    return self.head_error(stream, &mut conn, None);
                }
                match event {
                    Ok(ServerEvent::Request(head)) => {
                        if self.slot().is_some_and(|s| !s.transition(false)) {
                            return Ok(());
                        }
                        self.left(head_deadline)?;
                        self.phase(Phase::Handler);
                        let ctx = Context::new(self, false);
                        let decision = if head.has_unknown_expectation()
                            && !config.route_unknown_expectations
                        {
                            Decision::Respond(Response::new(417))
                        } else {
                            handler(&head, &ctx)
                        };
                        ctx.check()?;
                        break (decision, head.expects_continue(), head.framing());
                    }
                    Ok(ServerEvent::NeedInput) => {
                        let cap = config
                            .limits
                            .max_head_bytes()
                            // Even tiny separate limits must let the engine
                            // disambiguate the HTTP/2 preface.
                            .max(straumr_http_core::H2_PREFACE.len())
                            .saturating_sub(conn.remaining_input().len());
                        let idle =
                            conn.requests_served() != 0 && conn.progress() == crate::Progress::Idle;
                        if idle && let Some(slot) = self.slot() {
                            slot.idle(true);
                        }
                        let received = self.receive(stream, &mut conn, head_deadline, cap);
                        if idle && let Some(slot) = self.slot() {
                            slot.idle(false);
                        }
                        if let Err(e) = received {
                            if self.slot().is_some_and(Slot::stopping) {
                                return Ok(());
                            }
                            self.remaining()?;
                            if e.kind() != io::ErrorKind::TimedOut {
                                return Err(e);
                            }
                            self.failure(Phase::Head, e);
                            if conn.progress() != crate::Progress::Head {
                                return Ok(());
                            }
                            return self.head_error(stream, &mut conn, None);
                        }
                        if waiting_for_head {
                            waiting_for_head = false;
                            head_deadline = Deadline::new(self.now(), config.head_timeouts.head);
                        }
                    }
                    Ok(ServerEvent::RequestEnd) => continue,
                    Ok(ServerEvent::Closed) => return Ok(()),
                    Err(error) => return self.head_error(stream, &mut conn, Some(error)),
                    _ => return Err(io::Error::other("unexpected HTTP head state")),
                }
            };
            let (response, early) = match decision {
                Decision::Respond(response) => (response, framing != BodyFraming::None),
                Decision::ReadBody(complete) => {
                    self.admitted(stream, &mut conn, framing, expect, complete)?
                }
            };
            if early || self.slot().is_some_and(Slot::stopping) {
                conn.set_keep_alive(false);
            }
            self.remaining()?;
            self.send(stream, &mut conn, response)?;
            if !conn.persistence().is_keep_alive()
                || conn.is_upgraded()
                || self.slot().is_some_and(|s| !s.transition(true))
            {
                return self.close(stream, early || !conn.remaining_input().is_empty());
            }
            start = self.now();
        }
    }
}

#[cfg(test)]
mod tests;

impl HeadErrors {
    pub(crate) fn response(self, error: Option<crate::HttpError>) -> Option<Response> {
        use crate::HttpError::*;
        Some(match (self, error) {
            (HeadErrors::Detailed, Some(e)) => Response::from_error(&e),
            (HeadErrors::Detailed, None) => Response::new(408),
            (HeadErrors::Empty, None | Some(UnexpectedEof | Http2Preface)) => return None,
            (HeadErrors::Empty, Some(UnsupportedVersion | UnsupportedTransferEncoding)) => {
                Response::new(400)
            }
            (HeadErrors::Empty, Some(e)) => Response::new(e.status().unwrap_or(400)),
        })
    }
}
#[cfg(feature = "web")]
pub(crate) mod adapter;
