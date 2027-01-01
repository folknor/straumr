//! Synchronous loopback HTTP fixtures with ordered matching and exact counts.
//!
//! ```
//! use std::{io::{Read, Write}, net::TcpStream, time::Duration};
//! use straumr_server::{Response, stub::{Reply, Rule, Stub}};
//!
//! let server = Stub::start(vec![Rule::scripted(1,
//!     |call| call.head.view().query() == Some("page=1")
//!         && call.head.view().header("x-test") == Some(&b"yes"[..])
//!         && call.body == b"download",
//!     |_| Reply::stream(straumr_server::FinalStatus::OK, Some(6), [b"abc".to_vec(), b"def".to_vec()])
//!         .head_delay(Duration::from_millis(5))
//!         .chunk_delay(Duration::from_millis(5))
//!         .cut_off(4),
//! )])?;
//! let mut client = TcpStream::connect(server.addr)?;
//! client.write_all(b"POST /file?page=1 HTTP/1.1\r\nHost: stub\r\nContent-Length: 8\r\nx-test: yes\r\n\r\ndownload")?;
//! let mut wire = Vec::new();
//! client.read_to_end(&mut wire)?;
//! assert!(wire.ends_with(b"\r\n\r\nabcd"));
//! assert_eq!(server.calls()[0].body, b"download");
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! Pass `None` to [Reply::stream] for chunked HTTP/1.1, return
//! [Reply::disconnect] to close the socket before the final response, and add
//! [Reply::reset] to end the connection with a TCP reset instead of a FIN.
use crate::locks::{CallsLock, LedgerLock};
use crate::model::StubPhase;
use crate::{
    BodyError, BodyPlan, OwnedRequestHead, Response, ServerConn,
    blocking::{
        Config, Context, Decision, Driver, Final, Server, ShutdownHandle,
        endpoint::Endpoint,
        listener::{Listen, Ready},
    },
    failure::Failed,
};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::{io, net::SocketAddr, ops::ControlFlow, sync::Arc, thread, time::Duration};
use straumr_base::panics::discard;
/// A complete request, including its decoded body.
#[derive(Clone)]
pub struct Call {
    pub head: OwnedRequestHead,
    pub body: Vec<u8>,
    /// One-based capture order, before matching.
    pub sequence: CallId,
    selection: Arc<std::sync::OnceLock<Selection>>,
}
/// Result of matching a captured call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Selection {
    /// One-based rule number, reserved before running its reply.
    Rule(RuleId),
    Unmatched,
}
impl Call {
    /// None while matching or if the matcher panicked.
    pub fn selection(&self) -> Option<Selection> {
        self.selection.get().copied()
    }
}
/// Matchers may run concurrently even for a single remaining use. A
/// successful matcher reserves that use only if it is still available.
/// Reservation order can differ from capture order. Only the winner
/// runs the reply. Keep side effects in the reply.
pub struct Rule {
    pub matches: Box<dyn Fn(&Call) -> bool + Send + Sync>,
    pub reply: Box<dyn Fn(&Call) -> Script + Send + Sync>,
    pub times: usize,
}
impl Rule {
    pub fn new(
        times: usize,
        matches: impl Fn(&Call) -> bool + Send + Sync + 'static,
        reply: impl Fn(&Call) -> Response + Send + Sync + 'static,
    ) -> Self {
        Self::scripted(times, matches, move |call| Reply::new(reply(call)))
    }

    /// Match a request and choose a reply with optional transport faults.
    pub fn scripted<R: Into<Script>>(
        times: usize,
        matches: impl Fn(&Call) -> bool + Send + Sync + 'static,
        reply: impl Fn(&Call) -> R + Send + Sync + 'static,
    ) -> Self {
        Self {
            times,
            matches: Box::new(matches),
            reply: Box::new(move |call| reply(call).into()),
        }
    }
}
/// The reply callback may send a response or close without one.
#[must_use]
pub enum Script {
    Send(Reply),
    Handoff {
        head: Response<crate::Handoff>,
        delay: Duration,
        reset: bool,
    },
    Disconnect {
        delay: Duration,
        reset: bool,
    },
}
impl From<Reply> for Script {
    fn from(reply: Reply) -> Self {
        Self::Send(reply)
    }
}
impl Script {
    pub fn head_delay(self, delay: Duration) -> Self {
        match self {
            Self::Send(reply) => Self::Send(reply.head_delay(delay)),
            Self::Handoff { head, reset, .. } => Self::Handoff { head, reset, delay },
            Self::Disconnect { reset, .. } => Self::Disconnect { delay, reset },
        }
    }
    pub fn reset(self) -> Self {
        match self {
            Self::Send(reply) => Self::Send(reply.reset()),
            Self::Handoff { head, delay, .. } => Self::Handoff {
                head,
                delay,
                reset: true,
            },
            Self::Disconnect { delay, .. } => Self::Disconnect { delay, reset: true },
        }
    }
}

/// A final reply and the timing or transport behavior to apply to it.
#[must_use]
pub struct Reply {
    answer: Answer,
    head_delay: Duration,
    chunk_delay: Duration,
    cut_off: Option<usize>,
    reset: bool,
}
enum Answer {
    Whole(Response),
    Stream(crate::Head, Option<u64>, Vec<Vec<u8>>),
}

impl Reply {
    /// A complete response. A switch requires [Self::hand_off].
    ///
    /// ```compile_fail
    /// use straumr_server::{Response, stub::Reply};
    /// Reply::new(Response::switching_protocols("demo"));
    /// ```
    pub fn new(response: Response) -> Self {
        Self::answer(Answer::Whole(response))
    }
    fn answer(answer: Answer) -> Self {
        Self {
            answer,
            head_delay: Duration::ZERO,
            chunk_delay: Duration::ZERO,
            cut_off: None,
            reset: false,
        }
    }

    /// Close without sending a final response.
    pub fn disconnect() -> Script {
        Script::Disconnect {
            delay: Duration::ZERO,
            reset: false,
        }
    }

    /// Wait before writing the response head or disconnecting.
    pub fn head_delay(mut self, delay: Duration) -> Self {
        self.head_delay = delay;
        self
    }

    /// Wait before writing each nonempty body chunk, including the first.
    /// A buffered response counts as one chunk.
    pub fn chunk_delay(mut self, delay: Duration) -> Self {
        self.chunk_delay = delay;
        self
    }

    /// Compute Content-Length from all supplied chunks.
    pub fn complete_stream(
        head: impl Into<crate::Head>,
        chunks: impl IntoIterator<Item = Vec<u8>>,
    ) -> Self {
        let chunks: Vec<_> = chunks.into_iter().collect();
        let length = chunks.iter().map(|chunk| chunk.len() as u64).sum();
        Self::stream(head, Some(length), chunks)
    }

    /// Assert a length, including a deliberately incorrect one. Use
    /// `None` for chunked HTTP/1.1 (close-delimited on HTTP/1.0).
    pub fn stream(
        head: impl Into<crate::Head>,
        length: Option<u64>,
        chunks: impl IntoIterator<Item = Vec<u8>>,
    ) -> Self {
        Self::answer(Answer::Stream(
            head.into(),
            length,
            chunks.into_iter().collect(),
        ))
    }

    /// Close after this many payload bytes, preserving the original framing
    /// headers and omitting the terminating chunk if the limit is reached.
    /// A fixed-length reply is detectably short when the limit is smaller
    /// than the declared length.
    pub fn cut_off(mut self, bytes: usize) -> Self {
        self.cut_off = Some(bytes);
        self
    }

    /// End with a reset (`SO_LINGER` zero, then close) where the reply ends:
    /// at once with [disconnect](Self::disconnect), after the
    /// [cut-off](Self::cut_off), or after the complete reply. The client sees
    /// `ECONNRESET`, also in a read that waits for more; what it has not read
    /// yet may be lost.
    pub fn reset(mut self) -> Self {
        self.reset = true;
        self
    }

    /// Send a scripted 101, or a 2xx to CONNECT, and close where the other
    /// protocol would begin.
    ///
    /// A handoff has no payload on which to set a cutoff or chunk delay.
    /// ```compile_fail
    /// use straumr_server::{Response,stub::Reply};
    /// Reply::hand_off(Response::tunnel()).cut_off(1);
    /// ```
    pub fn hand_off(head: Response<crate::Handoff>) -> Script {
        Script::Handoff {
            head,
            delay: Duration::ZERO,
            reset: false,
        }
    }
}
impl Script {
    fn reply(
        self,
        driver: &Driver,
        stream: &mut &Endpoint,
        conn: &mut ServerConn,
        report: impl FnOnce(Failed),
    ) -> Result<ControlFlow<()>, Failed> {
        let deadline = driver.io.write_deadline();
        let pause = |delay| driver.io.pause(delay, deadline).map_err(Failed::from);
        let (response, chunks, offered, chunk_delay, cut_off) = match self {
            Self::Disconnect { delay, .. } => {
                pause(delay)?;
                return Ok(ControlFlow::Break(()));
            }
            Self::Handoff { head, delay, .. } => {
                pause(delay)?;
                (head.into_wire(), Vec::new(), true, Duration::ZERO, None)
            }
            Self::Send(reply) => {
                pause(reply.head_delay)?;
                let (response, chunks) = match reply.answer {
                    Answer::Whole(response) => (response.into_wire(), Vec::new()),
                    Answer::Stream(head, length, chunks) => {
                        let response = match length {
                            Some(n) => head.content_length(n),
                            None => head.chunked(),
                        };
                        (response, chunks)
                    }
                };
                (response, chunks, false, reply.chunk_delay, reply.cut_off)
            }
        };
        let takeover = crate::exchange::Takeover {
            offered,
            unread: false,
        };
        let date = driver.io.date();
        let mut out = Vec::new();
        let (plan, response) =
            crate::exchange::head_out(conn, response, takeover, date.as_ref(), &mut out, report)?;
        let output = |stream: &mut &Endpoint, data: &[u8]| {
            let sent = driver.io.output(
                stream,
                &mut crate::blocking::WriteLimit::Until(deadline),
                &[data],
            );
            sent.map_err(Failed::from)
        };
        let engine = |error| Failed::application(io::Error::other(error));
        output(stream, &out)?;
        if cut_off == Some(0) {
            return Ok(ControlFlow::Break(()));
        }
        // The plan alone says whether a body follows (none for HEAD).
        let chunks = match plan {
            BodyPlan::Raw(n) => vec![crate::exchange::raw_body(response.body_bytes(), n)?],
            BodyPlan::Stream(_) => chunks.iter().map(Vec::as_slice).collect(),
            BodyPlan::None => return Ok(ControlFlow::Continue(())),
        };
        let mut remaining = cut_off;
        for chunk in chunks {
            let data = &chunk[..chunk.len().min(remaining.unwrap_or(usize::MAX))];
            if !data.is_empty() {
                pause(chunk_delay)?;
                if let BodyPlan::Stream(token) = plan {
                    out.clear();
                    conn.send_body(token, data, &mut out).map_err(engine)?;
                    output(stream, &out)?;
                } else {
                    output(stream, data)?;
                }
            }
            if let Some(left) = &mut remaining {
                *left -= data.len();
                if *left == 0 {
                    return Ok(ControlFlow::Break(()));
                }
            }
        }
        if let BodyPlan::Stream(token) = plan {
            out.clear();
            conn.end_body(token, &mut out).map_err(engine)?;
            output(stream, &out)?;
        }
        Ok(ControlFlow::Continue(()))
    }
}

struct PendingReply {
    script: Script,
    delivery: Option<Delivery>,
}
impl From<Response> for PendingReply {
    fn from(response: Response) -> Self {
        Self {
            script: Script::Send(Reply::new(response)),
            delivery: None,
        }
    }
}

/// A failure seen by the driver, without any request bytes.
#[derive(Debug, Clone, Copy)]
pub struct DeliveryFailure {
    pub phase: crate::Phase,
    pub cause: crate::FailureCause,
    pub kind: io::ErrorKind,
}

impl DeliveryFailure {
    fn of(current: crate::Phase, failed: &Failed) -> Self {
        Self {
            phase: failed.phase.unwrap_or(current),
            cause: failed.cause,
            kind: failed.error.kind(),
        }
    }

    fn report(
        connection: crate::model::ServerConnection,
        current: crate::Phase,
        failed: &Failed,
    ) -> Self {
        let failure = Self::of(current, failed);
        straumr_diagnostics::report!(crate::telemetry::Event::ServerStubFailed {
            connection,
            phase: failure.phase,
            cause: failure.cause,
            kind: failure.kind,
        });
        failure
    }
}

/// Local send outcomes for completed calls. A successful write does not
/// establish that the peer read the bytes.
#[derive(Debug, Default, Clone, Copy)]
pub struct Deliveries {
    pub pending: usize,
    pub sent: usize,
    pub scripted_close: usize,
    pub failed: usize,
    pub first_failure: Option<DeliveryFailure>,
    pub abandoned: usize,
}

struct Delivery {
    counts: Arc<LedgerLock<Ledger>>,
    settled: bool,
}
impl Drop for Delivery {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        let mut counts = self.counts.lock();
        counts.deliveries.pending -= 1;
        counts.deliveries.abandoned += 1;
    }
}

fn finish_reset(
    reply: Result<ControlFlow<()>, Failed>,
    reset: io::Result<()>,
    report: impl FnOnce(&Failed),
) -> Result<ControlFlow<()>, Failed> {
    match (reply, reset.map_err(Failed::wire)) {
        (Ok(_), reset) => reset.map(|()| ControlFlow::Break(())),
        (Err(primary), reset) => {
            if let Err(secondary) = reset {
                report(&secondary);
            }
            Err(primary)
        }
    }
}

#[test]
fn reset_failure_preserves_reply_failure() {
    for sent in [false, true] {
        for reset in [false, true] {
            let reply = sent
                .then_some(ControlFlow::Continue(()))
                .ok_or_else(|| Failed::wire(io::Error::other("reply")));
            let mut secondary = None;
            let result = finish_reset(
                reply,
                reset.then_some(()).ok_or_else(|| io::Error::other("reset")),
                |failure| {
                    let crate::time::Halt::Lost(e) = &failure.error else {
                        panic!("expected the reset error")
                    };
                    secondary = Some(e.to_string());
                },
            );
            assert_eq!(secondary.as_deref(), (!sent && !reset).then_some("reset"));
            if sent && reset {
                assert_eq!(result.unwrap(), ControlFlow::Break(()));
            } else {
                assert_eq!(
                    result.unwrap_err().into_error().to_string(),
                    if sent { "reset" } else { "reply" }
                );
            }
        }
    }
}

impl Final<&Endpoint> for PendingReply {
    fn send(
        mut self,
        driver: &Driver,
        stream: &mut &Endpoint,
        conn: &mut ServerConn,
    ) -> Result<ControlFlow<()>, Failed> {
        let delivery = self.delivery.take();
        let mut failure = None;
        let reset = match &self.script {
            Script::Disconnect { reset, .. } | Script::Handoff { reset, .. } => *reset,
            Script::Send(reply) => reply.reset,
        };
        let result = self.script.reply(driver, stream, conn, |failed| {
            failure = Some(DeliveryFailure::report(
                driver.io.connection(),
                crate::Phase::Response,
                &failed,
            ));
        });
        let result = if reset {
            // A normal half-close would turn the intended reset into a FIN.
            finish_reset(result, stream.reset_on_close(), |secondary| {
                DeliveryFailure::report(driver.io.connection(), crate::Phase::Response, secondary);
            })
        } else {
            result
        };
        if let Some(mut delivery) = delivery {
            let mut counts = delivery.counts.lock();
            let outcomes = &mut counts.deliveries;
            outcomes.pending -= 1;
            if let Err(error) = &result {
                failure.get_or_insert_with(|| DeliveryFailure::of(crate::Phase::Response, error));
            }
            if let Some(failure) = failure {
                outcomes.failed += 1;
                outcomes.first_failure.get_or_insert(failure);
            } else if matches!(result, Ok(ControlFlow::Break(()))) {
                outcomes.scripted_close += 1;
            } else {
                outcomes.sent += 1;
            }
            drop(counts);
            delivery.settled = true;
        }
        result
    }
}

struct Ledger {
    deliveries: Deliveries,
    remaining: Vec<usize>,
    // Increment before invoking any fixture code and remove only on success.
    // This also covers callbacks that unwind on the connection thread.
    incomplete: usize,
    running: usize,
    incomplete_cause: Option<IncompleteCause>,
    unmatched: usize,
    first_unmatched: Option<Unmatched>,
}

#[derive(Debug, Clone, Copy)]
pub struct Unmatched {
    pub sequence: CallId,
    pub retained: bool,
    /// The registered method, or None for a redacted extension token.
    pub method: Option<&'static crate::Method>,
}

/// Bounded verification summary. See [Stub::remaining] for every rule.
#[derive(Debug)]
pub struct Verification {
    pub deliveries: Deliveries,
    /// Includes calls still running.
    pub incomplete: usize,
    pub running: usize,
    pub incomplete_cause: Option<IncompleteCause>,
    pub unmatched: usize,
    pub first_unmatched: Option<Unmatched>,
    pub outstanding_rules: usize,
    /// The first eight outstanding rules as (one-based index, count).
    pub sample: Vec<(RuleId, usize)>,
}

impl Verification {
    /// All rules matched and callbacks completed, regardless of delivery failures.
    pub fn is_satisfied(&self) -> bool {
        self.incomplete == 0 && self.unmatched == 0 && self.outstanding_rules == 0
    }
}

impl Ledger {
    fn snapshot(&self) -> Verification {
        let pending = self
            .remaining
            .iter()
            .copied()
            .enumerate()
            .filter(|&(_, left)| left != 0);
        Verification {
            deliveries: self.deliveries,
            incomplete: self.incomplete,
            running: self.running,
            incomplete_cause: self.incomplete_cause,
            unmatched: self.unmatched,
            first_unmatched: self.first_unmatched,
            outstanding_rules: pending.clone().count(),
            sample: pending
                .take(8)
                .map(|(i, left)| (RuleId(i + 1), left))
                .collect(),
        }
    }
}

pub use crate::tuning::DEFAULT_RETAINED_CALLS;

struct CallLog {
    limit: usize,
    calls: CallsLock<Captured>,
}
#[derive(Default)]
struct Captured {
    total: u64,
    retained: Vec<Arc<Call>>,
}

pub struct Stub {
    pub addr: SocketAddr,
    stop: ShutdownHandle,
    drain: straumr_base::time::Timeout,
    worker: Option<straumr_host::ThreadHandle<io::Result<()>>>,
    calls: Arc<CallLog>,
    counts: Arc<LedgerLock<Ledger>>,
}
impl Stub {
    pub fn start(rules: Vec<Rule>) -> io::Result<Self> {
        Self::start_with_config(rules, Config::default())
    }

    /// Use the blocking server's admission, clocks, deadlines and request policy.
    /// Scripted delays go by those clocks and count against the final write and connection
    /// budgets. To drop the stub cuts them short, and gives what is under way its drain time
    /// by the system's clock, whatever that of the server says.
    /// Disconnect, reset and cut-off faults bypass the normal lingering close.
    pub fn start_with_config(rules: Vec<Rule>, config: Config) -> io::Result<Self> {
        Self::start_with_retention(rules, config, DEFAULT_RETAINED_CALLS)
    }

    /// Retain up to `limit` complete calls in capture order before matching.
    /// Rule matching and verification continue after the retention limit.
    pub fn start_with_retention(
        rules: Vec<Rule>,
        config: Config,
        limit: usize,
    ) -> io::Result<Self> {
        config.validate()?;
        let server = Server::bind(&loopback_addresses()[..], config)?;
        Self::start_on(server, rules, limit, Listen::ready)
    }

    /// Use a listener already bound to an IPv4 or IPv6 loopback address.
    pub fn from_listener(
        listener: std::net::TcpListener,
        rules: Vec<Rule>,
        config: Config,
        limit: usize,
    ) -> io::Result<Self> {
        config.validate()?;
        if !listener.local_addr()?.ip().is_loopback() {
            return Err(crate::InvalidSetting::NotLoopback.into());
        }
        Self::start_on(
            Server::from_listener(listener, config)?,
            rules,
            limit,
            Listen::ready,
        )
    }

    fn start_on(
        server: Server,
        rules: Vec<Rule>,
        limit: usize,
        prepare: fn(Listen) -> io::Result<Ready>,
    ) -> io::Result<Self> {
        let addr = server.local_addr()?;
        let stop = server.shutdown_handle();
        let (listener, config) = server.into_listener();
        // Failure to open the wake descriptor belongs to start, before there is a worker.
        let listener = prepare(listener)?;
        let drain = config.admission.drain_timeout;
        let calls = Arc::new(CallLog {
            limit,
            calls: CallsLock::new(Captured::default()),
        });
        let log = std::sync::Arc::<_>::clone(&calls);
        let counts = Arc::new(LedgerLock::new(Ledger {
            deliveries: Deliveries::default(),
            remaining: rules.iter().map(|r| r.times).collect(),
            incomplete: 0,
            running: 0,
            incomplete_cause: None,
            unmatched: 0,
            first_unmatched: None,
        }));
        let tracker = std::sync::Arc::<_>::clone(&counts);
        let worker =
            straumr_host::NamedThread::new(straumr_host::ThreadRole::Stub).spawn(move || {
                listener
                    .serve(move |unopened, origin| {
                        // Nobody gives a stub an acceptor, so there is nothing to open.
                        let slot = Arc::clone(unopened.slot());
                        let driver = Driver::attached(config.clone(), origin.start, &slot);
                        let connection = driver.io.connection();
                        let result = driver.drive(&mut slot.socket(), &|head, _| {
                            let head = head.to_owned();
                            let mut pending = Incomplete::start(&tracker);
                            let rules = &rules;
                            let log = &log;
                            Decision::ReadBody(move |body, _: &Context<'_>| {
                                Ok(pending.complete(connection, head, body, rules, log))
                            })
                        });
                        if let Err(failed) = result {
                            DeliveryFailure::report(connection, driver.io.current(), &failed);
                        }
                        || {}
                    })
                    .map(drop)
            })?;
        Ok(Self {
            addr,
            stop,
            drain,
            worker: Some(worker),
            calls,
            counts,
        })
    }
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    /// Snapshot the first complete requests, up to the configured retention limit.
    /// Holding the snapshot leaves the stub free to record further calls.
    pub fn calls(&self) -> Vec<Arc<Call>> {
        self.calls.calls.lock().retained.clone()
    }
    pub fn verification(&self) -> Verification {
        self.counts.lock().snapshot()
    }
    /// Remaining uses in declaration order, including exhausted rules.
    pub fn remaining(&self) -> Vec<usize> {
        self.counts.lock().remaining.clone()
    }
    /// Whether rule matching and reply callbacks succeeded. Inspect
    /// [Verification::deliveries] separately for the resulting writes.
    pub fn verified(&self) -> bool {
        self.verification().is_satisfied()
    }
}

fn loopback_addresses() -> [SocketAddr; 2] {
    [
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 0)),
    ]
}

#[test]
fn listener_setup_failure_reaches_the_stub_caller() {
    let server = Server::bind(&loopback_addresses()[..], Config::default()).unwrap();
    let fail = |listener: Listen| {
        listener.ready_with(|| {
            Err(crate::blocking::WakeError::wrap(
                crate::blocking::WakeOperation::EventFd,
                io::ErrorKind::OutOfMemory.into(),
            ))
        })
    };
    let error = Stub::start_on(server, Vec::new(), 0, fail).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
    let payload = error.get_ref().unwrap();
    assert_eq!(
        payload
            .downcast_ref::<crate::blocking::WakeError>()
            .unwrap()
            .operation(),
        crate::blocking::WakeOperation::EventFd
    );
    assert_eq!(
        payload
            .source()
            .unwrap()
            .downcast_ref::<io::Error>()
            .unwrap()
            .kind(),
        io::ErrorKind::OutOfMemory
    );
}

/// What prevented a call from reaching its reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IncompleteCause {
    Skipped,
    Panicked,
    Body(io::ErrorKind),
}

/// The final listener result and matching and delivery counts.
#[derive(Debug)]
pub struct Finished {
    pub listener: io::Result<()>,
    pub verification: Verification,
}

impl Finished {
    fn check(self) {
        if thread::panicking() {
            return;
        }
        if let Err(error) = self.listener {
            panic!("HTTP stub listener failed {error}");
        }
        let summary = self.verification;
        if !summary.is_satisfied() {
            panic!("HTTP stub verification failed {summary:?}");
        }
    }
}

struct Shutdown {
    stop: ShutdownHandle,
    drain: straumr_base::time::Timeout,
    worker: straumr_host::ThreadHandle<io::Result<()>>,
    counts: Arc<LedgerLock<Ledger>>,
}
impl Shutdown {
    fn run(self, phase: impl Fn(StubPhase)) -> Finished {
        self.stop.shutdown();
        if self.stop.wait_really(self.drain) != 0 {
            self.stop.abort();
        }
        phase(StubPhase::Join);
        let listener = self.worker.join().unwrap_or_else(|panic| {
            discard(panic);
            Err(io::Error::other("stub listener panicked"))
        });
        phase(StubPhase::Callbacks);
        self.stop.wait_really(straumr_base::time::Timeout::Off);
        let verification = self.counts.lock().snapshot();
        Finished {
            listener,
            verification,
        }
    }
}

enum Progress {
    Waiting(StubPhase),
    Done(Box<Finished>),
}

/// Owns the outstanding shutdown. Dropping this waits and checks the
/// fixture. Release any blocked callbacks before dropping or waiting.
#[must_use]
pub struct Unfinished {
    pub active: u32,
    pub phase: StubPhase,
    /// If there was no thread for the join, the owner retains the work.
    pub start_error: Option<io::Error>,
    local: Option<Shutdown>,
    progress: Option<Receiver<Progress>>,
    stats: crate::ServerStats,
    since: std::time::Instant,
    warned: bool,
}

impl Stub {
    /// Ask for shutdown and wait up to `timeout` by host time, including
    /// the listener join. Returns the final result without asserting it,
    /// or ownership of the rest. No callback is killed on timeout.
    pub fn finish(
        mut self,
        timeout: straumr_base::time::Timeout,
    ) -> Result<Finished, Box<Unfinished>> {
        let mut owner = self.begin();
        match owner.poll_for(timeout) {
            Some(done) => Ok(done),
            None => Err(Box::new(owner)),
        }
    }

    fn begin(&mut self) -> Unfinished {
        // real-time: fixture shutdown must progress even with a frozen clock.
        let since = std::time::Instant::now();
        let job = Shutdown {
            stop: self.stop.clone(),
            drain: self.drain,
            worker: self.worker.take().unwrap(),
            counts: Arc::clone(&self.counts),
        };
        let stats = self.stop.stats();
        let mut owner = Unfinished {
            active: stats.connections().open,
            stats,
            phase: StubPhase::Drain,
            start_error: None,
            local: None,
            progress: None,
            since,
            warned: false,
        };
        // Transfer ownership only once the join thread exists. Two phase
        // changes and the final result fit even if nobody waits yet.
        let (give, take) = mpsc::sync_channel::<Shutdown>(1);
        let (send, receive) = mpsc::sync_channel(3);
        match straumr_host::NamedThread::new(straumr_host::ThreadRole::Verify).spawn(move || {
            if let Ok(job) = take.recv() {
                let done = job.run(|phase| {
                    drop(send.send(Progress::Waiting(phase)));
                });
                drop(send.send(Progress::Done(Box::new(done))));
            }
        }) {
            Ok(_) => {
                give.send(job).unwrap();
                owner.progress = Some(receive);
            }
            Err(error) => {
                owner.start_error = Some(error);
                owner.local = Some(job);
            }
        }
        owner
    }
}

impl Unfinished {
    fn warn(&mut self) {
        self.warned = true;
        self.active = self.stats.connections().open;
        straumr_diagnostics::report!(crate::telemetry::Event::ServerStubWaiting {
            server: self.stats.server(),
            phase: self.phase,
            active: self.active,
        });
    }

    fn poll_for(&mut self, timeout: straumr_base::time::Timeout) -> Option<Finished> {
        loop {
            // real-time: one host deadline covers every phase of shutdown.
            let elapsed = self.since.elapsed();
            let warning = crate::tuning::STUB_SILENCE;
            if !self.warned && elapsed >= warning {
                self.warn();
            }
            let end = if self.warned {
                timeout
            } else {
                timeout.min(straumr_base::time::Timeout::After(warning))
            };
            match self
                .progress
                .as_ref()?
                // real-time: The shutdown watchdog runs even when the server clock stops.
                .recv_timeout(end.budget().spend(elapsed).capped(straumr_base::time::MAX_WAIT))
            {
                Ok(Progress::Waiting(phase)) => self.phase = phase,
                Ok(Progress::Done(done)) => {
                    self.progress = None;
                    return Some(*done);
                }
                Err(RecvTimeoutError::Timeout)
                    // real-time: a bounded receive may end before the host watchdog.
                    if end < timeout || !timeout.budget().spend(self.since.elapsed()).is_zero() =>
                {
                    continue;
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.active = self.stats.connections().open;
                    return None;
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.progress = None;
                    panic!("stub shutdown thread ended without a result");
                }
            }
        }
    }

    /// Wait for the remaining callbacks and collect the result without asserting.
    pub fn wait(mut self) -> Finished {
        self.complete()
    }

    fn complete(&mut self) -> Finished {
        if let Some(job) = self.local.take() {
            // No timer thread could be started. Report before blocking.
            self.warn();
            return job.run(|_| {});
        }
        self.poll_for(straumr_base::time::Timeout::Off).unwrap()
    }
}
impl Drop for Unfinished {
    fn drop(&mut self) {
        if self.local.is_some() || self.progress.is_some() {
            self.complete().check();
        }
    }
}
impl Drop for Stub {
    fn drop(&mut self) {
        if self.worker.is_some() {
            drop(self.begin());
        }
    }
}

struct Incomplete<'a> {
    counts: &'a Arc<LedgerLock<Ledger>>,
    active: bool,
    cause: IncompleteCause,
}

impl Drop for Incomplete<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut counts = self.counts.lock();
            counts.running -= 1;
            counts
                .incomplete_cause
                .get_or_insert(if thread::panicking() {
                    IncompleteCause::Panicked
                } else {
                    self.cause
                });
        }
    }
}

impl<'a> Incomplete<'a> {
    fn start(counts: &'a Arc<LedgerLock<Ledger>>) -> Self {
        {
            let mut state = counts.lock();
            state.incomplete += 1;
            state.running += 1;
        }
        Self {
            counts,
            active: true,
            cause: IncompleteCause::Skipped,
        }
    }

    fn complete(
        &mut self,
        connection: crate::model::ServerConnection,
        head: OwnedRequestHead,
        body: Result<Vec<u8>, BodyError>,
        rules: &[Rule],
        log: &CallLog,
    ) -> PendingReply {
        let counts = self.counts;
        let body = match body {
            Ok(body) => body,
            Err(error) => {
                self.cause = IncompleteCause::Body(error.io_kind());
                return Response::new(error.status()).into();
            }
        };
        let (call, retained) = {
            let mut calls = log.calls.lock();
            calls.total += 1;
            let call = Arc::new(Call {
                head,
                body,
                sequence: CallId(calls.total),
                selection: Arc::default(),
            });
            let retained = calls.retained.len() < log.limit;
            if retained {
                calls.retained.push(Arc::clone(&call));
            }
            (call, retained)
        };
        let chosen = rules.iter().enumerate().find(|(i, rule)| {
            if counts.lock().remaining[*i] == 0 || !(rule.matches)(&call) {
                return false;
            }
            let mut counts = counts.lock();
            let left = &mut counts.remaining[*i];
            if *left == 0 {
                return false;
            }
            *left -= 1;
            true
        });
        call.selection.get_or_init(|| {
            chosen.map_or(Selection::Unmatched, |(i, _)| {
                Selection::Rule(RuleId(i + 1))
            })
        });
        let script = chosen.map_or_else(
            || Script::Send(Reply::new(Response::new(crate::FinalStatus::NOT_FOUND))),
            |(_, rule)| (rule.reply)(&call),
        );
        {
            let mut counts = counts.lock();
            counts.running -= 1;
            counts.incomplete -= 1;
            counts.deliveries.pending += 1;
            self.active = false;
            if chosen.is_none() {
                counts.unmatched += 1;
                counts.first_unmatched.get_or_insert_with(|| Unmatched {
                    sequence: call.sequence,
                    retained,
                    method: crate::methods::REGISTERED
                        .iter()
                        .find(|m| **m == call.head.view().method()),
                });
            }
        }
        if chosen.is_none() {
            straumr_diagnostics::report!(crate::telemetry::Event::ServerStubUnmatched {
                connection
            });
        }
        PendingReply {
            script,
            delivery: Some(Delivery {
                counts: Arc::clone(self.counts),
                settled: false,
            }),
        }
    }
}

/// One-based rule number within a stub.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct RuleId(usize);
impl RuleId {
    pub fn get(self) -> usize {
        self.0
    }
}

/// One-based call number within a stub.
#[derive(Debug, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub struct CallId(u64);
impl CallId {
    pub fn get(self) -> u64 {
        self.0
    }
}
