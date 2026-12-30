//! HTTP/2. One [`Conn`] owns the engine and, through a [`Link`], the socket. It
//! alone reads, writes, keeps the time and decides what is sent next. The work on
//! each request runs beside it, see [`job`], and the two talk through a
//! [`mail`].
mod job;
mod mail;

/// How much of a completed upload may outlive its stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Retention {
    ConnectionLost,
    FirstReset,
    Remaining(usize),
}
impl Retention {
    fn reset(kept: usize) -> Self {
        if kept == 0 {
            Self::FirstReset
        } else {
            Self::Remaining(KEPT_UPLOADS.saturating_sub(kept))
        }
    }

    fn holds(self, capacity: usize) -> bool {
        match self {
            Self::ConnectionLost | Self::FirstReset => true,
            Self::Remaining(bytes) => capacity <= bytes,
        }
    }
}

#[cfg(test)]
mod tests;

use super::{
    App, Body, Config, ContextInfo, OnDisconnect, Refusal, Request, Threads, Whose,
    drive::{Cut, Wire},
};
#[cfg(test)]
use crate::BodyFraming;
use crate::time::{Budget, Halt, Transfer};
use crate::tuning::web::{ENGINE_OUTPUT, KEPT_UPLOADS, OUTPUT, ROUNDS};
use crate::{
    BodyError, Cancelled, Http2Error, HttpRule, InvalidLimit, Phase,
    exchange::{BLOCK, HeadFailure},
    failure::{Failed, departed},
    goodbye::Goodbye,
    pace::Pace,
    time::Deadline,
};
use job::Job;
use mail::{Bell, Caller, End, Incoming, Mail, Part};
use std::{
    cell::Cell,
    collections::BTreeMap,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
};
use straumr_base::panics::discard;
use straumr_http_core::{
    HeaderField, OwnedRequestHead, Scheme,
    h2::{
        ErrorCode,
        conn::{
            BlockId, Event, OutputEnd, OversizedHead, PriorityParams, Probe, Receiving, ReplyTo,
            RequestForm, ResetCause, ResponseHead, ResponsePlan, SendError, SendProgress,
            ServerConn, Urgency,
        },
        frame::StreamId,
    },
};
use straumr_time::Timeout;

/// How the server speaks HTTP/2: to the clients of a TLS listener that ask for
/// it, on TLS 1.3 alone, and with [`prior_knowledge`](Self::prior_knowledge) to
/// others. The same application serves both versions. What is different:
///
/// - A request says its scheme, which need not be that of this connection:
///   see [`Request::http2_scheme`].
/// - A connection carries many requests at a time, as many as
///   [`max_concurrent_streams`](Self::try_max_concurrent_streams). Work that goes on although its client has
///   cancelled it counts too: that of a request which
///   [`on_disconnect`](Config::on_disconnect) lets go on, and synchronous code,
///   which cannot be interrupted. A task of your own counts from when it calls
///   such code, so there can be more for a while. On Tokio listeners each request
///   has a task of its own. Synchronous handlers and body sources get a thread of their own on every
///   server, under [`App::max_workers`]: the connection has at most one.
/// - A handler can go on reading the request body after it has answered, for as
///   long as the reply is being sent. The connection's window is shared by all its
///   requests, so whoever keeps a body without reading it holds up the others.
///   Drop it instead. One that waits for its place in a
///   [`sync_route`](App::sync_route) does not.
/// - There are no upgrades. A 101, and a 2xx to `CONNECT`, gives a 500 with
///   [`HandoffRefused`](crate::HandoffRefused).
/// - [`Response::close`](crate::Response::close) and an error that would end an
///   HTTP/1.1 connection end the one request.
///
/// The head of a request is presented as one of HTTP/1.1, whose version it has as
/// well, with the authority as its `host`.
#[derive(Clone, Copy, Debug)]
pub struct Http2 {
    engine: crate::h2::conn::Config,
    adaptive_window: bool,
    /// Also speak HTTP/2 with a client that begins with that, without having
    /// asked. This is for connections whose encryption the server knows nothing
    /// of: cleartext, or a stream from the hook of a `tcp_with`.
    /// On those of its own TLS listeners the handshake decides.
    ///
    /// Off by default. To turn it on is to vouch for whoever is at the other end,
    /// a proxy for one: HTTP/2 asks more of a TLS connection than HTTP/1.1 does,
    /// and nobody checks that here.
    pub prior_knowledge: bool,
}

/// What the engine starts from: the server releases upload bytes itself, does not
/// offer extended CONNECT and reserves room for a frame whenever it takes more output.
const ENGINE: crate::h2::conn::Config = {
    let config = crate::h2::conn::Config::new()
        .auto_release(false)
        .connect_protocol(false);
    match config.try_max_output(ENGINE_OUTPUT) {
        Ok(config) => config,
        Err(_) => panic!("a usable output limit"),
    }
};

impl Default for Http2 {
    fn default() -> Self {
        Self {
            engine: ENGINE,
            adaptive_window: false,
            prior_knowledge: false,
        }
    }
}

impl Http2 {
    /// Set [prior knowledge](Self::prior_knowledge) on cleartext connections.
    #[must_use]
    pub const fn with_prior_knowledge(mut self, on: bool) -> Self {
        self.prior_knowledge = on;
        self
    }

    /// The engine settings used with the given [request limits](crate::ExchangeConfig::limits).
    /// The server releases upload bytes itself, does not offer extended
    /// CONNECT and reserves room for a frame whenever it takes more output.
    /// The engine computes dependent defaults after all settings are applied.
    pub const fn limits(&self, message_limits: crate::Limits) -> crate::h2::conn::Config {
        self.engine.message_limits(message_limits)
    }

    /// Let the [`stream_window`](Self::try_stream_window) and
    /// [`connection_window`](Self::try_connection_window) of a connection grow with what
    /// it can carry, up to 16 MiB (default off). They are where it starts then. See
    /// [`Connection::poll_at`](crate::h2::conn::Connection::poll_at) for how, and
    /// for the memory that an upload can take up.
    #[must_use]
    pub const fn adaptive_window(mut self, on: bool) -> Self {
        self.adaptive_window = on;
        self
    }

    /// Set [`max_concurrent_streams`](crate::h2::conn::Config::try_max_concurrent_streams).
    pub const fn try_max_concurrent_streams(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_concurrent_streams(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`stream_window`](crate::h2::conn::Config::try_stream_window).
    pub const fn try_stream_window(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_stream_window(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`connection_window`](crate::h2::conn::Config::try_connection_window).
    pub const fn try_connection_window(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_connection_window(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_frame_size`](crate::h2::conn::Config::try_max_frame_size).
    pub const fn try_max_frame_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_frame_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`header_table_size`](crate::h2::conn::Config::try_header_table_size).
    pub const fn try_header_table_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_header_table_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_header_list_size`](crate::h2::conn::Config::try_max_header_list_size).
    pub const fn try_max_header_list_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_header_list_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_header_block`](crate::h2::conn::Config::try_max_header_block).
    pub const fn try_max_header_block(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_header_block(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`max_continuations`](crate::h2::conn::Config::max_continuations).
    #[must_use]
    pub const fn max_continuations(mut self, n: u32) -> Self {
        self.engine = self.engine.max_continuations(n);
        self
    }

    /// Set [`encoder_table_size`](crate::h2::conn::Config::try_encoder_table_size).
    pub const fn try_encoder_table_size(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_encoder_table_size(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }

    /// Set [`reset_budget`](crate::h2::conn::Config::reset_budget).
    #[must_use]
    pub const fn reset_budget(mut self, burst: u32, per_response: u32) -> Self {
        self.engine = self.engine.reset_budget(burst, per_response);
        self
    }

    /// Set [`control_budget`](crate::h2::conn::Config::control_budget).
    #[must_use]
    pub const fn control_budget(mut self, burst: u32, per_work: u32) -> Self {
        self.engine = self.engine.control_budget(burst, per_work);
        self
    }

    /// Set [`max_unread_answers`](crate::h2::conn::Config::try_max_unread_answers).
    pub const fn try_max_unread_answers(mut self, n: u32) -> Result<Self, InvalidLimit> {
        match self.engine.try_max_unread_answers(n) {
            Ok(engine) => {
                self.engine = engine;
                Ok(self)
            }
            Err(error) => Err(error),
        }
    }
}

/// The place of a connection, which the work on its requests keeps for as long as it goes on,
/// with a socket or without. Each call leaves word for `cx`, if it is not ready.
pub(super) trait Stay {
    /// See [`Runs::alive`].
    fn alive(&self) -> Result<(), Cancelled>;
    fn phase(&mut self, phase: Phase);
    /// There is nothing to do until whatever was not ready is, or until `end`.
    /// Ready at that time, or some time before it. Asked only for a wait that begins then.
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()>;
    /// The server stops. Not asked again after that.
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()>;
}
/// Whether an outer timer still has a failure to report. This decision
/// remains revocable until the socket is released or a failure is reported.
#[derive(Clone, Copy)]
pub(super) enum Disposition {
    Active,
    Excused,
}
impl Disposition {
    fn observed(excused: bool) -> Self {
        if excused { Self::Excused } else { Self::Active }
    }
}

use crate::time::Step;
pub(super) type Operation<T> = Poll<Transfer<Step<T>>>;
/// The connection as something to poll, while it has its socket.
pub(super) trait Link: Stay {
    type Wire: Wire;
    /// What there is without the socket.
    type Left: Stay;
    fn wire(&mut self) -> &mut Self::Wire;
    /// A turn begins. Whatever was not ready is tried again in it, or is not wanted any more.
    fn begin(&mut self) {}
    /// Zero is the end of the peer's input.
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Operation<usize>;
    /// Called again with the same bytes, and maybe more behind them.
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Operation<usize>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Operation<()>;
    /// The connection has to make room. Neither this nor [`evicted`](Self::evicted) is asked
    /// again after either has said so.
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()>;
    /// Whether that has been decided, also if the word of it is still on its way.
    fn evicted(&mut self) -> bool;
    /// Tell why the connection has ended, now that it has: work on its requests
    /// may go on for longer than anybody waits. Given back if that is for the
    /// caller of the driver to tell.
    fn report(&mut self, failed: Failed) -> Result<(), Failed> {
        Err(failed)
    }
    /// From here on it is no failure if somebody else ends the connection, or it is
    /// one again. For a driver whose own timer can do that before the connection
    /// hears of it.
    fn disposition(&mut self, _state: Disposition) {}
    /// Let go of the socket.
    fn release(self) -> Self::Left;
    /// If requests are to run as tasks of their own.
    #[cfg(feature = "tokio")]
    fn shared(&self) -> Option<Shared> {
        None
    }
}

/// What the tasks of requests have from their server.
#[cfg(feature = "tokio")]
#[derive(Clone)]
pub(super) struct Shared {
    pub app: Arc<App>,
    /// The server waits until nobody has this any more.
    pub alive: async_channel::Sender<()>,
}

/// What the driver knows as HTTP/2 begins.
pub(crate) struct Start<'a> {
    pub timed_sources: bool,
    pub app: &'a App,
    pub cfg: Config,
    pub http2: Http2,
    pub info: &'a ContextInfo,
    pub whose: Whose,
    pub threads: &'a Threads,
    /// What has been read already.
    pub input: Vec<u8>,
    /// Since when the client can send its first request.
    pub since: straumr_time::Reading,
}

/// Serve the connection to its end, which includes the goodbye.
///
/// An `async fn` has room for its arguments twice, and `start` and the [`Conn`] are most of what
/// an idle connection holds. This has them once.
pub(super) fn serve<L: Link>(
    mut link: L,
    start: Start<'_>,
) -> impl Future<Output = Result<(), Failed>> {
    let mut conn = Conn::new(start);
    conn.cut = link.wire().cut();
    #[cfg(feature = "tokio")]
    {
        conn.shared = link.shared();
    }
    async move {
        let Over {
            result,
            close,
            excused,
        } = std::future::poll_fn(|cx| conn.poll(&mut link, cx, Conn::turn)).await;
        let failed = result.is_err();
        let mut ended = result.or_else(|failed| link.report(failed));
        if !failed {
            link.disposition(Disposition::observed(excused));
        }
        if let Some(unread) = close {
            let goodbye = Goodbye {
                purpose: if failed || excused {
                    crate::goodbye::Purpose::ExcusedCleanup
                } else {
                    crate::goodbye::Purpose::Cleanup
                },
                ..Goodbye::unread(unread)
            };
            // Its buffer is none that a connection has all along.
            if let Err(failure) = Box::pin(link.wire().close(goodbye)).await {
                ended = link.report(failure.during(Phase::Linger));
            }
        }
        // Whatever still runs has no connection any more, but the place of one.
        let mut left = link.release();
        conn.input = Input::default();
        // With its buffers and tables, for as long as that work may take.
        conn.engine = ServerConn::new(ENGINE);
        left.phase(Phase::Linger);
        std::future::poll_fn(|cx| conn.poll(&mut left, cx, Conn::outlive)).await;
        ended
    }
}

/// Whether the connection takes one more request.
enum Room {
    Yes,
    /// Work goes on for too many others, which has been told.
    Full,
    /// The server stops, or the connection has lost its place.
    Gone,
}

struct Over {
    result: Result<(), Failed>,
    /// Say goodbye, and whether there may be unread input.
    close: Option<bool>,
    /// Nobody is to hear if that goodbye fails.
    excused: bool,
}
/// What a turn has found at the socket.
enum Found {
    /// It has nothing now, or was not asked.
    Nothing,
    /// Something is in `input`, or the read is to be made again.
    Moved,
    End,
    Failed(Halt),
}
enum Turn<T> {
    Again,
    /// Nothing moves until then. Whoever has called decides if that is waited for.
    Wait(Deadline),
    Over(T),
}

enum Running<'a> {
    /// Polled by the connection.
    Here(Pin<Box<dyn Future<Output = ()> + Send + 'a>>),
    #[cfg(feature = "tokio")]
    Task(tokio::task::JoinHandle<()>),
}
impl Drop for Running<'_> {
    fn drop(&mut self) {
        match self {
            // What it holds is the application's, and may panic.
            Self::Here(work) => {
                let work = std::mem::replace(work, Box::pin(async {}));
                discard(work);
            }
            #[cfg(feature = "tokio")]
            Self::Task(task) => task.abort(),
        }
    }
}

/// A request, from its head until neither its stream nor its work is left.
struct Stream<'a> {
    reply_to: ReplyTo,
    mail: Arc<Mail>,
    whose: Whose,
    waker: Waker,
    work: Option<Running<'a>>,
    /// The connection has let go of it, or its client has, before its work was
    /// done.
    cut: bool,
    /// The synchronous work there is for it, which nobody can drop.
    busy: Arc<AtomicUsize>,
    /// The engine still has it.
    open: bool,
    /// All of the request is there.
    complete: bool,
    received: u64,
    /// It wants to be told to send its body.
    expects: bool,
    continue_due: bool,
    urgency: Urgency,
    head: Option<ResponseHead>,
    block: Vec<u8>,
    at: usize,
    end: Option<End>,
    stall: Pace,
    until: Deadline,
    /// Behind it in its [`Queue`], if it is in one.
    next: Option<StreamId>,
}
/// A nonempty queue linked through each stream's next pointer.
#[derive(Clone, Copy)]
struct Queue {
    first: StreamId,
    last: StreamId,
}
impl Stream<'_> {
    fn pending(&self) -> usize {
        self.block.len() - self.at
    }
    /// Get the next part of the reply, if there is nothing left of the last.
    fn refill(&mut self) -> bool {
        if !self.open || self.head.is_some() || self.end.is_some() || self.pending() > 0 {
            return false;
        }
        let Some(Part { head, block, end }) = self.mail.collect() else {
            return false;
        };
        let head = head.map(|(head, timeout)| {
            self.stall = Pace::new(timeout);
            head
        });
        (self.head, self.end, self.at) = (head, end, 0);
        let old = std::mem::replace(&mut self.block, block);
        if old.capacity() > 0 {
            self.mail.recycle(old);
        }
        true
    }
    /// The engine has it no more, and whoever works on it is told.
    fn shut(&mut self) {
        self.close();
        self.mail.over();
        // The upload cannot fail any more, and the work may never come back.
        self.whose.upload_over();
    }
    fn close(&mut self) {
        self.open = false;
        (self.head, self.end, self.at) = (None, None, 0);
        self.block = Vec::new();
        self.stall.renew();
    }
    /// The body goes as well. Whoever still reads it hears why, so this comes
    /// before the work on the request is dropped.
    fn lose(&self, lost: &crate::failure::Loss) {
        self.mail.state.lose(lost);
    }
    /// The client has left it, or all of them, or the connection is over. If the
    /// work goes on, it can still read an upload that has come in whole, unless
    /// more than `room` is left of that.
    fn abandon(&mut self, lost: &crate::failure::Loss, policy: OnDisconnect, room: Retention) {
        self.mail.state.end(lost);
        let phase = self.mail.disconnect();
        let ends = policy.watches(if phase == Phase::Response {
            super::drive::WorkPhase::Source
        } else {
            super::drive::WorkPhase::Handler
        });
        // Also if the work is let go on. It can end before synchronous code does
        // that it has called.
        self.cut |= self.work.is_some();
        if self.complete && !ends && self.work.is_some() {
            self.whose.upload_over();
            self.close();
            self.mail.leave(room, lost);
            return;
        }
        self.lose(lost);
        self.shut();
        if ends {
            self.halt();
        }
    }
    fn halt(&mut self) {
        self.cut |= self.work.take().is_some();
    }
}
impl Drop for Stream<'_> {
    fn drop(&mut self) {
        self.work = None;
        // Now that nobody leaves another waker there.
        self.mail.over();
        self.whose.upload_over();
    }
}

thread_local! {
    /// The block that input is read into. All connections of a thread share it: each has it only
    /// while it takes in what it has read. One that waits with input that its engine has no
    /// room for keeps it, and the next makes another.
    static READ_INTO: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}

/// What was read, until the engine has taken it.
#[derive(Default)]
struct Input {
    /// Empty if there is no input and no read under way.
    block: Vec<u8>,
    /// What is left lies between these two.
    at: usize,
    end: usize,
}
impl From<Vec<u8>> for Input {
    /// As long as it may be: the driver has read this before, by its own measure.
    fn from(block: Vec<u8>) -> Self {
        let end = block.len();
        Self { block, at: 0, end }
    }
}
impl Input {
    fn rest(&self) -> &[u8] {
        &self.block[self.at..self.end]
    }
    fn is_empty(&self) -> bool {
        self.at == self.end
    }
    fn take(&mut self, n: usize) {
        self.at += n;
    }
    /// For one read, once nothing is left of the last. Say [how much](Self::came) that has given,
    /// or [let go](Self::release) of it.
    fn room(&mut self) -> &mut [u8] {
        debug_assert!(self.is_empty());
        if self.block.len() != BLOCK {
            // There is none on a thread that ends.
            self.block = READ_INTO.try_with(Cell::take).unwrap_or_default();
            self.block.resize(BLOCK, 0);
        }
        &mut self.block
    }
    fn came(&mut self, n: usize) {
        self.end = n;
    }
    /// Leave the block to the next connection of the thread, if there is nothing in it.
    fn release(&mut self) {
        if !self.is_empty() {
            return;
        }
        let Self { mut block, end, .. } = std::mem::take(self);
        if block.len() == BLOCK {
            // No stream is to find in it what the client of another one has said.
            block[..end].fill(0);
            let _ending = READ_INTO.try_with(|shared| shared.set(block));
        }
    }
}

struct Conn<'a> {
    timed_sources: bool,
    app: &'a App,
    #[cfg(feature = "tokio")]
    shared: Option<Shared>,
    cfg: Arc<Config>,
    max_streams: usize,
    /// The engine is told the time, by which its windows grow.
    adaptive_window: bool,
    info: &'a ContextInfo,
    whose: Whose,
    threads: &'a Threads,
    engine: ServerConn,
    bell: Arc<Bell>,
    /// Boxed, since a map keeps room for some eleven of what is in it, also when it is empty.
    streams: BTreeMap<StreamId, Box<Stream<'a>>>,
    /// The synchronous work of those that were cut and are gone from there.
    left: Vec<Arc<AtomicUsize>>,
    input: Input,
    /// The client must read through this position before the socket closes.
    /// It covers replies and a final GOAWAY sent without warning.
    owed: OutputEnd,
    flushed: bool,
    /// A write accepted reply bytes that the transport may still hold.
    buffered_reply: bool,
    /// Reply policies survive removal of a stream until its bytes leave the wire.
    output_limits: std::collections::VecDeque<(OutputEnd, Timeout)>,
    tcp_limit: Timeout,
    /// Counts socket writes independently of flow control.
    stall: Pace,
    /// It has no window for the connection, though replies wait. Control frames go out all
    /// the same, answers to its own PINGs among them, so what is written is no progress here.
    starved: Pace,
    /// The last stream served of each urgency.
    turns: [Option<StreamId>; Urgency::COUNT],
    round: usize,
    eof: bool,
    draining: bool,
    /// The server has stopped.
    stopped: bool,
    /// Another peer is to have the place.
    evicted: bool,
    /// Since when nothing is asked of the server.
    idle: Option<straumr_time::Reading>,
    /// Not before the first request: there is a time for that.
    served: bool,
    /// The field block on its way, by the number of those before it, and since
    /// when it is.
    head: Option<(BlockId, straumr_time::Reading)>,
    /// The place was told that a head has begun, since it was last told of a request or that it
    /// is idle.
    resumed: bool,
    /// How long to wait for a client that has nothing under way to say that it has
    /// read everything.
    farewell: Option<Deadline>,
    /// It has to go once its last reply is read: for another peer, or since no
    /// request came in time. The wait for that is the short one.
    dismissed: bool,
    /// Everything has been said once the output is out.
    last: Option<Result<(), Failed>>,
    /// The failure in there has been handed to the driver.
    told: bool,
    /// Why this is dropped, if that is before its end.
    cut: Cut,
}
impl Drop for Conn<'_> {
    fn drop(&mut self) {
        if self.streams.is_empty() {
            return;
        }
        // Before the streams go, which ends their bodies as well. Work that goes on
        // without its stream can have one too.
        if let Some(lost) = self.cut.lost() {
            for stream in self.streams.values() {
                stream.lose(&lost);
            }
        }
    }
}

impl<'a> Conn<'a> {
    fn new(start: Start<'a>) -> Self {
        let Start {
            timed_sources,
            app,
            cfg,
            http2,
            info,
            whose,
            threads,
            input,
            since,
        } = start;
        let limits = http2.limits(cfg.exchange.limits);
        let limits = if http2.adaptive_window {
            limits
        } else {
            limits.window_growth(straumr_http_core::h2::conn::WindowGrowth::FIXED)
        };
        let [stall, starved] = [(); 2].map(|()| Pace::new(cfg.transport.write_timeout));
        Self {
            app,
            #[cfg(feature = "tokio")]
            shared: None,
            cfg: Arc::new(cfg),
            timed_sources,
            max_streams: limits.get_max_concurrent_streams() as usize,
            adaptive_window: http2.adaptive_window,
            info,
            whose,
            threads,
            engine: ServerConn::new(limits),
            bell: Arc::default(),
            streams: BTreeMap::new(),
            left: Vec::new(),
            input: input.into(),
            owed: OutputEnd::default(),
            flushed: true,
            buffered_reply: false,
            output_limits: Default::default(),
            tcp_limit: stall.timeout(),
            stall,
            starved,
            turns: [None; Urgency::COUNT],
            round: 0,
            eof: false,
            draining: false,
            stopped: false,
            evicted: false,
            idle: Some(since),
            served: false,
            head: None,
            resumed: false,
            farewell: None,
            dismissed: false,
            last: None,
            told: false,
            cut: Cut::Dropped,
        }
    }
    fn now(&self) -> straumr_time::Reading {
        self.cfg.transport.clocks.now()
    }
    /// Go on for as long as anything moves, but not for ever. This alone waits, so that
    /// nothing is left behind by a wait that never came.
    fn poll<L: Stay, T>(
        &mut self,
        link: &mut L,
        cx: &mut Context<'_>,
        mut turn: impl FnMut(&mut Self, &mut L, &mut Context<'_>) -> Turn<T>,
    ) -> Poll<T> {
        for _ in 0..ROUNDS {
            match turn(self, link, cx) {
                Turn::Again => {}
                Turn::Wait(end) => {
                    if link.poll_wait(cx, end).is_pending() {
                        return Poll::Pending;
                    }
                }
                Turn::Over(over) => return Poll::Ready(over),
            }
        }
        straumr_time::repoll(cx.waker());
        Poll::Pending
    }

    /// Read, take in what was read, answer it and write. Whatever is judged at the end of a turn
    /// has seen all that was read by then, and the output that came of it was tried.
    fn turn<L: Link>(&mut self, link: &mut L, cx: &mut Context<'_>) -> Turn<Over> {
        link.begin();
        if let Err(over) = link.alive() {
            // The time for all of it is up, whatever the policy.
            Arc::make_mut(&mut self.cfg).on_disconnect = OnDisconnect::EndRequest;
            let phase = self.phase();
            let failed = self.broken(link, over.into(), phase);
            self.clear(over);
            return Turn::Over(failed);
        }
        if !self.evicted && link.poll_evicted(cx).is_ready() {
            self.make_room();
        }
        self.hear_stop(link, cx);
        let found = self.read(link, cx);
        // A read and its timer may become ready together. Check before
        // dispatch, while the previous field block is still identifiable.
        if self.last.is_none() && !self.input.is_empty() {
            let now = self.now();
            if self.head_deadline().passed(now).unwrap_or(true) {
                self.head_timeout(link, cx, now);
                return Turn::Again;
            }
        }
        let mut moved = !matches!(found, Found::Nothing);
        if self.last.is_none() {
            // Nobody takes what is left of it after that.
            moved |= !self.input.is_empty();
            // First, since the end of one request makes room for the next.
            moved |= self.hear(cx);
            if let Err(error) = self.digest(link, cx) {
                self.finish(Err(error));
            }
            // Another read can follow without a call to settle.
            if moved {
                self.track_head(link, self.now());
            }
            moved |= self.fill();
        }
        self.tell(link);
        // The end of the input or of the socket comes behind what was there to say, but ahead of
        // what the write has come to: it was there first.
        let wrote = self.write(link, cx);
        let ended = self.last.is_some();
        match found {
            Found::Nothing | Found::Moved => {}
            // It can end the connection, which the next turn tells.
            Found::End => self.end_of_input(),
            Found::Failed(error) => {
                let failed = match error {
                    Halt::Lost(e) if self.idle.is_none() => departed(e),
                    halt => halt.into(),
                };
                return Turn::Over(self.cut_off(link, failed));
            }
        }
        match wrote {
            Ok(wrote) => moved |= wrote,
            Err(error) => return Turn::Over(self.cut_off(link, Failed::from(error))),
        }
        // Whoever wants the place does not wait for room.
        let out = self.evicted || (self.engine.output().is_empty() && self.flushed);
        if ended && out {
            let excused = self.excused(link);
            let result = self.last.take().unwrap_or(Ok(()));
            // One that has done nothing wrong has had its time to read all
            // there was. What it still sends changes nothing.
            let wrong = self.told || result.is_err();
            let unread = !self.eof && !self.evicted && wrong;
            return Turn::Over(Over {
                result,
                close: Some(unread),
                excused,
            });
        }
        // However much goes on, the time of whoever waits runs out.
        self.round = (self.round + 1) % ROUNDS;
        if moved && self.round != 0 {
            return Turn::Again;
        }
        match self.settle(link, cx) {
            Turn::Wait(_) if moved => Turn::Again,
            Turn::Wait(end) => {
                // The next request may be a long time away, and a client that asks for nothing
                // can still say something, a PING for one. Work that goes on for a cancelled
                // request needs none of this.
                if self.engine.open_streams() == 0 && !self.reply_pending() {
                    self.engine.shrink_idle_above(self.cfg.idle_buffer_bytes);
                }
                Turn::Wait(end)
            }
            turn => turn,
        }
    }

    /// Read once, if there is still anybody to read for. What was read before goes first.
    fn read<L: Link>(&mut self, link: &mut L, cx: &mut Context<'_>) -> Found {
        if self.last.is_some() || self.eof || !self.input.is_empty() {
            return Found::Nothing;
        }
        match link.poll_read(cx, self.input.room()) {
            Poll::Ready(Ok(Step::Done(0))) => {
                self.input.release();
                Found::End
            }
            Poll::Ready(Ok(Step::Done(n))) => {
                self.input.came(n);
                Found::Moved
            }
            Poll::Ready(Ok(Step::Interrupted)) => Found::Moved,
            Poll::Ready(Err(error)) => Found::Failed(error),
            Poll::Pending => {
                self.input.release();
                Found::Nothing
            }
        }
    }
    /// Look if the server stops. From then on no more requests are taken.
    fn hear_stop<L: Link>(&mut self, link: &mut L, cx: &mut Context<'_>) {
        if !self.stopped && link.poll_stop(cx).is_ready() {
            self.stopped = true;
            self.drain();
        }
    }
    /// See what the requests have to say.
    fn hear(&mut self, cx: &Context<'_>) -> bool {
        let rung = self.bell.answer(cx);
        let any = !rung.is_empty();
        for number in rung {
            let Some(stream) = self.streams.get_mut(&number) else {
                continue;
            };
            let look = stream.mail.look();
            if stream.open && look.end_reply {
                self.give_up(number);
                continue;
            }
            stream.until = look.until;
            if stream.open {
                self.engine.release(stream.reply_to.stream(), look.taken);
                self.engine.discard(stream.reply_to.stream(), look.dropped);
                if let Some(on) = look.parks {
                    self.engine.set_parked(stream.reply_to.stream(), on);
                }
                if look.wanted && std::mem::take(&mut stream.expects) {
                    // Use the same output budget and error reporting as final heads.
                    stream.continue_due = true;
                }
            }
            if look.due
                && let Some(Running::Here(work)) = &mut stream.work
            {
                let done = work.as_mut().poll(&mut Context::from_waker(&stream.waker));
                if done.is_ready() {
                    // It may have been called once more than it takes to finish.
                    stream.work = None;
                }
            }
            stream.refill();
            // It may have rung again by now, to say that it is done.
            if look.done {
                stream.work = None;
                if !stream.open {
                    self.remove(number);
                }
            }
        }
        any
    }
    fn remove(&mut self, number: StreamId) {
        if let Some(stream) = self.streams.remove(&number)
            && stream.cut
        {
            self.left.push(Arc::clone(&stream.busy));
        }
    }
    /// How many requests there is work for. What was cut counts while synchronous
    /// code is at it, and is forgotten once nobody can call any for it.
    fn places(&mut self) -> usize {
        self.left.retain(|busy| Arc::strong_count(busy) > 1);
        let left = self.left.iter();
        self.streams.len() + left.filter(|busy| busy.load(Ordering::Acquire) > 0).count()
    }

    /// Hand the engine what was read, and deal with what it makes of that.
    fn digest<L: Link>(&mut self, link: &mut L, cx: &mut Context<'_>) -> Result<(), Failed> {
        let mut input = std::mem::take(&mut self.input);
        let now = self.adaptive_window.then(|| self.now());
        loop {
            // Also with nothing: the engine may have something left to tell.
            let taken = self.engine.feed(input.rest());
            input.take(taken);
            while let Some(event) = match now {
                Some(now) => self.engine.poll_at(now),
                None => self.engine.poll(),
            }
            .map_err(Http2Error::Connection)?
            {
                match event {
                    Event::Request {
                        reply_to,
                        request,
                        priority,
                        end_stream,
                    } => {
                        let on = (&mut *link, &mut *cx);
                        let head = request.map(|request| match request.form {
                            RequestForm::Ordinary { head, scheme }
                            | RequestForm::ExtendedConnect { head, scheme, .. } => {
                                (head, Some(scheme))
                            }
                            RequestForm::Connect { head } => (head, None),
                        });
                        self.request(on, reply_to, head, priority, end_stream);
                    }
                    Event::Data {
                        stream,
                        data,
                        end_stream,
                    } => {
                        let n = data.len();
                        let wanted = match self.streams.get_mut(&stream) {
                            Some(known) => known.take(data, end_stream, &self.cfg),
                            None => false,
                        };
                        if !wanted {
                            self.engine.discard(stream, n);
                        }
                    }
                    Event::Trailers { stream, .. } => {
                        if let Some(known) = self.streams.get_mut(&stream) {
                            known.take(&[], true, &self.cfg);
                        }
                    }
                    Event::Reset { stream, outcome } => self.reset_by_peer(stream, outcome.cause()),
                    Event::Rejected { stream, reason, .. } => {
                        let refused = Http2Error::Request(reason);
                        self.whose
                            .on_stream(stream)
                            .failure(Phase::Head, refused.into());
                    }
                    Event::Priority { stream, priority } => {
                        if let Some(known) = self.streams.get_mut(&stream) {
                            known.urgency = priority.urgency;
                        }
                    }
                    Event::ResetsSpent => {
                        // The client learns from the GOAWAY which requests it can
                        // send again. It was not asked to stop before that, so there
                        // can be more on their way, and a socket that is closed under
                        // them can take the GOAWAY with it.
                        self.draining = true;
                        self.owed = self.engine.output_end();
                        let spent = Http2Error::ResetsSpent;
                        self.whose.failure(Phase::Head, spent.into());
                    }
                    // Room is looked at with every pass, and a client that goes
                    // away has nothing more to ask.
                    Event::GoAway { .. } | Event::Writable { .. } => {}
                    Event::Response { .. } | Event::Informational { .. } => {
                        return Err(Failed::internal(io::Error::other(
                            "server received a response event",
                        )));
                    }
                }
            }
            if self.last.is_some() || taken == 0 {
                break;
            }
        }
        input.release();
        self.input = input;
        Ok(())
    }

    /// Take a request in, or refuse it. That is before the application has seen
    /// it, so the client can try again elsewhere. It comes before everything else
    /// about the request, so that a server that stops is not kept by an answer.
    ///
    /// Each request looks for the stop itself. It can have come since the turn began, and
    /// what the application still gets after that it could not have on HTTP/1.1.
    fn admit<L: Link>(
        &mut self,
        (link, cx): (&mut L, &mut Context<'_>),
        stream: StreamId,
        phase: Phase,
    ) -> Room {
        self.hear_stop(link, cx);
        let room = if self.draining {
            Room::Gone
        } else if self.places() >= self.max_streams {
            self.whose.on_stream(stream).turned_away(Refusal::Streams);
            Room::Full
        } else if self.busy(link, phase) {
            self.farewell = None;
            link.disposition(Disposition::Active);
            self.served = true;
            return Room::Yes;
        } else {
            // The stop may have come since. The goodbye begins with this refusal then: its time
            // runs from this turn, and what is still to be read cannot end the connection
            // without it. The next turn hears if somebody else has the place.
            self.hear_stop(link, cx);
            Room::Gone
        };
        self.engine.reset(stream, ErrorCode::REFUSED_STREAM);
        room
    }

    /// Occupy the slot for a reply.
    fn busy<L: Link>(&mut self, link: &mut L, phase: Phase) -> bool {
        if self.idle.is_some() {
            if !link.wire().head(false) {
                return false;
            }
            self.idle = None;
            self.resumed = false;
            link.wire().phase(phase);
        }
        true
    }

    fn request<L: Link>(
        &mut self,
        on: (&mut L, &mut Context<'_>),
        reply_to: ReplyTo,
        head: Result<(OwnedRequestHead, Option<Scheme>), OversizedHead>,
        priority: PriorityParams,
        complete: bool,
    ) {
        let stream = reply_to.stream();
        // Both a declared excess and a rejected field section are known at
        // the head. Only lack of stream capacity replaces that report.
        let limit = self.cfg.exchange.limits.max_body();
        let decision = match head {
            Ok((head, _)) if head.view().content_length().is_some_and(|n| n > limit.0) => {
                let error = limit.exceeded();
                Err((error, HeadFailure::Parse(error).failed()))
            }
            Ok(request) => Ok(request),
            Err(head) => Err((head.error(), Http2Error::Request(head.reason()).into())),
        };
        let phase = if decision.is_err() {
            Phase::Response
        } else {
            Phase::Handler
        };
        let room = self.admit(on, stream, phase);
        let known = match (room, decision) {
            (Room::Full, _) | (Room::Gone, Ok(_)) => return,
            (room, Err((error, reason))) => {
                self.whose.on_stream(stream).failure(Phase::Head, reason);
                let Room::Yes = room else { return };
                let framing = if complete {
                    straumr_http_core::BodySize::Empty
                } else {
                    straumr_http_core::BodySize::Unmeasured
                };
                let mut known = self.track(reply_to, framing, priority, complete);
                self.refuse(&mut known, error);
                known
            }
            (Room::Yes, Ok((head, scheme))) => {
                let framing = head.view().body_size();
                let mut known = self.track(reply_to, framing, priority, complete);
                known.expects = head.view().expects_continue();
                let mail = Arc::clone(&known.mail);
                let state = Arc::clone(&mail.state);
                let body = if framing == straumr_http_core::BodySize::Empty {
                    Body::empty(state)
                } else {
                    Body::new(Box::new(Incoming(Arc::clone(&mail))), state)
                };
                let req = self
                    .connection()
                    .prepare(head, &known.whose, scheme, L::Wire::BLOCKING)
                    .attach(body);
                known.work = Some(self.start(req, mail, known.whose.clone(), reply_to));
                known
            }
        };
        self.keep(known);
    }
    fn keep(&mut self, known: Box<Stream<'a>>) {
        self.streams.insert(known.reply_to.stream(), known);
        if !self.cfg.exchange.keep_alive {
            self.drain();
        }
    }
    fn connection(&self) -> super::request::Connection<'_> {
        super::request::Connection {
            info: self.info,
            threads: self.threads,
            cfg: &self.cfg,
        }
    }

    /// What the connection has of a request that nobody works on yet.
    fn track(
        &self,
        reply_to: ReplyTo,
        framing: impl Into<straumr_http_core::BodySize>,
        priority: PriorityParams,
        complete: bool,
    ) -> Box<Stream<'a>> {
        let stream = reply_to.stream();
        let cfg = &self.cfg;
        let clock = cfg.transport.clocks.clock();
        let busy = Arc::default();
        let (state, mut whose) = self.connection().start(
            framing,
            super::request::Mode::Duplex(Arc::clone(&busy)),
            &self.whose,
        );
        whose.stream = Some(stream);
        let mail = Mail::new(
            stream,
            Arc::clone(&self.bell),
            Arc::clone(&state),
            Arc::clone(clock),
            cfg.upload_timeout,
        );
        Box::new(Stream {
            reply_to,
            whose,
            waker: Waker::from(Arc::new(Caller(Arc::clone(&mail)))),
            mail,
            work: None,
            cut: false,
            busy,
            open: true,
            complete,
            received: 0,
            expects: false,
            continue_due: false,
            urgency: priority.urgency,
            head: None,
            block: Vec::new(),
            at: 0,
            end: None,
            stall: Pace::new(cfg.transport.write_timeout),
            until: Deadline::Never,
            next: None,
        })
    }
    fn start(&self, req: Request, mail: Arc<Mail>, whose: Whose, reply_to: ReplyTo) -> Running<'a> {
        let cfg = Arc::clone(&self.cfg);
        #[cfg(feature = "tokio")]
        if let Some(Shared { app, alive }) = self.shared.clone() {
            // Dropped in this order, also if it never runs.
            struct Task {
                job: Job<Arc<App>>,
                _alive: async_channel::Sender<()>,
            }
            let mut task = Task {
                job: Job {
                    reply_to,
                    timed_sources: self.timed_sources,
                    app,
                    req: Some(req),
                    mail,
                    cfg,
                    whose,
                },
                _alive: alive,
            };
            return Running::Task(tokio::spawn(async move {
                // All of it moves in here, and not the job alone.
                let task = &mut task;
                task.job.run().await;
            }));
        }
        let app = self.app;
        // The first poll comes with the ring.
        mail.call();
        let mut job = Job {
            reply_to,
            timed_sources: self.timed_sources,
            app,
            req: Some(req),
            mail,
            cfg,
            whose,
        };
        Running::Here(Box::pin(async move { job.run().await }))
    }
    /// Put the answer of the server itself in the place of the application's. The
    /// failure is told already, and what comes of the upload is no second one.
    fn refuse(&self, stream: &mut Stream<'_>, error: HttpRule) {
        stream.mail.state.close();
        // Or what still comes would be kept while the answer waits for a window.
        stream.mail.let_go();
        let _started = stream.mail.begin_reply();
        let response = self.cfg.exchange.head_errors.refusal(error);
        self.refusal_head(stream, response);
    }

    fn refusal_head(&self, stream: &mut Stream<'_>, response: crate::Response) {
        let date = self.cfg.transport.clocks.date();
        let reply = self.app.decorate(response.into());
        let head = reply.http2(stream.reply_to, date.as_ref());
        match head {
            Ok(head) => {
                if head.has_body()
                    && let super::reply::ReplyBody::Whole(bytes, _) = reply.into_body()
                {
                    stream.block = bytes.into();
                }
                stream.head = Some(head);
                stream.end = Some(End::Whole(None));
            }
            Err(error) => {
                let error = io::Error::new(io::ErrorKind::InvalidInput, error);
                stream
                    .whose
                    .failure(Phase::Response, Failed::internal(error));
                stream.end = Some(End::Broken);
            }
        }
    }

    fn reset_by_peer(&mut self, number: StreamId, cause: ResetCause) {
        let left = self.streams.values().filter(|stream| !stream.open);
        let kept: usize = left.map(|stream| stream.mail.held()).sum();
        let room = Retention::reset(kept);
        let Some(stream) = self.streams.get_mut(&number) else {
            return;
        };
        let phase = stream.mail.phase();
        let failed = match cause {
            // The error has the code that the client gave.
            ResetCause::Peer(_) => {
                let kind = io::ErrorKind::ConnectionReset;
                Failed::wire(io::Error::new(kind, cause))
            }
            ResetCause::Local(_) | ResetCause::GoAway { .. } => Http2Error::Stream(cause).into(),
        };
        let policy = self.cfg.on_disconnect;
        let failed = failed.shared(|lost| stream.abandon(lost, policy, room));
        if stream.work.is_none() {
            self.remove(number);
        }
        self.whose.on_stream(number).failure(phase, failed);
    }

    fn end_of_input(&mut self) {
        self.eof = true;
        // One that was told to go, or has said that it goes, owes no request.
        let leaves = self.draining || self.farewell.is_some();
        if self.block().is_some() && !leaves {
            let cut = HeadFailure::Parse(HttpRule::UnexpectedEof).failed();
            self.whose.failure(Phase::Head, cut);
        }
        let policy = self.cfg.on_disconnect;
        if policy.watches(super::drive::WorkPhase::Handler) {
            let busy = self.streams.values().any(|stream| stream.open);
            let result = if busy {
                Err(super::drive::gone())
            } else {
                Ok(())
            };
            return self.finish(result);
        }
        let watch = policy.watches(super::drive::WorkPhase::Source);
        let mut waiting = Vec::new();
        for (&number, stream) in &self.streams {
            if !stream.open {
                continue;
            }
            // Response includes buffered replies too. Only a source that
            // actually waits loses its stream, including after this turn.
            if watch && stream.mail.end_on_wait() {
                waiting.push(number);
            } else if !stream.complete {
                // EOF is not END_STREAM. The engine still has the upload open,
                // so the reply must finish it with the usual NO_ERROR reset.
                let cut = BodyError::Peer(HttpRule::UnexpectedEof);
                let _told = stream.mail.state.fail(cut);
                stream.mail.stir();
            }
        }
        for number in waiting {
            self.give_up(number);
        }
    }

    /// Put into the output what fits, one block of each stream at a time. The
    /// more urgent come first, and those of one urgency take turns.
    /// The incremental preference does not change this rotation.
    ///
    /// All of them are looked at once. Until this returns, only sending something of a stream
    /// can give it more to send: nothing is read meanwhile, and windows only shrink.
    fn fill(&mut self) -> bool {
        let full = |engine: &ServerConn| engine.output().len() >= OUTPUT as usize;
        if full(&self.engine) {
            return false;
        }
        // For each urgency those above the last one that was served, and then the others.
        let mut queues = [[None::<Queue>; 2]; Urgency::COUNT];
        for (&number, stream) in self.streams.iter_mut().rev() {
            if stream.is_ready(&self.engine) {
                let urgency = stream.urgency.index();
                let served = usize::from(Some(number) <= self.turns[urgency]);
                let queue = &mut queues[urgency][served];
                stream.next = queue.map(|q| q.first);
                *queue = Some(Queue {
                    first: number,
                    last: queue.map_or(number, |q| q.last),
                });
            }
        }
        let mut any = false;
        for (urgency, [above, others]) in queues.into_iter().enumerate() {
            let mut queue = self.join(above, others);
            while !full(&self.engine)
                && let Some(Queue {
                    first: number,
                    last,
                }) = queue
                && let Some(stream) = self.streams.get(&number)
            {
                queue = stream.next.map(|first| Queue { first, last });
                // The others may have used up the window that they share.
                if !stream.is_ready(&self.engine) {
                    continue;
                }
                self.turns[urgency] = Some(number);
                self.send(number);
                self.owed = self.engine.output_end();
                any = true;
                if let Some(stream) = self.streams.get_mut(&number)
                    && stream.is_ready(&self.engine)
                {
                    stream.next = None;
                    let alone = Queue {
                        first: number,
                        last: number,
                    };
                    queue = self.join(queue, Some(alone));
                }
            }
        }
        any
    }
    fn join(&mut self, front: Option<Queue>, back: Option<Queue>) -> Option<Queue> {
        let (Some(front), Some(back)) = (front, back) else {
            return front.or(back);
        };
        let last = self.streams.get_mut(&front.last)?;
        last.next = Some(back.first);
        Some(Queue {
            first: front.first,
            last: back.last,
        })
    }
    fn send(&mut self, number: StreamId) {
        let Some(stream) = self.streams.get_mut(&number) else {
            return;
        };
        let window = self.engine.connection_send_window();
        let sent = stream.send(&mut self.engine);
        self.starved
            .moved(window - self.engine.connection_send_window());
        let limit = stream.stall.timeout();
        let end = self.engine.output_end();
        if let Some((last, prior)) = self.output_limits.back_mut()
            && *prior == limit
        {
            *last = end;
        } else {
            self.output_limits.push_back((end, limit));
        }
        match sent {
            Ok(false) => {
                stream.refill();
                return;
            }
            Ok(true) => {
                if !stream.complete {
                    // It need not send the rest (RFC 9113 section 8.1).
                    self.engine
                        .reset(stream.reply_to.stream(), ErrorCode::NO_ERROR);
                }
            }
            Err(refused) => {
                if let Some(error) = refused {
                    let failed = match error {
                        SendError::SectionTooLarge { .. } => {
                            Failed::application(io::Error::other(error))
                        }
                        SendError::OutputFull
                        | SendError::UnknownStream
                        | SendError::ResponseDue
                        | SendError::AlreadyAnswered
                        | SendError::TunnelTrailers
                        | SendError::Ended
                        | SendError::Upgrade
                        | SendError::InterimEnd
                        | SendError::WrongRequest
                        | SendError::RefusalRequired
                        | SendError::Field(..)
                        | SendError::Control(_)
                        | SendError::BodyForbidden
                        | SendError::UnknownMethodBody
                        | SendError::ContinueNeedsBody
                        | SendError::LengthExceeded
                        | SendError::PrematureEnd
                        | SendError::Closed
                        | SendError::Busy
                        | SendError::GoingAway => Failed::internal(io::Error::other(error)),
                    };
                    let failed = stream.whose.break_off(failed);
                    stream.whose.upload_over();
                    self.whose
                        .on_stream(number)
                        .failure(Phase::Response, failed);
                    stream.halt();
                }
                self.engine
                    .reset(stream.reply_to.stream(), ErrorCode::INTERNAL_ERROR);
            }
        }
        stream.shut();
        if stream.work.is_none() {
            self.remove(number);
        }
    }

    /// The longest time that a reply on its way allows, if there is one.
    fn longest_limit(&self) -> Option<Timeout> {
        self.output_limits
            .iter()
            .map(|&(_, limit)| limit)
            .chain(
                self.streams
                    .values()
                    .filter(|s| s.open)
                    .map(|s| s.stall.timeout()),
            )
            .max()
    }

    fn write<L: Link>(&mut self, link: &mut L, cx: &mut Context<'_>) -> Transfer<bool> {
        // TCP has one timer. A long or paused reply needs it even while
        // waiting for its source or window. Finite siblings still enforce
        // their own deadlines on the shared output. The system may hold the end of a reply
        // long after the last flush, so without another one the timer stays as it is.
        let tcp = self.longest_limit().unwrap_or(self.tcp_limit);
        if tcp != self.tcp_limit {
            link.wire().write_policy(tcp)?;
            self.tcp_limit = tcp;
        }
        let mut any = false;
        for _ in 0..ROUNDS {
            if self.engine.output().is_empty() {
                break;
            }
            match link.poll_write(cx, self.engine.output()) {
                Poll::Ready(Ok(Step::Done(0))) => return Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(Step::Done(n))) => {
                    self.buffered_reply |= self.engine.consumed() < self.owed;
                    self.engine.consume_output(n);
                    self.stall.moved(n);
                    while self.output_limits.len() > 1
                        && self
                            .output_limits
                            .front()
                            .is_some_and(|&(end, _)| end <= self.engine.consumed())
                    {
                        self.output_limits.pop_front();
                    }
                    self.flushed = false;
                    any = true;
                }
                // Nobody else wakes us for another try.
                Poll::Ready(Ok(Step::Interrupted)) => {
                    any = true;
                }
                Poll::Ready(Err(error)) => return Err(error),
                Poll::Pending => return Ok(any),
            }
        }
        if !self.flushed
            && self.engine.output().is_empty()
            && let Poll::Ready(done) = link.poll_flush(cx)
        {
            match done {
                Ok(Step::Done(())) => {
                    self.flushed = true;
                    self.buffered_reply = false;
                    self.output_limits.clear();
                }
                Ok(Step::Interrupted) => {}
                Err(error) => return Err(error),
            }
            any = true;
        }
        Ok(any)
    }

    /// Nothing moves, or much has. See whether that is all, and how long it may last. Output has been tried
    /// before this: a wait whose time is up, but which is over by now, is not held against the
    /// client. The connection may have been busy with the work of another request all along.
    fn settle<L: Link>(&mut self, link: &mut L, cx: &mut Context<'_>) -> Turn<Over> {
        let now = self.now();
        let silent = self.engine.output().is_empty() && self.flushed;
        let room = self.engine.connection_send_window() > 0;
        let mut waiting: Option<Timeout> = None;
        let mut wire = self.output_limits.iter().map(|&(_, limit)| limit).min();
        let mut end = Deadline::Never;
        let mut late = Vec::new();
        for (&number, stream) in &mut self.streams {
            if stream.until.passed(now).unwrap_or(true) {
                stream.until = stream.mail.tick(now);
            }
            end = end.earlier(stream.until).unwrap_or(Deadline::At(now));
            if !stream.open {
                continue;
            }
            let pending = stream.pending() > 0 && stream.head.is_none();
            let shut = pending && self.engine.stream_send_window(stream.reply_to.stream()) == 0;
            let limit = stream.stall.timeout();
            // A full engine can leave a ready reply behind a paused one
            // before even its headers enter the output queue.
            if !silent && stream.is_ready(&self.engine) {
                wire = Some(wire.map_or(limit, |prior| prior.min(limit)));
            }
            if pending {
                waiting = Some(waiting.map_or(limit, |prior| prior.min(limit)));
            }
            stream.stall.watch(shut && room, now);
            let until = stream.stall.end();
            // Without its input there will never be room.
            if until.passed(now).unwrap_or(true) || (self.eof && pending && (shut || !room)) {
                late.push(number);
            }
            end = end.earlier(until).unwrap_or(Deadline::At(now));
        }
        if !late.is_empty() {
            for number in late {
                self.give_up(number);
            }
            return Turn::Again;
        }
        // Keep a partial block across source pauses, even on a server
        // whose default differs from the current reply's allowance.
        if !silent {
            let limit = wire.or_else(|| self.longest_limit());
            self.stall
                .set_timeout(limit.unwrap_or(self.cfg.transport.write_timeout));
        }
        self.stall.watch(!silent, now);
        if let Some(limit) = waiting {
            self.starved.set_timeout(limit);
        }
        self.starved.watch(waiting.is_some() && !room, now);
        // A brief opening, a source pause or a drained socket does not
        // complete a block. Discard partial counts between exchanges.
        if silent && !self.streams.values().any(|s| s.open) {
            self.stall.renew();
            self.starved.renew();
        }
        let mut until = self.stall.end();
        // Once the goodbye has a deadline, a blocked control frame (even
        // the final GOAWAY) cannot buy another write timeout.
        if !silent && let Some(farewell) = self.farewell {
            until = until.earlier(farewell).unwrap_or(Deadline::At(now));
        }
        let late = until.passed(now).unwrap_or(true);
        until = until
            .earlier(self.starved.end())
            .unwrap_or(Deadline::At(now));
        if until.passed(now).unwrap_or(true) {
            let slow = Halt::Budget(if late { Budget::Write } else { Budget::Idle });
            return Turn::Over(self.cut_off(link, Failed::from(slow)));
        }
        end = end.earlier(until).unwrap_or(Deadline::At(now));
        if self.last.is_some() {
            let excused = self.excused(link);
            link.disposition(Disposition::observed(excused));
            return Turn::Wait(end);
        }

        let open = self.streams.values().any(|stream| stream.open);
        if self.idle.is_none() && (open || self.reply_pending()) {
            // Whoever cuts it off from outside goes by this.
            link.wire().phase(self.phase());
        }
        if self.eof && !open {
            // It says nothing more either, so the system delivers what is left.
            self.finish(Ok(()));
            return Turn::Again;
        }
        let Some(until) = self.heads(link, cx, now) else {
            return Turn::Again;
        };
        end = end.earlier(until).unwrap_or(Deadline::At(now));
        let done = self.engine.is_done();
        if !open && (done || self.draining) {
            if done && self.confirmed() {
                self.finish(Ok(()));
                return Turn::Again;
            }
            if done && self.engine.ping() == Probe::Queued {
                return Turn::Again;
            }
            // The time runs although the goodbye itself finds no room.
            if !self.reply_pending() || self.evicted {
                let until = self.farewell(now);
                if until.passed(now).unwrap_or(true) {
                    self.engine.close(ErrorCode::NO_ERROR);
                    self.finish(Ok(()));
                    return Turn::Again;
                }
                end = end.earlier(until).unwrap_or(Deadline::At(now));
            }
        }
        let excused = self.excused(link);
        link.disposition(Disposition::observed(excused));
        Turn::Wait(end)
    }
    fn reply_pending(&self) -> bool {
        self.engine.consumed() < self.owed || self.buffered_reply
    }
    /// A request has work under way, or the system has not taken all replies.
    fn busy_now(&self) -> bool {
        !self.streams.is_empty()
            || self.engine.open_streams() > 0
            // What a client has asked for and does not take is not its idleness.
            || self.reply_pending()
    }
    /// Whether the client has read all that it has to, once there will be no more.
    /// Until it has, the socket must stay open: the client goes on sending, if only
    /// windows, and a system that gets anything for a closed socket answers with a
    /// reset and throws away what the client has not taken yet.
    fn confirmed(&self) -> bool {
        self.owed <= self.engine.acknowledged()
    }
    /// How long to wait for that. One that has just been given a reply has the time
    /// that it has for any block of one.
    fn farewell(&mut self, now: straumr_time::Reading) -> Deadline {
        let transport = &self.cfg.transport;
        let unread = !self.confirmed();
        let since = self.idle.unwrap_or(now);
        let dismissed = self.dismissed;
        *self.farewell.get_or_insert_with(|| {
            if dismissed {
                return Deadline::after(since, transport.linger_timeout);
            }
            let linger = Deadline::after(now, transport.linger_timeout);
            if unread {
                linger
                    .later(Deadline::after(since, transport.write_timeout))
                    .unwrap_or(Deadline::At(now))
            } else {
                linger
            }
        })
    }
    /// How long the client may take for its next request. None if it has had
    /// that time.
    fn heads<L: Link>(
        &mut self,
        link: &mut L,
        cx: &mut Context<'_>,
        now: straumr_time::Reading,
    ) -> Option<Deadline> {
        let mut kept = true;
        let ended = self.idle.is_none() && !self.busy_now();
        if ended {
            self.idle = Some(now);
            link.wire().phase(Phase::Head);
        }
        // If the next request has begun by the end of the last one, the connection is not idle in
        // between, or somebody else could get the place there.
        self.track_head(link, now);
        // Told once. That a head has begun is over if nothing came of it.
        if let Some(since) = self.idle.filter(|_| self.served)
            && self.head.is_none()
            && (ended || self.resumed)
        {
            self.resumed = false;
            kept = link.wire().idle(since);
        }
        if !kept && !self.evicted {
            // The next turn hears of it.
            return None;
        }
        let end = self.head_deadline();
        if !end.passed(now).unwrap_or(true) {
            return Some(end);
        }
        self.head_timeout(link, cx, now);
        None
    }
    /// The number of the field block that has begun and is not whole yet.
    fn block(&self) -> Option<BlockId> {
        match self.engine.receiving()? {
            Receiving::Fields { block, .. } => Some(block),
            Receiving::Data { .. } => None,
        }
    }
    /// Go by what has been parsed. Once a head is known to have begun nobody else gets the place
    /// for a connection between two requests, so this comes before anything else is done.
    fn track_head<L: Link>(&mut self, link: &mut L, now: straumr_time::Reading) {
        let Some(block) = self.block() else {
            self.head = None;
            return;
        };
        // One read can finish a field block and begin another, with or
        // without an event for the first. The latter gets its own time.
        if self.head.is_none_or(|(known, _)| known != block) {
            self.head = Some((block, now));
        }
        // Not for each of them: with every call the grace of the place begins anew.
        if self.served && self.idle.is_some() && !self.resumed {
            self.resumed = true;
            link.wire().resume();
        }
    }
    fn head_deadline(&self) -> Deadline {
        // Nobody waits for a request of a client that leaves.
        if self.eof || self.draining || self.farewell.is_some() || self.engine.is_done() {
            return Deadline::Never;
        }
        let timeouts = self.cfg.exchange.head_timeouts;
        let head = |since| Deadline::after(since, timeouts.head);
        let block = self.head.map_or(Deadline::Never, |(_, since)| head(since));
        match (self.idle, timeouts.idle) {
            (Some(since), Some(idle)) if self.served => {
                if self.head.is_some() {
                    block
                } else {
                    Deadline::after(since, idle)
                }
            }
            (Some(since), _) => crate::time::first(block, head(since)),
            (None, _) => block,
        }
    }
    /// The time for a head was up at `now`. As over HTTP/1.1, that counts only if the server still
    /// waited: a stop or an eviction can have come since this turn asked for them, and has a
    /// goodbye of its own. Both are asked for behind the clock, so none that was there as it was
    /// read is missed.
    fn head_timeout<L: Link>(
        &mut self,
        link: &mut L,
        cx: &mut Context<'_>,
        now: straumr_time::Reading,
    ) {
        // Once either is known there is no time for a head.
        debug_assert!(!self.evicted && !self.stopped);
        if link.evicted() {
            return self.make_room();
        }
        self.hear_stop(link, cx);
        if self.stopped {
            return;
        }
        self.dismiss(now);
        self.whose
            .failure(Phase::Head, HeadFailure::Timeout.failed());
    }
    /// The client takes none of a reply. Its other requests go on.
    fn give_up(&mut self, number: StreamId) {
        let failed = if self.eof {
            super::drive::gone()
        } else {
            Failed::from(Halt::Budget(Budget::Write))
        };
        let failed = failed.shared(|lost| {
            if let Some(stream) = self.streams.get_mut(&number) {
                stream.lose(lost);
                stream.shut();
                stream.halt();
            }
        });
        self.whose
            .on_stream(number)
            .failure(Phase::Response, failed);
        if let Some(stream) = self.streams.get(&number) {
            self.engine
                .reset(stream.reply_to.stream(), ErrorCode::CANCEL);
        }
        self.remove(number);
    }

    /// Take no more requests, and let the client know.
    fn drain(&mut self) {
        // After EOF no more requests can arrive and no PING can be
        // answered. The open streams already finish under the EOF path.
        if !self.draining && !self.eof {
            self.draining = true;
            self.engine.shutdown();
        }
    }
    /// Another peer is to have the place. How much time is left for the goodbye is judged after
    /// that is known.
    fn make_room(&mut self) {
        self.evicted = true;
        self.dismiss(self.now());
    }
    /// End a connection that asks for nothing. If its last reply is a moment old,
    /// the client gets `linger_timeout` to say that it has read it, counted from when
    /// it had nothing else to wait for. That can be still to come: the next head
    /// can be late while the system has yet to take that reply, or while requests are
    /// open. Those go on under their own times: the time for a head is there to
    /// free a place that nobody uses, and the client may still finish that head, to
    /// go on with their bodies and windows. That request is refused then.
    fn dismiss(&mut self, now: straumr_time::Reading) {
        let linger = self.cfg.transport.linger_timeout;
        self.dismissed = true;
        let open = self.streams.values().any(|stream| stream.open);
        if self.idle.is_none() && (open || !self.confirmed()) {
            return self.drain();
        }
        let until = self.idle.map(|since| Deadline::after(since, linger));
        match until.filter(|until| !self.confirmed() && !until.passed(now).unwrap_or(true)) {
            Some(until) => {
                self.farewell = Some(self.farewell.map_or(until, |sooner| {
                    sooner.earlier(until).unwrap_or(Deadline::At(now))
                }));
                self.drain();
            }
            None => {
                // The peer has read its replies, or has had its time for that.
                // Try the GOAWAY, but do not wait out a fresh write budget for
                // it. Work that goes on for a cancelled request keeps the
                // connection from being idle, and changes nothing here.
                self.farewell = Some(Deadline::At(now));
                self.engine.close(ErrorCode::NO_ERROR);
                self.finish(Ok(()));
            }
        }
    }
    /// What the connection is at: a handler, if there is still one.
    fn phase(&self) -> Phase {
        let mut phase = if self.reply_pending() {
            Phase::Response
        } else {
            Phase::Head
        };
        for stream in self.streams.values().filter(|stream| stream.open) {
            phase = stream.mail.phase();
            if phase == Phase::Handler {
                break;
            }
        }
        phase
    }
    /// Nothing more is to come from here but what the engine has. Without a
    /// failure no request is open any more.
    fn finish(&mut self, result: Result<(), Failed>) {
        if self.last.is_none() {
            let phase = self.phase();
            let result = result.map_err(|failed| self.lose(failed).during(phase));
            debug_assert!(self.streams.values().all(|stream| !stream.open));
            self.last = Some(result);
        }
    }
    /// Report what has ended the connection before anything else can, such as its
    /// time that runs out while the client takes no goodbye.
    fn tell<L: Link>(&mut self, link: &mut L) {
        if self.told {
            return;
        }
        match self.last.take() {
            Some(Err(failed)) => {
                self.told = true;
                // It may be given back, for the end.
                self.last = Some(link.report(failed));
                link.wire().phase(Phase::Linger);
            }
            last => self.last = last,
        }
    }
    /// Every open request ends over this, and whoever reads its body is told. It is
    /// given back for the report.
    fn lose(&mut self, failed: Failed) -> Failed {
        let policy = self.cfg.on_disconnect;
        failed.shared(|lost| {
            self.streams.retain(|_, stream| {
                if stream.open {
                    // What there is of all of them is within the window of the
                    // connection, and nothing comes after it.
                    stream.abandon(lost, policy, Retention::ConnectionLost);
                }
                stream.work.is_some()
            });
        })
    }
    /// The time for all of it is `over`, also for work that has lost its stream before.
    fn clear(&mut self, over: Cancelled) {
        let lost = Halt::Over(over);
        for stream in self.streams.values() {
            stream.lose(&lost);
        }
        self.streams.clear();
    }
    /// The socket has failed, or the client has taken nothing for too long.
    fn cut_off<L: Link>(&mut self, link: &mut L, failed: Failed) -> Over {
        let phase = if self.parting() {
            Phase::Linger
        } else {
            self.phase()
        };
        self.broken(link, failed, phase)
    }
    /// There is no connection any more, since it `failed` at this.
    fn broken<L: Link>(&mut self, link: &mut L, failed: Failed, phase: Phase) -> Over {
        // Before nothing is left of what it was at.
        let excused = self.excused(link) || (self.parting() && failed.departure().is_some());
        let failed = self.lose(failed);
        let result = match self.last.take() {
            // It had ended already, and that there was no more to say is all.
            Some(Err(first)) => Err(first),
            _ if excused => Ok(()),
            _ => Err(failed.during(phase)),
        };
        Over {
            result,
            close: None,
            excused: true,
        }
    }
    /// Whether nothing is left but to close: no request is open, the system has every
    /// reply, and the connection has come to its end or the client's input has. Work
    /// can still go on for a request that was cancelled. A client that is
    /// gone by now has not failed, see [`goodbye`](crate::failure::goodbye). Other
    /// failures are told, which they are not once this is [`excused`](Self::excused).
    fn parting(&self) -> bool {
        let open = self.streams.values().any(|stream| stream.open);
        (self.last.is_some() || self.eof)
            && !open
            && self.engine.open_streams() == 0
            && !self.reply_pending()
    }
    /// Nobody waits for anything, and the client has said that it leaves, or was
    /// told to. That it does is no failure then. Nor is there another one once
    /// what has ended the connection was told.
    fn excused<L: Link>(&self, link: &mut L) -> bool {
        self.told
            || self.evicted
            || self.farewell.is_some()
            || (!self.busy_now() && (self.draining || self.engine.is_done() || link.wire().woken()))
    }

    /// Wait for the work that goes on without its client.
    fn outlive<L: Stay>(&mut self, link: &mut L, cx: &mut Context<'_>) -> Turn<()> {
        if let Err(over) = link.alive() {
            self.clear(over);
        }
        if self.streams.is_empty() {
            return Turn::Over(());
        }
        // Nobody is left to be told, but it is not to be woken for that again.
        self.stopped = self.stopped || link.poll_stop(cx).is_ready();
        if self.hear(cx) {
            return Turn::Again;
        }
        let now = self.now();
        let mut end = Deadline::Never;
        for stream in self.streams.values_mut() {
            if stream.until.passed(now).unwrap_or(true) {
                stream.until = stream.mail.tick(now);
            }
            end = end.earlier(stream.until).unwrap_or(Deadline::At(now));
        }
        Turn::Wait(end)
    }
}

impl Stream<'_> {
    /// Whether it has something that can go out now.
    fn is_ready(&self, engine: &ServerConn) -> bool {
        self.open
            && if self.head.is_some() || self.continue_due {
                true
            } else if self.pending() > 0 {
                engine.connection_send_window() > 0
                    && engine.stream_send_window(self.reply_to.stream()) > 0
            } else {
                self.end.is_some()
            }
    }
    /// Bytes of the body, and whether that is all of it. False if the bytes are
    /// not wanted.
    fn take(&mut self, data: &[u8], last: bool, cfg: &Config) -> bool {
        self.complete |= last;
        self.received += data.len() as u64;
        let limit = cfg.exchange.limits.max_body();
        if self.received > limit.0 {
            let _told = self.mail.state.fail(limit.exceeded().into());
            self.mail.stir();
            return false;
        }
        // It has begun by itself.
        self.expects = false;
        self.continue_due = false;
        self.mail.deliver(data, last)
    }
    /// The next block, or whatever else is due. Whether that ends the stream. An
    /// error without a cause has been told.
    fn send(&mut self, engine: &mut ServerConn) -> Result<bool, Option<SendError>> {
        let stream = self.reply_to.stream();
        // A final reply or a failed job supersedes an unsent 100.
        if std::mem::take(&mut self.continue_due) && self.head.is_none() && self.end.is_none() {
            let plan = engine
                .send_headers(
                    stream,
                    straumr_http_core::status::CONTINUE,
                    &[],
                    straumr_http_core::h2::conn::AfterHeaders::More,
                )
                .map_err(Some)?;
            debug_assert_eq!(plan, ResponsePlan::Interim);
            return Ok(false);
        }
        if let Some(head) = self.head.take() {
            self.expects = false;
            if head.send(engine).map_err(Some)? == ResponsePlan::Ended {
                return Ok(true);
            }
        }
        let last = matches!(self.end, Some(End::Whole(None)));
        if self.pending() > 0 {
            let rest = &self.block[self.at..];
            let progress = engine
                .send_data(
                    stream,
                    if last {
                        straumr_http_core::h2::conn::DataOffer::End(rest)
                    } else {
                        straumr_http_core::h2::conn::DataOffer::More(rest)
                    },
                )
                .map_err(Some)?;
            let n = progress.accepted();
            self.at += n;
            self.stall.moved(n);
            match progress {
                SendProgress::Partial(_) => return Ok(false),
                SendProgress::Ended(_) => {
                    self.end = None;
                    return Ok(true);
                }
                SendProgress::Taken(_) => {}
            }
        } else if last {
            engine
                .send_data(stream, straumr_http_core::h2::conn::DataOffer::End(&[]))
                .map_err(Some)?;
        }
        match self.end.take() {
            None => Ok(false),
            Some(End::Whole(None)) => Ok(true),
            Some(End::Whole(Some(trailers))) => {
                let fields: Vec<_> = trailers
                    .fields()
                    .map(|(name, value)| HeaderField::new(name.as_bytes(), value))
                    .collect();
                match engine.send_trailers(stream, &fields) {
                    Ok(()) => Ok(true),
                    // The head or last body block in this turn can have
                    // filled the output. Keep the trailers until fill runs
                    // again after the transport drains it.
                    Err(SendError::OutputFull) => {
                        self.end = Some(End::Whole(Some(trailers)));
                        Ok(false)
                    }
                    Err(error) => Err(Some(error)),
                }
            }
            Some(End::Broken) => Err(None),
        }
    }
}
