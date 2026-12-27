//! Tokio drivers. Shutdown closes the listeners, wakes idle readers and gives
//! active handlers and upgraded sessions a shared drain budget.
//!
//! Pass an array or vector of listeners to [`Server::tcp`] to share one
//! admission budget. Use [`Server::serve`] for a mix of transports.
//!
//! `Server` bounds connection count, queue length and admission wait. Its
//! `config` controls the HTTP read and write budgets. Add an application
//! deadline with [`App::request_timeout`] where handlers need one. The
//! deadline ends when a handler returns a reply, so event streams can
//! stay open. The server sends a heartbeat in a quiet one every
//! [`Config::heartbeat`]. Producers should watch [`ContextInfo::shutdown`] to
//! finish during drain.
//! [`Config::on_disconnect`] drops one, or a handler, whose client has left.
//!
//! ```no_run
//! use std::time::Duration;
//! use straumr_server::{BodyLimit, Response, web::{App, runtime::Server}};
//! use tokio::net::TcpListener;
//!
//! async fn serve(listener: TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<()> {
//!     let mut app = App::default();
//!     app.request_timeout(Duration::from_secs(15));
//!     app.route(straumr_server::Method::POST, "/heartbeat", BodyLimit(1 << 20), |req| async move {
//!         let read = req.body.collect(BodyLimit(1 << 20)).await;
//!         read.map(|_| Response::new(straumr_server::FinalStatus::NO_CONTENT))
//!     });
//!     let mut server = Server::new(app);
//!     server.admission.max_connections = 256;
//!     server.admission.admission_timeout = Duration::from_secs(1);
//!     server.tcp(listener, stop).await
//! }
//! ```
use super::{
    App, Config, ContextInfo, Handoff, OnDisconnect, Peer, Reader, Source, Threads, Upgrade,
    Upgraded, Whose,
    ahead::Ahead,
    blocking::waits,
    drive::{self, Cut, Wire},
    h2,
};
use crate::{
    Cancelled, ConnectionError, EventSink, InvalidSetting, ListenerEvent, Phase, Security, Streak,
    admission::{AcceptBackoff, AdmissionQueue, Demand, Places, Stage, Victim},
    blocking::transport::lingering,
    events::{Counts, Failing, next_connection_id},
    exchange::Goodbye,
    failure::{CutShort, Failed, departed, silent},
    time::{Deadline, expired, left},
};
use futures_lite::FutureExt as _;
use std::{
    collections::HashMap,
    future::{Future, pending, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use straumr_base::{Lock, panics::discard};
use straumr_time::{Alarm, Clock, Cutoff, SystemClock, TokioClock};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    task::JoinSet,
};

/// The places of a server, and what tells its accept loop of changes.
#[derive(Default)]
struct Pressure {
    places: Lock<Places<Arc<Notify>>>,
    changed: Notify,
}

impl Pressure {
    fn lock(&self) -> MutexGuard<'_, Places<Arc<Notify>>> {
        self.places.lock()
    }

    /// Have connections make room for whoever waits. Which ones, and when to ask
    /// again, if those are not enough.
    fn evict(&self, demand: Option<Demand>, limit: usize, now: Instant) -> (Vec<Victim>, Deadline) {
        let mut places = self.lock();
        let (victims, next) = places.evict(demand, limit, now);
        for victim in &victims {
            let wake = places
                .holder(victim.id)
                .expect("selected under registry lock");
            wake.notify_one();
        }
        (victims, next)
    }
}

#[cfg(test)]
pub(super) fn evict_idle_connection() {
    let pressure = Arc::new(Pressure::default());
    let held = Held::admit(Arc::clone(&pressure), (1, 3), crate::clock::system());
    let now = Instant::now();
    assert!(held.enter(Stage::Idle(now)));
    let mut pending = AdmissionQueue::new(crate::Admission::default(), None);
    pending.push(now, ()).unwrap();
    let (evicted, _) = pressure.evict(pending.demand(), 1, now);
    EventSink::default().evicted(&evicted);
    assert!(held.evicted());
}

/// The place of a connection, from its admission until this is dropped.
struct Held {
    pressure: Arc<Pressure>,
    id: u64,
    clock: Arc<dyn Clock>,
    /// Told once if the connection has to make room.
    wake: Arc<Notify>,
}

impl Held {
    fn admit(pressure: Arc<Pressure>, (id, listener): (u64, usize), clock: Arc<dyn Clock>) -> Self {
        let wake = Arc::default();
        let now = clock.now();
        pressure.lock().admit(id, listener, now, Arc::clone(&wake));
        Self {
            pressure,
            id,
            clock,
            wake,
        }
    }

    /// False if the place is another's: the connection has to close.
    fn enter(&self, stage: Stage) -> bool {
        let entered = self.pressure.lock().enter(self.id, stage);
        if entered.wake {
            self.pressure.changed.notify_one();
        }
        entered.kept
    }

    /// The same, for one that waits for a head from now on.
    fn head(&self) -> bool {
        let now = self.clock.now();
        let stage = self.pressure.lock().head(now);
        self.enter(stage)
    }

    /// It closes from here on. Whether it had to.
    fn close(&self) -> bool {
        self.pressure.lock().close(self.id)
    }

    fn evicted(&self) -> bool {
        self.pressure.lock().evicted(self.id)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let wake = self.pressure.lock().remove(self.id);
        drop(wake);
        self.pressure.changed.notify_one();
    }
}

struct Socket<'a, S> {
    /// None once HTTP/2 has let go of it.
    stream: Option<S>,
    cfg: &'a Config,
    total: Deadline,
    stop: watch::Receiver<bool>,
    place: &'a Held,
    ends: Arc<Ends>,
    /// On a listener, whose requests can have tasks of their own.
    shared: Option<h2::Shared>,
    head: bool,
    inlet: Inlet,
    whose: Whose,
    phase: &'a mut Phase,
    ended: &'a mut Ending,
}
/// How an HTTP/2 connection has ended, once it has: its goodbye and the work on
/// its requests may go on, and the time of the connection may run out over that,
/// which changes nothing. Also that its end is no failure, for as long as that
/// holds. An error is for whoever drives a stream of its own.
type Ending = Option<Result<(), Failed>>;
/// Whose stream is gone is over.
const HELD: &str = "only the end of HTTP/2 lets go of the stream";
/// What came of a wait for input: what the stream has given, or, outside of
/// that, that a time is up.
type Input = io::Result<io::Result<usize>>;
impl<S: AsyncRead + AsyncWrite + Unpin> Socket<'_, S> {
    /// Wait for input, unless this is for a head and the server ends that.
    async fn input(&mut self, b: &mut [u8], d: Deadline) -> Input {
        let (clock, head) = (self.cfg.transport.clocks.clock(), self.head);
        // The server never shuts this socket, so an error of the stream's is no
        // doing of its own, nor of a clock that is looked at after it.
        let mut failed = None;
        let read = tokio::select! {
            biased;
            _ = stopped(&mut self.stop), if head => return Ok(Err(CutShort.into())),
            _ = self.place.wake.notified(), if head => return Ok(Err(CutShort.into())),
            read = timed(clock, self.total, d, |cx| {
                let stream = self.stream.as_mut().expect(HELD);
                match std::task::ready!(self.inlet.poll_read(cx, stream, b)) {
                    Err(error) if head && error.kind() != io::ErrorKind::Interrupted => {
                        failed = Some(error);
                        Poll::Ready(Ok(0))
                    }
                    read => Poll::Ready(read),
                }
            }) => read,
        };
        match failed {
            Some(error) => Ok(Err(error)),
            None => read.map(Ok),
        }
    }
    /// A time that is up counts only if the server still waited.
    fn settle(&self, input: Input) -> io::Result<usize> {
        input.unwrap_or_else(|late| {
            let called_back = self.head && (self.stopping() || self.place.evicted());
            Err(if called_back { CutShort.into() } else { late })
        })
    }
    /// Gives the start of the time for what is unread, unless the place is another's.
    async fn end_output(&mut self, goodbye: Goodbye) -> io::Result<Option<Instant>> {
        // Whoever drops the task goes by the phase.
        *self.phase = goodbye.phase();
        let stream = self.stream.as_mut().expect(HELD);
        if self.place.close() && !goodbye.ends_reply {
            // A goodbye that has to wait for the peer would hold the place.
            drop(futures_lite::future::poll_once(stream.shutdown()).await);
            return Ok(None);
        }
        let clock = self.cfg.transport.clocks.clock();
        let start = clock.now();
        // Nobody wants it, and it is out of the peer's way.
        self.inlet.ahead.clear();
        let end = goodbye.output(&self.cfg.transport, start, Deadline::NEVER);
        timed(clock, self.total, end, |cx| {
            Pin::new(&mut *stream).poll_shutdown(cx)
        })
        .await?;
        Ok(Some(if goodbye.ends_reply {
            clock.now()
        } else {
            start
        }))
    }
    async fn discard(&mut self, unread: bool, start: Instant) -> io::Result<()> {
        *self.phase = Phase::Linger;
        let unread = unread && !self.inlet.eof;
        let cfg = &self.cfg.transport;
        let Some((deadline, mut left)) = lingering(cfg, start, Deadline::NEVER, unread) else {
            return Ok(());
        };
        let stream = self.stream.as_mut().expect(HELD);
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            let read = timed(cfg.clocks.clock(), self.total, deadline, |cx| {
                self.inlet.poll_read(cx, stream, &mut buf[..n])
            });
            match read.await {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                Err(error) if crate::time::cancelled(&error).is_some() => return Err(error),
                Err(error) => {
                    if let Err(failed) = crate::failure::goodbye(Err(error))
                        && !*self.stop.borrow()
                    {
                        self.whose.failure(Phase::Linger, failed);
                    }
                    return Ok(());
                }
            }
        }
        self.whose.linger_limit();
        Ok(())
    }
}
/// Run `task` until `end`, None if that came first. The clock is asked before every poll of
/// the task, which may always have something to do, and never get to the timer otherwise.
async fn within<T>(
    clock: &Arc<dyn Clock>,
    end: Deadline,
    task: impl Future<Output = T>,
) -> Option<T> {
    if end == Deadline::NEVER {
        return Some(task.await);
    }
    let mut task = std::pin::pin!(task);
    let mut sleep = None;
    poll_fn(|cx| {
        // The one reading of a poll, since this is around every read and write.
        let now = clock.now();
        if end.passed(now) {
            return Poll::Ready(None);
        }
        if let Poll::Ready(done) = task.as_mut().poll(cx) {
            return Poll::Ready(Some(done));
        }
        if sleep.is_none() {
            sleep = end.wake(now).map(|at| clock.sleep_until(at));
        }
        if let Some(waiting) = &mut sleep
            && waiting.as_mut().poll(cx).is_ready()
        {
            // The clock says whether that was the end, or a step on the way there.
            sleep = None;
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}
/// That goes off once it has been set.
fn alarm_of(clock: &Arc<dyn Clock>) -> Alarm {
    Cutoff::after(Arc::clone(clock), Duration::MAX).alarm()
}
fn connected(total: Deadline, now: Instant) -> Result<(), Cancelled> {
    if total.passed(now) {
        return Err(Cancelled::ConnectionDeadline);
    }
    Ok(())
}

async fn timed<T>(
    clock: &Arc<dyn Clock>,
    total: Deadline,
    d: Deadline,
    mut task: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
    // One poll of the connection can run the handler and any number
    // of immediately ready operations before the outer timer runs again.
    let now = clock.now();
    connected(total, now)?;
    left(d, now)?;
    // Retry inside the original wait.
    let work = poll_fn(|cx| straumr_time::poll_again(task(cx), cx));
    let result = within(clock, d, work).await;
    let now = clock.now();
    connected(total, now)?;
    let result = result.ok_or_else(expired)??;
    left(d, now)?;
    Ok(result)
}
/// The time a transport may take to become a stream of requests. Only one
/// that shakes hands spends it, so a plain connection cannot run out of it.
struct Handshake {
    clock: Arc<dyn Clock>,
    budget: Duration,
    /// Whether to offer HTTP/2.
    #[cfg(feature = "tls")]
    http2: bool,
}
impl Handshake {
    #[cfg(feature = "tls")]
    async fn open_tls(
        self,
        socket: TcpStream,
        acceptor: crate::tls::Acceptor,
    ) -> Result<Ready<crate::tls::AsyncStream>, Failed> {
        let http2 = self.http2;
        let opening = async {
            let opened = acceptor.accept_any(socket, http2).await;
            opened.map_err(Failed::wire)
        };
        let (mut stream, info) = self.within(opening).await?;
        // A client that has left is to be heard of at once.
        stream.end_before_answer();
        Ok(Ready {
            stream,
            tls: Some(info),
        })
    }

    /// The opening says whose failure its own is. An error of its that looks
    /// like the end of this budget may be that of another.
    async fn within<T>(
        self,
        opening: impl Future<Output = Result<T, Failed>>,
    ) -> Result<T, Failed> {
        let end = Deadline::after(self.clock.now(), self.budget);
        let in_time = || left(end, self.clock.now()).map_err(Failed::wire);
        in_time()?;
        let opened = within(&self.clock, end, opening).await;
        let opened = opened.ok_or_else(|| Failed::wire(expired()))??;
        in_time()?;
        Ok(opened)
    }
}
// One outer timer includes queueing, handshake, exchanges and any upgrade.
// A connection timeout aborts the operation even while a handler is pending.
// What is `settled` by then stays so, however late the clock is looked at.
async fn bounded<T>(
    clock: &Arc<dyn Clock>,
    end: Deadline,
    ends: &Ends,
    settled: impl FnOnce(&T) -> bool,
    task: impl Future<Output = Result<T, Failed>>,
) -> Result<T, Unfinished> {
    let mut task = std::pin::pin!(task);
    let Some(done) = within(clock, end, task.as_mut()).await else {
        // The task is dropped after this, and says why to whoever it leaves.
        ends.over.store(true, Ordering::Release);
        return Err(Unfinished::Over);
    };
    match done {
        Err(failed)
            if failed.cause == crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline) =>
        {
            Err(Unfinished::Failed(failed.at(Phase::Connection)))
        }
        Ok(done) if !settled(&done) && end.passed(clock.now()) => Err(Unfinished::Over),
        result => result.map_err(Unfinished::Failed),
    }
}
/// Why the task of a connection is dropped, by whoever does that and before it
/// is done.
#[derive(Default)]
pub(crate) struct Ends {
    /// The time of the connection was up.
    over: AtomicBool,
    /// Set by the server. Unset if somebody has dropped that.
    server: Arc<OnceLock<Cancelled>>,
}
impl Ends {
    pub(super) fn known(&self) -> Option<Cancelled> {
        if self.over.load(Ordering::Acquire) {
            return Some(Cancelled::ConnectionDeadline);
        }
        self.server.get().copied()
    }
}
/// Why a connection did not get to its end.
enum Unfinished {
    /// Its time was up, by the timer around all of it.
    Over,
    /// It says so itself, and what it says may come from the application.
    Failed(Failed),
}
impl Unfinished {
    /// The failure there is to tell. The timer can win although the server had
    /// `called_back` a connection that waits, if that came to run too late to
    /// hear of it. There is none then.
    fn failure(self, phase: Phase, called_back: bool) -> Option<Failed> {
        match self {
            Self::Over if called_back && waits(phase) => None,
            Self::Over => {
                let over = Failed::from(Cancelled::ConnectionDeadline);
                Some(over.at(Phase::Connection))
            }
            Self::Failed(failed) => Some(failed),
        }
    }
}

/// Wait for a stop. Once the sender is gone there is nobody left to ask for
/// one, and taking that for a stop would end a request that is on its way.
async fn stopped(stop: &mut watch::Receiver<bool>) {
    let abandoned = stop.wait_for(|v| *v).await.is_err();
    if abandoned {
        std::future::pending::<()>().await;
    }
}
/// The peer's input, all of which goes through here.
#[derive(Default)]
struct Inlet {
    ahead: Ahead,
    /// Recorded even if the deadline expires just as the read returns. Closing
    /// must not ask the stream for more input then.
    eof: bool,
}
impl Inlet {
    fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut (impl AsyncRead + Unpin),
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let held = self.ahead.take(buf);
        if held > 0 || self.eof {
            return Poll::Ready(Ok(held));
        }
        self.poll_stream(cx, stream, buf)
    }
    fn poll_stream(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut (impl AsyncRead + Unpin),
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read = ReadBuf::new(buf);
        let polled = std::task::ready!(Pin::new(stream).poll_read(cx, &mut read));
        // Only request input can turn a stream error into a 408. Writes,
        // shutdown and HTTP/2 output never select that response.
        polled.map_err(crate::time::of_stream)?;
        let n = read.filled().len();
        self.eof |= n == 0 && !buf.is_empty();
        Poll::Ready(Ok(n))
    }
    /// Ready once the peer has left. What it sends until then is kept, or
    /// dropped if there is too much of it, see [`Ahead::wants`].
    fn poll_gone(
        &mut self,
        cx: &mut Context<'_>,
        stream: &mut (impl AsyncRead + Unpin),
        owes: Option<u64>,
    ) -> Poll<Failed> {
        let mut block = [0; crate::DISCARD_BLOCK];
        let look = poll_fn(|cx| {
            for _ in 0..crate::PROBE_READS {
                if self.eof {
                    return Poll::Ready(drive::gone());
                }
                let n = self.ahead.wants(owes).min(block.len());
                if n == 0 {
                    // There is room once the application goes on, or it says
                    // that it wants no more.
                    return Poll::Pending;
                }
                match std::task::ready!(self.poll_stream(cx, stream, &mut block[..n])) {
                    // Now, and not at another turn that the application gets first.
                    Ok(0) => return Poll::Ready(drive::gone()),
                    Ok(n) => self.ahead.keep(&block[..n]),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => break,
                    Err(error) => return Poll::Ready(departed(error)),
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        // The application was polled before this, and may have used up the
        // budget of the task, every time. This has a bound of its own.
        std::pin::pin!(tokio::task::unconstrained(look)).poll(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Wire for Socket<'_, S> {
    fn cut(&self) -> Cut {
        Cut::Task(Arc::clone(&self.ends))
    }
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        let input = self.input(b, d).await;
        self.settle(input)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Deadline,
        shrink_at: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        let clock = self.cfg.transport.clocks.clock();
        // Empty lines can stay ready while the connection remains idle.
        // Check retention before each poll, including the first.
        if let Some(input) = within(clock, shrink_at, self.input(b, d)).await {
            return self.settle(input);
        }
        shrink();
        self.read(b, d).await
    }
    async fn write(&mut self, mut b: &[u8], d: Deadline) -> io::Result<()> {
        let clock = self.cfg.transport.clocks.clock();
        let stream = self.stream.as_mut().expect(HELD);
        // A sequence of ready partial writes can span the whole budget
        // without once returning Pending to the timer.
        while !b.is_empty() {
            let part = crate::blocking::endpoint::first(b);
            let n = timed(clock, self.total, d, |cx| {
                Pin::new(&mut *stream).poll_write(cx, part)
            })
            .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            b = &b[n..];
        }
        timed(clock, self.total, d, |cx| {
            Pin::new(&mut *stream).poll_flush(cx)
        })
        .await
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        let result = match self.end_output(goodbye).await {
            Err(error) if goodbye.ends_reply => {
                return Err(Failed::wire(error).during(Phase::Response));
            }
            Ok(Some(start)) => self.discard(goodbye.unread, start).await,
            ended => ended.map(drop),
        };
        // The server ends it itself then, as on the blocking servers. What
        // goes wrong with that is no failure of the connection's.
        if *self.stop.borrow() {
            return Ok(());
        }
        crate::failure::goodbye(result)
    }
    async fn handle<T>(
        &mut self,
        mut owes: impl FnMut(&Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        if self.cfg.on_disconnect != OnDisconnect::EndRequest {
            return Ok(work.await);
        }
        let mut work = std::pin::pin!(work);
        let stream = self.stream.as_mut().expect(HELD);
        poll_fn(|cx| {
            if let Poll::Ready(done) = work.as_mut().poll(cx) {
                return Poll::Ready(Ok(done));
            }
            let owes = owes(cx);
            let gone = self.inlet.poll_gone(cx, stream, owes);
            gone.map(Err)
        })
        .await
    }
    fn multiplexes(&self) -> bool {
        true
    }
    async fn multiplex(&mut self, start: h2::Start<'_>) -> Result<(), Failed> {
        h2::serve(&mut Line::new(self), start).await
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        Some(&mut self.inlet.ahead)
    }
    fn takes(&self, upgrade: &Upgrade) -> bool {
        // A listener has nobody to give a state to, and whoever drives a stream of its
        // own has not asked for any session to run.
        match upgrade {
            Upgrade::Tokio(_) => self.shared.is_some(),
            Upgrade::State(_) => self.shared.is_none(),
            Upgrade::Takeover(_) | Upgrade::Session(_) => false,
        }
    }
    fn phase(&mut self, phase: Phase) {
        *self.phase = phase;
    }
    fn stopping(&self) -> bool {
        *self.stop.borrow()
    }
    fn idle(&mut self, since: Instant) -> bool {
        self.place.enter(Stage::Idle(since))
    }
    fn resume(&mut self) {
        let _kept = self.place.head();
    }
    fn head(&mut self, head: bool) -> bool {
        self.head = head;
        if self.stopping() {
            return false;
        }
        if head {
            self.place.head()
        } else {
            self.place.enter(Stage::Busy)
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> drive::Runs for Socket<'_, S> {
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> Result<usize, Failed> {
        let clock = self.cfg.transport.clocks.clock();
        let end = Deadline::after(clock.now(), self.cfg.silence);
        if end.passed(clock.now()) {
            return Err(silent());
        }
        let watch = self.cfg.on_disconnect != OnDisconnect::Ignore;
        let stream = self.stream.as_mut().expect(HELD);
        let reader = r.reader();
        let beat = self.cfg.beat().filter(|_| reader.beats());
        let mut poll = |reader: &mut Reader, cx: &mut Context<'_>| {
            if let Poll::Ready(read) = futures_lite::AsyncRead::poll_read(Pin::new(reader), cx, b) {
                return Poll::Ready(read.map_err(Failed::application));
            }
            if !watch {
                return Poll::Pending;
            }
            // The body of the request is nobody's any more.
            let gone = self.inlet.poll_gone(cx, stream, Some(0));
            gone.map(Err)
        };
        let read = async {
            let Some(every) = beat else {
                return poll_fn(|cx| poll(reader, cx)).await;
            };
            loop {
                let tick = within(clock, Deadline::after(clock.now(), every), pending::<()>());
                // The source is polled before it, and may use up the budget of the
                // task every time. The timer would never be seen to end then.
                let tick = tokio::task::unconstrained(tick);
                let read = async { Some(poll_fn(|cx| poll(reader, cx)).await) };
                if let Some(read) = read
                    .or(async {
                        tick.await;
                        None
                    })
                    .await
                {
                    return read;
                }
                // However short that was, the source may be silent for too long.
                futures_lite::future::yield_now().await;
                reader.beat();
            }
        };
        let n = within(clock, end, read).await.ok_or_else(silent)??;
        if end.passed(clock.now()) {
            return Err(silent());
        }
        Ok(n)
    }
    fn alive(&self) -> Result<(), Cancelled> {
        connected(self.total, self.cfg.transport.clocks.now())
    }
}
/// The socket of an HTTP/2 connection, with what it waits for besides. Waiters
/// for a notification keep their place in the queue only while they live.
struct Line<'s, 'p, S> {
    socket: &'s mut Socket<'p, S>,
    stop: Pin<Box<dyn Future<Output = ()> + Send>>,
    evicted: Pin<Box<dyn Future<Output = ()> + Send>>,
    alarm: Alarm,
}
impl<'s, 'p, S> Line<'s, 'p, S> {
    fn new(socket: &'s mut Socket<'p, S>) -> Self {
        let (mut stop, wake) = (socket.stop.clone(), Arc::clone(&socket.place.wake));
        let alarm = alarm_of(socket.cfg.transport.clocks.clock());
        Self {
            socket,
            stop: Box::pin(async move { stopped(&mut stop).await }),
            evicted: Box::pin(async move { wake.notified().await }),
            alarm,
        }
    }
}
/// The connection has a bound of its own on how long it goes on. The budget of
/// its task may be used up by a request that is polled before the socket, every
/// time.
fn unbudgeted<T>(
    cx: &mut Context<'_>,
    poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Poll<io::Result<T>> {
    let polled = std::pin::pin!(tokio::task::unconstrained(poll_fn(poll))).poll(cx);
    straumr_time::poll_again(polled, cx)
}
impl<'p, S: AsyncRead + AsyncWrite + Unpin> h2::Link for Line<'_, 'p, S> {
    type Wire = Socket<'p, S>;
    fn wire(&mut self) -> &mut Self::Wire {
        self.socket
    }
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let Socket { inlet, stream, .. } = &mut *self.socket;
        let stream = stream.as_mut().expect(HELD);
        unbudgeted(cx, |cx| inlet.poll_read(cx, stream, buf))
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let data = crate::blocking::endpoint::first(data);
        let stream = self.socket.stream.as_mut().expect(HELD);
        unbudgeted(cx, |cx| Pin::new(&mut *stream).poll_write(cx, data))
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let stream = self.socket.stream.as_mut().expect(HELD);
        unbudgeted(cx, |cx| Pin::new(&mut *stream).poll_flush(cx))
    }
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        // Most ends move away with every frame. The timer stays as it is then, and goes off
        // too early once.
        if end < self.alarm.cutoff().end() {
            self.alarm.set(end);
        }
        loop {
            std::task::ready!(self.alarm.poll(cx));
            if self.alarm.cutoff().end() == end {
                return Poll::Ready(());
            }
            self.alarm.set(end);
        }
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.stop.as_mut().poll(cx)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.evicted.as_mut().poll(cx)
    }
    fn shared(&self) -> Option<h2::Shared> {
        self.socket.shared.clone()
    }
    fn report(&mut self, failed: Failed) -> Result<(), Failed> {
        *self.socket.ended = Some(if self.socket.shared.is_some() {
            self.socket.whose.failure(*self.socket.phase, failed);
            Ok(())
        } else {
            Err(failed)
        });
        Ok(())
    }
    fn excuse(&mut self, excused: bool) {
        let ended = &mut *self.socket.ended;
        if excused {
            ended.get_or_insert(Ok(()));
        } else if matches!(ended, Some(Ok(()))) {
            *ended = None;
        }
    }
    fn release(&mut self) {
        self.socket.ended.get_or_insert(Ok(()));
        self.socket.stream = None;
    }
}
/// How a connection of the listener ended without a failure.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ended {
    Served,
    /// By the server: another peer has the place, or it stopped during the
    /// handshake. That it took its time is no failure either.
    Cut,
}
/// What a connection borrows from whoever accepted it.
struct Host<'a> {
    total: Deadline,
    place: &'a Held,
    ends: Arc<Ends>,
    shared: Option<h2::Shared>,
    threads: &'a Threads,
    phase: &'a mut Phase,
    ended: &'a mut Ending,
    whose: Whose,
}
async fn connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: &Config,
    mut info: ContextInfo,
    host: Host<'_>,
) -> Result<Option<(Upgraded<S>, Upgrade)>, Failed> {
    let (_hold, rx) = watch::channel(false);
    let mut wire = Socket {
        stream: Some(stream),
        cfg,
        total: host.total,
        stop: info.shutdown.clone().unwrap_or(rx),
        place: host.place,
        ends: host.ends,
        shared: host.shared,
        head: true,
        inlet: Inlet::default(),
        whose: host.whose.clone(),
        phase: host.phase,
        ended: host.ended,
    };
    let served = drive::drive(&mut wire, app, cfg, &mut info, host.whose, host.threads);
    let result = served.await?;
    Ok(result.map(|(leftover, upgrade)| {
        let up = Upgraded {
            stream: wire.stream.expect(HELD),
            leftover,
            info,
        };
        (up, upgrade)
    }))
}
/// The clock that everything of a driver goes by: that of its runtime, if there is no other.
fn own_clock(cfg: &mut Config) -> Arc<dyn Clock> {
    let clock = &mut cfg.transport.clocks.monotonic;
    Arc::clone(clock.get_or_insert_with(|| Arc::new(TokioClock::current())))
}
/// Drive one stream of your own. Give it a Unix socket as a `runtime::UnixStream`, which finds
/// out if the client takes no more output and never will.
///
/// If the application has answered with [`Reply::upgrade`](super::Reply::upgrade), the
/// connection comes back once that is sent, with the state that the reply had.
///
/// What went wrong and was answered goes to `events`, for the connection that
/// `info` names. What ends the connection is returned, and nowhere else. A client that is
/// gone by the time the connection is closed has not failed, as with
/// [`blocking::serve_connection`](crate::blocking::serve_connection). Only a streamed
/// reply without a length to an HTTP/1.0 client needs that end, and has failed then in
/// [`Phase::Response`].
pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    mut cfg: Config,
    info: ContextInfo,
    events: EventSink,
) -> Result<Option<Handoff<S>>, ConnectionError> {
    let clock = own_clock(&mut cfg);
    // Nobody waits for the place of a connection without a listener.
    let place = Held::admit(Arc::default(), (info.id, info.listener), Arc::clone(&clock));
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    let (mut phase, mut ended) = (Phase::Setup, None);
    let stop = info.shutdown.clone();
    let total = Deadline::after(
        clock.now(),
        cfg.transport.connection_timeout.unwrap_or(Duration::MAX),
    );
    let ends = Arc::<Ends>::default();
    let served = bounded(
        &clock,
        total,
        &ends,
        |_| false,
        connection(
            stream,
            app,
            &cfg,
            info,
            Host {
                total,
                place: &place,
                ends: Arc::clone(&ends),
                shared: None,
                threads: &Threads::shared(),
                phase: &mut phase,
                ended: &mut ended,
                whose,
            },
        ),
    )
    .await;
    if let Some(ended) = ended {
        return ended.map(|()| None).map_err(|failed| failed.ended(phase));
    }
    let served = served.map(|up| up.map(|(up, upgrade)| (up, upgrade.into_state())));
    served.or_else(|unfinished| {
        let stopping = stop.is_some_and(|stop| *stop.borrow());
        match unfinished.failure(phase, stopping) {
            Some(failed) => Err(failed.ended(phase)),
            None => Ok(None),
        }
    })
}

impl App {
    /// Add a deadline for inner middleware, upload and handler work. Register
    /// after logging to let the logger observe a 503 on expiry, which
    /// [`Reply::timed_out`](super::Reply::timed_out) tells from any other. A
    /// returned response stream or upgraded session has its own lifetime. The
    /// filters around an answer to a failed upload run within the budget.
    ///
    /// It goes by the clock of the driver, or that of [`ContextInfo::clocks`] in a request made
    /// in the process.
    /// Both `web::blocking::Server` and `web::serve_connection` reject this
    /// app before serving, even for a zero budget: there the thread that would hear of
    /// the end of the time may be the one that waits for the upload, or runs a handler.
    /// Futures must yield. An interim Continue write has its own write deadline
    /// and can delay the timeout response. A running sync handler keeps its
    /// slot until it returns.
    pub fn request_timeout(&mut self, budget: Duration) {
        self.has_deadline = true;
        self.layer(move |req, next| async move {
            let clock = Arc::clone(&next.clock);
            let deadline = Deadline::after(clock.now(), budget);
            let (id, listener) = (req.info.id, req.info.listener);
            if !deadline.passed(clock.now())
                && let Some(reply) = within(&clock, deadline, next.run(req)).await
                && !deadline.passed(clock.now())
            {
                return reply;
            }
            // diagnostics only: a layer has no server, and `Reply::timed_out` tells the others.
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerRequestTimeout {
                id,
                listener
            });
            super::Reply::late()
        });
    }
}

/// A connection of the listener. Its task can be dropped in the middle of an
/// exchange, or of an upgrade, and reports that as the blocking servers do.
struct Running {
    whose: Whose,
    phase: Phase,
    ended: Ending,
    ends: Arc<Ends>,
    done: bool,
}
impl Drop for Running {
    fn drop(&mut self) {
        if !self.done && self.ended.is_none() && !waits(self.phase) {
            let cut = Cut::Task(Arc::clone(&self.ends));
            self.whose.failure(self.phase, cut.reason().into());
        }
    }
}

/// Cancellation ends admission just like a normal stop. Account for every
/// waiting socket and signal even workers that outlive the JoinSet.
struct StopOnDrop<'a, S> {
    server: &'a Server,
    stop: &'a watch::Sender<bool>,
    pending: AdmissionQueue<(S, Peer, usize, u64, Instant)>,
}

impl<S> Drop for StopOnDrop<'_, S> {
    fn drop(&mut self) {
        for (_, peer, listener, id, _) in self.pending.drain() {
            self.server.reject(id, peer, listener);
        }
        self.stop.send_replace(true);
    }
}

/// Says that the server ends if nobody else does: whatever runs it was dropped, or has
/// panicked. It goes after the tasks and the queue of the server.
struct Farewell {
    events: EventSink,
    told: bool,
}
impl Farewell {
    /// Whoever is left is cut off.
    fn force(&mut self) {
        if !std::mem::replace(&mut self.told, true) {
            self.events.emit(ListenerEvent::Stopping { forced: true });
        }
    }
    fn drained(&mut self, survivors: usize) {
        self.told = true;
        self.events.emit(ListenerEvent::Drained { survivors });
    }
}
impl Drop for Farewell {
    fn drop(&mut self) {
        self.force();
    }
}

/// Counts what a server has turned away or could not tell. Clones can outlive
/// the server, and do not keep its event channel open.
#[derive(Clone, Default)]
pub struct AdmissionStats(Arc<Counts>);

impl AdmissionStats {
    /// The number of this server in the process-wide diagnostics.
    pub fn server(&self) -> u64 {
        self.0.server()
    }
    /// Accepted sockets refused during admission, including queued ones
    /// discarded on shutdown.
    pub fn rejected(&self) -> u64 {
        self.0.rejected.load(Ordering::Relaxed)
    }
    /// The requests that there was no room for, see [`ListenerEvent::Refused`]. They are
    /// counted without a channel too.
    pub fn refused(&self) -> u64 {
        self.0.refused.load(Ordering::Relaxed)
    }
    /// Events that the channel of [`Server::with_events`] had no room or no
    /// receiver for.
    pub fn dropped_events(&self) -> u64 {
        self.0.dropped.load(Ordering::Relaxed)
    }
}

mod listener;
use listener::{Accepted, Listen, Setup, next_accept};
pub use listener::{Listener, Listeners};
mod stream;
#[cfg(unix)]
pub use straumr_time::UnixStream;
pub use stream::Stream;

/// Serves an [`App`] on listeners. A reply made with
/// [`Reply::takeover_tokio`](super::Reply::takeover_tokio) can take the connection over on
/// every one of them.
pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    /// First [`ContextInfo::listener`] number. Listeners are numbered in order.
    pub listener: usize,
    /// How long an idle thread of this server remains available for reuse.
    /// It runs offloaded synchronous handlers, layers and body sources; how
    /// many may run at once is the [`App`]'s
    /// [`max_workers`](App::max_workers), shared with every server of the app.
    pub worker_idle_timeout: Duration,
    admission_stats: AdmissionStats,
    events: EventSink,
}
impl Server {
    pub fn new(app: App) -> Self {
        let admission_stats = AdmissionStats(Arc::new(Counts::of_server()));
        Self {
            app: Arc::new(app),
            config: Config::default(),
            admission: crate::Admission::default(),
            listener: 0,
            worker_idle_timeout: crate::DEFAULT_WORKER_IDLE_TIMEOUT,
            events: EventSink::counting(Arc::clone(&admission_stats.0)),
            admission_stats,
        }
    }
    /// Check admission and the range of listener numbers for this many
    /// listeners. Zero workers can deliberately exclude synchronous work.
    /// A zero timeout expires immediately.
    pub fn validate(&self, count: usize) -> Result<(), InvalidSetting> {
        self.admission.validate_listeners(self.listener, count)
    }

    /// Attach a bounded channel for what goes wrong and for the end of the server, as on
    /// the blocking servers. A receiver that is slow or gone loses events, which
    /// [`AdmissionStats::dropped_events`] counts, and holds up nothing. The
    /// channel closes once the server is done, whatever the application still
    /// has of its requests. Only work on another thread that may still have a
    /// panic to report holds it open for longer, see
    /// [`EventSink`]. Give each server a channel of its own: an event that is not about a
    /// connection does not say whose it is.
    #[must_use]
    pub fn with_events(mut self, tx: SyncSender<ListenerEvent>) -> Self {
        self.events = self.events.with_channel(tx);
        self
    }
    fn reject(&self, id: u64, peer: Peer, listener: usize) {
        self.events.reject(id, peer, listener);
    }
    /// Obtain a live counter before transferring the server to its driver.
    pub fn admission_stats(&self) -> AdmissionStats {
        self.admission_stats.clone()
    }

    /// Serve any combination of HTTP and HTTPS listeners. Each TLS listener
    /// has its own acceptor.
    pub async fn serve(
        self,
        listeners: impl IntoIterator<Item = Listener>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            Listeners(listeners.into_iter().collect()),
            Security::Plain,
            shutdown,
            Accepted::open,
        )
        .await
    }

    /// Serve HTTP on one or more TCP sockets with a shared admission queue.
    pub async fn tcp(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            listeners.into(),
            Security::Plain,
            shutdown,
            |s: TcpStream, _| async { Ok(Ready::from(s)) },
        )
        .await
    }
    /// Serve HTTP over what `accept` makes of each TCP connection.
    ///
    /// The accept hook runs inside admission and may perform a TLS handshake.
    /// It must finish within `handshake_timeout`, and once `head_grace` is over
    /// its future can be dropped to make room for another peer. An error it returns is
    /// reported as [`Application`](crate::FailureCause::Application), unless its
    /// payload is a [`Cancelled`] or it is directly that of a TLS stream of
    /// straumr-tls. That is taken for the stream it makes of this socket, so
    /// wrap the error of any other. Return a Unix socket as a `runtime::UnixStream`.
    pub async fn tcp_with<S, H, F>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
        accept: H,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(TcpStream) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<S>> + Send,
    {
        let accept = Arc::new(accept);
        self.run(
            listeners.into(),
            Security::Hook,
            shutdown,
            move |s, handshake: Handshake| {
                let accept = Arc::clone(&accept);
                async move {
                    // What the hook does before its future counts as well.
                    let opening = async { accept(s).await.map_err(hooked) };
                    handshake.within(opening).await.map(Ready::from)
                }
            },
        )
        .await
    }
    /// Serve HTTPS. Handshakes take an admission slot, never hold up the
    /// accept loop and must finish within `handshake_timeout`. Keep a clone
    /// of the acceptor to swap its certificate later.
    #[cfg(feature = "tls")]
    pub async fn tls(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            listeners.into(),
            Security::Tls,
            shutdown,
            move |s, handshake: Handshake| handshake.open_tls(s, acceptor.clone()),
        )
        .await
    }
    #[cfg(unix)]
    pub async fn unix(
        self,
        listeners: impl Into<Listeners<tokio::net::UnixListener>>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            listeners.into(),
            Security::Plain,
            shutdown,
            |s: UnixStream, _| async { Ok(Ready::from(s)) },
        )
        .await
    }
    /// `security` is that of each listener that does not know its own.
    async fn run<L: Listen, S, H, F>(
        mut self,
        listeners: Listeners<L>,
        security: Security,
        shutdown: impl Future<Output = ()>,
        accept: H,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(L::Stream, Handshake) -> F + Send + Sync + 'static,
        F: Future<Output = Result<Ready<S>, Failed>> + Send,
    {
        let Listeners(listeners) = listeners;
        self.validate(listeners.len())?;
        let clock = own_clock(&mut self.config);
        let config = Arc::new(self.config.clone());
        let mut ending = Farewell {
            events: self.events.clone(),
            told: false,
        };
        let on = listeners.iter().enumerate();
        let on = on.map(|(index, l)| l.listens_on(self.listener + index, security));
        self.events.emit(ListenerEvent::Listening {
            listeners: on.collect(),
        });
        let mut tasks = Tasks::default();
        // Closed once no request has a task any more.
        let (alive, requests) = async_channel::bounded(1);
        let cut = Arc::new(OnceLock::new());
        let limit = self.admission.max_connections;
        let (stop, _) = watch::channel(false);
        let pressure = Arc::new(Pressure::default());
        pressure.lock().grace = self.admission.head_grace;
        // This loop alone gives places away. Others only make room.
        let free = || pressure.lock().free(limit);
        let accept = Arc::new(accept);
        let threads = Threads::of_server(self.worker_idle_timeout, self.events.weak());
        tokio::pin!(shutdown);
        let mut signal = StopOnDrop {
            server: &self,
            stop: &stop,
            pending: AdmissionQueue::new(self.admission, self.config.transport.connection_timeout),
        };
        let pending = &mut signal.pending;
        // None for a listener that failed for good. It keeps its index.
        let mut listeners: Vec<_> = listeners
            .into_iter()
            .map(|listener| Some((listener, AcceptBackoff::default())))
            .collect();
        let mut accepts: Vec<_> = listeners.iter().map(|_| Failing::default()).collect();
        let mut live = listeners.len();
        let mut cursor = 0;
        let mut alarm = alarm_of(&clock);
        let reject = |(_, peer, listener, id, _)| self.reject(id, peer, listener);
        let result = loop {
            let now = pending.expire(|| clock.now(), reject);
            let (evicted, next) = pressure.evict(pending.demand(), limit, now);
            self.events.evicted(&evicted);
            alarm.set(pending.next_deadline().min(next));
            // real-time: what the system had run out of comes back by its own.
            let now = Instant::now();
            let backoff = listeners
                .iter()
                .flatten()
                .filter_map(|(_, retry)| retry.until(now))
                .min();
            let backoff = backoff.map(|at| at.min(now + straumr_time::MAX_WAIT));
            let (stream, peer, listener, id, start) = tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                _ = tasks.join_next(&self.events), if !tasks.is_empty() => continue,
                _ = poll_fn(|cx| alarm.poll(cx)) => continue,
                _ = std::future::ready(()), if !pending.is_empty() && free() != 0 => {
                    let Some((stream, peer, listener, id, start)) = pending.admit(free(), || clock.now(), reject) else {
                        continue;
                    };
                    (stream, peer, listener, id, start)
                }
                _ = pressure.changed.notified() => continue,
                // Not the runtime's: that may be paused.
                _ = async { SystemClock.sleep_until(backoff.unwrap_or(now)).await }, if backoff.is_some() => continue,
                (index, next) = next_accept(&listeners, &mut cursor, now) => match next {
                    Ok((stream, peer)) => {
                        let (_, retry) = listeners[index].as_mut().expect("polled listener");
                        *retry = AcceptBackoff::default();
                        let listener = self.listener + index;
                        let start = clock.now();
                        let id = next_connection_id();
                        // After `start`: the report is none of the peer's time.
                        if let Some(event) = accepts[index].succeeded(Streak::Accept { listener }) {
                            self.events.emit(event);
                        }
                        if pending.is_empty() && free() != 0 {
                            (stream, peer, listener, id, start)
                        } else {
                            if pending.push(start, (stream, peer, listener, id, start)).is_err() {
                                self.reject(id, peer, listener);
                            }
                            continue;
                        }
                    }
                    Err(e) if crate::blocking::listener::retryable_accept(&e) => {
                        let (_, retry) = listeners[index].as_mut().expect("polled listener");
                        // real-time: as above.
                        retry.fail(Instant::now(), self.admission.accept_retry);
                        if accepts[index].failed() {
                            let listener = self.listener + index;
                            self.events.emit(ListenerEvent::AcceptRetry { listener, error: e });
                        }
                        continue;
                    }
                    Err(e) => {
                        let listener = self.listener + index;
                        // Close before reporting. The Linux test forces EINVAL
                        // by shutting down a clone, which itself stops connects
                        // even if the server keeps its descriptor.
                        listeners[index] = None;
                        self.events.emit(ListenerEvent::AcceptFailed { listener, kind: e.kind() });
                        // One broken socket does not take down the others.
                        // The event says that it is gone.
                        live -= 1;
                        if live == 0 {
                            break Err(crate::ListenerError::wrap(listener, "accept", e));
                        }
                        continue;
                    }
                },
            };
            self.events.accepted(id, listener);
            let mut rx = stop.subscribe();
            let info = ContextInfo {
                peer,
                id,
                listener,
                shutdown: Some(rx.clone()),
                ..ContextInfo::default()
            };
            let whose = Whose {
                events: self.events.weak(),
                ..info.whose()
            };
            let events = self.events.clone();
            let app = std::sync::Arc::<_>::clone(&self.app);
            let (cfg, clock) = (Arc::clone(&config), Arc::clone(&clock));
            let handshake = Handshake {
                clock: Arc::clone(&clock),
                budget: self.admission.handshake_timeout,
                #[cfg(feature = "tls")]
                http2: cfg.http2.is_some(),
            };
            // Before the task, which may be dropped without ever running.
            let place = Held::admit(Arc::clone(&pressure), (id, listener), Arc::clone(&clock));
            let accept = Arc::clone(&accept);
            let threads = Threads::clone(&threads);
            let ends = Arc::new(Ends {
                server: Arc::clone(&cut),
                ..Ends::default()
            });
            let alive = alive.clone();
            let tcp = self.config.transport.tcp;
            tasks.spawn((id, peer, listener), async move {
                let place = place;
                // For as long as there may be something to report.
                let _events = events;
                let mut running = Running {
                    whose,
                    phase: Phase::Setup,
                    ended: None,
                    ends: Arc::clone(&ends),
                    done: false,
                };
                let (phase, whose) = (&mut running.phase, &running.whose);
                let ended = &mut running.ended;
                let total = Deadline::after(
                    start,
                    cfg.transport.connection_timeout.unwrap_or(Duration::MAX),
                );
                let result = std::panic::AssertUnwindSafe(bounded(
                    &clock,
                    total,
                    &ends,
                    |ended| *ended == Ended::Cut,
                    async {
                        let setup = stream.setup(tcp, cfg.transport.write_timeout);
                        setup.map_err(Failed::wire)?;
                        *phase = Phase::Handshake;
                        // The hook goes no further once it is not wanted any more.
                        let ready = tokio::select! {
                            biased;
                            _ = stopped(&mut rx) => return Ok(Ended::Cut),
                            _ = place.wake.notified() => return Ok(Ended::Cut),
                            r = accept(stream, handshake) => r?,
                        };
                        // The handshake has a budget of its own, which may outlast
                        // the connection's. No request is served then.
                        if let Err(over) = connected(total, clock.now()) {
                            // It may have been called back meanwhile.
                            if *rx.borrow() || place.evicted() {
                                return Ok(Ended::Cut);
                            }
                            return Err(over.into());
                        }
                        #[cfg(feature = "tls")]
                        let info = ContextInfo {
                            tls: ready.tls,
                            ..info
                        };
                        let host = Host {
                            total,
                            place: &place,
                            ends: Arc::clone(&ends),
                            shared: Some(h2::Shared {
                                app: Arc::clone(&app),
                                alive,
                            }),
                            threads: &threads,
                            phase: &mut *phase,
                            ended,
                            whose: whose.clone(),
                        };
                        let served = connection(ready.stream, &app, &cfg, info, host).await?;
                        if let Some((up, upgrade)) = served {
                            connected(total, clock.now())?;
                            *phase = Phase::Upgrade;
                            let up = Upgraded {
                                stream: Stream::new(up.stream),
                                leftover: up.leftover,
                                info: up.info,
                            };
                            let done = upgrade.into_session()(up).await;
                            done.map_err(|e| Failed::callback(e).during(Phase::Upgrade))?;
                        } else if place.evicted() {
                            return Ok(Ended::Cut);
                        }
                        Ok(Ended::Served)
                    },
                ))
                // panic: reported, and dropped below.
                .catch_unwind()
                .await;
                running.done = true;
                match result {
                    Ok(Ok(_)) => {}
                    Ok(Err(Unfinished::Over)) if running.ended.is_some() => {}
                    Ok(Err(unfinished)) => {
                        let called_back = *rx.borrow() || place.evicted();
                        if let Some(failed) = unfinished.failure(running.phase, called_back) {
                            running.whose.failure(running.phase, failed);
                        }
                    }
                    Err(payload) => {
                        running.whose.panicked(running.phase);
                        discard(payload);
                    }
                }
            });
        };
        // Or the system goes on connecting peers for all of the drain time,
        // whom nobody will ever answer, and a successor cannot have the
        // address.
        drop(listeners);
        drop(signal);
        self.events.emit(ListenerEvent::Stopping { forced: false });
        let drained = Deadline::after(clock.now(), self.admission.drain_timeout);
        within(&clock, drained, async {
            while tasks.join_next(&self.events).await {}
        })
        .await;
        // Some may be done that nobody has looked at in time.
        while tasks.try_join_next(&self.events) {}
        if !tasks.is_empty() {
            ending.force();
            ending.drained(tasks.len());
            let _first = cut.set(Cancelled::DrainExpired);
            tasks.running.abort_all();
            while tasks.join_next(&self.events).await {}
        } else {
            ending.drained(0);
        }
        // Those of HTTP/2 were told to end with their connections. Whoever waits
        // for the server may take away what they use.
        drop(alive);
        let _closed = requests.recv().await;
        result
    }
}
/// The tasks of the connections, and whose each is: of one that has panicked nothing is left
/// but its number in the runtime.
#[derive(Default)]
struct Tasks {
    running: JoinSet<()>,
    whose: HashMap<tokio::task::Id, (u64, Peer, usize)>,
}
impl Tasks {
    fn len(&self) -> usize {
        self.running.len()
    }
    fn is_empty(&self) -> bool {
        self.running.is_empty()
    }
    fn spawn(
        &mut self,
        whose: (u64, Peer, usize),
        connection: impl Future<Output = ()> + Send + 'static,
    ) {
        let task = self.running.spawn(connection).id();
        self.whose.insert(task, whose);
    }
    /// Waits for the next that is over. False if there is none.
    async fn join_next(&mut self, events: &EventSink) -> bool {
        let joined = self.running.join_next_with_id().await;
        self.ended(joined, events)
    }
    fn try_join_next(&mut self, events: &EventSink) -> bool {
        let joined = self.running.try_join_next_with_id();
        self.ended(joined, events)
    }
    fn ended(
        &mut self,
        joined: Option<Result<(tokio::task::Id, ()), tokio::task::JoinError>>,
        events: &EventSink,
    ) -> bool {
        let Some(joined) = joined else {
            return false;
        };
        let task = match &joined {
            Ok((task, ())) => *task,
            Err(error) => error.id(),
        };
        let whose = self.whose.remove(&task);
        if let Err(error) = joined {
            // Or it was aborted.
            if error.is_panic() {
                let (id, peer, listener) = whose.unwrap_or_default();
                events.emit(ListenerEvent::TaskPanicked { id, peer, listener });
            }
            // With what it panicked with.
            discard(error);
        }
        true
    }
}
/// What an accept hook returned.
fn hooked(error: io::Error) -> Failed {
    #[cfg(feature = "tls")]
    if straumr_tls::tls::Error::of(&error).is_some()
        || straumr_tls::transport_error(&error).is_some()
    {
        return Failed::wire(error);
    }
    Failed::callback(error)
}
/// An accepted stream, after any handshake.
struct Ready<S> {
    stream: S,
    #[cfg(feature = "tls")]
    tls: Option<Arc<crate::tls::Info>>,
}
impl<S> From<S> for Ready<S> {
    fn from(stream: S) -> Self {
        Self {
            stream,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }
}
/// A bounded pipe for an event stream. The producer can select on shutdown and
/// may be quiet between two events: heartbeats are looked after, see
/// [`Reply::sse`](super::Reply::sse). Writes wait for downstream capacity.
pub fn sse() -> (tokio::io::DuplexStream, super::Reply) {
    use tokio_util::compat::TokioAsyncReadCompatExt;
    let (tx, rx) = tokio::io::duplex(super::drive::BLOCK);
    (tx, super::Reply::sse(rx.compat()))
}

/// A Unix socket removed at shutdown.
/// See [`blocking::Server::bind_unix`](super::blocking::Server::bind_unix) for directory
/// permissions, locking, stale socket replacement and binding errors.
#[cfg(unix)]
pub struct Local {
    listener: tokio::net::UnixListener,
    _file: super::local::SocketFile,
}
#[cfg(unix)]
impl Local {
    pub fn bind(path: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let (listener, file) = super::local::bind(path.into())?;
        if let Err(error) = listener.set_nonblocking(true) {
            drop(listener);
            return Err(error);
        }
        Ok(Self {
            listener: tokio::net::UnixListener::from_std(listener)?,
            _file: file,
        })
    }
    pub async fn serve(self, server: Server, stop: impl Future<Output = ()>) -> io::Result<()> {
        // Retire the path with the listener, before draining active requests.
        server.serve([Listener::Local(self)], stop).await
    }
}

#[cfg(test)]
use {
    crate::clock::{hand, system},
    straumr_test_support::AskedClock,
    tokio::time::timeout,
};

#[cfg(test)]
#[tokio::test]
async fn an_interruption_retries_inside_the_original_wait() {
    for expire in [false, true] {
        let mut attempts = 0;
        let until = hand::now() + Duration::from_secs(1);
        let result = timed(&hand::clock(), Deadline::NEVER, Deadline::at(until), |_| {
            attempts += 1;
            if attempts == 1 {
                if expire {
                    hand::set(until);
                }
                return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            }
            Poll::Ready(Ok(17))
        })
        .await;
        if expire {
            assert!(crate::time::is_expired(&result.unwrap_err()));
            assert_eq!(attempts, 1);
        } else {
            assert_eq!(result.unwrap(), 17);
            assert_eq!(attempts, 2);
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn lingering_never_reads_past_eof() {
    struct Input(&'static [u8], bool);
    impl AsyncRead for Input {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            assert!(!self.1, "read past EOF");
            self.1 = self.0.is_empty();
            let n = buf.remaining().min(self.0.len());
            buf.put_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            std::task::Poll::Ready(Ok(()))
        }
    }
    let input = Input(b"GET / HTTP/1.1\r\n", false);
    let mut response = Vec::new();
    let upgrade = serve_connection(
        tokio::io::join(input, &mut response),
        &App::default(),
        Config::default(),
        ContextInfo::default(),
        EventSink::default(),
    )
    .await
    .unwrap();
    assert!(upgrade.is_none());
    drop(upgrade);
    assert!(response.starts_with(b"HTTP/1.1 400 "));
}

/// A client that has ended its input, and what comes of the server's own end.
#[cfg(test)]
struct Gone {
    input: &'static [u8],
    /// Without one that end waits for ever.
    error: Option<fn() -> io::Error>,
    /// Has the server stop as it ends its output, which goes well then without an error.
    stop: Option<watch::Sender<bool>>,
    /// It has not ended its input, and says nothing more.
    stays: bool,
}
#[cfg(test)]
impl AsyncRead for Gone {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.stays && self.input.is_empty() {
            return Poll::Pending;
        }
        buf.put_slice(std::mem::take(&mut self.input));
        Poll::Ready(Ok(()))
    }
}
#[cfg(test)]
impl AsyncWrite for Gone {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(stop) = &self.stop {
            stop.send_replace(true);
        }
        match self.error {
            Some(error) => Poll::Ready(Err(error())),
            None if self.stays => Poll::Ready(Ok(())),
            None => Poll::Pending,
        }
    }
}
/// Its reply to HTTP/1.0 ends with the connection.
#[cfg(test)]
fn unmeasured() -> (App, &'static [u8]) {
    let mut app = App::default();
    app.route(crate::Method::GET, "/", crate::BodyLimit(0), |_| async {
        let response = crate::Response::new(crate::FinalStatus::OK);
        super::Reply::reader(response, None, &b"all of it"[..])
    });
    (app, b"GET / HTTP/1.0\r\n\r\n")
}

/// Nor is one that finds the client gone, whether there is a stop or not. What a reply
/// needs of it has failed in any case.
#[cfg(test)]
#[tokio::test]
async fn a_goodbye_that_fails_during_a_stop_is_no_failure() {
    let (app, old) = unmeasured();
    let errors: [(fn() -> io::Error, bool); 5] = [
        (|| io::ErrorKind::NotConnected.into(), true),
        (|| io::ErrorKind::ConnectionReset.into(), true),
        (|| io::ErrorKind::BrokenPipe.into(), true),
        (|| straumr_time::over(io::ErrorKind::TimedOut.into()), false),
        (|| io::ErrorKind::PermissionDenied.into(), false),
    ];
    for (error, left) in errors {
        // The stop is there from the start, or comes with the goodbye.
        for (stop, early, input) in [
            (false, false, &b""[..]),
            (true, true, b""),
            (true, false, b""),
            (false, false, old),
            (true, false, old),
        ] {
            let (sender, shutdown) = watch::channel(early);
            let info = ContextInfo {
                shutdown: Some(shutdown),
                ..ContextInfo::default()
            };
            let stream = Gone {
                input,
                error: Some(error),
                stop: stop.then_some(sender),
                stays: false,
            };
            let (tx, events) = std::sync::mpsc::sync_channel(4);
            let sink = EventSink::new(tx);
            let served = serve_connection(stream, &app, Config::default(), info, sink);
            let ended = served.await.err().map(|ended| ended.phase);
            let expected = if input.is_empty() {
                (!stop && !left).then_some(Phase::Linger)
            } else {
                Some(Phase::Response)
            };
            assert_eq!(ended, expected, "stop={stop} {early} {:?}", error());
            assert_eq!(events.try_iter().count(), 0);
        }
    }
}

/// The rest of an upload that nobody wants does not come. The server waits for that no
/// longer than it says, which is told unless it is on its way out.
#[cfg(test)]
#[tokio::test]
async fn a_stop_excuses_what_goes_wrong_behind_the_goodbye() {
    let app = App::default();
    for stop in [false, true] {
        let (sender, shutdown) = watch::channel(false);
        let info = ContextInfo {
            shutdown: Some(shutdown),
            ..ContextInfo::default()
        };
        let stream = Gone {
            input: b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\n",
            error: None,
            stop: stop.then_some(sender),
            stays: true,
        };
        let mut config = Config::default();
        config.transport.linger_timeout = Duration::from_millis(20);
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let served = serve_connection(stream, &app, config, info, EventSink::new(tx)).await;
        assert!(served.is_ok());
        let told: Vec<_> = events.try_iter().collect();
        if stop {
            assert!(told.is_empty(), "{told:?}");
        } else {
            let [ListenerEvent::Failure { phase, cause, .. }] = &told[..] else {
                panic!("{told:?}");
            };
            let expected = (Phase::Linger, crate::FailureCause::Timeout);
            assert_eq!((*phase, *cause), expected);
        }
    }
}

/// Whoever drops the task of a connection goes by its phase, and there is no error then.
#[cfg(test)]
#[tokio::test]
async fn a_reply_that_waits_for_its_end_is_not_over() {
    let (app, old) = unmeasured();
    let measured = b"GET /none HTTP/1.0\r\n\r\n";
    for (input, expected) in [(old, Phase::Response), (measured, Phase::Linger)] {
        let place = Held::admit(Arc::default(), (1, 0), system());
        let (mut phase, mut ended) = (Phase::Setup, None);
        let host = Host {
            total: Deadline::NEVER,
            place: &place,
            ends: Arc::default(),
            shared: None,
            threads: &Threads::shared(),
            phase: &mut phase,
            ended: &mut ended,
            whose: Whose::default(),
        };
        let stream = Gone {
            input,
            error: None,
            stop: None,
            stays: false,
        };
        let (info, cfg) = (ContextInfo::default(), Config::default());
        let serving = connection(stream, &app, &cfg, info, host);
        assert!(timeout(Duration::from_millis(50), serving).await.is_err());
        assert_eq!(phase, expected);
        assert_eq!(waits(phase), expected == Phase::Linger);
    }
}

/// The caller of `serve_connection` may have dropped its sender long ago. Only
/// a value it has sent is a stop.
#[cfg(test)]
#[tokio::test]
async fn a_shutdown_sender_that_is_gone_is_no_stop() {
    use tokio::io::{AsyncReadExt, duplex};
    const TIME: Duration = Duration::from_secs(5);
    for stop in [false, true] {
        let (sender, shutdown) = watch::channel(stop);
        drop(sender);
        let info = ContextInfo {
            shutdown: Some(shutdown),
            ..ContextInfo::default()
        };
        let (stream, mut peer) = duplex(4096);
        let app = App::default();
        let served = serve_connection(stream, &app, Config::default(), info, EventSink::default());
        let client = async move {
            let mut response = Vec::new();
            if !stop {
                // In two parts, so that the driver waits with half a head.
                peer.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
                tokio::task::yield_now().await;
                peer.write_all(b"Host: a\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            }
            peer.read_to_end(&mut response).await.unwrap();
            response
        };
        let both = async { tokio::join!(served, client) };
        let (served, response) = timeout(TIME, both).await.expect("it goes on");
        assert!(served.unwrap().is_none());
        if stop {
            assert!(response.is_empty());
        } else {
            assert!(response.starts_with(b"HTTP/1.1 404 "));
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_expiry_inside_a_handler_prevents_output() {
    use crate::{BodyLimit, FailureCause, FinalStatus, Method, Response};
    let mut cfg = Config::default();
    cfg.transport.clocks = hand::clocks();
    cfg.transport.connection_timeout = Some(Duration::from_secs(1));
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        hand::pass(Duration::from_secs(1));
        Response::new(FinalStatus::OK)
    });
    let mut output = Vec::new();
    let stream = tokio::io::join(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &mut output);
    let failed = serve_connection(
        stream,
        &app,
        cfg,
        ContextInfo::default(),
        EventSink::default(),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(failed.phase, Phase::Connection);
    assert_eq!(
        failed.cause,
        FailureCause::Cancelled(Cancelled::ConnectionDeadline)
    );
    assert!(output.is_empty());
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_expiry_while_pending_prevents_another_poll() {
    let end = Deadline::after(hand::now(), Duration::from_secs(1));
    let task = async {
        hand::pass(Duration::from_secs(1));
        tokio::task::yield_now().await;
        panic!("continued after deadline");
    };
    assert!(within(&hand::clock(), end, task).await.is_none());
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_cancelling_the_listener_signals_its_workers() {
    use crate::{BodyLimit, FinalStatus, Method, Response};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut app = App::default();
    app.blocking_route(Method::GET, "/", BodyLimit(0), move |req| {
        tx.try_send(req.info).unwrap();
        Response::new(FinalStatus::OK)
    });
    let serving = tokio::spawn(Server::new(app).tcp(listener, std::future::pending()));
    let mut peer = TcpStream::connect(addr).await.unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    let info = timeout(Duration::from_secs(5), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!info.stopping());
    serving.abort();
    assert!(serving.await.unwrap_err().is_cancelled());
    assert!(info.stopping());
}

#[cfg(test)]
#[tokio::test]
async fn web_driver_each_partial_write_spends_the_same_time() {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    struct Partial(usize);
    impl AsyncWrite for Partial {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            hand::pass(Duration::from_secs(1));
            Poll::Ready(Ok(1))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for total in [true, false] {
        let mut cfg = Config::default();
        cfg.transport.clocks = hand::clocks();
        let budget = Duration::from_secs(1);
        if total {
            cfg.transport.connection_timeout = Some(budget);
        } else {
            cfg.transport.write_timeout = budget;
        }
        let mut output = Partial(0);
        let stream = tokio::io::join(&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..], &mut output);
        let failed = serve_connection(
            stream,
            &App::default(),
            cfg,
            ContextInfo::default(),
            EventSink::default(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(output.0, 1);
        assert_eq!(
            failed.phase,
            if total {
                Phase::Connection
            } else {
                Phase::Response
            }
        );
    }
}

/// The stop comes while the clock is asked for the nth time after the request
/// has been read. The third time the application has it.
#[cfg(test)]
#[tokio::test]
async fn no_request_is_served_once_the_stop_is_there() {
    use crate::{BodyLimit, FinalStatus, Method, Response};
    use std::cell::{Cell, RefCell};
    thread_local! {
        static STOP: RefCell<Option<watch::Sender<bool>>> = const { RefCell::new(None) };
        /// How often to ask the clock until then, once the input is read.
        static ASKED: Cell<Option<u32>> = const { Cell::new(None) };
    }
    let clock = AskedClock::new(|| {
        if let Some(left) = ASKED.get() {
            ASKED.set(left.checked_sub(1));
            if left == 0 {
                STOP.with_borrow(|stop| stop.as_ref().unwrap().send_replace(true));
            }
        }
    });
    struct Input(&'static [u8], u32);
    impl AsyncRead for Input {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if !self.0.is_empty() {
                ASKED.set(Some(self.1));
            }
            buf.put_slice(std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }
    let good: &[u8] = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let bad: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
    for (input, asked, answered, failed) in [
        (good, 0, false, false),
        (good, 1, false, false),
        (good, 2, true, false),
        // Judged all the same.
        (bad, 0, false, true),
    ] {
        let (stop, shutdown) = watch::channel(false);
        STOP.set(Some(stop));
        let info = ContextInfo {
            shutdown: Some(shutdown),
            ..ContextInfo::default()
        };
        let mut cfg = Config::default();
        cfg.transport.clocks.monotonic = Some(clock.handle());
        let mut app = App::default();
        app.route(Method::GET, "/", BodyLimit(0), |_| async {
            Response::new(FinalStatus::OK)
        });
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let mut output = Vec::new();
        let stream = tokio::io::join(Input(input, asked), &mut output);
        let served = serve_connection(stream, &app, cfg, info, EventSink::new(tx)).await;
        assert!(served.is_ok());
        assert!(ASKED.get().is_none(), "the stop never came");
        assert_eq!(!output.is_empty(), answered, "{asked}");
        assert_eq!(events.try_iter().count(), usize::from(failed), "{asked}");
    }
}

/// Only the timer around a connection that waits gives way to a stop. Whoever
/// has a request keeps the time it was given, and what a stream says itself is
/// told, also if it looks like that.
#[cfg(test)]
#[test]
fn a_stop_hides_no_deadline_but_that_of_a_wait() {
    let over = || Unfinished::Over;
    for phase in [Phase::Handshake, Phase::Head, Phase::Linger] {
        assert!(over().failure(phase, true).is_none());
        assert!(over().failure(phase, false).is_some());
        let said = Unfinished::Failed(Cancelled::ConnectionDeadline.into());
        assert!(said.failure(phase, true).is_some());
    }
    for phase in [Phase::Handler, Phase::Body, Phase::Response, Phase::Upgrade] {
        let failed = over().failure(phase, true).unwrap();
        assert_eq!(failed.phase, Some(Phase::Connection));
    }
}

/// The line of an HTTP/2 connection asks to be called again after an
/// interruption, and passes none on.
#[cfg(test)]
#[tokio::test]
async fn an_interruption_is_no_error_to_http2() {
    use h2::Link as _;
    /// Every other call is interrupted.
    struct Fickle(bool);
    impl Fickle {
        fn call<T>(&mut self, done: T) -> Poll<io::Result<T>> {
            self.0 = !self.0;
            Poll::Ready(if self.0 {
                Err(io::ErrorKind::Interrupted.into())
            } else {
                Ok(done)
            })
        }
    }
    impl AsyncRead for Fickle {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let read = self.call(());
            if matches!(read, Poll::Ready(Ok(()))) {
                buf.put_slice(b"x");
            }
            read
        }
    }
    impl AsyncWrite for Fickle {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.call(data.len())
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.call(())
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let info = ContextInfo::default();
    let place = Held::admit(Arc::default(), (info.id, info.listener), system());
    let (_sender, stop) = watch::channel(false);
    let mut socket = Socket {
        stream: Some(Fickle(false)),
        cfg: &Config::default(),
        total: Deadline::NEVER,
        stop,
        place: &place,
        ends: Arc::default(),
        shared: None,
        head: true,
        inlet: Inlet::default(),
        whose: info.whose(),
        phase: &mut Phase::Head,
        ended: &mut None,
    };
    let mut line = Line::new(&mut socket);
    let mut buf = [0; 2];
    let calls = async {
        let wrote = poll_fn(|cx| line.poll_write(cx, b"ab")).await;
        assert_eq!(wrote.unwrap(), 2);
        poll_fn(|cx| line.poll_flush(cx)).await.unwrap();
        let read = poll_fn(|cx| line.poll_read(cx, &mut buf)).await;
        assert_eq!(read.unwrap(), 1);
    };
    // Whoever is interrupted is polled again without anybody else's doing.
    timeout(Duration::from_secs(5), calls).await.unwrap();
}

#[cfg(test)]
#[tokio::test]
async fn idle_buffers_expire_even_with_empty_lines_ready() {
    let info = ContextInfo::default();
    let place = Held::admit(Arc::default(), (info.id, info.listener), system());
    let (_sender, stop) = watch::channel(false);
    let mut socket = Socket {
        stream: Some(tokio::io::join(&b"\r\n"[..], tokio::io::sink())),
        cfg: &Config::default(),
        total: Deadline::NEVER,
        stop,
        place: &place,
        ends: Arc::default(),
        shared: None,
        head: true,
        inlet: Inlet::default(),
        whose: info.whose(),
        phase: &mut Phase::Head,
        ended: &mut None,
    };
    let mut shrunk = false;
    let mut buf = [0; 2];
    let n = socket
        .idle_read(
            &mut buf,
            Deadline::NEVER,
            Deadline::at(Instant::now()),
            &mut || {
                shrunk = true;
            },
        )
        .await
        .unwrap();
    assert_eq!(&buf[..n], b"\r\n");
    assert!(shrunk);
}

#[test]
fn listener_settings_use_the_last_number() {
    let mut server = Server::new(App::default());
    server.listener = usize::MAX;
    assert_eq!(server.validate(0), Err(InvalidSetting::NoListener));
    assert_eq!(server.validate(2), Err(InvalidSetting::ListenerNumbers));
    server.validate(1).unwrap();
    server.admission.accept_retry = Duration::ZERO;
    assert_eq!(server.validate(1), Err(InvalidSetting::NoAcceptRetry));
}
