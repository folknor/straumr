//! Tokio drivers. Shutdown closes the listeners, wakes idle readers and gives
//! active handlers and upgrades a shared drain budget.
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
    App, Config, ContextInfo, OnDisconnect, Peer, Reader, Source, Threads, Upgrade, Upgraded,
    Whose,
    ahead::Ahead,
    blocking::waits,
    drive::{self, Cut, Wire},
    h2,
};
use crate::{
    Cancelled, ConnectionError, EventSink, ListenerEvent, Phase,
    admission::{AcceptBackoff, AdmissionQueue, Demand, Places, Stage},
    failure::{CutShort, Failed, departed, silent},
    time::{Deadline, expired, left},
};
use futures_lite::FutureExt as _;
use std::{
    future::{Future, pending, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Notify, watch},
    task::JoinSet,
    time::timeout,
};

/// The places of a server, and what tells its accept loop of changes.
#[derive(Default)]
struct Pressure {
    places: Mutex<Places<Arc<Notify>>>,
    changed: Notify,
}

impl Pressure {
    fn lock(&self) -> MutexGuard<'_, Places<Arc<Notify>>> {
        self.places.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have connections make room for whoever waits. When to ask again, if
    /// those are not enough.
    fn evict(&self, demand: Option<Demand>, limit: usize, now: Instant) -> Deadline {
        let mut places = self.lock();
        let (victims, next) = places.evict(demand, limit, now);
        for &id in &victims {
            let wake = places.holder(id).expect("selected under registry lock");
            wake.notify_one();
        }
        drop(places);
        if !victims.is_empty() {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerEvicted {
                count: victims.len()
            });
        }
        next
    }
}

#[cfg(test)]
pub(super) fn evict_idle_connection() {
    let pressure = Arc::new(Pressure::default());
    let held = Held::admit(Arc::clone(&pressure), 1, Instant::now);
    let now = Instant::now();
    assert!(held.enter(Stage::Idle(now)));
    let mut pending = AdmissionQueue::new(crate::Admission::default(), None);
    pending.push(now, ()).unwrap();
    pressure.evict(pending.demand(), 1, now);
    assert!(held.evicted());
}

/// The place of a connection, from its admission until this is dropped.
struct Held {
    pressure: Arc<Pressure>,
    id: u64,
    clock: fn() -> Instant,
    /// Told once if the connection has to make room.
    wake: Arc<Notify>,
}

impl Held {
    fn admit(pressure: Arc<Pressure>, id: u64, clock: fn() -> Instant) -> Self {
        let wake = Arc::default();
        let now = clock();
        pressure.lock().admit(id, now, Arc::clone(&wake));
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
        let now = (self.clock)();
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
    cfg: Config,
    total: Deadline,
    stop: watch::Receiver<bool>,
    place: &'a Held,
    ends: Arc<Ends>,
    can_upgrade: bool,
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
        let (clock, head) = (self.cfg.transport.clocks.monotonic, self.head);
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
    async fn say_goodbye(&mut self, unread: bool) -> io::Result<()> {
        let stream = self.stream.as_mut().expect(HELD);
        if self.place.close() {
            // A goodbye that has to wait for the peer would hold the place.
            drop(futures_lite::future::poll_once(stream.shutdown()).await);
            return Ok(());
        }
        let start = (self.cfg.transport.clocks.monotonic)();
        let policy = crate::blocking::transport::Closing::new(
            self.cfg.transport,
            start,
            Deadline::NEVER,
            unread && !self.inlet.eof,
        );
        // Nobody wants it, and it is out of the peer's way.
        self.inlet.ahead.clear();
        timed(
            self.cfg.transport.clocks.monotonic,
            self.total,
            policy.end,
            |cx| Pin::new(&mut *stream).poll_shutdown(cx),
        )
        .await?;
        let Some((deadline, mut left)) = policy.discard else {
            return Ok(());
        };
        let mut buf = [0; crate::DISCARD_BLOCK];
        while left > 0 {
            let n = left.min(buf.len());
            match timed(
                self.cfg.transport.clocks.monotonic,
                self.total,
                deadline,
                |cx| self.inlet.poll_read(cx, stream, &mut buf[..n]),
            )
            .await
            {
                Ok(0) => return Ok(()),
                Ok(n) => left -= n,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(error) if crate::time::cancelled(&error).is_some() => return Err(error),
                Err(error) => {
                    self.whose.failure(Phase::Linger, Failed::wire(error));
                    return Ok(());
                }
            }
        }
        self.whose.linger_limit();
        Ok(())
    }
}
/// Run `task` until `end`, None if that came first. Check the configured
/// clock on every poll, including when both the task and timer wake up.
/// Tokio cannot arm a timer for the last instants of the clock, so a
/// distant end is waited for in steps. A timer that covered
/// all the time left is the end, whatever an injected clock says by then.
async fn within<T>(
    clock: fn() -> Instant,
    end: Deadline,
    task: impl Future<Output = T>,
) -> Option<T> {
    if end == Deadline::NEVER {
        return Some(task.await);
    }
    let mut task = std::pin::pin!(task);
    let mut guarded = std::future::poll_fn(|cx| {
        if end.passed(clock()) {
            return std::task::Poll::Ready(None);
        }
        task.as_mut().poll(cx).map(Some)
    });
    loop {
        let left = end.left(clock());
        let step = straumr_time::wait_step(left);
        match timeout(step, &mut guarded).await {
            Ok(done) => return done,
            Err(_) if step == left => return None,
            Err(_) => {}
        }
    }
}
fn connected(total: Deadline, now: Instant) -> Result<(), Cancelled> {
    if total.passed(now) {
        return Err(Cancelled::ConnectionDeadline);
    }
    Ok(())
}

async fn timed<T>(
    clock: fn() -> Instant,
    total: Deadline,
    d: Deadline,
    mut task: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<T> {
    // One poll of the connection can run the handler and any number
    // of immediately ready operations before the outer timer runs again.
    let now = clock();
    connected(total, now)?;
    left(d, now)?;
    // Retry inside the original wait.
    let work = poll_fn(|cx| {
        let polled = task(cx);
        retried(cx, polled)
    });
    let result = within(clock, d, work).await;
    let now = clock();
    connected(total, now)?;
    let result = result.ok_or_else(expired)??;
    left(d, now)?;
    Ok(result)
}
/// Have an interrupted call made again at the next poll. Even a stream that is
/// interrupted every time must yield to the timers and the stop signal.
fn retried<T>(cx: &Context<'_>, polled: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
    match polled {
        Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        result => result,
    }
}
/// The time a transport may take to become a stream of requests. Only one
/// that shakes hands spends it, so a plain connection cannot run out of it.
struct Handshake {
    clock: fn() -> Instant,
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
        let end = Deadline::after((self.clock)(), self.budget);
        let in_time = || left(end, (self.clock)()).map_err(Failed::wire);
        in_time()?;
        let opened = within(self.clock, end, opening).await;
        let opened = opened.ok_or_else(|| Failed::wire(expired()))??;
        in_time()?;
        Ok(opened)
    }
}
// One outer timer includes queueing, handshake, exchanges and any upgrade.
// A connection timeout aborts the operation even while a handler is pending.
// What is `settled` by then stays so, however late the clock is looked at.
async fn bounded<T>(
    clock: fn() -> Instant,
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
        Ok(done) if !settled(&done) && end.passed(clock()) => Err(Unfinished::Over),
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
        let clock = self.cfg.transport.clocks.monotonic;
        // Empty lines can stay ready while the connection remains idle.
        // Check retention before each poll, including the first.
        if let Some(input) = within(clock, shrink_at, self.input(b, d)).await {
            return self.settle(input);
        }
        shrink();
        self.read(b, d).await
    }
    async fn write(&mut self, mut b: &[u8], d: Deadline) -> io::Result<()> {
        let clock = self.cfg.transport.clocks.monotonic;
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
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        *self.phase = Phase::Linger;
        let result = self.say_goodbye(unread).await;
        // The server ends it itself then, as on the blocking servers. What
        // goes wrong with that is no failure of the connection's.
        if *self.stop.borrow() {
            return Ok(());
        }
        result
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
        self.can_upgrade && matches!(upgrade, Upgrade::State(_))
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
        let clock = self.cfg.transport.clocks.monotonic;
        let end = Deadline::after(clock(), self.cfg.silence);
        if end.passed(clock()) {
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
                let tick = within(clock, Deadline::after(clock(), every), pending::<()>());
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
        if end.passed(clock()) {
            return Err(silent());
        }
        Ok(n)
    }
    fn alive(&self) -> Result<(), Cancelled> {
        connected(self.total, (self.cfg.transport.clocks.monotonic)())
    }
}
/// The socket of an HTTP/2 connection, with what it waits for besides. Waiters
/// for a notification keep their place in the queue only while they live.
struct Line<'s, 'p, S> {
    socket: &'s mut Socket<'p, S>,
    stop: Pin<Box<dyn Future<Output = ()> + Send>>,
    evicted: Pin<Box<dyn Future<Output = ()> + Send>>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl<'s, 'p, S> Line<'s, 'p, S> {
    fn new(socket: &'s mut Socket<'p, S>) -> Self {
        let (mut stop, wake) = (socket.stop.clone(), Arc::clone(&socket.place.wake));
        Self {
            socket,
            stop: Box::pin(async move { stopped(&mut stop).await }),
            evicted: Box::pin(async move { wake.notified().await }),
            timer: None,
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
    retried(cx, polled)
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
        if end == Deadline::NEVER {
            return Poll::Pending;
        }
        let left = end.left((self.socket.cfg.transport.clocks.monotonic)());
        let at = tokio::time::Instant::now() + straumr_time::wait_step(left);
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        timer.as_mut().reset(at);
        timer.as_mut().poll(cx)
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
    can_upgrade: bool,
    shared: Option<h2::Shared>,
    threads: &'a Threads,
    phase: &'a mut Phase,
    ended: &'a mut Ending,
    whose: Whose,
}
async fn connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    mut info: ContextInfo,
    host: Host<'_>,
) -> Result<Option<Upgraded<S>>, Failed> {
    let (_hold, rx) = watch::channel(false);
    let mut wire = Socket {
        stream: Some(stream),
        cfg,
        total: host.total,
        stop: info.shutdown.clone().unwrap_or(rx),
        place: host.place,
        ends: host.ends,
        can_upgrade: host.can_upgrade,
        shared: host.shared,
        head: true,
        inlet: Inlet::default(),
        whose: host.whose.clone(),
        phase: host.phase,
        ended: host.ended,
    };
    let served = drive::drive(&mut wire, app, cfg, &mut info, host.whose, host.threads);
    let result = served.await?;
    Ok(result.map(|(leftover, upgrade)| Upgraded {
        stream: wire.stream.expect(HELD),
        leftover,
        state: upgrade.into_state(),
        info,
    }))
}
/// Drive one stream of your own.
///
/// What went wrong and was answered goes to `events`, for the connection that
/// `info` names. What ends the connection is returned, and nowhere else.
pub async fn serve_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    app: &App,
    cfg: Config,
    info: ContextInfo,
    events: EventSink,
) -> Result<Option<Upgraded<S>>, ConnectionError> {
    // Nobody waits for the place of a connection without a listener.
    let place = Held::admit(Arc::default(), info.id, cfg.transport.clocks.monotonic);
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    let (mut phase, mut ended) = (Phase::Setup, None);
    let stop = info.shutdown.clone();
    let clock = cfg.transport.clocks.monotonic;
    let total = Deadline::after(
        clock(),
        cfg.transport.connection_timeout.unwrap_or(Duration::MAX),
    );
    let ends = Arc::<Ends>::default();
    let served = bounded(
        clock,
        total,
        &ends,
        |_| false,
        connection(
            stream,
            app,
            cfg,
            info,
            Host {
                total,
                place: &place,
                ends: Arc::clone(&ends),
                can_upgrade: true,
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
    /// Requires a Tokio runtime with time enabled, including in-process calls.
    /// Both `web::blocking::Server` and `web::serve_connection` reject this
    /// app before serving, even for a zero budget.
    /// Futures must yield. An interim Continue write has its own write deadline
    /// and can delay the timeout response. A running sync handler keeps its
    /// slot until it returns.
    pub fn request_timeout(&mut self, budget: Duration) {
        self.needs_tokio_time = true;
        self.layer(move |req, next| async move {
            let clock = req.info.clocks.monotonic;
            let deadline = Deadline::after(clock(), budget);
            if !deadline.passed(clock())
                && let Some(reply) = within(clock, deadline, next.run(req)).await
                && !deadline.passed(clock())
            {
                return reply;
            }
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerRequestTimeout);
            let mut reply = super::Reply::from(super::sync::unavailable_response().close());
            reply.trouble().timed_out = true;
            reply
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

/// Counts what a server has turned away or could not tell. Clones can outlive
/// the server, and do not keep its event channel open.
#[derive(Clone, Default)]
pub struct AdmissionStats {
    rejected: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
}

impl AdmissionStats {
    /// Accepted sockets refused during admission, including queued ones
    /// discarded on shutdown.
    pub fn rejected(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }
    /// Events that the channel of [`Server::with_events`] had no room or no
    /// receiver for.
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

mod listener;
use listener::{Accepted, Io, Listen, Setup, next_accept};
pub use listener::{Listener, Listeners};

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
        Self {
            app: Arc::new(app),
            config: Config::default(),
            admission: crate::Admission::default(),
            listener: 0,
            worker_idle_timeout: crate::DEFAULT_WORKER_IDLE_TIMEOUT,
            admission_stats: AdmissionStats::default(),
            events: EventSink::default(),
        }
    }
    /// Check admission and the range of listener numbers for this many
    /// listeners. Zero workers can deliberately exclude synchronous work.
    /// A zero timeout expires immediately.
    pub fn validate(&self, count: usize) -> io::Result<()> {
        self.admission.validate_listeners(self.listener, count)
    }

    /// Attach a bounded channel for what goes wrong, as on the blocking
    /// servers. A receiver that is slow or gone loses events, which
    /// [`AdmissionStats::dropped_events`] counts, and holds up nothing. The
    /// channel closes once the server is done, whatever the application still
    /// has of its requests. Only work on another thread that may still have a
    /// panic to report holds it open for longer, see
    /// [`EventSink`].
    #[must_use]
    pub fn with_events(mut self, tx: SyncSender<ListenerEvent>) -> Self {
        self.events = EventSink::counting(tx, Arc::clone(&self.admission_stats.dropped));
        self
    }
    fn reject(&self, id: u64, peer: Peer, listener: usize) {
        let rejected = &self.admission_stats.rejected;
        let total = rejected.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        self.events.emit(ListenerEvent::Rejected {
            id,
            peer,
            listener,
            total,
        });
    }
    /// Obtain a live counter before transferring the server to its driver.
    pub fn admission_stats(&self) -> AdmissionStats {
        self.admission_stats.clone()
    }

    /// Serve any combination of HTTP and HTTPS listeners. Each TLS listener
    /// has its own acceptor. Use [`Self::tcp_with`] for typed upgrades.
    pub async fn serve(
        self,
        listeners: impl IntoIterator<Item = Listener>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<()> {
        self.run(
            Listeners(listeners.into_iter().collect()),
            shutdown,
            Accepted::open,
            None::<fn(Upgraded<Box<dyn Io>>) -> std::future::Ready<io::Result<()>>>,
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
            shutdown,
            |s: TcpStream, _| async { Ok(Ready::from(s)) },
            None::<fn(Upgraded<TcpStream>) -> std::future::Ready<io::Result<()>>>,
        )
        .await
    }
    /// The accept hook runs inside admission and may perform a TLS handshake.
    /// It must finish within `handshake_timeout`, and once `head_grace` is over
    /// its future can be dropped to make room for another peer. An error it returns is
    /// reported as [`Application`](crate::FailureCause::Application), unless its
    /// payload is a [`Cancelled`] or it is directly that of a TLS stream of
    /// straumr-tls. That is taken for the stream it makes of this socket, so
    /// wrap the error of any other.
    /// The upgrade callback owns the socket until it returns or drain expires.
    pub async fn tcp_with<S, H, F, U, G>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
        accept: H,
        upgrade: U,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(TcpStream) -> F + Send + Sync + 'static,
        F: Future<Output = io::Result<S>> + Send,
        U: Fn(Upgraded<S>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        let accept = Arc::new(accept);
        self.run(
            listeners.into(),
            shutdown,
            move |s, handshake: Handshake| {
                let accept = Arc::clone(&accept);
                async move {
                    // What the hook does before its future counts as well.
                    let opening = async { accept(s).await.map_err(hooked) };
                    handshake.within(opening).await.map(Ready::from)
                }
            },
            Some(upgrade),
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
        self.encrypted(listeners, acceptor, shutdown, None::<Never>)
            .await
    }
    /// HTTPS with upgrades. The callback owns the TLS stream and ends it with
    /// `AsyncWriteExt::shutdown`, or through its WebSocket. That also answers a
    /// client that has said goodbye:
    /// [`end_before_answer`](straumr_tls::TlsStream::end_before_answer) is set.
    #[cfg(feature = "tls")]
    pub async fn tls_with<U, G>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
        upgrade: U,
    ) -> io::Result<()>
    where
        U: Fn(Upgraded<crate::tls::AsyncStream>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        self.encrypted(listeners, acceptor, shutdown, Some(upgrade))
            .await
    }
    #[cfg(feature = "tls")]
    async fn encrypted<U, G>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        acceptor: crate::tls::Acceptor,
        shutdown: impl Future<Output = ()>,
        upgrade: Option<U>,
    ) -> io::Result<()>
    where
        U: Fn(Upgraded<crate::tls::AsyncStream>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        self.run(
            listeners.into(),
            shutdown,
            move |s, handshake: Handshake| handshake.open_tls(s, acceptor.clone()),
            upgrade,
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
            shutdown,
            |s: tokio::net::UnixStream, _| async { Ok(Ready::from(s)) },
            None::<fn(Upgraded<tokio::net::UnixStream>) -> std::future::Ready<io::Result<()>>>,
        )
        .await
    }
    async fn run<L: Listen, S, H, F, U, G>(
        self,
        listeners: Listeners<L>,
        shutdown: impl Future<Output = ()>,
        accept: H,
        upgrade: Option<U>,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(L::Stream, Handshake) -> F + Send + Sync + 'static,
        F: Future<Output = Result<Ready<S>, Failed>> + Send,
        U: Fn(Upgraded<S>) -> G + Send + Sync + 'static,
        G: Future<Output = io::Result<()>> + Send,
    {
        use straumr_diagnostics::{Event as Diagnostic, report};
        let Listeners(listeners) = listeners;
        self.validate(listeners.len())?;
        let mut tasks = JoinSet::new();
        // Closed once no request has a task any more.
        let (alive, requests) = async_channel::bounded(1);
        let cut = Arc::new(OnceLock::new());
        let limit = self.admission.max_connections;
        let (stop, _) = watch::channel(false);
        let pressure = Arc::new(Pressure::default());
        pressure.lock().grace = self.admission.head_grace;
        // This loop alone gives places away. Others only make room.
        let free = || pressure.lock().free(limit);
        let hooks = Arc::new((accept, upgrade));
        let threads = Threads::new(self.worker_idle_timeout);
        let mut id = 0u64;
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
        let mut live = listeners.len();
        let mut cursor = 0;
        let clock = self.config.transport.clocks.monotonic;
        let reject = |(_, peer, listener, id, _)| self.reject(id, peer, listener);
        let result = loop {
            let now = pending.expire(clock, reject);
            let next = pressure.evict(pending.demand(), limit, now);
            let next = next.step(clock());
            let wait = pending.next_deadline(now).into_iter().chain(next).min();
            let backoff = listeners
                .iter()
                .flatten()
                .filter_map(|(_, retry)| retry.remaining(now))
                .min();
            let (stream, peer, listener, id, start) = tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if joined.is_some_and(|result| result.is_err()) {
                        report!(Diagnostic::ServerTaskPanicked);
                    }
                    continue;
                },
                _ = tokio::time::sleep(wait.unwrap_or_default()), if wait.is_some() => continue,
                _ = std::future::ready(()), if !pending.is_empty() && free() != 0 => {
                    let Some((stream, peer, listener, id, start)) = pending.admit(free(), clock, reject) else {
                        continue;
                    };
                    (stream, peer, listener, id, start)
                }
                _ = pressure.changed.notified() => continue,
                _ = tokio::time::sleep(backoff.unwrap_or_default()), if backoff.is_some() => continue,
                (index, next) = next_accept(&listeners, &mut cursor, now) => match next {
                    Ok((stream, peer)) => {
                        let (_, retry) = listeners[index].as_mut().expect("polled listener");
                        *retry = AcceptBackoff::default();
                        let listener = self.listener + index;
                        let start = (self.config.transport.clocks.monotonic)();
                        id = id.wrapping_add(1);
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
                        if retry.fail(clock(), self.admission.accept_retry) {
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
            report!(Diagnostic::ServerAccepted { id, listener });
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
            let cfg = self.config;
            let handshake = Handshake {
                clock: cfg.transport.clocks.monotonic,
                budget: self.admission.handshake_timeout,
                #[cfg(feature = "tls")]
                http2: cfg.http2.is_some(),
            };
            // Before the task, which may be dropped without ever running.
            let place = Held::admit(Arc::clone(&pressure), id, clock);
            let hooks = std::sync::Arc::<_>::clone(&hooks);
            let threads = Threads::clone(&threads);
            let ends = Arc::new(Ends {
                server: Arc::clone(&cut),
                ..Ends::default()
            });
            let alive = alive.clone();
            let tcp = self.config.transport.tcp;
            tasks.spawn(async move {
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
                    clock,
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
                            r = (hooks.0)(stream, handshake) => r?,
                        };
                        // The handshake has a budget of its own, which may outlast
                        // the connection's. No request is served then.
                        if let Err(over) = connected(total, clock()) {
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
                            can_upgrade: hooks.1.is_some(),
                            shared: Some(h2::Shared {
                                app: Arc::clone(&app),
                                alive,
                            }),
                            threads: &threads,
                            phase: &mut *phase,
                            ended,
                            whose: whose.clone(),
                        };
                        if let Some(up) = connection(ready.stream, &app, cfg, info, host).await? {
                            connected(total, clock())?;
                            *phase = Phase::Upgrade;
                            // No handoff is taken without it.
                            if let Some(callback) = &hooks.1 {
                                let done = callback(up).await;
                                done.map_err(|e| Failed::callback(e).during(Phase::Upgrade))?;
                            }
                        } else if place.evicted() {
                            return Ok(Ended::Cut);
                        }
                        Ok(Ended::Served)
                    },
                ))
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
                    Err(_) => running.whose.panicked(running.phase),
                }
            });
        };
        // Or the system goes on connecting peers for all of the drain time,
        // whom nobody will ever answer, and a successor cannot have the
        // address.
        drop(listeners);
        drop(signal);
        report!(Diagnostic::ServerStopping { forced: false });
        let drained = Deadline::after(clock(), self.admission.drain_timeout);
        let ended = |result: Result<(), tokio::task::JoinError>| {
            if result.is_err() {
                report!(Diagnostic::ServerTaskPanicked);
            }
        };
        within(clock, drained, async {
            while let Some(result) = tasks.join_next().await {
                ended(result);
            }
        })
        .await;
        // Some may be done that nobody has looked at in time.
        while let Some(result) = tasks.try_join_next() {
            ended(result);
        }
        if !tasks.is_empty() {
            report!(Diagnostic::ServerStopping { forced: true });
            report!(Diagnostic::ServerDrained {
                survivors: tasks.len()
            });
            let _first = cut.set(Cancelled::DrainExpired);
            tasks.shutdown().await;
        } else {
            report!(Diagnostic::ServerDrained { survivors: 0 });
        }
        // Those of HTTP/2 were told to end with their connections. Whoever waits
        // for the server may take away what they use.
        drop(alive);
        let _closed = requests.recv().await;
        result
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
#[cfg(feature = "tls")]
type Never = fn(Upgraded<crate::tls::AsyncStream>) -> std::future::Ready<io::Result<()>>;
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
#[tokio::test]
async fn an_interruption_retries_inside_the_original_wait() {
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    for expire in [false, true] {
        let mut attempts = 0;
        let until = NOW.get() + Duration::from_secs(1);
        let result = timed(
            || NOW.get(),
            Deadline::NEVER,
            Deadline::at(until),
            |_| {
                attempts += 1;
                if attempts == 1 {
                    if expire {
                        NOW.set(until);
                    }
                    return Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
                }
                Poll::Ready(Ok(17))
            },
        )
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

/// The client is gone before the server closes.
#[cfg(test)]
#[tokio::test]
async fn a_goodbye_that_fails_during_a_stop_is_no_failure() {
    struct Gone;
    impl AsyncRead for Gone {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Gone {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
        }
    }
    for stop in [false, true] {
        let (_sender, shutdown) = watch::channel(stop);
        let info = ContextInfo {
            shutdown: Some(shutdown),
            ..ContextInfo::default()
        };
        let app = App::default();
        let served = serve_connection(Gone, &app, Config::default(), info, EventSink::default());
        let ended = served.await.err().map(|ended| ended.phase);
        assert_eq!(ended, (!stop).then_some(Phase::Linger));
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
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    let mut cfg = Config::default();
    cfg.transport.clocks.monotonic = || NOW.get();
    cfg.transport.connection_timeout = Some(Duration::from_secs(1));
    let mut app = App::default();
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        NOW.set(NOW.get() + Duration::from_secs(1));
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
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    let end = Deadline::after(NOW.get(), Duration::from_secs(1));
    let task = async {
        NOW.set(NOW.get() + Duration::from_secs(1));
        tokio::task::yield_now().await;
        panic!("continued after deadline");
    };
    assert!(within(|| NOW.get(), end, task).await.is_none());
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
    thread_local! {
        static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
    }
    struct Partial(usize);
    impl AsyncWrite for Partial {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            NOW.set(NOW.get() + Duration::from_secs(1));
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
        cfg.transport.clocks.monotonic = || NOW.get();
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
    fn clock() -> Instant {
        if let Some(left) = ASKED.get() {
            ASKED.set(left.checked_sub(1));
            if left == 0 {
                STOP.with_borrow(|stop| stop.as_ref().unwrap().send_replace(true));
            }
        }
        Instant::now()
    }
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
        cfg.transport.clocks.monotonic = clock;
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
    let place = Held::admit(Arc::default(), info.id, Instant::now);
    let (_sender, stop) = watch::channel(false);
    let mut socket = Socket {
        stream: Some(Fickle(false)),
        cfg: Config::default(),
        total: Deadline::NEVER,
        stop,
        place: &place,
        ends: Arc::default(),
        can_upgrade: false,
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
    let place = Held::admit(Arc::default(), info.id, Instant::now);
    let (_sender, stop) = watch::channel(false);
    let mut socket = Socket {
        stream: Some(tokio::io::join(&b"\r\n"[..], tokio::io::sink())),
        cfg: Config::default(),
        total: Deadline::NEVER,
        stop,
        place: &place,
        ends: Arc::default(),
        can_upgrade: false,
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
    for (count, field) in [(0, "at least one listener"), (2, "Server::listener")] {
        let error = server.validate(count).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(error.to_string().contains(field));
    }
    server.validate(1).unwrap();
    server.admission.accept_retry = Duration::ZERO;
    assert_eq!(
        server.validate(1).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}
