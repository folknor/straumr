//! An [`App`] on plain threads and `std` sockets, without an async runtime.
//!
//! A connection has a thread while it has work: a request, its upload, its
//! streamed reply, a session taken over. Synchronous handlers
//! ([`App::blocking_route`]) may block as they like. Async ones work too, as
//! long as they need no particular runtime. One that waits for more of its
//! upload has a second thread do that. Between requests, and before the
//! first, a connection waits on a readiness poller instead (epoll, kqueue, or
//! `poll` where neither exists) and costs its socket and its parked state.
//! So does a [`Reply::session`](super::Reply::session) between its events,
//! which suits many mostly idle WebSockets. Finished threads wait a while for
//! the next connection that has work before they end.
//! Async response sources, including compressed writers on workers, have
//! a per-read [`Config::silence`] budget.
//!
//! ```no_run
//! use std::{io, net::TcpListener, time::Duration};
//! use straumr_server::{BodyLimit, Response, web::{App, Request, blocking::Server}};
//!
//! fn store(req: Request) -> io::Result<Response> {
//!     let mut file = std::fs::File::create("upload")?;
//!     io::copy(&mut req.body.blocking(), &mut file)?;
//!     Ok(Response::new(straumr_server::FinalStatus::NO_CONTENT))
//! }
//!
//! fn main() -> io::Result<()> {
//!     let mut app = App::default();
//!     app.permissive_cors();
//!     app.blocking_route(straumr_server::Method::PUT, "/file", BodyLimit(1 << 30), store);
//!     app.blocking_route(straumr_server::Method::GET, "/hello/:name", BodyLimit(0), |req| {
//!         Response::text(straumr_server::FinalStatus::OK, req.param("name").unwrap().as_str())
//!     });
//!     let mut server = Server::new(app)
//!         .tcp(TcpListener::bind("127.0.0.1:8080")?)
//!         .tcp(TcpListener::bind("[::1]:8080")?);
//!     server.admission.max_connections = 128;
//!     server.admission.drain_timeout = Duration::from_secs(5);
//!     let stop = server.shutdown_handle();
//!     std::thread::spawn(move || {
//!         let _ = io::stdin().read_line(&mut String::new());
//!         stop.shutdown();
//!     });
//!     server.serve()?;
//!     Ok(())
//! }
//! ```
//!
//! A stop closes idle connections and lets requests in progress finish within
//! `drain_timeout`. Long replies and upgraded sessions see it through
//! [`ContextInfo::stopping`] and [`ContextInfo::wait_stop`]. What is left then
//! has its socket shut. Running code cannot be interrupted otherwise.
use super::{
    App, Body, Config, ContextInfo, Reply, Request, Source, Upgrade, Upgraded,
    body::Feed,
    drive::{Wire, drive},
    park::{Poller, Times},
};
use crate::{
    ServerConn,
    blocking::{
        BodyError, Cancelled, ListenerEvent, Phase, ShutdownHandle, StopToken, Stream as _,
        endpoint::{self, Security},
        listener::{Events, Listen, Origin, Slot},
        transport::{Socket, Transport},
    },
    exchange::{UploadPump, UploadState, UploadStep},
    time::Deadline,
};
use futures_lite::Stream as _;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::{
    future::Future,
    io::{self, ErrorKind, Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll, Wake, Waker, ready},
    thread,
    time::{Duration, Instant},
};

/// Serves an [`App`] on any number of listeners, which share its limits and
/// its shutdown.
pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    /// How long an idle thread of this server remains available for reuse.
    /// One setting for every thread the server runs work on: connections the
    /// poller hands over and offloaded synchronous work alike.
    pub worker_idle_timeout: Duration,
    /// Delay before retrying poll failures or deferred worker dispatch, and
    /// between two looks at a connection the poller cannot watch. A day at
    /// most.
    pub poll_retry: crate::NonZeroDuration,
    places: Vec<endpoint::Source>,
    #[cfg(unix)]
    files: Vec<super::local::SocketFile>,
    events: Events,
}

impl Server {
    pub fn new(app: App) -> Self {
        Self {
            app: Arc::new(app),
            config: Config::default(),
            admission: crate::Admission::default(),
            worker_idle_timeout: Duration::from_secs(10),
            poll_retry: crate::NonZeroDuration::new(crate::ACCEPT_RETRY).unwrap(),
            places: Vec::new(),
            #[cfg(unix)]
            files: Vec::new(),
            events: Events::default(),
        }
    }

    /// Also serve HTTP on this listener.
    #[must_use]
    pub fn tcp(mut self, listener: TcpListener) -> Self {
        self.places
            .push(endpoint::Source::Tcp(listener, Security::Plain));
        self
    }

    /// Also serve HTTPS on this listener. Handshakes take an admission slot
    /// and run on the connection's thread within `handshake_timeout`. Keep a
    /// clone of the acceptor to swap its certificate later.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(mut self, listener: TcpListener, acceptor: crate::tls::Acceptor) -> Self {
        self.places
            .push(endpoint::Source::Tcp(listener, Security::Tls(acceptor)));
        self
    }

    /// Also serve HTTP on this Unix socket. Its path is left alone.
    #[cfg(unix)]
    #[must_use]
    pub fn unix(mut self, listener: UnixListener) -> Self {
        self.places.push(endpoint::Source::Unix(listener));
        self
    }

    /// Bind a Unix socket in an operator-controlled path and remove it on
    /// shutdown. The parent must be owned by the server user or root and
    /// permit writes only by its owner. A socket file no listener serves
    /// (left by a crash) is replaced; a live listener's path is `AddrInUse`,
    /// and any other file is `AlreadyExists` and left alone. A path that
    /// somebody has replaced since binding is not removed at the end.
    #[cfg(unix)]
    pub fn bind_unix(mut self, path: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let (listener, file) = super::local::bind(path.into())?;
        self.files.push(file);
        Ok(self.unix(listener))
    }

    /// Attach a bounded channel for diagnostics. A slow consumer loses events
    /// and blocks nothing.
    #[must_use]
    pub fn with_events(mut self, tx: SyncSender<ListenerEvent>) -> Self {
        self.events.tx = Some(tx);
        self
    }

    /// Take this before serving, to stop the server from another thread.
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.events.stop.clone()
    }

    /// Serve until stopped, then drain. Returns the number of connections
    /// whose handler was still running when the drain time ended.
    pub fn serve(self) -> io::Result<usize> {
        if self.places.is_empty() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "the server needs at least one listener",
            ));
        }
        #[cfg(unix)]
        let _files = self.files;
        self.events
            .stop
            .initialize_clock(self.config.transport.clocks.monotonic);
        let threads = super::Threads::new(self.worker_idle_timeout);
        let (poller, watcher) = Poller::start(
            self.config.transport.clocks.monotonic,
            super::Threads::clone(&threads),
            self.poll_retry.get(),
        )?;
        let told = Arc::downgrade(&poller);
        self.events.stop.on_stop(move || {
            if let Some(poller) = told.upgrade() {
                poller.stopping();
            }
        });
        // An evicted connection that waits on the poller runs again and sees
        // that it is closing, whether or not its shut socket reads as ready.
        let told = Arc::downgrade(&poller);
        self.events.stop.on_evict(move |id| {
            if let Some(poller) = told.upgrade() {
                poller.notify(id);
            }
        });
        let worker = Arc::new(Worker {
            poller: std::sync::Arc::<_>::clone(&poller),
            threads,
            app: self.app,
            config: self.config,
            admission: self.admission,
            stop: StopToken::new(self.events.stop.clone()),
        });
        let result = Listen {
            sources: self.places,
            events: self.events,
            transport: self.config.transport,
            admission: self.admission,
        }
        .serve(move |slot, origin| {
            let connection = worker.start(slot, origin);
            move || connection.run()
        });
        poller.finish();
        drop(watcher.join());
        result
    }
}

struct Worker {
    poller: Arc<Poller>,
    /// The poller's threads, also lent to offloaded work.
    threads: super::Threads,
    app: Arc<App>,
    config: Config,
    admission: crate::Admission,
    stop: StopToken,
}

impl Worker {
    /// A connection that was just admitted, to be run on its first thread. It
    /// holds the slot itself from here on, wherever it goes.
    fn start(self: &Arc<Self>, slot: &Arc<Slot>, origin: Origin) -> Exec {
        let cell = Arc::new(ParkCell::default());
        let (worker, owned, inner) = (
            std::sync::Arc::<_>::clone(self),
            std::sync::Arc::<_>::clone(slot),
            std::sync::Arc::<_>::clone(&cell),
        );
        let future = Box::pin(async move {
            if let Err(error) = worker.run(&owned, origin, &inner).await {
                let phase = owned.current();
                // Cutting a handshake short is part of stopping.
                if phase != Phase::Handshake || !owned.woken() {
                    owned.failure(phase, error);
                }
            }
        });
        Exec {
            future,
            cell,
            poller: std::sync::Arc::<_>::clone(&self.poller),
            slot: std::sync::Arc::<_>::clone(slot),
        }
    }

    async fn run(&self, slot: &Arc<Slot>, origin: Origin, cell: &ParkCell) -> io::Result<()> {
        let link = Socket::open(
            slot,
            self.config.transport,
            self.admission,
            origin.start,
            self.config.silence,
        )?;
        let (total, read_slice) = (link.total(), link.io.read_slice());
        let mut info = ContextInfo {
            peer: origin.peer,
            id: slot.id,
            listener: origin.source,
            #[cfg(feature = "tokio")]
            shutdown: None,
            stop: Some(self.stop.clone()),
            #[cfg(feature = "tls")]
            tls: link.stream.info().cloned(),
            ..ContextInfo::default()
        };
        let mut wire = Direct {
            link: Some(link),
            head: true,
            cell,
            idle_buffer_timeout: self.config.idle_buffer_timeout,
        };
        let done = drive(&mut wire, &self.app, self.config, &mut info, &self.threads).await?;
        let Some((leftover, upgrade)) = done else {
            return Ok(());
        };
        let link = wire.link.take().expect("returned by the exchange");
        slot.phase(Phase::Upgrade);
        link.remaining()?;
        let mut stream = Stream {
            link,
            read: READ_TIMEOUT,
            write: self.config.transport.write_timeout,
            told: false,
            read_slice,
            waits: true,
        };
        let up = |stream: Stream| Upgraded {
            stream,
            leftover,
            state: Box::new(()),
            info,
        };
        match upgrade {
            Upgrade::Takeover(session) => session(up(stream)),
            Upgrade::Session(open) => {
                stream.waits = false;
                let rung = Arc::new(AtomicBool::new(false));
                let notify = Notify {
                    key: slot.id,
                    rung: std::sync::Arc::<_>::clone(&rung),
                    poller: Arc::downgrade(&self.poller),
                };
                let session = open(up(stream), notify)?;
                let clock = self.config.transport.clocks.monotonic;
                let drain = self.admission.drain_timeout;
                parked(slot, session, rung, cell, (total, clock, drain)).await
            }
            Upgrade::State(_) => unreachable!("refused before the 101"),
        }
    }
}

/// Call a session whenever it has something to do, and park it in between.
/// It holds the stream, so the time of the connection is watched here as well.
async fn parked(
    slot: &Slot,
    mut session: Box<dyn Session>,
    rung: Arc<AtomicBool>,
    cell: &ParkCell,
    (end, clock, drain): (Deadline, fn() -> Instant, Duration),
) -> io::Result<()> {
    let mut event = Event::Readable;
    let mut told = false;
    // What there is to tell without waiting, whatever a wake was for.
    let due = |told: &mut bool| {
        if !*told && slot.stopping() {
            *told = true;
            Some(Event::Stopping)
        } else {
            rung.swap(false, Ordering::AcqRel)
                .then_some(Event::Notified)
        }
    };
    let in_time = || {
        slot.remaining(drain)?;
        if end.passed(clock()) {
            slot.phase(Phase::Connection);
            return Err(Cancelled::ConnectionDeadline);
        }
        Ok(())
    };
    loop {
        in_time()?;
        if let Next::Close = session.on(event)? {
            return Ok(());
        }
        event = if let Some(event) = due(&mut told) {
            event
        } else {
            // The call took its time. No need to find another thread to say so.
            in_time()?;
            let ask = Ask {
                times: Times {
                    wake: None,
                    end: end.instant(),
                },
                rung: Some(std::sync::Arc::<_>::clone(&rung)),
                told,
            };
            Parking(cell, Some(ask)).await;
            due(&mut told).unwrap_or(Event::Readable)
        };
    }
}

/// What a parked session is called for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The peer sent something, or went away. The first call is one of
    /// these too, for what came with the upgrade. Now and then there is
    /// nothing to read after all.
    Readable,
    /// Somebody rang its [`Notify`].
    Notified,
    /// The server is stopping: say goodbye. Reads and writes work until the
    /// drain time ends. It comes once.
    Stopping,
}

/// What a parked session wants next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// Wait for the next [`Event`] without a thread. Return it only once a
    /// read has said [`WouldBlock`](ErrorKind::WouldBlock): what was read
    /// already and not handled yet waits too.
    Wait,
    /// Done. Dropping the session closes the socket, so close the protocol
    /// first.
    Close,
}

/// A connection kept by [`Reply::session`](super::Reply::session). Each call
/// runs on a thread of the server and may block, as a handler may.
pub trait Session: Send + 'static {
    fn on(&mut self, event: Event) -> io::Result<Next>;
}
impl<F: FnMut(Event) -> io::Result<Next> + Send + 'static> Session for F {
    fn on(&mut self, event: Event) -> io::Result<Next> {
        self(event)
    }
}

/// Have a parked session called with [`Event::Notified`], from any thread:
/// to push it a message, say.
#[derive(Clone)]
pub struct Notify {
    key: u64,
    rung: Arc<AtomicBool>,
    poller: Weak<Poller>,
}
impl Notify {
    /// The call follows soon, or right after the one in progress. Rings that
    /// come close together may be told as one.
    pub fn notify(&self) {
        self.rung.store(true, Ordering::Release);
        if let Some(poller) = self.poller.upgrade() {
            poller.notify(self.key);
        }
    }
}

/// What a connection that waits asks of its executor.
struct Ask {
    times: Times,
    /// Whatever ended the wait before it began: this was rung, or the
    /// connection was woken by a stop or an eviction it has not been `told` of.
    rung: Option<Arc<AtomicBool>>,
    told: bool,
}
#[derive(Default)]
struct ParkCell(Mutex<Option<Ask>>);
impl ParkCell {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Ask>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
/// Pending once, while the connection waits on the poller, which then hands
/// it to a thread again.
struct Parking<'a>(&'a ParkCell, Option<Ask>);
impl Future for Parking<'_> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        match self.1.take() {
            Some(ask) => {
                *self.0.lock() = Some(ask);
                Poll::Pending
            }
            None => Poll::Ready(()),
        }
    }
}

/// How long a read of a connection taken over may take unless told otherwise.
const READ_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

/// Runs a connection on whatever thread it has. A wait for the socket parks
/// it, and the thread goes. Any other wait, such as an async handler's, keeps
/// the thread, as `block_on` does.
struct Exec {
    future: Pin<Box<dyn Future<Output = ()> + Send>>,
    cell: Arc<ParkCell>,
    poller: Arc<Poller>,
    // Dropped last, like the reference of every worker.
    slot: Arc<Slot>,
}
pub(super) struct Signal {
    thread: thread::Thread,
    woken: AtomicBool,
}
impl Signal {
    pub(super) fn here() -> Arc<Self> {
        Arc::new(Self {
            thread: thread::current(),
            woken: AtomicBool::new(false),
        })
    }
    /// Whether it was woken since the last time this was asked.
    pub(super) fn take(&self) -> bool {
        self.woken.swap(false, Ordering::AcqRel)
    }
}
impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        self.thread.unpark();
    }
}
impl Exec {
    /// The connection owns the thread for as long as this takes, so its
    /// synchronous code may run in place.
    fn run(self) {
        super::sync::scoped(|_| self.advance());
    }
    fn advance(mut self) {
        let signal = Signal::here();
        let waker = Waker::from(std::sync::Arc::<_>::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        loop {
            if self.future.as_mut().poll(&mut cx).is_ready() {
                return;
            }
            let ask = self.cell.lock().take();
            if let Some(Ask { times, rung, told }) = ask {
                let poller = std::sync::Arc::<_>::clone(&self.poller);
                let (id, handle) = (self.slot.id, self.slot.handle());
                poller.park(
                    id,
                    self.slot.socket().clone(),
                    times,
                    Box::new(move |_| self.run()),
                );
                // Whoever came before the registration found nobody to wake.
                // By now another thread may have the connection, and at worst
                // it is woken once for nothing.
                if rung.is_some_and(|rung| rung.load(Ordering::Acquire))
                    || (!told && handle.woken(id))
                {
                    poller.notify(id);
                }
                return;
            }
            if !signal.take() {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerExecutorFallback {
                    id: self.slot.id,
                });
                loop {
                    thread::park();
                    if signal.take() {
                        break;
                    }
                }
            }
        }
    }
}

/// The wire of a connection whose thread may block. During an exchange the
/// request body holds the link.
struct Direct<'a> {
    link: Option<Socket<Transport>>,
    head: bool,
    cell: &'a ParkCell,
    idle_buffer_timeout: Duration,
}
impl Direct<'_> {
    fn link(&mut self) -> &mut Socket<Transport> {
        self.link.as_mut().expect("returned by the exchange")
    }
    fn slot(&self) -> &Slot {
        self.link.as_ref().expect("returned by the exchange").slot()
    }
}
impl Wire for Direct<'_> {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        let result = self.link().read(b, d);
        if self.head && self.slot().woken() {
            return Ok(0);
        }
        result
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        let mut shrink_at = Deadline::after(self.link().now(), self.idle_buffer_timeout);
        loop {
            let write = self.link().write_timeout();
            let result = self.link().try_read(b, d, write);
            if self.head && self.slot().woken() {
                return Ok(0);
            }
            // An error comes before the time: a connection that is over is
            // not to be answered.
            let result = result?;
            let now = self.link().now();
            crate::time::left(d, now)?;
            if let Some(n) = result {
                return Ok(n);
            }
            if shrink_at.passed(now) {
                shrink();
                shrink_at = Deadline::NEVER;
            }
            let ask = Ask {
                times: Times {
                    wake: shrink_at.instant(),
                    end: d.min(self.link().total()).instant(),
                },
                rung: None,
                told: false,
            };
            Parking(self.cell, Some(ask)).await;
        }
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.link().write(b, d)
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        self.link().close(unread)
    }
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> io::Result<usize> {
        if let Source::Blocking(reader) = r {
            loop {
                match reader.read(b) {
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    result => return result,
                }
            }
        }
        self.link().pull(r, b)
    }
    async fn exchange(
        &mut self,
        c: &mut ServerConn,
        app: &App,
        cfg: Config,
        mut req: Request,
        state: Arc<UploadState>,
    ) -> io::Result<Reply> {
        let expect = req.head.view().expects_continue();
        let upload = Upload {
            link: self.link.take().expect("returned by the exchange"),
            conn: std::mem::take(c),
            pump: cfg.pump(&state, expect),
            state: Arc::clone(&state),
            rest: Vec::new(),
            at: 0,
            ended: false,
            broken: None,
        };
        let lease = Lease(Arc::new(Lent {
            upload: Mutex::new(Some(upload)),
            state: Arc::clone(&state),
        }));
        let borrowed = Borrowed {
            lent: Arc::clone(&lease.0),
            threads: req.threads.clone().unwrap_or_else(super::Threads::shared),
            whose: (&req.info).into(),
            waiting: None,
        };
        req.body = Body::new(Box::new(borrowed), state);
        let reply = app.serve(req, self.leave()).await;
        let upload = lease.recall().expect("lent above");
        self.link = Some(upload.link);
        *c = upload.conn;
        match upload.broken {
            Some(error) => Err(error),
            None => Ok(reply),
        }
    }
    fn inline(&self) -> bool {
        true
    }
    fn takes(&self, upgrade: &Upgrade) -> bool {
        matches!(upgrade, Upgrade::Takeover(_) | Upgrade::Session(_))
    }
    fn upload_failure(&self, _: &ContextInfo, error: &BodyError) {
        self.slot().upload_failure(error);
    }
    fn failure(&self, _: &ContextInfo, phase: Phase, error: io::Error) {
        self.slot().failure(phase, error);
    }
    fn phase(&mut self, phase: Phase) {
        self.slot().phase(phase);
    }
    fn stopping(&self) -> bool {
        self.slot().woken()
    }
    fn head(&mut self, head: bool) -> bool {
        self.head = head;
        self.slot().transition(head)
    }
    fn idle(&mut self, since: Option<Instant>) {
        self.slot().idle(since);
    }
}

/// A connection in the middle of a request body.
struct Upload {
    link: Socket<Transport>,
    conn: ServerConn,
    pump: UploadPump,
    state: Arc<UploadState>,
    /// What the last read had no room for.
    rest: Vec<u8>,
    at: usize,
    ended: bool,
    /// The transport failed, so there is nobody to answer.
    broken: Option<io::Error>,
}
impl Upload {
    fn fail(&self, failure: BodyError) -> io::Error {
        self.state.fail(failure)
    }
    fn lost(&mut self, phase: Phase, error: io::Error) {
        // A cancellation has named its own phase already.
        if !crate::exchange::cancelled(&error) {
            self.link.slot().phase(phase);
        }
        self.broken = Some(error);
    }
    /// None if the peer has to be waited for, which [`wait`](Self::wait) does,
    /// here or elsewhere.
    fn read(&mut self, out: &mut [u8]) -> Option<io::Result<usize>> {
        if self.ended || out.is_empty() {
            return Some(Ok(0));
        }
        if self.state.closed() {
            return Some(Err(ErrorKind::UnexpectedEof.into()));
        }
        if let Some(error) = &self.broken {
            return Some(Err(error.kind().into()));
        }
        if let Some(failure) = self.state.failure() {
            return Some(Err(failure.error()));
        }
        if self.at < self.rest.len() {
            let n = out.len().min(self.rest.len() - self.at);
            out[..n].copy_from_slice(&self.rest[self.at..self.at + n]);
            self.at += n;
            return Some(Ok(n));
        }
        loop {
            match self.pump.poll(&mut self.conn, self.link.now()) {
                Err(e) => return Some(Err(self.fail(e))),
                Ok(UploadStep::Data([])) => {}
                Ok(UploadStep::Data(bytes)) => {
                    let n = out.len().min(bytes.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    self.rest.clear();
                    self.rest.extend_from_slice(&bytes[n..]);
                    self.at = 0;
                    return Some(Ok(n));
                }
                Ok(UploadStep::End) => {
                    self.ended = true;
                    return Some(Ok(0));
                }
                Ok(UploadStep::Read(_) | UploadStep::Continue(_)) => return None,
            }
        }
    }
    /// Get the parser more input, blocking. The next [`read`](Self::read)
    /// finds that, or the failure. What this takes is counted from here, not
    /// from when it was found necessary.
    fn wait(&mut self) {
        while !self.state.closed() {
            let start = self.link.now();
            match self.pump.need(start) {
                Err(e) => drop(self.fail(e)),
                Ok(UploadStep::Continue(d)) => {
                    let Some(sent) = self.state.interim(&mut self.pump, &mut self.conn) else {
                        return;
                    };
                    if let Err(e) = sent.and_then(|out| self.link.write(&out, d)) {
                        self.lost(Phase::Continue, e);
                    } else {
                        continue;
                    }
                }
                Ok(UploadStep::Read(d)) => self.receive(start, d),
                Ok(UploadStep::Data(_) | UploadStep::End) => unreachable!("not a need"),
            }
            return;
        }
    }
    fn receive(&mut self, start: Instant, end: Deadline) {
        let buf = self.conn.read_buf();
        let result = if buf.is_empty() {
            Err(io::Error::other("parser input full"))
        } else {
            let given_up = std::cell::Cell::new(false);
            let gone = || {
                self.state.closed().then(|| {
                    given_up.set(true);
                    ErrorKind::UnexpectedEof.into()
                })
            };
            let result = self.link.read_unless(buf, end, &gone);
            if given_up.get() {
                // The handler is done. The connection is not, unlike after an
                // error of the socket's own at the same moment.
                return;
            }
            result
        };
        self.pump
            .waited(self.link.now().saturating_duration_since(start));
        match result {
            Ok(0) => self.conn.feed_eof(),
            Ok(n) => {
                self.conn.commit(n);
            }
            Err(e) if crate::exchange::phase_timeout(&e) => drop(self.fail(BodyError::read(e))),
            Err(e) => self.lost(Phase::Body, e),
        }
    }
}

struct Lent {
    upload: Mutex<Option<Upload>>,
    state: Arc<UploadState>,
}
impl Lent {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Upload>> {
        self.upload.lock().unwrap_or_else(|poisoned| {
            // Bytes may be gone from the socket that never got to the parser,
            // so nothing that follows them can be trusted.
            self.upload.clear_poison();
            let mut upload = poisoned.into_inner();
            if let Some(upload) = &mut *upload {
                upload.lost(
                    Phase::Body,
                    io::Error::other("a read of the upload panicked"),
                );
            }
            upload
        })
    }
}
/// Takes the connection back when the handler is done or unwinds. A body that
/// outlives its handler then fails, also in the middle of a read.
struct Lease(Arc<Lent>);
impl Lease {
    /// Whoever waits for the peer notices within a read slice that the state
    /// is closed. Output that has begun is finished first, within its own
    /// time: half a Continue or half a TLS record would end the connection.
    fn recall(&self) -> Option<Upload> {
        self.0.state.close();
        self.0.lock().take()
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.recall();
    }
}
/// The body's side of a [`Lent`] connection. Whoever polls it may be the
/// thread of a runtime, or drive something else besides, a timeout for one,
/// so a poll never waits for the peer. It has a thread of the server do that.
/// The connection's own would not do: a synchronous handler may be holding it
/// until this very body has been read somewhere else.
///
/// That thread takes no place under the app's worker limit, as the
/// connection's takes none. At most one waits for each connection, which
/// admission bounds, and a refusal would break off an upload half way.
struct Borrowed {
    lent: Arc<Lent>,
    threads: super::Threads,
    whose: super::sync::Whose,
    /// Closed as soon as a thread that waits for the peer is done. Nobody
    /// else touches the connection until then, the lock would block.
    waiting: Option<Pin<Box<async_channel::Receiver<()>>>>,
}
impl Feed for Borrowed {
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        blocks: bool,
    ) -> Poll<io::Result<usize>> {
        loop {
            if let Some(waiting) = &mut self.waiting {
                ready!(waiting.as_mut().poll_next(cx));
                self.waiting = None;
            }
            if let Some(upload) = &mut *self.lent.lock() {
                if let Some(result) = upload.read(buf) {
                    return Poll::Ready(result);
                }
                if blocks {
                    upload.wait();
                    continue;
                }
            } else {
                return Poll::Ready(Err(ErrorKind::UnexpectedEof.into()));
            }
            let thread = self.threads.reserve().map_err(|error| {
                super::sync::no_thread(self.whose, &error);
                io::Error::other(error)
            })?;
            let (done, waiting) = async_channel::bounded(1);
            let lent = Arc::clone(&self.lent);
            thread.run(Box::new(move || {
                if let Some(upload) = &mut *lent.lock() {
                    upload.wait();
                }
                // The lock is free by now, for whoever this wakes.
                drop(done);
            }));
            self.waiting = Some(Box::pin(waiting));
        }
    }
}

/// An upgraded connection, on TCP, TLS or a Unix socket. It keeps its
/// admission slot until it is dropped, also on another thread.
///
/// When the server stops, one read of a session that took over returns
/// [`ErrorKind::TimedOut`] early. Look at [`ContextInfo::stopping`] after a
/// timeout and say goodbye: later reads and writes work until the drain time
/// ends. A parked session gets [`Event::Stopping`] for that, and its reads
/// return [`ErrorKind::WouldBlock`] at once when nothing has arrived.
///
/// Whatever returns `TimedOut` can be tried again. A connection that is over,
/// by `connection_timeout` for one, returns
/// [`ErrorKind::ConnectionAborted`] or what the system says. It is over as
/// well if TLS could not send a record in time, or a parked session anything:
/// nobody would tell the session when the peer reads again.
///
/// Dropping it closes the socket without a TLS close_notify. Call
/// [`close`](Self::close) first.
pub struct Stream {
    link: Socket<Transport>,
    read: Duration,
    write: Duration,
    told: bool,
    read_slice: Duration,
    /// False in a parked session, whose reads never wait for input.
    waits: bool,
}
impl Stream {
    /// Bound every later read. The default is a day, and [`Duration::MAX`] is
    /// no limit. A parked session's reads wait for nothing to arrive, so this
    /// is not for them.
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read = timeout;
    }
    /// Bound every later write and the close, and what TLS has to send in a
    /// read of a parked session. The default is the server's
    /// `transport.write_timeout`.
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write = timeout;
    }
    /// End the write side, with close_notify on TLS. Reading remains possible.
    pub fn close(&mut self) -> io::Result<()> {
        self.output(|stream, left| stream.finish_writing(left))
    }
    /// What it has sent counts, however late it is.
    fn output<T>(
        &self,
        mut op: impl FnMut(&mut &Transport, Duration) -> io::Result<T>,
    ) -> io::Result<T> {
        let end = Deadline::after(self.link.now(), self.write);
        let left = || self.link.io.left(end);
        crate::time::retry(left, |left| {
            op(&mut &self.link.stream, left).map_err(|error| self.link.io.blame(error))
        })
        .map_err(|error| {
            if !self.waits && crate::time::is_expired(&error) {
                return io::Error::new(ErrorKind::ConnectionAborted, error);
            }
            crate::time::for_application(error)
        })
    }
}
impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.waits {
            let result = self.link.try_read(buf, Deadline::NEVER, self.write);
            return result
                .map_err(crate::time::for_application)?
                .ok_or(ErrorKind::WouldBlock.into());
        }
        let (link, told) = (&self.link, &mut self.told);
        let end = Deadline::after(link.now(), self.read);
        crate::time::retry(
            || {
                // Asked first: an abort is a stop too, and must not pass for
                // one that leaves time to say goodbye.
                let stopping = !*told && link.slot().stopping();
                let outer = link.remaining()?;
                if stopping {
                    *told = true;
                    return Err(crate::time::expired());
                }
                Ok(crate::time::left(end, link.now())?.min(outer))
            },
            |left| match (&mut &link.stream).read_within(buf, left.min(self.read_slice), left) {
                // The server may have cut it off itself.
                Ok(0) => link.remaining().map(|_| 0).map_err(Into::into),
                Ok(n) => Ok(n),
                Err(error) => Err(link.io.blame(error)),
            },
        )
        .map_err(crate::time::for_application)
    }
}
impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.output(|stream, left| stream.write_within(data, left))
    }
    fn flush(&mut self) -> io::Result<()> {
        self.output(|stream, left| stream.flush_within(left))
    }
}
