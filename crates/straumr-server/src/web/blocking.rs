//! An [`App`] on plain threads and `std` sockets, without an async runtime.
//!
//! A connection has a thread while it has work: a request, its upload, its
//! streamed reply, a session taken over. Synchronous handlers
//! ([`App::blocking_route`]) may block as they like. Async ones work too, as
//! long as they need no particular runtime. Between requests, and before the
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
//! use straumr_server::{Response, web::{App, Request, blocking::Server}};
//!
//! fn store(req: Request) -> io::Result<Response> {
//!     let mut file = std::fs::File::create("upload")?;
//!     io::copy(&mut req.body.blocking(), &mut file)?;
//!     Ok(Response::new(204))
//! }
//!
//! fn main() -> io::Result<()> {
//!     let mut app = App::default();
//!     app.permissive_cors();
//!     app.blocking_route("PUT", "/file", 1 << 30, store);
//!     app.blocking_route("GET", "/hello/:name", 0, |req| {
//!         Response::text(200, req.param("name").unwrap())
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
    App, Body, Config, ContextInfo, Peer, Reply, Request, Source, Upgrade, Upgraded,
    drive::{Meter, Wire, drive},
    park::{Poller, Reason},
};
#[cfg(feature = "tls")]
use crate::blocking::adapter::Transport;
use crate::{
    BodyFraming, ServerConn, ServerEvent,
    blocking::{
        Deadline, ListenerEvent, Phase, ShutdownHandle, StopToken, Stream as _,
        adapter::Link,
        endpoint::{self, Endpoint},
        listener::{Bound, Events, Listen, Origin, Slot},
    },
};
use futures_lite::AsyncRead;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::{
    future::Future,
    io::{self, ErrorKind, Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicBool, AtomicU16, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::{Duration, Instant},
};

struct Place {
    source: endpoint::Source,
    #[cfg(feature = "tls")]
    tls: Option<crate::tls::Acceptor>,
}
impl Place {
    fn plain(source: endpoint::Source) -> Self {
        Self {
            source,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }
}

/// Serves an [`App`] on any number of listeners, which share its limits and
/// its shutdown.
pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    pub tcp: crate::TcpOptions,
    pub admission: crate::Admission,
    /// How long an idle thread of this server remains available for reuse.
    /// One setting for every thread the server runs work on: connections the
    /// poller hands over and offloaded synchronous work alike.
    pub worker_idle_timeout: Duration,
    /// Delay before retrying poll failures or deferred worker dispatch.
    pub poll_retry: Duration,
    places: Vec<Place>,
    #[cfg(unix)]
    files: Vec<super::local::SocketFile>,
    events: Events,
}

impl Server {
    pub fn new(app: App) -> Self {
        Self {
            app: Arc::new(app),
            config: Config::default(),
            tcp: crate::TcpOptions::default(),
            admission: crate::Admission::default(),
            worker_idle_timeout: Duration::from_secs(10),
            poll_retry: crate::clock::ACCEPT_RETRY,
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
            .push(Place::plain(endpoint::Source::Tcp(listener)));
        self
    }

    /// Also serve HTTPS on this listener. Handshakes take an admission slot
    /// and run on the connection's thread within `handshake_timeout`. Keep a
    /// clone of the acceptor to swap its certificate later.
    #[cfg(feature = "tls")]
    #[must_use]
    pub fn tls(mut self, listener: TcpListener, acceptor: crate::tls::Acceptor) -> Self {
        self.places.push(Place {
            source: endpoint::Source::Tcp(listener),
            tls: Some(acceptor),
        });
        self
    }

    /// Also serve HTTP on this Unix socket. Its path is left alone.
    #[cfg(unix)]
    #[must_use]
    pub fn unix(mut self, listener: UnixListener) -> Self {
        self.places
            .push(Place::plain(endpoint::Source::Unix(listener)));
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
        self.events.stop.initialize_clock(self.config.clock);
        if self.config.read_slice.is_zero() || self.poll_retry.is_zero() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let threads = super::Threads::new(self.worker_idle_timeout);
        let (poller, watcher) = Poller::start(
            self.config.clock,
            super::Threads::clone(&threads),
            self.poll_retry,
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
            #[cfg(feature = "tls")]
            handshake: self.admission.handshake_timeout,
            drain: self.admission.drain_timeout,
            stop: StopToken::new(self.events.stop.clone()),
            #[cfg(feature = "tls")]
            acceptors: self.places.iter().map(|p| p.tls.clone()).collect(),
        });
        let bound = self.places.into_iter().map(|place| Bound {
            #[cfg(feature = "tls")]
            tls: place.tls.is_some(),
            #[cfg(not(feature = "tls"))]
            tls: false,
            source: place.source,
        });
        let result = Listen {
            sources: bound.collect(),
            events: self.events,
            tcp: self.tcp,
            write_timeout: self.config.write_timeout,
            admission: self.admission,
        }
        .serve(move |slot, origin| worker.start(slot, origin));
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
    #[cfg(feature = "tls")]
    handshake: Duration,
    drain: Duration,
    stop: StopToken,
    #[cfg(feature = "tls")]
    acceptors: Vec<Option<crate::tls::Acceptor>>,
}

impl Worker {
    /// Serve a connection that was just admitted, on its first thread.
    fn start(self: &Arc<Self>, slot: &Arc<Slot>, origin: Origin) {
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
            key: slot.id,
        }
        .run(None);
    }

    async fn run(&self, slot: &Arc<Slot>, origin: Origin, cell: &ParkCell) -> io::Result<()> {
        let link = Link::plain(slot, &self.config, self.drain, origin.start);
        #[cfg(feature = "tls")]
        let link = match &self.acceptors[origin.source] {
            Some(acceptor) => link.secure(acceptor, self.handshake)?,
            None => link,
        };
        let info = ContextInfo {
            clock: Some(self.config.clock),
            peer: origin.peer.map_or(Peer::Unix, Peer::Tcp),
            id: slot.id,
            listener: origin.source,
            #[cfg(feature = "tokio")]
            shutdown: None,
            stop: Some(self.stop.clone()),
            #[cfg(feature = "tls")]
            tls: match &link.stream {
                Transport::Tls(stream) => Some(std::sync::Arc::<_>::clone(stream.info())),
                Transport::Plain(_) => None,
            },
        };
        let mut wire = Direct {
            link: Some(link),
            head: true,
            cell,
            idle_buffer_timeout: self.config.idle_buffer_timeout,
            silence: self.config.silence,
            read_slice: self.config.read_slice.min(crate::clock::MAX_OS_TIMEOUT),
        };
        let done = drive(
            &mut wire,
            &self.app,
            self.config,
            info.clone(),
            true,
            &self.threads,
        )
        .await?;
        let Some((leftover, upgrade)) = done else {
            return Ok(());
        };
        slot.phase(Phase::Upgrade);
        let mut stream = Stream {
            link: wire.link.take().expect("returned by the exchange"),
            read: crate::clock::MAX_OS_TIMEOUT,
            write: self.config.write_timeout,
            told: false,
            read_slice: self.config.read_slice.min(crate::clock::MAX_OS_TIMEOUT),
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
                parked(slot, session, rung, cell).await
            }
            Upgrade::State(_) => unreachable!("refused before the 101"),
        }
    }
}

/// Call a session whenever it has something to do, and park it in between.
async fn parked(
    slot: &Slot,
    mut session: Box<dyn Session>,
    rung: Arc<AtomicBool>,
    cell: &ParkCell,
) -> io::Result<()> {
    let mut event = Event::Readable;
    let mut told = false;
    loop {
        if let Next::Close = session.on(event)? {
            return Ok(());
        }
        if !told && slot.stopping() {
            told = true;
            event = Event::Stopping;
            continue;
        }
        if rung.swap(false, Ordering::AcqRel) {
            event = Event::Notified;
            continue;
        }
        let ask = Ask {
            socket: slot.socket().clone(),
            deadline: None,
            rung: Some(std::sync::Arc::<_>::clone(&rung)),
        };
        event = match Parking::new(cell, ask).await {
            Reason::Stopping if !told => {
                told = true;
                Event::Stopping
            }
            Reason::Notified if rung.swap(false, Ordering::AcqRel) => Event::Notified,
            _ => Event::Readable,
        };
    }
}

/// What a parked session is called for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// The peer sent something, or went away. The first call is one of
    /// these too, for what came with the upgrade.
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
    socket: Endpoint,
    deadline: Option<Instant>,
    /// Rung while it was being parked.
    rung: Option<Arc<AtomicBool>>,
}
#[derive(Default)]
struct ParkCell(Mutex<Parks>);
#[derive(Default)]
struct Parks {
    ask: Option<Ask>,
    reason: Option<Reason>,
}
impl ParkCell {
    fn lock(&self) -> std::sync::MutexGuard<'_, Parks> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
/// Pending once, while the connection waits on the poller, which then hands
/// it to a thread again.
struct Parking<'a> {
    cell: &'a ParkCell,
    ask: Option<Ask>,
}
impl<'a> Parking<'a> {
    fn new(cell: &'a ParkCell, ask: Ask) -> Self {
        Self {
            cell,
            ask: Some(ask),
        }
    }
}
impl Future for Parking<'_> {
    type Output = Reason;
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Reason> {
        match self.ask.take() {
            Some(ask) => {
                self.cell.lock().ask = Some(ask);
                Poll::Pending
            }
            None => Poll::Ready(self.cell.lock().reason.take().unwrap_or(Reason::Ready)),
        }
    }
}

/// Runs a connection on whatever thread it has. A wait for the socket parks
/// it, and the thread goes. Any other wait, such as an async handler's, keeps
/// the thread, as `block_on` does.
struct Exec {
    future: Pin<Box<dyn Future<Output = ()> + Send>>,
    cell: Arc<ParkCell>,
    poller: Arc<Poller>,
    key: u64,
}
struct Signal {
    thread: thread::Thread,
    woken: AtomicBool,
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
    fn run(mut self, reason: Option<Reason>) {
        if reason.is_some() {
            self.cell.lock().reason = reason;
        }
        let signal = Arc::new(Signal {
            thread: thread::current(),
            woken: AtomicBool::new(false),
        });
        let waker = Waker::from(std::sync::Arc::<_>::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        loop {
            if self.future.as_mut().poll(&mut cx).is_ready() {
                return;
            }
            let ask = self.cell.lock().ask.take();
            if let Some(Ask {
                socket,
                deadline,
                rung,
            }) = ask
            {
                let (poller, key) = (std::sync::Arc::<_>::clone(&self.poller), self.key);
                poller.park(
                    key,
                    socket,
                    deadline,
                    Box::new(move |why| self.run(Some(why))),
                );
                if rung.is_some_and(|rung| rung.load(Ordering::Acquire)) {
                    poller.notify(key);
                }
                return;
            }
            if !signal.woken.swap(false, Ordering::AcqRel) {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ServerExecutorFallback {
                    id: self.key,
                });
                loop {
                    thread::park();
                    if signal.woken.swap(false, Ordering::AcqRel) {
                        break;
                    }
                }
            }
        }
    }
}

/// The wire of a connection whose thread may block. During an exchange the
/// request body holds the link, so whoever reads the body reads the socket.
struct Direct<'a> {
    link: Option<Link>,
    head: bool,
    cell: &'a ParkCell,
    idle_buffer_timeout: Duration,
    silence: Duration,
    read_slice: Duration,
}
impl Direct<'_> {
    fn link(&mut self) -> &mut Link {
        self.link.as_mut().expect("returned by the exchange")
    }
    fn slot(&self) -> &Slot {
        &self.link.as_ref().expect("returned by the exchange").slot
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
        let mut shrink_at = self.link().now().checked_add(self.idle_buffer_timeout);
        loop {
            let result = self.link().try_read(b);
            if self.head && self.slot().woken() {
                return Ok(0);
            }
            let now = self.link().now();
            d.left(now)?;
            if let Some(n) = result? {
                return Ok(n);
            }
            if shrink_at.is_some_and(|at| now >= at) {
                shrink();
                shrink_at = None;
            }
            let deadline = [d.end(), shrink_at, self.link().connection_end()]
                .into_iter()
                .flatten()
                .min();
            let ask = Ask {
                socket: self.slot().socket().clone(),
                deadline,
                rung: None,
            };
            Parking::new(self.cell, ask).await;
        }
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.slot().phase(Phase::Response);
        self.link().write(b, d)
    }
    async fn close(&mut self, unread: bool) -> io::Result<()> {
        self.link().close(unread)
    }
    async fn source(
        &mut self,
        r: &mut Source,
        b: &mut [u8],
        workers: &Arc<super::sync::Workers>,
        threads: &super::Threads,
        info: &ContextInfo,
    ) -> io::Result<usize> {
        if let Source::Blocking(reader) = r {
            loop {
                match reader.read(b) {
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    result => return result,
                }
            }
        }
        let deadline = Deadline::new(self.link().now(), self.silence);
        let signal = Arc::new(Signal {
            thread: thread::current(),
            woken: AtomicBool::new(false),
        });
        let waker = Waker::from(std::sync::Arc::<_>::clone(&signal));
        let mut cx = Context::from_waker(&waker);
        let reader = r.reader(workers, threads, info);
        loop {
            let link = self.link();
            let left = deadline.left(link.now())?.min(link.remaining()?);
            if let Poll::Ready(result) = Pin::new(&mut **reader).poll_read(&mut cx, b) {
                return result;
            }
            if !signal.woken.swap(false, Ordering::AcqRel) {
                thread::park_timeout(left.min(self.read_slice));
            }
        }
    }
    async fn exchange(
        &mut self,
        c: &mut ServerConn,
        app: &App,
        cfg: Config,
        mut req: Request,
    ) -> io::Result<Reply> {
        self.slot().phase(Phase::Handler);
        req.inline = true;
        let head = req.head.view();
        if head.framing() == BodyFraming::None {
            return Ok(prepare_reply(c, app, app.call(req).await));
        }
        let upload = Upload {
            link: self.link.take().expect("returned by the exchange"),
            conn: std::mem::take(c),
            meter: Meter::new(&cfg, head.expects_continue()),
            write: cfg.write_timeout,
            read_slice: cfg.read_slice,
            failure: std::sync::Arc::<_>::clone(&req.body.failure),
            rest: Vec::new(),
            at: 0,
            ended: false,
            broken: None,
        };
        let lease = Lease(Arc::new(Lent {
            upload: Mutex::new(Some(upload)),
            recalled: AtomicBool::new(false),
        }));
        let failure = std::sync::Arc::<_>::clone(&req.body.failure);
        req.body = Body::new(Box::new(Borrowed(std::sync::Arc::<_>::clone(&lease.0))));
        req.body.failure = failure;
        let reply = app.call(req).await;
        let upload = lease.recall().expect("lent above");
        self.link = Some(upload.link);
        *c = upload.conn;
        match upload.broken {
            Some(error) => Err(error),
            None => Ok(prepare_reply(c, app, reply)),
        }
    }
    fn inline(&self) -> bool {
        true
    }
    fn takes(&self, upgrade: &Upgrade) -> bool {
        matches!(upgrade, Upgrade::Takeover(_) | Upgrade::Session(_))
    }
    fn stopping(&self) -> bool {
        self.slot().woken()
    }
    fn head(&mut self, head: bool) -> bool {
        self.head = head;
        if head {
            self.slot().phase(Phase::Head);
        }
        self.slot().transition(head)
    }
    fn idle(&mut self, idle: bool) {
        self.slot().idle(idle);
    }
}

// Start a compressed writer before the driver sends its headers. Bodyless
// responses must never start the producer or take an offload permit.
#[cfg(feature = "compression")]
fn prepare_reply(conn: &ServerConn, app: &App, mut reply: Reply) -> Reply {
    if conn.response_carries_content(reply.response.status())
        && matches!(reply.source, Some(Source::Transform(_)))
    {
        let (workers, threads, info) = reply.offload.take().expect("set by App::call");
        match reply
            .source
            .take()
            .unwrap()
            .try_into_async(&workers, &threads, &info)
        {
            Ok(reader) => reply.source = Some(Source::Async(reader)),
            Err(_) => reply = app.decorate(crate::Response::new(503).into()),
        }
    }
    reply
}

#[cfg(not(feature = "compression"))]
fn prepare_reply(_: &ServerConn, _: &App, reply: Reply) -> Reply {
    reply
}

/// A connection in the middle of a request body.
struct Upload {
    link: Link,
    conn: ServerConn,
    meter: Meter,
    write: Duration,
    read_slice: Duration,
    failure: Arc<AtomicU16>,
    /// What the last read had no room for.
    rest: Vec<u8>,
    at: usize,
    ended: bool,
    /// The transport failed, so there is nobody to answer.
    broken: Option<io::Error>,
}
impl Upload {
    fn fail(&mut self, status: u16, error: io::Error) -> io::Error {
        self.failure.store(status, Ordering::Release);
        error
    }
    fn lost(&mut self, error: io::Error) -> io::Error {
        let kind = error.kind();
        self.broken = Some(error);
        kind.into()
    }
    fn read(&mut self, out: &mut [u8], recalled: &AtomicBool) -> io::Result<usize> {
        if self.ended || out.is_empty() {
            return Ok(0);
        }
        if let Some(error) = &self.broken {
            return Err(error.kind().into());
        }
        match self.failure.load(Ordering::Acquire) {
            0 => {}
            408 => return Err(ErrorKind::TimedOut.into()),
            _ => return Err(ErrorKind::InvalidData.into()),
        }
        if self.at < self.rest.len() {
            let n = out.len().min(self.rest.len() - self.at);
            out[..n].copy_from_slice(&self.rest[self.at..self.at + n]);
            self.at += n;
            return Ok(n);
        }
        loop {
            match self.conn.poll() {
                Err(e) => {
                    let status = e.status().unwrap_or(400);
                    return Err(self.fail(status, io::Error::new(ErrorKind::InvalidData, e)));
                }
                Ok(ServerEvent::Body([])) => {}
                Ok(ServerEvent::Body(bytes)) => {
                    self.meter.received(bytes.len());
                    let n = out.len().min(bytes.len());
                    out[..n].copy_from_slice(&bytes[..n]);
                    self.rest.clear();
                    self.rest.extend_from_slice(&bytes[n..]);
                    self.at = 0;
                    return Ok(n);
                }
                Ok(ServerEvent::RequestEnd) => {
                    self.ended = true;
                    return Ok(0);
                }
                Ok(ServerEvent::NeedInput) => self.receive(recalled)?,
                _ => return Err(self.lost(io::Error::other("unexpected upload state"))),
            }
        }
    }
    fn receive(&mut self, recalled: &AtomicBool) -> io::Result<()> {
        if self.meter.interim() {
            let mut out = Vec::new();
            let sent = match self.conn.send_continue(&mut out) {
                Ok(()) => self
                    .link
                    .write(&out, Deadline::new(self.link.now(), self.write)),
                Err(e) => Err(io::Error::other(e)),
            };
            sent.map_err(|e| self.lost(e))?;
        }
        let start = self.link.now();
        let end = self.meter.deadline(start);
        let result = loop {
            if recalled.load(Ordering::Acquire) {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let left = match end.left(self.link.now()) {
                Ok(left) => left,
                Err(e) => break Err(e),
            };
            let buf = self.conn.read_buf();
            if buf.is_empty() {
                break Err(io::Error::other("parser input full"));
            }
            match self.link.read(
                buf,
                Deadline::new(self.link.now(), left.min(self.read_slice)),
            ) {
                Err(e) if e.kind() == ErrorKind::TimedOut => {}
                result => break result,
            }
        };
        self.meter
            .waited(self.link.now().saturating_duration_since(start));
        match result {
            Ok(0) => self.conn.feed_eof(),
            Ok(n) => {
                self.conn.commit(n);
            }
            Err(e) if e.kind() == ErrorKind::TimedOut => return Err(self.fail(408, e)),
            Err(e) => return Err(self.lost(e)),
        }
        Ok(())
    }
}

struct Lent {
    upload: Mutex<Option<Upload>>,
    recalled: AtomicBool,
}
impl Lent {
    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Upload>> {
        self.upload.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
/// Takes the connection back when the handler is done or unwinds. A body that
/// outlives its handler then fails, also in the middle of a read.
struct Lease(Arc<Lent>);
impl Lease {
    fn recall(&self) -> Option<Upload> {
        self.0.recalled.store(true, Ordering::Release);
        self.0.lock().take()
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        self.recall();
    }
}
struct Borrowed(Arc<Lent>);
impl AsyncRead for Borrowed {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(match &mut *self.0.lock() {
            Some(upload) => upload.read(buf, &self.0.recalled),
            None => Err(ErrorKind::UnexpectedEof.into()),
        })
    }
}

/// An upgraded connection, on TCP, TLS or a Unix socket. It keeps its
/// admission slot until it is dropped, also on another thread.
///
/// When the server stops, one read returns [`ErrorKind::TimedOut`] early. Look
/// at [`ContextInfo::stopping`] after a timeout and say goodbye: later reads
/// and writes work until the drain time ends. Timed-out reads can be resumed.
///
/// Dropping it closes the socket without a TLS close_notify. Call
/// [`close`](Self::close) first.
pub struct Stream {
    link: Link,
    read: Duration,
    write: Duration,
    told: bool,
    read_slice: Duration,
    /// False in a parked session, whose reads never wait.
    waits: bool,
}
impl Stream {
    /// Bound every later read. The default is a day.
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read = timeout;
    }
    /// Bound every later write and the close. The default is the server's
    /// [`Config::write_timeout`].
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write = timeout;
    }
    /// End the write side, with close_notify on TLS. Reading remains possible.
    pub fn close(&mut self) -> io::Result<()> {
        self.writing()?;
        self.link.stream.finish_writing()
    }
    fn writing(&mut self) -> io::Result<()> {
        let budget = self.link.remaining()?.min(self.write);
        if budget.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        self.link
            .stream
            .write_timeout(budget.min(crate::clock::MAX_OS_TIMEOUT))
    }
}
fn expired(error: io::Error) -> io::Error {
    match error.kind() {
        ErrorKind::WouldBlock => ErrorKind::TimedOut.into(),
        _ => error,
    }
}
impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.waits {
            self.link.remaining()?;
            return self.link.try_read(buf)?.ok_or(ErrorKind::WouldBlock.into());
        }
        let end = Deadline::new(self.link.now(), self.read);
        loop {
            let drain = self.link.remaining()?;
            if !self.told && self.link.slot.stopping() {
                self.told = true;
                return Err(ErrorKind::TimedOut.into());
            }
            let slice = end.left(self.link.now())?.min(drain).min(self.read_slice);
            self.link.stream.read_timeout(slice)?;
            match self.link.stream.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                result => return result,
            }
        }
    }
}
impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.writing()?;
        self.link.stream.write(data).map_err(expired)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.writing()?;
        self.link.stream.flush().map_err(expired)
    }
}
