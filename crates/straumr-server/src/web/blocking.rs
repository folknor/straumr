//! An [`App`] on plain threads and `std` sockets, without an async runtime.
//!
//! Each connection has a thread. Handlers, upload reads, streamed replies and
//! upgraded sessions all run on it. Synchronous handlers
//! ([`App::blocking_route`]) may block as they like. Async ones work too, as
//! long as they need no particular runtime.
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
//!     server.max_connections = 128;
//!     server.drain_timeout = Duration::from_secs(5);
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
    drive::{Meter, Wire, budget, drive},
};
#[cfg(feature = "tls")]
use crate::blocking::adapter::Transport;
use crate::{
    BodyFraming, ServerConn, ServerEvent,
    blocking::{
        Deadline, ListenerEvent, Phase, ShutdownHandle, StopToken, Stream as _,
        adapter::Link,
        endpoint,
        listener::{Bound, Events, Listen, Origin, Slot},
    },
};
use futures_lite::{AsyncRead, future::block_on};
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU16, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};

/// How long a blocked read may go without looking at its cancellation.
const SLICE: Duration = Duration::from_millis(100);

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
    /// Concurrent connections including handshakes and upgrades, each with a
    /// thread. The default is 256.
    pub max_connections: usize,
    /// Additional accepted sockets waiting for a slot. Further arrivals are
    /// closed immediately.
    pub max_pending: usize,
    /// Maximum time waiting for a slot. While anyone waits, idle keep-alive
    /// peers yield theirs, the longest idle first.
    pub admission_timeout: Duration,
    pub handshake_timeout: Duration,
    pub drain_timeout: Duration,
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
            max_connections: 256,
            max_pending: 16,
            admission_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(10),
            drain_timeout: Duration::from_secs(30),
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

    /// Bind a Unix socket in a directory that only the operator can write to,
    /// and remove it when the server ends. A path that exists is an error, and
    /// one that somebody has replaced since is not removed.
    #[cfg(unix)]
    pub fn bind_unix(mut self, path: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let path = std::path::absolute(path.into())?;
        let listener = UnixListener::bind(&path)?;
        self.files.push(super::local::SocketFile::new(path)?);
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
        if self.places.is_empty() || self.max_connections == 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "the server needs a listener and a connection limit above zero",
            ));
        }
        #[cfg(unix)]
        let _files = self.files;
        let worker = Worker {
            app: self.app,
            config: self.config,
            #[cfg(feature = "tls")]
            handshake: self.handshake_timeout,
            drain: self.drain_timeout,
            stop: StopToken::new(self.events.stop.clone()),
            #[cfg(feature = "tls")]
            acceptors: self.places.iter().map(|p| p.tls.clone()).collect(),
        };
        let bound = self.places.into_iter().map(|place| Bound {
            #[cfg(feature = "tls")]
            tls: place.tls.is_some(),
            #[cfg(not(feature = "tls"))]
            tls: false,
            source: place.source,
        });
        Listen {
            sources: bound.collect(),
            events: self.events,
            max_connections: self.max_connections,
            max_pending: self.max_pending,
            admission_timeout: self.admission_timeout,
            accept_retry: Duration::from_millis(25),
            drain_timeout: self.drain_timeout,
        }
        .serve(move |slot, origin| {
            if let Err(error) = worker.run(slot, origin) {
                let phase = slot.current();
                // Cutting a handshake short is part of stopping.
                if phase != Phase::Handshake || !slot.woken() {
                    let id = slot.id;
                    slot.emit(ListenerEvent::Failure { id, phase, error });
                }
            }
        })
    }
}

struct Worker {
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
    fn run(&self, slot: &Arc<Slot>, origin: Origin) -> io::Result<()> {
        let link = Link::plain(slot, &self.config, self.drain);
        #[cfg(feature = "tls")]
        let link = match &self.acceptors[origin.source] {
            Some(acceptor) => link.secure(acceptor, origin.start, self.handshake)?,
            None => link,
        };
        let info = ContextInfo {
            peer: origin.peer.map_or(Peer::Unix, Peer::Tcp),
            id: slot.id,
            listener: origin.source,
            #[cfg(feature = "tokio")]
            shutdown: None,
            stop: Some(self.stop.clone()),
            #[cfg(feature = "tls")]
            tls: match &link.stream {
                Transport::Tls(stream) => Some(stream.info().clone()),
                Transport::Plain(_) => None,
            },
        };
        let mut wire = Direct {
            link: Some(link),
            head: true,
        };
        let done = block_on(drive(&mut wire, &self.app, self.config, info.clone(), true))?;
        let Some((leftover, upgrade)) = done else {
            return Ok(());
        };
        let Upgrade::Takeover(session) = upgrade else {
            unreachable!("refused before the 101")
        };
        slot.phase(Phase::Upgrade);
        session(Upgraded {
            stream: Stream {
                link: wire.link.take().expect("returned by the exchange"),
                read: Duration::from_secs(86400),
                write: self.config.write_timeout,
                told: false,
            },
            leftover,
            state: Box::new(()),
            info,
        })
    }
}

/// The wire of a connection whose thread may block. During an exchange the
/// request body holds the link, so whoever reads the body reads the socket.
struct Direct {
    link: Option<Link>,
    head: bool,
}
impl Direct {
    fn link(&mut self) -> &mut Link {
        self.link.as_mut().expect("returned by the exchange")
    }
    fn slot(&self) -> &Slot {
        &self.link.as_ref().expect("returned by the exchange").slot
    }
}
impl Wire for Direct {
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        let result = self.link().read(b, d);
        if self.head && self.slot().woken() {
            return Ok(0);
        }
        result
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.slot().phase(Phase::Response);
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
        futures_lite::AsyncReadExt::read(r.reader(), b).await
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
            return Ok(app.call(req).await);
        }
        let upload = Upload {
            link: self.link.take().expect("returned by the exchange"),
            conn: std::mem::take(c),
            meter: Meter::new(&cfg, head.expects_continue()),
            write: cfg.write_timeout,
            failure: req.body.failure.clone(),
            rest: Vec::new(),
            at: 0,
            ended: false,
            broken: None,
        };
        let lease = Lease(Arc::new(Lent {
            upload: Mutex::new(Some(upload)),
            recalled: AtomicBool::new(false),
        }));
        let failure = req.body.failure.clone();
        req.body = Body::new(Box::new(Borrowed(lease.0.clone())));
        req.body.failure = failure;
        let reply = app.call(req).await;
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
        matches!(upgrade, Upgrade::Takeover(_))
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

/// A connection in the middle of a request body.
struct Upload {
    link: Link,
    conn: ServerConn,
    meter: Meter,
    write: Duration,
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
                Ok(()) => self.link.write(&out, budget(self.write)),
                Err(e) => Err(io::Error::other(e)),
            };
            sent.map_err(|e| self.lost(e))?;
        }
        let start = Instant::now();
        let end = self.meter.deadline(start);
        let result = loop {
            if recalled.load(Ordering::Acquire) {
                return Err(ErrorKind::UnexpectedEof.into());
            }
            let left = match end.left(Instant::now()) {
                Ok(left) => left,
                Err(e) => break Err(e),
            };
            let buf = self.conn.read_buf();
            if buf.is_empty() {
                break Err(io::Error::other("parser input full"));
            }
            match self.link.read(buf, budget(left.min(SLICE))) {
                Err(e) if e.kind() == ErrorKind::TimedOut => {}
                result => break result,
            }
        };
        self.meter.waited(start);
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
            .write_timeout(budget.min(Duration::from_secs(86400)))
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
        let end = budget(self.read);
        loop {
            let drain = self.link.remaining()?;
            if !self.told && self.link.slot.stopping() {
                self.told = true;
                return Err(ErrorKind::TimedOut.into());
            }
            let slice = end.left(Instant::now())?.min(drain).min(SLICE);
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
