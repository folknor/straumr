//! An [`App`] on plain threads and `std` sockets, without an async runtime.
//!
//! A connection has a thread while it has work: a request, its upload, its
//! streamed reply, a session taken over. Synchronous handlers
//! ([`App::blocking_route`]) may block as they like. Async ones work too, as
//! long as they need no particular runtime. One that waits, for a
//! [`Concurrency`](super::Concurrency) limit, a channel or a timer of its own,
//! has no thread meanwhile, and goes on with any thread of the server. While it
//! waits for more of its upload a thread does that. An async handler or layer
//! that still waits when the connection is over, by `connection_timeout`, the
//! end of `drain_timeout` or an abort, is dropped, and with
//! [`EndRequest`](super::OnDisconnect::EndRequest) also once its client has left.
//! Behind a synchronous layer it keeps that one's thread, and cannot be ended.
//! Between requests, and before the first, a connection waits on a readiness poller (epoll, kqueue, or
//! `poll` where neither exists) and costs its socket and its parked state.
//! So does a [`Reply::session`](super::Reply::session) between its events and
//! while its peer is slow to take what it sent, which suits many mostly idle
//! WebSockets. Finished threads wait a while for
//! the next connection that has work before they end.
//! Async response sources have a per-read [`Config::silence`] budget, and an
//! event stream has heartbeats within that, see [`Config::heartbeat`].
//! [`Config::on_disconnect`] ends a source whose client has left. A
//! synchronous one runs on the connection's thread, also behind filters or
//! compressed, and holds it for as long as it takes.
//!
//! A connection of HTTP/2 has many requests at a time and at most one thread, which
//! its async handlers and sources take turns on. Synchronous ones each run on
//! another thread there, under [`App::max_workers`], and beyond that the answer is
//! 503.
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
    App, Body, Config, ContextInfo, OnDisconnect, Reply, Request, Source, Upgrade, Upgraded,
    ahead::Ahead,
    body::Feed,
    drive::{Cut, Found, Runs, Wire, drive},
    h2,
    outbox::{Outbox, Owner, Rest},
    park::{Interest, Key, Poller, Reason, Times},
};
use crate::{
    BodyError, Cancelled, InvalidSetting, ListenerEvent, Phase, ServerConn,
    blocking::{
        ShutdownHandle, StopToken, Stream as _,
        endpoint::{self, Security},
        listener::{Events, Listen, Origin, Slot},
        taken::{Attempt, Taken, input},
        transport::{Life, Socket, Transport},
    },
    exchange::{Goodbye, UploadPump, UploadState, UploadStep, Waiting},
    failure::{CutShort, Failed, departed},
    time::Deadline,
};
use futures_lite::Stream as _;
use rustix::event::PollFlags;
#[cfg(unix)]
use std::os::unix::net::UnixListener;
use std::{
    future::Future,
    io::{self, ErrorKind, Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{
        Arc, MutexGuard, TryLockError, Weak,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll, Wake, Waker, ready},
    thread,
    time::{Duration, Instant},
};
use straumr_base::Lock;
use straumr_time::{Clock, Waits, recalled};

/// Serves an [`App`] on any number of listeners, which share its limits and
/// its shutdown.
pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    /// First [`ContextInfo::listener`] number. Listeners are numbered in the order they were
    /// added.
    pub listener: usize,
    /// How long an idle thread of this server remains available for reuse.
    /// One setting for every thread the server runs work on: connections the
    /// poller hands over and offloaded synchronous work alike.
    pub worker_idle_timeout: Duration,
    /// Delay before retrying poll failures or deferred worker dispatch, and
    /// between two looks at a connection the poller cannot watch. A deferred
    /// dispatch is tried sooner if a time of the connection's own comes first.
    /// A day at most.
    pub poll_retry: crate::NonZeroDuration,
    /// How much a parked session can leave to the server to send, in bytes on
    /// the wire. A peer that takes nothing costs a buffer for that and no
    /// thread. A session that sends more in one call waits on its thread for
    /// room, as a handler does. One write over TLS can go past it, and less
    /// than [`crate::BLOCK`] bytes counts as that. The default is 32 MiB, as much as a
    /// WebSocket queues for its peer by default.
    pub session_output: usize,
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
            listener: 0,
            worker_idle_timeout: crate::DEFAULT_WORKER_IDLE_TIMEOUT,
            poll_retry: crate::NonZeroDuration::new(crate::DEFAULT_POLL_RETRY).unwrap(),
            session_output: 32 << 20,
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

    /// Bind a Unix socket and remove it at shutdown.
    /// Use an operator-controlled path. Its parent must be owned by the server
    /// user or root and writable only by its owner. It need not be readable.
    /// Servers that start and stop at the same moment take turns with a lock
    /// file beside the socket, `.NAME.straumr-lock`, which is there only
    /// meanwhile. One that gets no lock within a second goes on without.
    /// Binding replaces a stale socket file left by a crash. A live listener
    /// gives `AddrInUse`, any other file `AlreadyExists`, and a socket this
    /// user may not connect to `PermissionDenied`. Shutdown leaves a
    /// replacement alone.
    #[cfg(unix)]
    pub fn bind_unix(mut self, path: impl Into<std::path::PathBuf>) -> io::Result<Self> {
        let (listener, file) = super::local::bind(path.into())?;
        self.files.push(file);
        Ok(self.unix(listener))
    }

    /// Attach a bounded channel for diagnostics. A slow consumer loses events
    /// and blocks nothing. Give each server a channel of its own: an event that is not about a
    /// connection does not say whose it is.
    #[must_use]
    pub fn with_events(mut self, tx: SyncSender<ListenerEvent>) -> Self {
        self.events = self.events.with_channel(tx);
        self
    }

    /// Take this before serving, to stop the server from another thread.
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.events.stop.clone()
    }

    /// Check this application, listener set and admission policy before serving.
    /// Zero workers can deliberately exclude synchronous work. Zero timeouts
    /// expire immediately, even when only one kind of reply needs the budget.
    pub fn validate(&self) -> Result<(), InvalidSetting> {
        self.app.check_blocking()?;
        self.admission
            .validate_listeners(self.listener, self.places.len())
    }

    /// Bytes a parked session can leave to the server, including the minimum
    /// needed to accept one block.
    pub fn effective_session_output(&self) -> usize {
        Outbox::capacity(self.session_output)
    }

    /// Serve until stopped, then drain. Returns the number of connections that
    /// were still registered when the server stopped waiting for them: none
    /// are left, the drain time has ended, or it was aborted. One counts from
    /// its handshake on until it is closed, with a request in progress or as
    /// an upgraded session.
    pub fn serve(self) -> io::Result<usize> {
        self.validate()?;
        self.events.stop.configure(
            Arc::clone(self.config.transport.clocks.clock()),
            self.admission,
        );
        // On error the listeners must close before their paths are tested for cleanup, so
        // whoever has the ones has the others.
        #[cfg(unix)]
        let behind = Box::new(self.files);
        #[cfg(not(unix))]
        let behind = Box::new(());
        // Before the poller, which can have something to report.
        let listen = Listen {
            behind,
            sources: self.places,
            first: self.listener,
            events: self.events.clone(),
            transport: self.config.transport.clone(),
            admission: self.admission,
        }
        .ready()?;
        let events = self.events.sink.weak();
        let threads = super::Threads::of_server(self.worker_idle_timeout, events);
        // Dropped however this ends, once the listener has cut off whoever is left.
        let (poller, _watcher) = Poller::start(
            Arc::clone(self.config.transport.clocks.clock()),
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
            session_output: self.session_output,
            stop: StopToken::new(self.events.stop.clone()),
        });
        // Its sender would hold the channel open.
        drop(self.events);
        listen.serve(move |slot, origin| {
            let connection = worker.start(slot, origin);
            move || connection.run()
        })
    }
}

struct Worker {
    poller: Arc<Poller>,
    /// The poller's threads, also lent to offloaded work.
    threads: super::Threads,
    app: Arc<App>,
    config: Config,
    admission: crate::Admission,
    session_output: usize,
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
        let life = Life::new(&self.config.transport, origin.start, Some(slot));
        let end = life.total();
        let future = Box::pin(async move {
            let mut ending = Ending {
                slot: &owned,
                cut: Cut::Life(life),
                done: false,
            };
            let ran = worker.run(&owned, origin, &inner).await;
            ending.done = true;
            if let Err(failed) = ran {
                owned.failure(failed);
            }
        });
        Exec {
            future,
            cell,
            poller: Arc::clone(&self.poller),
            call: Arc::new(Call {
                key: slot.whose.id,
                made: AtomicBool::new(false),
                poller: Arc::downgrade(&self.poller),
            }),
            leave: super::sync::Leave::new(),
            end,
            crowd: Crowd::default(),
            slot: Arc::clone(slot),
        }
    }

    async fn run(&self, slot: &Arc<Slot>, origin: Origin, cell: &ParkCell) -> Result<(), Failed> {
        let link = Socket::open(slot, self.admission, origin.start, &self.config)?;
        let (total, read_slice) = (link.total(), link.io.read_slice());
        let mut info = ContextInfo {
            peer: origin.peer,
            id: slot.whose.id,
            listener: origin.listener,
            #[cfg(feature = "tokio")]
            shutdown: None,
            stop: Some(self.stop.clone()),
            #[cfg(feature = "tls")]
            tls: link.stream.info().cloned(),
            ..ContextInfo::default()
        };
        let mut wire = Direct {
            link: Some(link),
            cell,
        };
        let whose = slot.whose.clone();
        let done = drive(
            &mut wire,
            &self.app,
            &self.config,
            &mut info,
            whose,
            &self.threads,
        );
        let Some((leftover, upgrade)) = done.await? else {
            return Ok(());
        };
        let link = wire.link.take().expect("returned by the exchange");
        link.io.phase(Phase::Upgrade);
        link.remaining()?;
        // From here on the stream may go anywhere, and the slot with it, so a
        // panic is not left for that to find.
        let _unwinding = Unwinding(slot);
        let mut stream = Stream {
            link,
            read: crate::time::TAKEN_OVER_TIMEOUT,
            write: self.config.transport.write_timeout,
            told: false,
            read_slice,
            waits: Waits::default(),
            outbox: None,
        };
        let up = |stream: Stream| Upgraded {
            stream,
            leftover,
            info,
        };
        match upgrade {
            Upgrade::Takeover(session) => {
                session(up(stream)).map_err(|error| upgraded(Failed::callback(error)))
            }
            Upgrade::Session(open) => {
                let clock = self.config.transport.clocks.clock();
                let outbox = Outbox::new(
                    (slot.socket().clone(), park_key(slot)),
                    &self.poller,
                    slot.handle(),
                    total,
                    Arc::clone(clock),
                    (self.session_output, stream.write),
                );
                stream.link.stream = stream.link.stream.queue(Arc::clone(&outbox));
                stream.outbox = Some(Arc::clone(&outbox));
                let rung = Arc::new(AtomicBool::new(false));
                let notify = Notify {
                    key: slot.whose.id,
                    rung: std::sync::Arc::<_>::clone(&rung),
                    poller: Arc::downgrade(&self.poller),
                };
                let open = || open(up(stream), notify);
                let times = (total, &**clock);
                let ended = parked(slot, open, rung, cell, Owner(outbox), times).await;
                ended.map_err(upgraded)
            }
            Upgrade::State(_) => unreachable!("refused before the 101"),
            #[cfg(feature = "tokio")]
            Upgrade::Tokio(_) => unreachable!("refused before the 101"),
        }
    }
}

/// As the poller knows the connection.
fn park_key(slot: &Slot) -> Key {
    Key {
        id: slot.whose.id,
        listener: slot.whose.listener,
    }
}

/// Whether nothing is lost with a connection in this phase: it waits for a
/// request, or is closing.
pub(super) fn waits(phase: Phase) -> bool {
    matches!(
        phase,
        Phase::Setup | Phase::Handshake | Phase::Head | Phase::Linger
    )
}
/// Reports a connection that is dropped before its own end. Whoever is parked when
/// the server ends has a last run instead, which knows more. So this is for one
/// that is not over after that either.
struct Ending<'a> {
    slot: &'a Slot,
    cut: Cut,
    done: bool,
}
impl Drop for Ending<'_> {
    fn drop(&mut self) {
        // A panic is reported as one.
        let phase = self.slot.current();
        if !self.done && !thread::panicking() && !waits(phase) {
            let failed = Failed::from(self.cut.reason()).during(phase);
            self.slot.failure(failed);
        }
    }
}

/// What ended an upgraded connection, whatever has run out since. The stream may
/// be in use on another thread still, and that changes the phase.
fn upgraded(failed: Failed) -> Failed {
    failed.during(Phase::Upgrade)
}
/// Reports a panic of the code that a connection was handed to.
struct Unwinding<'a>(&'a Slot);
impl Drop for Unwinding<'_> {
    fn drop(&mut self) {
        if thread::panicking() {
            self.0.panicked(Phase::Upgrade);
        }
        // Whoever has the stream now may panic over something else.
        self.0.unwatch();
    }
}

/// Call a session whenever it has something to do, and park it in between.
/// It holds the stream, so the time of the connection is watched here as well.
async fn parked(
    slot: &Slot,
    open: impl FnOnce() -> io::Result<Box<dyn Session>>,
    rung: Arc<AtomicBool>,
    cell: &ParkCell,
    owner: Owner,
    (end, clock): (Deadline, &dyn Clock),
) -> Result<(), Failed> {
    let outbox = &owner.0;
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
        slot.remaining()?;
        if end.passed(clock.now()) {
            return Err(Cancelled::ConnectionDeadline);
        }
        Ok(())
    };
    // Everything the session has sent, also while it was opened or dropped. It
    // is not called before that is out, as if it had waited for it itself.
    let sent = async || loop {
        match outbox.rest() {
            Rest::Sent => return Ok(()),
            Rest::Queued => {
                // If the connection has to wait for a thread after that.
                let times = Times {
                    end: end.instant(),
                    ..Times::default()
                };
                let ask = Ask::Sent(times, Arc::clone(outbox));
                Parking(cell, Some(ask)).await;
            }
            Rest::Failed(error) => return Err(Failed::wire(error)),
        }
    };
    // The session's own error comes first, unless it only passes on that its
    // output cannot be sent. Asked before the session is dropped, which may
    // find out just then.
    let own = |ended: io::Result<()>| match ended {
        Err(error) if outbox.is_behind(&error) => Ok(()),
        ended => ended.map_err(Failed::callback),
    };
    // What a session that is done with has sent goes out as well.
    let last = async |ended: Result<(), Failed>| {
        let sent = sent().await;
        ended.and(sent)
    };
    outbox.begin().map_err(Failed::wire)?;
    let mut session = match open() {
        Ok(session) => session,
        Err(error) => return last(own(Err(error))).await,
    };
    // For what came with the upgrade.
    let mut first = true;
    // Whether the last call was only to go on with a read.
    let mut resumed = false;
    loop {
        sent().await?;
        // The call took its time. No need to find another thread to say so.
        in_time()?;
        // A read that was refused for the sake of output goes on before
        // anything else, since the peer may have nothing more to send. Once:
        // the peer may also see to it that there is always another.
        let owed = outbox.deferred();
        let event = if std::mem::take(&mut first) {
            Event::Readable
        } else if owed && !resumed {
            resumed = true;
            Event::Readable
        } else if let Some(event) = due(&mut told) {
            resumed = false;
            event
        } else if owed {
            Event::Readable
        } else {
            resumed = false;
            let ask = Ask::Input {
                times: Times {
                    end: end.instant(),
                    ..Times::default()
                },
                session: Some((Arc::clone(&rung), Arc::clone(outbox))),
                told,
                room: false,
            };
            Parking(cell, Some(ask)).await;
            // What ended it comes before what has run out since.
            outbox.check().map_err(Failed::wire)?;
            let event = due(&mut told).unwrap_or(Event::Readable);
            in_time()?;
            event
        };
        outbox.begin().map_err(Failed::wire)?;
        let ended = match session.on(event) {
            Ok(Next::Wait) => continue,
            Ok(Next::Close) => Ok(()),
            Err(error) => Err(error),
        };
        let ended = own(ended);
        drop(session);
        return last(ended).await;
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
    /// read has said [`WouldBlock`](ErrorKind::WouldBlock), or after ringing
    /// the session's own [`Notify`]: what was read already and not handled yet
    /// waits too.
    Wait,
    /// Done. The session is dropped, and the socket closed once the system has
    /// taken all of its output, so close the protocol first.
    Close,
}

/// A connection kept by [`Reply::session`](super::Reply::session). Each call
/// runs on a thread of the server and may block, as a handler may.
///
/// Sending does not wait for the peer, up to
/// [`session_output`](Server::session_output) in one call. What there is no
/// room for is sent by the server, also while the call goes on, and the next
/// call comes once the system has taken all of it. A session that has more to
/// send rings its own [`Notify`] and returns [`Next::Wait`] to go on with it
/// then.
///
/// An error it returns ends the connection, and is reported as the reason. If
/// what it got from its stream is the error or among the first 64 of its causes,
/// the reason is what happened to the stream. A [`Cancelled`] equal to that of
/// the stream counts as the stream's.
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
    /// The call follows soon, or after the one in progress, or once the peer
    /// has taken what waits for it. Rings that come close together may be told
    /// as one.
    pub fn notify(&self) {
        self.rung.store(true, Ordering::Release);
        if let Some(poller) = self.poller.upgrade() {
            poller.notify(self.key);
        }
    }
}

/// What a connection that waits asks of its executor.
enum Ask {
    /// To run again when there is input.
    Input {
        times: Times,
        /// Whatever ended the wait before it began: the session was rung, its
        /// output failed on another thread, or the connection was woken by a
        /// stop or an eviction it has not been `told` of.
        session: Option<(Arc<AtomicBool>, Arc<Outbox>)>,
        told: bool,
        /// Or when there is room, for what TLS still owes the peer.
        room: bool,
    },
    /// To run again when the peer has taken all there is, or will not.
    Sent(Times, Arc<Outbox>),
    /// To run again for whatever comes first of what `interest` names, a call, a
    /// stop or an eviction, unless it has been `told` of that.
    Any {
        interest: Interest,
        wake: Option<Instant>,
        told: bool,
        /// Something went either way since the last time it asked.
        moved: bool,
    },
}
type ParkCell = Lock<Option<Ask>>;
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

/// Tells a socket that says it has room and then takes nothing, as one does
/// whose system has no memory for it. Without a pause such a connection would
/// run again and again.
#[derive(Default)]
struct Crowd {
    /// How many waits for room in a row have ended at once and for nothing.
    vain: u32,
    /// When the last one began. None after a pause.
    since: Option<Instant>,
}
impl Crowd {
    /// Part of a TLS record can go out each time, and nobody is told of that.
    /// So a few of them prove nothing.
    const MOST: u32 = 32;
    /// Whether to wait for room, or else for [`PACE`](endpoint::PACE) at most.
    /// After a pause the socket gets another chance.
    fn waits(&mut self, now: Instant) -> bool {
        match self.since.take() {
            Some(since) if now.saturating_duration_since(since) < endpoint::PACE => {
                self.vain += 1;
            }
            Some(_) => self.vain = 0,
            None => {}
        }
        if self.vain > Self::MOST {
            self.vain = Self::MOST;
            return false;
        }
        self.since = Some(now);
        true
    }
}

/// Runs a connection on whatever thread it has. Any wait parks it, and the
/// thread goes: one for the socket says so with an [`Ask`], and anything else is
/// the application's, which wakes it.
struct Exec {
    future: Pin<Box<dyn Future<Output = ()> + Send>>,
    cell: Arc<ParkCell>,
    poller: Arc<Poller>,
    call: Arc<Call>,
    /// That of its synchronous code to block. The connection has only one thread
    /// at a time, so it is the same on each: what waited in the middle of a
    /// request goes on in place.
    leave: super::sync::Leave,
    /// When `connection_timeout` ends it, whatever it waits for.
    end: Deadline,
    crowd: Crowd,
    // Dropped last, like the reference of every worker.
    slot: Arc<Slot>,
}
/// The waker of a connection. It is the same one all along, and an old one
/// costs a poll at most. It holds nothing of the connection.
struct Call {
    key: u64,
    /// Since the last poll began. Whoever makes it rouses the connection. If
    /// that is not parked yet, it sees this once it is.
    made: AtomicBool,
    poller: Weak<Poller>,
}
impl Wake for Call {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        if !self.made.swap(true, Ordering::AcqRel)
            && let Some(poller) = self.poller.upgrade()
        {
            poller.rouse(self.key);
        }
    }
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
        self.go(false);
    }
    /// Once the poller has ended it cannot wait any more, so this is the last time.
    fn resume(self, reason: Reason) {
        self.go(reason == Reason::Finished);
    }
    fn go(self, last: bool) {
        super::sync::lend(self.leave, || self.advance(last));
    }
    /// What to wait for, and until when at most, if the socket may be one that
    /// only says it has room.
    fn pace(&mut self, interest: Interest, times: &mut Times) -> Interest {
        let Interest::Duplex { input, room: true } = interest else {
            self.crowd = Crowd::default();
            return interest;
        };
        // real-time: it is about a system without memory, and a thread that would spin.
        let now = Instant::now();
        if self.crowd.waits(now) {
            return interest;
        }
        times.look_at(Some(now + endpoint::PACE));
        Interest::Duplex { input, room: false }
    }
    fn advance(mut self, last: bool) {
        let waker = Waker::from(Arc::clone(&self.call));
        let mut cx = Context::from_waker(&waker);
        loop {
            // What was called for by now is there for this poll to find.
            self.call.made.swap(false, Ordering::AcqRel);
            if self.future.as_mut().poll(&mut cx).is_ready() {
                return;
            }
            let ask = self.cell.lock().take();
            if matches!(ask, Some(Ask::Any { moved: true, .. })) {
                self.crowd = Crowd::default();
            }
            if let Some(Ask::Sent(times, outbox)) = ask {
                let poller = std::sync::Arc::<_>::clone(&self.poller);
                // It may be out by now. Going on right here would nest one
                // call in the other.
                if let Some(job) = outbox.wait(Box::new(move || self.run())) {
                    // The poller may have ended, and there may be no thread. The
                    // server has cut the connection off then, so that is all.
                    if let Some(job) = poller.submit(times, job) {
                        job();
                    }
                }
                return;
            }
            // The server has cut it off, and that was the time to say so.
            if last {
                return;
            }
            if let Some(Ask::Input {
                mut times,
                session,
                told,
                room,
            }) = ask
            {
                let interest = if room {
                    Interest::Duplex { input: true, room }
                } else {
                    Interest::Input
                };
                let interest = self.pace(interest, &mut times);
                let poller = std::sync::Arc::<_>::clone(&self.poller);
                let (id, handle) = (self.slot.whose.id, self.slot.handle());
                poller.park(
                    park_key(&self.slot),
                    self.slot.socket().clone(),
                    interest,
                    times,
                    Box::new(move |reason| self.resume(reason)),
                );
                // Whoever came before the registration found nobody to wake.
                // By now another thread may have the connection, and at worst
                // it is woken once for nothing.
                let due = session.is_some_and(|(rung, outbox)| {
                    rung.load(Ordering::Acquire) || outbox.check().is_err()
                });
                if due || (!told && handle.woken(id)) {
                    poller.notify(id);
                }
                return;
            }
            if self.call.made.load(Ordering::Acquire) {
                continue;
            }
            let (interest, wake, told) = match ask {
                Some(Ask::Any {
                    interest,
                    wake,
                    told,
                    ..
                }) => (interest, wake, Some(told)),
                _ => (Interest::Called, None, None),
            };
            let mut times = Times {
                wake,
                end: self.end.instant(),
                look: None,
            };
            let interest = self.pace(interest, &mut times);
            let (poller, call) = (Arc::clone(&self.poller), Arc::clone(&self.call));
            let handle = self.slot.handle();
            poller.park(
                park_key(&self.slot),
                self.slot.socket().clone(),
                interest,
                times,
                Box::new(move |reason| self.resume(reason)),
            );
            // As above.
            if told == Some(false) && handle.woken(call.key) {
                poller.notify(call.key);
            }
            // As above.
            if call.made.load(Ordering::Acquire) {
                poller.rouse(call.key);
            }
            return;
        }
    }
}

/// Read what has arrived, for a look at the peer.
fn arrived(
    link: &mut Socket<Transport>,
    buf: &mut [u8],
    (left, end): (Duration, Deadline),
    reads: &mut usize,
) -> io::Result<Option<usize>> {
    link.arrived(buf, (left.min(link.write_timeout()), end), reads)
}
/// Look whether the peer is still there, which `owes` so much of a request body,
/// and what to wait for before the next look. None if that is to come at once.
fn look(link: &mut Socket<Transport>, owes: Option<u64>) -> Result<Option<Interest>, Failed> {
    let found = link.look(owes, |io| io.rest().map_err(Failed::from), &mut arrived)?;
    // Also if there is no room for input. The peer may wait for it.
    let room = link.offer().map_err(departed)?;
    Ok(match found {
        Found::More => None,
        Found::Quiet => Some(Interest::Duplex { input: true, room }),
        Found::Full if room => Some(Interest::Duplex { input: false, room }),
        Found::Full => Some(Interest::Called),
    })
}
/// Who has the link of a connection whose client is watched.
enum Watched<'a> {
    Link(&'a mut Socket<Transport>),
    Lent(&'a Lent),
}
impl Watched<'_> {
    /// Before the application's turn. The next look needs to know.
    fn turn(&self) -> usize {
        match self {
            Self::Link(_) => 0,
            Self::Lent(lent) => lent.turn(),
        }
    }
    fn look(&mut self, cx: &Context<'_>, turn: usize) -> Result<Option<Interest>, Failed> {
        match self {
            Self::Link(link) => look(link, Some(0)),
            Self::Lent(lent) => lent.look(cx, turn),
        }
    }
}
/// Wait for `work` of the application's, until the connection is over, or until
/// its `peer` has left if that is watched. Whether it is over is looked at before
/// every poll, so none begins after the end was seen.
async fn attend<T>(
    cell: &ParkCell,
    life: &Life,
    mut peer: Option<Watched<'_>>,
    work: impl Future<Output = T>,
) -> Result<T, Failed> {
    let mut work = std::pin::pin!(work);
    std::future::poll_fn(|cx| {
        life.budget()?;
        let turn = peer.as_ref().map_or(0, Watched::turn);
        if let Poll::Ready(done) = work.as_mut().poll(cx) {
            return Poll::Ready(Ok(done));
        }
        let Some(peer) = &mut peer else {
            return Poll::Pending;
        };
        match peer.look(cx, turn)? {
            None => cx.waker().wake_by_ref(),
            // A stop alone is no news to the application, and the end that comes
            // of it wakes everybody.
            Some(interest) => {
                *cell.lock() = Some(Ask::Any {
                    interest,
                    wake: None,
                    told: true,
                    moved: false,
                });
            }
        }
        Poll::Pending
    })
    .await
}

/// The wire of a connection whose thread may block. During an exchange the
/// request body holds the link.
struct Direct<'a> {
    link: Option<Socket<Transport>>,
    cell: &'a ParkCell,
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
    fn cut(&self) -> Cut {
        let link = self.link.as_ref().expect("returned by the exchange");
        Cut::Life(link.io.life().clone())
    }
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        let link = self.link();
        let read = link.read(b, d);
        link.io.settle(read)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Deadline,
        mut shrink_at: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        loop {
            if self.slot().called_back() {
                return Err(CutShort.into());
            }
            let link = self.link();
            let read = link.try_read(b, d, link.write_timeout());
            let now = link.now();
            // An error comes before the time: a connection that is over is
            // not to be answered.
            let read = read.and_then(|n| crate::time::left(d, now).map(|_| n));
            if let Some(n) = link.io.settle(read)? {
                return Ok(n);
            }
            if shrink_at.passed(now) {
                shrink();
                shrink_at = Deadline::NEVER;
            }
            let link = self.link();
            let ask = Ask::Input {
                times: Times {
                    wake: shrink_at.instant(),
                    end: d.min(link.total()).instant(),
                    look: None,
                },
                session: None,
                told: false,
                room: link.io.settle(link.offer())?,
            };
            Parking(self.cell, Some(ask)).await;
        }
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.link().write(b, d)
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        self.link().close(goodbye)
    }
    async fn handle<T>(
        &mut self,
        _owes: impl FnMut(&Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        let cell = self.cell;
        let link = self.link();
        let life = link.io.life().clone();
        let watched = link.on_disconnect == OnDisconnect::EndRequest;
        let peer = watched.then_some(Watched::Link(link));
        let done = attend(cell, &life, peer, work).await;
        done.map_err(|failed| failed.during(Phase::Handler))
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        self.link.as_mut().map(|link| &mut link.ahead)
    }
    async fn exchange(
        &mut self,
        c: &mut ServerConn,
        app: &App,
        cfg: &Config,
        mut req: Request,
        state: Arc<UploadState>,
    ) -> Result<Reply, Failed> {
        let expect = req.head.view().expects_continue();
        // The upload has the connection meanwhile, and whoever waits for that
        // has the upload.
        let life = self.link().io.life().clone();
        let upload = Upload {
            link: self.link.take().expect("returned by the exchange"),
            conn: std::mem::take(c),
            pump: cfg.pump(&state, expect),
            left: state.left(),
            state: Arc::clone(&state),
            rest: Vec::new(),
            at: 0,
            ended: false,
            broken: None,
        };
        let lease = Lease(Arc::new(Lent {
            upload: TellingMutex::new(Some(upload)),
            state: Arc::clone(&state),
            begun: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
        }));
        let borrowed = Borrowed {
            lent: Arc::clone(&lease.0),
            threads: req.threads.clone().unwrap_or_else(super::Threads::shared),
            waiting: None,
        };
        req.body = Body::new(Box::new(borrowed), Arc::clone(&state));
        let watched = cfg.on_disconnect == OnDisconnect::EndRequest;
        let peer = watched.then_some(Watched::Lent(&lease.0));
        // It goes after the reason is told, and may hold a reader of a reply.
        let mut work = std::pin::pin!(app.serve(req, self.leave()));
        let reply = attend(self.cell, &life, peer, work.as_mut()).await;
        // What a look has found says so already.
        let reply = reply.map_err(|failed| match failed.phase {
            Some(_) => failed,
            None => state.lose_wire(Phase::Handler, failed.error),
        });
        let upload = lease.recall().expect("lent above");
        self.link = Some(upload.link);
        *c = upload.conn;
        let ended = match upload.broken {
            Some(failed) => Err(failed),
            None => reply,
        };
        // Only now is it what ends the exchange, and `work` has yet to go.
        ended.map_err(|failed| failed.shared(|lost| state.end(lost)))
    }
    fn takes(&self, upgrade: &Upgrade) -> bool {
        matches!(upgrade, Upgrade::Takeover(_) | Upgrade::Session(_))
    }
    fn multiplexes(&self) -> bool {
        true
    }
    async fn multiplex(&mut self, start: h2::Start<'_>) -> Result<(), Failed> {
        self.slot().never_waits();
        let mut line = Line {
            wire: self,
            input: false,
            room: false,
            told: false,
            moved: false,
        };
        h2::serve(&mut line, start).await
    }
    fn phase(&mut self, phase: Phase) {
        self.link().io.phase(phase);
    }
    fn stopping(&self) -> bool {
        self.slot().woken()
    }
    fn head(&mut self, head: bool) -> bool {
        self.slot().transition(head)
    }
    fn idle(&mut self, since: Instant) -> bool {
        self.slot().idle(since)
    }
    fn resume(&mut self) {
        self.slot().resume();
    }
}
impl Runs for Direct<'_> {
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> Result<usize, Failed> {
        if let Source::Blocking(reader) = r {
            loop {
                match reader.read(b) {
                    Err(e) if e.kind() == ErrorKind::Interrupted => self.alive()?,
                    result => return result.map_err(Failed::application),
                }
            }
        }
        self.link().pull(r, b, arrived)
    }
    fn inline(&self) -> bool {
        true
    }
    fn alive(&self) -> Result<(), Cancelled> {
        let link = self.link.as_ref().expect("returned by the exchange");
        link.remaining().map(drop)
    }
}

/// The socket of an HTTP/2 connection. Nothing here waits, so the connection
/// has its thread only while something moves. What was not ready since the last
/// time it parked is what it parks for.
struct Line<'l, 'd> {
    wire: &'l mut Direct<'d>,
    input: bool,
    room: bool,
    /// It has heard of the stop, or that it has to make room.
    told: bool,
    /// Something went either way since it last parked.
    moved: bool,
}
impl<'d> h2::Link for Line<'_, 'd> {
    type Wire = Direct<'d>;
    fn wire(&mut self) -> &mut Self::Wire {
        self.wire
    }
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let (read, owes) = self.wire.link().read_at_once(buf)?;
        self.room |= owes;
        self.input |= read.is_none();
        self.moved |= read.is_some();
        read.map_or(Poll::Pending, |n| Poll::Ready(Ok(n)))
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let wrote = self.wire.link().write_at_once(data)?;
        self.room |= wrote.is_none();
        self.moved |= wrote.is_some();
        wrote.map_or(Poll::Pending, |n| Poll::Ready(Ok(n)))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let done = self.wire.link().flush_at_once()?;
        self.room |= done.is_none();
        self.moved |= done.is_some();
        done.map_or(Poll::Pending, |()| Poll::Ready(Ok(())))
    }
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(self.wire.link().now()) {
            return Poll::Ready(());
        }
        let interest = Interest::Duplex {
            input: std::mem::take(&mut self.input),
            room: std::mem::take(&mut self.room),
        };
        *self.wire.cell.lock() = Some(Ask::Any {
            interest,
            wake: end.instant(),
            told: self.told,
            moved: std::mem::take(&mut self.moved),
        });
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.wire.slot().stopping() {
            self.told = true;
            return Poll::Ready(());
        }
        Poll::Pending
    }
    fn poll_evicted(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.wire.slot().evicted() {
            self.told = true;
            return Poll::Ready(());
        }
        Poll::Pending
    }
    fn report(&mut self, failed: Failed) -> Result<(), Failed> {
        self.wire.slot().failure(failed);
        Ok(())
    }
    fn release(&mut self) {
        self.wire.slot().socket().end();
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
    /// What the parser has not delivered yet of a body with a length.
    left: Option<u64>,
    /// The transport failed, or this server lost track, so there is no answer.
    broken: Option<Failed>,
}
impl Upload {
    fn fail(&self, failure: BodyError) -> BodyError {
        self.state.fail(failure)
    }
    /// The connection failed. The body says so too, to whoever still has it.
    fn lost(&mut self, phase: Phase, error: io::Error) {
        self.broken = Some(self.state.lose_wire(phase, error));
    }
    /// It cannot be told any more what the parser has seen. The connection ends
    /// over that, unless the application panics first.
    fn astray(&mut self, failed: Failed) {
        self.state.lose_track();
        self.broken = Some(failed);
    }
    /// None if the peer has to be waited for, which [`wait`](Self::wait) does,
    /// here or elsewhere.
    fn read(&mut self, out: &mut [u8]) -> Option<Result<usize, BodyError>> {
        if self.ended || out.is_empty() {
            return Some(Ok(0));
        }
        if self.state.closed() || self.broken.is_some() || self.state.failure().is_some() {
            return Some(Err(self.state.gone()));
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
                    if let Some(left) = &mut self.left {
                        *left = left.saturating_sub(bytes.len() as u64);
                    }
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
                Ok(UploadStep::Read(..) | UploadStep::Continue(_)) => return None,
            }
        }
    }
    /// Look whether the client is still there. If not, the body says so too,
    /// before anybody else has the connection.
    fn look(&mut self) -> Result<Option<Interest>, Failed> {
        if let Some(failed) = self.broken.take() {
            return Err(failed);
        }
        // Whatever else follows, nobody will ask for the rest then.
        let owes = if self.ended || self.state.is_unwanted() {
            Some(0)
        } else {
            let buffered = self.conn.remaining_input().len() as u64;
            self.left.map(|left| left.saturating_sub(buffered))
        };
        let found = look(&mut self.link, owes);
        found.map_err(|failed| self.state.lose_wire(Phase::Handler, failed.error))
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
                    let out = match sent {
                        Ok(out) => out,
                        Err(failed) => return self.astray(failed.at(Phase::Continue)),
                    };
                    if let Err(e) = self.link.write(&out, d) {
                        self.lost(Phase::Continue, e);
                    } else {
                        continue;
                    }
                }
                Ok(UploadStep::Read(d, limit)) => self.receive(start, d, limit),
                Ok(UploadStep::Data(_) | UploadStep::End) => unreachable!("not a need"),
            }
            return;
        }
    }
    fn receive(&mut self, start: Instant, end: Deadline, limit: crate::UploadLimit) {
        let buf = self.conn.read_buf();
        if buf.is_empty() {
            let full = Failed::internal(io::Error::other("parser input full"));
            return self.astray(full.at(Phase::Body));
        }
        let result = {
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
            Err(e) if crate::exchange::phase_timeout(&e) => {
                drop(self.fail(BodyError::Timeout(limit)));
            }
            Err(e) => self.lost(Phase::Body, e),
        }
    }
}

// poison: is what tells `Lent::recover` of a read that has panicked.
use std::sync::Mutex as TellingMutex;
struct Lent {
    upload: TellingMutex<Option<Upload>>,
    state: Arc<UploadState>,
    /// How many [`Fetching`] there have been, and how many of them are done.
    begun: AtomicUsize,
    done: AtomicUsize,
}
type Held<'a> = MutexGuard<'a, Option<Upload>>;
impl Lent {
    fn lock(&self) -> Held<'_> {
        let locked = self.upload.lock();
        locked.unwrap_or_else(|poisoned| self.recover(poisoned.into_inner()))
    }
    /// Of a lock whose holder has panicked.
    fn recover<'a>(&'a self, mut upload: Held<'a>) -> Held<'a> {
        // Bytes may be gone from the socket that never got to the parser,
        // so nothing that follows them can be trusted.
        self.upload.clear_poison();
        if let Some(upload) = &mut *upload {
            let panicked = io::Error::other("a read of the upload panicked");
            upload.astray(Failed::internal(panicked).at(Phase::Body));
        }
        upload
    }
    /// For whoever reads the body. The connection hears when that is done with
    /// it.
    fn borrow(&self) -> Reading<'_> {
        Reading {
            upload: self.lock(),
            _told: Told(&self.state),
        }
    }
    /// Before the application's turn. Nobody needs to tell the connection of what
    /// happens in there: it has a look right after. What was read for the body by
    /// now is there for the application to find.
    fn turn(&self) -> usize {
        self.state.stop_waiting(Waiting::Driver);
        self.done.load(Ordering::Acquire)
    }
    /// Look whether the client is still there, after the application's turn. The
    /// connection is not waited for: whoever has it, or takes it from here on, has
    /// this one come back. That also counts if there was nothing to see, since
    /// others can read the goodbye of TLS, and the socket never tells of it again.
    fn look(&self, cx: &Context<'_>, turn: usize) -> Result<Option<Interest>, Failed> {
        self.state.listen(cx);
        // In this order, or one that ends in between would seem never to have
        // been under way.
        let begun = self.begun.load(Ordering::Acquire);
        let done = self.done.load(Ordering::Acquire);
        if done != turn {
            // The application may have the rest of the body by now, or hear why
            // not, and answer. It comes first, whatever became of the client.
            return Ok(None);
        }
        if begun != done {
            return Ok(Some(Interest::Called));
        }
        let mut upload = match self.upload.try_lock() {
            Ok(upload) => upload,
            Err(TryLockError::Poisoned(poisoned)) => self.recover(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => return Ok(Some(Interest::Called)),
        };
        upload
            .as_mut()
            .map_or(Ok(Some(Interest::Called)), Upload::look)
    }
}
/// Has the connection come back once this is dropped.
struct Told<'a>(&'a UploadState);
impl Drop for Told<'_> {
    fn drop(&mut self) {
        self.0.stir();
    }
}
/// The connection while the body is read. It is given back first.
struct Reading<'a> {
    upload: Held<'a>,
    _told: Told<'a>,
}
/// A thread that waits for the peer, for a body that is read elsewhere.
struct Fetching {
    /// Closed first, for whoever reads the body.
    _done: async_channel::Sender<()>,
    fetched: Fetched,
}
struct Fetched(Arc<Lent>);
impl Fetching {
    fn new(lent: &Arc<Lent>) -> (Self, async_channel::Receiver<()>) {
        lent.begun.fetch_add(1, Ordering::Release);
        let (done, waiting) = async_channel::bounded(1);
        let fetching = Self {
            _done: done,
            fetched: Fetched(Arc::clone(lent)),
        };
        (fetching, waiting)
    }
    fn run(self) {
        // The lock is free again before anybody is woken.
        if let Some(upload) = &mut *self.fetched.0.lock() {
            upload.wait();
        }
    }
}
impl Drop for Fetched {
    fn drop(&mut self) {
        self.0.done.fetch_add(1, Ordering::Release);
        self.0.state.stir();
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
    ) -> Poll<Result<usize, BodyError>> {
        loop {
            if let Some(waiting) = &mut self.waiting {
                ready!(waiting.as_mut().poll_next(cx));
                self.waiting = None;
            }
            if let Some(upload) = &mut *self.lent.borrow().upload {
                if let Some(result) = upload.read(buf) {
                    return Poll::Ready(result);
                }
                if blocks {
                    upload.wait();
                    continue;
                }
            } else {
                return Poll::Ready(Err(BodyError::Unavailable));
            }
            // The driver reports it, as it does any failure of an upload.
            let thread = self.threads.reserve().map_err(|error| {
                let failure = BodyError::NoThread(Arc::new(error));
                self.lent.state.fail(failure)
            })?;
            let (fetching, waiting) = Fetching::new(&self.lent);
            thread.run(Box::new(move || fetching.run()));
            self.waiting = Some(Box::pin(waiting));
        }
    }
}

/// An upgraded connection, on TCP, TLS or a Unix socket. It keeps its
/// admission slot until it is dropped, also on another thread.
///
/// A blocking WebSocket over it keeps to its timers without any timeout of the stream, as long
/// as the session is not parked. Its `shutdown_with(Stream::close)` ends both.
///
/// When the server stops, one read of a session that took over returns
/// [`ErrorKind::TimedOut`] early, which [`straumr_time::is_recalled`] tells from a timeout: there
/// may be input. Look at [`ContextInfo::stopping`] after a
/// timeout and say goodbye: later reads and writes work until the drain time
/// ends. A parked session gets [`Event::Stopping`] for that, and its reads
/// return [`ErrorKind::WouldBlock`] at once when nothing has arrived.
///
/// Writes, flushes and the close of a parked session do not wait either, up to
/// a limit. What there is no room for is sent by the server: see [`Session`].
/// Until then only the first read of each call is let through. The next ones
/// say [`ErrorKind::WouldBlock`], and the session is called again. A panic
/// loses what is not out yet. On another thread than that of the call a write
/// waits for the peer as usual.
///
/// A read that returns `TimedOut` can be tried again, and so can a write, flush
/// or close that returns `WouldBlock`, having taken nothing. A connection that
/// is over, by `connection_timeout` for one, returns
/// [`ErrorKind::ConnectionAborted`] or what the system says. It is over as
/// well if the peer of a parked session took nothing for the write timeout. Over TLS a write
/// returns what was taken, though the rest of it may have found no room in time. That goes out
/// before anything else, with the next write, flush, read or close. Only [`close`](Self::close)
/// waits for TLS itself, for the write timeout, whatever timers a WebSocket has. If that time
/// runs out, the connection is over. A parked session is not called
/// again after its connection is over, nor after a write that had no time left to begin with,
/// whatever it returns, and wherever its stream is by then.
///
/// Dropping it closes the socket without a TLS close_notify. Call
/// [`close`](Self::close) first.
pub struct Stream {
    link: Socket<Transport>,
    read: Duration,
    write: Duration,
    told: bool,
    read_slice: Duration,
    waits: Waits,
    /// That of a parked session, whose reads never wait for input.
    outbox: Option<Arc<Outbox>>,
}
impl Stream {
    /// Bound every later read. The default is a day, and [`Duration::MAX`] is
    /// no limit. With zero it only looks for input. A parked session's reads wait for nothing to arrive, so this
    /// is not for them.
    pub fn set_read_timeout(&mut self, timeout: Duration) {
        self.read = timeout;
    }
    /// Bound every later write and the close, which say
    /// [`ErrorKind::WouldBlock`] after that. A parked session is over instead:
    /// there this is how long the peer may take none of what waits for it. What waits already
    /// keeps the time it had, but a write that has to wait for room behind it
    /// has this one. The default is the server's
    /// `transport.write_timeout`.
    pub fn set_write_timeout(&mut self, timeout: Duration) {
        self.write = timeout;
        if let Some(outbox) = &self.outbox {
            outbox.set_timeout(timeout);
        }
    }
    /// End the write side, with close_notify on TLS. Reading remains possible.
    pub fn close(&mut self) -> io::Result<()> {
        match &self.outbox {
            Some(outbox) => self.output(outbox, |stream, left| stream.finish_writing(left)),
            None => self.put_out(|| self.link.finish_at_once()),
        }
    }
    /// A read or a write of one that is not parked.
    fn call(&self) -> Taken<'_> {
        let clock = Arc::clone(self.link.io.clock());
        Taken {
            waits: &self.waits,
            socket: self.link.slot().socket().clone(),
            slice: self.read_slice.min(crate::clock::look(&*clock)),
            clock,
        }
    }
    /// Output that does not wait, for as long as it may take. `None` is for want of room.
    fn put_out<T>(&self, mut op: impl FnMut() -> io::Result<Option<T>>) -> io::Result<T> {
        self.call().write(
            self.write,
            || Ok(self.link.io.end()?),
            || Ok(op()?.map_or(Attempt::Later(PollFlags::OUT), Attempt::Done)),
        )
    }
    /// That of a parked session. What it has sent counts, however late it is.
    fn output<T>(
        &self,
        outbox: &Outbox,
        mut op: impl FnMut(&mut &Transport, Duration) -> io::Result<T>,
    ) -> io::Result<T> {
        let end = Deadline::after(self.link.now(), self.write);
        let io = &self.link.io;
        let until = std::cell::Cell::new(end);
        let left = || {
            let (left, end) = io.until(end)?;
            until.set(end);
            Ok(left)
        };
        crate::time::retry(left, |left| {
            let mut stream = &self.link.stream;
            stream.end_at(io.clock(), until.get());
            op(&mut stream, left).map_err(|error| io.blame(error))
        })
        .map_err(|error| over(outbox, error))
    }
}
/// The error of a parked session, which nobody would call to try again. So a
/// time that has run out is the end of the connection, also if the session
/// makes nothing of the error. What the system says is for the session to
/// judge: a peer that takes no more may still send.
fn over(outbox: &Outbox, mut error: io::Error) -> io::Error {
    // What came first counts, and that may have been something else.
    if crate::time::is_expired(&error) {
        error = outbox.fail(error);
    } else if crate::time::cancelled(&error).is_some() {
        error = outbox.check().err().unwrap_or(error);
    }
    crate::time::for_application(error)
}
impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(outbox) = &self.outbox {
            // It looks at nothing, so it is no read that was owed.
            if buf.is_empty() {
                return Ok(0);
            }
            if !outbox.hear().map_err(|error| over(outbox, error))? {
                return Err(ErrorKind::WouldBlock.into());
            }
            let result = self.link.try_read(buf, Deadline::NEVER, self.write);
            // This server's own end of the socket is not the peer's.
            let result = match result {
                Ok(Some(0)) => outbox.check().map(|()| Some(0)),
                result => result,
            };
            return result
                .map_err(|error| over(outbox, error))?
                .ok_or(ErrorKind::WouldBlock.into());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut told = self.told;
        let link = &self.link;
        let read = self.call().read(
            self.read,
            || {
                // Asked first: an abort is a stop too, and must not pass for
                // one that leaves time to say goodbye.
                let stopping = !told && link.slot().stopping();
                let outer = link.io.end()?;
                if stopping {
                    // Before any input, or a peer that never stops sending would keep it back.
                    told = true;
                    return Err(recalled());
                }
                Ok(outer)
            },
            || match link.arrived_at_once(buf)? {
                (None, owes) => Ok(Attempt::Later(input(owes))),
                (Some(0), _) => {
                    // The server may have cut it off itself.
                    link.remaining()?;
                    Ok(Attempt::Done(0))
                }
                (Some(n), _) => Ok(Attempt::Done(n)),
            },
        );
        self.told = told;
        read
    }
}
impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if let Some(outbox) = &self.outbox {
            return self.output(outbox, |stream, left| {
                let data = if data.is_empty() {
                    data
                } else {
                    &data[..data.len().min(outbox.room()?)]
                };
                self.link.io.write_once(stream, data, left)
            });
        }
        self.call().write_some(
            self.write,
            || Ok(self.link.io.end()?),
            &mut &self.link,
            |link| link.write_at_once(data),
            |link| link.offer(),
        )
    }
    fn flush(&mut self) -> io::Result<()> {
        match &self.outbox {
            Some(outbox) => self.output(outbox, |stream, left| stream.flush_within(left)),
            None => self.put_out(|| self.link.flush_at_once()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "tls")]
    use crate::clock::system;
    use straumr_test_support::HandClock;

    #[test]
    fn listener_settings_and_effective_intervals() {
        let mut app = App::default();
        app.max_workers(0);
        let mut server = Server::new(app);
        assert_eq!(server.validate(), Err(InvalidSetting::NoListener));
        server = server.tcp(TcpListener::bind("127.0.0.1:0").unwrap());
        server.session_output = 0;
        assert_eq!(server.effective_session_output(), crate::BLOCK);
        server.session_output = crate::BLOCK + 1;
        assert_eq!(server.effective_session_output(), crate::BLOCK + 1);
        for (silence, heartbeat, expected) in [
            (0, 1, Some(0)),
            (1, 1, Some(0)),
            (10, 9, Some(5)),
            (10, 2, Some(2)),
        ] {
            server.config.silence = Duration::from_nanos(silence);
            server.config.heartbeat =
                crate::NonZeroDuration::new(Duration::from_nanos(heartbeat)).unwrap();
            server.validate().unwrap();
            assert_eq!(
                server.config.effective_heartbeat(),
                expected.map(Duration::from_nanos)
            );
        }
        server.config.heartbeat = crate::NonZeroDuration::new(Duration::MAX).unwrap();
        assert_eq!(server.config.effective_heartbeat(), None);
        server.admission.accept_retry = Duration::ZERO;
        server.shutdown_handle().shutdown();
        let refused = InvalidSetting::of(&server.serve().unwrap_err());
        assert_eq!(refused, Some(InvalidSetting::NoAcceptRetry));
    }

    #[test]
    fn stop_before_the_final_clock_accepts_nobody() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut server = Server::new(App::default()).tcp(listener);
        let stop = server.shutdown_handle();
        stop.shutdown();
        server.config.transport.clocks.monotonic =
            Some(HandClock::at(Instant::now() + Duration::from_secs(3600)));
        server.admission.drain_timeout = Duration::ZERO;
        assert_eq!(server.serve().unwrap(), 0);
        assert_eq!(stop.active(), 0);
        assert_eq!(stop.rejected(), 0);
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn request_deadline_is_rejected_before_accepting() {
        let mut app = App::default();
        app.request_timeout(Duration::from_secs(1));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = Server::new(app).tcp(listener);
        server.shutdown_handle().shutdown();
        let refused = InvalidSetting::of(&server.serve().unwrap_err());
        assert_eq!(refused, Some(InvalidSetting::RequestTimeoutWithoutTokio));
    }

    #[cfg(feature = "tokio")]
    #[test]
    fn request_deadline_is_rejected_before_reading() {
        let mut app = App::default();
        app.request_timeout(Duration::ZERO);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (socket, _) = listener.accept().unwrap();
        let socket = endpoint::Endpoint::Tcp(Arc::new(socket), Security::Plain);
        let Err(error) = crate::web::serve_connection(
            &socket,
            &app,
            Config::default(),
            ContextInfo::default(),
            crate::EventSink::default(),
        ) else {
            panic!("accepted a Tokio deadline");
        };
        assert_eq!(error.phase, crate::Phase::Setup);
        assert_eq!(error.cause, crate::FailureCause::Application);
        let refused = InvalidSetting::of(&error.error);
        assert_eq!(refused, Some(InvalidSetting::RequestTimeoutWithoutTokio));
    }

    /// The engine refuses to ask for the body, by a fault of this server's own. That is
    /// nothing the connection said, and everybody hears so, unless the exchange ends by
    /// a panic.
    #[test]
    fn a_refused_interim_response_is_not_the_connections_failure() {
        use crate::{BodyFraming, BodyLimit, FailureCause, FinalStatus, Method, Response};
        for panics in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let limit = Duration::from_secs(5);
            let _peer = straumr_test_support::Peer::connect(listener.local_addr().unwrap(), limit);
            let (socket, _) = listener.accept().unwrap();
            socket.set_nonblocking(true).unwrap();
            let cfg = Config::default();
            let link = Socket {
                stream: Transport::Plain(endpoint::Endpoint::Tcp(
                    Arc::new(socket),
                    Security::Plain,
                )),
                io: crate::blocking::transport::Conn::new(
                    cfg.transport.clone(),
                    Instant::now(),
                    None,
                    super::super::Whose::default(),
                ),
                silence: cfg.silence,
                heartbeat: None,
                on_disconnect: cfg.on_disconnect,
                ahead: Ahead::default(),
            };
            let mut app = App::default();
            let (tx, heard) = std::sync::mpsc::channel();
            app.route(Method::POST, "/", BodyLimit(1), move |req| {
                let read = req.body.blocking().read(&mut [0]).unwrap_err();
                tx.send(matches!(BodyError::of(&read), Some(BodyError::Invariant)))
                    .unwrap();
                assert!(!panics, "on purpose");
                async { Response::new(FinalStatus::OK) }
            });
            let mut req = Request::build(Method::POST, "/")
                .header("host", "a")
                .header("expect", "100-continue")
                .body("x")
                .unwrap();
            let state = Arc::new(UploadState::wire(
                BodyFraming::Length(1),
                Deadline::NEVER,
                cfg.transport.clocks.clock(),
            ));
            req.info = ContextInfo::default();
            // The application has it on another thread.
            let (reading, writing) = crate::exchange::Reading::new(Some(Arc::clone(&state)));
            let cell = ParkCell::default();
            let mut wire = Direct {
                link: Some(link),
                cell: &cell,
            };
            // It has seen no head, so there is nothing to go on with.
            let mut conn = ServerConn::new();
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let exchange = wire.exchange(&mut conn, &app, &cfg, req, state);
                futures_lite::future::block_on(exchange).map(drop)
            }));
            assert_eq!(heard.try_iter().collect::<Vec<_>>(), [true]);
            drop(reading);
            let told = writing.error();
            assert!(BodyError::of(&told).is_none(), "{told:?}");
            match ended {
                Ok(ended) => {
                    let failed = ended.unwrap_err();
                    assert!(!panics);
                    assert_eq!(failed.cause, FailureCause::Internal);
                    assert_eq!(failed.phase, Some(Phase::Continue));
                    assert_eq!(told.kind(), ErrorKind::Other);
                }
                Err(payload) => {
                    assert!(panics);
                    assert_eq!(payload.downcast_ref(), Some(&"on purpose"));
                    assert_eq!(told.kind(), ErrorKind::BrokenPipe);
                }
            }
        }
    }

    fn lent() -> Arc<Lent> {
        Arc::new(Lent {
            upload: TellingMutex::default(),
            state: Arc::default(),
            begun: AtomicUsize::new(0),
            done: AtomicUsize::new(0),
        })
    }

    #[cfg(feature = "tls")]
    struct Heard {
        events: std::sync::mpsc::Receiver<ListenerEvent>,
        _sink: crate::EventSink,
    }
    #[cfg(feature = "tls")]
    fn admitted() -> (Arc<Slot>, Heard, straumr_test_support::Peer) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = straumr_test_support::Peer::connect(addr, Duration::from_secs(5));
        let (socket, _) = listener.accept().unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket = endpoint::Endpoint::Tcp(Arc::new(socket), Security::Plain);
        let (tx, events) = std::sync::mpsc::sync_channel(4);
        let sink = crate::EventSink::new(tx);
        let mut slot = Slot::register(socket, false);
        slot.whose = crate::web::Whose {
            events: sink.weak(),
            ..slot.whose.clone()
        };
        let heard = Heard {
            events,
            _sink: sink,
        };
        (Arc::new(slot), heard, peer)
    }
    #[cfg(feature = "tls")]
    fn failures(heard: &Heard) -> Vec<(Phase, crate::FailureCause)> {
        let told = |event| match event {
            ListenerEvent::Failure { phase, cause, .. } => (phase, cause),
            other => panic!("{other:?}"),
        };
        heard.events.try_iter().map(told).collect()
    }

    /// It comes to wait only after the poller has ended, with an error of its own
    /// to tell or without, and the system may have no thread for anybody.
    #[cfg(feature = "tls")]
    #[test]
    fn a_connection_that_waits_too_late_tells_what_it_knows() {
        use crate::{FailureCause, blocking::listener::Fate};
        let cut = FailureCause::Cancelled(Cancelled::Forced);
        for (queued, own, expected) in [
            (false, true, FailureCause::Application),
            (true, true, FailureCause::Application),
            // These never see their end.
            (true, false, cut),
            (false, false, cut),
        ] {
            let (slot, events, _peer) = admitted();
            slot.phase(Phase::Upgrade);
            let threads = crate::web::Threads::default();
            let (poller, watcher) =
                Poller::start(system(), threads.clone(), crate::DEFAULT_POLL_RETRY).unwrap();
            let cell = Arc::new(ParkCell::default());
            let life = Life::new(&Config::default().transport, Instant::now(), Some(&slot));
            let outbox = Outbox::new(
                (slot.socket().clone(), 1.into()),
                &poller,
                slot.handle(),
                Deadline::NEVER,
                system(),
                (usize::MAX, Duration::MAX),
            );
            let (owned, inner) = (Arc::clone(&slot), Arc::clone(&cell));
            let future = Box::pin(async move {
                let mut ending = Ending {
                    slot: &owned,
                    cut: Cut::Life(life),
                    done: false,
                };
                let ask = if queued {
                    // It is out by the time anybody could wait for it.
                    Ask::Sent(Times::default(), outbox)
                } else {
                    Ask::Input {
                        times: Times::default(),
                        session: None,
                        told: true,
                        room: false,
                    }
                };
                Parking(&inner, Some(ask)).await;
                if !own {
                    std::future::pending::<()>().await;
                }
                ending.done = true;
                owned.failure(Failed::callback(io::Error::other("the session's own")));
            });
            let exec = Exec {
                future,
                cell,
                call: Arc::new(Call {
                    key: 1,
                    made: AtomicBool::new(false),
                    poller: Arc::downgrade(&poller),
                }),
                poller,
                leave: crate::web::sync::Leave::new(),
                end: Deadline::NEVER,
                crowd: Crowd::default(),
                slot: Arc::clone(&slot),
            };
            slot.meet(Fate::Forced);
            drop(watcher);
            threads.set_barren(true);
            exec.run();
            let expected = vec![(Phase::Upgrade, expected)];
            assert_eq!(failures(&events), expected, "queued={queued} own={own}");
        }
    }

    /// It has given up for a reason of its own, and only waits for its output. The
    /// end of the server is no better reason.
    #[cfg(feature = "tls")]
    #[test]
    fn a_session_that_has_failed_says_so_whatever_ends_its_output() {
        use crate::{FailureCause, blocking::listener::Fate};
        let (slot, _events, _peer) = admitted();
        let (poller, watcher) = Poller::start(
            system(),
            crate::web::Threads::default(),
            crate::DEFAULT_POLL_RETRY,
        )
        .unwrap();
        let outbox = Outbox::new(
            (slot.socket().clone(), 1.into()),
            &poller,
            slot.handle(),
            Deadline::NEVER,
            system(),
            (usize::MAX, Duration::MAX),
        );
        let output = Arc::clone(&outbox);
        let open = move || {
            // More than the system keeps for a peer.
            output.push(&vec![1; 16 << 20], Deadline::NEVER)?;
            Err(io::Error::other("the session's own"))
        };
        let cell = ParkCell::default();
        let clock = system();
        let times = (Deadline::NEVER, &*clock);
        let session = parked(
            &slot,
            open,
            Arc::default(),
            &cell,
            Owner(Arc::clone(&outbox)),
            times,
        );
        let mut session = std::pin::pin!(session);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(session.as_mut().poll(&mut cx).is_pending());
        assert!(matches!(cell.lock().take(), Some(Ask::Sent(..))));
        slot.meet(Fate::Forced);
        drop(watcher);
        // The pump has its last run on another thread.
        let start = Instant::now();
        let failed = loop {
            if let Poll::Ready(ended) = session.as_mut().poll(&mut cx) {
                break ended.unwrap_err();
            }
            assert!(start.elapsed() < Duration::from_secs(5), "it waits on");
            thread::yield_now();
        };
        assert_eq!(failed.cause, FailureCause::Application);
        let cut = outbox.check().unwrap_err();
        assert_eq!(crate::time::cancelled(&cut), Some(Cancelled::Forced));
    }

    /// The server is aborted, and ends before the connection could hear of it.
    #[cfg(feature = "tls")]
    #[test]
    fn a_connection_that_is_dropped_with_a_request_is_told_whatever_it_was_at() {
        use crate::{FailureCause, blocking::listener::Fate};
        for (phase, told) in [
            (Phase::Head, false),
            (Phase::Handler, true),
            (Phase::Response, true),
            (Phase::Upgrade, true),
            (Phase::Linger, false),
        ] {
            let (slot, events, _peer) = admitted();
            slot.phase(phase);
            let life = Life::new(&Config::default().transport, Instant::now(), Some(&slot));
            let ending = Ending {
                slot: &slot,
                cut: Cut::Life(life),
                done: false,
            };
            slot.meet(Fate::Forced);
            drop(ending);
            let cut = (phase, FailureCause::Cancelled(Cancelled::Forced));
            let expected = if told { vec![cut] } else { vec![] };
            assert_eq!(failures(&events), expected);
        }
    }

    #[test]
    fn a_socket_that_only_says_it_has_room_is_given_time() {
        let mut now = Instant::now();
        let mut crowd = Crowd::default();
        // The first wait, and as many as may have sent part of a record.
        for _ in 0..=Crowd::MOST {
            assert!(crowd.waits(now));
        }
        // Then every other time, for as long as nothing changes.
        for _ in 0..3 {
            assert!(!crowd.waits(now));
            now += endpoint::PACE;
            assert!(crowd.waits(now));
        }
        // It was full in earnest.
        now += endpoint::PACE;
        for _ in 0..=Crowd::MOST {
            assert!(crowd.waits(now));
        }
        assert!(!crowd.waits(now));
    }

    /// Only a look after a turn of the application's in which it could see what
    /// came of a read counts, and whoever could not look is woken.
    #[test]
    fn the_application_comes_first_after_a_read_for_its_body() {
        let lent = lent();
        let signal = Signal::here();
        let waker = Waker::from(Arc::clone(&signal));
        let cx = Context::from_waker(&waker);
        let look = |turn| lent.look(&cx, turn).map_err(|failed| failed.error).unwrap();
        // One that ends during the turn it began in.
        let turn = lent.turn();
        let (fetching, waiting) = Fetching::new(&lent);
        fetching.run();
        assert!(waiting.is_closed());
        assert_eq!(look(turn), None);
        // One that takes longer, and ends without having run at all.
        let turn = lent.turn();
        let (fetching, waiting) = Fetching::new(&lent);
        assert_eq!(look(turn), Some(Interest::Called));
        assert!(!signal.take() && !waiting.is_closed());
        drop(fetching);
        assert!(signal.take() && waiting.is_closed());
        assert_eq!(look(turn), None);
        let turn = lent.turn();
        assert_eq!(look(turn), Some(Interest::Called));
    }

    /// Whoever holds the connection is not waited for, and a panic of theirs
    /// does not pass for that.
    #[test]
    fn a_look_waits_for_nobody() {
        let lent = lent();
        let signal = Signal::here();
        let waker = Waker::from(Arc::clone(&signal));
        let cx = Context::from_waker(&waker);
        let reading = lent.borrow();
        assert!(matches!(lent.look(&cx, 0), Ok(Some(Interest::Called))));
        assert!(!signal.take());
        drop(reading);
        assert!(signal.take());
        let panics = std::panic::AssertUnwindSafe(|| {
            let _reading = lent.borrow();
            panic!("test panic while reading");
        });
        assert!(std::panic::catch_unwind(panics).is_err());
        assert!(lent.upload.is_poisoned());
        assert!(lent.look(&cx, 0).is_ok());
        assert!(!lent.upload.is_poisoned());
    }
}
