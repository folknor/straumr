//! An [`App`] on plain threads and `std` sockets, without an async runtime.
//!
//! A connection has a thread while it has work: a request, its upload, its
//! streamed reply, a session taken over. Synchronous handlers
//! ([`App::blocking_route`]) may block as they like. Async ones work too, as
//! long as they need no particular runtime. One that waits, for a
//! [`Concurrency`](super::Concurrency) limit, a channel or a timer of its own,
//! has no thread meanwhile, and goes on with any thread of the server. It takes
//! what has arrived of its upload itself, and while it waits for more a thread does that. An async handler or layer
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
//!     io::copy(&mut req.body().blocking(), &mut file)?;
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
//!     server.admission.drain_timeout = straumr_server::Timeout::After(Duration::from_secs(5));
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
//! [`ContextInfo::stop`] and [`ContextInfo::wait_stop`]. What is left then
//! has its socket shut. Running code cannot be interrupted otherwise.
use super::{
    App, Body, Config, ContextInfo, Reader, Reply, Upgrade, Upgraded,
    ahead::Ahead,
    body::Feed,
    drive::{Cut, Found, Runs, Wire, drive},
    h2,
    outbox::{Outbox, Owner, Rest},
    park::{Interest, Poller, Reason, Times},
    reply::{Opening, Takeover},
};
pub use crate::events::ServeFailure;
use crate::time::Attempt as Probe;
use crate::time::{Budget, Halt, Step, Transfer, Wait};
use crate::tuning::web::VAIN_WAITS;
use crate::{
    BodyError, Cancelled, InvalidSetting, ListenerEvent, Phase, ServerConn,
    blocking::{
        ShutdownHandle, Stream as _,
        endpoint::{self, Security},
        listener::{Events, Listen, Origin, Slot, Startup},
        taken::{Attempt, ReadNow, Taken},
        transport::{Conn, Life, Socket, Transport},
    },
    exchange::{UploadNeed, UploadPump, UploadState, UploadStep, Waiting},
    failure::{Failed, departed},
    goodbye::Goodbye,
    threads::Threads,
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
use straumr_time::{BoundedIo, Clock, TransportWaits};

mod asks;
use asks::{Ask, ParkCell};

/// Serves an [`App`] on any number of listeners, which share its limits and
/// its shutdown.
pub struct Server {
    startup: Startup,
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    /// First listener number, as in [`ContextInfo::connection`]. Listeners are numbered in the order they were
    /// added.
    pub listener: crate::ListenerId,
    /// How long an idle thread of this server remains available for reuse.
    /// One setting for every thread the server runs work on: connections the
    /// poller hands over and offloaded synchronous work alike.
    pub worker_idle_timeout: straumr_time::Timeout,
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
        let events = Events::default();
        Self {
            startup: events.startup(),
            app: Arc::new(app),
            config: Config::default(),
            admission: crate::Admission::default(),
            listener: crate::ListenerId::default(),
            worker_idle_timeout: straumr_time::Timeout::After(
                crate::tuning::web::DEFAULT_WORKER_IDLE_TIMEOUT,
            ),
            poll_retry: const {
                crate::NonZeroDuration::new(crate::tuning::web::DEFAULT_POLL_RETRY).unwrap()
            },
            session_output: crate::tuning::web::DEFAULT_SESSION_OUTPUT,
            places: Vec::new(),
            #[cfg(unix)]
            files: Vec::new(),
            events,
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

    /// Diagnostic numbers in the order of successful calls to `bind_unix`.
    #[cfg(unix)]
    pub fn unix_bindings(&self) -> impl Iterator<Item = straumr_diagnostics::BindingId> + '_ {
        self.files.iter().map(|file| file.binding)
    }

    /// Bind a Unix socket. Relative paths resolve once at bind time. Keep
    /// all ancestors stable and operator-controlled through shutdown. The
    /// parent must be owned by the server user or root and writable only by
    /// its owner. It need not be readable.
    ///
    /// Reserve the persistent empty file `.NAME.straumr-lock` beside the
    /// socket for all binders. Never replace or remove it while in use.
    /// Under this lock, binding replaces a stale socket and shutdown removes
    /// our socket, leaving a replacement alone. A live socket gives
    /// `AddrInUse`, other files `AlreadyExists`. Inconclusive probes return
    /// the system error. If locking fails or takes over a second, only a
    /// free name can be bound. Cleanup without the lock leaves the socket
    /// for the operator and emits a diagnostic.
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
        self.config.transport.clocks.check_blocking()?;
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
    /// an upgraded session. After startup, an error carries a [`ServeFailure`]
    /// with the drain report.
    pub fn serve(self) -> io::Result<crate::DrainReport> {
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
        let events = self.events.sink.weak();
        let threads = Threads::of_server(self.worker_idle_timeout, events);
        // Before the poller, which can have something to report.
        let listen = Listen {
            startup: self.startup,
            behind,
            threads: threads.clone(),
            sources: self.places,
            first: self.listener,
            events: self.events.clone(),
            transport: self.config.transport.clone(),
            admission: self.admission,
        }
        .ready()?;
        // Dropped however this ends, once the listener has cut off whoever is left.
        let (poller, _watcher) = Poller::start(
            Arc::clone(self.config.transport.clocks.clock()),
            threads.clone(),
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
            stop: self.events.stop.token(),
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
    threads: Threads,
    app: Arc<App>,
    config: Config,
    admission: crate::Admission,
    session_output: usize,
    stop: crate::StopToken,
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
                key: slot.seat.key.id,
                made: AtomicBool::new(false),
                poller: Arc::downgrade(&self.poller),
            }),
            leave: super::sync::Scope::new(),
            end,
            crowd: Crowd::default(),
            slot: Arc::clone(slot),
        }
    }

    async fn run(&self, slot: &Arc<Slot>, origin: Origin, cell: &ParkCell) -> Result<(), Failed> {
        let link = Socket::open(slot, self.admission, origin.start, &self.config)?;
        let total = link.total();
        let mut info = ContextInfo {
            connection: slot.whose.info,
            stop: self.stop.clone(),
            #[cfg(feature = "tls")]
            tls: link.stream.info().cloned(),
            ..ContextInfo::default()
        };
        let wire = Direct { link, cell };
        let whose = slot.whose.clone();
        let done = drive(
            wire,
            &self.app,
            &self.config,
            &mut info,
            whose,
            &self.threads,
        );
        let Some((Direct { link, .. }, leftover, handoff)) = done.await? else {
            return Ok(());
        };
        link.io.phase(Phase::Upgrade);
        link.remaining()?;
        // From here on the stream may go anywhere, and the slot with it, so a
        // panic is not left for that to find.
        let _unwinding = Unwinding(slot);
        let mut stream = Stream::new(
            link,
            crate::tuning::StreamTimeouts::upgraded(&self.config.transport),
        );
        let up = |stream: Stream| Upgraded {
            stream,
            leftover,
            info,
        };
        match handoff {
            Handoff::Takeover(session) => {
                let life = stream.link.io.life().clone();
                session(up(stream)).map_err(|error| {
                    // Only this connection can say it was cancelled. The handler
                    // may return an error it got from a different stream.
                    let failure = match life.budget() {
                        Err(reason) => Failed::from(reason),
                        Ok(_) => Failed::application(error),
                    };
                    upgraded(failure)
                })
            }
            Handoff::Session(open) => {
                let clock = self.config.transport.clocks.clock();
                let outbox = Outbox::new(
                    (slot.socket().clone(), slot.seat.key),
                    &self.poller,
                    slot.handle(),
                    total,
                    Arc::clone(clock),
                    (self.session_output, stream.pace.timeout()),
                );
                stream.link.stream = stream.link.stream.queue(Arc::clone(&outbox));
                stream.outbox = Some(Arc::clone(&outbox));
                let rung = Arc::new(AtomicBool::new(false));
                let notify = Notify {
                    key: slot.seat.key.id,
                    rung: std::sync::Arc::<_>::clone(&rung),
                    poller: Arc::downgrade(&self.poller),
                };
                let open = || open(up(stream), notify);
                let times = (total, &**clock);
                let ended = parked(slot, open, rung, cell, Owner(outbox), times).await;
                ended.map_err(upgraded)
            }
        }
    }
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
        if !self.done && !thread::panicking() && !phase.waits() {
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
    let in_time = || crate::time::budget(end, slot.check(|| straumr_time::now(clock))).map(drop);
    // Everything the session has sent, also while it was opened or dropped. It
    // is not called before that is out, as if it had waited for it itself.
    let sent = async || loop {
        match outbox.rest() {
            Rest::Sent => return Ok(()),
            Rest::Queued => {
                // If the connection has to wait for a thread after that.
                let times = Times {
                    end,
                    ..Times::default()
                };
                let ask = Ask::Sent(times, Arc::clone(outbox));
                cell.park(ask).await;
            }
            Rest::Failed(error) => return Err(error.into()),
        }
    };
    // The session's own error comes first, unless it only passes on that its
    // output cannot be sent. Asked before the session is dropped, which may
    // find out just then.
    let own = |ended: io::Result<()>| match ended {
        Err(error) if outbox.is_behind(&error) => Ok(()),
        ended => ended.map_err(Failed::application),
    };
    // What a session that is done with has sent goes out as well.
    let last = async |ended: Result<(), Failed>| {
        let sent = sent().await;
        ended.and(sent)
    };
    outbox.begin()?;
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
                    end,
                    ..Times::default()
                },
                session: Some((Arc::clone(&rung), Arc::clone(outbox))),
                told,
                room: false,
            };
            cell.park(ask).await;
            // What ended it comes before what has run out since.
            outbox.check()?;
            let event = due(&mut told).unwrap_or(Event::Readable);
            in_time()?;
            event
        };
        outbox.begin()?;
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
    key: crate::ConnectionId,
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

/// Tells a socket that says it has room and then takes nothing, as one does
/// whose system has no memory for it. Without a pause such a connection would
/// run again and again.
struct Crowd {
    /// How many waits for room in a row have ended at once and for nothing.
    vain: straumr_time::sockets::Vain,
    /// When the last one began. None after a pause.
    since: Option<Instant>,
}
impl Default for Crowd {
    fn default() -> Self {
        Self {
            vain: straumr_time::sockets::Vain::new(endpoint::PACE),
            since: None,
        }
    }
}
impl Crowd {
    /// Whether to wait for room, or else for [`PACE`](endpoint::PACE) at most.
    /// After a pause the socket gets another chance.
    fn waits(&mut self, now: Instant, reason: Option<Reason>) -> bool {
        if let Some(since) = self.since.take() {
            self.vain.waited(
                reason == Some(Reason::Ready),
                now.saturating_duration_since(since),
            );
            if self.vain.failed_after(VAIN_WAITS) {
                return false;
            }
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
    leave: super::sync::Scope,
    /// When `connection_timeout` ends it, whatever it waits for.
    end: Deadline,
    crowd: Crowd,
    // Dropped last, like the reference of every worker.
    slot: Arc<Slot>,
}
/// The waker of a connection. It is the same one all along, and an old one
/// costs a poll at most. It holds nothing of the connection.
struct Call {
    key: crate::ConnectionId,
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
impl Exec {
    /// The connection owns the thread for as long as this takes, so its
    /// synchronous code may run in place.
    fn run(self) {
        self.go(None);
    }
    /// Once the poller has ended it cannot wait any more, so this is the last time.
    fn resume(self, reason: Reason) {
        self.go(Some(reason));
    }
    /// What to wait for, and until when at most, if the socket may be one that
    /// only says it has room.
    fn pace(&mut self, interest: Interest, times: &mut Times, reason: Option<Reason>) -> Interest {
        let Interest::Duplex { input, room: true } = interest else {
            self.crowd = Crowd::default();
            return interest;
        };
        // real-time: it is about a system without memory, and a thread that would spin.
        let now = Instant::now();
        if self.crowd.waits(now, reason) {
            return interest;
        }
        times.look_at(super::park::SystemWake::at(now + endpoint::PACE));
        Interest::Duplex { input, room: false }
    }
    fn go(mut self, reason: Option<Reason>) {
        let waker = Waker::from(Arc::clone(&self.call));
        let mut cx = Context::from_waker(&waker);
        loop {
            // What was called for by now is there for this poll to find.
            self.call.made.swap(false, Ordering::AcqRel);
            if self
                .leave
                .enter(|| self.future.as_mut().poll(&mut cx))
                .is_ready()
            {
                return;
            }
            let ask = self.cell.take();
            // That it was called is enough to go on with, whoever it was. Without that, and
            // without an ask, somebody here waits for what nobody knows.
            debug_assert!(
                ask.is_some() || self.call.made.load(Ordering::Acquire),
                "a wait that nobody has asked for"
            );
            if matches!(ask, Some(Ask::Duplex { moved: true, .. })) {
                self.crowd = Crowd::default();
            }
            let mut times = Times {
                wake: Deadline::Never,
                end: self.end,
                look: None,
            };
            let (interest, told) = match ask {
                Some(Ask::Sent(times, outbox)) => {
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
                _ if reason == Some(Reason::Finished) => return,
                Some(Ask::Input {
                    mut times,
                    session,
                    told,
                    room,
                }) => {
                    let interest = if room {
                        Interest::Duplex { input: true, room }
                    } else {
                        Interest::Input
                    };
                    let interest = self.pace(interest, &mut times, reason);
                    let poller = std::sync::Arc::<_>::clone(&self.poller);
                    let (id, handle) = (self.slot.seat.key.id, self.slot.handle());
                    poller.park(
                        self.slot.seat.key,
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
                _ if self.call.made.load(Ordering::Acquire) => continue,
                Some(Ask::Application(interest)) => (interest, true),
                Some(Ask::Duplex {
                    input,
                    room,
                    wake,
                    told,
                    ..
                }) => {
                    times.wake = wake;
                    (Interest::Duplex { input, room }, told)
                }
                None => {
                    times.look_at(self.poller.retry_at());
                    (Interest::Called, true)
                }
            };
            let interest = self.pace(interest, &mut times, reason);
            let (poller, call) = (Arc::clone(&self.poller), Arc::clone(&self.call));
            let handle = self.slot.handle();
            poller.park(
                self.slot.seat.key,
                self.slot.socket().clone(),
                interest,
                times,
                Box::new(move |reason| self.resume(reason)),
            );
            // As above.
            if !told && handle.woken(call.key) {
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
    (left, end): (straumr_time::Remaining, Deadline),
    reads: &mut usize,
) -> Transfer<Probe<usize>> {
    link.arrived(buf, (left.min(link.write_timeout().budget()), end), reads)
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
            return cell.wait(Ask::called());
        };
        match peer.look(cx, turn)? {
            None => {
                straumr_time::repoll(cx.waker());
                cell.wait(Ask::called())
            }
            // As there: a stop is no news to the application.
            Some(interest) => cell.wait(Ask::Application(interest)),
        }
    })
    .await
}

/// The wire of a connection whose thread may block. During an exchange the
/// request body has the link, and this is gone. It is made anew once the link is back.
struct Direct<'a> {
    link: Socket<Transport>,
    cell: &'a ParkCell,
}
impl Direct<'_> {
    fn slot(&self) -> &Slot {
        self.link.slot()
    }
}
/// What takes a connection over here.
enum Handoff {
    Takeover(Takeover),
    Session(Opening),
}
/// The thread of the connection may block. Only [`Direct`] says so.
struct InPlace(());
impl Wire for Direct<'_> {
    const BLOCKING: bool = true;
    type Handoff = Handoff;
    fn cut(&self) -> Cut {
        Cut::Life(self.link.io.life().clone())
    }
    async fn read(&mut self, b: &mut [u8], d: Wait) -> Transfer<usize> {
        let read = self.link.read(b, d);
        self.link.io.settle(read)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Wait,
        shrink: &mut (dyn FnMut() + Send),
    ) -> Transfer<usize> {
        loop {
            if self.slot().called_back() {
                return Err(Halt::CalledBack);
            }
            let link = &mut self.link;
            let read = link.try_read(b, d, link.write_timeout());
            let now = link.now();
            // An error comes before the time: a connection that is over is
            // not to be answered.
            let read = read.and_then(|n| crate::time::left(d.0, now, d.1).map(|_| n));
            match link.io.settle(read)? {
                Probe::Done(n) => return Ok(n),
                Probe::Interrupted => continue,
                Probe::Blocked => {}
            }
            // There is nothing left to let go of the next time.
            shrink();
            let link = &self.link;
            let ask = Ask::Input {
                times: Times {
                    wake: Deadline::Never,
                    end: d.0.earlier(link.total()).unwrap_or(Deadline::At(now)),
                    look: None,
                },
                session: None,
                told: false,
                room: link.io.settle(link.offer())?,
            };
            self.cell.park(ask).await;
        }
    }
    fn write_policy(&self, timeout: straumr_time::Timeout) -> io::Result<()> {
        self.link.io.write_policy(timeout)
    }
    async fn write(&mut self, b: &[u8], d: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        self.link.write(b, d)
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        self.link.close(goodbye)
    }
    async fn handle<T>(
        &mut self,
        _owes: impl FnMut(&Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        let Self { link, cell } = self;
        let life = link.io.life().clone();
        let watched = link.on_disconnect.watches(super::drive::WorkPhase::Handler);
        let peer = watched.then_some(Watched::Link(link));
        let done = attend(cell, &life, peer, work).await;
        done.map_err(|failed| failed.during(Phase::Handler))
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        Some(&mut self.link.ahead)
    }
    async fn exchange(
        self,
        c: &mut ServerConn,
        app: &App,
        cfg: &Config,
        req: super::request::Pending,
        state: Arc<UploadState>,
    ) -> Result<(Self, Reply), Failed> {
        // The upload has the connection meanwhile, and whoever waits for that
        // has the upload.
        let (life, leave) = (self.link.io.life().clone(), self.leave());
        let Self { link, cell } = self;
        let upload = Upload {
            link,
            conn: std::mem::take(c),
            pump: cfg.pump(&state),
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
            threads: req.threads.clone(),
            waiting: None,
            yield_every: cfg.upload_yield_every.get(),
            reads: 0,
        };
        let req = req.attach(Body::new(Box::new(borrowed), Arc::clone(&state)));
        let watched = cfg.on_disconnect.watches(super::drive::WorkPhase::Handler);
        let peer = watched.then_some(Watched::Lent(&lease.0));
        // It goes after the reason is told, and may hold a reader of a reply.
        let mut work = std::pin::pin!(app.serve(req, leave));
        let reply = attend(cell, &life, peer, work.as_mut()).await;
        // What a look has found says so already.
        let reply = reply.map_err(|failed| match failed.phase {
            Some(_) => failed,
            None => state.lose_wire(Phase::Handler, failed),
        });
        // Only now is it what ends the exchange, and `work` has yet to go, as has a reply that
        // does not count.
        let ended = |failed: Failed| failed.shared(|lost| state.end(lost));
        let Some(upload) = lease.recall() else {
            // Nobody else takes it. The body is closed by now, so this is not for its reader.
            let gone = io::Error::other(crate::DriverFault::LostLease);
            return Err(ended(Failed::internal(gone).at(Phase::Handler)));
        };
        *c = upload.conn;
        if let Some(failed) = upload.broken {
            return Err(ended(failed));
        }
        let link = upload.link;
        match reply {
            Ok(reply) => Ok((Self { link, cell }, reply)),
            Err(failed) => Err(ended(failed)),
        }
    }
    fn takes(&self, upgrade: Upgrade) -> Result<Handoff, Upgrade> {
        match upgrade {
            Upgrade::Takeover(session) => Ok(Handoff::Takeover(session)),
            Upgrade::Session(open) => Ok(Handoff::Session(open)),
            other => Err(other),
        }
    }
    fn multiplexes(&self) -> bool {
        true
    }
    fn multiplex(self, start: h2::Start<'_>) -> impl Future<Output = Result<(), Failed>> {
        self.slot().never_waits();
        let line = Line {
            wire: self,
            input: false,
            room: false,
            told: false,
            moved: false,
        };
        h2::serve(line, start)
    }
    fn phase(&mut self, phase: Phase) {
        self.link.io.phase(phase);
    }
    fn woken(&self) -> bool {
        self.link.io.woken()
    }
    fn head(&mut self, head: bool) -> bool {
        self.slot().transition(head)
    }
    fn idle(&mut self, since: straumr_time::Reading) -> bool {
        self.slot().idle(since)
    }
    fn resume(&mut self) {
        self.slot().resume();
    }
}
impl Runs for Direct<'_> {
    type Inline = InPlace;
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        self.link.pull(r, b, arrived)
    }
    fn patience(&self) -> Option<(super::quiet::Patience, Arc<dyn Clock>)> {
        Some(self.link.terms())
    }
    fn inline(&self) -> Option<InPlace> {
        Some(InPlace(()))
    }
    fn alive(&self) -> Result<(), Cancelled> {
        self.link.remaining().map(drop)
    }
}

/// The socket of an HTTP/2 connection. Nothing here waits, so the connection
/// has its thread only while something moves. What was not ready in the last turn is what it
/// parks for.
struct Line<'d> {
    wire: Direct<'d>,
    input: bool,
    room: bool,
    /// It has heard of the stop, or that it has to make room.
    told: bool,
    /// Something went either way since it last parked.
    moved: bool,
}
impl h2::Stay for Line<'_> {
    fn alive(&self) -> Result<(), Cancelled> {
        self.wire.alive()
    }
    fn phase(&mut self, phase: Phase) {
        self.wire.phase(phase);
    }
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(self.wire.link.now()).unwrap_or(true) {
            return Poll::Ready(());
        }
        self.wire.cell.wait(Ask::Duplex {
            input: self.input,
            room: self.room,

            wake: end,
            told: self.told,
            moved: std::mem::take(&mut self.moved),
        })
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.wire.slot().stopping() {
            self.told = true;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}
impl Line<'_> {
    fn output<T>(&mut self, result: Transfer<Option<T>>) -> h2::Operation<T> {
        let Step::Done(done) = crate::time::step(result)? else {
            return Poll::Ready(Ok(Step::Interrupted));
        };
        self.room |= done.is_none();
        self.moved |= done.is_some();
        done.map_or(Poll::Pending, |t| Poll::Ready(Ok(Step::Done(t))))
    }
}
impl<'d> h2::Link for Line<'d> {
    type Wire = Direct<'d>;
    type Left = Ashore<'d>;
    fn wire(&mut self) -> &mut Self::Wire {
        &mut self.wire
    }
    fn begin(&mut self) {
        (self.input, self.room) = (false, false);
    }
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> h2::Operation<usize> {
        match self.wire.link.read_at_once(buf)? {
            Step::Interrupted => Poll::Ready(Ok(Step::Interrupted)),
            Step::Done(ReadNow::Done { count, owes }) => {
                if count == 0 {
                    self.wire.link.remaining()?;
                }
                self.room |= owes;
                self.moved = true;
                Poll::Ready(Ok(Step::Done(count)))
            }
            Step::Done(ReadNow::Later(flags)) => {
                self.room |= flags.contains(PollFlags::OUT);
                self.input |= flags.intersects(crate::blocking::endpoint::READABLE);
                Poll::Pending
            }
        }
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> h2::Operation<usize> {
        self.output(self.wire.link.write_at_once(data))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> h2::Operation<()> {
        self.output(self.wire.link.flush_at_once())
    }
    fn poll_evicted(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if h2::Link::evicted(self) {
            return Poll::Ready(());
        }
        Poll::Pending
    }
    fn evicted(&mut self) -> bool {
        let evicted = self.wire.slot().evicted();
        self.told |= evicted;
        evicted
    }
    fn report(&mut self, failed: Failed) -> Result<(), Failed> {
        self.wire.slot().failure(failed);
        Ok(())
    }
    /// The slot has the descriptor for as long as there is a connection, so it is shut here.
    fn release(self) -> Ashore<'d> {
        let Direct { link, cell } = self.wire;
        link.slot().socket().end();
        Ashore {
            io: link.io,
            cell,
            told: self.told,
        }
    }
}
/// What is left of the line once the socket is shut. That is always ready, for whoever would
/// ask, so nobody can.
struct Ashore<'d> {
    io: Conn,
    cell: &'d ParkCell,
    told: bool,
}
impl h2::Stay for Ashore<'_> {
    fn alive(&self) -> Result<(), Cancelled> {
        self.io.remaining().map(drop)
    }
    fn phase(&mut self, phase: Phase) {
        self.io.phase(phase);
    }
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(self.io.now()).unwrap_or(true) {
            return Poll::Ready(());
        }
        self.cell.wait(Ask::Duplex {
            input: false,
            room: false,

            wake: end,
            told: self.told,
            moved: false,
        })
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.io.slot().is_some_and(Slot::stopping) {
            self.told = true;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

/// A wait for the peer that has begun, with a read that found nothing.
#[derive(Clone, Copy)]
struct ReadWait {
    start: straumr_time::Reading,
    end: Deadline,
    limit: crate::UploadLimit,
}
/// What a read that does not wait has come to.
enum Arrived {
    /// The next [`read`](Upload::read) finds that, or the failure.
    Something,
    /// The peer has to be waited for, since then if it is late already.
    Nothing(Option<ReadWait>),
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
    fn lost(&mut self, phase: Phase, error: Failed) {
        self.broken = Some(self.state.lose_wire(phase, error));
    }
    /// It cannot be told any more what the parser has seen. The connection ends
    /// over that, unless the application panics first.
    fn astray(&mut self, failed: Failed) {
        self.state.lose_track();
        self.broken = Some(failed);
    }
    /// None if the parser needs more, which [`arrived`](Self::arrived) and
    /// [`wait`](Self::wait) get it.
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
                Ok(UploadStep::Need(_)) => return None,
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
        found.map_err(|failed| self.state.lose_wire(Phase::Handler, failed))
    }
    /// Get the parser what is there for it. That does not wait, so it may be
    /// on anybody's thread, and it costs the peer none of its time.
    fn arrived(&mut self) -> Arrived {
        let start = self.link.now();
        let (end, limit) = match self.pump.need(start, self.conn.continue_due()) {
            Err(e) => {
                drop(self.fail(e));
                return Arrived::Something;
            }
            // There may be no room for it.
            Ok(UploadNeed::Continue(_)) => return Arrived::Nothing(None),
            Ok(UploadNeed::Read(end, limit)) => (end, limit),
        };
        let buf = self.conn.read_buf();
        if !buf.is_empty() {
            let offered = buf.len();
            let write = self.link.write_timeout();
            match self
                .link
                .try_read(buf, Wait(end, Budget::Body(limit)), write)
            {
                Ok(Probe::Interrupted | Probe::Blocked) => {
                    return Arrived::Nothing(Some(ReadWait { start, end, limit }));
                }
                Ok(Probe::Done(n)) => self.received(offered, Ok(n)),
                Err(e) => self.received(offered, Err(e)),
            }
        } else {
            self.full();
        }
        Arrived::Something
    }
    /// Get the parser more input, blocking. The next [`read`](Self::read)
    /// finds that, or the failure. What this takes is counted from here, not
    /// from when it was found necessary, unless the wait has `begun` elsewhere.
    fn wait(&mut self, begun: Option<ReadWait>) {
        while !self.state.closed() {
            if let Some(begun) = begun {
                return self.receive(begun);
            }
            let start = self.link.now();
            match self.pump.need(start, self.conn.continue_due()) {
                Err(e) => drop(self.fail(e)),
                Ok(UploadNeed::Continue(d)) => {
                    let Some(sent) = self.state.interim(&mut self.pump, &mut self.conn) else {
                        return;
                    };
                    let out = match sent {
                        Ok(out) => out,
                        Err(failed) => return self.astray(failed.at(Phase::Continue)),
                    };
                    if let Err(e) = self
                        .link
                        .write(&out, &mut crate::blocking::WriteLimit::Until(d))
                    {
                        self.lost(Phase::Continue, e.into());
                    } else {
                        continue;
                    }
                }
                Ok(UploadNeed::Read(end, limit)) => self.receive(ReadWait { start, end, limit }),
            }
            return;
        }
    }
    fn full(&mut self) {
        let full = Failed::internal(io::Error::other(crate::DriverFault::ParserFull));
        self.astray(full.at(Phase::Body));
    }
    fn receive(&mut self, ReadWait { start, end, limit }: ReadWait) {
        let buf = self.conn.read_buf();
        if buf.is_empty() {
            return self.full();
        }
        let result = self
            .link
            .read_unless(buf, Wait(end, Budget::Body(limit)), &|| self.state.closed());
        // The handler withdrew its demand. The connection can still send a reply.
        if matches!(result, Err(Halt::CalledBack)) {
            return;
        }
        let offered = buf.len();
        self.pump.waited(start, self.link.now());
        self.received(offered, result);
    }
    fn received(&mut self, offered: usize, result: Transfer<usize>) {
        use crate::exchange::{ReadFailure, ReadOrigin};
        let input = crate::exchange::Input::checked(offered, result);
        let Err(failed) = UploadPump::feed(&mut self.conn, input) else {
            return;
        };
        match UploadPump::failed(ReadOrigin::Waited, failed) {
            ReadFailure::Fault(failed) => self.astray(failed.at(Phase::Body)),
            ReadFailure::Body(error) => drop(self.fail(error)),
            ReadFailure::Wire(failed) => self.lost(Phase::Body, failed),
        }
    }
}

// unranked: it is held for a read, which asks the application's clock.
// poison: is what tells `Lent::recover` of a read that has panicked.
use std::sync::Mutex as TellingMutex;
struct Lent {
    upload: TellingMutex<Option<Upload>>,
    state: Arc<UploadState>,
    /// How many reads for the body have begun of which the application has yet to see what
    /// came of them, and how many of those are done: every [`Fetching`], and what
    /// [`defer`](Self::defer) says.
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
            let panicked = io::Error::other(crate::DriverFault::UploadPanic);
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
    /// The body has something, and its reader gets it only with its next turn, to leave
    /// others theirs. Until then no look may find that the client has left. Say so
    /// before the connection is given back.
    fn defer(&self) {
        self.begun.fetch_add(1, Ordering::Release);
        self.done.fetch_add(1, Ordering::Release);
    }
    /// Before the application's turn. Nobody needs to tell the connection of what
    /// happens in there: it has a look right after. What was read for the body by
    /// now is there for the application to find.
    fn turn(&self) -> usize {
        self.state.stop_waiting(Waiting::Driver);
        self.done.load(Ordering::Acquire)
    }
    /// What a look has to say if a read for the body comes before it. None if there is none.
    fn reads(&self, turn: usize) -> Option<Option<Interest>> {
        // In this order, or one that ends in between would seem never to have
        // been under way.
        let begun = self.begun.load(Ordering::Acquire);
        let done = self.done.load(Ordering::Acquire);
        if done != turn {
            // The application may have the rest of the body by now, or hear why
            // not, and answer. It comes first, whatever became of the client.
            return Some(None);
        }
        (begun != done).then_some(Some(Interest::Called))
    }
    /// Look whether the client is still there, after the application's turn. The
    /// connection is not waited for: whoever has it, or takes it from here on, has
    /// this one come back. That also counts if there was nothing to see, since
    /// others can read the goodbye of TLS, and the socket never tells of it again.
    fn look(&self, cx: &Context<'_>, turn: usize) -> Result<Option<Interest>, Failed> {
        self.state.listen(cx);
        if let Some(first) = self.reads(turn) {
            return Ok(first);
        }
        let mut upload = match self.upload.try_lock() {
            Ok(upload) => upload,
            Err(TryLockError::Poisoned(poisoned)) => self.recover(poisoned.into_inner()),
            Err(TryLockError::WouldBlock) => return Ok(Some(Interest::Called)),
        };
        // Somebody may have read, or begun to, before the lock was free for this. Whoever
        // does so says it with the lock, so from here on this is the last of it.
        if let Some(first) = self.reads(turn) {
            return Ok(first);
        }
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
    fn run(self, begun: Option<ReadWait>) {
        // The lock is free again before anybody is woken.
        if let Some(upload) = &mut *self.fetched.0.lock() {
            upload.wait(begun);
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
/// so a poll never waits for the peer. It takes what has arrived, which is
/// most of a large upload, and has a thread of the server wait for the rest.
/// The connection's own would not do: a synchronous handler may be holding it
/// until this very body has been read somewhere else. That the body was polled
/// with the waker of the connection says nothing of that. The read may have been
/// given up by then, and the time of the peer runs on.
///
/// That thread takes no place under the app's worker limit, as the
/// connection's takes none. At most one waits for each connection, which
/// admission bounds, and a refusal would break off an upload half way.
struct Borrowed {
    lent: Arc<Lent>,
    threads: Threads,
    /// Closed as soon as a thread that waits for the peer is done. Nobody
    /// else touches the connection until then, the lock would block.
    waiting: Option<Pin<Box<async_channel::Receiver<()>>>>,
    /// So many reads in a row may find something before others get a turn.
    yield_every: usize,
    /// How many have since the last wait, in any number of polls.
    reads: usize,
}
impl Feed for Borrowed {
    fn poll_feed(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut [u8],
        mode: super::body::ReadMode,
    ) -> Poll<Result<usize, BodyError>> {
        loop {
            if let Some(waiting) = &mut self.waiting {
                ready!(waiting.as_mut().poll_next(cx));
                self.waiting = None;
            }
            let begun = if let Some(upload) = &mut *self.lent.borrow().upload {
                if let Some(result) = upload.read(buf) {
                    return Poll::Ready(result);
                }
                if mode == super::body::ReadMode::Blocking {
                    upload.wait(None);
                    continue;
                }
                match upload.arrived() {
                    // Before the connection is given back, or a look could take what comes.
                    Arrived::Nothing(begun) => Some((begun, Fetching::new(&self.lent))),
                    Arrived::Something => {
                        self.reads += 1;
                        if self.reads < self.yield_every {
                            continue;
                        }
                        self.lent.defer();
                        None
                    }
                }
            } else {
                return Poll::Ready(Err(BodyError::Unavailable));
            };
            self.reads = 0;
            let Some((begun, (fetching, waiting))) = begun else {
                straumr_time::repoll(cx.waker());
                return Poll::Pending;
            };
            // The driver reports it, as it does any failure of an upload.
            let thread = self.threads.reserve().map_err(|error| {
                let failure = BodyError::NoThread(Arc::new(error));
                self.lent.state.fail(failure)
            })?;
            thread.run(Box::new(move || fetching.run(begun)));
            self.waiting = Some(Box::pin(waiting));
        }
    }
}

/// An upgraded connection, on TCP, TLS or a Unix socket. It keeps its
/// admission slot until it is dropped, also on another thread.
///
/// A blocking WebSocket over it keeps to its timers without any timeout of the stream, as long
/// as the session is not parked. Its `shutdown()` ends both. It automatically
/// hears why the peer has left although a write has failed.
///
/// When the server stops, one read of a session that took over returns
/// [`ErrorKind::TimedOut`] early, which [`straumr_time::is_recalled`] tells from a timeout: there
/// may be input. Look at [`ContextInfo::stop`] after a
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
/// well if a parked session missed its write deadline. Over TLS a write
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
    pace: crate::pace::Pace,
    read_timeout: straumr_time::Timeout,
    told: bool,
    read_slice: Duration,
    waits: TransportWaits,
    /// That of a parked session, whose reads never wait for input.
    outbox: Option<Arc<Outbox>>,
}
impl Stream {
    fn new(link: Socket<Transport>, limits: crate::tuning::StreamTimeouts) -> Self {
        Self {
            read_slice: link.io.read_slice(),
            link,
            pace: crate::pace::Pace::new(limits.write),
            read_timeout: limits.read,
            told: false,
            waits: TransportWaits::default(),
            outbox: None,
        }
    }
    /// Bound every later read. The default is a day, and [`straumr_time::Timeout::Off`] is
    /// no limit. With zero it only looks for input. A parked session's reads wait for nothing to arrive, so this
    /// is not for them.
    pub fn set_read_timeout(&mut self, timeout: straumr_time::Timeout) {
        self.read_timeout = timeout;
    }
    /// Bound the wait per 16 KiB across writes, flushes and close. A takeover
    /// gets [`ErrorKind::WouldBlock`] on expiry and may retry. A parked session
    /// ends instead. Already queued output keeps its allowance. The default
    /// is `transport.write_timeout`. Returns any error updating TCP.
    pub fn try_set_write_timeout(&mut self, timeout: straumr_time::Timeout) -> io::Result<()> {
        self.link.io.write_policy(timeout)?;
        self.pace.set_timeout(timeout);
        if let Some(outbox) = &self.outbox {
            outbox.set_timeout(timeout);
        }
        Ok(())
    }
    /// End the write side, with close_notify on TLS. Reading remains possible.
    pub fn close(&mut self) -> io::Result<()> {
        self.paced(|s, timeout| match &s.outbox {
            Some(outbox) => s.output(outbox, |stream, left| {
                crate::time::attempt(stream.finish_writing(left))
            }),
            None => s.put_out(timeout, || s.link.finish_at_once()),
        })
    }
    /// A read or a write of one that is not parked.
    fn call(&self) -> Taken<'_> {
        let clock = Arc::clone(self.link.io.clock());
        Taken {
            waits: &self.waits,
            socket: self.link.slot().socket().clone(),
            slice: crate::clock::look(&*clock).capped(self.read_slice),
            clock,
        }
    }
    /// Carry the time spent across short writes, excluding the application's
    /// time between calls. A zero setting explicitly asks for a single look.
    fn paced<T>(
        &mut self,
        op: impl FnOnce(&Self, straumr_time::Timeout) -> io::Result<T>,
    ) -> io::Result<T> {
        let now = self.link.now();
        self.pace.watch(true, now);
        let left = self
            .pace
            .end()
            .left(now)
            .unwrap_or(straumr_time::Remaining::For(std::time::Duration::ZERO))
            .timeout();
        let done = if left.is_zero()
            && !self.pace.timeout().is_zero()
            && self.outbox.is_none()
            && !self.waits.suspended()
        {
            Err(self.waits.no_room())
        } else {
            op(self, left)
        };
        self.pace.watch(false, self.link.now());
        // A takeover owns retry after an observed timeout.
        if done
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::WouldBlock)
            && !self.waits.suspended()
        {
            self.pace.renew();
        }
        done
    }
    fn put_out<T>(
        &self,
        timeout: straumr_time::Timeout,
        mut op: impl FnMut() -> Transfer<Option<T>>,
    ) -> io::Result<T> {
        self.call().write(
            timeout,
            || Ok(self.link.io.end()?),
            || Ok(op()?.map_or(Attempt::Later(PollFlags::OUT), Attempt::Done)),
        )
    }
    /// That of a parked session. What it has sent counts, however late it is.
    fn output<T>(
        &self,
        outbox: &Outbox,
        mut op: impl FnMut(
            &mut &Transport,
            straumr_time::Remaining,
        ) -> Transfer<crate::time::Attempt<T>>,
    ) -> io::Result<T> {
        let end = self.pace.end();
        let io = &self.link.io;
        let until = std::cell::Cell::new(end);
        let left = || {
            let (left, end) = io.until(Wait(end, Budget::Write))?;
            until.set(end);
            Ok(left)
        };
        crate::time::retry(left, |left| {
            let mut stream = &self.link.stream;
            stream.end_at(io.clock(), until.get());
            op(&mut stream, left).map_err(|error| io.resolve(error))
        })
        .map_err(|error| over(outbox, error))
    }
}
/// The error of a parked session, which nobody would call to try again. So a
/// time that has run out is the end of the connection, as is a cancellation, also if the session
/// makes nothing of the error. The outbox keeps it, to know it again in what the session says.
/// What the system says is for the session to
/// judge: a peer that takes no more may still send.
fn over(outbox: &Outbox, error: Halt) -> io::Error {
    match error {
        Halt::Lost(e) => straumr_time::over(e),
        other => straumr_time::over(outbox.reported(outbox.fail(other))),
    }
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
            let result = self.link.try_read(
                buf,
                Wait(Deadline::Never, Budget::Write),
                self.pace.timeout(),
            );
            // This server's own end of the socket is not the peer's.
            return match result.map_err(|error| over(outbox, error))? {
                Probe::Done(0) => outbox.check().map_err(|e| over(outbox, e)).map(|()| 0),
                Probe::Done(n) => Ok(n),
                Probe::Interrupted => Err(ErrorKind::Interrupted.into()),
                Probe::Blocked => Err(ErrorKind::WouldBlock.into()),
            };
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut told = self.told;
        let link = &self.link;
        let read = self.call().read(
            self.read_timeout,
            || {
                // Asked first: an abort is a stop too, and must not pass for
                // one that leaves time to say goodbye.
                let stopping = !told && link.slot().stopping();
                let outer = link.io.end()?;
                if stopping {
                    // Before any input, or a peer that never stops sending would keep it back.
                    told = true;
                    return Err(Halt::CalledBack);
                }
                Ok(outer)
            },
            || match link.arrived_at_once(buf)? {
                ReadNow::Later(flags) => Ok(Attempt::Later(flags)),
                ReadNow::Done { count: 0, .. } => {
                    // The server may have cut it off itself.
                    link.remaining()?;
                    Ok(Attempt::Done(0))
                }
                ReadNow::Done { count, .. } => Ok(Attempt::Done(count)),
            },
        );
        self.told = told;
        read
    }
}
/// Not that of a parked session. Its reads wait for nothing, so that nobody would call it again
/// once the time to wait for input is over.
impl BoundedIo for Stream {
    fn bounded(&self) -> bool {
        self.outbox.is_none()
    }
}
impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.paced(|s, timeout| {
            if let Some(outbox) = &s.outbox {
                return s.output(outbox, |stream, left| {
                    let data = if data.is_empty() {
                        data
                    } else {
                        &data[..data.len().min(outbox.room()?)]
                    };
                    crate::time::attempt(s.link.io.write_once(stream, data, left))
                });
            }
            s.call().write_some(
                timeout,
                || Ok(s.link.io.end()?),
                &mut &s.link,
                |link| link.write_at_once(data),
                |link| link.offer(),
            )
        })?;
        self.pace.moved(n);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.paced(|s, timeout| match &s.outbox {
            Some(outbox) => s.output(outbox, |stream, left| {
                crate::time::attempt(stream.flush_within(left))
            }),
            None => s.put_out(timeout, || s.link.flush_at_once()),
        })
    }
}

#[cfg(test)]
mod tests;

impl straumr_time::Punctual for Stream {
    fn say_goodbye(&mut self, _: straumr_time::Confirmation) -> io::Result<()> {
        self.close()
    }
    fn shut_output(&self) -> io::Result<straumr_time::WriteEnd> {
        Ok(straumr_time::WriteEnd::Sent)
    }
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        if self.outbox.is_some() {
            return self.read(chunk);
        }
        self.call()
            .discard(self.read_timeout, || Ok(self.link.io.end()?), chunk)
    }
}
