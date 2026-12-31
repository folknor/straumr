//! Tokio drivers. Shutdown closes the listeners, wakes idle readers and gives
//! active handlers and upgraded sessions a shared drain budget. If the last
//! listener fails, the returned error carries a [`ServeFailure`] with the
//! listener error and the drain report.
//!
//! Pass an array or vector of listeners to [`Server::tcp`] to share one
//! admission budget. Use [`Server::serve`] for a mix of transports.
//!
//! `Server` bounds connection count, queue length and admission wait. Its
//! `config` controls the HTTP read and write budgets. Add an application
//! deadline with [`App::request_timeout`] where handlers need one. The
//! deadline ends when a handler returns a reply, so event streams can
//! stay open. The server sends a heartbeat in a quiet one every
//! [`Config::heartbeat`]. Producers should watch [`ContextInfo::stop`] to
//! finish during drain.
//! [`Config::on_disconnect`] drops one, or a handler, whose client has left.
//!
//! ```no_run
//! use std::time::Duration;
//! use straumr_server::{BodyLimit, Response, web::{App, runtime::Server}};
//! use tokio::net::TcpListener;
//!
//! async fn serve(listener: TcpListener, stop: impl Future<Output = ()>) -> std::io::Result<straumr_server::DrainReport> {
//!     let mut app = App::default();
//!     app.request_timeout(straumr_server::Timeout::After(Duration::from_secs(15)));
//!     app.route(straumr_server::Method::POST, "/heartbeat", BodyLimit(1 << 20), |req| async move {
//!         let read = req.body().collect(BodyLimit(1 << 20)).await;
//!         read.map(|_| Response::new(straumr_server::FinalStatus::NO_CONTENT))
//!     });
//!     let mut server = Server::new(app);
//!     server.admission.max_connections = 256;
//!     server.admission.admission_timeout = straumr_server::Timeout::After(Duration::from_secs(1));
//!     server.tcp(listener, stop).await
//! }
//! ```
#[cfg(feature = "h2")]
use super::h2;

use super::{
    App, Config, ContextInfo, Handoff, Peer, Reader, Resources, Threads, Upgrade, Upgraded, Whose,
    ahead::Ahead,
    drive::{self, Wire},
    quiet::{Patience, Wait as QuietWait},
    reply::TokioTakeover,
};
#[cfg(test)]
use crate::admission::Seat;
pub use crate::events::ServeFailure;
use crate::life::{Guard, Life};
use crate::time::{Budget, Halt, Transfer, Wait};
use crate::{
    ConnectionError, EventSink, InvalidSetting, ListenerEvent, Phase, Security, ServerStats,
    Stopped,
    admission::{Admitted, Arrival, Change, Door, Drain, Driver, Hall, Origin, Step, Term, Why},
    events::Counts,
    failure::{Failed, departed},
    goodbye::{self, Closes, Goodbye},
    time::{Deadline, left},
};
use futures_lite::{FutureExt as _, future::poll_once};
use std::{
    any::Any,
    convert::Infallible,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{Arc, mpsc::SyncSender},
    task::{Context, Poll},
};
use straumr_base::time::{Alarm, Clock};
use straumr_base::{nothing_locked, panics::discard};
use straumr_host::{SystemClock, TokioClock};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::JoinSet,
};

/// How the tasks of a server are reached.
#[derive(Default)]
pub(crate) struct Tokio {
    /// It keeps a wake that comes while the one who runs the server is busy.
    changed: Notify,
}
impl Driver for Tokio {
    /// Told once if the connection has to make room.
    type Holder = Arc<Notify>;
    type Handle = Arc<Notify>;
    fn handle(holder: &Arc<Notify>) -> Arc<Notify> {
        Arc::clone(holder)
    }
    type Call = Arc<Notify>;
    fn wake(
        holder: &mut Arc<Notify>,
        _: crate::ConnectionId,
        why: Why,
        _: bool,
    ) -> Option<Arc<Notify>> {
        match why {
            // The stop has a token for that, and the server drops the tasks that are left.
            Why::Stop | Why::Cut => None,
            Why::Evict => Some(Arc::clone(holder)),
        }
    }
    fn call(&self, wakes: Vec<Arc<Notify>>) {
        // Of tasks. One that has ended meanwhile is not there to notice.
        nothing_locked();
        wakes.iter().for_each(|wake| wake.notify_one());
    }
    fn ring(&self, _: Change) {
        self.changed.notify_one();
    }
    fn expired(&self) {
        self.changed.notify_one();
    }
}

#[cfg(test)]
pub(super) fn evict_idle_connection() {
    let seat = Seat::alone(
        Tokio::default(),
        crate::test_key(1, 3),
        crate::clock::system(),
        Arc::default(),
    );
    let now = straumr_base::time::Reading::system();
    assert!(seat.idle(now));
    let mut pending =
        crate::admission::AdmissionQueue::new(Default::default(), straumr_base::time::Timeout::Off);
    pending.push(now, now, ()).unwrap();
    let (evicted, _) = seat.hall.evict(pending.demand(), 1, now);
    EventSink::default().evicted(&evicted);
    assert!(seat.evicted() && seat.woken());
    assert!(!seat.hall.token().stopping());
}

/// Whose a connection is, which settles what it can be handed over
/// to, whether its requests can have tasks of their own.
trait Owner {
    type Handoff;
    fn takes(&self, upgrade: Upgrade) -> Result<Self::Handoff, Upgrade>;
    #[cfg(feature = "h2")]
    fn shared(&self) -> Option<h2::Shared>;
}
/// That of a listener. It has nobody to give a state to.
#[cfg(feature = "h2")]
use h2::Shared as ListenerOwner;
#[cfg(not(feature = "h2"))]
struct ListenerOwner;
impl Owner for ListenerOwner {
    type Handoff = TokioTakeover;
    fn takes(&self, upgrade: Upgrade) -> Result<TokioTakeover, Upgrade> {
        match upgrade {
            Upgrade::Tokio(session) => Ok(session),
            other => Err(other),
        }
    }
    #[cfg(feature = "h2")]
    fn shared(&self) -> Option<h2::Shared> {
        Some(self.clone())
    }
}
/// Whoever drives a stream of its own, and has not asked for any session to run.
struct Caller;
impl Owner for Caller {
    type Handoff = Box<dyn Any + Send>;
    fn takes(&self, upgrade: Upgrade) -> Result<Self::Handoff, Upgrade> {
        match upgrade {
            Upgrade::State(state) => Ok(state),
            other => Err(other),
        }
    }
    #[cfg(feature = "h2")]
    fn shared(&self) -> Option<h2::Shared> {
        None
    }
}

struct Socket<'a, S, O> {
    stream: S,
    cfg: &'a Config,
    life: Life,
    stop: Stopped,
    wake: Arc<Notify>,
    tcp: Below<S>,
    owner: O,
    inlet: Inlet,
}
impl<S: AsyncRead + AsyncWrite + Unpin, O> Socket<'_, S, O> {
    /// Wait for input, unless this is for a head and the server ends that.
    async fn input(&mut self, b: &mut [u8], d: Wait) -> Transfer<usize> {
        let head = self.life.reading();
        let result = tokio::select! {
            biased;
            _ = &mut self.stop, if head => Err(Halt::CalledBack),
            _ = self.wake.notified(), if head => Err(Halt::CalledBack),
            read = timed(&self.life, d, |cx| self.inlet.poll_read(cx, &mut self.stream, b)) => read,
        };
        match result {
            Err(Halt::Budget(_) | Halt::Over(_)) if head && self.life.woken() => {
                Err(Halt::CalledBack)
            }
            other => other,
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin, O> Closes for Socket<'_, S, O> {
    fn has_input(&self, unread: bool) -> bool {
        unread && !self.inlet.eof
    }
    async fn finish(
        &mut self,
        time: straumr_base::time::Timeout,
    ) -> Transfer<straumr_base::time::Reading> {
        let start = self.life.time();
        // Nobody wants it, and it is out of the peer's way.
        self.inlet.ahead.clear();
        let stream = &mut self.stream;
        timed(
            &self.life,
            Wait(Deadline::after(start, time), Budget::Write),
            |cx| Pin::new(&mut *stream).poll_shutdown(cx),
        )
        .await?;
        Ok(start)
    }
    async fn finish_now(&mut self, _: straumr_base::time::Timeout) {
        drop(futures_lite::future::poll_once(self.stream.shutdown()).await);
    }
    async fn skip(&mut self, buf: &mut [u8], end: Deadline) -> Transfer<usize> {
        let stream = &mut self.stream;
        timed(&self.life, Wait(end, Budget::Linger), |cx| {
            self.inlet.poll_read(cx, stream, buf)
        })
        .await
    }
}
/// Run `task` until `end`, None if that came first. The clock is asked before every poll of
/// the task, which may always have something to do, and never get to the timer otherwise.
async fn within<T>(
    clock: &Arc<dyn Clock>,
    end: Deadline,
    task: impl Future<Output = T>,
) -> Option<T> {
    if end == Deadline::Never {
        return Some(task.await);
    }
    let mut task = std::pin::pin!(task);
    let mut alarm = Alarm::off(Arc::clone(clock));
    alarm.set(end);
    poll_fn(|cx| {
        // Check expiry before starting work. A result from that poll wins,
        // including when the task used the last of its time.
        if end
            .passed(straumr_base::time::now(clock.as_ref()))
            .unwrap_or(true)
        {
            return Poll::Ready(None);
        }
        if let Poll::Ready(done) = task.as_mut().poll(cx) {
            return Poll::Ready(Some(done));
        }
        if alarm.poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

async fn timed<T>(
    life: &Life,
    Wait(d, budget): Wait,
    mut task: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Transfer<T> {
    // One poll of the connection can run the handler and any number
    // of immediately ready operations before the outer timer runs again.
    let (_, d) = life.until(Wait(d, budget))?;
    // Retry inside the original wait.
    let work = poll_fn(|cx| straumr_host::poll_again(task(cx), cx));
    let result = within(life.limits().clock(), d, work).await;
    // A supplied stream cannot be shut by this server. Keep its head failure.
    if matches!(budget, Budget::Head | Budget::Idle)
        && let Some(Err(e)) = result
    {
        return Err(Halt::Lost(e));
    }
    let (now, _) = life.budget()?;
    let result = result.ok_or(Halt::Budget(budget))??;
    left(d, now, budget)?;
    Ok(result)
}
/// The time a transport may take to become a stream of requests. Only one
/// that shakes hands spends it, so a plain connection cannot run out of it.
struct Handshake {
    clock: Arc<dyn Clock>,
    budget: straumr_base::time::Timeout,
    /// Whether to offer HTTP/2.
    #[cfg(feature = "tls")]
    protocols: crate::exchange::Protocols,
}
impl Handshake {
    #[cfg(feature = "tls")]
    async fn open_tls(
        self,
        socket: TcpStream,
        acceptor: crate::tls::Acceptor,
    ) -> Result<Ready<crate::tls::AsyncStream>, Failed> {
        let protocols = self.protocols;
        let opening = async {
            let opened = acceptor.accept_any(socket, protocols).await;
            opened.map_err(Failed::wire)
        };
        let (stream, info) = self.within(opening).await?;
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
        let end = Deadline::after(straumr_base::time::now(self.clock.as_ref()), self.budget);
        let in_time = || {
            left(
                end,
                straumr_base::time::now(self.clock.as_ref()),
                Budget::Handshake,
            )
        };
        in_time()?;
        let opened = within(&self.clock, end, opening).await;
        let opened = opened.ok_or(Halt::Budget(Budget::Handshake))??;
        in_time()?;
        Ok(opened)
    }
}
// One outer timer includes queueing, handshake, exchanges and any upgrade.
// A connection timeout aborts the operation even while a handler is pending.
// What is `settled` by then stays so, however late the clock is looked at. The end of a
// drain takes nothing back either: it cuts off what still goes on, and this is done.
//
// The task is the caller's to drop. By value it would be in the future of this twice.
async fn bounded<T>(
    life: &Life,
    settled: impl FnOnce(&T) -> bool,
    task: Pin<&mut impl Future<Output = Result<T, Failed>>>,
) -> Result<T, Unfinished> {
    let clock = life.limits().clock();
    let end = life.limits().total();
    let Some(done) = within(clock, end, task).await else {
        // The task is dropped after this, and says why to whoever it leaves.
        return Err(Unfinished::Over(life.limits().expire()));
    };
    let done = done.map_err(Unfinished::Failed)?;
    if !settled(&done) && end.passed(life.time()).unwrap_or(true) {
        return Err(Unfinished::Over(life.limits().expire()));
    }
    Ok(done)
}
use crate::life::Unfinished;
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
        // Other connections have read into the block that HTTP/2 lends, and a stream can look at
        // whatever is initialized. This part is not, as far as it is told.
        let len = buf.len();
        let mut whole = ReadBuf::new(buf);
        let mut read = whole.take(len);
        read.initialized_mut().fill(0);
        let polled = std::task::ready!(Pin::new(stream).poll_read(cx, &mut read));
        // Only request input can turn a stream error into a 408. Writes,
        // shutdown and HTTP/2 output never select that response.
        polled?;
        let n = read.filled().len();
        self.eof |= n == 0 && len > 0;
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
        use crate::{
            exchange::{Found, probe},
            time::Attempt,
        };
        if self.eof {
            return Poll::Ready(drive::gone());
        }
        let look = poll_fn(|cx| {
            let found = probe(
                self,
                |inlet| inlet.ahead.wants(owes),
                |inlet, buf, _| match inlet.poll_stream(cx, stream, buf) {
                    Poll::Pending => Ok(Attempt::Blocked),
                    Poll::Ready(Ok(n)) => Ok(Attempt::Done(n)),
                    Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {
                        Ok(Attempt::Interrupted)
                    }
                    Poll::Ready(Err(error)) => Err(departed(error)),
                },
                |inlet, bytes| inlet.ahead.keep(bytes),
            );
            match found {
                Err(failed) => return Poll::Ready(failed),
                Ok(Found::More) => straumr_base::time::repoll(cx.waker()),
                Ok(Found::Full | Found::Quiet) => {}
            }
            Poll::Pending
        });
        // The application was polled before this, and may have used up the
        // budget of the task, every time. This has a bound of its own.
        std::pin::pin!(tokio::task::unconstrained(look)).poll(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, O: Owner> Wire for Socket<'_, S, O> {
    type Handoff = O::Handoff;
    fn life(&self) -> &Life {
        &self.life
    }
    async fn read(&mut self, b: &mut [u8], d: Wait) -> Transfer<usize> {
        self.input(b, d).await
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        d: Wait,
        shrink: &mut (dyn FnMut() + Send),
    ) -> Transfer<usize> {
        {
            let mut input = std::pin::pin!(self.input(b, d));
            match poll_once(input.as_mut()).await {
                Some(input) => input,
                None => {
                    shrink();
                    input.await
                }
            }
        }
    }
    async fn read_arrived(&mut self, b: &mut [u8]) -> Option<Transfer<usize>> {
        let read = poll_fn(|cx| self.inlet.poll_read(cx, &mut self.stream, b));
        let read = futures_lite::future::poll_once(read).await?;
        // As behind every other read.
        if let Err(reason) = self.life.alive() {
            return Some(Err(Halt::Over(reason)));
        }
        match crate::time::step(read) {
            Ok(crate::time::Step::Interrupted) => None,
            Ok(crate::time::Step::Done(n)) => Some(Ok(n)),
            Err(e) => Some(Err(e)),
        }
    }
    fn write_policy(&self, timeout: straumr_base::time::Timeout) -> io::Result<()> {
        self.tcp
            .apply_write(&self.stream, self.cfg.transport.tcp, timeout)
    }
    async fn write(&mut self, mut b: &[u8], d: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        d.settle(|| self.tcp.has_left(&self.stream));
        let clock = self.cfg.transport.clocks.clock();
        let stream = &mut self.stream;
        while !b.is_empty() {
            let part = crate::blocking::endpoint::first(b);
            let n = timed(
                &self.life,
                Wait(
                    d.end(straumr_base::time::now(clock.as_ref())),
                    Budget::Write,
                ),
                |cx| Pin::new(&mut *stream).poll_write(cx, part),
            )
            .await?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            d.moved(n);
            b = &b[n..];
        }
        timed(
            &self.life,
            Wait(
                d.end(straumr_base::time::now(clock.as_ref())),
                Budget::Write,
            ),
            |cx| Pin::new(&mut *stream).poll_flush(cx),
        )
        .await?;
        d.pause(straumr_base::time::now(clock.as_ref()));
        Ok(())
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        let cfg = &self.cfg.transport;
        goodbye::close(&self.life.clone(), self, goodbye, cfg).await
    }
    async fn handle<T>(
        &mut self,
        mut owes: impl FnMut(&Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        if !self
            .cfg
            .on_disconnect
            .watches(super::drive::WorkPhase::Handler)
        {
            return Ok(work.await);
        }
        let mut work = std::pin::pin!(work);
        let stream = &mut self.stream;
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
    #[cfg(feature = "h2")]
    fn multiplexes(&self) -> bool {
        true
    }
    #[cfg(feature = "h2")]
    fn multiplex(self, start: h2::Start<'_>) -> impl Future<Output = Result<(), Failed>> {
        h2::serve(Line::new(self), start)
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        Some(&mut self.inlet.ahead)
    }
    fn takes(&self, upgrade: Upgrade) -> Result<O::Handoff, Upgrade> {
        self.owner.takes(upgrade)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin, O> drive::Sources for Socket<'_, S, O> {
    type Inline = Infallible;
    fn patience(&self) -> Option<(Patience, Arc<dyn Clock>)> {
        Some(Patience::terms(self.cfg))
    }
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        let clock = self.cfg.transport.clocks.clock();
        let mut quiet = Patience::of(self.cfg).read(r, clock);
        let watch = self
            .cfg
            .on_disconnect
            .watches(super::drive::WorkPhase::Source);
        let alive = || self.life.alive();
        let stream = &mut self.stream;
        // Most reads find something, and need none.
        let mut alarm = None;
        poll_fn(|cx| {
            if let Poll::Ready(read) = quiet.checked(cx, b, alive) {
                return Poll::Ready(read);
            }
            // The body of the request is nobody's any more.
            if watch && let Poll::Ready(gone) = self.inlet.poll_gone(cx, stream, Some(0)) {
                return Poll::Ready(Err(gone));
            }
            let again = match quiet.wait() {
                QuietWait::Again => true,
                QuietWait::Until(end) => {
                    let alarm = alarm.get_or_insert_with(|| Alarm::off(Arc::clone(clock)));
                    alarm.set(end);
                    // The source is polled before it, and may use up the budget of the task every
                    // time. The timer would never be seen to end then.
                    let ends = tokio::task::unconstrained(poll_fn(|cx| alarm.poll(cx)));
                    std::pin::pin!(ends).poll(cx).is_ready()
                }
            };
            if again {
                straumr_base::time::repoll(cx.waker());
            }
            Poll::Pending
        })
        .await
    }
}
/// The socket of an HTTP/2 connection, with what it waits for besides. Waiters
/// for a notification keep their place in the queue only while they live.
#[cfg(feature = "h2")]
struct Line<'p, S, O> {
    socket: Socket<'p, S, O>,
    evicted: Pin<Box<dyn Future<Output = ()> + Send>>,
    alarm: Alarm,
}
#[cfg(feature = "h2")]
impl<'p, S, O> Line<'p, S, O> {
    fn new(socket: Socket<'p, S, O>) -> Self {
        let wake = Arc::clone(&socket.wake);
        let alarm = Alarm::off(Arc::clone(socket.cfg.transport.clocks.clock()));
        Self {
            socket,
            evicted: Box::pin(async move { wake.notified().await }),
            alarm,
        }
    }
}
/// What is left of the line once HTTP/2 has let go of the stream. Work on the requests can go
/// on, and has the place of the connection for as long.
#[cfg(feature = "h2")]
struct Ashore {
    stop: Stopped,
    alarm: Alarm,
}
#[cfg(feature = "h2")]
impl h2::Stay for Ashore {
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.alarm.poll_until(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.stop).poll(cx)
    }
}

/// The connection has a bound of its own on how long it goes on. The budget of
/// its task may be used up by a request that is polled before the socket, every
/// time.
#[cfg(feature = "h2")]
fn unbudgeted<T>(
    cx: &mut Context<'_>,
    poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> h2::Operation<T> {
    let polled = std::pin::pin!(tokio::task::unconstrained(poll_fn(poll))).poll(cx);
    straumr_host::poll_again(polled, cx).map(crate::time::step)
}
#[cfg(feature = "h2")]
impl<S: AsyncRead + AsyncWrite + Unpin, O: Owner> h2::Stay for Line<'_, S, O> {
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.alarm.poll_until(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.socket.stop).poll(cx)
    }
}
#[cfg(feature = "h2")]
impl<'p, S: AsyncRead + AsyncWrite + Unpin, O: Owner> h2::Link for Line<'p, S, O> {
    type Wire = Socket<'p, S, O>;
    type Left = Ashore;
    fn wire(&mut self) -> &mut Self::Wire {
        &mut self.socket
    }
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> h2::Operation<usize> {
        let Socket { inlet, stream, .. } = &mut self.socket;
        unbudgeted(cx, |cx| inlet.poll_read(cx, stream, buf))
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> h2::Operation<usize> {
        let data = crate::blocking::endpoint::first(data);
        let stream = &mut self.socket.stream;
        unbudgeted(cx, |cx| Pin::new(&mut *stream).poll_write(cx, data))
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> h2::Operation<()> {
        let stream = &mut self.socket.stream;
        unbudgeted(cx, |cx| Pin::new(&mut *stream).poll_flush(cx))
    }
    fn has_left(&self) -> bool {
        self.socket.tcp.has_left(&self.socket.stream)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.evicted.as_mut().poll(cx)
    }
    fn shared(&self) -> Option<h2::Shared> {
        self.socket.owner.shared()
    }
    fn release(self) -> Ashore {
        Ashore {
            stop: self.socket.stop,
            alarm: self.alarm,
        }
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
struct Host<'a, S, O> {
    life: Life,
    wake: Arc<Notify>,
    tcp: Below<S>,
    owner: O,
    threads: &'a Threads,
}
/// A connection that is to be handed over, if it is, with the other descriptor of a socket that
/// is hidden in it.
type Over<S, O> = Option<(Upgraded<S>, <O as Owner>::Handoff, Option<socket2::Socket>)>;
fn connection<'a, S: AsyncRead + AsyncWrite + Unpin, O: Owner>(
    stream: S,
    app: &'a App,
    cfg: &'a Config,
    mut info: ContextInfo,
    host: Host<'a, S, O>,
) -> impl Future<Output = Result<Over<S, O>, Failed>> {
    let wire = Socket {
        stream,
        cfg,
        stop: host.life.token().stopped(),
        life: host.life,
        wake: host.wake,
        tcp: host.tcp,
        owner: host.owner,
        inlet: Inlet::default(),
    };
    let threads = host.threads;
    async move {
        let served = drive::drive(wire, app, cfg, &mut info, threads).await?;
        Ok(served.map(|(wire, leftover, handoff)| {
            let up = Upgraded {
                stream: wire.stream,
                leftover,
                info,
            };
            (up, handoff, wire.tcp.beside())
        }))
    }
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
/// A stop of [`ContextInfo::stop`] ends the wait for a request, also with half a head, and the
/// connection says goodbye. On HTTP/2 the goodbye begins once the connection sees the stop, and a
/// request that comes in just before can still be served. One that is served goes on, for as long
/// as `connection_timeout` lets it.
///
/// What went wrong and was answered goes to [`Resources::events`], for the connection that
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
    resources: Resources,
) -> Result<Option<Handoff<S>>, ConnectionError> {
    let Resources { threads, events } = resources;
    own_clock(&mut cfg);
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    let life = Life::own(
        &cfg.transport,
        cfg.transport.clocks.now(),
        whose,
        info.stop.clone(),
    );
    let wake = Arc::default();
    let served = {
        let host = Host {
            tcp: Below::Nothing,
            life: life.clone(),
            wake,
            owner: Caller,
            threads: &threads,
        };
        let task = std::pin::pin!(connection(stream, app, &cfg, info, host));
        bounded(&life, |_| false, task).await
    };
    let phase = life.current();
    if let Some(ended) = life.result() {
        return ended.map(|()| None).map_err(|failed| failed.ended(phase));
    }
    // Its time was up before anything was done, and it has asked for nothing by then.
    if phase == Phase::Setup
        && matches!(
            served,
            Err(Unfinished::Over(crate::Cancelled::ConnectionDeadline))
        )
    {
        return Ok(None);
    }
    served
        .map(|up| up.map(|(stream, state, _)| (stream, state)))
        .or_else(|unfinished| match life.interrupted(unfinished) {
            Some(failed) => Err(failed.ended(phase)),
            None => Ok(None),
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
    /// If this layer is reached by a nested call on either blocking driver,
    /// or by [`App::call_blocking`], it returns a 500 with
    /// [`crate::InvalidSetting::RequestTimeoutWithoutTokio`] in [`super::Reply::error`].
    /// Futures must yield. An interim Continue write has its own write deadline
    /// and can delay the timeout response. A running sync handler keeps its
    /// slot until it returns.
    pub fn request_timeout(&mut self, budget: straumr_base::time::Timeout) {
        self.has_deadline = true;
        self.layer(move |req, next| async move {
            if next.blocking {
                return io::Error::from(crate::InvalidSetting::RequestTimeoutWithoutTokio).into();
            }
            let clock = Arc::clone(&next.clock);
            let deadline = Deadline::after(straumr_base::time::now(clock.as_ref()), budget);
            let connection = next.offload.whose.connection();
            let stream = next.offload.whose.stream;
            if !deadline
                .passed(straumr_base::time::now(clock.as_ref()))
                .unwrap_or(true)
                && let Some(reply) = within(&clock, deadline, next.run(req)).await
                && !deadline
                    .passed(straumr_base::time::now(clock.as_ref()))
                    .unwrap_or(true)
            {
                return reply;
            }
            // diagnostics only: the layer answers for it, and `Reply::timed_out` tells the others.
            straumr_diagnostics::report!(crate::telemetry::Event::ServerRequestTimeout {
                stream,
                connection
            });
            super::Reply::late()
        });
    }
}

mod listener;
use listener::{Accepted, Listen, Setup, next_accept};
pub use listener::{Listener, Listeners};
mod stream;
#[cfg(unix)]
pub use straumr_host::UnixStream;
pub use stream::Stream;
use stream::{Below, hides};

/// Serves an [`App`] on listeners. A reply made with
/// [`Reply::takeover_tokio`](super::Reply::takeover_tokio) can take the connection over on
/// every one of them.
pub struct Server {
    pub app: Arc<App>,
    pub config: Config,
    pub admission: crate::Admission,
    /// First listener number, as in [`ContextInfo::connection`]. Listeners are numbered in order.
    pub listener: crate::ListenerId,
    /// How long an idle thread of this server remains available for reuse.
    /// It runs offloaded synchronous handlers, layers and body sources; how
    /// many may run at once is the [`App`]'s
    /// [`max_workers`](App::max_workers), shared with every server of the app.
    pub worker_idle_timeout: straumr_base::time::Timeout,
    counts: Arc<Counts>,
    events: EventSink,
}
impl Server {
    pub fn new(app: App) -> Self {
        let counts = Arc::new(Counts::of_server());
        Self {
            app: Arc::new(app),
            config: Config::default(),
            admission: crate::Admission::default(),
            listener: crate::ListenerId::default(),
            worker_idle_timeout: straumr_base::time::Timeout::After(
                crate::tuning::web::DEFAULT_WORKER_IDLE_TIMEOUT,
            ),
            events: EventSink::counting(Arc::clone(&counts)),
            counts,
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
    /// [`ServerStats::dropped_events`] counts, and holds up nothing. The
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
    /// How many connections the server has, and what it has turned away or could not tell. Take
    /// this before serving.
    pub fn stats(&self) -> ServerStats {
        ServerStats::new(Arc::clone(&self.counts))
    }

    /// Serve any combination of HTTP and HTTPS listeners. Each TLS listener
    /// has its own acceptor.
    pub async fn serve(
        self,
        listeners: impl IntoIterator<Item = Listener>,
        shutdown: impl Future<Output = ()>,
    ) -> io::Result<crate::DrainReport> {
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
    ) -> io::Result<crate::DrainReport> {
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
    /// reported as [`Application`](crate::FailureCause::Application), unless it
    /// comes directly from a TLS stream of
    /// straumr-tls. That is taken for the stream it makes of this socket, so
    /// wrap the error of any other. Return a Unix socket as a `runtime::UnixStream`.
    ///
    /// On Linux and Android a reply can change `TCP_USER_TIMEOUT`, see
    /// [`TcpOptions::user_timeout_floor`](crate::TcpOptions::user_timeout_floor). In a
    /// `TcpStream` or a `tls::AsyncStream` the server finds the socket. For a stream of any other
    /// type it keeps a second descriptor of each connection, so half as many fit under the limit
    /// of the process.
    pub async fn tcp_with<S, H, F>(
        self,
        listeners: impl Into<Listeners<TcpListener>>,
        shutdown: impl Future<Output = ()>,
        accept: H,
    ) -> io::Result<crate::DrainReport>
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
    ) -> io::Result<crate::DrainReport> {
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
    ) -> io::Result<crate::DrainReport> {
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
    ) -> io::Result<crate::DrainReport>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: Fn(L::Stream, Handshake) -> F + Send + Sync + 'static,
        F: Future<Output = Result<Ready<S>, Failed>> + Send,
    {
        let Listeners(listeners) = listeners;
        self.validate(listeners.len())?;
        let clock = own_clock(&mut self.config);
        let config = Arc::new(self.config.clone());
        let hall = Arc::new(Hall::new(Tokio::default(), Arc::clone(&self.counts)));
        hall.configure(Arc::clone(&clock), self.admission);
        // They are the application's, and their drop may look at the stop or wait for it.
        let mut shutdown = Box::pin(shutdown);
        let accept = Arc::new(accept);
        // If this is dropped or panics, the door goes first, with whoever waits there. Then
        // the stop is told, also to workers that outlive the tasks. Then those go.
        let mut tasks = Tasks::default();
        // Closed once no request has a task any more.
        #[cfg(feature = "h2")]
        let (alive, requests) = async_channel::bounded(1);
        let numbers = crate::admission::ListenerNumbers::new(self.listener, listeners.len())?;
        let on = numbers.iter().zip(&listeners);
        let on = on.map(|(index, l)| l.listens_on(index, security));
        let term = Term::begin(Arc::clone(&hall), self.events.clone(), on.collect());
        #[cfg(unix)]
        let retirements: Vec<_> = listeners.iter().filter_map(Listen::retirement).collect();
        let mut door = Door::new(
            (Arc::clone(&hall), self.events.clone()),
            self.admission,
            self.config.transport.connection_timeout,
            (numbers, listeners),
            |_, _| Arc::default(),
        );
        let threads = Threads::of_server(self.worker_idle_timeout, self.events.weak());
        let mut alarm = Alarm::off(Arc::clone(&clock));
        loop {
            // A queue that gets many places at once would hold up the runtime. Nobody is
            // accepted here whom nothing is decided of.
            tokio::task::consume_budget().await;
            if poll_once(shutdown.as_mut()).await.is_some() {
                break;
            }
            let admitted = match door.next() {
                Step::Admit(admitted) => admitted,
                Step::Close => break,
                Step::Wait(wait) => {
                    alarm.set(wait.until);
                    let retry = wait.retry;
                    tokio::select! {
                        biased;
                        () = shutdown.as_mut() => break,
                        _ = tasks.join_next(), if !tasks.is_empty() => continue,
                        _ = poll_fn(|cx| alarm.poll(cx)) => continue,
                        () = hall.driver.changed.notified() => continue,
                        // real-time: for the system's sake, and the time of the runtime may be paused.
                        () = async { SystemClock.sleep_until(retry.unwrap_or(wait.now)).await }, if retry.is_some() => continue,
                        (index, result) = next_accept(&door, wait.now) => {
                            match door.accepted(index, result) {
                                Some(admitted) => admitted,
                                None if door.has_failed() => break,
                                None => continue,
                            }
                        }
                    }
                }
            };
            let Admitted { arrival, seat } = admitted;
            let Arrival {
                socket: stream,
                origin,
                ..
            } = arrival;
            let Origin { key, peer, start } = origin;
            // Before the task, which may be dropped without ever running.
            let wake = Arc::clone(&seat.handle);
            let info = ContextInfo {
                connection: key.info(peer),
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
                protocols: crate::exchange::Protocols::web(&cfg),
            };
            let accept = Arc::clone(&accept);
            let threads = Threads::clone(&threads);
            #[cfg(feature = "h2")]
            let alive = alive.clone();
            let tcp = self.config.transport.tcp;
            tasks.spawn(whose.clone(), events, async move {
                let life = Life::task(&cfg.transport, start, Arc::new(seat), whose);
                let mut running = Guard::new(&life);
                let result = std::panic::AssertUnwindSafe(async {
                    let task = std::pin::pin!(async {
                        let stop = life.token();
                        let setup = stream.setup(tcp, cfg.transport.write_timeout, hides::<S>());
                        let beside = setup.map_err(Failed::wire)?;
                        life.phase(Phase::Handshake);
                        // The hook goes no further once it is not wanted any more.
                        let ready = tokio::select! {
                            biased;
                            _ = stop.stopped() => return Ok(Ended::Cut),
                            _ = wake.notified() => return Ok(Ended::Cut),
                            // Boxed, since the connection has no more use for it after that.
                            r = Box::pin(accept(stream, handshake)) => r?,
                        };
                        // The handshake has a budget of its own, which may outlast
                        // the connection's. No request is served then.
                        if let Err(over) = life.alive() {
                            // It may have been called back meanwhile.
                            if life.woken() {
                                return Ok(Ended::Cut);
                            }
                            return Err(over.into());
                        }
                        #[cfg(feature = "tls")]
                        if let Some(info) = &ready.tls {
                            life.whose().secured(info);
                        }
                        #[cfg(feature = "tls")]
                        let info = ContextInfo {
                            tls: ready.tls,
                            ..info
                        };
                        let host = Host {
                            tcp: Below::of(beside),
                            life: life.clone(),
                            wake,
                            #[cfg(not(feature = "h2"))]
                            owner: ListenerOwner,
                            #[cfg(feature = "h2")]
                            owner: ListenerOwner {
                                app: Arc::clone(&app),
                                alive,
                            },
                            threads: &threads,
                        };
                        let served = connection(ready.stream, &app, &cfg, info, host).await?;
                        if let Some((up, session, beside)) = served {
                            life.alive()?;
                            life.phase(Phase::Upgrade);
                            let up = Upgraded {
                                stream: Stream::new(up.stream).taken(&cfg.transport, beside),
                                leftover: up.leftover,
                                info: up.info,
                            };
                            let done = session(up).await;
                            done.map_err(|e| Failed::application(e).during(Phase::Upgrade))?;
                        } else if life.evicted() {
                            return Ok(Ended::Cut);
                        }
                        Ok(Ended::Served)
                    });
                    let settled = |ended: &Ended| *ended == Ended::Cut;
                    bounded(&life, settled, task).await
                })
                // panic: reported, and dropped below.
                .catch_unwind()
                .await;
                match result {
                    Ok(Ok(_)) => running.finish(Ok(())),
                    Ok(Err(unfinished)) => {
                        let failed = life.interrupted(unfinished);
                        running.finish(failed.map_or(Ok(()), Err));
                    }
                    Err(payload) => {
                        running.finish(Ok(()));
                        life.whose().panicked(life.current());
                        discard(payload);
                    }
                }
            });
        }
        let result = term.close(door);
        drop(shutdown);
        let over = loop {
            match term.drain(hall.now()) {
                Drain::Over(over) => break over,
                Drain::Wait { until, .. } => {
                    alarm.set(until);
                    tokio::select! {
                        biased;
                        _ = tasks.join_next(), if !tasks.is_empty() => {}
                        _ = poll_fn(|cx| alarm.poll(cx)) => {}
                        () = hall.driver.changed.notified() => {}
                    }
                }
            }
        };
        drop(alarm);
        if over.survivors > 0 {
            tasks.running.abort_all();
        }
        while tasks.join_next().await {}
        // Those of HTTP/2 were told to end with their connections. Whoever waits
        // for the server may take away what they use.
        #[cfg(feature = "h2")]
        drop(alive);
        #[cfg(feature = "h2")]
        let _closed = requests.recv().await;
        // Path cleanup runs beside the drain. Waiting for it earlier could
        // delay aborting tasks whose drain budget is already spent.
        #[cfg(unix)]
        for retired in retirements {
            // Each owner starts cleanup independently when its listener drops.
            // A closed channel also covers unwinding in the cleanup thread.
            let _finished = retired.recv().await;
        }
        // The application's, whose drop may panic. A server that has drained says so last, and
        // nothing can drop it from here on.
        drop((accept, threads, config, self, clock, hall));
        term.finish(result, over)
    }
}
/// Attribution stays with the future even if cancelled before its first poll.
/// The sink stays open until teardown has reported any panic.
struct ConnectionTask<F> {
    work: Option<Pin<Box<F>>>,
    polling: bool,
    whose: Whose,
    events: EventSink,
}
impl<F: Future<Output = ()>> Future for ConnectionTask<F> {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.polling = true;
        let Some(work) = self.work.as_mut() else {
            // Drop already took the work. There is nothing left to poll.
            return Poll::Ready(());
        };
        let result = work.as_mut().poll(cx);
        self.polling = false;
        result
    }
}
impl<F> Drop for ConnectionTask<F> {
    fn drop(&mut self) {
        let mut dropped = false;
        straumr_base::panics::contain(|| {
            drop(self.work.take());
            dropped = true;
        });
        if self.polling || !dropped {
            let Whose { info, .. } = self.whose;
            self.events.emit(ListenerEvent::TaskPanicked { info });
        }
    }
}
#[derive(Default)]
struct Tasks {
    running: JoinSet<()>,
}
impl Tasks {
    fn is_empty(&self) -> bool {
        self.running.is_empty()
    }
    fn spawn(
        &mut self,
        whose: Whose,
        events: EventSink,
        connection: impl Future<Output = ()> + Send + 'static,
    ) {
        self.running.spawn(ConnectionTask {
            work: Some(Box::pin(connection)),
            polling: false,
            whose,
            events,
        });
    }
    async fn join_next(&mut self) -> bool {
        let Some(result) = self.running.join_next().await else {
            return false;
        };
        if let Err(error) = result {
            discard(error);
        }
        true
    }
}
/// What an accept hook returned.
fn hooked(error: io::Error) -> Failed {
    #[cfg(feature = "tls")]
    if !matches!(
        straumr_tls::StreamFailure::of(&error),
        straumr_tls::StreamFailure::Unmarked
    ) {
        return Failed::wire(error);
    }
    Failed::application(error)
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

/// A Unix socket with cleanup at shutdown. Reserve the persistent sibling
/// `.NAME.straumr-lock`. Cleanup requires this lock.
/// See [`blocking::Server::bind_unix`](super::blocking::Server::bind_unix) for directory
/// permissions, locking, stale socket replacement and binding errors.
#[cfg(unix)]
pub struct Local {
    listener: tokio::net::UnixListener,
    // Drop the socket before releasing the path owner, including on cancellation.
    _release: std::sync::mpsc::Sender<()>,
    retired: async_channel::Receiver<()>,
    binding: straumr_base::ids::BindingId,
}
#[cfg(unix)]
impl Local {
    /// Diagnostic number for path locking and cleanup.
    pub fn binding(&self) -> straumr_base::ids::BindingId {
        self.binding
    }

    /// Requires a Tokio runtime with I/O enabled. Resolve a relative name
    /// at this call. One dedicated thread per listener binds and later cleans
    /// up the path. Normal shutdown starts the drain clock before waiting
    /// for cleanup. Cancellation releases the same owner without waiting for
    /// filesystem operations.
    pub fn bind(path: impl Into<std::path::PathBuf>) -> impl Future<Output = io::Result<Self>> {
        let path = std::path::absolute(path.into());
        async move {
            let path = path?;
            let runtime = tokio::runtime::Handle::current();
            let (ready, bound) = tokio::sync::oneshot::channel();
            let (done, retired) = async_channel::bounded::<()>(1);
            let (release, wait) = std::sync::mpsc::channel();
            let owner = straumr_host::NamedThread::new(straumr_host::ThreadRole::Reaper);
            drop(owner.spawn(move || {
                let result = super::local::bind(path).and_then(|(listener, file)| {
                    if let Err(error) = listener.set_nonblocking(true) {
                        drop(listener);
                        return Err(error);
                    }
                    let _entered = runtime.enter();
                    let listener = tokio::net::UnixListener::from_std(listener)?;
                    Ok((
                        Self {
                            listener,
                            _release: release,
                            retired,
                            binding: file.binding,
                        },
                        file,
                    ))
                });
                drop(runtime);
                match result {
                    Ok((local, file)) => {
                        drop(ready.send(Ok(local)));
                        // The sender has no other owner, even if bind was cancelled.
                        let _released = wait.recv();
                        drop(file);
                    }
                    Err(error) => drop(ready.send(Err(error))),
                }
                drop(done);
            })?);
            bound
                .await
                .map_err(|_| io::Error::other("Unix listener owner ended during bind"))?
        }
    }
    pub async fn serve(
        self,
        server: Server,
        stop: impl Future<Output = ()>,
    ) -> io::Result<crate::DrainReport> {
        // Dropping the listener releases the path owner as the drain begins.
        server.serve([Listener::Local(self)], stop).await
    }
}

#[cfg(all(test, unix))]
#[tokio::test(flavor = "current_thread")]
async fn a_locked_path_does_not_delay_the_stop() {
    let scratch = straumr_test_support::Scratch::new("stop-before-cleanup");
    let path = scratch.path().join("s.sock");
    let local = Local::bind(&path).await.unwrap();
    let name = super::local::lock_name(&path).unwrap();
    let lock = std::fs::OpenOptions::new().write(true).open(name).unwrap();
    lock.try_lock().unwrap();
    let (tx, events) = std::sync::mpsc::sync_channel(8);
    let server = Server::new(App::default()).with_events(tx);
    let mut serving = Box::pin(local.serve(server, async {}));
    assert!(poll_once(serving.as_mut()).await.is_none());
    assert!(
        events
            .try_iter()
            .any(|event| matches!(event, ListenerEvent::Stopping { forced: false }))
    );
    assert!(path.exists());
    drop(lock);
    serving.await.unwrap();
    assert!(!path.exists());
}

#[cfg(test)]
mod tests;
