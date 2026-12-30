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
use super::{
    App, Config, ContextInfo, Handoff, Peer, Reader, Resources, Threads, Upgrade, Upgraded, Whose,
    ahead::Ahead,
    drive::{self, Cut, Wire},
    h2,
    quiet::{self, Patience, Wait as QuietWait},
    reply::TokioTakeover,
};
pub use crate::events::ServeFailure;
use crate::time::{Budget, Halt, Transfer, Wait};
use crate::{
    Cancelled, ConnectionError, EventSink, InvalidSetting, ListenerEvent, Phase, Security,
    ServerStats, Stopped,
    admission::{
        Admitted, Arrival, Change, Door, Drain, Driver, Hall, Origin, Seat, Step, Term, Why,
    },
    events::Counts,
    failure::{Failed, departed},
    goodbye::{self, Closes, Goodbye, Place},
    time::{Deadline, left},
};
use futures_lite::{FutureExt as _, future::poll_once};
use std::{
    any::Any,
    convert::Infallible,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
    task::{Context, Poll},
};
use straumr_base::{nothing_locked, panics::discard};
use straumr_time::{Alarm, Clock, SystemClock, TokioClock};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::JoinSet,
};

/// How the tasks of a server are reached.
#[derive(Default)]
struct Tokio {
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
    let held = Held::alone(crate::test_key(1, 3), crate::clock::system());
    let now = straumr_time::Reading::system();
    assert!(held.seat.idle(now));
    let mut pending =
        crate::admission::AdmissionQueue::new(Default::default(), straumr_time::Timeout::Off);
    pending.push(now, now, ()).unwrap();
    let (evicted, _) = held.seat.hall.evict(pending.demand(), 1, now);
    EventSink::default().evicted(&evicted);
    assert!(held.evicted());
    assert!(held.woken(&held.seat.hall.token().stopped()));
    assert!(!held.seat.hall.token().stopping());
}

/// The place of a connection, from its admission until this is dropped.
struct Held {
    seat: Seat<Tokio>,
    /// Told once if the connection has to make room.
    wake: Arc<Notify>,
}

impl crate::ConnectionInfo {
    // A standalone driver needs a private seat even when the caller has
    // chosen to leave its reports anonymous.
    fn seat_key(self) -> crate::ConnectionKey {
        crate::ConnectionKey {
            id: self.id.unwrap_or_else(crate::ConnectionId::next),
            listener: self.listener,
        }
    }
}
impl Held {
    fn new(seat: Seat<Tokio>) -> Self {
        Self {
            wake: Arc::clone(&seat.handle),
            seat,
        }
    }

    /// Nobody waits for the place of a connection without a listener.
    fn alone(whose: crate::ConnectionKey, clock: Arc<dyn Clock>) -> Self {
        Self::new(Seat::alone(Tokio::default(), whose, clock, Arc::default()))
    }

    /// It closes from here on. Whether it had to.
    fn close(&self) -> bool {
        self.seat.close(|_| ()).0
    }

    /// A caller without a listener can also stop its connection independently.
    fn woken(&self, stop: &Stopped) -> bool {
        stop.stopping() || self.seat.woken()
    }

    fn evicted(&self) -> bool {
        self.seat.evicted()
    }
}

/// Whose a connection is, which settles three things together: what it can be handed over
/// to, whether its requests can have tasks of their own, and who hears how it ended.
trait Owner {
    type Handoff;
    fn takes(upgrade: Upgrade) -> Result<Self::Handoff, Upgrade>;
    fn shared(&self) -> Option<h2::Shared>;
    /// Tell of the failure that has ended it, or give it back for its caller.
    fn hear(&self, whose: &Whose, phase: Phase, failed: Failed) -> Result<(), Failed>;
}
/// That of a listener. It has nobody to give a state to.
impl Owner for h2::Shared {
    type Handoff = TokioTakeover;
    fn takes(upgrade: Upgrade) -> Result<TokioTakeover, Upgrade> {
        match upgrade {
            Upgrade::Tokio(session) => Ok(session),
            other => Err(other),
        }
    }
    fn shared(&self) -> Option<h2::Shared> {
        Some(self.clone())
    }
    fn hear(&self, whose: &Whose, phase: Phase, failed: Failed) -> Result<(), Failed> {
        whose.failure(phase, failed);
        Ok(())
    }
}
/// Whoever drives a stream of its own, and has not asked for any session to run.
struct Caller;
impl Owner for Caller {
    type Handoff = Box<dyn Any + Send>;
    fn takes(upgrade: Upgrade) -> Result<Self::Handoff, Upgrade> {
        match upgrade {
            Upgrade::State(state) => Ok(state),
            other => Err(other),
        }
    }
    fn shared(&self) -> Option<h2::Shared> {
        None
    }
    fn hear(&self, _: &Whose, _: Phase, failed: Failed) -> Result<(), Failed> {
        Err(failed)
    }
}

struct Socket<'a, S, O> {
    stream: S,
    cfg: &'a Config,
    total: Deadline,
    /// One for as long as this lives, so that no read has to register anew.
    stop: Stopped,
    place: &'a Held,
    ends: Arc<Ends>,
    tcp: Below<S>,
    owner: O,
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
enum Ending {
    Active,
    Excused,
    Settled(Result<(), Failed>),
}
impl Ending {
    fn disposition(&mut self, state: h2::Disposition) {
        if !matches!(self, Self::Settled(_)) {
            *self = match state {
                h2::Disposition::Active => Self::Active,
                h2::Disposition::Excused => Self::Excused,
            };
        }
    }
    fn settle(&mut self, result: impl FnOnce() -> Result<(), Failed>) {
        if !matches!(self, Self::Settled(_)) {
            *self = Self::Settled(result());
        }
    }
    fn result(self) -> Option<Result<(), Failed>> {
        match self {
            Self::Active => None,
            Self::Excused => Some(Ok(())),
            Self::Settled(result) => Some(result),
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin, O> Socket<'_, S, O> {
    /// Wait for input, unless this is for a head and the server ends that.
    async fn input(&mut self, b: &mut [u8], d: Wait) -> Transfer<usize> {
        let (clock, head) = (self.cfg.transport.clocks.clock(), self.head);
        let result = tokio::select! {
            biased;
            _ = &mut self.stop, if head => Err(Halt::CalledBack),
            _ = self.place.wake.notified(), if head => Err(Halt::CalledBack),
            read = timed(clock, self.total, d, |cx| self.inlet.poll_read(cx, &mut self.stream, b)) => read,
        };
        match result {
            Err(Halt::Budget(_) | Halt::Over(_)) if head && self.place.woken(&self.stop) => {
                Err(Halt::CalledBack)
            }
            other => other,
        }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin, O> Closes for Socket<'_, S, O> {
    fn enter(&mut self, phase: Phase) {
        *self.phase = phase;
    }
    fn leave_place(&mut self) -> Place {
        if self.place.close() {
            Place::Wanted
        } else {
            Place::Kept
        }
    }
    fn now(&self) -> straumr_time::Reading {
        self.cfg.transport.clocks.now()
    }
    fn whose(&self) -> &Whose {
        &self.whose
    }
    fn has_input(&self, unread: bool) -> bool {
        unread && !self.inlet.eof
    }
    fn is_stopping(&self) -> bool {
        self.stop.stopping()
    }
    fn over(&self, error: &Halt) -> Option<Cancelled> {
        match error {
            Halt::Over(r) => Some(*r),
            _ => None,
        }
    }
    async fn finish(&mut self, time: straumr_time::Timeout) -> Transfer<straumr_time::Reading> {
        let clock = self.cfg.transport.clocks.clock();
        let start = straumr_time::now(clock.as_ref());
        // Nobody wants it, and it is out of the peer's way.
        self.inlet.ahead.clear();
        let stream = &mut self.stream;
        timed(
            clock,
            self.total,
            Wait(Deadline::after(start, time), Budget::Write),
            |cx| Pin::new(&mut *stream).poll_shutdown(cx),
        )
        .await?;
        Ok(start)
    }
    async fn finish_now(&mut self, _: straumr_time::Timeout) {
        drop(futures_lite::future::poll_once(self.stream.shutdown()).await);
    }
    async fn skip(&mut self, buf: &mut [u8], end: Deadline) -> Transfer<usize> {
        let stream = &mut self.stream;
        timed(
            self.cfg.transport.clocks.clock(),
            self.total,
            Wait(end, Budget::Linger),
            |cx| self.inlet.poll_read(cx, stream, buf),
        )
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
            .passed(straumr_time::now(clock.as_ref()))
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

fn connected(total: Deadline, now: straumr_time::Reading) -> Result<(), Cancelled> {
    crate::time::budget(total, Ok((now, Deadline::Never))).map(drop)
}

async fn timed<T>(
    clock: &Arc<dyn Clock>,
    total: Deadline,
    Wait(d, budget): Wait,
    mut task: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Transfer<T> {
    // One poll of the connection can run the handler and any number
    // of immediately ready operations before the outer timer runs again.
    let now = straumr_time::now(clock.as_ref());
    connected(total, now)?;
    left(d, now, budget)?;
    // Retry inside the original wait.
    let work = poll_fn(|cx| straumr_time::poll_again(task(cx), cx));
    let result = within(clock, d, work).await;
    // A supplied stream cannot be shut by this server. Keep its head failure.
    if matches!(budget, Budget::Head | Budget::Idle)
        && let Some(Err(e)) = result
    {
        return Err(Halt::Lost(e));
    }
    let now = straumr_time::now(clock.as_ref());
    connected(total, now)?;
    let result = result.ok_or(Halt::Budget(budget))??;
    left(d, now, budget)?;
    Ok(result)
}
/// The time a transport may take to become a stream of requests. Only one
/// that shakes hands spends it, so a plain connection cannot run out of it.
struct Handshake {
    clock: Arc<dyn Clock>,
    budget: straumr_time::Timeout,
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
        let end = Deadline::after(straumr_time::now(self.clock.as_ref()), self.budget);
        let in_time = || {
            left(
                end,
                straumr_time::now(self.clock.as_ref()),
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
// What is `settled` by then stays so, however late the clock is looked at.
//
// The task is the caller's to drop. By value it would be in the future of this twice.
async fn bounded<T>(
    clock: &Arc<dyn Clock>,
    end: Deadline,
    ends: &Ends,
    settled: impl FnOnce(&T) -> bool,
    task: Pin<&mut impl Future<Output = Result<T, Failed>>>,
) -> Result<T, Unfinished> {
    let Some(done) = within(clock, end, task).await else {
        // The task is dropped after this, and says why to whoever it leaves.
        ends.over.store(true, Ordering::Release);
        return Err(Unfinished::Over);
    };
    match done {
        Ok(done)
            if !settled(&done)
                && end
                    .passed(straumr_time::now(clock.as_ref()))
                    .unwrap_or(true) =>
        {
            Err(Unfinished::Over)
        }
        result => result.map_err(Unfinished::Failed),
    }
}
/// Why the task of a connection is dropped, by whoever does that and before it
/// is done.
#[derive(Default)]
pub(crate) struct Ends {
    /// The time of the connection was up.
    over: AtomicBool,
    /// It knows why it cuts off whoever is left, if there is one.
    server: Option<Arc<Hall<Tokio>>>,
}
impl Ends {
    pub(super) fn known(&self) -> Option<Cancelled> {
        if self.over.load(Ordering::Acquire) {
            return Some(Cancelled::ConnectionDeadline);
        }
        self.server.as_ref().and_then(|hall| hall.reason())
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
            Self::Over if called_back && phase.waits() => None,
            Self::Over => Some(Cancelled::ConnectionDeadline.into()),
            Self::Failed(failed) => Some(failed),
        }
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
        let mut block = [0; crate::tuning::DISCARD_BLOCK];
        let look = poll_fn(|cx| {
            for _ in 0..crate::tuning::PROBE_READS {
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
            straumr_time::repoll(cx.waker());
            Poll::Pending
        });
        // The application was polled before this, and may have used up the
        // budget of the task, every time. This has a bound of its own.
        std::pin::pin!(tokio::task::unconstrained(look)).poll(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin, O: Owner> Wire for Socket<'_, S, O> {
    type Handoff = O::Handoff;
    fn cut(&self) -> Cut {
        Cut::Task(Arc::clone(&self.ends))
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
        let now = self.cfg.transport.clocks.now();
        if let Err(reason) = connected(self.total, now) {
            return Some(Err(Halt::Over(reason)));
        }
        match crate::time::step(read) {
            Ok(crate::time::Step::Interrupted) => None,
            Ok(crate::time::Step::Done(n)) => Some(Ok(n)),
            Err(e) => Some(Err(e)),
        }
    }
    fn write_policy(&self, timeout: straumr_time::Timeout) -> io::Result<()> {
        self.tcp
            .apply_write(&self.stream, self.cfg.transport.tcp, timeout)
    }
    async fn write(&mut self, mut b: &[u8], d: &mut crate::blocking::WriteLimit) -> Transfer<()> {
        let clock = self.cfg.transport.clocks.clock();
        let stream = &mut self.stream;
        while !b.is_empty() {
            let part = crate::blocking::endpoint::first(b);
            let n = timed(
                clock,
                self.total,
                Wait(d.end(straumr_time::now(clock.as_ref())), Budget::Write),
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
            clock,
            self.total,
            Wait(d.end(straumr_time::now(clock.as_ref())), Budget::Write),
            |cx| Pin::new(&mut *stream).poll_flush(cx),
        )
        .await?;
        d.pause(straumr_time::now(clock.as_ref()));
        Ok(())
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        let cfg = &self.cfg.transport;
        goodbye::close(self, goodbye, cfg).await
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
    fn multiplexes(&self) -> bool {
        true
    }
    fn multiplex(self, start: h2::Start<'_>) -> impl Future<Output = Result<(), Failed>> {
        h2::serve(Line::new(self), start)
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        Some(&mut self.inlet.ahead)
    }
    fn takes(&self, upgrade: Upgrade) -> Result<O::Handoff, Upgrade> {
        O::takes(upgrade)
    }
    fn phase(&mut self, phase: Phase) {
        *self.phase = phase;
    }
    fn woken(&self) -> bool {
        self.place.woken(&self.stop)
    }
    fn idle(&mut self, since: straumr_time::Reading) -> bool {
        self.place.seat.idle(since)
    }
    fn resume(&mut self) {
        self.place.seat.resume();
    }
    fn head(&mut self, head: bool) -> bool {
        self.head = head;
        // The stop of a caller's connection is known to nobody else.
        !self.stop.stopping()
            && if head {
                self.place.seat.begin_head()
            } else {
                self.place.seat.claim()
            }
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin, O> drive::Runs for Socket<'_, S, O> {
    type Inline = Infallible;
    fn patience(&self) -> Option<(Patience, Arc<dyn Clock>)> {
        let clock = self.cfg.transport.clocks.clock();
        Some((Patience::of(self.cfg), Arc::clone(clock)))
    }
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        let clock = self.cfg.transport.clocks.clock();
        let mut quiet = Patience::of(self.cfg).read(r, clock);
        let watch = self
            .cfg
            .on_disconnect
            .watches(super::drive::WorkPhase::Source);
        let total = self.total;
        let alive = || {
            if total != Deadline::Never {
                connected(total, straumr_time::now(clock.as_ref()))?;
            }
            Ok::<_, Cancelled>(())
        };
        let stream = &mut self.stream;
        // Most reads find something, and need none.
        let mut alarm = None;
        poll_fn(|cx| {
            // A poll can spend the rest of the connection's time without
            // yielding to its timer. As on the blocking driver, keep the
            // source's own failure but check the connection before blaming
            // silence or looking for the peer.
            alive()?;
            let read = quiet.poll(cx, b);
            if let Poll::Ready(Ok(Err(own))) = read {
                return Poll::Ready(Err(Failed::application(own)));
            }
            alive()?;
            if let Poll::Ready(read) = read {
                return Poll::Ready(quiet::told(read));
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
                straumr_time::repoll(cx.waker());
            }
            Poll::Pending
        })
        .await
    }
    fn alive(&self) -> Result<(), Cancelled> {
        connected(self.total, self.cfg.transport.clocks.now())
    }
}
/// The socket of an HTTP/2 connection, with what it waits for besides. Waiters
/// for a notification keep their place in the queue only while they live.
struct Line<'p, S, O> {
    socket: Socket<'p, S, O>,
    evicted: Pin<Box<dyn Future<Output = ()> + Send>>,
    alarm: Alarm,
}
impl<'p, S, O> Line<'p, S, O> {
    fn new(socket: Socket<'p, S, O>) -> Self {
        let wake = Arc::clone(&socket.place.wake);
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
struct Ashore<'p> {
    cfg: &'p Config,
    total: Deadline,
    stop: Stopped,
    phase: &'p mut Phase,
    alarm: Alarm,
}
impl h2::Stay for Ashore<'_> {
    fn alive(&self) -> Result<(), Cancelled> {
        connected(self.total, self.cfg.transport.clocks.now())
    }
    fn phase(&mut self, phase: Phase) {
        *self.phase = phase;
    }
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
fn unbudgeted<T>(
    cx: &mut Context<'_>,
    poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> h2::Operation<T> {
    let polled = std::pin::pin!(tokio::task::unconstrained(poll_fn(poll))).poll(cx);
    straumr_time::poll_again(polled, cx).map(crate::time::step)
}
impl<S: AsyncRead + AsyncWrite + Unpin, O: Owner> h2::Stay for Line<'_, S, O> {
    fn alive(&self) -> Result<(), Cancelled> {
        drive::Runs::alive(&self.socket)
    }
    fn phase(&mut self, phase: Phase) {
        *self.socket.phase = phase;
    }
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.alarm.poll_until(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.socket.stop).poll(cx)
    }
}
impl<'p, S: AsyncRead + AsyncWrite + Unpin, O: Owner> h2::Link for Line<'p, S, O> {
    type Wire = Socket<'p, S, O>;
    type Left = Ashore<'p>;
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
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.evicted.as_mut().poll(cx)
    }
    fn evicted(&mut self) -> bool {
        // The notification comes after this is set, and from another thread.
        self.socket.place.evicted()
    }
    fn shared(&self) -> Option<h2::Shared> {
        self.socket.owner.shared()
    }
    fn report(&mut self, failed: Failed) -> Result<(), Failed> {
        let Socket {
            owner,
            whose,
            phase,
            ended,
            ..
        } = &mut self.socket;
        ended.settle(|| owner.hear(whose, **phase, failed));
        Ok(())
    }
    fn disposition(&mut self, state: h2::Disposition) {
        self.socket.ended.disposition(state);
    }
    fn release(self) -> Ashore<'p> {
        let Self { socket, alarm, .. } = self;
        let Socket {
            stream,
            cfg,
            total,
            stop,
            phase,
            ended,
            ..
        } = socket;
        ended.settle(|| Ok(()));
        drop(stream);
        Ashore {
            cfg,
            total,
            stop,
            phase,
            alarm,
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
    total: Deadline,
    place: &'a Held,
    ends: Arc<Ends>,
    tcp: Below<S>,
    owner: O,
    threads: &'a Threads,
    phase: &'a mut Phase,
    ended: &'a mut Ending,
    whose: Whose,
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
        total: host.total,
        stop: info.stop.stopped(),
        place: host.place,
        ends: host.ends,
        tcp: host.tcp,
        owner: host.owner,
        head: true,
        inlet: Inlet::default(),
        whose: host.whose.clone(),
        phase: host.phase,
        ended: host.ended,
    };
    let (whose, threads) = (host.whose, host.threads);
    async move {
        let served = drive::drive(wire, app, cfg, &mut info, whose, threads).await?;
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
    let clock = own_clock(&mut cfg);
    let place = Held::alone(info.connection.seat_key(), Arc::clone(&clock));
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    let (mut phase, mut ended) = (Phase::Setup, Ending::Active);
    let stop = info.stop.clone();
    let total = Deadline::after(
        straumr_time::now(clock.as_ref()),
        cfg.transport.connection_timeout,
    );
    let ends = Arc::<Ends>::default();
    let served = {
        let host = Host {
            tcp: Below::Nothing,
            total,
            place: &place,
            ends: Arc::clone(&ends),
            owner: Caller,
            threads: &threads,
            phase: &mut phase,
            ended: &mut ended,
            whose,
        };
        let task = std::pin::pin!(connection(stream, app, &cfg, info, host));
        bounded(&clock, total, &ends, |_| false, task).await
    };
    if let Some(ended) = ended.result() {
        return ended.map(|()| None).map_err(|failed| failed.ended(phase));
    }
    served
        .map(|up| up.map(|(stream, state, _)| (stream, state)))
        .or_else(
            |unfinished| match unfinished.failure(phase, stop.stopping()) {
                Some(failed) => Err(failed.ended(phase)),
                None => Ok(None),
            },
        )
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
    pub fn request_timeout(&mut self, budget: straumr_time::Timeout) {
        self.has_deadline = true;
        self.layer(move |req, next| async move {
            if next.blocking {
                return io::Error::from(crate::InvalidSetting::RequestTimeoutWithoutTokio).into();
            }
            let clock = Arc::clone(&next.clock);
            let deadline = Deadline::after(straumr_time::now(clock.as_ref()), budget);
            let connection = next.offload.whose.connection();
            let stream = next.offload.whose.stream;
            if !deadline
                .passed(straumr_time::now(clock.as_ref()))
                .unwrap_or(true)
                && let Some(reply) = within(&clock, deadline, next.run(req)).await
                && !deadline
                    .passed(straumr_time::now(clock.as_ref()))
                    .unwrap_or(true)
            {
                return reply;
            }
            // diagnostics only: the layer answers for it, and `Reply::timed_out` tells the others.
            straumr_diagnostics::report!(straumr_diagnostics::Event::ServerRequestTimeout {
                stream,
                connection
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
        if !self.done && matches!(self.ended, Ending::Active) && !self.phase.waits() {
            let cut = Cut::Task(Arc::clone(&self.ends));
            self.whose.failure(self.phase, cut.reason().into());
        }
    }
}

mod listener;
use listener::{Accepted, Listen, Setup, next_accept};
pub use listener::{Listener, Listeners};
mod stream;
#[cfg(unix)]
pub use straumr_time::UnixStream;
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
    pub worker_idle_timeout: straumr_time::Timeout,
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
            worker_idle_timeout: straumr_time::Timeout::After(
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
            let place = Held::new(seat);
            let stop = hall.token();
            let info = ContextInfo {
                connection: key.info(peer),
                stop: stop.clone(),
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
                protocols: crate::exchange::Protocols::web(cfg.http2),
            };
            let accept = Arc::clone(&accept);
            let threads = Threads::clone(&threads);
            let ends = Arc::new(Ends {
                server: Some(Arc::clone(&hall)),
                ..Ends::default()
            });
            let alive = alive.clone();
            let tcp = self.config.transport.tcp;
            tasks.spawn(whose.clone(), events, async move {
                let place = place;
                let mut running = Running {
                    whose,
                    phase: Phase::Setup,
                    ended: Ending::Active,
                    ends: Arc::clone(&ends),
                    done: false,
                };
                let (phase, whose) = (&mut running.phase, &running.whose);
                let ended = &mut running.ended;
                let total = Deadline::after(start, cfg.transport.connection_timeout);
                let result = std::panic::AssertUnwindSafe(async {
                    let task = std::pin::pin!(async {
                        let setup = stream.setup(tcp, cfg.transport.write_timeout, hides::<S>());
                        let beside = setup.map_err(Failed::wire)?;
                        *phase = Phase::Handshake;
                        // The hook goes no further once it is not wanted any more.
                        let ready = tokio::select! {
                            biased;
                            _ = stop.stopped() => return Ok(Ended::Cut),
                            _ = place.wake.notified() => return Ok(Ended::Cut),
                            // Boxed, since the connection has no more use for it after that.
                            r = Box::pin(accept(stream, handshake)) => r?,
                        };
                        // The handshake has a budget of its own, which may outlast
                        // the connection's. No request is served then.
                        if let Err(over) = connected(total, straumr_time::now(clock.as_ref())) {
                            // It may have been called back meanwhile.
                            if place.seat.woken() {
                                return Ok(Ended::Cut);
                            }
                            return Err(over.into());
                        }
                        #[cfg(feature = "tls")]
                        if let Some(info) = &ready.tls {
                            whose.secured(info);
                        }
                        #[cfg(feature = "tls")]
                        let info = ContextInfo {
                            tls: ready.tls,
                            ..info
                        };
                        let host = Host {
                            tcp: Below::of(beside),
                            total,
                            place: &place,
                            ends: Arc::clone(&ends),
                            owner: h2::Shared {
                                app: Arc::clone(&app),
                                alive,
                            },
                            threads: &threads,
                            phase: &mut *phase,
                            ended,
                            whose: whose.clone(),
                        };
                        let served = connection(ready.stream, &app, &cfg, info, host).await?;
                        if let Some((up, session, beside)) = served {
                            connected(total, straumr_time::now(clock.as_ref()))?;
                            *phase = Phase::Upgrade;
                            let up = Upgraded {
                                stream: Stream::new(up.stream).taken(&cfg.transport, beside),
                                leftover: up.leftover,
                                info: up.info,
                            };
                            let done = session(up).await;
                            done.map_err(|e| Failed::application(e).during(Phase::Upgrade))?;
                        } else if place.evicted() {
                            return Ok(Ended::Cut);
                        }
                        Ok(Ended::Served)
                    });
                    let settled = |ended: &Ended| *ended == Ended::Cut;
                    bounded(&clock, total, &ends, settled, task).await
                })
                // panic: reported, and dropped below.
                .catch_unwind()
                .await;
                running.done = true;
                match result {
                    Ok(Ok(_)) => {}
                    Ok(Err(Unfinished::Over)) if !matches!(running.ended, Ending::Active) => {}
                    Ok(Err(unfinished)) => {
                        let called_back = place.seat.woken();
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
        drop(alive);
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
    if straumr_tls::tls::Error::of(&error).is_some()
        || straumr_tls::transport_error(&error).is_some()
    {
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
    binding: straumr_diagnostics::BindingId,
}
#[cfg(unix)]
impl Local {
    /// Diagnostic number for path locking and cleanup.
    pub fn binding(&self) -> straumr_diagnostics::BindingId {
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
            let owner =
                straumr_diagnostics::NamedThread::new(straumr_diagnostics::ThreadRole::Reaper);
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
