use super::{
    ahead::Ahead,
    blocks::{Block, Blocks, Owed, expect_eof},
    *,
};
use crate::{
    BodyError, BodyPlan, BodyToken, Cancelled, ConnectionError, EventSink, FailureCause,
    InvalidSetting, Phase, Progress, ServerConn,
    blocking::{
        Stream,
        transport::{Conn, Life, Socket},
    },
    exchange::{
        Exchange, Goodbye, Head, HeadFailure, UploadPump, UploadState, UploadStep, Waiting,
        instead, prepare,
    },
    failure::{Failed, Kept, departed, silent},
    time::Deadline,
};
use futures_lite::future::{block_on, or, poll_fn};
use futures_lite::{AsyncRead as _, AsyncReadExt, FutureExt as _, io::Cursor};
use std::{
    any::Any,
    future::Future,
    io,
    panic::{AssertUnwindSafe, resume_unwind},
    pin::Pin,
    task::{self, Poll, Waker},
    thread,
};
use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use straumr_time::Timer;

/// What a client that leaves before it has its answer takes along.
///
/// To notice it, the server has to read on, and then takes the end of the
/// client's input for its departure. A client can also close its sending side
/// alone and wait for the answer. That client gets only what is ready when the
/// server looks, where this says that something ends, so [`Ignore`](Self::Ignore)
/// is the default.
///
/// What the client sends meanwhile is kept, up to 16 KiB. Of more than that the
/// rest is dropped, and the connection closes after the reply. A request body
/// that the application may still ask for is not dropped. If it is chunked, or
/// larger than that, a client that has filled the 16 KiB is not seen leaving
/// until the application has read on, or let go of the body.
///
/// A connection that ends over this reports [`Cancelled::PeerDisconnected`]. A
/// read of the request body, or a write, that fails because the client has left
/// says so itself, as it does without this. A TLS 1.2 client that has said goodbye gets
/// its answer to that if there is room for it at once.
///
/// On HTTP/2 a client can also cancel one request, and leaves that one alone.
/// Every server notices at once, also while a handler is at work, since it
/// reads on in any case.
///
#[cfg_attr(
    all(feature = "tls", feature = "tokio"),
    doc = "A [`TlsStream`](straumr_tls::TlsStream) of your own, from the hook of [`tcp_with`](super::runtime::Server::tcp_with) or for [`serve_connection`](super::runtime::serve_connection), needs [`end_before_answer`](straumr_tls::TlsStream::end_before_answer). Without it a TLS 1.2 client that reads nothing any more is seen leaving only when its connection ends."
)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnDisconnect {
    /// Nothing. The server finds out when it next has something to send. On
    /// HTTP/2 a handler that goes on can still read all of an upload that had come
    /// in whole. If a client cancels several of those before they are read, the
    /// server has room for 1 MiB of them, and the rest of any other is lost.
    #[default]
    Ignore,
    /// Drop the source of a streamed reply while it has nothing to send. An
    /// asynchronous source is dropped soon after. A synchronous one on a worker
    /// is told so once it flushes or has filled a block. On [`blocking::Server`](super::blocking::Server)
    /// it has the thread of the connection, and finds out by writing.
    EndReply,
    /// Also drop the future of a handler, and of the layers around it, while it
    /// waits, for a place under a [`Concurrency`](super::Concurrency) limit too.
    /// Work that has to be finished whatever the client does
    /// belongs in a task of its own. Synchronous code cannot be interrupted, and
    /// neither can async code that it calls, behind a synchronous layer for
    /// one: that goes on, and its reply is dropped.
    EndRequest,
}
impl OnDisconnect {
    pub(crate) fn watches(self) -> bool {
        self != Self::Ignore
    }
}
#[derive(Clone, Debug)]
pub struct Config {
    /// By default with a TCP keepalive after 60 seconds, and a floor of 90 seconds
    /// for the TCP user timeout. `TransportConfig::default()` has neither.
    pub transport: crate::TransportConfig,
    pub exchange: crate::ExchangeConfig,
    /// Time to retain buffers while idle, measured from the end of the last
    /// exchange. Empty lines and a lone CR leave this deadline unchanged.
    /// The blocking [`serve_connection`] releases buffers before waiting.
    pub idle_buffer_timeout: Duration,
    /// Release each response buffer above this capacity. When the input
    /// buffer exceeds it, release its storage and field index too, keeping
    /// only a pending CR. Defaults to zero.
    pub idle_buffer_bytes: usize,
    /// Time waiting for each [`crate::BLOCK`] bytes of decoded upload progress.
    /// It runs from a read
    /// that finds nothing until more comes, also if that read is given up.
    pub upload_timeout: Duration,
    pub upload_total: Option<Duration>,
    /// Parser events between cooperative yields on the async upload path.
    pub upload_yield_every: NonZeroUsize,
    /// Per-read silence budget for Tokio response sources and asynchronous
    /// sources on the blocking drivers. It covers the filters too: what counts is
    /// that something comes out of them. In an event stream that is quiet
    /// between two events that can be a [`heartbeat`](Self::heartbeat).
    pub silence: Duration,
    /// How often the server aims to send a [`HEARTBEAT`](sse::HEARTBEAT) in an
    /// asynchronous event stream that is quiet between two events: one of
    /// [`Reply::sse`], [`Reply::sse_chunks`] or `runtime::sse`. One
    /// that goes out begins the `silence` anew, shows whatever is between the
    /// server and the client that the connection is in use, and finds out if the
    /// client is gone. If half of `silence` is
    /// shorter, that counts. With [`Duration::MAX`] there are none, and
    /// `silence` ends such a stream as it does any other reply.
    pub heartbeat: crate::NonZeroDuration,
    /// Whether a client that leaves ends the work on its request.
    pub on_disconnect: OnDisconnect,
    /// HTTP/2, for the clients that want it. `None` leaves everybody with
    /// HTTP/1.1. [`serve_connection`] does so in any case.
    pub http2: Option<Http2>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            transport: crate::TransportConfig {
                tcp: crate::TcpOptions::WEB,
                ..crate::TransportConfig::default()
            },
            exchange: crate::ExchangeConfig::streaming(),
            idle_buffer_timeout: Duration::from_secs(1),
            idle_buffer_bytes: 0,
            upload_timeout: crate::DEFAULT_UPLOAD_TIMEOUT,
            upload_total: None,
            upload_yield_every: NonZeroUsize::new(128).unwrap(),
            silence: Duration::from_secs(60),
            heartbeat: crate::NonZeroDuration::new(Duration::from_secs(15)).unwrap(),
            on_disconnect: OnDisconnect::Ignore,
            http2: Some(Http2::default()),
        }
    }
}
/// A connection that speaks another protocol from here on.
pub struct Upgraded<S> {
    pub stream: S,
    /// What the peer has sent of the new protocol already. It comes before all that the
    /// stream gives.
    pub leftover: Vec<u8>,
    pub info: ContextInfo,
}
/// A connection with the state of the [`Reply::upgrade`] that has ended HTTP on it.
pub type Handoff<S> = (Upgraded<S>, Box<dyn Any + Send>);
/// Where the application's part of a reply runs.
pub(crate) trait Runs {
    /// Read the source of a reply. What goes wrong with it is the
    /// application's, its silence included, and not the connection's.
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> Result<usize, Failed> {
        r.reader().read(b).await.map_err(Failed::application)
    }
    /// Whether the driver may block, so that producers can write through it.
    fn inline(&self) -> bool {
        false
    }
    /// Fails once a stop or a deadline has ended the connection. It does not
    /// look at the peer: that takes a write, or [`OnDisconnect`].
    fn alive(&self) -> Result<(), Cancelled> {
        Ok(())
    }
}
/// Says why a connection has ended whose driver is dropped in the middle, to
/// whoever still reads a request body of it. Asked once that happens.
#[derive(Clone)]
pub(crate) enum Cut {
    /// Only whoever drives it can drop it.
    Dropped,
    Life(Life),
    #[cfg(feature = "tokio")]
    Task(Arc<super::runtime::Ends>),
}
impl Cut {
    pub fn reason(&self) -> Cancelled {
        let known = match self {
            Self::Dropped => None,
            Self::Life(life) => life.budget().err(),
            #[cfg(feature = "tokio")]
            Self::Task(ends) => ends.known(),
        };
        known.unwrap_or(Cancelled::Forced)
    }
    /// What a body says that is lost with the driver. A panic is none of the
    /// connection's ends, and is told as one.
    pub fn lost(&self) -> Option<BodyError> {
        (!thread::panicking()).then(|| BodyError::Io(Arc::new(self.reason().into())))
    }
}
pub(crate) trait Wire: Runs {
    fn cut(&self) -> Cut;
    /// Zero is the end of the peer's input and nothing else. A driver that ends
    /// the wait for a head itself, to stop or to make room, says
    /// [`CutShort`](crate::failure::CutShort).
    async fn read(&mut self, b: &mut [u8], deadline: Deadline) -> io::Result<usize>;
    /// Read the first bytes of a head, between requests or before the first.
    /// The wait may be long, so a driver can let go of its thread meanwhile.
    /// Timed drivers call `shrink` if still waiting at `shrink_at`, or
    /// before parking if it has passed. Before the first request there is
    /// no previous exchange and hence no timer for its buffers.
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Deadline,
        _shrink_at: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        shrink();
        self.read(b, deadline).await
    }
    async fn write(&mut self, b: &[u8], deadline: Deadline) -> io::Result<()>;
    /// See [`Conn::close`].
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed>;
    /// Wait for the application's part of a request. A driver may end that with
    /// the peer's departure, and asks before each look how much of the request
    /// body the peer still `owes`, see [`Ahead::wants`].
    async fn handle<T>(
        &mut self,
        _owes: impl FnMut(&task::Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        Ok(work.await)
    }
    /// What the driver has read ahead, if it does that. Its own reads begin
    /// with it.
    fn ahead(&mut self) -> Option<&mut Ahead> {
        None
    }
    /// Run the handler of a request that has a body, feeding it that body.
    async fn exchange(
        &mut self,
        c: &mut ServerConn,
        app: &App,
        cfg: &Config,
        mut req: Request,
        state: Arc<UploadState>,
    ) -> Result<Reply, Failed>
    where
        Self: Sized,
    {
        let (upload, body) = Upload::new(cfg, req.head.view().expects_continue(), state);
        req.body = body;
        Box::pin(upload.run(self, c, cfg, Box::pin(app.call(req)))).await
    }
    /// Whether the application's synchronous code may block as well, see
    /// [`inline`](Runs::inline). Ask for every request:
    /// a connection that has waited may be on another thread.
    fn leave(&self) -> sync::Leave {
        if self.inline() {
            sync::Leave::here()
        } else {
            sync::Leave::default()
        }
    }
    /// Whether this driver can speak HTTP/2, with [`multiplex`](Self::multiplex).
    fn multiplexes(&self) -> bool {
        false
    }
    /// Go on with HTTP/2 to the end of the connection.
    async fn multiplex(&mut self, _start: h2::Start<'_>) -> Result<(), Failed> {
        unreachable!("this driver does not say that it can")
    }
    /// Whether this driver can deliver this kind of handoff. Check before
    /// committing a switching response.
    /// The HTTP engine separately checks the request and response headers.
    fn takes(&self, upgrade: &Upgrade) -> bool {
        matches!(upgrade, Upgrade::State(_))
    }
    /// What the exchange does from here on. An error that ends the connection
    /// is returned, and reported or handed over with the last of these. One
    /// that the exchange answers itself it reports by itself, once.
    fn phase(&mut self, _phase: Phase) {}
    fn stopping(&self) -> bool {
        false
    }
    /// False if the request just read must not be served.
    fn head(&mut self, _head: bool) -> bool {
        true
    }
    /// Between requests, `since` then, another peer may have the place. False
    /// if one has it, and the connection has to close.
    fn idle(&mut self, _since: Instant) -> bool {
        true
    }
    /// A request has begun after that, and another peer has to wait for longer.
    /// If one has the place already, the next read or [`head`](Self::head) says
    /// so: what has come is judged first.
    fn resume(&mut self) {}
}
impl App {
    pub(super) fn check_blocking(&self) -> Result<(), InvalidSetting> {
        #[cfg(feature = "tokio")]
        if self.has_deadline {
            return Err(InvalidSetting::RequestTimeoutWithoutTokio);
        }
        Ok(())
    }
}

/// Drive one blocking stream of your own, such as a TLS adapter. For listeners
/// use [`super::blocking::Server`]. Synchronous handlers run on a thread of
/// their own here. An async one that still waits when `connection_timeout` is
/// over is dropped. An early answer during
/// a blocking read can wait until the read budget expires. Keep an external
/// socket handle if the entire exchange must be interruptible.
///
/// If the application has answered with [`Reply::upgrade`], the connection comes back once
/// that is sent, with the state that the reply had.
///
/// An app with `App::request_timeout` fails at setup with an [`InvalidSetting`]
/// before the first read.
///
/// What went wrong and was answered goes to `events`, for the connection that
/// `info` names. What ends the connection is returned, and nowhere else. A client that is
/// gone by the time the connection is closed has not failed, as with
/// [`blocking::serve_connection`](crate::blocking::serve_connection). Only a streamed
/// reply without a length to an HTTP/1.0 client needs that end, and has failed then in
/// [`Phase::Response`].
#[allow(
    clippy::needless_pass_by_value,
    reason = "every driver of a connection takes its settings so"
)]
pub fn serve_connection<S: Stream>(
    stream: S,
    app: &App,
    cfg: Config,
    mut info: ContextInfo,
    events: EventSink,
) -> Result<Option<Handoff<S>>, ConnectionError> {
    app.check_blocking()
        .map_err(|refused| Failed::from(refused).ended(Phase::Setup))?;
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    let mut wire = Socket::new(stream, &cfg, whose.clone());
    let threads = Threads::shared();
    let served = block_on(drive(&mut wire, app, &cfg, &mut info, whose, &threads));
    // Only a worker that is still busy may have something to report.
    drop(events);
    let upgrade = served.map_err(|failed| failed.ended(wire.io.current()))?;
    Ok(upgrade.map(|(leftover, upgrade)| {
        let up = Upgraded {
            stream: wire.stream,
            leftover,
            info,
        };
        (up, upgrade.into_state())
    }))
}
impl<S: Stream> Socket<S> {
    pub(crate) fn new(stream: S, cfg: &Config, whose: Whose) -> Self {
        Self {
            stream,
            io: Conn::new(
                cfg.transport.clone(),
                cfg.transport.clocks.now(),
                None,
                whose,
            ),
            silence: cfg.silence,
            heartbeat: cfg.beat(),
            on_disconnect: cfg.on_disconnect,
            ahead: Ahead::default(),
        }
    }
}
impl<S> Socket<S> {
    /// Read from an asynchronous source on this thread, for as long as it may
    /// be silent and the connection has time. `arrived` reads the stream without
    /// a wait worth mentioning, for a look at the peer.
    pub(super) fn pull(
        &mut self,
        source: &mut Source,
        buf: &mut [u8],
        mut arrived: impl Glance<S>,
    ) -> Result<usize, Failed> {
        let deadline = Deadline::after(self.io.now(), self.silence);
        let left = |io: &Conn| {
            io.until(deadline).map_err(|error| {
                if crate::exchange::phase_timeout(&error) {
                    silent()
                } else {
                    Failed::wire(error)
                }
            })
        };
        let signal = blocking::Signal::here();
        let waker = Waker::from(Arc::clone(&signal));
        let mut timer = Timer::new(Arc::clone(self.io.clock()), waker.clone());
        let mut cx = task::Context::from_waker(&waker);
        let reader = source.reader();
        let beat = self.heartbeat.filter(|_| reader.beats());
        let next = |io: &Conn| {
            let after = |every| Deadline::after(io.now(), every);
            beat.map_or(Deadline::NEVER, after)
        };
        let mut tick = next(&self.io);
        loop {
            left(&self.io)?;
            if let Poll::Ready(result) = Pin::new(&mut *reader).poll_read(&mut cx, buf) {
                let n = result.map_err(Failed::application)?;
                left(&self.io)?;
                return Ok(n);
            }
            // The body of the request is nobody's any more.
            let more = self.on_disconnect.watches()
                && self.look(Some(0), left, &mut arrived)? == Found::More;
            let now = self.io.now();
            if tick.passed(now) {
                reader.beat();
                tick = next(&self.io);
            } else if !more {
                left(&self.io)?;
                let end = self.io.end()?.min(deadline).min(tick);
                // The mark comes last. A clock in between may have used up its unpark.
                if let Some(left) = timer.wait(end).left(Some(self.glance_at()))
                    && !signal.take()
                {
                    thread::park_timeout(left);
                }
            }
        }
    }
}
impl<S> Socket<S> {
    /// When a thread that waits for something else looks at the peer, or for a stop.
    fn glance_at(&self) -> Instant {
        // real-time: nothing tells of either, and a clock may stand still.
        Instant::now() + self.io.read_slice()
    }
}
/// What a look has found of a peer that is still there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Found {
    /// Nothing to read at the moment.
    Quiet,
    /// There may be more to read at once.
    More,
    /// There is no room for what may come: see [`Ahead::wants`].
    Full,
}
impl<S> Socket<S> {
    /// Fails if the peer has left, or nothing is `left`. The peer still `owes` so
    /// much of a request body, see [`Ahead::wants`].
    pub(super) fn look(
        &mut self,
        owes: Option<u64>,
        left: impl Fn(&Conn) -> Result<(Duration, Deadline), Failed>,
        arrived: &mut impl Glance<S>,
    ) -> Result<Found, Failed> {
        // A read of the request body may have found that before.
        if self.io.ended() {
            return Err(gone());
        }
        let mut block = [0; crate::DISCARD_BLOCK];
        let mut reads = crate::PROBE_READS;
        for _ in 0..crate::PROBE_READS {
            let n = self.ahead.wants(owes).min(block.len());
            if n == 0 {
                return Ok(Found::Full);
            }
            let time = left(&self.io)?;
            let read = arrived(self, &mut block[..n], time, &mut reads);
            let read = read.transpose();
            if let Some(read) = &read {
                self.io.note(read);
            }
            // The time is up, or the server has shut the socket itself, whatever
            // this has found since.
            left(&self.io)?;
            match read {
                // TLS says the same once it is out of reads.
                None if reads == 0 => return Ok(Found::More),
                None => return Ok(Found::Quiet),
                Some(Ok(0)) => return Err(gone()),
                Some(Ok(n)) => self.ahead.keep(&block[..n]),
                Some(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Some(Err(error)) => return Err(departed(error)),
            }
        }
        Ok(Found::More)
    }
}
/// Reads a stream with no wait worth mentioning, past what is [`Ahead`]. It gets
/// the time that is left and when that ends, and how many reads of the socket.
pub(super) trait Glance<S>:
    FnMut(&mut Socket<S>, &mut [u8], (Duration, Deadline), &mut usize) -> io::Result<Option<usize>>
{
}
impl<S, F> Glance<S> for F where
    F: FnMut(
        &mut Socket<S>,
        &mut [u8],
        (Duration, Deadline),
        &mut usize,
    ) -> io::Result<Option<usize>>
{
}
/// The peer has ended its input.
pub(super) fn gone() -> Failed {
    Cancelled::PeerDisconnected(io::ErrorKind::ConnectionAborted).into()
}
/// The [`Glance`] at a stream that somebody else has made.
fn glance<S: Stream>(
    socket: &mut Socket<S>,
    buf: &mut [u8],
    (left, end): (Duration, Deadline),
    _: &mut usize,
) -> io::Result<Option<usize>> {
    // Not every stream looks at its input if it may not wait at all.
    const GLANCE: Duration = Duration::from_millis(1);
    let write = left.min(socket.io.write_timeout());
    socket.stream.end_at(socket.io.clock(), end);
    match socket.stream.read_within(buf, left.min(GLANCE), write) {
        Ok(n) => Ok(Some(n)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(socket.io.blame(e)),
    }
}
impl<S: Stream> Wire for Socket<S> {
    fn cut(&self) -> Cut {
        Cut::Life(self.io.life().clone())
    }
    /// On this thread, which nobody else needs. Nothing tells of input here, so
    /// there is a look at it now and then.
    async fn handle<T>(
        &mut self,
        mut owes: impl FnMut(&task::Context<'_>) -> Option<u64>,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        let signal = blocking::Signal::here();
        let waker = Waker::from(Arc::clone(&signal));
        let mut timer = Timer::new(Arc::clone(self.io.clock()), waker.clone());
        let mut cx = task::Context::from_waker(&waker);
        let mut work = std::pin::pin!(work);
        let ends = self.on_disconnect == OnDisconnect::EndRequest;
        let left = |io: &Conn| io.rest().map_err(Failed::from);
        loop {
            left(&self.io)?;
            if let Poll::Ready(done) = work.as_mut().poll(&mut cx) {
                return Ok(done);
            }
            let more = ends && self.look(owes(&cx), left, &mut glance)? == Found::More;
            if !more {
                let look = ends.then(|| self.glance_at());
                // As in `pull`.
                if let Some(left) = timer.wait(self.io.end()?).left(look)
                    && !signal.take()
                {
                    thread::park_timeout(left);
                }
            }
        }
    }
    async fn read(&mut self, b: &mut [u8], d: Deadline) -> io::Result<usize> {
        if let Some(n) = self.held(b, d)? {
            return Ok(n);
        }
        self.io.read(&mut self.stream, d, b)
    }
    async fn write(&mut self, b: &[u8], d: Deadline) -> io::Result<()> {
        self.io.output(&mut self.stream, d, &[b])
    }
    async fn close(&mut self, goodbye: Goodbye) -> Result<(), Failed> {
        self.io.close(&mut self.stream, goodbye)
    }
    fn ahead(&mut self) -> Option<&mut Ahead> {
        Some(&mut self.ahead)
    }
    fn phase(&mut self, phase: Phase) {
        self.io.phase(phase);
    }
}
impl<S: Stream> Runs for Socket<S> {
    async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> Result<usize, Failed> {
        self.pull(r, b, glance)
    }
    fn alive(&self) -> Result<(), Cancelled> {
        self.io.remaining().map(drop)
    }
}
struct Memory<'a>(&'a [u8], Vec<u8>, Phase);
#[cfg(test)]
pub(super) fn memory_link() -> impl h2::Link {
    Memory(&[], Vec::new(), Phase::Setup)
}
impl Runs for Memory<'_> {}
impl Wire for Memory<'_> {
    fn cut(&self) -> Cut {
        Cut::Dropped
    }
    fn multiplexes(&self) -> bool {
        true
    }
    /// All of the input is there, and its end is nobody's departure.
    async fn multiplex(&mut self, mut start: h2::Start<'_>) -> Result<(), Failed> {
        start.cfg.on_disconnect = OnDisconnect::Ignore;
        h2::serve(self, start).await
    }
    fn takes(&self, _: &Upgrade) -> bool {
        // App::exchange returns bytes only.
        false
    }
    async fn read(&mut self, b: &mut [u8], _: Deadline) -> io::Result<usize> {
        io::Read::read(&mut self.0, b)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Deadline,
        _shrink_at: Deadline,
        _shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        // In-memory input is immediately available or already at EOF, so
        // there is never an idle wait to free the buffers for.
        self.read(b, deadline).await
    }
    async fn write(&mut self, b: &[u8], _: Deadline) -> io::Result<()> {
        self.1.extend_from_slice(b);
        Ok(())
    }
    async fn close(&mut self, _: Goodbye) -> Result<(), Failed> {
        Ok(())
    }
    fn phase(&mut self, phase: Phase) {
        self.2 = phase;
    }
}
impl h2::Link for Memory<'_> {
    type Wire = Self;
    fn wire(&mut self) -> &mut Self {
        self
    }
    fn poll_read(&mut self, _: &mut task::Context<'_>, b: &mut [u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(io::Read::read(&mut self.0, b))
    }
    fn poll_write(&mut self, _: &mut task::Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        self.1.extend_from_slice(b);
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(&mut self, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_wait(&mut self, _: &mut task::Context<'_>, _: Deadline) -> Poll<()> {
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut task::Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn poll_evicted(&mut self, _: &mut task::Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn release(&mut self) {}
}
impl App {
    /// Exercise the entire HTTP path in memory. Use only with finite replies:
    /// no source is silent for too long here, and none gets a heartbeat.
    /// With [`Http2::prior_knowledge`] this is HTTP/2 if the input begins with it.
    /// The replies have to fit into the windows that the input opens, since
    /// nothing comes after it.
    /// Await it in a Tokio runtime if the handlers need one: workers find it
    /// as they do under [`call`](Self::call).
    pub async fn exchange(&self, input: &[u8], config: Config) -> Result<Vec<u8>, ConnectionError> {
        let mut wire = Memory(input, vec![], Phase::Setup);
        let threads = Threads::shared();
        let mut info = ContextInfo::default();
        let whose = Whose::default();
        let served = drive(&mut wire, self, &config, &mut info, whose, &threads).await;
        served.map_err(|failed| failed.ended(wire.2))?;
        Ok(wire.1)
    }
}
pub(super) use crate::exchange::BLOCK;
impl Config {
    /// How long a source may be quiet before it is asked for a heartbeat. The
    /// silence goes on until there is one, so that has to come well before.
    pub(crate) fn beat(&self) -> Option<Duration> {
        let every = self.heartbeat.get();
        (every != Duration::MAX).then(|| every.min(self.silence / 2))
    }
    pub(super) fn budget(&self, duration: Duration) -> Deadline {
        Deadline::after(self.transport.clocks.now(), duration)
    }
}
/// Give the engine what the driver has read ahead, as far as there is room and
/// `cap` allows. Whether that was anything.
fn hand_over(w: &mut impl Wire, c: &mut ServerConn, cap: usize) -> bool {
    let Some(ahead) = w.ahead() else {
        return false;
    };
    let rest = ahead.rest();
    let n = c.feed(&rest[..rest.len().min(cap)]);
    ahead.consume(n);
    n > 0
}
/// Whether input was dropped, so that nothing may follow this exchange.
fn lost(w: &mut impl Wire) -> bool {
    w.ahead().is_some_and(|ahead| ahead.lost)
}
/// Poll `work` apart from the cooperative budget of its task. Whatever is
/// polled before it can use that up every time, and `work` would never get to
/// look at a socket or a timer.
async fn apart<T>(work: impl Future<Output = T>) -> T {
    #[cfg(feature = "tokio")]
    let work = tokio::task::unconstrained(work);
    work.await
}

async fn receive(
    w: &mut impl Wire,
    c: &mut ServerConn,
    d: Deadline,
    cap: usize,
) -> Result<(), Failed> {
    let dest = c.read_buf();
    let n = dest.len().min(cap);
    let dest = &mut dest[..n];
    if dest.is_empty() {
        return Err(Failed::internal(io::Error::other("parser input full")));
    }
    let n = w.read(dest, d).await.map_err(Failed::wire)?;
    if n == 0 {
        c.feed_eof();
    } else {
        c.commit(n);
    }
    Ok(())
}

/// What a wait for the peer ended with.
enum Waited {
    /// The handler is done, or has panicked.
    Reply(thread::Result<Reply>),
    /// Nobody wants the rest of the body.
    Closed,
    Received(Result<(), Failed>),
}
struct Upload {
    /// Each demand for a packet brings back the one the reader emptied.
    demand: async_channel::Receiver<Vec<u8>>,
    /// The next packet's buffer, filled from the parser.
    spare: Vec<u8>,
    send: async_channel::Sender<Packet>,
    state: Arc<UploadState>,
    pump: UploadPump,
    /// What the parser has not delivered yet of a body with a length.
    left: Option<u64>,
}
impl Config {
    pub(super) fn pump(&self, state: &UploadState, expect: bool) -> UploadPump {
        UploadPump::new(
            state.total(),
            self.upload_timeout,
            self.transport.write_timeout,
            expect,
        )
    }
}
impl Upload {
    fn new(cfg: &Config, expect: bool, state: Arc<UploadState>) -> (Self, Body) {
        let (tx, demand) = async_channel::bounded(1);
        let (send, rx) = async_channel::bounded(1);
        let body = Body::new(
            Box::new(Incoming {
                back: tx,
                data: Box::pin(rx),
                pending: false,
                ended: false,
                current: Cursor::new(Vec::new()),
            }),
            Arc::clone(&state),
        );
        (
            Self {
                demand,
                spare: Vec::new(),
                send,
                pump: cfg.pump(&state, expect),
                left: state.left(),
                state,
            },
            body,
        )
    }
    fn fail(&self, failure: BodyError) {
        let error = self.state.fail(failure);
        drop(self.send.try_send(Err(error)));
        self.send.close();
    }
    fn astray(&self, failed: Failed) -> Failed {
        // This ends the exchange, whatever becomes of the reader.
        let failed = failed.shared(|lost| self.state.end(lost));
        self.state.lose_track();
        failed
    }
    /// Wait for `work` of the application's while the parser stands still.
    async fn attend<T>(
        &self,
        w: &mut impl Wire,
        c: &ServerConn,
        parsed: bool,
        work: impl Future<Output = T>,
    ) -> Result<T, Failed> {
        let buffered = c.remaining_input().len() as u64;
        let owes = if parsed {
            Some(0)
        } else {
            self.left.map(|left| left.saturating_sub(buffered))
        };
        // Whatever else follows, nobody will ask for the rest then.
        let owes = |cx: &task::Context<'_>| match self.state.poll_unwanted(cx) {
            Poll::Ready(()) => Some(0),
            Poll::Pending => owes,
        };
        let done = w.handle(owes, work).await;
        self.state.stop_waiting(Waiting::Driver);
        // Whoever still has the body is told as well.
        done.map_err(|failed| self.state.lose_wire(Phase::Handler, failed.error))
    }
    /// Send the interim response. False if nobody wants the body any more.
    async fn interim(
        &mut self,
        w: &mut impl Wire,
        c: &mut ServerConn,
        d: Deadline,
    ) -> Result<bool, Failed> {
        let Some(interim) = self.state.interim(&mut self.pump, c) else {
            return Ok(false);
        };
        let interim = interim.map_err(|failed| self.astray(failed.at(Phase::Continue)))?;
        let sent = w.write(&interim, d).await;
        sent.map_err(|e| self.state.lose_wire(Phase::Continue, e))?;
        Ok(true)
    }
    /// A driver that is dropped while it gets what the handler has asked for was
    /// at the body, or at the interim response while it sent that. After each of
    /// those waits the phase is the handler's again. An error that ends the
    /// exchange carries its own, and is told before the `task` goes, which may hold
    /// a reader of a reply.
    async fn run(
        mut self,
        w: &mut impl Wire,
        c: &mut ServerConn,
        cfg: &Config,
        mut task: TaskOrBorrow<'_>,
    ) -> Result<Reply, Failed> {
        let mut events = 0;
        let mut terminal = None;
        loop {
            let demand = or(async { Err(task.as_mut().await) }, async {
                Ok(self.demand.recv().await.ok())
            });
            let demand = self.attend(w, c, terminal.is_some(), demand).await?;
            match demand {
                Err(reply) => return Ok(reply),
                Ok(Some(spent)) if spent.capacity() > 0 => self.spare = spent,
                Ok(_) => {}
            }
            self.spare.clear();
            loop {
                events += 1;
                if events == cfg.upload_yield_every.get() {
                    if !self.state.closed() {
                        w.phase(Phase::Body);
                    }
                    futures_lite::future::yield_now().await;
                    w.phase(Phase::Handler);
                    events = 0;
                }
                // A demand may outlive the reader's interest. Whatever was
                // found out ahead of the reader is not held against the
                // request then.
                if self.state.closed() {
                    return self.attend(w, c, false, task.as_mut()).await;
                }
                if let Some(result) = terminal.take() {
                    match result {
                        Ok(()) => drop(self.send.try_send(Ok(Vec::new()))),
                        Err(error) => self.fail(error),
                    }
                    return self.attend(w, c, true, task.as_mut()).await;
                }
                let start = cfg.transport.clocks.now();
                match self.pump.poll(c, start) {
                    Err(error) => {
                        terminal = Some(Err(error));
                        if !self.spare.is_empty() {
                            break;
                        }
                    }
                    Ok(UploadStep::Data(bytes)) => {
                        // Join decoded fragments already in the parser buffer.
                        // This amortizes the task wakeup over a block of data.
                        self.spare.extend_from_slice(bytes);
                        if let Some(left) = &mut self.left {
                            *left = left.saturating_sub(bytes.len() as u64);
                        }
                        if self.spare.len() >= BLOCK {
                            break;
                        }
                    }
                    Ok(UploadStep::End) => {
                        terminal = Some(Ok(()));
                        if !self.spare.is_empty() {
                            break;
                        }
                    }
                    Ok(UploadStep::Continue(d)) => {
                        w.phase(Phase::Continue);
                        let sent = self.interim(w, c, d).await;
                        w.phase(Phase::Handler);
                        if !sent? {
                            return self.attend(w, c, false, task.as_mut()).await;
                        }
                    }
                    Ok(UploadStep::Read(d, limit)) => {
                        if !self.spare.is_empty() {
                            break;
                        }
                        // The handler is polled in there as well, and a panic
                        // of its own is not the body's.
                        // panic: goes on below, once the connection is out of the body.
                        let handler = AssertUnwindSafe(task.as_mut()).catch_unwind();
                        w.phase(Phase::Body);
                        let waited = or(async { Waited::Reply(handler.await) }, async {
                            // A cancelled read retains its outstanding demand, but
                            // closing the state withdraws it permanently.
                            or(
                                poll_fn(|cx| {
                                    let closed = self.state.poll_closed(Waiting::Driver, cx);
                                    closed.map(|()| Waited::Closed)
                                }),
                                async {
                                    let received = apart(receive(w, c, d, usize::MAX)).await;
                                    Waited::Received(received)
                                },
                            )
                            .await
                        })
                        .await;
                        w.phase(Phase::Handler);
                        self.state.stop_waiting(Waiting::Driver);
                        // A connection that is over ends the exchange, also
                        // if nobody wants the body any more: the handler may
                        // take for ever.
                        match waited {
                            Waited::Reply(done) => {
                                // panic: the one of the handler.
                                return Ok(done.unwrap_or_else(|panic| resume_unwind(panic)));
                            }
                            Waited::Closed => return self.attend(w, c, false, task.as_mut()).await,
                            Waited::Received(Ok(())) => {
                                let now = cfg.transport.clocks.now();
                                self.pump.waited(now.saturating_duration_since(start));
                            }
                            Waited::Received(Err(e)) => {
                                if e.cause == FailureCause::Internal {
                                    return Err(self.astray(e.at(Phase::Body)));
                                }
                                if !crate::exchange::phase_timeout(&e.error) {
                                    return Err(self.state.lose_wire(Phase::Body, e.error));
                                }
                                self.fail(BodyError::Timeout(limit));
                                return self.attend(w, c, false, task.as_mut()).await;
                            }
                        }
                    }
                }
            }
            let packet = std::mem::take(&mut self.spare);
            if self.send.try_send(Ok(packet)).is_err() {
                return self.attend(w, c, terminal.is_some(), task.as_mut()).await;
            }
        }
    }
}
type TaskOrBorrow<'a> = Pin<Box<dyn Future<Output = Reply> + Send + 'a>>;
/// Writes a producer's bytes as body blocks. The last block of a known length
/// waits until the producer has succeeded, like for a reader: see
/// [`blocks`](super::blocks).
struct Sink<'a, W> {
    w: &'a mut W,
    c: &'a mut ServerConn,
    token: BodyToken,
    cfg: &'a Config,
    /// Behind what the producer has written, sent or not.
    owed: Owed,
    buf: Vec<u8>,
    out: Vec<u8>,
    /// The first failure counts, whatever the producer makes of it.
    failed: Option<Broken>,
}
enum Broken {
    /// A panic came through here, with the block half gone.
    Unwound,
    Failed(FailureCause, Kept),
}
impl<W: Wire> Sink<'_, W> {
    /// Keep a failure, and return what the producer is told of it.
    fn latch(&mut self, failed: Failed) -> io::Error {
        let first = Kept::new(failed.error);
        let told = first.told();
        self.failed = Some(Broken::Failed(failed.cause, first));
        told
    }
    fn open(&self) -> io::Result<()> {
        match &self.failed {
            None => Ok(()),
            Some(Broken::Unwound) => Err(filter::broken_off()),
            Some(Broken::Failed(_, first)) => Err(first.told()),
        }
    }
    fn send(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        // A producer may catch it.
        self.failed = Some(Broken::Unwound);
        self.out.clear();
        let framed = self.c.send_body(self.token, &self.buf, &mut self.out);
        let sent = match framed {
            Err(error) => Err(engine(error)),
            Ok(()) => {
                let end = self.cfg.budget(self.cfg.transport.write_timeout);
                block_on(self.w.write(&self.out, end)).map_err(Failed::wire)
            }
        };
        if let Err(failed) = sent {
            return Err(self.latch(failed));
        }
        self.failed = None;
        self.buf.clear();
        Ok(())
    }
    fn counted(&mut self, counted: io::Result<()>) -> io::Result<()> {
        counted.map_err(|wrong| self.latch(Failed::application(wrong)))
    }
    fn finish(&mut self) -> io::Result<()> {
        self.counted(self.owed.finish())?;
        self.send()
    }
    /// The end of a body whose producer has returned `done`.
    fn end(mut self, done: io::Result<()>) -> Result<(), Failed> {
        let done = match done {
            Ok(()) if self.failed.is_none() => self.finish(),
            done => done,
        };
        match self.failed {
            None => done.map_err(Failed::application),
            Some(Broken::Unwound) => Err(Failed::application(filter::broken_off())),
            Some(Broken::Failed(cause, first)) => {
                // It may be what the producer was told.
                drop(done);
                Err(Failed::new(cause, first.into_error()))
            }
        }
    }
}
impl<W: Wire> io::Write for Sink<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.open()?;
        // All of it, before anything that waits is sent: once a producer has said
        // too much, nothing more of it goes out.
        self.counted(self.owed.check(data.len()))?;
        if data.is_empty() {
            return Ok(0);
        }
        if self.buf.len() == BLOCK {
            self.send()?;
        }
        let n = data.len().min(BLOCK - self.buf.len());
        let counted = self.owed.take(n);
        self.counted(counted)?;
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.open()?;
        if self.owed.is_done() {
            return Ok(());
        }
        self.send()
    }
}
impl<W: Wire> filter::BodySink for Sink<'_, W> {
    fn alive(&mut self) -> io::Result<()> {
        self.open()?;
        self.w.alive().map_err(|gone| self.latch(gone.into()))
    }
}

/// Wait for the trailers of a body that has ended, under the terms of its source.
pub(super) async fn ended(w: &mut impl Runs, trailers: reply::Pending) -> Result<Trailers, Failed> {
    let (mut source, done) = reply::Closing::watch(trailers);
    w.source(&mut source, &mut [0]).await?;
    let done = done.lock().take();
    Ok(done.unwrap_or_default())
}

/// Why a reply's head did not go out.
pub(super) enum Unsent {
    /// There is no worker for its body.
    Busy(NoWorker),
    /// It cannot be sent as it is. The client gets a 500 instead.
    Refused(Failed),
    /// There is nobody left to answer.
    Gone(Failed),
}
impl Unsent {
    /// What the client gets in the place of the reply, if there is one.
    pub(super) fn stand_in(self, app: &App, whose: &Whose) -> Result<crate::Response, Failed> {
        let response = match self {
            Self::Gone(failed) => return Err(failed),
            Self::Refused(failed) => {
                whose.failure(Phase::Response, whose.break_off(failed));
                crate::invalid_response()
            }
            Self::Busy(none) => {
                let refusal = none.into();
                whose.refused(&refusal);
                Reply::refused(refusal).response
            }
        };
        // What the discarded reply had of these headers does not count: an
        // invalid one has lost every header that came after its error.
        Ok(app.decorate(response.into()).response)
    }
}

/// Check before the head that a source declared empty is, and with it all of
/// a body that is announced as empty.
async fn check_empty(
    w: &mut impl Runs,
    body: &mut reply::Streamed,
    admitted: Option<sync::Admitted>,
    whole: bool,
) -> Result<(), Failed> {
    if let Some(admitted) = admitted {
        body.launch_empty(admitted);
    }
    if !matches!(body.source, Source::Held(_)) {
        if let Source::Push(producer) = &mut body.source {
            // It was not launched, so it runs right here.
            let producer = std::mem::replace(producer, Box::new(|_| Ok(())));
            reply::run_empty(producer, &|| Ok(w.alive()?))?;
        } else {
            expect_eof(w, &mut body.source, false).await?;
        }
        body.source = Source::Held(Default::default());
    }
    if whole {
        // The filters may have something to add.
        body.join();
        expect_eof(w, &mut body.source, true).await?;
    }
    Ok(())
}

/// What the body of a reply needs before its head goes out, which only one that
/// is sent does: a worker, if it runs on one, and a look at it if it was
/// declared empty. The worker is a place under the app's limit and a thread
/// that waits for the body.
pub(super) async fn furnish(
    w: &mut impl Runs,
    whose: &Whose,
    reply: &mut Reply,
) -> Result<Option<sync::Admitted>, Unsent> {
    let mut admitted = None;
    if let ReplyBody::Stream(body) = &mut reply.body {
        if body.offloads(w.inline()) {
            let mut offload = body.offload.take().expect("set by Next::run");
            // The reply may come from another app, which was called with a
            // request of its own.
            offload.whose = whose.clone();
            admitted = Some(offload.admit().map_err(Unsent::Busy)?);
        }
        if body.declared(&reply.response) == Some(0) {
            // For length zero the head itself completes the download.
            let whole = Owed::of(&reply.response).is_done();
            let checked = check_empty(w, body, admitted.take(), whole).await;
            checked.map_err(|failed| match failed.cause {
                FailureCause::Application | FailureCause::Internal => Unsent::Refused(failed),
                _ => Unsent::Gone(failed),
            })?;
        }
    }
    Ok(admitted)
}

/// Write a reply's head into `out`, and return its plan with the worker its
/// body will run on, if it needs one. In this order: validate, reserve the
/// worker, check that a body declared empty is, commit. A reply that cannot
/// be sent anyway takes no worker and runs none of the application's code,
/// and nothing that was found out here can still refuse the head.
async fn commit(
    w: &mut impl Wire,
    c: &mut ServerConn,
    site: &Site<'_>,
    reply: &mut Reply,
    out: &mut Vec<u8>,
) -> Result<(BodyPlan, Option<sync::Admitted>), Unsent> {
    let prepared = prepare(c, &reply.response).map_err(Unsent::Refused)?;
    // A response without content never runs its producer and needs no worker.
    let admitted = if prepared.streams() {
        furnish(w, site.whose, reply).await?
    } else {
        None
    };
    // Nothing has touched the engine since.
    let mut prepared = prepare(c, &reply.response).map_err(Unsent::Refused)?;
    out.clear();
    let date = site.cfg.transport.clocks.date();
    // The source may have taken its time, and the head must not promise what
    // can no longer be kept.
    if w.stopping() || lost(w) {
        prepared.close();
    }
    Ok((prepared.commit(date.as_ref(), out), admitted))
}

/// Report what went wrong before the reply was there.
pub(super) fn tell(whose: &Whose, reply: &mut Reply) {
    // A handler that passes a failed upload on is reported for both: it
    // may as well have failed on something else after that.
    let trouble = reply.some_trouble().map(std::mem::take);
    let reply::Trouble { error, spoiled, .. } = trouble.unwrap_or_default();
    if let Some(error) = error {
        whose.failure(Phase::Handler, Failed::handler(error));
    }
    whose.upload_over();
    if let Some(error) = spoiled {
        whose.failure(Phase::Response, Failed::application(error));
    }
}

/// Settles the upload however the wait for the handler ends, also when the
/// connection's task is dropped or the handler panics. Whoever has the body on
/// another thread hears why then, and so does a worker that writes the reply. A
/// failed upload is reported here if the handler did not come back.
///
/// Once more for the time of the answer, when the upload is settled. Drop it
/// before whatever may hold a reader of the reply.
struct Settle<'a> {
    state: &'a UploadState,
    whose: &'a Whose,
    /// None once this has come to its own end.
    cut: Option<Cut>,
    /// There is a reply, which is told of together with the upload.
    replied: bool,
}
impl<'a> Settle<'a> {
    fn new(state: &'a UploadState, whose: &'a Whose, cut: Cut) -> Self {
        Self {
            state,
            whose,
            cut: Some(cut),
            replied: false,
        }
    }
    fn done(mut self, replied: bool) {
        self.cut = None;
        self.replied = replied;
    }
}
impl Drop for Settle<'_> {
    fn drop(&mut self) {
        if let Some(lost) = self.cut.as_ref().and_then(Cut::lost) {
            self.state.lose(lost);
        }
        self.state.close();
        if !self.replied {
            self.whose.upload_over();
        }
    }
}

/// The buffers a connection writes its responses through, kept from one
/// response to the next instead of allocated for each.
#[derive(Default)]
struct Out {
    /// Wire bytes: a head, a framed body block, the body's end.
    wire: Vec<u8>,
    /// A block read from a streamed reply's source.
    block: Vec<u8>,
}

/// What every reply of a connection is sent with.
struct Site<'a> {
    app: &'a App,
    cfg: &'a Config,
    whose: &'a Whose,
}

/// Give the head the odd bytes of a body that is there, if they fit into its
/// block, and return the rest. That makes for one block less, or none in the
/// end for a small body, and copies no more than it takes.
fn with_head<'a>(out: &mut Vec<u8>, body: &'a [u8]) -> &'a [u8] {
    let odd = body.len() % BLOCK;
    if out.len() + odd > BLOCK {
        return body;
    }
    let (first, rest) = body.split_at(odd);
    out.extend_from_slice(first);
    rest
}

/// Send a reply. `unread` says that part of the request was not read, which
/// rules out a handoff. The source of the body stays in the reply, so that the
/// caller can say why this has failed before its reader goes.
///
/// HTTP/2 has an `answer` of its own. What a reply needs before its head, what
/// stands in for it, its [`Blocks`] and the wait for its trailers are the same
/// for both. The rest is each protocol's own: how a head is checked and
/// committed, where a buffered body and trailers go, which bodies may have
/// trailers, and what waits for the client.
async fn answer(
    w: &mut impl Wire,
    c: &mut ServerConn,
    site: &Site<'_>,
    reply: &mut Reply,
    unread: bool,
    bufs: &mut Out,
) -> Result<Option<Upgrade>, Failed> {
    let Site { app, cfg, whose } = *site;
    w.alive()?;
    w.phase(Phase::Response);
    // CONNECT success depends on the request method. The wire must also
    // be able to deliver the requested handoff before we send its head, and
    // what is left of an upload would be taken for the new protocol.
    let tunnel = Exchange::hands_off(c, reply.response.status());
    let taken = match &reply.body {
        ReplyBody::Upgrade(upgrade) => tunnel && !unread && w.takes(upgrade),
        _ => !tunnel,
    };
    let clocks = &cfg.transport.clocks;
    let out = &mut bufs.wire;
    let sent = if taken {
        commit(w, c, site, reply, out).await
    } else {
        let refused = crate::HandoffRefused.into();
        Err(Unsent::Refused(Failed::application(refused)))
    };
    let (plan, mut admitted) = match sent {
        Ok(sent) => sent,
        Err(unsent) => {
            let response = unsent.stand_in(app, whose)?;
            let date = clocks.date();
            let last = w.stopping() || lost(w);
            let response = if last { response.close() } else { response };
            let (plan, response) = instead(c, response, date.as_ref(), out)?;
            *reply = Reply::from(response);
            (plan, None)
        }
    };
    // Nothing but a chunked body has room for them here.
    let chunked = reply.response.outgoing_body() == crate::OutgoingBody::Chunked;
    let trailers = reply.take_trailers().filter(|_| chunked);
    let rest = match plan {
        BodyPlan::Raw => with_head(out, reply.response.body_bytes().unwrap_or_default()),
        _ => &[],
    };
    send(w, cfg, out).await?;
    match plan {
        BodyPlan::None => {
            if c.is_upgraded()
                && let ReplyBody::Upgrade(upgrade) =
                    std::mem::replace(&mut reply.body, ReplyBody::Buffered)
            {
                return Ok(Some(*upgrade));
            }
        }
        BodyPlan::Raw => {
            for part in rest.chunks(BLOCK) {
                send(w, cfg, part).await?;
            }
        }
        BodyPlan::Stream(token) => {
            let ReplyBody::Stream(body) = &mut reply.body else {
                unreachable!("only streamed replies declare a stream")
            };
            if let Some(admitted) = admitted.take() {
                body.launch(admitted, &reply.response);
            }
            if w.inline()
                && let Some((work, chain)) = body.work()
            {
                let mut sink = Sink {
                    w: &mut *w,
                    c: &mut *c,
                    token,
                    cfg,
                    owed: Owed::of(&reply.response),
                    buf: Vec::new(),
                    out: Vec::new(),
                    failed: None,
                };
                let done = work.run(chain, &mut sink);
                sink.end(done)?;
            } else {
                let buf = &mut bufs.block;
                buf.resize(BLOCK, 0);
                let mut blocks = Blocks::new(body, &reply.response);
                loop {
                    let (n, last) = match blocks.next(w, buf).await? {
                        Block::More(n) => (n.get(), false),
                        Block::End(n) => (n, true),
                    };
                    if n > 0 {
                        out.clear();
                        c.send_body(token, &buf[..n], out).map_err(engine)?;
                        send(w, cfg, out).await?;
                    }
                    if last {
                        break;
                    }
                }
            }
            let trailers = match trailers {
                Some(trailers) => ended(w, trailers).await?,
                None => Trailers::default(),
            };
            let trailers = trailers.checked().map_err(Failed::application)?;
            out.clear();
            c.end_body_with_trailers(token, &trailers, out)
                .map_err(engine)?;
            if !out.is_empty() {
                send(w, cfg, out).await?;
            }
        }
    }
    Ok(None)
}

async fn send(w: &mut impl Wire, cfg: &Config, bytes: &[u8]) -> Result<(), Failed> {
    let end = cfg.budget(cfg.transport.write_timeout);
    w.write(bytes, end).await.map_err(Failed::wire)
}

/// The engine refuses a body that has been held to its length, and trailers that
/// have been checked.
fn engine(error: crate::UsageError) -> Failed {
    Failed::internal(io::Error::other(error))
}

pub(crate) async fn drive(
    w: &mut impl Wire,
    app: &App,
    cfg: &Config,
    info: &mut ContextInfo,
    whose: Whose,
    threads: &Threads,
) -> Result<Option<(Vec<u8>, Upgrade)>, Failed> {
    info.clocks = cfg.transport.clocks.clone();
    let clock = cfg.transport.clocks.clock();
    let since = clock.now();
    let http2 = cfg.http2.filter(|_| w.multiplexes());
    #[cfg(feature = "tls")]
    let (encrypted, chosen) = {
        let tls = info.tls.as_deref();
        let alpn = tls.and_then(|tls| tls.alpn.as_deref());
        (tls.is_some(), alpn == Some(crate::exchange::ALPN_H2))
    };
    #[cfg(not(feature = "tls"))]
    let (encrypted, chosen) = (false, false);
    if chosen {
        let Some(http2) = http2 else {
            // Whoever made the handshake should not have offered it. No listener here does.
            let refused = if w.multiplexes() {
                InvalidSetting::Http2Off
            } else {
                InvalidSetting::Http2Unsupported
            };
            return Err(refused.into());
        };
        let start = h2::Start {
            app,
            cfg: cfg.clone(),
            http2,
            info,
            whose,
            threads,
            input: Vec::new(),
            since,
        };
        return w.multiplex(start).await.map(|()| None);
    }
    // A client that agreed on something else has to keep to it. The engine only
    // looks for a preface where the connection begins.
    let prior = http2.filter(|http2| http2.prior_knowledge && !encrypted);
    let (mut exchange, mut c) = Exchange::new(cfg.exchange, clock);
    let mut bufs = Out::default();
    let site = Site {
        app,
        cfg,
        whose: &whose,
    };
    // The connection has waited for this head since it got its place, which is
    // what counts for making room.
    w.phase(Phase::Head);
    loop {
        let head = loop {
            // What has been read is judged first, whatever became of the
            // connection since. A stop then ends the next read, or keeps the
            // request from the handler.
            match exchange.poll(&mut c).map_err(Failed::internal)? {
                Head::Call(h) => break Ok(h.to_owned()),
                Head::Again => continue,
                Head::Close => {
                    w.close(Goodbye::default()).await?;
                    return Ok(None);
                }
                Head::Read(d) => {
                    let cap = exchange.capacity(&c);
                    // It counts as arrived, so it comes before any wait, and
                    // before anybody takes the connection for idle.
                    if hand_over(w, &mut c, cap) {
                        continue;
                    }
                    let result = if c.progress() == Progress::Idle {
                        // We can park even before the first request. Being idle
                        // and buffer retention both need the end of a prior
                        // exchange and work without a separate idle timeout.
                        // Until then the place is kept for its grace.
                        let since = exchange.idle_since(&c);
                        let shrink_at = since.map_or(Deadline::NEVER, |start| {
                            Deadline::after(start, cfg.idle_buffer_timeout)
                        });
                        if since.is_some_and(|since| !w.idle(since)) {
                            w.close(Goodbye::default()).await?;
                            return Ok(None);
                        }
                        let mut first = [0; 512];
                        let mut shrink = || {
                            c.shrink_idle_above(cfg.idle_buffer_bytes);
                            for buffer in [&mut bufs.wire, &mut bufs.block] {
                                if buffer.capacity() > cfg.idle_buffer_bytes {
                                    drop(std::mem::take(buffer));
                                }
                            }
                        };
                        let n = w
                            .idle_read(&mut first[..cap.min(512)], d, shrink_at, &mut shrink)
                            .await;
                        let fed = n.map_err(Failed::wire).and_then(|n| {
                            if n == 0 {
                                c.feed_eof();
                            } else if c.feed(&first[..n]) != n {
                                let full = io::Error::other("HTTP head buffer is full");
                                return Err(Failed::internal(full));
                            }
                            Ok(())
                        });
                        // Empty lines are nothing, and leave it as idle as
                        // before.
                        let begun = fed.is_ok() && c.progress() != Progress::Idle;
                        if since.is_some() && begun {
                            w.resume();
                        }
                        fed
                    } else {
                        receive(w, &mut c, d, cap).await
                    };
                    if let Err(e) = result {
                        if e.cut_short() {
                            // TLS peers are owed a close_notify.
                            w.close(Goodbye::default()).await?;
                            return Ok(None);
                        }
                        if !crate::exchange::phase_timeout(&e.error) {
                            return Err(e);
                        }
                        break Err(HeadFailure::Timeout);
                    }
                }
                Head::Failed(HeadFailure::Parse(crate::PeerError::Http2Preface))
                    if let Some(http2) = prior =>
                {
                    let mut input = c.remaining_input().to_vec();
                    if let Some(ahead) = w.ahead() {
                        input.extend_from_slice(ahead.rest());
                        ahead.clear();
                    }
                    let start = h2::Start {
                        app,
                        cfg: cfg.clone(),
                        http2,
                        info,
                        whose,
                        threads,
                        input,
                        since,
                    };
                    return w.multiplex(start).await.map(|()| None);
                }
                Head::Failed(error) => break Err(error),
            }
        };
        if !w.head(false) {
            // There is no answer, but what the client sent did fail.
            if let Err(failure @ HeadFailure::Parse(_)) = head {
                whose.failure(Phase::Head, failure.failed());
            }
            w.close(Goodbye::default()).await?;
            return Ok(None);
        }
        // At once: a connection that only waits for a head may have ended
        // without a failure, and this one does so no more.
        w.phase(match head {
            Ok(_) => Phase::Handler,
            Err(_) => Phase::Response,
        });
        let head = match head {
            Ok(head) => head,
            Err(failure) => {
                if matches!(failure, HeadFailure::Timeout) {
                    // If the connection's own time is up as well, that alone
                    // is told.
                    w.alive()?;
                }
                whose.failure(Phase::Head, failure.failed());
                w.alive()?;
                let mut unread = false;
                if let Some(response) = cfg.exchange.head_errors.response(&mut c, failure) {
                    unread = true;
                    let mut reply = app.decorate(response.into());
                    answer(w, &mut c, &site, &mut reply, unread, &mut bufs).await?;
                }
                w.close(Goodbye::unread(unread)).await?;
                return Ok(None);
            }
        };
        w.alive()?;
        let mut req = Request::new(head, vec![]);
        req.route_unknown_expectations = cfg.exchange.route_unknown_expectations;
        req.info = info.clone();
        req.threads = Some(threads.clone());
        let framing = req.head.view().framing();
        let method = req.head.view().method();
        let state = Arc::new(UploadState::wire(
            framing,
            cfg.budget(cfg.upload_total.unwrap_or(Duration::MAX)),
            clock,
        ));
        let whose = Whose {
            exchange: Some(Arc::clone(&state)),
            ..whose.clone()
        };
        req.whose = Some(whose.clone());
        let site = Site {
            whose: &whose,
            ..site
        };
        let cut = w.cut();
        // Each guard is dropped before the work of the application, whose end would
        // tell a reader that there is no more, and not why.
        let mut reply = if framing == crate::BodyFraming::None {
            let mut work = std::pin::pin!(app.serve(req, w.leave()));
            let settle = Settle::new(&state, &whose, cut);
            let reply = w.handle(|_| Some(0), work.as_mut()).await;
            let reply = reply.map_err(|failed| state.lose_wire(Phase::Handler, failed.error));
            settle.done(reply.is_ok());
            reply?
        } else {
            let mut exchange =
                std::pin::pin!(w.exchange(&mut c, app, cfg, req, Arc::clone(&state)));
            let settle = Settle::new(&state, &whose, cut);
            let reply = exchange.as_mut().await;
            settle.done(reply.is_ok());
            reply?
        };
        tell(&whose, &mut reply);
        reply.answers(&method);
        // What was dropped behind the request was not read either.
        let unread = !state.finished() || lost(w);
        Exchange::before_reply(&mut c, unread, w.stopping());
        let settle = Settle::new(&state, &whose, w.cut());
        let sent = answer(w, &mut c, &site, &mut reply, unread, &mut bufs);
        let sent = Box::pin(sent).await;
        settle.done(true);
        let state = sent.map_err(|failed| whose.break_off(failed))?;
        drop(reply);
        // answer retains a handoff only when the wire supports it and the
        // HTTP engine accepted the switching response.
        debug_assert_eq!(c.is_upgraded(), state.is_some());
        if let Some(state) = state {
            let mut leftover = c.remaining_input().to_vec();
            if let Some(ahead) = w.ahead() {
                leftover.extend_from_slice(ahead.rest());
                ahead.clear();
            }
            return Ok(Some((leftover, state)));
        }
        // So that a goodbye knows of it as well.
        let cap = exchange.capacity(&c);
        hand_over(w, &mut c, cap);
        // The buffer can be full, of empty lines for one.
        let begun = w
            .ahead()
            .is_some_and(|ahead| c.progress_with(ahead.rest()) == Progress::Head);
        if let Some(goodbye) = exchange.finish(&c, unread, begun, || {
            w.phase(Phase::Head);
            !w.stopping() && !lost(w) && w.head(true)
        }) {
            w.close(goodbye).await?;
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::hand;
    use crate::{BodyLimit, FinalStatus, ListenerEvent, Method, Response};

    #[test]
    fn parser_failure_reaches_the_body_and_stays_internal() {
        for phase in [Phase::Continue, Phase::Body] {
            let state = UploadState::wire(
                crate::BodyFraming::Length(1),
                Deadline::NEVER,
                &crate::clock::system(),
            );
            let state = Arc::new(state);
            let (reading, writing) = crate::exchange::Reading::new(Some(Arc::clone(&state)));
            let (mut upload, mut body) = Upload::new(&Config::default(), true, Arc::clone(&state));
            let mut wire = Memory(&[], Vec::new(), Phase::Setup);
            let mut conn = ServerConn::new();
            let failed = if phase == Phase::Continue {
                // No head has been parsed, so the parser refuses 100 Continue.
                block_on(upload.interim(&mut wire, &mut conn, Deadline::NEVER)).unwrap_err()
            } else {
                let full = block_on(receive(&mut wire, &mut conn, Deadline::NEVER, 0)).unwrap_err();
                upload.astray(full.at(phase))
            };
            drop(upload);
            assert_eq!(failed.cause, FailureCause::Internal);
            assert_eq!(failed.phase, Some(phase));
            assert!(matches!(
                block_on(body.read(&mut [0])),
                Err(BodyError::Invariant)
            ));
            // The workers of the reply hear what the listener does, also one that comes late.
            let (late, another) = crate::exchange::Reading::new(Some(state));
            drop((reading, late));
            for writing in [writing, another] {
                assert!(BodyError::of(&writing.error()).is_none());
                assert_eq!(writing.error().kind(), io::ErrorKind::Other);
            }
        }
    }

    /// The head promises a body, so whoever writes that has to be there first.
    #[test]
    fn a_body_whose_thread_cannot_be_started_is_a_503() {
        let mut app = App::default();
        app.max_workers(1);
        let (tx, events) = std::sync::mpsc::sync_channel(16);
        let sink = EventSink::new(tx);
        let threads = Threads::of_server(Duration::ZERO, sink.weak());
        threads.set_barren(true);
        let later = threads.clone();
        app.route(Method::GET, "/:nth", BodyLimit(0), move |req| {
            // For the third request there is a thread again, and the only
            // place under the limit has to be free for it.
            later.set_barren(req.param("nth").unwrap().as_str() == "1");
            async {
                Reply::writer(Response::new(FinalStatus::OK), Some(2), |out| {
                    out.write_all(b"ok")
                })
            }
        });
        let get = |nth| format!("GET /{nth} HTTP/1.1\r\nHost: a\r\n\r\n");
        let gets = [1, 1, 2, 1].map(get).concat();
        let mut wire = Memory(gets.as_bytes(), Vec::new(), Phase::Setup);
        let mut info = ContextInfo::default();
        block_on(drive(
            &mut wire,
            &app,
            &Config::default(),
            &mut info,
            Whose {
                events: sink.weak(),
                ..Whose::default()
            },
            &threads,
        ))
        .unwrap();
        let out = String::from_utf8(wire.1).unwrap();
        let statuses: Vec<_> = out.split("HTTP/1.1 ").skip(1).map(|r| &r[..3]).collect();
        assert_eq!(statuses, ["503", "503", "200", "503"], "{out}");
        assert_eq!(out.matches("\r\n\r\nok").count(), 1, "{out}");
        // That the system has none is told once for as long as that is so, and each of
        // those that it has cost their answer.
        let told: Vec<_> = events
            .try_iter()
            .map(|event| match event {
                ListenerEvent::NoThread { kind } => {
                    assert_eq!(kind, io::ErrorKind::OutOfMemory);
                    0
                }
                ListenerEvent::Refused {
                    refusal: Refusal::Worker(NoWorker::NoThread(_)),
                    total,
                    ..
                } => total,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(told, [0, 1, 2, 0, 3]);
        assert_eq!(sink.refused(), 3);
    }

    /// A driver can be dropped where it only lets others run as well.
    #[test]
    fn web_driver_a_yield_during_an_upload_is_the_bodys_if_it_is_wanted() {
        for (wanted, phase) in [(true, Phase::Body), (false, Phase::Handler)] {
            let mut app = App::default();
            app.route(Method::POST, "/", BodyLimit(9), move |mut req| async move {
                if wanted {
                    drop(req.body.read(&mut [0; 9]).await);
                } else {
                    drop(req);
                }
                std::future::pending::<Response>().await
            });
            let cfg = Config {
                upload_yield_every: NonZeroUsize::MIN,
                ..Config::default()
            };
            let post = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabcd";
            let mut wire = Memory(post, Vec::new(), Phase::Setup);
            let mut info = ContextInfo::default();
            let threads = Threads::shared();
            let whose = Whose::default();
            let served = Box::pin(drive(&mut wire, &app, &cfg, &mut info, whose, &threads));
            assert!(block_on(futures_lite::future::poll_once(served)).is_none());
            assert_eq!(wire.2, phase);
        }
    }

    #[test]
    fn web_driver_a_late_success_is_still_silence() {
        struct Late;
        impl futures_lite::AsyncRead for Late {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut task::Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                hand::pass(Duration::from_secs(1));
                Poll::Ready(Ok(0))
            }
        }
        let cfg = Config {
            silence: Duration::from_secs(1),
            ..Config::default()
        };
        let mut transport = cfg.transport.clone();
        transport.clocks = hand::clocks();
        let mut socket = Socket {
            stream: (),
            io: Conn::new(transport, hand::now(), None, Whose::default()),
            silence: cfg.silence,
            heartbeat: None,
            on_disconnect: OnDisconnect::Ignore,
            ahead: Ahead::default(),
        };
        let mut source = Source::Async(Reader::plain(Late));
        let failed = socket
            .pull(&mut source, &mut [0], |_, _, _, _| {
                unreachable!("it was not asked to")
            })
            .unwrap_err();
        assert_eq!(failed.cause, FailureCause::Application);
        assert_eq!(failed.error.kind(), io::ErrorKind::TimedOut);
    }

    /// The clock can pass both times in one go, or with the very poll that
    /// gives the heartbeat.
    #[test]
    fn web_driver_a_late_heartbeat_is_still_silence() {
        const SECOND: Duration = Duration::from_secs(1);
        /// Has nothing, and takes so long to say so.
        struct Slow(std::vec::IntoIter<u32>);
        impl futures_lite::AsyncRead for Slow {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut task::Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                hand::pass(SECOND * self.0.next().unwrap());
                Poll::Pending
            }
        }
        for (takes, beats) in [(vec![1, 0], true), (vec![1, 4], false), (vec![5], false)] {
            let mut transport = Config::default().transport;
            transport.clocks = hand::clocks();
            let mut socket = Socket {
                stream: (),
                io: Conn::new(transport, hand::now(), None, Whose::default()),
                silence: SECOND * 5,
                heartbeat: Some(SECOND),
                on_disconnect: OnDisconnect::Ignore,
                ahead: Ahead::default(),
            };
            let ReplyBody::Stream(mut body) = Reply::sse(Slow(takes.into_iter())).body else {
                unreachable!("just made")
            };
            let mut out = [0; 64];
            let read = socket.pull(&mut body.source, &mut out, |_, _, _, _| {
                unreachable!("it was not asked to")
            });
            match read {
                Ok(n) => assert!(beats && out[..n] == *sse::HEARTBEAT),
                Err(failed) => {
                    assert!(!beats);
                    assert_eq!(failed.error.kind(), io::ErrorKind::TimedOut);
                }
            }
        }
    }
}
