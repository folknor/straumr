use super::{
    ahead::Ahead,
    blocks::{Block, Blocks, Owed},
    quiet::{Patience, Silent, Wait},
    stage::{Stage, Started, furnish},
    *,
};
use crate::tuning::web as tuning;
use crate::{
    BodyError, BodyPlan, BodyToken, Cancelled, ConnectionError, EventSink, FailureCause,
    InvalidSetting, Phase, Progress, ServerConn,
    blocking::{
        Stream,
        transport::{Conn, Life, Socket},
    },
    exchange::{
        Exchange, Head, HeadFailure, UploadNeed, UploadPump, UploadState, UploadStep, Waiting,
        instead, prepare,
    },
    failure::{Failed, Kept, departed},
    goodbye::Goodbye,
    time::Deadline,
};
use futures_lite::future::{block_on, or, poll_fn};
use futures_lite::{AsyncReadExt, FutureExt as _, io::Cursor};
use std::{
    any::Any,
    cell::Cell,
    convert::Infallible,
    future::Future,
    io,
    panic::{AssertUnwindSafe, resume_unwind},
    pin::Pin,
    task::{self, Poll},
    thread,
};
use std::{
    num::NonZeroUsize,
    time::{Duration, Instant},
};
use straumr_time::{Clock, Sleeper};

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
/// An asynchronous `TlsStream` of your own, from the hook of `tcp_with` or for `serve_connection` on
/// Tokio, needs its `end_before_answer`. Without it a TLS 1.2 client that has said goodbye, and takes no answer to
/// that, may be seen leaving only when its connection ends. The server's own TLS listeners call it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnDisconnect {
    /// Nothing. The server finds out when it next has something to send. On
    /// HTTP/2 a handler that goes on can still read all of an upload that had come
    /// in whole. After a reset, the first retained upload may exceed 1 MiB.
    /// While any of it remains, later resets retain a complete remainder
    /// only if it fits within 1 MiB in aggregate. Losing the entire
    /// connection leaves all completed uploads available to their handlers.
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
    /// What each buffer of a connection may keep while that waits for its next request. A
    /// larger one is let go of as soon as there is nothing more to read, and made anew for that
    /// request. That costs a busy connection little. The default is 1 KiB, so the heads of small
    /// replies need no new buffer. Zero keeps nothing.
    ///
    /// It does not count the state of a connection, nor what is there of the next request.
    pub idle_buffer_bytes: usize,
    /// Time waiting for each [`crate::BLOCK`] bytes of decoded upload progress.
    /// It runs from a read
    /// that finds nothing until more comes, also if that read is given up.
    pub upload_timeout: Duration,
    /// For the whole body of a request, however it comes.
    pub upload_total: Duration,
    /// Parser events between cooperative yields on the async upload path. On
    /// [`blocking::Server`](super::blocking::Server) it is reads that find something.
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
            idle_buffer_bytes: tuning::DEFAULT_IDLE_BUFFER_BYTES,
            upload_timeout: tuning::DEFAULT_UPLOAD_TIMEOUT,
            upload_total: Duration::MAX,
            upload_yield_every: const { NonZeroUsize::new(tuning::DEFAULT_UPLOAD_YIELD_EVERY).unwrap() },
            silence: tuning::DEFAULT_SILENCE,
            heartbeat: const { crate::NonZeroDuration::new(tuning::DEFAULT_HEARTBEAT).unwrap() },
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
    /// The permission to run synchronous code in place. A driver that may not block has
    /// [`Infallible`] here, and no arm for a body that is run so.
    type Inline;
    /// Read the source of a reply. What goes wrong with it is the
    /// application's, its silence included, and not the connection's.
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        r.read(b).await.map_err(Failed::application)
    }
    /// The terms of [`source`](Self::source), and the clock they go by. None if it has none.
    fn patience(&self) -> Option<(Patience, Arc<dyn Clock>)> {
        None
    }
    /// Whether the driver may block, so that producers can write through it.
    fn inline(&self) -> Option<Self::Inline> {
        None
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
/// A connection, as [`drive`] has it. It goes by value, since a driver can lend its socket to a
/// request body or let go of it: whoever has a wire has the socket. A driver that keeps its
/// own hands in a `&mut` of it.
pub(crate) trait Wire: Runs + Sized {
    /// What becomes of a connection that this driver can hand over.
    type Handoff;
    fn cut(&self) -> Cut;
    /// Zero is the end of the peer's input and nothing else. A driver that ends
    /// the wait for a head itself, to stop or to make room, says
    /// [`CutShort`](crate::failure::CutShort).
    async fn read(&mut self, b: &mut [u8], deadline: Deadline) -> io::Result<usize>;
    /// Read the first bytes of a head, between requests or before the first.
    /// The wait may be long, so a driver can let go of its thread meanwhile.
    /// A driver calls `shrink` once it knows that it has to wait, or before it
    /// reads if it cannot tell.
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Deadline,
        shrink: &mut (dyn FnMut() + Send),
    ) -> io::Result<usize> {
        shrink();
        self.read(b, deadline).await
    }
    /// Read what is there already. `None` if there is nothing, or if this driver cannot tell
    /// without waiting for it.
    async fn read_arrived(&mut self, _b: &mut [u8]) -> Option<io::Result<usize>> {
        None
    }
    async fn write(&mut self, b: &[u8], deadline: Deadline) -> io::Result<()>;
    /// See [`goodbye::close`](crate::goodbye::close).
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
    /// Run the handler of a request that has a body, feeding it that body. An error ends the
    /// connection and says in which phase, so the wire does not come back with it.
    fn exchange(
        mut self,
        c: &mut ServerConn,
        app: &App,
        cfg: &Config,
        req: request::Pending,
        state: Arc<UploadState>,
    ) -> impl Future<Output = Result<(Self, Reply), Failed>> {
        Box::pin(async move {
            let (upload, body) = Upload::new(cfg, req.head.view().expects_continue(), state);
            let req = req.attach(body);
            let task = Box::pin(app.call(req));
            let reply = upload.run(&mut self, c, cfg, task).await?;
            Ok((self, reply))
        })
    }
    /// Whether the application's synchronous code may block as well, see
    /// [`inline`](Runs::inline). Ask for every request:
    /// a connection that has waited may be on another thread.
    fn leave(&self) -> sync::Leave {
        if self.inline().is_some() {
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
    async fn multiplex(self, _start: h2::Start<'_>) -> Result<(), Failed> {
        Err(InvalidSetting::Http2Unsupported.into())
    }
    /// Take this kind of handoff, or give it back. Asked before
    /// committing a switching response.
    /// The HTTP engine separately checks the request and response headers.
    fn takes(&self, upgrade: Upgrade) -> Result<Self::Handoff, Upgrade>;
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

/// What a connection that you drive yourself has of its surroundings. A clone has the same, so
/// make one for all the connections of an accept loop. The server of a listener has its own.
#[derive(Clone)]
pub struct Resources {
    /// Where the synchronous work of its requests runs. How much of that at once is for
    /// [`App::max_workers`] to say, and for the [`Workers`] of a reply that has its own.
    pub threads: Threads,
    /// Where it reports what it has dealt with itself.
    pub events: EventSink,
}
impl Default for Resources {
    /// [`Threads::shared`], and nobody hears the events.
    fn default() -> Self {
        EventSink::default().into()
    }
}
/// With [`Threads::shared`].
impl From<EventSink> for Resources {
    fn from(events: EventSink) -> Self {
        Self {
            threads: Threads::shared(),
            events,
        }
    }
}

/// Drive one blocking stream of your own, such as a TLS adapter. For listeners
/// use [`super::blocking::Server`]. Synchronous handlers run on another thread here, one of
/// [`Resources::threads`]. An async one that still waits when `connection_timeout` is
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
/// A stop of [`ContextInfo::stop`] ends the connection between two requests, or with half a
/// head. This looks for it before each read of a head, every
/// [`read_slice`](crate::TransportConfig::read_slice). A request that has begun goes on, for
/// as long as `connection_timeout` lets it, and its reply is the last.
///
/// What went wrong and was answered goes to [`Resources::events`], for the connection that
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
    resources: Resources,
) -> Result<Option<Handoff<S>>, ConnectionError> {
    let Resources { threads, events } = resources;
    app.check_blocking()
        .map_err(|refused| Failed::from(refused).ended(Phase::Setup))?;
    let whose = Whose {
        events: events.weak(),
        ..info.whose()
    };
    let mut wire = Socket::new(stream, &cfg, whose.clone());
    wire.io = wire.io.stopped_by(info.stop.clone());
    let served = block_on(drive(&mut wire, app, &cfg, &mut info, whose, &threads));
    // Only a worker that is still busy may have something to report.
    drop(events);
    // The wire was only borrowed.
    let served = served.map(|done| done.map(|(_, leftover, state)| (leftover, state)));
    let upgrade = served.map_err(|failed| failed.ended(wire.io.current()))?;
    Ok(upgrade.map(|(leftover, state)| {
        let up = Upgraded {
            stream: wire.stream,
            leftover,
            info,
        };
        (up, state)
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
            patience: Patience::of(cfg),
            on_disconnect: cfg.on_disconnect,
            ahead: Ahead::default(),
        }
    }
}
impl<S> Socket<S> {
    /// See [`Runs::patience`].
    pub(super) fn terms(&self) -> (Patience, Arc<dyn Clock>) {
        (self.patience, Arc::clone(self.io.clock()))
    }
    /// Read from an asynchronous source on this thread, for as long as it may
    /// be silent and the connection has time. `arrived` reads the stream without
    /// a wait worth mentioning, for a look at the peer.
    pub(super) fn pull(
        &mut self,
        source: &mut Reader,
        buf: &mut [u8],
        mut arrived: impl Glance<S>,
    ) -> Result<usize, Failed> {
        let clock = Arc::clone(self.io.clock());
        let mut quiet = self.patience.read(source, &clock);
        let silence = quiet.end();
        let left = |io: &Conn| {
            io.until(silence).map_err(|error| {
                if crate::exchange::phase_timeout(&error) {
                    Silent.into()
                } else {
                    Failed::wire(error)
                }
            })
        };
        let mut sleeper =
            Sleeper::alone(straumr_time::BlockingClock::independent(Arc::clone(&clock)));
        let waker = sleeper.waker();
        let mut cx = task::Context::from_waker(&waker);
        loop {
            sleeper.begin();
            // The end of the connection comes before a silence, on both sides of the poll.
            self.io.end()?;
            match quiet.poll(&mut cx, buf) {
                Poll::Ready(Ok(Err(own))) => return Err(Failed::application(own)),
                Poll::Ready(read) => {
                    self.io.end()?;
                    return quiet::told(read);
                }
                Poll::Pending => {}
            }
            // The body of the request is nobody's any more.
            let more = self.on_disconnect.watches()
                && self.look(Some(0), left, &mut arrived)? == Found::More;
            let Wait::Until(until) = quiet.wait() else {
                continue;
            };
            if !more {
                let end = self.io.end()?.min(until);
                // Whose time is up is found above.
                let _late = sleeper.sleep(
                    end,
                    Some(straumr_time::SystemWake::at(self.glance_at())),
                    |()| true,
                );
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
        let mut block = [0; crate::tuning::DISCARD_BLOCK];
        let mut reads = crate::tuning::PROBE_READS;
        for _ in 0..crate::tuning::PROBE_READS {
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
    let write = left.min(socket.io.write_timeout());
    socket.stream.end_at(socket.io.clock(), end);
    match socket
        .stream
        .read_within(buf, left.min(tuning::GLANCE), write)
    {
        Ok(n) => Ok(Some(n)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(socket.io.blame(e)),
    }
}
impl<S: Stream> Wire for &mut Socket<S> {
    type Handoff = Box<dyn Any + Send>;
    fn takes(&self, upgrade: Upgrade) -> Result<Self::Handoff, Upgrade> {
        match upgrade {
            Upgrade::State(state) => Ok(state),
            other => Err(other),
        }
    }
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
        let mut sleeper = Sleeper::alone(straumr_time::BlockingClock::independent(Arc::clone(
            self.io.clock(),
        )));
        let waker = sleeper.waker();
        let mut cx = task::Context::from_waker(&waker);
        let mut work = std::pin::pin!(work);
        let ends = self.on_disconnect == OnDisconnect::EndRequest;
        let left = |io: &Conn| io.rest().map_err(Failed::from);
        loop {
            sleeper.begin();
            left(&self.io)?;
            if let Poll::Ready(done) = work.as_mut().poll(&mut cx) {
                return Ok(done);
            }
            let more = ends && self.look(owes(&cx), left, &mut glance)? == Found::More;
            if !more {
                let look = ends.then(|| self.glance_at());
                // As in `pull`.
                let _late = sleeper.sleep(
                    self.io.end()?,
                    look.map(straumr_time::SystemWake::at),
                    |()| true,
                );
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
    fn stopping(&self) -> bool {
        self.io.stopping()
    }
    fn head(&mut self, head: bool) -> bool {
        self.io.reads_head(head)
    }
}
impl<S: Stream> Runs for &mut Socket<S> {
    type Inline = Infallible;
    async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
        self.pull(r, b, glance)
    }
    fn patience(&self) -> Option<(Patience, Arc<dyn Clock>)> {
        Some(self.terms())
    }
    fn alive(&self) -> Result<(), Cancelled> {
        self.io.remaining().map(drop)
    }
}
struct Memory<'a>(&'a [u8], Vec<u8>, Phase);
#[cfg(test)]
pub(super) fn memory_link() -> impl h2::Link {
    Box::leak(Box::new(Memory(&[], Vec::new(), Phase::Setup)))
}
impl Runs for &mut Memory<'_> {
    type Inline = Infallible;
}
impl Wire for &mut Memory<'_> {
    /// App::exchange returns bytes only.
    type Handoff = Infallible;
    fn cut(&self) -> Cut {
        Cut::Dropped
    }
    fn multiplexes(&self) -> bool {
        true
    }
    /// All of the input is there, and its end is nobody's departure.
    async fn multiplex(self, mut start: h2::Start<'_>) -> Result<(), Failed> {
        start.cfg.on_disconnect = OnDisconnect::Ignore;
        h2::serve(self, start).await
    }
    fn takes(&self, upgrade: Upgrade) -> Result<Infallible, Upgrade> {
        Err(upgrade)
    }
    async fn read(&mut self, b: &mut [u8], _: Deadline) -> io::Result<usize> {
        io::Read::read(&mut self.0, b)
    }
    async fn idle_read(
        &mut self,
        b: &mut [u8],
        deadline: Deadline,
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
impl h2::Stay for &mut Memory<'_> {
    fn alive(&self) -> Result<(), Cancelled> {
        Ok(())
    }
    fn phase(&mut self, phase: Phase) {
        self.2 = phase;
    }
    fn poll_wait(&mut self, _: &mut task::Context<'_>, _: Deadline) -> Poll<()> {
        Poll::Pending
    }
    fn poll_stop(&mut self, _: &mut task::Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}
impl h2::Link for &mut Memory<'_> {
    type Wire = Self;
    type Left = Self;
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
    fn poll_evicted(&mut self, _: &mut task::Context<'_>) -> Poll<()> {
        Poll::Pending
    }
    fn evicted(&mut self) -> bool {
        false
    }
    fn release(self) -> Self {
        self
    }
}
impl App {
    /// Exercise the entire HTTP path in memory. Use only with finite replies:
    /// no source is silent for too long here, and none gets a heartbeat.
    /// With [`Http2::prior_knowledge`] this is HTTP/2 if the input begins with it.
    /// The replies have to fit into the windows that the input opens, since
    /// nothing comes after it.
    /// Await it in a Tokio runtime if the handlers need one: workers find it
    /// as they do under [`call`](Self::call). They are [`Threads::shared`], unless a layer
    /// gives the request others with [`Request::set_threads`].
    pub async fn exchange(&self, input: &[u8], config: Config) -> Result<Vec<u8>, ConnectionError> {
        let mut wire = Memory(input, vec![], Phase::Setup);
        let threads = Threads::shared();
        let mut info = ContextInfo::default();
        let whose = Whose::default();
        let served = drive(&mut wire, self, &config, &mut info, whose, &threads).await;
        let served = served.map(|done| {
            if let Some((.., never)) = done {
                match never {}
            }
        });
        served.map_err(|failed| failed.ended(wire.2))?;
        Ok(wire.1)
    }
}
pub(super) use crate::exchange::BLOCK;
impl Config {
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
    let n = straumr_base::Transfer::Read
        .count(dest.len(), w.read(dest, d).await)
        .map_err(Failed::wire)?;
    if n == 0 {
        c.feed_eof();
    } else {
        c.commit(n).map_err(|e| Failed::wire(e.into()))?;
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
    demand: async_channel::Receiver<Demand>,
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
                demand: tx,
                data: Box::pin(rx),
                pending: false,
                last: false,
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
    /// Give the parser what has arrived. False if that is nothing. No wait begins with that,
    /// and none has gone on.
    ///
    /// A connection that fails here ends the exchange at once, though there is data that the
    /// handler has not seen. All of the body can never come, and nothing may read
    /// this connection again, neither a look at the peer nor the goodbye.
    async fn gather(&self, w: &mut impl Wire, c: &mut ServerConn) -> Result<bool, Failed> {
        let buf = c.read_buf();
        if buf.is_empty() {
            return Ok(false);
        }
        match w.read_arrived(buf).await {
            None => return Ok(false),
            Some(Ok(0)) => c.feed_eof(),
            Some(Ok(n)) => c
                .commit(n)
                .map_err(|e| self.state.lose_wire(Phase::Body, e.into()))?,
            Some(Err(error)) if error.kind() == io::ErrorKind::Interrupted => return Ok(false),
            Some(Err(error)) => return Err(self.state.lose_wire(Phase::Body, error)),
        }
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
            let mut most = BLOCK;
            match demand {
                Err(reply) => return Ok(reply),
                Ok(Some(Demand { spent, mode })) => {
                    if spent.capacity() > 0 {
                        self.spare = spent;
                    }
                    if mode == body::ReadMode::Blocking {
                        most = tuning::HANDED_OVER;
                    }
                }
                Ok(None) => {}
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
                if let Some(error) = terminal.take() {
                    self.fail(error);
                    return self.attend(w, c, true, task.as_mut()).await;
                }
                let start = cfg.transport.clocks.now();
                match self.pump.poll(c, start) {
                    Err(error) => {
                        terminal = Some(error);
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
                        if self.spare.len() >= most {
                            break;
                        }
                    }
                    Ok(UploadStep::End) => {
                        let last = Piece {
                            data: std::mem::take(&mut self.spare),
                            last: true,
                        };
                        // Nobody may be left to read it.
                        drop(self.send.try_send(Ok(last)));
                        return self.attend(w, c, true, task.as_mut()).await;
                    }
                    Ok(UploadStep::Need(UploadNeed::Continue(d))) => {
                        w.phase(Phase::Continue);
                        let sent = self.interim(w, c, d).await;
                        w.phase(Phase::Handler);
                        if !sent? {
                            return self.attend(w, c, false, task.as_mut()).await;
                        }
                    }
                    Ok(UploadStep::Need(UploadNeed::Read(d, limit))) => {
                        if !self.spare.is_empty() {
                            // What is there already goes along, but nobody waits for it, and
                            // no other task either: that would be with data in hand.
                            let more = most > BLOCK && events + 1 < cfg.upload_yield_every.get();
                            if more && self.gather(w, c).await? {
                                continue;
                            }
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
                                self.pump.waited(start, cfg.transport.clocks.now());
                            }
                            Waited::Received(Err(e)) => {
                                if matches!(
                                    e.cause,
                                    FailureCause::Internal | FailureCause::Invariant
                                ) {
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
            let packet = Piece {
                data: std::mem::take(&mut self.spare),
                last: false,
            };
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
    let (mut reader, done) = reply::Closing::watch(trailers);
    w.source(&mut reader, &mut [0]).await?;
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

/// What of a reply is still there once sending it has ended or was dropped, for whoever has
/// it sent to say why before it goes.
struct Outgoing<W: Wire> {
    stage: Stage<W::Inline>,
    /// Taken from the reply, to follow a head that the engine still has to accept.
    handoff: Option<W::Handoff>,
}
impl<W: Wire> Default for Outgoing<W> {
    fn default() -> Self {
        Self {
            stage: Stage::default(),
            handoff: None,
        }
    }
}

/// Write a reply's head into `out`, and return its plan, with its body on the stage. In this
/// order: validate, reserve the
/// worker, check that a body declared empty is, commit. A reply that cannot
/// be sent anyway takes no worker and runs none of the application's code,
/// and nothing that was found out here can still refuse the head.
async fn commit<W: Wire>(
    w: &mut W,
    c: &mut ServerConn,
    site: &Site<'_>,
    reply: &mut Reply,
    stage: &mut Stage<W::Inline>,
    out: &mut Vec<u8>,
) -> Result<BodyPlan, Unsent> {
    let mut prepared = prepare(c, &reply.response).map_err(Unsent::Refused)?;
    // A response without content never runs its producer and needs no worker.
    if prepared.streams() {
        let ReplyBody::Stream(body) = &mut reply.body else {
            return Err(Unsent::Refused(disagree(
                "a reply declares a body it has not",
            )));
        };
        furnish(w, site.whose, body, &reply.response, stage).await?;
    }
    out.clear();
    let date = site.cfg.transport.clocks.date();
    // The source may have taken its time, and the head must not promise what
    // can no longer be kept.
    if w.stopping() || lost(w) {
        prepared.close();
    }
    Ok(prepared.commit(date.as_ref(), out))
}
/// The engine and the reply have each their own idea of what is sent, by a fault of this
/// server's own.
pub(super) fn disagree(what: &'static str) -> Failed {
    Failed::internal(io::Error::other(what))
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

thread_local! {
    /// The two buffers of [`Out`] that were let go of last on this thread, empty. A busy
    /// connection waits for a moment between any two requests, and would make them anew each time.
    static SPARE_WIRE: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
    static SPARE_BLOCK: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
}
type Spare = thread::LocalKey<Cell<Vec<u8>>>;
/// Have the spare one instead, if that is larger. There is none on a thread that ends.
fn stock(own: &mut Vec<u8>, spare: &'static Spare) {
    let other = spare.try_with(Cell::take).unwrap_or_default();
    if other.capacity() > own.capacity() {
        put(std::mem::replace(own, other), spare);
    } else {
        put(other, spare);
    }
}
/// Let go of a buffer if it is larger than that.
fn give_up(own: &mut Vec<u8>, spare: &'static Spare, retained: usize) {
    if own.capacity() > retained {
        put(std::mem::take(own), spare);
    }
}
/// Whatever reads into it later finds zeros and nothing of this connection. The larger one stays.
fn put(mut buffer: Vec<u8>, spare: &'static Spare) {
    buffer.clear();
    if (1..=tuning::SPARE_BUFFER).contains(&buffer.capacity()) {
        let _ending = spare.try_with(|shared| {
            let other = shared.take();
            shared.set(if other.capacity() > buffer.capacity() {
                other
            } else {
                buffer
            });
        });
    }
}
impl Out {
    fn shrink_above(&mut self, retained: usize) {
        give_up(&mut self.wire, &SPARE_WIRE, retained);
        give_up(&mut self.block, &SPARE_BLOCK, retained);
    }
}
impl Drop for Out {
    fn drop(&mut self) {
        self.shrink_above(0);
    }
}

/// What every reply of a connection is sent with.
#[derive(Clone, Copy)]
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
/// rules out a handoff. What is there to be read of the body, or to be handed over, stays in
/// `outgoing`, so that the caller can say why this has failed before that goes.
///
/// HTTP/2 has an `answer` of its own. What a reply needs before its head, what
/// stands in for it, its [`Blocks`] and the wait for its trailers are the same
/// for both. The rest is each protocol's own: how a head is checked and
/// committed, where a buffered body and trailers go, which bodies may have
/// trailers, and what waits for the client.
async fn answer<W: Wire>(
    w: &mut W,
    c: &mut ServerConn,
    site: &Site<'_>,
    reply: &mut Reply,
    unread: bool,
    outgoing: &mut Outgoing<W>,
    bufs: &mut Out,
) -> Result<(), Failed> {
    let Site { app, cfg, whose } = *site;
    w.alive()?;
    w.phase(Phase::Response);
    // CONNECT success depends on the request method. The wire must also
    // be able to deliver the requested handoff before we send its head, and
    // what is left of an upload would be taken for the new protocol.
    let tunnel = c.would_hand_off(reply.response.status());
    let taken = match std::mem::replace(&mut reply.body, ReplyBody::Buffered) {
        ReplyBody::Upgrade(upgrade) if tunnel && !unread => match w.takes(*upgrade) {
            Ok(handoff) => {
                outgoing.handoff = Some(handoff);
                true
            }
            Err(upgrade) => {
                reply.body = ReplyBody::Upgrade(Box::new(upgrade));
                false
            }
        },
        body => {
            let ours = !tunnel && !matches!(body, ReplyBody::Upgrade(_));
            reply.body = body;
            ours
        }
    };
    let clocks = &cfg.transport.clocks;
    stock(&mut bufs.wire, &SPARE_WIRE);
    let out = &mut bufs.wire;
    let sent = if taken {
        commit(w, c, site, reply, &mut outgoing.stage, out).await
    } else {
        let refused = crate::HandoffRefused.into();
        Err(Unsent::Refused(Failed::application(refused)))
    };
    let plan = match sent {
        Ok(plan) => plan,
        Err(unsent) => {
            let response = unsent.stand_in(app, whose)?;
            let date = clocks.date();
            let last = w.stopping() || lost(w);
            let response = if last { response.close() } else { response };
            let (plan, response) = instead(c, response, date.as_ref(), out)?;
            *outgoing = Outgoing::default();
            *reply = Reply::from(response);
            plan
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
        BodyPlan::None => {}
        BodyPlan::Raw => {
            for part in rest.chunks(BLOCK) {
                send(w, cfg, part).await?;
            }
        }
        BodyPlan::Stream(token) => {
            let started = outgoing.stage.start();
            match started.ok_or_else(|| disagree("the engine waits for a body"))? {
                Started::Push(_, work, chain) => {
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
                }
                Started::Read(source) => {
                    let buf = &mut bufs.block;
                    stock(buf, &SPARE_BLOCK);
                    buf.resize(BLOCK, 0);
                    // Those of a chunked body have none to wait for with the last block.
                    let mut blocks = Blocks::new(source, &reply.response, false);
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
    Ok(())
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

/// Say goodbye. That takes a buffer, which a connection is not to have room for all along.
async fn close(w: &mut impl Wire, goodbye: Goodbye) -> Result<(), Failed> {
    Box::pin(w.close(goodbye)).await
}

/// What came of a connection. If it is to be handed over it comes back, with what was read behind
/// the last request.
type Served<W> = Result<Option<(W, Vec<u8>, <W as Wire>::Handoff)>, Failed>;

/// Serve a connection.
///
/// What a connection takes up while it is idle is mostly this future, so nothing is in it that
/// only some connections need, or for a while: HTTP/2 comes in the place of HTTP/1.1, and each
/// request has a box of its own. A future that is made of arguments has room for them twice if it
/// is that of an `async fn`, and so some functions here return one instead.
pub(crate) fn drive<W: Wire>(
    w: W,
    app: &App,
    cfg: &Config,
    info: &mut ContextInfo,
    whose: Whose,
    threads: &Threads,
) -> impl Future<Output = Served<W>> {
    info.clocks = cfg.transport.clocks.clone();
    let info = &*info;
    let since = cfg.transport.clocks.now();
    let http2 = cfg.http2.filter(|_| w.multiplexes());
    #[cfg(feature = "tls")]
    let (encrypted, chosen) = {
        let tls = info.tls.as_deref();
        let alpn = tls.and_then(|tls| tls.alpn.as_deref());
        (tls.is_some(), alpn == Some(crate::exchange::ALPN_H2))
    };
    #[cfg(not(feature = "tls"))]
    let (encrypted, chosen) = (false, false);
    async move {
        let (w, http2, input) = if chosen {
            let Some(http2) = http2 else {
                // Whoever made the handshake should not have offered it. No listener here does.
                let refused = if w.multiplexes() {
                    InvalidSetting::Http2Off
                } else {
                    InvalidSetting::Http2Unsupported
                };
                return Err(refused.into());
            };
            (w, http2, Vec::new())
        } else {
            // A client that agreed on something else has to keep to it. The engine only
            // looks for a preface where the connection begins.
            let prior = http2.filter(|http2| http2.prior_knowledge && !encrypted);
            let site = Site {
                app,
                cfg,
                whose: &whose,
            };
            match Box::pin(http1(w, site, info, threads, prior)).await? {
                Next::Over => return Ok(None),
                Next::Handoff(w, leftover, handoff) => return Ok(Some((w, leftover, handoff))),
                Next::Http2(w, http2, input) => (w, http2, input),
            }
        };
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
        Box::pin(w.multiplex(start)).await.map(|()| None)
    }
}

/// How HTTP/1.1 has ended on a connection.
#[expect(
    clippy::large_enum_variant,
    reason = "there is one for a connection, and it is taken apart at once"
)]
enum Next<W: Wire> {
    Over,
    /// See [`drive`].
    Handoff(W, Vec<u8>, W::Handoff),
    /// The client has begun with HTTP/2, with these bytes.
    Http2(W, Http2, Vec<u8>),
}

/// Serve HTTP/1.1, until the client turns out to speak the HTTP/2 that it need not agree on.
fn http1<W: Wire>(
    mut w: W,
    site: Site<'_>,
    info: &ContextInfo,
    threads: &Threads,
    prior: Option<Http2>,
) -> impl Future<Output = Result<Next<W>, Failed>> {
    let Site { app, cfg, whose } = site;
    let clock = cfg.transport.clocks.clock();
    let (mut exchange, mut c) = Exchange::new(cfg.exchange, clock);
    let mut bufs = Out::default();
    // The connection has waited for this head since it got its place, which is
    // what counts for making room.
    w.phase(Phase::Head);
    async move {
        loop {
            let head = loop {
                // What has been read is judged first, whatever became of the
                // connection since. A stop then ends the next read, or keeps the
                // request from the handler.
                match exchange.poll(&mut c).map_err(Failed::internal)? {
                    Head::Call(h) => break Ok(h.to_owned()),
                    Head::Again => continue,
                    Head::Close => {
                        close(&mut w, Goodbye::default()).await?;
                        return Ok(Next::Over);
                    }
                    Head::Read(d) => {
                        let cap = exchange.capacity(&c);
                        // It counts as arrived, so it comes before any wait, and
                        // before anybody takes the connection for idle.
                        if hand_over(&mut w, &mut c, cap) {
                            continue;
                        }
                        let result = if c.progress() == Progress::Idle {
                            // We can park even before the first request. Being idle
                            // needs the end of a prior exchange and works without a
                            // separate idle timeout. Until then the place is kept
                            // for its grace.
                            let since = exchange.idle_since(&c);
                            if since.is_some_and(|since| !w.idle(since)) {
                                close(&mut w, Goodbye::default()).await?;
                                return Ok(Next::Over);
                            }
                            let mut first = [0; tuning::FIRST_READ];
                            let first_len = cap.min(first.len());
                            let mut shrink = || {
                                c.shrink_idle_above(cfg.idle_buffer_bytes);
                                bufs.shrink_above(cfg.idle_buffer_bytes);
                            };
                            let n = w.idle_read(&mut first[..first_len], d, &mut shrink).await;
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
                            receive(&mut w, &mut c, d, cap).await
                        };
                        if let Err(e) = result {
                            if e.cut_short() {
                                // TLS peers are owed a close_notify.
                                close(&mut w, Goodbye::default()).await?;
                                return Ok(Next::Over);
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
                        return Ok(Next::Http2(w, http2, input));
                    }
                    Head::Failed(error) => break Err(error),
                }
            };
            if !w.head(false) {
                // There is no answer, but what the client sent did fail.
                if let Err(failure @ HeadFailure::Parse(_)) = head {
                    whose.failure(Phase::Head, failure.failed());
                }
                close(&mut w, Goodbye::default()).await?;
                return Ok(Next::Over);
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
                        let mut outgoing = Outgoing::default();
                        let sent = answer(
                            &mut w,
                            &mut c,
                            &site,
                            &mut reply,
                            unread,
                            &mut outgoing,
                            &mut bufs,
                        );
                        Box::pin(sent).await?;
                    }
                    close(&mut w, Goodbye::unread(unread)).await?;
                    return Ok(Next::Over);
                }
            };
            w.alive()?;
            let done = Box::pin(request(w, &mut c, site, head, (info, threads), &mut bufs)).await?;
            let Done {
                wire,
                unread,
                handoff,
            } = done;
            w = wire;
            // answer retains a handoff only when the wire supports it and the
            // HTTP engine accepted the switching response.
            match (c.is_upgraded(), handoff) {
                (false, None) => {}
                (true, Some(handoff)) => {
                    let mut leftover = c.remaining_input().to_vec();
                    if let Some(ahead) = w.ahead() {
                        leftover.extend_from_slice(ahead.rest());
                        ahead.clear();
                    }
                    return Ok(Next::Handoff(w, leftover, handoff));
                }
                _ => {
                    return Err(
                        disagree("a handoff that only one side knows of").at(Phase::Response)
                    );
                }
            }
            // So that a goodbye knows of it as well.
            let cap = exchange.capacity(&c);
            hand_over(&mut w, &mut c, cap);
            // The buffer can be full, of empty lines for one.
            let begun = w
                .ahead()
                .is_some_and(|ahead| c.progress_with(ahead.rest()) == Progress::Head);
            if let Some(goodbye) = exchange.finish(&c, unread, begun, || {
                w.phase(Phase::Head);
                !w.stopping() && !lost(&mut w) && w.head(true)
            }) {
                close(&mut w, goodbye).await?;
                return Ok(Next::Over);
            }
        }
    }
}

/// What is left of a [`request`].
struct Done<W: Wire> {
    wire: W,
    /// Part of the request was not read.
    unread: bool,
    handoff: Option<W::Handoff>,
}

/// Serve one request, from its head to the last of its reply.
fn request<W: Wire>(
    mut w: W,
    c: &mut ServerConn,
    site: Site<'_>,
    head: crate::OwnedRequestHead,
    (info, threads): (&ContextInfo, &Threads),
    bufs: &mut Out,
) -> impl Future<Output = Result<Done<W>, Failed>> {
    let Site { app, cfg, .. } = site;
    let framing = head.view().framing();
    let method = head.view().method();
    let connection = request::Connection { info, threads, cfg };
    let (state, whose) = connection.start(framing, request::Mode::Sequential, site.whose);
    let req = connection.prepare(head, &whose);
    async move {
        let site = Site {
            whose: &whose,
            ..site
        };
        let cut = w.cut();
        // Each guard is dropped before the work of the application, whose end would
        // tell a reader that there is no more, and not why.
        let mut reply = if framing == crate::BodyFraming::None {
            let req = req.attach(Body::empty(Arc::clone(&state)));
            let mut work = std::pin::pin!(app.serve(req, w.leave()));
            let settle = Settle::new(&state, &whose, cut);
            let reply = w.handle(|_| Some(0), work.as_mut()).await;
            let reply = reply.map_err(|failed| state.lose_wire(Phase::Handler, failed.error));
            settle.done(reply.is_ok());
            reply?
        } else {
            let mut exchange = std::pin::pin!(w.exchange(c, app, cfg, req, Arc::clone(&state)));
            let settle = Settle::new(&state, &whose, cut);
            let done = exchange.as_mut().await;
            settle.done(done.is_ok());
            let (back, reply) = done?;
            w = back;
            reply
        };
        tell(&whose, &mut reply);
        reply.answers(&method);
        // What was dropped behind the request was not read either.
        let unread = !state.finished() || lost(&mut w);
        Exchange::before_reply(c, unread, w.stopping());
        let mut outgoing = Outgoing::default();
        let settle = Settle::new(&state, &whose, w.cut());
        let sent = answer(&mut w, c, &site, &mut reply, unread, &mut outgoing, bufs);
        let sent = sent.await;
        settle.done(true);
        sent.map_err(|failed| whose.break_off(failed))?;
        let handoff = outgoing.handoff.take();
        drop(outgoing);
        drop(reply);
        Ok(Done {
            wire: w,
            unread,
            handoff,
        })
    }
}

#[cfg(test)]
mod tests;
