//! Streaming application layer. Route handlers own their request. Read to EOF
//! before committing uploads. Returning early abandons any remaining input.
//! Unknown-length replies use chunked framing for HTTP/1.1. For HTTP/1.0
//! the connection closes to mark the end of the body.
//!
//! Set the route limit in bytes. For an upload, stream to temporary storage
//! and publish only after the reader returns EOF. The same application runs
//! on [`blocking::Server`], which needs no async runtime, on a Tokio listener
//! with the `tokio` feature, or over a stream of your own with
//! [`serve_connection`]. Write handlers as async closures with
//! [`App::route`], or as plain ones with [`App::blocking_route`]. Both kinds
//! work on every server.
//!
//! ```
//! use straumr_server::{BodyLimit, Response, web::{App, Config}};
//! use futures_lite::{AsyncReadExt, future::block_on};
//!
//! let mut app = App::default();
//! app.route("POST", "/count", BodyLimit(1 << 34), |mut request| async move {
//!     let mut buf = [0u8; 8192];
//!     let mut size = 0u64;
//!     loop {
//!         match request.body.read(&mut buf).await {
//!             Ok(0) => return Response::text(200, &size.to_string()).into(),
//!             Ok(n) => size += n as u64,
//!             Err(_) => return Response::new(400).into(),
//!         }
//!     }
//! });
//! let input = b"POST /count HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nabc";
//! let bytes = block_on(app.exchange(input, Config::default())).unwrap();
//! assert!(bytes.ends_with(b"\r\n\r\n3"));
//! ```
use crate::{BodyLimit, OwnedRequestHead, Response, exchange::BodyBudget, router::Router};
use futures_lite::{AsyncRead, AsyncReadExt, Stream, io::Cursor};
use std::{
    any::Any,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU16, Ordering},
    },
    task::{Context, Poll, ready},
};
pub mod blocking;
pub(crate) mod drive;
#[cfg(unix)]
mod local;
mod park;
mod sync;
pub use crate::blocking::StopToken;
pub use drive::{Config, Upgraded, serve_connection};
pub use sync::{BlockingBody, SyncNext, Threads};
#[cfg(any(feature = "compression", feature = "files"))]
mod coding;
#[cfg(feature = "compression")]
mod compress;
#[cfg(feature = "compression")]
pub use compress::Compression;
pub mod conditional;
#[cfg(feature = "files")]
pub mod files;
pub mod headers;
#[cfg(feature = "multipart")]
pub mod multipart;
#[cfg(feature = "tokio")]
pub mod runtime;

type Reader = Box<dyn AsyncRead + Unpin + Send>;
type SyncReader = Box<dyn io::Read + Send>;
type Producer = Box<dyn FnOnce(&mut dyn io::Write) -> io::Result<()> + Send>;
#[cfg(feature = "compression")]
type SourceTransform =
    Box<dyn FnOnce(&Arc<sync::Workers>, &Threads, &ContextInfo) -> io::Result<Reader> + Send>;
type Takeover = Box<dyn FnOnce(Upgraded<blocking::Stream>) -> io::Result<()> + Send>;
type Opening = Box<
    dyn FnOnce(
            Upgraded<blocking::Stream>,
            blocking::Notify,
        ) -> io::Result<Box<dyn blocking::Session>>
        + Send,
>;
type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Handler = Arc<dyn Fn(Request) -> Task<Reply> + Send + Sync>;
type Layer = Arc<dyn Fn(Request, Next) -> Task<Reply> + Send + Sync>;
type Packet = io::Result<Vec<u8>>;
type Receiver = Pin<Box<async_channel::Receiver<Packet>>>;

/// Where a reply's body comes from. The blocking server runs the synchronous
/// kinds on the connection's thread, the others move them off the task.
pub(crate) enum Source {
    Async(Reader),
    Blocking(SyncReader),
    Push(Producer),
    #[cfg(feature = "compression")]
    Transform(SourceTransform),
}
impl Source {
    fn into_async(
        self,
        workers: &Arc<sync::Workers>,
        threads: &Threads,
        info: &ContextInfo,
    ) -> Reader {
        self.try_into_async(workers, threads, info)
            .unwrap_or_else(|error| Box::new(sync::FailedReader(error.kind())))
    }
    fn try_into_async(
        self,
        workers: &Arc<sync::Workers>,
        threads: &Threads,
        info: &ContextInfo,
    ) -> io::Result<Reader> {
        let producer = match self {
            Self::Async(reader) => return Ok(reader),
            Self::Blocking(mut reader) => {
                Box::new(move |out: &mut dyn io::Write| {
                    let copied = io::copy(&mut reader, out);
                    // Deliver bytes already read before reporting a source error.
                    let flushed = out.flush();
                    copied.and(flushed)
                }) as Producer
            }
            Self::Push(producer) => producer,
            #[cfg(feature = "compression")]
            Self::Transform(transform) => return transform(workers, threads, info),
        };
        sync::pipe(producer, workers, threads, info)
    }
    fn reader(
        &mut self,
        workers: &Arc<sync::Workers>,
        threads: &Threads,
        info: &ContextInfo,
    ) -> &mut Reader {
        if !matches!(self, Self::Async(_)) {
            let empty = Self::Async(Box::new(futures_lite::io::empty()));
            *self = Self::Async(std::mem::replace(self, empty).into_async(workers, threads, info));
        }
        match self {
            Self::Async(reader) => reader,
            _ => unreachable!("converted above"),
        }
    }
}
pub(crate) enum Upgrade {
    State(Box<dyn Any + Send>),
    Takeover(Takeover),
    Session(Opening),
}
impl Upgrade {
    fn into_state(self) -> Box<dyn Any + Send> {
        match self {
            Self::State(state) => state,
            Self::Takeover(_) | Self::Session(_) => {
                unreachable!("only the blocking server takes it")
            }
        }
    }
}

struct Incoming {
    /// Where each emptied packet goes back to the sender, to be filled again,
    /// so packets alternate between a few buffers instead of being freed here,
    /// often on another thread than the one that allocated them.
    back: Option<async_channel::Sender<Vec<u8>>>,
    /// Whether the sender waits for the emptied packet as its demand for the
    /// next one. Otherwise it runs ahead on its own and the return may drop.
    pull: bool,
    data: Receiver,
    pending: bool,
    ended: bool,
    current: Cursor<Vec<u8>>,
}
impl AsyncRead for Incoming {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.ended || out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            let n = ready!(Pin::new(&mut self.current).poll_read(cx, out))?;
            if n > 0 {
                return Poll::Ready(Ok(n));
            }
            if !self.pending {
                let mut spent = std::mem::take(self.current.get_mut());
                self.current.set_position(0);
                spent.clear();
                match &self.back {
                    Some(back) if self.pull => back
                        .try_send(spent)
                        .map_err(|_| io::ErrorKind::UnexpectedEof)?,
                    Some(back) => {
                        drop(back.try_send(spent));
                    }
                    None => {}
                }
                self.pending = true;
            }
            let packet =
                ready!(self.data.as_mut().poll_next(cx)).ok_or(io::ErrorKind::UnexpectedEof)??;
            self.pending = false;
            if packet.is_empty() {
                self.ended = true;
                return Poll::Ready(Ok(0));
            }
            self.current = Cursor::new(packet);
        }
    }
}

/// Owned futures-io reader, suitable for forwarding directly to straumr-http.
pub struct Body {
    source: Option<Reader>,
    budget: BodyBudget,
    known: Option<u64>,
    failure: Arc<AtomicU16>,
}
impl AsyncRead for Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.failure.load(Ordering::Acquire) == 413 {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        let cap = self.budget.read_size(buf.len());
        let n = ready!(
            Pin::new(
                self.source
                    .as_mut()
                    .ok_or(io::ErrorKind::PermissionDenied)?
            )
            .poll_read(cx, &mut buf[..cap])
        )?;
        if self.budget.take(n).is_err() {
            self.failure.store(413, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "route limit",
            )));
        }
        Poll::Ready(Ok(n))
    }
}
impl From<Vec<u8>> for Body {
    fn from(data: Vec<u8>) -> Self {
        let len = data.len() as u64;
        let mut body = Self::new(Box::new(Cursor::new(data)), Arc::default());
        body.known = Some(len);
        body
    }
}
impl Body {
    fn new(source: Reader, failure: Arc<AtomicU16>) -> Self {
        Self {
            source: Some(source),
            budget: BodyLimit(u64::MAX).streaming(),
            known: None,
            failure,
        }
    }
    /// Read synchronously, in a synchronous handler or layer, or on a thread
    /// of your own. Never block the task driving a Tokio connection, which
    /// supplies this reader's input.
    pub fn blocking(self) -> BlockingBody {
        BlockingBody(self)
    }
    /// Collect only up to the route limit and the caller's independent cap.
    pub async fn collect(mut self, cap: BodyLimit) -> io::Result<Vec<u8>> {
        self.budget.restrict_collection(cap);
        let mut data = Vec::new();
        // Incoming yields between packets. Growing the read buffer to its
        // capacity on each poll would repeatedly clear the same spare bytes.
        let mut buf = vec![0; self.budget.read_size(drive::BLOCK)];
        loop {
            let n = self.read(&mut buf).await?;
            if n == 0 {
                return Ok(data);
            }
            data.extend_from_slice(&buf[..n]);
        }
    }
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(self, cap: BodyLimit) -> io::Result<T> {
        serde_json::from_slice(&self.collect(cap).await?).map_err(io::Error::other)
    }
    #[cfg(feature = "form")]
    pub async fn form<T: serde::de::DeserializeOwned>(self, cap: BodyLimit) -> io::Result<T> {
        serde_urlencoded::from_bytes(&self.collect(cap).await?).map_err(io::Error::other)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub enum Peer {
    Tcp(SocketAddr),
    Unix,
    #[default]
    InProcess,
}
#[derive(Clone, Default)]
pub struct ContextInfo {
    /// Monotonic time used for handler deadlines, when supplied by the driver.
    pub clock: Option<fn() -> std::time::Instant>,
    pub peer: Peer,
    pub id: u64,
    /// Which listener the connection came in on, so that each can have its
    /// own trust, such as which forwarding header to believe. On
    /// [`blocking::Server`] it counts the listeners in the order they were
    /// added, from zero. On the Tokio server it is `Server::listener`.
    pub listener: usize,
    #[cfg(feature = "tokio")]
    pub shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    /// Set by [`blocking::Server`].
    pub stop: Option<StopToken>,
    /// Set by the TLS listeners. With `tls::Acceptor::accept`, copy it from
    /// the stream.
    #[cfg(feature = "tls")]
    pub tls: Option<Arc<crate::tls::Info>>,
}
pub struct Request {
    pub head: OwnedRequestHead,
    pub body: Body,
    pub info: ContextInfo,
    pub params: Vec<(String, String)>,
    /// This thread may block: it is the connection's own or a worker.
    inline: bool,
    /// Where offloaded work runs: the serving driver's, or one set by the
    /// caller. None means the process-wide default.
    threads: Option<Threads>,
    #[cfg(feature = "tokio")]
    runtime: Option<tokio::runtime::Handle>,
}
impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("head", &self.head)
            .field("connection_id", &self.info.id)
            .field("listener", &self.info.listener)
            .finish_non_exhaustive()
    }
}
impl Request {
    /// Construct an in-process request from a validated head and decoded bytes.
    pub fn new(head: OwnedRequestHead, data: Vec<u8>) -> Self {
        Self {
            head,
            body: Body::from(data),
            info: ContextInfo::default(),
            params: vec![],
            inline: false,
            threads: None,
            #[cfg(feature = "tokio")]
            runtime: None,
        }
    }
    /// Run this request's offloaded synchronous work, and its reply's
    /// synchronous body, on `threads` instead of the process-wide default.
    /// The servers set their own.
    pub fn set_threads(&mut self, threads: Threads) {
        self.threads = Some(threads);
    }
    /// Supply the executor for async work reached through a synchronous layer.
    /// The Tokio server sets this for its requests.
    #[cfg(feature = "tokio")]
    pub fn set_runtime(&mut self, runtime: tokio::runtime::Handle) {
        self.runtime = Some(runtime);
    }

    pub fn param(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|p| p.0 == key)
            .map(|p| p.1.as_str())
    }
    #[cfg(feature = "form")]
    pub fn query<T: serde::de::DeserializeOwned>(&self) -> Result<T, serde_urlencoded::de::Error> {
        serde_urlencoded::from_str(self.head.view().query().unwrap_or(""))
    }
}

// The response owns the buffered bytes or stream length. Only the constructors
// below set framing, so middleware cannot detach a source from its declaration.
enum ReplyBody {
    Buffered,
    Stream(Source),
    Upgrade(Upgrade),
}

/// A buffered response, a response with a producer, or a protocol handoff.
/// Use [Self::header] to add fields without replacing the body or its framing.
pub struct Reply {
    response: Response,
    body: ReplyBody,
    error: Option<io::Error>,
    offload: Option<(Arc<sync::Workers>, Threads, ContextInfo)>,
}
impl From<Response> for Reply {
    fn from(response: Response) -> Self {
        if response.body_bytes().is_none() || response.status() == 101 {
            return Self::invalid("a stream or upgrade needs a producer or handoff");
        }
        Self::new(response, ReplyBody::Buffered)
    }
}
/// A 500, or the 400, 408 or 413 of a request body that could not be read.
/// Logging layers find the cause in [`Reply::error`].
impl From<io::Error> for Reply {
    fn from(error: io::Error) -> Self {
        let mut reply = Self::from(Response::new(500));
        reply.error = Some(error);
        reply
    }
}
impl<T: Into<Reply>> From<io::Result<T>> for Reply {
    fn from(result: io::Result<T>) -> Self {
        result.map_or_else(Self::from, T::into)
    }
}
impl Reply {
    fn new(response: Response, body: ReplyBody) -> Self {
        Self {
            response,
            body,
            error: None,
            offload: None,
        }
    }
    fn invalid(message: &'static str) -> Self {
        let mut reply = Self::new(crate::invalid_response(), ReplyBody::Buffered);
        reply.error = Some(io::Error::new(io::ErrorKind::InvalidInput, message));
        reply
    }
    fn handoff(response: Response, upgrade: Upgrade) -> Self {
        if !matches!(response.body_bytes(), Some([]))
            || !matches!(response.status(), 101 | 200..=299)
        {
            return Self::invalid("a handoff needs a bodyless 101 or CONNECT success");
        }
        Self::new(response, ReplyBody::Upgrade(upgrade))
    }
    /// Inspect the response, including its framing and any buffered content.
    pub fn response(&self) -> &Response {
        &self.response
    }
    /// Append a response header with the same checks as [Response::header].
    #[must_use]
    pub fn header(mut self, name: &str, value: impl AsRef<[u8]>) -> Self {
        self.response = self.response.header(name, value);
        self
    }
    /// The error a handler returned in place of a reply. The client never
    /// sees it.
    pub fn error(&self) -> Option<&io::Error> {
        self.error.as_ref()
    }
    fn body(head: Response, len: Option<u64>, source: Source) -> Self {
        if head.status() == 101 {
            return Self::invalid("a switching response cannot carry a stream");
        }
        let response = match len {
            Some(n) => head.content_length(n),
            None => head.chunked(),
        };
        Self::new(response, ReplyBody::Stream(source))
    }
    /// A known-length source must reach EOF immediately after its last byte.
    /// The driver verifies EOF before writing the final block, so a late
    /// source error leaves the download incomplete. HEAD never reads the source.
    pub fn stream(
        head: Response,
        len: Option<u64>,
        reader: impl AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        Self::body(head, len, Source::Async(Box::new(reader)))
    }
    /// Stream from a synchronous reader. [`blocking::Server`] reads it on the
    /// connection's thread, other drivers on a thread pool.
    /// A blocking read in progress must eventually return even on cancellation.
    pub fn reader(
        head: Response,
        len: Option<u64>,
        reader: impl io::Read + Send + 'static,
    ) -> Self {
        Self::body(head, len, Source::Blocking(Box::new(reader)))
    }
    /// Write the body from a closure, which runs once the head is sent. Bytes
    /// leave in blocks, or earlier with `flush`. If the closure fails, panics
    /// or writes another length than `len`, the client sees a cut-off body.
    /// HEAD requests never run it.
    ///
    /// On [`blocking::Server`] it runs on the connection's thread. Other
    /// drivers give it a thread, which learns from a failing write that the
    /// peer has left, so write a heartbeat during quiet periods.
    ///
    /// ```
    /// use std::io::Write;
    /// use straumr_server::{BodyLimit, Response, web::{App, Reply}};
    ///
    /// let mut app = App::default();
    /// app.blocking_route("GET", "/numbers", BodyLimit(0), |_| {
    ///     Reply::writer(Response::new(200), None, |out| {
    ///         (0..3).try_for_each(|n| writeln!(out, "{n}"))
    ///     })
    /// });
    /// ```
    pub fn writer(
        head: Response,
        len: Option<u64>,
        producer: impl FnOnce(&mut dyn io::Write) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::body(head, len, Source::Push(Box::new(producer)))
    }
    /// An event stream written from a closure, as [`writer`](Self::writer).
    /// Format events with [`headers::event`] and `flush` after each. Between
    /// events, wait with [`ContextInfo::wait_stop`] and send
    /// [`headers::HEARTBEAT`].
    ///
    /// ```
    /// use std::time::Duration;
    /// use straumr_server::{BodyLimit, web::{App, Reply, headers}};
    ///
    /// let mut app = App::default();
    /// app.blocking_route("GET", "/clock", BodyLimit(0), |req| {
    ///     let info = req.info;
    ///     Reply::events(move |out| {
    ///         while !info.wait_stop(Duration::from_secs(1)) {
    ///             out.write_all(headers::event(None, None, "tick")?.as_bytes())?;
    ///             out.flush()?;
    ///         }
    ///         Ok(())
    ///     })
    /// });
    /// ```
    pub fn events(
        producer: impl FnOnce(&mut dyn io::Write) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::writer(event_stream(), None, producer)
    }
    #[cfg(feature = "tokio")]
    pub fn tokio(
        head: Response,
        len: Option<u64>,
        reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        Self::stream(head, len, reader.compat())
    }
    /// For the Tokio listeners and [`serve_connection`]. On
    /// [`blocking::Server`] use [`takeover`](Self::takeover).
    ///
    /// The caller validates the protocol handshake and constructs the 101
    /// with Response::switching_protocols. State crosses the boundary once
    /// the driver has flushed the handshake. Downcast it in the callback.
    pub fn upgrade(response: Response, state: impl Any + Send) -> Self {
        Self::handoff(response, Upgrade::State(Box::new(state)))
    }
    /// Let a closure take the connection over on [`blocking::Server`]. It runs
    /// on the connection's thread once the handshake response is sent. The
    /// caller validates the request and constructs the 101 with
    /// Response::switching_protocols. Other drivers answer 500.
    ///
    /// ```
    /// use straumr_server::{BodyLimit, Response, web::{App, Reply}};
    /// use straumr_ws::{Connection, ServerHandshake, blocking::WebSocket};
    ///
    /// let mut app = App::default();
    /// app.blocking_route("GET", "/ws", BodyLimit(0), |req| {
    ///     let h = req.head.view();
    ///     let ws = match ServerHandshake::from_request(h.method_str(), h.target(), h.headers()) {
    ///         Ok(ws) => ws,
    ///         Err(_) => return Response::new(400).into(),
    ///     };
    ///     let head = Response::switching_protocols("websocket")
    ///         .header("sec-websocket-accept", ws.accept_key().as_bytes());
    ///     Reply::takeover(head, |up| {
    ///         let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, Connection::server());
    ///         ws.send_text("welcome").map_err(std::io::Error::other)
    ///     })
    /// });
    /// ```
    pub fn takeover(
        response: Response,
        session: impl FnOnce(Upgraded<blocking::Stream>) -> io::Result<()> + Send + 'static,
    ) -> Self {
        Self::handoff(response, Upgrade::Takeover(Box::new(session)))
    }
    /// Keep the connection on [`blocking::Server`] without a thread of its
    /// own. `open` runs once the handshake response is sent, and returns the
    /// [`Session`](blocking::Session) that is then called whenever the peer
    /// sends something, the [`Notify`](blocking::Notify) is rung, or the
    /// server stops. In between it waits on the server's poller. Reads on
    /// its stream never wait: they say [`WouldBlock`](io::ErrorKind::WouldBlock)
    /// when nothing has arrived. Other drivers answer 500.
    ///
    /// ```
    /// use std::{io, sync::{Arc, Mutex}};
    /// use straumr_server::{BodyLimit, Response, web::{App, Reply, blocking::{Event, Next, Notify}}};
    /// use straumr_ws::{Connection, Message, blocking::WebSocket};
    ///
    /// let mut app = App::default();
    /// let subscribers = Arc::new(Mutex::new(Vec::<Notify>::new()));
    /// app.blocking_route("GET", "/ws", BodyLimit(0), move |req| {
    ///     let subscribers = subscribers.clone();
    ///     let h = req.head.view();
    ///     let Ok(ws) = straumr_ws::ServerHandshake::from_request(h.method_str(), h.target(), h.headers()) else {
    ///         return Response::new(400).into();
    ///     };
    ///     let head = Response::switching_protocols("websocket")
    ///         .header("sec-websocket-accept", ws.accept_key().as_bytes());
    ///     Reply::session(head, move |up, notify| {
    ///         subscribers.lock().unwrap().push(notify);
    ///         let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, Connection::server());
    ///         Ok(move |event: Event| {
    ///             if event == Event::Notified {
    ///                 ws.send_text("news").map_err(io::Error::other)?;
    ///             }
    ///             // Read until nothing more has arrived.
    ///             loop {
    ///                 match ws.read() {
    ///                     Ok(Message::Text(text)) => ws.send_text(&text).map_err(io::Error::other)?,
    ///                     Ok(_) => {}
    ///                     Err(e) if e.is_timeout() => return Ok(Next::Wait),
    ///                     Err(_) => return Ok(Next::Close),
    ///                 }
    ///             }
    ///         })
    ///     })
    /// });
    /// ```
    pub fn session<S: blocking::Session>(
        response: Response,
        open: impl FnOnce(Upgraded<blocking::Stream>, blocking::Notify) -> io::Result<S>
        + Send
        + 'static,
    ) -> Self {
        let open: Opening = Box::new(move |up, notify| {
            open(up, notify).map(|s| Box::new(s) as Box<dyn blocking::Session>)
        });
        Self::handoff(response, Upgrade::Session(open))
    }
    pub fn into_reader(mut self) -> impl AsyncRead + Unpin + Send {
        static WORKERS: std::sync::LazyLock<Arc<sync::Workers>> =
            std::sync::LazyLock::new(Arc::default);
        match self.body {
            ReplyBody::Buffered | ReplyBody::Upgrade(_) => {
                Box::new(Cursor::new(self.response.take_body().unwrap())) as Reader
            }
            ReplyBody::Stream(source) => match self.offload {
                Some((workers, threads, info)) => source.into_async(&workers, &threads, &info),
                None => source.into_async(&WORKERS, &Threads::shared(), &ContextInfo::default()),
            },
        }
    }
    #[cfg(feature = "json")]
    pub fn json(status: u16, value: &impl serde::Serialize) -> serde_json::Result<Self> {
        Ok(Response::new(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(value)?)
            .into())
    }
    pub fn sse(reader: impl AsyncRead + Unpin + Send + 'static) -> Self {
        Self::stream(event_stream(), None, reader)
    }
}
fn event_stream() -> Response {
    Response::new(200)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-cache, no-transform")
        .header("x-accel-buffering", "no")
}

/// The remainder of the middleware chain. The first registered layer runs first.
pub struct Next {
    layers: std::vec::IntoIter<Layer>,
    handler: Handler,
}
impl Next {
    pub fn run(mut self, req: Request) -> impl Future<Output = Reply> + Send {
        match self.layers.next() {
            Some(layer) => layer(req, self),
            None => (self.handler)(req),
        }
    }
}
struct RouteEntry {
    limit: BodyLimit,
    handler: Handler,
}
#[derive(Default)]
pub struct App {
    routes: Router<RouteEntry>,
    layers: Vec<Layer>,
    cors: bool,
    workers: Arc<sync::Workers>,
}
impl App {
    /// Allow all origins without credentials. Preflight bypasses application
    /// authentication. Actual requests still pass through the layers.
    pub fn permissive_cors(&mut self) {
        self.cors = true;
    }
    pub fn layer<F: Future<Output = Reply> + Send + 'static>(
        &mut self,
        layer: impl Fn(Request, Next) -> F + Send + Sync + 'static,
    ) {
        self.layers
            .push(Arc::new(move |req, next| Box::pin(layer(req, next))));
    }
    /// Register a method and raw path with optional :param and final *rest.
    /// Each request has its own decoded byte budget. Capture shared state
    /// in the closure. A duplicate route shape is a configuration error.
    pub fn route<F: Future<Output = Reply> + Send + 'static>(
        &mut self,
        method: &str,
        path: &str,
        limit: BodyLimit,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) {
        self.routes.insert_app(
            method,
            path,
            RouteEntry {
                limit,
                handler: Arc::new(move |req| Box::pin(handler(req))),
            },
        );
    }
    /// Invoke the same application stack without HTTP serialization.
    pub async fn call(&self, mut req: Request) -> Reply {
        let head = req.head.view();
        if self.cors
            && let Some(reply) = headers::preflight(&head)
        {
            return reply.into();
        }
        let failure = std::sync::Arc::<_>::clone(&req.body.failure);
        let next = match self.dispatch(&mut req) {
            Ok(next) => next,
            Err(response) => {
                // Logging and request taps also see misses. No layer may
                // demand an upload we refused at its head.
                req.body.source = None;
                Next {
                    layers: self.layers.clone().into_iter(),
                    handler: Arc::new(move |_| {
                        let response = (*response).clone();
                        Box::pin(async move { response.into() })
                    }),
                }
            }
        };
        let info = req.info.clone();
        let threads = req.threads.clone();
        let mut reply = next.run(req).await;
        let status = failure.load(Ordering::Acquire);
        if status != 0 {
            if reply.response.status() < 400
                || !matches!(reply.body, ReplyBody::Buffered)
                || reply.error.is_some()
            {
                let error = reply.error.take();
                reply = Response::new(status).into();
                reply.error = error;
            }
            reply.response = reply.response.close();
        }
        if let ReplyBody::Stream(source) = &reply.body
            && !matches!(source, Source::Async(_))
        {
            reply.offload = Some((
                std::sync::Arc::<_>::clone(&self.workers),
                threads.unwrap_or_else(Threads::shared),
                info,
            ));
        }
        self.decorate(reply)
    }
    fn decorate(&self, mut reply: Reply) -> Reply {
        if self.cors {
            reply.response = permissive_origin(reply.response).header("vary", "Origin");
        }
        reply
    }
    fn dispatch(&self, req: &mut Request) -> Result<Next, Box<Response>> {
        let head = req.head.view();
        if head.has_unknown_expectation() {
            return Err(Box::new(Response::new(417)));
        }
        if head.header("content-encoding").is_some() {
            return Err(Box::new(Response::new(415)));
        }
        let matched = self.routes.resolve(&head).map_err(Box::new)?;
        let RouteEntry { limit, handler } = matched.value;
        let budget = limit.streaming();
        budget
            .admit(head.framing(), req.body.known)
            .map_err(|_| Box::new(Response::new(413)))?;
        req.body.budget = budget;
        req.params = matched
            .params
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Ok(Next {
            layers: self.layers.clone().into_iter(),
            handler: std::sync::Arc::clone(handler),
        })
    }
}

/// `response` open to every origin. A proxied reply may already carry its
/// own policy, and browsers refuse a final response that names more than one
/// origin, so that policy is replaced rather than added to.
fn permissive_origin(response: Response) -> Response {
    response
        .without_header("access-control-allow-origin")
        .without_header("access-control-expose-headers")
        .without_header("access-control-allow-credentials")
        .header("access-control-allow-origin", "*")
        .header("access-control-expose-headers", "*")
}

/// Decode one raw UTF-8 path capture. A plus sign stays literal. Never
/// decode this result again or use it directly as a filesystem path.
pub fn decode_component(s: &str) -> Option<String> {
    let mut bytes = s.bytes();
    let mut data = Vec::new();
    while let Some(b) = bytes.next() {
        let hex = |b: u8| (b as char).to_digit(16).and_then(|n| u8::try_from(n).ok());
        data.push(if b == b'%' {
            hex(bytes.next()?)? * 16 + hex(bytes.next()?)?
        } else {
            b
        });
    }
    String::from_utf8(data).ok()
}
