use super::{ContextInfo, Threads, Upgraded, blocking, sync};
use crate::Response;
use futures_lite::{AsyncRead, io::Cursor};
use std::{any::Any, io, sync::Arc};

pub(super) type Reader = Box<dyn AsyncRead + Unpin + Send>;
pub(super) type SyncReader = Box<dyn io::Read + Send>;
pub(super) type Producer = Box<dyn FnOnce(&mut dyn io::Write) -> io::Result<()> + Send>;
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
    pub(super) fn into_async(
        self,
        workers: &Arc<sync::Workers>,
        threads: &Threads,
        info: &ContextInfo,
    ) -> Reader {
        self.try_into_async(workers, threads, info)
            .unwrap_or_else(|error| Box::new(sync::FailedReader(error.kind())))
    }
    pub(super) fn try_into_async(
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
    pub(super) fn reader(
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
    pub(super) fn into_state(self) -> Box<dyn Any + Send> {
        match self {
            Self::State(state) => state,
            Self::Takeover(_) | Self::Session(_) => {
                unreachable!("only the blocking server takes it")
            }
        }
    }
}

// The response owns the buffered bytes or stream length. Only the constructors
// below set framing, so middleware cannot detach a source from its declaration.
pub(super) enum ReplyBody {
    Buffered,
    Stream(Source),
    Upgrade(Upgrade),
}

/// A buffered response, a response with a producer, or a protocol handoff.
/// Use [Self::header] to add fields without replacing the body or its framing.
pub struct Reply {
    pub(super) response: Response,
    pub(super) body: ReplyBody,
    pub(super) error: Option<io::Error>,
    pub(super) offload: Option<(Arc<sync::Workers>, Threads, ContextInfo)>,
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
    pub(super) fn body(head: Response, len: Option<u64>, source: Source) -> Self {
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
