use super::{Threads, Upgraded, blocking, sync};
use crate::Response;
use futures_lite::{AsyncRead, io::Cursor};
use std::{any::Any, io, sync::Arc};
use straumr_http_core::BodyLength;

pub(super) type Reader = Box<dyn AsyncRead + Unpin + Send>;
pub(super) type SyncReader = Box<dyn io::Read + Send>;
pub(super) type Producer = Box<dyn FnOnce(&mut dyn io::Write) -> io::Result<()> + Send>;
#[cfg(feature = "compression")]
type SourceTransform = Box<dyn FnOnce(sync::Admitted) -> Reader + Send>;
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
    /// Whether this body needs a worker on a driver that can (`inline`) or
    /// cannot run synchronous code in place.
    pub(super) fn offloads(&self, inline: bool) -> bool {
        match self {
            Self::Async(_) => false,
            Self::Blocking(_) | Self::Push(_) => !inline,
            #[cfg(feature = "compression")]
            Self::Transform(_) => true,
        }
    }
    /// Start the body on the worker reserved for it.
    pub(super) fn start(self, admitted: sync::Admitted) -> Reader {
        let producer = match self {
            Self::Async(reader) => return reader,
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
            Self::Transform(transform) => return transform(admitted),
        };
        sync::pipe(producer, admitted)
    }
    /// Swap an offloaded source for the reader of its running producer.
    pub(super) fn launch(&mut self, admitted: sync::Admitted) {
        let empty = Self::Async(Box::new(futures_lite::io::empty()));
        *self = Self::Async(std::mem::replace(self, empty).start(admitted));
    }
    /// Have the worker check that a body declared empty is, which is done
    /// before the head. The first byte settles it, so nothing may wait for a
    /// second. No head is out yet, so a panic ends the connection as it would
    /// have in place.
    pub(super) fn launch_empty(&mut self, admitted: sync::Admitted) {
        let empty = Self::Async(Box::new(futures_lite::io::empty()));
        *self = Self::Async(match std::mem::replace(self, empty) {
            Self::Blocking(mut reader) => sync::check(admitted, move || {
                loop {
                    match reader.read(&mut [0]) {
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        read => {
                            return BodyLength::new(0).consume(read?).map_err(io::Error::other);
                        }
                    }
                }
            }),
            Self::Push(producer) => sync::check(admitted, move || run_empty(producer)),
            other => other.start(admitted),
        });
    }
    pub(super) fn reader(&mut self) -> &mut Reader {
        match self {
            Self::Async(reader) => reader,
            _ => unreachable!("launched on its worker with the head"),
        }
    }
}
/// Run a producer that announced an empty body.
pub(super) fn run_empty(producer: Producer) -> io::Result<()> {
    struct Nothing {
        error: Option<crate::UsageError>,
    }
    impl io::Write for Nothing {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            BodyLength::new(0)
                .consume(data.len())
                .inspect_err(|e| self.error = Some(*e))
                .map_err(io::Error::other)?;
            Ok(0)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut sink = Nothing { error: None };
    producer(&mut sink)?;
    sink.error.map_or(Ok(()), |e| Err(io::Error::other(e)))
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

/// Outcome observed by middleware even if the response status is overridden.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestFailure {
    RequestTimeout,
    Upload(crate::blocking::FailureCause),
}

/// A buffered response, a response with a producer, or a protocol handoff.
/// Use [Self::header] to add fields without replacing the body or its framing.
pub struct Reply {
    pub(super) response: Response,
    pub(super) body: ReplyBody,
    pub(super) error: Option<io::Error>,
    pub(super) failure: Option<RequestFailure>,
    pub(super) offload: Option<sync::Offload>,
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
/// Logging layers find the cause in [`Reply::error`]. A [`NoWorker`](super::NoWorker)
/// is no failure of the handler: it gives the 503 without a cause that every
/// other part of a request gives that finds no worker.
impl From<io::Error> for Reply {
    fn from(error: io::Error) -> Self {
        if error
            .get_ref()
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<sync::NoWorker>)
        {
            return sync::unavailable();
        }
        let mut reply = Self::from(Response::new(crate::FinalStatus::INTERNAL_SERVER_ERROR));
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
            failure: None,
            offload: None,
        }
    }
    /// Say where a synchronous body runs. A reply passed on from another app
    /// keeps that one's limit.
    pub(super) fn attach(&mut self, offload: sync::Offload) {
        if let ReplyBody::Stream(source) = &self.body
            && !matches!(source, Source::Async(_))
            && self.offload.is_none()
        {
            self.offload = Some(offload);
        }
    }
    fn invalid(message: &'static str) -> Self {
        let mut reply = Self::new(crate::invalid_response(), ReplyBody::Buffered);
        reply.error = Some(io::Error::new(io::ErrorKind::InvalidInput, message));
        reply
    }
    fn handoff(response: Response, upgrade: Upgrade) -> Self {
        if !matches!(response.body_bytes(), Some([]))
            || !matches!(response.status().as_u16(), 101 | 200..=299)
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
    /// Upload failures and request deadlines remain distinguishable to
    /// middleware even when a handler supplies its own buffered error.
    pub fn request_failure(&self) -> Option<RequestFailure> {
        self.failure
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
    /// Write the body from a closure, which runs once the head is accepted. Bytes
    /// leave in blocks, or earlier with `flush`. If the closure fails, panics
    /// or writes another length than `len`, the client sees a cut-off body. One
    /// declared empty runs before the head, so the client gets a 500 instead,
    /// or nothing after a panic, which always ends the connection.
    /// HEAD requests never run it, unless a layer has asked for it with
    /// [`into_reader`](Self::into_reader), which always takes a thread.
    ///
    /// On [`blocking::Server`] it runs on the connection's thread, unless the
    /// reply is compressed. It gets a thread of its own then, as it does on
    /// other drivers, which learns from a failing write that the
    /// peer has left, so write a heartbeat during quiet periods. With every
    /// one of [`App::max_workers`](super::App::max_workers) busy, or no thread
    /// to be had from the system, the client gets a 503 instead.
    ///
    /// ```
    /// use std::io::Write;
    /// use straumr_server::{BodyLimit, Response, web::{App, Reply}};
    ///
    /// let mut app = App::default();
    /// app.blocking_route(straumr_server::Method::GET, "/numbers", BodyLimit(0), |_| {
    ///     Reply::writer(Response::new(straumr_server::FinalStatus::OK), None, |out| {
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
    /// use straumr_server::{BodyLimit, web::{App, Reply}};
    /// use straumr_ws::{AcceptPolicy, Endpoint, Transport, blocking::WebSocket};
    ///
    /// let mut app = App::default();
    /// app.blocking_route(straumr_server::Method::GET, "/ws", BodyLimit(0), |req| {
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     let (head, connection) = match policy.upgrade(&req.head.view()) {
    ///         Ok(upgrade) => upgrade.into_parts(),
    ///         Err(refused) => return refused.response().into(),
    ///     };
    ///     Reply::takeover(head, move |up| {
    ///         let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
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
    /// its stream never wait for the peer to send something: they say
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) when nothing has arrived.
    /// Writes do not wait for the peer to take it either, up to
    /// [`session_output`](blocking::Server::session_output) in one call. The
    /// server keeps what there is no room for, sends it when there is, and
    /// calls the session again once the system has all of it. A peer that
    /// takes nothing for the write timeout has lost the connection. Other
    /// drivers answer 500.
    ///
    /// ```
    /// use std::{io, sync::{Arc, Mutex}};
    /// use straumr_server::{BodyLimit, web::{App, Reply, blocking::{Event, Next, Notify}}};
    /// use straumr_ws::{AcceptPolicy, Endpoint, Transport, Message, blocking::WebSocket};
    ///
    /// let mut app = App::default();
    /// let subscribers = Arc::new(Mutex::new(Vec::<Notify>::new()));
    /// app.blocking_route(straumr_server::Method::GET, "/ws", BodyLimit(0), move |req| {
    ///     let subscribers = subscribers.clone();
    ///     let policy = AcceptPolicy::new().with_endpoint(Endpoint::Known(Transport::Plain));
    ///     let (head, connection) = match policy.upgrade(&req.head.view()) {
    ///         Ok(upgrade) => upgrade.into_parts(),
    ///         Err(refused) => return refused.response().into(),
    ///     };
    ///     Reply::session(head, move |up, notify| {
    ///         subscribers.lock().unwrap().push(notify);
    ///         let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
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
    /// Take the body out, to be read right here. This starts a synchronous
    /// one now, whatever the request's method was, so a layer that only passes a reply on should
    /// leave it alone.
    ///
    /// A synchronous body needs a worker for that, also on
    /// [`blocking::Server`]. It counts against
    /// [`App::max_workers`](super::App::max_workers) of the app the reply came
    /// through, and a synchronous layer that calls this may hold one of those
    /// already. A reply that has not been through an app yet has the
    /// process-wide workers, 256 of them. A read passes on a panic of the
    /// body's producer, as if that ran right there. Without a worker the error has
    /// [`NoWorker`](super::NoWorker) as its cause and turns into a 503 as a
    /// reply:
    ///
    /// ```
    /// use straumr_server::{Response, web::{App, Reply}};
    ///
    /// let mut app = App::default();
    /// app.layer(|req, next| async move {
    ///     let reply = next.run(req).await;
    ///     if reply.response().status() != 200 {
    ///         return reply;
    ///     }
    ///     match reply.into_reader() {
    ///         Ok(reader) => Reply::stream(Response::new(straumr_server::FinalStatus::OK), None, reader),
    ///         Err(error) => error.into(),
    ///     }
    /// });
    /// ```
    pub fn into_reader(mut self) -> io::Result<impl AsyncRead + Unpin + Send> {
        static WORKERS: std::sync::LazyLock<Arc<sync::Workers>> =
            std::sync::LazyLock::new(Arc::default);
        let own = || sync::Offload {
            workers: Arc::clone(&WORKERS),
            threads: Threads::shared(),
            whose: sync::Whose::default(),
            ambient: sync::Ambient::here(),
        };
        Ok(match self.body {
            ReplyBody::Buffered | ReplyBody::Upgrade(_) => {
                Box::new(Cursor::new(self.response.take_body().unwrap())) as Reader
            }
            ReplyBody::Stream(Source::Async(reader)) => reader,
            ReplyBody::Stream(source) => source.start(self.offload.unwrap_or_else(own).admit()?),
        })
    }
    #[cfg(feature = "json")]
    pub fn json(
        status: crate::FinalStatus,
        value: &impl serde::Serialize,
    ) -> serde_json::Result<Self> {
        Ok(Response::new(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(value)?)
            .into())
    }
}
