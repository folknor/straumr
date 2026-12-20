//! Streaming application layer. Route handlers own their request. Read to EOF
//! before committing uploads. Returning early abandons any remaining input.
//! HTTP/1.0 clients get 505 for unknown-length replies (including SSE), after
//! the handler runs. Use HTTP/1.1 between a reverse proxy and this server.
//!
//! Set the route limit in bytes. For an upload, stream to temporary storage
//! and publish only after the reader returns EOF. The same application runs
//! over [`serve_connection`] or a Tokio listener with the `tokio` feature.
//!
//! ```
//! use straumr_server::{Response, web::{App, Config}};
//! use futures_lite::{AsyncReadExt, future::block_on};
//!
//! let mut app = App::default();
//! app.route("POST", "/count", 1 << 34, |mut request| async move {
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
use crate::{OwnedRequestHead, Response, router::Router};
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
pub(crate) mod drive;
pub use drive::{Config, Upgraded, serve_connection};
#[cfg(any(feature = "compression", feature = "files"))]
mod coding;
#[cfg(feature = "compression")]
mod compress;
#[cfg(feature = "files")]
pub mod files;
pub mod headers;
#[cfg(feature = "multipart")]
pub mod multipart;
#[cfg(feature = "tokio")]
pub mod runtime;

type Reader = Box<dyn AsyncRead + Unpin + Send>;
type Task<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Handler = Arc<dyn Fn(Request) -> Task<Reply> + Send + Sync>;
type Layer = Arc<dyn Fn(Request, Next) -> Task<Reply> + Send + Sync>;
type Packet = io::Result<Vec<u8>>;
type Receiver = Pin<Box<async_channel::Receiver<Packet>>>;

struct Incoming {
    demand: async_channel::Sender<()>,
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
                self.demand
                    .try_send(())
                    .map_err(|_| io::ErrorKind::UnexpectedEof)?;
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
    left: u64,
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
        let cap = buf
            .len()
            .min(self.left.saturating_add(1).try_into().unwrap_or(usize::MAX));
        let n = ready!(
            Pin::new(
                self.source
                    .as_mut()
                    .ok_or(io::ErrorKind::PermissionDenied)?
            )
            .poll_read(cx, &mut buf[..cap])
        )?;
        if n as u64 > self.left {
            self.failure.store(413, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "route limit",
            )));
        }
        self.left -= n as u64;
        Poll::Ready(Ok(n))
    }
}
impl From<Vec<u8>> for Body {
    fn from(data: Vec<u8>) -> Self {
        let len = data.len() as u64;
        let mut body = Self::new(Box::new(Cursor::new(data)));
        body.known = Some(len);
        body
    }
}
impl Body {
    fn new(source: Reader) -> Self {
        Self {
            source: Some(source),
            left: u64::MAX,
            known: None,
            failure: Arc::default(),
        }
    }
    /// Convert on a sync_route worker or a dedicated thread. Never block
    /// the task driving the connection, which supplies this reader's input.
    pub fn blocking(self) -> impl io::Read + Send {
        futures_lite::io::BlockOn::new(self)
    }
    /// Collect only up to the route limit and the caller's independent cap.
    pub async fn collect(mut self, cap: usize) -> io::Result<Vec<u8>> {
        self.left = self.left.min(cap as u64);
        let mut data = Vec::new();
        // Incoming yields between packets. Growing the read buffer to its
        // capacity on each poll would repeatedly clear the same spare bytes.
        let mut buf = vec![0; cap.clamp(1, 16384)];
        loop {
            let n = self.read(&mut buf).await?;
            if n == 0 {
                return Ok(data);
            }
            data.extend_from_slice(&buf[..n]);
        }
    }
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(self, cap: usize) -> io::Result<T> {
        serde_json::from_slice(&self.collect(cap).await?).map_err(io::Error::other)
    }
    #[cfg(feature = "form")]
    pub async fn form<T: serde::de::DeserializeOwned>(self, cap: usize) -> io::Result<T> {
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
    pub peer: Peer,
    pub id: u64,
    #[cfg(feature = "tokio")]
    pub shutdown: Option<tokio::sync::watch::Receiver<bool>>,
    /// Set by the TLS listener. With `tls::Acceptor::accept`, copy it from
    /// the stream.
    #[cfg(feature = "tls")]
    pub tls: Option<Arc<crate::tls::Info>>,
}
pub struct Request {
    pub head: OwnedRequestHead,
    pub body: Body,
    pub info: ContextInfo,
    pub params: Vec<(String, String)>,
}
impl Request {
    /// Construct an in-process request from a validated head and decoded bytes.
    pub fn new(head: OwnedRequestHead, data: Vec<u8>) -> Self {
        Self {
            head,
            body: Body::from(data),
            info: ContextInfo::default(),
            params: vec![],
        }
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

pub struct Reply {
    pub response: Response,
    source: Option<Reader>,
    upgrade: Option<Box<dyn Any + Send>>,
}
impl From<Response> for Reply {
    fn from(response: Response) -> Self {
        Self {
            response,
            source: None,
            upgrade: None,
        }
    }
}
impl Reply {
    /// A known-length source must reach EOF immediately after its last byte.
    /// The driver verifies EOF before writing the final block, so a late
    /// source error leaves the download incomplete. HEAD never reads the source.
    pub fn stream(
        head: Response,
        len: Option<u64>,
        reader: impl AsyncRead + Unpin + Send + 'static,
    ) -> Self {
        let response = match len {
            Some(n) => head.content_length(n),
            None => head.chunked(),
        };
        Self {
            response,
            source: Some(Box::new(reader)),
            upgrade: None,
        }
    }
    /// A blocking read in progress must eventually return even on cancellation.
    pub fn reader(
        head: Response,
        len: Option<u64>,
        reader: impl io::Read + Send + 'static,
    ) -> Self {
        Self::stream(head, len, blocking::Unblock::with_capacity(32768, reader))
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
    /// The caller validates the protocol handshake and constructs the 101
    /// with Response::switching_protocols. State crosses the boundary once
    /// the driver has flushed the handshake. Downcast it in the callback.
    pub fn upgrade(response: Response, state: impl Any + Send) -> Self {
        Self {
            response,
            source: None,
            upgrade: Some(Box::new(state)),
        }
    }
    pub fn into_reader(self) -> impl AsyncRead + Unpin + Send {
        self.source.unwrap_or_else(|| {
            Box::new(Cursor::new(
                self.response.body_bytes().unwrap_or_default().to_vec(),
            ))
        })
    }
    #[cfg(feature = "json")]
    pub fn json(status: u16, value: &impl serde::Serialize) -> serde_json::Result<Self> {
        Ok(Response::new(status)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(value)?)
            .into())
    }
    pub fn sse(reader: impl AsyncRead + Unpin + Send + 'static) -> Self {
        Self::stream(
            Response::new(200)
                .header("content-type", "text/event-stream")
                .header("cache-control", "no-cache, no-transform")
                .header("x-accel-buffering", "no"),
            None,
            reader,
        )
    }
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
#[derive(Default)]
pub struct App {
    routes: Router<(u64, Handler)>,
    layers: Vec<Layer>,
    cors: bool,
}
impl App {
    /// Allow all origins without credentials. Preflight bypasses application
    /// authentication. Actual requests still pass through the layers.
    pub fn permissive_cors(&mut self) {
        self.cors = true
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
        max_body: u64,
        handler: impl Fn(Request) -> F + Send + Sync + 'static,
    ) {
        self.routes.insert_app(
            method,
            path,
            (max_body, Arc::new(move |req| Box::pin(handler(req)))),
        );
    }
    /// One dedicated worker per admitted call. No waiting queue. An executing
    /// synchronous handler retains its slot until it returns, even after shutdown.
    pub fn sync_route(
        &mut self,
        method: &str,
        path: &str,
        max_body: u64,
        parallel: usize,
        handler: impl Fn(Request) -> Reply + Send + Sync + 'static,
    ) {
        use std::sync::atomic::AtomicUsize;
        let slots = Arc::new(AtomicUsize::new(parallel));
        let handler = Arc::new(handler);
        self.route(method, path, max_body, move |req| {
            let (tx, rx) = async_channel::bounded(1);
            if slots
                .try_update(Ordering::AcqRel, Ordering::Acquire, |v| v.checked_sub(1))
                .is_ok()
            {
                struct Guard(Arc<AtomicUsize>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.fetch_add(1, Ordering::Release);
                    }
                }
                let guard = Guard(slots.clone());
                let handler = handler.clone();
                let _ = std::thread::Builder::new().spawn(move || {
                    if !tx.is_closed() {
                        let reply = handler(req);
                        // A keep-alive peer may issue its next request immediately.
                        drop(guard);
                        let _ = tx.try_send(reply);
                    }
                });
            }
            async move {
                rx.recv()
                    .await
                    .unwrap_or_else(|_| Response::new(503).into())
            }
        });
    }
    /// Invoke the same application stack without HTTP serialization.
    pub async fn call(&self, mut req: Request) -> Reply {
        let head = req.head.view();
        if self.cors
            && let Some(reply) = headers::preflight(&head)
        {
            return reply.into();
        }
        let failure = req.body.failure.clone();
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
        let mut reply = next.run(req).await;
        let status = failure.load(Ordering::Acquire);
        if status != 0 {
            if reply.response.status() < 400 || reply.source.is_some() {
                reply = Response::new(status).into()
            }
            reply.response = reply.response.close();
        }
        self.decorate(reply)
    }
    fn decorate(&self, mut reply: Reply) -> Reply {
        if self.cors {
            reply.response = reply.response.permissive_origin().header("vary", "Origin")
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
        let matched = self.routes.lookup(&head, true).map_err(Box::new)?;
        let (limit, handler) = matched.value;
        if head.content_length().is_some_and(|n| n > *limit)
            || req.body.known.is_some_and(|n| n > *limit)
        {
            return Err(Box::new(Response::new(413)));
        }
        req.body.left = *limit;
        req.params = matched
            .params
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Ok(Next {
            layers: self.layers.clone().into_iter(),
            handler: handler.clone(),
        })
    }
}

/// Decode one raw UTF-8 path capture. A plus sign stays literal. Never
/// decode this result again or use it directly as a filesystem path.
pub fn decode_component(s: &str) -> Option<String> {
    let mut bytes = s.bytes();
    let mut data = Vec::new();
    while let Some(b) = bytes.next() {
        let hex = |b: u8| (b as char).to_digit(16).map(|n| n as u8);
        data.push(if b == b'%' {
            hex(bytes.next()?)? * 16 + hex(bytes.next()?)?
        } else {
            b
        });
    }
    String::from_utf8(data).ok()
}
