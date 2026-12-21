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
//! app.route(straumr_server::Method::POST, "/count", BodyLimit(1 << 34), |mut request| async move {
//!     let mut buf = [0u8; 8192];
//!     let mut size = 0u64;
//!     loop {
//!         match request.body.read(&mut buf).await {
//!             Ok(0) => return Response::text(straumr_server::FinalStatus::OK, &size.to_string()).into(),
//!             Ok(n) => size += n as u64,
//!             Err(_) => return Response::new(straumr_server::FinalStatus::BAD_REQUEST).into(),
//!         }
//!     }
//! });
//! let input = b"POST /count HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nabc";
//! let bytes = block_on(app.exchange(input, Config::default())).unwrap();
//! assert!(bytes.ends_with(b"\r\n\r\n3"));
//! ```
use crate::OwnedRequestHead;
use std::sync::Arc;
mod app;
mod body;
mod cors;
pub mod forwarded;
mod params;
mod reply;
pub use crate::Peer;
use app::Task;
pub use app::{App, Next};
pub use body::{BlockingBody, Body};
use body::{Incoming, Packet};
pub use params::{Params, RawPath};
#[cfg(feature = "compression")]
use reply::SyncReader;
use reply::{Producer, Reader, ReplyBody, Source, Upgrade};
pub use reply::{Reply, RequestFailure};
pub mod blocking;
pub(crate) mod drive;
#[cfg(unix)]
mod local;
mod park;
mod sync;
pub use crate::blocking::StopToken;
pub use drive::{Config, Upgraded, serve_connection};
pub use sync::{SyncNext, Threads};
#[cfg(any(feature = "compression", feature = "files"))]
pub mod coding;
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
pub mod sse;

#[derive(Clone, Default)]
pub struct ContextInfo {
    /// The connection clocks, also used for handler deadlines.
    pub clocks: crate::Clocks,
    pub peer: Peer,
    pub id: u64,
    /// Which listener the connection came in on, so that each can have its
    /// own trust, such as which forwarding header to believe. On
    /// [`blocking::Server`] it counts the listeners in the order they were
    /// added, from zero. Tokio numbers them from `Server::listener`.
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
    pub params: Params,
    /// This thread may block: it is the connection's own or a worker.
    inline: bool,
    route_unknown_expectations: bool,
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
            params: Params::default(),
            inline: false,
            route_unknown_expectations: false,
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

    pub fn param(&self, key: &str) -> Option<RawPath<'_>> {
        self.params.get(key)
    }
    #[cfg(feature = "form")]
    pub fn query<T: serde::de::DeserializeOwned>(&self) -> Result<T, serde_urlencoded::de::Error> {
        serde_urlencoded::from_str(self.head.view().query().unwrap_or(""))
    }
}
