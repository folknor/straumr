//! Streaming application layer. Route handlers own their request. Read to EOF
//! before committing uploads. Returning early abandons any remaining input.
//! Unknown-length replies use chunked framing for HTTP/1.1. For HTTP/1.0
//! the connection closes to mark the end of the body.
//!
//! The servers speak HTTP/2 with the clients that ask for it, on TLS 1.3 or by
//! [`Http2::prior_knowledge`], and the application is the same. gRPC needs that, and
//! the trailers of [`Reply::trailers`].
//!
//! Set the route limit in bytes. For an upload, stream to temporary storage
//! and publish only after the reader returns EOF. The same application runs
//! on [`blocking::Server`], which needs no async runtime, on a Tokio listener
//! with the `tokio` feature, or over a stream of your own with
//! [`serve_connection`]. Write handlers as async closures with
//! [`App::route`], or as plain ones with [`App::blocking_route`]. Both kinds
//! work on every server. [`Routes`] are the part of an application that a module
//! makes, with layers of its own, and [`Values`] go from a layer to a handler and
//! back. With the `extract` feature a handler can also be a function of what it needs of
//! the request, in place of all of it: see the module `extract`.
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
//!             Ok(0) => return Ok(Response::text(straumr_server::FinalStatus::OK, &size.to_string())),
//!             Ok(n) => size += n as u64,
//!             // It becomes the reply that says what was wrong.
//!             Err(error) => return Err(error),
//!         }
//!     }
//! });
//! let input = b"POST /count HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nabc";
//! let bytes = block_on(app.exchange(input, Config::default())).unwrap();
//! assert!(bytes.ends_with(b"\r\n\r\n3"));
//! ```
// What a peer sends and the order in which calls come must not end in a panic. A state that
// has to be there is part of a type, or its absence is an error: docs/lints.md. Tests are
// left out, and so is the library as they are built with it.
#![cfg_attr(
    not(test),
    deny(
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::unwrap_used
    )
)]
use crate::{OwnedRequestHead, events::Whose};
use std::sync::Arc;
pub(crate) mod ahead;
mod app;
mod blocks;
mod body;
mod build;
mod chunks;
mod concurrency;
mod cors;
#[cfg(feature = "extract")]
pub mod extract;
mod filter;
pub mod forwarded;
mod params;
pub(crate) mod quiet;
mod refusal;
mod reply;
mod routes;
mod stage;
pub use crate::{Peer, threads::Threads};
use app::Task;
pub use app::{App, Next, RewriteError};
pub use body::{BlockingBody, Body, BodyWatch};
use body::{Demand, Incoming, Packet, Piece};
pub use build::RequestBuilder;
pub use concurrency::{Concurrency, NoPlace, Place};
pub use filter::BodyFilter;
pub use params::{Params, RawPath};
pub use refusal::Refusal;
use reply::{Producer, Reader, ReplyBody, SyncReader, Upgrade};
pub use reply::{Reply, Trailers};
pub use routes::{Route, Routes};
pub mod blocking;
pub(crate) mod drive;
mod h2;
pub use h2::Http2;
#[cfg(unix)]
mod local;
pub(crate) mod outbox;
pub(crate) mod park;
mod sync;
mod values;
pub use drive::{Config, Handoff, OnDisconnect, Resources, Upgraded, serve_connection};
pub use sync::{NoWorker, SyncNext, Workers};
pub use values::{NoValue, Values};
#[cfg(any(feature = "compression", feature = "files"))]
pub mod coding;
#[cfg(feature = "compression")]
mod compress;
#[cfg(feature = "compression")]
pub use compress::{Compression, ZstdLevel, worth_compressing};
pub mod conditional;
#[cfg(feature = "files")]
pub mod files;
pub mod headers;
#[cfg(any(feature = "json", feature = "form", feature = "multipart"))]
mod media;
#[cfg(feature = "multipart")]
pub mod multipart;
#[cfg(feature = "tokio")]
pub mod runtime;
pub mod sse;

#[derive(Clone, Default)]
pub struct ContextInfo {
    /// What handler deadlines and [`wait_stop`](Self::wait_stop) go by. A serving
    /// driver replaces it with `Config::transport.clocks` before dispatch, so there set
    /// the clocks of the transport. In a request made in the process, which no driver
    /// touches, what is set here counts.
    // Public for that request, and since a private field would keep callers from
    // `ContextInfo { tls, ..ContextInfo::default() }`, which a driver of a stream of
    // one's own begins with.
    pub clocks: crate::Clocks,
    pub peer: Peer,
    /// The servers of this crate give each connection a number that no other has in this
    /// process, so it is clear also in the log of an [`App`] that several of them serve. For a
    /// stream of your own take one from [`next_connection_id`](crate::next_connection_id).
    pub id: u64,
    /// Which listener the connection came in on, so that each can have its
    /// own trust, such as which forwarding header to believe. Both servers count
    /// theirs from their field `listener`, which is zero unless you set it. Do so
    /// where servers share an [`App`] that has to tell their listeners apart.
    pub listener: usize,
    /// The stop of the server. Every one of them sets it, and async code awaits
    /// [`stopped`](crate::StopToken::stopped) on each. For a connection that you drive yourself
    /// give it the token of a [`StopSource`](crate::StopSource) of yours, which then ends the
    /// connection as well. The default is that nothing stops it.
    pub stop: crate::StopToken,
    /// Set by the TLS listeners. With `tls::Acceptor::accept`, copy it from
    /// the stream, and with `accept_async` or `accept_http2` from beside it. After
    /// `accept_http2` the driver sees there whether the client has chosen HTTP/2.
    #[cfg(feature = "tls")]
    pub tls: Option<Arc<crate::tls::Info>>,
}
impl ContextInfo {
    fn whose(&self) -> Whose {
        Whose {
            id: self.id,
            peer: self.peer,
            listener: self.listener,
            ..Whose::default()
        }
    }
    /// Have synchronous code sleep for `timeout`, or less when the server stops. Whether it
    /// does. This is [`StopToken::wait`](crate::StopToken::wait) by the [`clocks`](Self::clocks)
    /// here.
    pub fn wait_stop(&self, timeout: std::time::Duration) -> bool {
        self.stop.wait(timeout, &self.clocks)
    }
}
pub struct Request {
    pub head: OwnedRequestHead,
    pub body: Body,
    info: ContextInfo,
    pub params: Params,
    /// What the layers so far have attached for those after them and for the handler,
    /// see [`value`](Self::value). A layer that makes another request moves them over.
    pub values: Values,
    route_unknown_expectations: bool,
    /// Where offloaded work runs: the serving driver's, or one set by the
    /// caller. None means those of the chain of layers it is given to, or the
    /// process-wide default.
    threads: Option<Threads>,
    reporting: Reporting,
}

/// The driver supplies the destinations and the exchange guard. All connection
/// coordinates come from the same immutable context that the handler reads.
#[derive(Default)]
struct Reporting {
    events: crate::events::WeakSink,
    busy: Option<Arc<std::sync::atomic::AtomicUsize>>,
    exchange: Option<Arc<crate::exchange::UploadState>>,
}
impl From<&Whose> for Reporting {
    fn from(whose: &Whose) -> Self {
        Self {
            events: whose.events.clone(),
            busy: whose.busy.clone(),
            exchange: whose.exchange.clone(),
        }
    }
}
#[cfg(feature = "form")]
fn query<T: serde::de::DeserializeOwned>(
    head: &OwnedRequestHead,
) -> Result<T, crate::ContentError> {
    serde_urlencoded::from_str(head.view().query().unwrap_or(""))
        .map_err(|_| crate::ContentError::other(crate::Format::Query))
}
fn uncoded_token() -> &'static str {
    straumr_http_core::ContentCoding::Identity.token()
}

/// Whether the content that this head describes is in a coding, known here or not. `identity`
/// is none, and neither is an empty field.
fn is_coded(head: &crate::RequestHead<'_>) -> bool {
    head.header_list("content-encoding")
        .any(|coding| !coding.eq_ignore_ascii_case(uncoded_token().as_bytes()))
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
    /// Construct an in-process request from a validated head and decoded bytes,
    /// such as the head of another request. [`build`](Self::build) makes one
    /// from its parts. Nothing compares the two: a route's limit is on the
    /// bytes, whatever length the head declares.
    pub fn new(head: OwnedRequestHead, data: Vec<u8>) -> Self {
        Self::with_info(head, data, ContextInfo::default())
    }

    /// The connection context assigned at construction, including for nested calls.
    pub fn info(&self) -> &ContextInfo {
        &self.info
    }

    /// Construct an in-process request with an explicit connection context.
    pub fn with_info(head: OwnedRequestHead, data: Vec<u8>, info: ContextInfo) -> Self {
        Self {
            head,
            body: Body::from(data),
            info,
            params: Params::default(),
            values: Values::new(),
            route_unknown_expectations: false,
            threads: None,
            reporting: Reporting::default(),
        }
    }
    /// What goes wrong with a request that no driver has made reaches the diagnostics
    /// alone. That it was refused is for its caller to see, in the reply.
    fn whose(&self) -> Whose {
        Whose {
            events: self.reporting.events.clone(),
            busy: self.reporting.busy.clone(),
            exchange: self.reporting.exchange.clone(),
            ..self.info.whose()
        }
    }
    /// Run this request's offloaded synchronous work, and its reply's
    /// synchronous body, on `threads` instead of [`Threads::shared`]. It is for a request made
    /// in the process, and for a layer, from which on it counts: whatever drives a connection
    /// sets its own before that, such as [`Resources::threads`].
    pub fn set_threads(&mut self, threads: Threads) {
        self.threads = Some(threads);
    }

    pub fn param(&self, key: &str) -> Option<RawPath<'_>> {
        self.params.get(key)
    }
    /// The value of this type that a layer has attached to
    /// [`values`](Self::values). With `?` a missing one becomes a 500.
    pub fn value<T: std::any::Any + Send>(&self) -> Result<&T, NoValue> {
        self.values.get()
    }
    /// Read the query as a `T`. The error does not say what the parser said,
    /// which may quote the client. To see it, parse the query of
    /// [`head`](Self::head).
    #[cfg(feature = "form")]
    pub fn query<T: serde::de::DeserializeOwned>(&self) -> Result<T, crate::ContentError> {
        query(&self.head)
    }
    /// Read the body as JSON, up to the limit of the route and this cap.
    ///
    /// The request has to declare it as `application/json`, or as another type of
    /// `application` that ends in `+json`, with any parameters. Otherwise this is a
    /// [`BodyError::UnsupportedType`](crate::BodyError::UnsupportedType), a 415, and the
    /// body stays as it was. These types are none of those that a page can have a browser
    /// send to another origin without a preflight, as `text/plain` and the types of forms
    /// are. For senders that get the type wrong there is
    /// [`json_any_type`](Self::json_any_type). Content in a coding, such as gzip, is a
    /// [`BodyError::UnsupportedCoding`](crate::BodyError::UnsupportedCoding), and the body stays
    /// as it was as well. This looks at the coding also if the body is empty, which a route
    /// takes without [`Route::any_content_coding`].
    ///
    /// Content that is no JSON, or none for a `T`, is a
    /// [`BodyError::Content`](crate::BodyError::Content), which says [which of the
    /// two](crate::ContentError::is_malformed). This takes the body, also if it
    /// fails or is cancelled, and [`body`](Self::body) then says that it is
    /// [`Unavailable`](crate::BodyError::Unavailable). The rest of the request stays. So
    /// a layer can pass on what it has read in [`values`](Self::values), and only its own
    /// cap has bounded that. What the parser said may quote the client. To see it, parse what
    /// [`Body::collect`] gives.
    ///
    /// ```
    /// use straumr_server::{BodyError, BodyLimit, FinalStatus, Method, web::{App, Request}};
    ///
    /// let mut app = App::default();
    /// app.route(Method::PUT, "/sums/:name", BodyLimit(1 << 16), |mut req| async move {
    ///     let numbers: Vec<u32> = req.json(BodyLimit(1 << 16)).await?;
    ///     let _name = req.param("name");
    ///     let small = numbers.len() < 100;
    ///     Ok::<_, BodyError>(if small { FinalStatus::NO_CONTENT } else { FinalStatus::CONFLICT })
    /// });
    /// let put = |kind| {
    ///     let request = Request::build(Method::PUT, "/sums/a").header("host", "localhost");
    ///     app.call_blocking(request.header("content-type", kind).body("[1, 2]").unwrap())
    /// };
    /// assert_eq!(put("application/json").response().status(), 204);
    /// assert_eq!(put("text/plain").response().status(), 415);
    /// ```
    #[cfg(feature = "json")]
    pub async fn json<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.declared(crate::Format::Json)?;
        Ok(crate::ContentError::read_json(&body.collect(cap).await?)?)
    }
    /// [`json`](Self::json) for a synchronous handler.
    #[cfg(feature = "json")]
    pub fn json_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.declared(crate::Format::Json)?.blocking();
        Ok(crate::ContentError::read_json(&body.collect(cap)?)?)
    }
    /// [`json`](Self::json) whatever the request says of its type, for senders that are known
    /// to leave it out or to call it `text/plain`. A page can have a browser send such
    /// a request to another origin without a preflight.
    #[cfg(feature = "json")]
    pub async fn json_any_type<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.of_any_type()?;
        Ok(crate::ContentError::read_json(&body.collect(cap).await?)?)
    }
    /// [`json_any_type`](Self::json_any_type) for a synchronous handler.
    #[cfg(feature = "json")]
    pub fn json_any_type_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.of_any_type()?.blocking();
        Ok(crate::ContentError::read_json(&body.collect(cap)?)?)
    }
    /// Read the body as a form in the encoding of a query, up to the limit of the route
    /// and this cap.
    ///
    /// The request has to declare it as `application/x-www-form-urlencoded`, with any
    /// parameters. Otherwise this is a
    /// [`BodyError::UnsupportedType`](crate::BodyError::UnsupportedType), a 415, and the
    /// body stays as it was. The type says nothing of where the form comes from: it is one
    /// of those that a page can have a browser send to another origin without a preflight.
    /// For senders that get the type wrong there is [`form_any_type`](Self::form_any_type).
    /// Content in a coding, such as gzip, is a
    /// [`BodyError::UnsupportedCoding`](crate::BodyError::UnsupportedCoding), and the body
    /// stays as it was as well, also if it is empty.
    ///
    /// A form that is none for a `T` is a
    /// [`BodyError::Content`](crate::BodyError::Content). This takes the body, also if it
    /// fails or is cancelled, and [`body`](Self::body) then says that it is
    /// [`Unavailable`](crate::BodyError::Unavailable). The rest of the request stays.
    #[cfg(feature = "form")]
    pub async fn form<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.declared(crate::Format::Form)?;
        Ok(crate::ContentError::read_form(&body.collect(cap).await?)?)
    }
    /// [`form`](Self::form) for a synchronous handler.
    #[cfg(feature = "form")]
    pub fn form_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.declared(crate::Format::Form)?.blocking();
        Ok(crate::ContentError::read_form(&body.collect(cap)?)?)
    }
    /// [`form`](Self::form) whatever the request says of its type.
    #[cfg(feature = "form")]
    pub async fn form_any_type<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.of_any_type()?;
        Ok(crate::ContentError::read_form(&body.collect(cap).await?)?)
    }
    /// [`form_any_type`](Self::form_any_type) for a synchronous handler.
    #[cfg(feature = "form")]
    pub fn form_any_type_blocking<T: serde::de::DeserializeOwned>(
        &mut self,
        cap: crate::BodyLimit,
    ) -> Result<T, crate::BodyError> {
        let body = self.of_any_type()?.blocking();
        Ok(crate::ContentError::read_form(&body.collect(cap)?)?)
    }
    /// The body, if the head says that it has this format.
    #[cfg(any(feature = "json", feature = "form"))]
    fn declared(&mut self, format: crate::Format) -> Result<Body, crate::BodyError> {
        media::declared(&self.head.view(), format)?;
        Ok(self.body.take())
    }
    /// The body, if it is in no coding. A [`Body`] cannot say that of itself, so whatever
    /// takes one for content is a method here.
    #[cfg(any(feature = "json", feature = "form"))]
    fn of_any_type(&mut self) -> Result<Body, crate::BodyError> {
        media::uncoded(&self.head.view())?;
        Ok(self.body.take())
    }
}

/// Also without a server, on whose clock nobody waits otherwise.
#[cfg(test)]
#[test]
fn a_wait_for_the_stop_ends_by_the_clock_of_the_request() {
    const HOUR: std::time::Duration = std::time::Duration::from_secs(3600);
    straumr_test_support::watched(straumr_test_support::patience(), || {
        let clock = straumr_test_support::HandClock::new();
        let source = crate::StopSource::new();
        let mut info = ContextInfo {
            stop: source.token(),
            ..ContextInfo::default()
        };
        info.clocks.monotonic = Some(clock.handle());
        clock.run_out(HOUR, || true);
        assert!(!info.wait_stop(HOUR));
        source.stop();
        assert!(info.wait_stop(HOUR));
    });
}
