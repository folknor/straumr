//! Streaming application layer. Route handlers own their request. Read to EOF
//! before committing uploads. Returning early abandons any remaining input.
//! Unknown-length replies use chunked framing for HTTP/1.1. For HTTP/1.0
//! the connection closes to mark the end of the body.
//!
//! With the `h2` feature the servers speak HTTP/2 with the clients that ask for it, on TLS 1.3 or by
//! `Http2::prior_knowledge`, and the application is the same. gRPC needs that, and
//! the trailers of [`Reply::trailers`].
//!
//! Set the route limit in bytes. For an upload, stream to temporary storage
//! and publish only after the reader returns EOF. The same application runs
//! on [`blocking::Server`], which needs no async runtime, on a Tokio listener
//! with the `tokio` feature, or over a stream of your own with
//! [`serve_connection`]. Write handlers as async closures with
//! [`Handler::future`], or as plain ones with [`Handler::blocking`]. Both kinds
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
//! app.routes.add(straumr_server::Method::POST, "/count", BodyLimit(1 << 34), straumr_server::web::Handler::future(|mut request| async move {
//!     let mut buf = [0u8; 8192];
//!     let mut size = 0u64;
//!     loop {
//!         match request.reader().read(&mut buf).await {
//!             Ok(0) => return Ok(Response::text(straumr_server::FinalStatus::OK, &size.to_string())),
//!             Ok(n) => size += n as u64,
//!             // It becomes the reply that says what was wrong.
//!             Err(error) => return Err(error),
//!         }
//!     }
//! }));
//! let input = b"POST /count HTTP/1.1\r\nHost: test\r\nContent-Length: 3\r\n\r\nabc";
//! let bytes = block_on(app.exchange(input, Config::default())).unwrap();
//! assert!(bytes.ends_with(b"\r\n\r\n3"));
//! ```
// What a peer sends and the order in which calls come must not end in a panic. A state that
// has to be there is part of a type, or its absence is an error: docs/lints.md.
#![deny(
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
use crate::events::Whose;

mod app;
mod build;
mod cors;
#[cfg(feature = "extract")]
pub mod extract;
pub mod forwarded;
mod params;
mod reply;
mod routes;
mod service;
mod sync;
pub use crate::issues::{HandlerError, ProducerPanicked};
#[cfg(feature = "h2")]
pub use crate::streaming::Http2;
pub use crate::streaming::{
    BlockingBody, Body, BodyFilter, BodyWatch, Concurrency, Config, ContextInfo, Handoff,
    ManualQueueClock, MetadataOnly, NoPlace, NoValue, NoWorker, OnDisconnect, OpeningError, Peer,
    Place, Refusal, Reply, ReplyDecision, ReplyOutcome, Resources, SettledErrorTooLarge, Threads,
    Trailers, Upgraded, Values, Workers, field, sse,
};
use crate::streaming::{Task, body};
pub use app::{App, Next, RewriteError};
pub use build::RequestBuilder;
pub use params::{Params, RawPath};
mod collection;
pub use collection::CollectionLimits;
pub use routes::{Handler, Route, Routes};
pub use sync::SyncNext;
pub mod blocking;
#[cfg(any(feature = "compression", feature = "files"))]
pub mod coding;
#[cfg(feature = "compression")]
mod compress;
#[cfg(feature = "tokio")]
pub mod runtime;
#[cfg(feature = "compression")]
pub use compress::{
    Compression, EncoderOperation, EncoderPool, ZstdLevel, ZstdStalled, worth_compressing,
};
pub mod conditional;

#[cfg(feature = "files")]
pub mod files;
pub mod headers;
#[cfg(any(
    feature = "compression",
    feature = "files",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
mod media;
#[cfg(any(
    feature = "compression",
    feature = "files",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
pub use media::MediaType;
#[cfg(feature = "multipart")]
pub mod multipart;

#[cfg(any(feature = "json", feature = "form"))]
mod decode;
mod request;
#[cfg(feature = "form")]
use decode::query;

pub use request::Request;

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
        let _mover = clock.run_out(straumr_test_support::Wait::One(HOUR), || true);
        assert!(!info.wait_stop(HOUR));
        source.stop();
        assert!(info.wait_stop(HOUR));
    });
}

/// Drive one blocking stream of your own, such as a TLS adapter. For listeners
/// use [`blocking::Server`]. Synchronous handlers run on another thread here, one of
/// [`Resources::threads`]. An async one that still waits when `connection_timeout` is
/// over is dropped. An early answer during
/// a blocking read can wait until the read budget expires. Keep an external
/// socket handle if the entire exchange must be interruptible.
///
/// If the application has answered with [`Reply::upgrade`], the connection comes back once
/// that is sent, with the state that the reply had.
///
/// An app with `App::request_timeout` fails at setup with an [`crate::InvalidSetting`]
/// before the first read. So does a stream whose [`tls`](crate::blocking::Stream) says that its handshake
/// settled on HTTP/2, with an [`OpeningError`].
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
/// [`crate::Phase::Response`].
pub fn serve_connection<S: crate::blocking::Stream>(
    stream: S,
    app: &App,
    cfg: Config,
    info: ContextInfo,
    resources: Resources,
) -> Result<Option<Handoff<S>>, crate::ConnectionError> {
    crate::streaming::caller::serve_connection(stream, app, cfg, info, resources)
}

#[cfg(test)]
fn test_head(method: &crate::Method, fields: &str) -> crate::OwnedRequestHead {
    let fields = fields.lines().map(|line| {
        let (name, value) = line.split_once(':').unwrap();
        (name, value.trim_ascii().as_bytes())
    });
    crate::OwnedRequestHead::build(
        method,
        "/",
        std::iter::once(("Host", b"a".as_slice())).chain(fields),
        &Default::default(),
    )
    .unwrap()
}
