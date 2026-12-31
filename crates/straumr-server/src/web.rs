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
//!         match request.reader().read(&mut buf).await {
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
use crate::events::Whose;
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
mod producer;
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
pub use concurrency::{Concurrency, ManualQueueClock, NoPlace, Place};
pub use filter::BodyFilter;
pub use params::{Params, RawPath};
pub use refusal::Refusal;
pub use reply::{MetadataOnly, Reply, SettledErrorTooLarge, Trailers};
use reply::{Producer, Reader, SyncReader, Upgrade};
pub use routes::{CollectionLimits, Route, Routes};
pub mod blocking;
pub(crate) mod drive;
#[cfg(feature = "h2")]
mod h2;
#[cfg(feature = "h2")]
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
pub use compress::{
    Compression, EncoderOperation, EncoderPool, ZstdLevel, ZstdStalled, worth_compressing,
};
pub mod conditional;
pub mod field;
#[cfg(feature = "files")]
pub mod files;
pub mod headers;
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "files"
))]
mod media;
#[cfg(feature = "multipart")]
pub mod multipart;
#[cfg(feature = "tokio")]
pub mod runtime;
pub mod sse;

#[cfg(any(feature = "json", feature = "form"))]
mod decode;
mod request;
#[cfg(feature = "form")]
use decode::query;
use request::uncoded_token;
pub use request::{ContextInfo, Request};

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
