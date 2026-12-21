#![cfg_attr(feature = "high-level-client", doc = include_str!("../README.md"))]
#![forbid(unsafe_code)]
extern crate alloc;
pub use straumr_tls;
pub mod h1;
pub mod h2;

#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod socket;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod tls;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use socket::Driver;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod offload;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use tls::{TlsPolicy, TlsStream};

#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod body;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod client;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod decode;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod limits;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub mod resume;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod route;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod session;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod transport;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use body::{Body, Multipart};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use bytes::Bytes;
#[cfg(all(feature = "high-level-client", feature = "blocking"))]
pub use client::{BlockingClient, BlockingResponse};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use client::{
    Client, Config, IdlePool, NonZeroDuration, Redirect, RedirectRefusal, ReservedHeader, Response,
    SchemePolicy,
};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use http::{self, HeaderMap, Method, StatusCode};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use route::{ConnectRoute, ConnectStage, RouteError};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio"),
    unix
))]
pub use transport::Unix;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use transport::{
    Connect, Connector, Direct, Duplex, ForwardProxy, Protocol, Resolve, Resolver, Target, Tcp,
    Transport,
};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use url::Url;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod error;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use error::{Error, ErrorKind, Result, SocksReply};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod request;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
use clock::after;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use request::*;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
use {
    http::header::*,
    serde::Serialize,
    std::{
        io,
        time::{Duration, Instant},
    },
};

#[cfg(any(feature = "blocking", feature = "tokio"))]
mod clock;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use clock::{Clock, Sleep, SystemClock};

#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use limits::ClientLimits;
