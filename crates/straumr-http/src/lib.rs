#![cfg_attr(
    all(
        feature = "high-level-client",
        any(feature = "blocking", feature = "tokio")
    ),
    doc = include_str!("../README.md")
)]
#![forbid(unsafe_code)]
pub use straumr_tls;

#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod socket;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod tls;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use socket::Driver;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod offload;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod shown;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod socks;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use shown::SafeDebug;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use socks::{Socks4Reply, Socks5Reply, SocksReply};
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use tls::{TlsPeer, TlsPolicy, TlsSession, TlsStream};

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
    Client, Config, IdlePool, Redirect, RedirectRefusal, ReservedHeader, Response, SchemePolicy,
};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use http::{self, HeaderMap, Method, StatusCode};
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
    Connect, ConnectUntil, Connector, Direct, Duplex, ForwardExchange, ForwardProxy, OriginHost,
    OriginSession, PreparedForward, Protocol, Resolve, Resolver, RouteRequirement, Target, Tcp,
    Transport, TransportRoute,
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
pub use error::{
    ConnectStage, Dispatch, Error, ErrorKind, LimitKind, LocalKind, PoolLimit, Result,
};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod reason;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use reason::{
    BodyMismatch, DecodeError, InvalidJson, InvalidRequest, InvalidSetting, JsonFault, ResumeError,
};
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod request;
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
#[cfg(feature = "blocking")]
pub use clock::SystemClock;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub use straumr_time::{Clock, Cutoff, Deadline, NonZeroDuration, Sleep};

#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub use limits::{BufferedBytes, ClientLimits, DecodedBytes, WireBytes};
