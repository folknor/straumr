#![cfg_attr(
    all(
        feature = "high-level-client",
        any(feature = "blocking", feature = "tokio")
    ),
    doc = include_str!("../README.md")
)]
#![forbid(unsafe_code)]
pub use straumr_base::WithCauses;
/// For `entropy::EntropySource`, which the functions that take a source of randomness take.
pub use straumr_base::entropy;
/// The roots and names that a [`TlsPolicy`] takes, and why roots cannot be used.
pub use straumr_pki;
pub use straumr_tls;

#[cfg(all(
    feature = "connector",
    not(any(feature = "blocking", feature = "tokio"))
))]
compile_error!("connector requires the blocking or tokio feature");

// For re-exports only. A module stands on its own below with its whole `cfg`,
// because rustfmt does not find the file of one that a macro declares, and
// `cargo fmt` would skip it without a word.
macro_rules! driver_items {
    ($($item:item)*) => {
        $(
            #[cfg(any(feature = "blocking", feature = "tokio"))]
            $item
        )*
    };
}

#[cfg(any(feature = "blocking", feature = "tokio"))]
mod clock;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod locks;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod offload;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod shown;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod socket;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod tls;

#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod body;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod builder;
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
#[cfg(all(feature = "connector", any(feature = "blocking", feature = "tokio")))]
mod error;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod goaway;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod limits;
#[cfg(all(feature = "connector", any(feature = "blocking", feature = "tokio")))]
mod reason;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod request;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
pub mod resume;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod scheduler;
#[cfg(all(
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod session;
#[cfg(all(
    test,
    feature = "high-level-client",
    any(feature = "blocking", feature = "tokio")
))]
mod testing;
#[cfg(all(feature = "connector", any(feature = "blocking", feature = "tokio")))]
mod transport;

driver_items! {
    pub use straumr_base::ids::{ClientConnection,ClientPurpose};
    pub use socket::{DialContext, DialOptions, Driver, Resolve, Resolver};
    pub use shown::SafeDebug;
    #[doc(hidden)]
    pub use shown::known;
    pub use tls::{TlsPeer, TlsPolicy, TlsSetupError, TlsSession, TlsStream};
    #[cfg(feature = "blocking")]
    pub use straumr_host::SystemClock;
    pub use straumr_base::time::{Timeout, Reading, Remaining, TimeBase, TimeSource, Clock, Cutoff, Deadline, NonZeroDuration, Sleep};
}

#[cfg(feature = "high-level-client")]
driver_items! {
    pub use body::{Body, Multipart};
    #[cfg(feature = "blocking")]
    pub use body::ReaderService;
    pub use builder::RequestBuilder;
    pub use decode::{BodyCoding,Undecoded};
    pub use straumr_http_core::ContentCoding;
    pub use bytes::Bytes;
    #[cfg(feature = "blocking")]
    pub use client::{BlockingClient, BlockingResponse};
    pub use client::{
        AddressPins, AdmissionFailure, Client, Config, IdlePool, ProtocolPolicy, Redirect, RedirectRefusal, Replay,
        ReservedHeader, Response, SchemePolicy,
    };
    pub use reason::{
        BodyMismatch, TextError, DecodeError, InvalidJson, InvalidSetting, JsonFault, ResumeError,
    };
    #[cfg(feature = "h2")]
    pub use limits::{ConnectionWindow, H2ResponseHeaderListSize, StreamCount, StreamWindow};
    pub use limits::{
        BufferedBytes, ClientLimits, ClientSetting, ConnectionCount,
        ConnectionsPerHost, DecodedBytes, ResponseFields, ResponseHeadBytes,
        InterimCount, OriginCount, PendingDialCount, ReadAheadBytes,
        RequestFieldBytes, RequestFields, UrlBytes, WireBytes,
    };
    pub use error::{RequestBodyFailure, WireFailure};
    pub use request::*;
    use serde::Serialize;
    use std::time::{Duration};
}

#[cfg(feature = "connector")]
driver_items! {
    use http::header::*;
    use std::io;
    pub use http::{self, HeaderMap, Method, StatusCode};
    #[cfg(unix)]
    pub use transport::Unix;
    pub use transport::{
        Connect, Connector, Direct, Duplex, ForwardExchange, ForwardProxy, ForwardRequest,
        Hop, InvalidOrigin, Negotiation, OriginHost, OriginPlan, OriginSession, PreparedForward,
        Protocol, RouteId, RouteOrigin, RoutePath, RouteRequirement, Routed, Router, Routing,
        Security, Target, Tcp, TlsOffer, Transport, TransportFailure, TransportParts,
        TransportRoute, TunnelParts, WeakRouteId,
    };
    pub use url::Url;
    pub use error::{
        ConnectError, ConnectLimit, ConnectReason, ConnectResult, ConnectStage, ConnectionLoss,
        ConnectorStage, DialFailure, DialKind, Dispatch, Error, ErrorKind, LimitKind, LocalKind,
        Party, PoolLimit, Reason, Result, TlsFailure,
    };
    pub use reason::{AdmissionRule, BuildError, ContextError, UnixPathError};
}

pub mod telemetry;

pub mod model;
