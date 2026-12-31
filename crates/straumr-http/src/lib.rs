#![cfg_attr(
    any(feature = "blocking", feature = "tokio"),
    doc = include_str!("../README.md")
)]
#![forbid(unsafe_code)]
pub use straumr_base::WithCauses;
/// For `entropy::EntropySource`, which the functions that take a source of randomness take.
pub use straumr_base::entropy;
pub use straumr_dial;
pub use straumr_tls;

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
mod body;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod builder;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod client;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod decode;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod error;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod goaway;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod limits;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod locks;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod reason;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod request;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod resume;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod scheduler;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod session;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod shown;
#[cfg(all(test, any(feature = "blocking", feature = "tokio")))]
mod testing;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod tuning;
driver_items! {
    pub use straumr_base::ids::{ClientConnection,ClientPurpose};
    pub use straumr_dial::{
        socket, tls, DialContext, DialOptions, Driver, Resolve, Resolver,
        ConnectError, ConnectLimit, ConnectReason, ConnectResult, ConnectorStage,
        DialFailure, DialKind, Dispatch, TlsFailure, UnixPathError,
    };
    #[cfg(feature = "blocking")]
    use straumr_dial::offload;
    use straumr_dial::held_to;
    pub use shown::SafeDebug;
    #[doc(hidden)]
    pub use shown::known;
    pub use tls::{TlsPeer, TlsPolicy, TlsSetupError, TlsSession, TlsStream};
    #[cfg(feature = "blocking")]
    pub use straumr_host::SystemClock;
    pub use straumr_base::time::{Timeout, Reading, Remaining, TimeBase, TimeSource, Clock, Cutoff, Deadline, NonZeroDuration, Sleep};
}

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

driver_items! {
    use http::header::*;
    use std::io;
    pub use http::{self, HeaderMap, Method, StatusCode};
    #[cfg(unix)]
    pub use straumr_dial::Unix;
    pub use straumr_dial::{
        Connect, Connector, Direct, Duplex, ForwardExchange, ForwardProxy, ForwardRequest,
        Hop, InvalidOrigin, Negotiation, OriginHost, OriginPlan, OriginSession, PreparedForward,
        Protocol, RouteId, RouteOrigin, RoutePath, RouteRequirement, Routed, Router, Routing,
        Security, Target, Tcp, TlsOffer, Transport, TransportFailure, TransportParts,
        TransportRoute, TunnelParts, WeakRouteId,
    };
    pub use url::Url;
    pub use error::{
        ConnectStage, ConnectionLoss, Error, ErrorKind, LimitKind, LocalKind, Party, PoolLimit, Reason, Result,
    };
    pub use reason::{AdmissionRule, BuildError, ContextError};
}

pub mod telemetry;

#[cfg(all(test, feature = "blocking"))]
mod connection_tests;
pub mod model;
