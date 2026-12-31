#![cfg_attr(
    any(feature = "blocking", feature = "tokio"),
    doc = include_str!("../README.md")
)]
#![forbid(unsafe_code)]
pub use straumr_base::WithCauses;
/// For `entropy::EntropySource`, which a `TlsPolicy` takes.
pub use straumr_base::entropy;
/// The schemes, authorities and status codes that stand in the contract of a connector.
pub use straumr_http_core;
/// What a connection speaks. A connector gives streams for either version, whoever asks and has to
/// speak it: nothing here does.
pub use straumr_http_core::HttpProtocol as Protocol;
/// The roots and names that a `TlsPolicy` takes, and why roots cannot be used.
pub use straumr_pki;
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
mod clock;
#[cfg(feature = "tokio")]
#[doc(hidden)]
pub use clock::runtime_clock;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod locks;
#[cfg(any(feature = "blocking", feature = "tokio"))]
#[doc(hidden)]
pub mod offload;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod shown;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod socket;
#[cfg(any(feature = "blocking", feature = "tokio"))]
pub mod tls;

#[cfg(any(feature = "blocking", feature = "tokio"))]
mod error;
#[cfg(any(feature = "blocking", feature = "tokio"))]
mod reason;
#[cfg(any(feature = "blocking", feature = "tokio"))]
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
driver_items! {
    use http::header::*;
    use std::io;
    pub use http::{self, HeaderMap, Method, StatusCode};
    #[cfg(unix)]
    pub use transport::Unix;
    pub use transport::{
        BeforeWrite, Connect, Connector, Direct, Duplex, ForwardExchange, ForwardProxy, ForwardRequest,
        Hop, InvalidOrigin, Negotiation, OriginHost, OriginPlan, OriginSession, PreparedForward,
        RouteId, RouteOrigin, RoutePath, RouteRequirement, Routed, Router, Routing,
        Security, Target, Tcp, TlsOffer, Transport, TransportFailure, TransportParts,
        TransportRoute, TunnelParts, UnsentHead, WeakRouteId,
    };
    pub use url::Url;
    #[doc(hidden)]
    pub use transport::held_to;
    pub use error::*;
    pub use reason::UnixPathError;
}

pub mod telemetry;

pub mod model;
