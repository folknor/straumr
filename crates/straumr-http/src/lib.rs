#![cfg_attr(feature = "high-level-client", doc = include_str!("../README.md"))]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod h1;
pub mod h2;

pub mod socket;
pub mod tls;
pub use socket::Driver;
pub use straumr_tls;
pub use tls::{TlsPolicy, TlsStream};

#[cfg(feature = "high-level-client")]
mod body;
#[cfg(feature = "high-level-client")]
mod client;
#[cfg(feature = "high-level-client")]
mod decode;
#[cfg(feature = "high-level-client")]
mod limits;
#[cfg(feature = "high-level-client")]
pub mod resume;
#[cfg(feature = "high-level-client")]
mod session;
#[cfg(feature = "high-level-client")]
mod transport;
#[cfg(feature = "high-level-client")]
pub use body::{Body, Multipart};
#[cfg(feature = "high-level-client")]
pub use bytes::Bytes;
#[cfg(feature = "high-level-client")]
pub use client::{BlockingClient, BlockingResponse, Client, Config, Redirect, Response};
#[cfg(feature = "high-level-client")]
pub use http::{self, HeaderMap, Method, StatusCode};
#[cfg(all(feature = "high-level-client", unix))]
pub use transport::Unix;
#[cfg(feature = "high-level-client")]
pub use transport::{
    Connect, Connector, Direct, Duplex, ForwardProxy, Protocol, Target, Tcp, Transport,
};
#[cfg(feature = "high-level-client")]
pub use url::Url;
#[cfg(feature = "high-level-client")]
mod request;
#[cfg(feature = "high-level-client")]
pub use request::*;
#[cfg(feature = "high-level-client")]
use {
    http::header::*,
    serde::Serialize,
    std::{
        io,
        time::{Duration, Instant},
    },
};

mod clock;
pub use clock::{Clock, SystemClock};
