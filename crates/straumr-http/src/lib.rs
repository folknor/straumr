#![cfg_attr(feature="client", doc = include_str!("../README.md"))]
#![forbid(unsafe_code)]
extern crate alloc;
pub mod h1;
pub mod h2;

pub mod socket;
pub mod tls;
pub use socket::Driver;
pub use straumr_tls;
pub use tls::{TlsPolicy, TlsStream};

#[cfg(feature = "client")]
mod body;
#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
mod decode;
#[cfg(feature = "client")]
pub mod resume;
#[cfg(feature = "client")]
mod session;
#[cfg(feature = "client")]
mod transport;
#[cfg(feature = "client")]
pub use body::{Body, Multipart};
#[cfg(feature = "client")]
pub use bytes::Bytes;
#[cfg(feature = "client")]
pub use client::{BlockingClient, BlockingResponse, Client, Config, Redirect, Response};
#[cfg(feature = "client")]
pub use http::{self, HeaderMap, Method, StatusCode};
#[cfg(all(feature = "client", unix))]
pub use transport::Unix;
#[cfg(feature = "client")]
pub use transport::{
    Connect, Connector, Direct, Duplex, ForwardProxy, Protocol, Target, Tcp, Transport,
};
#[cfg(feature = "client")]
pub use url::Url;
#[cfg(feature = "client")]
mod request;
#[cfg(feature = "client")]
pub use request::*;
#[cfg(feature = "client")]
use {
    http::header::*,
    serde::Serialize,
    std::{
        io,
        time::{Duration, Instant},
    },
};
