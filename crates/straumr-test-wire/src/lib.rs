//! Wire replay and independent HTTP formats for tests, fuzzers and benchmark peers.
#![forbid(unsafe_code)]

#[cfg(feature = "codings")]
pub mod codings;
pub mod hpack;
pub mod http1;
pub mod http2;
pub mod http_date;
pub mod multipart;
pub mod replay;
