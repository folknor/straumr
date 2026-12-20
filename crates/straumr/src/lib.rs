//! A pure-Rust networking stack: TLS and HTTP with sans-IO cores.
#![forbid(unsafe_code)]

#[cfg(feature = "server")]
pub use straumr_server as server;
#[cfg(feature = "tls")]
pub use straumr_tls as tls;
