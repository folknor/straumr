//! A pure-Rust networking stack: TLS and HTTP with sans-IO cores.
#![forbid(unsafe_code)]

#[cfg(feature = "http")]
pub use straumr_http as http;
#[cfg(feature = "http-core")]
pub use straumr_http_core as http_core;
#[cfg(feature = "proxy")]
pub use straumr_proxy as proxy;
#[cfg(feature = "server")]
pub use straumr_server as server;
#[cfg(feature = "sftp")]
pub use straumr_sftp as sftp;
#[cfg(feature = "tls")]
pub use straumr_tls as tls;
#[cfg(feature = "ws")]
pub use straumr_ws as ws;

/// Structured diagnostics shared by all straumr components.
pub use straumr_diagnostics as diagnostics;
