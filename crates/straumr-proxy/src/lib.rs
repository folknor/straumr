#![doc = include_str!("../README.md")]
#![deny(unsafe_code, clippy::disallowed_methods)]

mod auth;
mod bypass;
mod connector;
mod digest;
mod error;
mod handshake;
mod host;
#[cfg(feature = "http-connector")]
mod http;
mod logins;
mod md;
mod ntlm;
mod pac;
mod proxy;
mod resolver;
pub(crate) use straumr_http::socket;
#[cfg(windows)]
mod sspi;
mod system;
mod tuning;
mod util;
pub(crate) use straumr_http::tls;

pub use crate::auth::{Exchange, LoginPolicy, LoginProvider, LoginScheme};
pub use crate::bypass::{Bypass, Dialect};
pub use crate::connector::{BlockingTunnel, ProxyConnector, Tunnel};
pub use crate::error::{
    Error, HttpViolation, InvalidInput, Invariant, Misuse, NativePacFailure, NtlmViolation,
    PacDiscovery, PacFailureCause, PacFetchFailure, ProxyVariable, ProxyViolation, Result,
    ScriptFailure, SettingsProgramFailure, SocksViolation, UnsupportedFeature,
};
pub use crate::handshake::{Handshake, Limits, Progress, Step, drive};
#[cfg(feature = "http-connector")]
pub use crate::http::HttpConnector;
pub use crate::ntlm::Ntlm;
#[cfg(feature = "pac")]
pub use crate::pac::PacScript;
pub use crate::pac::parse_pac_result;
pub use crate::proxy::{
    Credentials, ManualProxies, Proxy, ProxySlot, Route, Scheme, Target, TargetScheme,
};
pub use crate::resolver::{PacFailure, ProxyConfig, Resolver, ResolverBuilder};
#[cfg(windows)]
pub use crate::sspi::Sspi;
pub use crate::system::{Origin, PacSource, SystemSettings};
pub use crate::tls::{TlsPolicy, TlsStream};
pub use straumr_tls;
pub use url::Url;

#[cfg(feature = "pac")]
pub use crate::tuning::PacTuning;
