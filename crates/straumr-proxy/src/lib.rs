#![doc = include_str!("../README.md")]
#![deny(unsafe_code, clippy::disallowed_methods)]

mod auth;
mod bypass;
mod connector;
mod down;
mod drive;
mod error;
mod forward;
mod handshake;
mod host;
#[cfg(feature = "http-connector")]
mod http;
mod logins;
mod pac;
mod proxy;
mod resolver;
pub(crate) use straumr_http::socket;
mod system;
mod target;
#[cfg(test)]
mod testing;
mod tuning;
mod util;
mod work;
pub(crate) use straumr_http::tls;

#[cfg(windows)]
pub use crate::auth::Sspi;
pub use crate::auth::{
    Credentials, Exchange, LoginError, LoginPolicy, LoginProvider, LoginScheme, Ntlm,
};
pub use crate::bypass::{Bypass, Dialect};
pub use crate::connector::{BlockingTunnel, ProxyConnector, Tunnel};
pub use crate::drive::{Progress, drive};
pub use crate::error::{
    DialTarget, Error, HttpViolation, InvalidInput, Invariant, Misuse, NativeErrorDomain,
    NativePacFailure, NtlmViolation, PacDiscovery, PacFailureCause, PacFetchFailure, ProxyTlsFault,
    ProxyViolation, Result, ScriptFailure, SettingsHelper, SettingsProgramFailure, SocksViolation,
    UnsupportedFeature, WpadFailure,
};
pub use crate::handshake::{Handshake, Limits, Step};
#[cfg(feature = "http-connector")]
pub use crate::http::HttpConnector;
#[cfg(feature = "pac")]
pub use crate::pac::PacScript;
pub use crate::pac::parse_pac_result;
pub use crate::proxy::{ManualProxies, Proxy, ProxySlot, Route, Scheme};
pub use crate::resolver::{PacFailure, ProxyConfig, ProxyVariable, Resolver, ResolverBuilder};
pub use crate::system::{Origin, PacSource, SystemSettings};
pub use crate::target::{Target, TargetScheme};
pub use crate::tls::{TlsPeer, TlsPolicy, TlsStream};
/// Whose failure an [`Error::Dial`] is.
pub use straumr_http::socket::DialError;
/// What a time limit or a clock given to this crate is made of.
pub use straumr_http::{Clock, Cutoff, Sleep, SystemClock};
pub use straumr_tls;
pub use url::Url;

#[cfg(feature = "pac")]
pub use crate::tuning::PacTuning;
