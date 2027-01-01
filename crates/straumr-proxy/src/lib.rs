#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

#[cfg(any(unix, windows, feature = "pac"))]
mod answer;
mod auth;
mod bypass;
mod connector;
mod down;
mod drive;
mod error;
mod forward;
mod glob;
mod handshake;
mod host;
#[cfg(feature = "http-connector")]
mod http;
mod input;
mod locks;
mod logins;
mod network_change;
mod pac;
mod proxy;
mod routing;
pub use routing::{
    ConfigField, EndpointIndex, ManualProxies, ProxyList, ProxySlot, RouteSlot, SettingCause,
    SettingField, SlotFailure, SystemProblem, VariableProblem,
};
mod resolver;
mod route;
mod secret;
/// The connections, for the [`TlsPolicy`] and the errors that this crate takes and returns, the
/// [`Driver`](straumr_dial::Driver) of a [`Dial`] and the connector contract of `HttpConnector`.
pub use straumr_dial;
use straumr_dial::{TlsPolicy, socket, socket::DialError, tls};
mod socks;
mod system;
mod target;
#[cfg(test)]
mod testing;
mod tuning;
mod unclaimed;
mod util;
mod work;

pub use crate::auth::LoginVerdict;
pub use crate::auth::{
    Credentials, Exchange, LoginError, LoginIdentity, LoginOutput, LoginPolicy, LoginProvider,
    LoginScheme, Ntlm, Proof,
};
#[cfg(windows)]
pub use crate::auth::{Sspi, SspiFailure, SspiOperation};
pub use crate::bypass::{Bypass, BypassProblem, Dialect, SkippedBypass};
pub use crate::connector::network::{
    Dial, Dialling, Found, Looking, Lookup, LookupPurpose, Network, NetworkStream, StreamKind,
    SystemNetwork,
};
pub use crate::connector::{BlockingTunnel, ConnectorSettings, ProxyConnector, Tunnel};
pub use crate::drive::{Progress, Suspended, drive};
pub use crate::error::{
    ConnectStep, DialFailure, DialStep, DialTarget, FileFailure, HandshakeError, HandshakeInput,
    HandshakeResult, HostFile, HttpViolation, Incompatibility, InvalidInput, Invariant,
    LookupError, LookupResult, Misuse, NativeErrorDomain, NativePacFailure, NativeSettingsFailure,
    NtlmViolation, PacDiscovery, PacFailureCause, PacFetchFailure, PacUnreachable, ProxyTlsFault,
    ProxyViolation, RouteError, RouteStep, ScriptFailure, ScriptPosition, SettingsHelper,
    SettingsProgramFailure, SocksViolation, TimeLimit, UnsupportedFeature, WorkerFailure,
    WpadCandidate, WpadFailure,
};
pub use crate::handshake::{Handshake, HandshakeBudget, Limits, Observation, Reply, Step};
#[cfg(feature = "http-connector")]
pub use crate::http::HttpConnector;
pub use crate::pac::{
    PacAnswer, PacRejection, PacSource, ScriptLocation, ScriptText, decode_pac_result,
    parse_pac_result,
};
#[cfg(feature = "pac")]
pub use crate::pac::{PacInputs, PacNameFailure, PacScript};
pub use crate::proxy::{Proxy, ProxyAddress, Route, Scheme};
pub use crate::resolver::{
    ConfigError, ConfigIssue, ConfigOption, DiscoveryTimes, PacFailure, ProxyConfig, ProxyVariable,
    Resolver, ResolverBuilder, SettingsSource,
};
pub use crate::route::{ConnectError, ConnectFailure, FailedRoute, RouteTaken};
pub use crate::secret::{LoginToken, SecretText};
pub use crate::system::{
    DesktopIssue, DesktopRoot, Discovery, Origin, SystemRules, SystemSettings,
};
pub use crate::target::{OtherScheme, Target, TargetScheme};
/// What an [`HandshakeError::Socks`] says, by the version of the protocol.
pub use socks::{Socks4Reply, Socks5Reply, SocksReply};
pub use straumr_base::WithCauses;
/// For `entropy::EntropySource`, which [`ProxyConnector::with_entropy`] takes.
pub use straumr_base::entropy;
/// What a time limit or a clock given to this crate is made of.
pub use straumr_base::time::{
    Clock, Cutoff, Reading, Remaining, Sleep, TimeBase, TimeSource, Timeout, WallClock,
};
pub use straumr_crypto;
/// The clock of the system, for whatever takes a [`Clock`] or a [`WallClock`].
pub use straumr_host::SystemClock;
/// What a [`BlockingTunnel`] is made of, and for a socket of your own under [`drive`].
pub use straumr_host::socket::TimedSocket;
pub use straumr_tls;
pub use url::Url;

#[cfg(feature = "pac")]
pub use crate::tuning::{PacScriptTuning, PacTuning};

pub mod telemetry;

pub mod model;
