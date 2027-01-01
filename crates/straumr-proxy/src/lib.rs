#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]

// The modules are layers, the lowest first. Each uses those of its own layer and those before it, by
// the module that owns the item, and never by what the root of the crate shows of it:
//
// 1. `locks`, `secret`, `util`, `socks`, `model`, `telemetry`, `network_change`, `windows_text` and
//    `tuning`: words and values.
// 2. `host`, `matching`, `credentials`, `proxy`, `target`, `bypass`, `routing` and `pac_source`:
//    endpoints, and what settings can say of them.
// 3. `auth`, `handshake` and `drive`: the protocols with a proxy, without a network.
// 4. `environment`, `work` and `helpers`: blocking work, and the programs of a desktop.
// 5. `system`: the settings of each platform.
// 6. `pac`: scripts, and the engine of each platform for them.
// 7. `resolver`: the routes of a target.
// 8. `network`, `unclaimed`, `logins` and `down`: what a connection is made of, and what is
//    remembered of logins and of proxies.
// 9. `connector`: the routes of a target to one open connection.
// 10. `http`: that for the HTTP client and the WebSocket dialer.
//
// All of this is one crate. One for the first three layers alone would have to show what nobody but
// the others here may see, such as the bytes of `credentials` and of `secret`.
//
// `error` stands with the first two. What failed is told in their words, so it names them, and they
// name it.

mod auth;
mod bypass;
mod connector;
mod credentials;
mod down;
mod drive;
mod environment;
mod error;
mod handshake;
mod helpers;
mod host;
#[cfg(feature = "http-connector")]
mod http;
mod locks;
mod logins;
mod matching;
mod network;
mod network_change;
mod pac;
mod pac_source;
mod proxy;
mod routing;
pub use routing::{
    ConfigField, EndpointIndex, ManualProxies, Origin, ProxyList, ProxySlot, ProxyVariable,
    RouteSlot, SettingCause, SettingField, SlotFailure, SystemProblem, VariableProblem,
};
mod resolver;
mod secret;
/// The connections, for the [`TlsPolicy`](straumr_dial::TlsPolicy) and the errors that this crate takes and returns, the
/// [`Driver`](straumr_dial::Driver) of a [`Dial`] and the connector contract of `HttpConnector`.
pub use straumr_dial;
mod socks;
mod system;
mod target;
#[cfg(test)]
mod testing;
mod tuning;
mod unclaimed;
mod util;
#[cfg(any(windows, test))]
mod windows_text;
mod work;

pub use crate::auth::LoginVerdict;
pub use crate::auth::{
    Disclosure, Exchange, InvalidLoginHost, LoginError, LoginOutput, LoginPolicy, LoginProvider,
    LoginScheme, Ntlm, Proof,
};
#[cfg(windows)]
pub use crate::auth::{Sspi, SspiFailure, SspiOperation};
pub use crate::bypass::{Bypass, BypassProblem, Dialect, SkippedBypass};
pub use crate::connector::{BlockingTunnel, ConnectorSettings, ProxyConnector, Tunnel};
pub use crate::credentials::{Credentials, LoginIdentity};
pub use crate::drive::{Progress, Suspended, drive};
pub use crate::environment::proxy_variables;
pub use crate::error::{
    ConnectError, ConnectFailure, ConnectStep, DesktopIssue, DesktopRoot, DialFailure, DialStep,
    DialTarget, FailedRoute, FileFailure, HandshakeError, HandshakeInput, HandshakeResult,
    HostFile, HttpViolation, Incompatibility, InvalidInput, Invariant, LookupError, LookupResult,
    Misuse, NativeErrorDomain, NativePacFailure, NativeSettingsFailure, NtlmViolation,
    PacDiscovery, PacFailureCause, PacFetchFailure, PacUnreachable, ProxyViolation, RouteError,
    RouteStep, RouteTaken, ScriptFailure, ScriptPosition, SettingsHelper, SettingsProgramFailure,
    SocksViolation, TimeLimit, UnsupportedFeature, WorkerFailure, WpadCandidate, WpadFailure,
};
pub use crate::handshake::{Handshake, HandshakeBudget, Limits, Observation, Reply, Step};
#[cfg(feature = "http-connector")]
pub use crate::http::HttpConnector;
pub use crate::network::{
    Dial, Dialling, Found, Looking, Lookup, LookupPurpose, Network, NetworkStream, StreamKind,
    SystemNetwork,
};
#[cfg(feature = "pac")]
pub use crate::pac::PacScript;
pub use crate::pac::{PacAnswer, PacRejection, decode_pac_result, parse_pac_result};
pub use crate::pac_source::{PacSource, ScriptLocation, ScriptText};
pub use crate::proxy::{Proxy, ProxyAddress, Route, Scheme};
pub use crate::resolver::{
    ConfigError, ConfigIssue, ConfigOption, DiscoveryTimes, PacFailure, ProxyConfig, Resolver,
    ResolverBuilder, SettingsSnapshot, SettingsSource,
};
pub use crate::secret::{LoginToken, SecretText};
pub use crate::system::{Discovery, SystemRules, SystemSettings};
pub use crate::target::{OtherScheme, Target, TargetScheme};
/// What an [`HandshakeError::Socks`] says, by the version of the protocol.
pub use socks::{Socks4Reply, Socks5Reply, SocksReply};
/// For `entropy::EntropySource`, which [`ProxyConnector::with_entropy`] takes.
pub use straumr_base::entropy;
/// What a time limit or a clock given to this crate is made of.
pub use straumr_base::time::{
    Clock, Cutoff, Reading, Remaining, Sleep, TimeBase, TimeSource, Timeout, WallClock,
};
pub use straumr_base::{OperatorError, WithCauses};
pub use straumr_crypto;
/// The clock of the system, for whatever takes a [`Clock`] or a [`WallClock`].
pub use straumr_host::SystemClock;
/// What a [`BlockingTunnel`] is made of, and for a socket of your own under [`drive`].
pub use straumr_host::socket::TimedSocket;
pub use straumr_tls;
pub use url::Url;

#[cfg(feature = "pac")]
pub use crate::tuning::{PacInputs, PacNameFailure, PacScriptTuning, PacTuning};

pub mod telemetry;

pub mod model;
