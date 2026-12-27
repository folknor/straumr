use std::{fmt, io, sync::Arc};
use straumr_http::{SafeDebug, SocksReply, TlsPeer, socket::DialError};
use straumr_http_core::{InvalidLimit, PeerError, UsageError};
#[cfg(any(unix, windows, feature = "pac"))]
use straumr_time::tcp::exhausted;

/// Why a lookup or a connection failed. A message never quotes a URL, a
/// credential, a script or anything a proxy sent. A source is the error of
/// the layer below, including whatever a custom `TlsPolicy` or `LoginProvider`
/// puts in its own. `Debug` shows of such an error only its `io::ErrorKind`.
///
/// Every reason is a closed type, so callers branch on it and `Display` is a
/// function of it. The variant names whose fault it was: the origin, the
/// proxy (`ProxyTls`, `Io`, `Closed`, `Protocol`, refusals), local settings,
/// the caller (`Misuse`) or a PAC script. For a failed dial its source does.
/// Which proxy it was, and what went wrong on other routes, is in the
/// [`ConnectError`](crate::ConnectError) around it.
#[non_exhaustive]
pub enum Error {
    /// A setting, a target or a credential that cannot be used.
    Invalid(InvalidInput),
    /// The CONNECT authority or a field cannot be written.
    InvalidConnect(UsageError),
    InvalidLimit(InvalidLimit),
    Unsupported(UnsupportedFeature),
    /// Looking up or reaching `target` failed, and `source` says whose failure
    /// that was.
    ///
    /// After [`DialError::Local`], such as an option that cannot be set, a local
    /// policy or a resource that ran out, no route behind this one is tried. After the
    /// others one can be, if no proxy has answered yet. [`DialError::NoRoute`] says nothing
    /// about a proxy, which is not marked down for it. A dial that the time cut short is [`Error::Timeout`].
    Dial {
        target: DialTarget,
        step: DialStep,
        source: DialError,
    },
    /// A named environment setting could not be read as a proxy.
    InvalidEnvironment(crate::ProxyVariable),
    /// A system settings source supplied an unusable proxy setting.
    InvalidSystemSettings(crate::Origin),
    /// A system settings helper failed to provide readable settings.
    SettingsProgram {
        program: SettingsHelper,
        cause: SettingsProgramFailure,
    },
    /// The `kioslaverc` files of KDE could not be read.
    KdeSettings(FileFailure),
    /// System Configuration of macOS did not give its proxy settings.
    MacOsSettings(MacOsSettingsFailure),
    /// A shared system settings read failure.
    SystemRead(std::sync::Arc<Error>),
    /// WinHTTP could not return the current user's proxy configuration.
    WinHttpSettings(u32),
    /// The connection broke after it was made. Whatever kind of error that is, it
    /// is the end of this connection.
    Io(io::Error),
    /// The stream given to [`drive`](crate::drive) is not ready, or its own time
    /// limit for one call ran out. Nothing has failed: call `drive` again with the
    /// same stream and handshake. Until then there is no tunnel.
    NotReady(io::Error),
    /// The time ran out in `step`, the last one that began in time.
    Timeout {
        step: ConnectStep,
        /// Whose limit it was.
        limit: TimeLimit,
        /// Only the part of that time was over that this route had, since there
        /// were others to try. It can have been waited for beside them until one opened or
        /// failed for good.
        shared_out: bool,
    },
    /// The TLS policy for an `https://` proxy could not build a session: its
    /// roots failed to load, or its factory or the session setup failed. A
    /// setting that cannot be used, so the dial it was for is not made and
    /// no route behind this one is tried.
    ProxyTlsSetup(io::Error),
    /// TLS to an `https://` proxy failed, for the reason in `fault`: in the
    /// handshake, or while the tunnel was asked for. Only a
    /// [`ProxyTlsFault::Transport`] failure can fall through to the next route.
    ProxyTls {
        source: io::Error,
        fault: ProxyTlsFault,
    },
    /// The TLS policy for the origin could not build a session, for the same
    /// reasons. No route was tried.
    OriginTlsSetup(io::Error),
    /// TLS to the origin failed, over a tunnel or a direct connection.
    OriginTls(io::Error),
    /// The proxy wants a login and none is configured that it accepts.
    AuthenticationRequired,
    /// Could not obtain entropy for proxy authentication.
    Entropy(straumr_crypto::rng::RngError),
    /// The login was refused.
    ///
    /// Fresh, it was the proxy that refused, and no route behind this one is tried. A
    /// fresh refusal that ends a connection is heard once by
    /// [`ProxyConnector::on_failure`](crate::ProxyConnector::on_failure), so that is
    /// where to count them: an HTTP client gives one failure to every request that
    /// waited for the connection. One that a proxy which had been passed over made up
    /// for is in [`Tunnel::earlier`](crate::Tunnel::earlier), and one that did not decide
    /// in [`ConnectError::others`](crate::ConnectError::others).
    AuthenticationRejected {
        /// This connector decided it, because these credentials were refused before,
        /// by the proxy or as [`Error::LoginDenied`], and they are not sent again.
        /// Bytes of an attempt that was under way when that came to be known can
        /// have gone out all the same. See
        /// [`ProxyConnector::clear_refusals`](crate::ProxyConnector::clear_refusals).
        remembered: bool,
    },
    /// A `LoginProvider`, or whom it asked, such as a domain controller, refused the
    /// login. The proxy did not. It is remembered like a refusal by the proxy if the
    /// provider [uses](crate::LoginProvider::uses_credentials) the credentials
    /// of the proxy.
    LoginDenied(Box<dyn std::error::Error + Send + Sync>),
    /// A `LoginProvider` failed for a reason of its own, as `source()` has it. What
    /// that says of a proxy or of TLS is not about this connection.
    LoginProvider(Box<dyn std::error::Error + Send + Sync>),
    /// No unused count remains for this Digest nonce.
    DigestCountExhausted,
    /// All tracked proxy login slots are occupied.
    LoginCapacity,
    /// CONNECT was answered with this status.
    Refused {
        status: straumr_http_core::Status,
    },
    /// The answer of a SOCKS proxy that did not connect.
    Socks(SocksReply),
    /// What the proxy sent broke its protocol or went over a limit.
    Protocol(ProxyViolation),
    /// A sans-IO `Handshake`, or a proxy that forwards, was driven in a way its contract
    /// forbids.
    Misuse(Misuse),
    /// An internal invariant of the connector or handshake did not hold. A bug here.
    Internal(Invariant),
    /// The proxy closed the connection during the handshake.
    Closed,
    /// A standalone `PacScript` failed or `parse_pac_result` found no usable route.
    /// Resolver lookups report script failures through [`Self::PacLookup`].
    Script(ScriptFailure),
    /// A PAC lookup failed: which script it was about, and why. All who asked while
    /// that failure was kept share the cause. Neither has an address, a path or a
    /// host name.
    PacLookup {
        discovery: PacDiscovery,
        cause: Arc<PacFailureCause>,
    },
    /// This build cannot evaluate the requested PAC script.
    MissingEngine,
}
impl Error {
    /// The TLS error behind this one, and whose TLS it is. `None` also if the
    /// connection under it failed, and for an [`Error::Io`], since the stream it
    /// comes from can be anybody's. For [`Error::PacLookup`] it is
    /// [`TlsPeer::PacServer`]: the server of the script, and nobody on the way to
    /// the target.
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        let (peer, error) = match self {
            Self::OriginTls(error) => (TlsPeer::Origin, error),
            Self::ProxyTls { source, .. } => (TlsPeer::Proxy, source),
            // To the client that fetched it, that server was the origin.
            #[cfg(feature = "pac")]
            Self::PacLookup { cause, .. } => {
                return cause
                    .http()?
                    .tls()
                    .map(|(_, error)| (TlsPeer::PacServer, error));
            }
            _ => return None,
        };
        Some((peer, straumr_tls::tls::Error::of(error)?))
    }

    /// Whether the connection failed without a definitive peer or local error.
    pub(crate) fn unreachable(&self) -> bool {
        match self {
            Self::Timeout { .. } | Self::Closed | Self::Io(_) => true,
            // What is not known to be the peer's or the network's is final.
            Self::Dial { source, .. } => matches!(
                source,
                DialError::Unreachable(_) | DialError::Silent(_) | DialError::NoRoute(_)
            ),
            Self::ProxyTls { fault, .. } => *fault == ProxyTlsFault::Transport,
            Self::ProxyTlsSetup(_)
            | Self::NotReady(_)
            | Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::InvalidLimit(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::SettingsProgram { .. }
            | Self::KdeSettings(_)
            | Self::MacOsSettings(_)
            | Self::SystemRead(_)
            | Self::WinHttpSettings(_)
            | Self::OriginTls(_)
            | Self::OriginTlsSetup(_)
            | Self::LoginProvider(_)
            | Self::AuthenticationRequired
            | Self::Entropy(_)
            | Self::AuthenticationRejected { .. }
            | Self::LoginDenied(_)
            | Self::DigestCountExhausted
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::Script(_)
            | Self::PacLookup { .. }
            | Self::MissingEngine => false,
        }
    }
}

/// Whom a dial was for. Through a proxy that is the origin only for a SOCKS proxy
/// that leaves the lookup of its name to this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DialTarget {
    Origin,
    Proxy,
}

/// What a dial was doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DialStep {
    /// Finding the addresses of a name.
    Lookup,
    /// Connecting to one of them.
    Connect,
}

/// A step on the way to an open stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConnectStep {
    /// Finding out which routes there are, or going on to the next.
    Routes,
    Dial(DialTarget, DialStep),
    /// Loading the trust for an `https` proxy, or the handshake with it.
    ProxyTls,
    /// Waiting for a turn to send a password, or for a `LoginProvider`.
    Login,
    /// Asking the proxy for the tunnel, logins included as far as it is the proxy
    /// that is waited for.
    Handshake,
    /// The same as [`Self::ProxyTls`] for an `https` origin.
    OriginTls,
}
impl fmt::Display for ConnectStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Routes => "choosing a route",
            Self::Dial(DialTarget::Origin, DialStep::Lookup) => "looking up the origin",
            Self::Dial(DialTarget::Origin, DialStep::Connect) => "connecting to the origin",
            Self::Dial(DialTarget::Proxy, DialStep::Lookup) => "looking up the proxy",
            Self::Dial(DialTarget::Proxy, DialStep::Connect) => "connecting to the proxy",
            Self::ProxyTls => "setting up TLS with the proxy",
            Self::Login => "preparing the login",
            Self::Handshake => "asking the proxy for the tunnel",
            Self::OriginTls => "setting up TLS with the origin",
        })
    }
}

/// Whose time limit ended an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TimeLimit {
    /// [`ProxyConnector::with_timeout`](crate::ProxyConnector::with_timeout), also
    /// if both would have ended at once.
    Connector,
    /// An earlier deadline of whoever asked for the connection, such as an HTTP
    /// client.
    Caller,
}

/// Why TLS to a proxy failed, by where the failure came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyTlsFault {
    /// The proxy could not be authenticated. Never falls through.
    Certificate,
    /// The socket under TLS failed or closed: the path to the proxy does
    /// not work, as when dialling it fails.
    Transport,
    /// Anything else: what the proxy sent, or the handshake machinery on
    /// this side. Never falls through.
    Handshake,
}

/// How the PAC script was selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PacDiscovery {
    Named,
    Inline,
    /// By discovery, which ended at this candidate. `None` if it failed before it had
    /// one, such as when it could not read the DHCP lease, and for the engine of the
    /// system, which does not say.
    Wpad(Option<WpadCandidate>),
}

/// An address that discovery asked for a script. Those before it had none.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WpadCandidate {
    /// The network named it in a DHCP lease.
    Lease {
        /// Among all that were leased, from zero, as NetworkManager lists them.
        index: usize,
    },
    /// The host `wpad` in a domain of this machine.
    Guess {
        /// Zero for the nearest domain, and one more for each parent.
        index: usize,
    },
}

/// The stage of a PAC lookup that failed, and why.
#[derive(Debug)]
#[non_exhaustive]
pub enum PacFailureCause {
    /// There is no way to the server of a script that was named. It is an error only
    /// for [`Resolver::pac_url`](crate::Resolver::pac_url) and with
    /// [`PacFailure::Error`](crate::PacFailure::Error).
    Unreachable(PacUnreachable),
    /// Discovery could not find out where to look.
    Discovery(WpadFailure),
    Fetch(PacFetchFailure),
    Evaluate(ScriptFailure),
    Native(NativePacFailure),
}

/// How it is known that a script cannot be reached.
#[derive(Debug)]
#[non_exhaustive]
pub enum PacUnreachable {
    /// The request for it got no connection, or that ended without a word.
    #[cfg(feature = "pac")]
    Http(straumr_http::Error),
    /// The engine of the system says so. For WinHTTP that covers a server that
    /// answered with 404.
    Native(NativePacFailure),
}

impl PacFailureCause {
    /// What became of the HTTP request for the script, if that is what failed. Its
    /// [`origin`](straumr_http::Error::origin) is left out.
    #[cfg(feature = "pac")]
    pub fn http(&self) -> Option<&straumr_http::Error> {
        match self {
            Self::Unreachable(PacUnreachable::Http(error))
            | Self::Fetch(PacFetchFailure::Http(error)) => Some(error),
            _ => None,
        }
    }
}

impl fmt::Display for PacFailureCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(feature = "pac")]
            Self::Unreachable(PacUnreachable::Http(_)) => {
                f.write_str("the script cannot be reached")
            }
            Self::Unreachable(PacUnreachable::Native(why)) => {
                write!(f, "the script cannot be reached: {why}")
            }
            Self::Discovery(why) => write!(f, "discovery: {why}"),
            Self::Fetch(why) => write!(f, "fetch: {why}"),
            Self::Evaluate(why) => write!(f, "evaluation: {why}"),
            Self::Native(why) => why.fmt(f),
        }
    }
}

impl std::error::Error for PacFailureCause {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            #[cfg(feature = "pac")]
            Self::Unreachable(PacUnreachable::Http(error))
            | Self::Fetch(PacFetchFailure::Http(error)) => Some(error),
            Self::Discovery(WpadFailure::Hostname(error)) => Some(error),
            Self::Discovery(WpadFailure::Lease(why)) => why.source(),
            Self::Discovery(WpadFailure::Domain { cause, .. })
            | Self::Fetch(PacFetchFailure::File(cause)) => cause.source(),
            Self::Evaluate(why) => why.source(),
            Self::Native(why) | Self::Unreachable(PacUnreachable::Native(why)) => why.source(),
            Self::Fetch(_) => None,
        }
    }
}

/// What a failure to read something says, and so for how long it is remembered.
#[cfg(any(unix, windows, feature = "pac"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Says {
    /// Something of what was read. The next one would find the same.
    Source,
    /// That there was too little time. A lookup that had spent a part of its own
    /// elsewhere says nothing by that.
    Time,
    /// Something of this process or this host alone, such as that it is out of descriptors.
    Here,
}
#[cfg(any(unix, windows, feature = "pac"))]
impl Says {
    /// Whether the next lookup is to be told as well. `whole` if this one had all of
    /// its time.
    pub(crate) fn lasts(self, whole: bool) -> bool {
        match self {
            Self::Source => true,
            Self::Time => whole,
            Self::Here => false,
        }
    }
}

/// A closed list of reasons, each with its fixed text.
macro_rules! reasons {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $($(#[$vmeta])* $variant,)*
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(match self {
                    $(Self::$variant => $text,)*
                })
            }
        }
    };
}

reasons! {
    /// What could not be used.
    InvalidInput {
        ProxyPort => "proxy port",
        ProxyHost => "proxy host",
        ProxyScheme => "proxy scheme",
        BasicCredentials => "Basic credentials",
        SocksCredentials => "SOCKS credentials",
        DigestCredentials => "Digest credentials",
        NtlmCredentials => "NTLM credentials",
        WindowsCredentials => "Windows credentials",
        SspiTokenLength => "SSPI token length",
        TargetScheme => "target scheme",
        TargetPort => "target port",
        TargetHost => "target host",
        TargetUrl => "target URL",
        /// An empty name, one with `=`, or a zero byte, in the
        /// [environment for the helpers](crate::ResolverBuilder::helper_environment).
        HelperVariable => "environment variable for the settings helpers",
        /// That environment has no `PATH` with an absolute directory.
        HelperPath => "PATH for the settings helpers",
        /// The request URI a Digest answer covers cannot go in a header.
        RequestUri => "request URI",
        EmptyRouteList => "empty route list",
        DuplicateProxyAuthorization => "duplicate proxy authorization",
        TotalLimit => "proxy total limit",
        LoginLimit => "proxy login limit",
        LoginHeaders => "header fields in a default proxy login",
        /// An entry of a [`LoginPolicy`](crate::LoginPolicy) is no host.
        LoginHost => "host in a login policy",
        UnresolvedSocks4Target => "unresolved target for a socks4 proxy",
        UnresolvedSocks5Target => "unresolved target for a socks5 proxy",
    }
}

/// What this build or this proxy cannot do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UnsupportedFeature {
    Socks4Password,
    SocksPath,
    Ipv6ThroughSocks4,
    /// A `LoginProvider` was asked for a scheme it does not offer.
    ProviderScheme,
    NtlmWithoutUnicode,
    /// Blocking code needs a socket, and a [`Network`](crate::Network) gave a stream that
    /// is none.
    BlockingStream,
}
impl fmt::Display for UnsupportedFeature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Socks4Password => "a password for a SOCKS 4 proxy",
            Self::SocksPath => "a SOCKS proxy with a path",
            Self::Ipv6ThroughSocks4 => "an IPv6 target through SOCKS 4",
            Self::ProviderScheme => "a login scheme the provider does not offer",
            Self::NtlmWithoutUnicode => "an NTLM proxy without Unicode",
            Self::BlockingStream => "a stream without a socket for blocking code",
        })
    }
}

/// What the proxy sent that breaks its protocol or exceeds a handshake limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyViolation {
    /// The replies went over the handshake's total byte budget, whatever the
    /// protocol.
    ReplyTooLong,
    Http(HttpViolation),
    HttpResponse(PeerError),
    Socks(SocksViolation),
    Ntlm(NtlmViolation),
}
impl fmt::Display for ProxyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplyTooLong => f.write_str("reply too long"),
            Self::HttpResponse(PeerError::OverLimit(over)) => write!(
                f,
                "the response to CONNECT exceeded {} ({})",
                over.limit().setting(),
                over.max()
            ),
            // The rule it broke is the `source()` of the error.
            Self::HttpResponse(_) => f.write_str("not an HTTP response to CONNECT"),
            Self::Http(why) => why.fmt(f),
            Self::Socks(why) => why.fmt(f),
            Self::Ntlm(why) => why.fmt(f),
        }
    }
}

reasons! {
    /// An HTTP proxy's reply to CONNECT, or its login exchange.
    HttpViolation {
        TooManyLoginRequests => "login took too many requests",
        ClosedDuringLogin => "connection closed during the login",
        LoginToken => "login token",
    }
}

reasons! {
    SocksViolation {
        NotAReply => "not a SOCKS reply",
        UnofferedLogin => "a SOCKS login that was not offered",
        AddressType => "SOCKS address type",
        Reserved => "nonzero reserved byte in SOCKS reply",
    }
}

reasons! {
    NtlmViolation {
        Challenge => "NTLM challenge",
        TargetInfo => "NTLM target info",
        Timestamp => "NTLM timestamp",
        AvPairLength => "NTLM AV pair length",
    }
}

reasons! {
    /// How a caller drove a `Handshake`, or a connection that forwards, against its contract.
    Misuse {
        BytesBeforeRequest => "bytes before a request",
        OutOfOrder => "handshake driven out of order",
        /// The login of a request was asked for before the `ForwardProxy` was ready.
        NotReady => "a forwarded request without its turn",
    }
}

reasons! {
    /// Internal states that should be impossible.
    Invariant {
        EmptyPlan => "no route or address to try",
        HttpEvent => "unexpected HTTP client event",
        HttpInput => "HTTP client did not accept the requested input",
        LoginPlan => "a login step without its login",
    }
}

/// Why the PAC script engine gave no usable answer.
#[non_exhaustive]
pub enum ScriptFailure {
    TooLong,
    /// The lookup's time was spent before the script was asked.
    BudgetSpent,
    /// An earlier question hung this script; it is set aside for a while.
    Quarantined,
    /// The script did not answer in time. It is set aside for a while, unless it
    /// stopped by itself.
    NoAnswer,
    LoadTimeout,
    WorkerCapacity,
    /// The system refused the thread for the script.
    WorkerStart(io::Error),
    /// The script went over a host function limit, or this host could not do what a
    /// function was asked for, such as looking up a name. While it is loaded any
    /// failure after that counts as one, since whether the script works is not known.
    /// The event `ProxyPacShortage` of straumr-diagnostics says what it was.
    Limit,
    ExecutionLimit,
    /// The engine failed, or its thread ended in a panic, which can also be that of a clock of
    /// yours. After a panic the next question begins the script anew.
    Engine,
    DoesNotLoad {
        /// Where in the script, as [`Self::Threw`] has it, or where the engine stopped
        /// reading one that is no JavaScript. `None` for one that has no
        /// `FindProxyForURL` too.
        at: Option<ScriptPosition>,
    },
    /// The script threw an exception. What it threw can quote the URL, and is not kept.
    Threw {
        /// Where, if the engine says so.
        at: Option<ScriptPosition>,
    },
    NotText,
    CacheCapacity,
    /// The answer names nothing usable. Also returned by `parse_pac_result`.
    UnusableAnswer,
}
impl ScriptFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WorkerStart(error) => Some(error),
            _ => None,
        }
    }
}
impl fmt::Debug for ScriptFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WorkerStart(e) => {
                return f.debug_tuple("WorkerStart").field(&SafeDebug(e)).finish();
            }
            Self::DoesNotLoad { at } => {
                return f.debug_struct("DoesNotLoad").field("at", at).finish();
            }
            Self::Threw { at } => return f.debug_struct("Threw").field("at", at).finish(),
            Self::TooLong => "TooLong",
            Self::BudgetSpent => "BudgetSpent",
            Self::Quarantined => "Quarantined",
            Self::NoAnswer => "NoAnswer",
            Self::LoadTimeout => "LoadTimeout",
            Self::WorkerCapacity => "WorkerCapacity",
            Self::Limit => "Limit",
            Self::ExecutionLimit => "ExecutionLimit",
            Self::Engine => "Engine",
            Self::NotText => "NotText",
            Self::CacheCapacity => "CacheCapacity",
            Self::UnusableAnswer => "UnusableAnswer",
        })
    }
}
impl fmt::Display for ScriptFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (text, at) = match self {
            Self::TooLong => ("the script is too long", None),
            Self::BudgetSpent => ("no time was left to ask the script", None),
            Self::Quarantined => ("the script is set aside after hanging", None),
            Self::NoAnswer => ("the script takes too long", None),
            Self::LoadTimeout => ("the script takes too long to load", None),
            Self::WorkerCapacity => ("script worker capacity exhausted", None),
            Self::WorkerStart(_) => ("the thread for the script could not be started", None),
            Self::Limit => ("the script ran into a limit of this host", None),
            Self::ExecutionLimit => ("the script exceeded an engine execution limit", None),
            Self::Engine => ("the script engine failed", None),
            Self::DoesNotLoad { at } => ("the script does not load", at.as_ref()),
            Self::Threw { at } => ("the script failed", at.as_ref()),
            Self::NotText => ("the script did not answer with text", None),
            Self::CacheCapacity => ("script cache capacity exhausted", None),
            Self::UnusableAnswer => ("no usable proxy in the answer", None),
        };
        f.write_str(text)?;
        match at {
            Some(at) => write!(f, " at {at}"),
            None => Ok(()),
        }
    }
}

/// A place in a PAC script, both counted from one, as its engine tells it. That is a
/// hint for whoever maintains the script: one that wants to can make it up.
///
/// For an `Error` it is where that was made. For what fails in one of the date functions,
/// in a function of this host or in `eval` it is the place in the script that called.
/// Some errors that the engine raises itself, such as for a name that is not defined, it
/// places only at the expression or the function around them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ScriptPosition {
    pub line: u32,
    pub column: u32,
}
impl fmt::Display for ScriptPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}, column {}", self.line, self.column)
    }
}

/// Why discovery could not find out where this network has its PAC script.
#[non_exhaustive]
pub enum WpadFailure {
    /// The system could not supply a complete UTF-8 host name.
    Hostname(io::Error),
    /// `nmcli` did not give the DHCP lease.
    Lease(SettingsProgramFailure),
    /// The domain of this host is not known.
    Domain {
        /// `None` if it is not known which, such as when they were not read in time.
        file: Option<HostFile>,
        cause: FileFailure,
    },
}
impl fmt::Debug for WpadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hostname(e) => f.debug_tuple("Hostname").field(&SafeDebug(e)).finish(),
            Self::Lease(why) => f.debug_tuple("Lease").field(why).finish(),
            Self::Domain { file, cause } => f
                .debug_struct("Domain")
                .field("file", file)
                .field("cause", cause)
                .finish(),
        }
    }
}
impl fmt::Display for WpadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hostname(_) => f.write_str("the system host name cannot be read"),
            Self::Lease(why) => write!(
                f,
                "the DHCP lease cannot be read ({}: {why})",
                SettingsHelper::Nmcli
            ),
            Self::Domain { file, cause } => {
                f.write_str("the domain of this host cannot be read (")?;
                match file {
                    Some(file) => write!(f, "{file} {cause})"),
                    None => write!(f, "its source {cause})"),
                }
            }
        }
    }
}

reasons! {
    /// Where discovery reads the name and the domain of this host.
    HostFile {
        KernelHostname => "/proc/sys/kernel/hostname",
        EtcHostname => "/etc/hostname",
        ResolvConf => "/etc/resolv.conf",
    }
}

/// Why a PAC script could not be fetched.
#[derive(Debug)]
#[non_exhaustive]
pub enum PacFetchFailure {
    /// It is no URL that a script can be fetched from.
    Location,
    /// The time for the lookup was over before the fetch began.
    Deadline,
    /// That of a `file` URL.
    File(FileFailure),
    /// The server answered with this status and no script.
    Status(http::StatusCode),
    /// The server names another place that nobody goes to.
    #[cfg(feature = "pac")]
    Redirect {
        status: http::StatusCode,
        refusal: straumr_http::RedirectRefusal,
    },
    /// The server used a content coding that the client does not know.
    ContentCoding,
    /// The server has more than 1 MiB.
    TooLong,
    /// The request failed, or the rest of its answer did not come. The error says
    /// whether the time for the lookup [ended](straumr_http::Error::is_timeout) it and
    /// whether the server had [redirected](straumr_http::Error::redirected) it before.
    /// If the system gave up on a silent address before that, the kind is
    /// [`Connect`](straumr_http::ErrorKind::Connect), over a [`DialError::Silent`].
    #[cfg(feature = "pac")]
    Http(straumr_http::Error),
}
impl fmt::Display for PacFetchFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Location => f.write_str("script location"),
            Self::Deadline => f.write_str("no time was left for it"),
            Self::File(why) => write!(f, "the script file {why}"),
            Self::Status(status) => write!(
                f,
                "the script server answered with HTTP {}",
                status.as_u16()
            ),
            #[cfg(feature = "pac")]
            Self::Redirect { status, .. } => {
                write!(
                    f,
                    "the script server's redirect (HTTP {}) was not followed",
                    status.as_u16()
                )
            }
            Self::ContentCoding => f.write_str("the script has a content coding that is not known"),
            Self::TooLong => f.write_str("the script is too long"),
            #[cfg(feature = "pac")]
            Self::Http(_) => f.write_str("the script cannot be fetched"),
        }
    }
}

/// Why nothing came of work on a thread of its own, which such work gets where nothing would
/// interrupt it. It says nothing about what was to be read or asked. Another try can succeed,
/// so it is not remembered.
#[non_exhaustive]
pub enum WorkerFailure {
    /// Too much other work of this kind is not over yet, some of which may have been left
    /// behind. This was not begun.
    Capacity,
    /// The thread is gone without a result.
    Stopped,
    /// The system refused the thread.
    Start(io::Error),
}
impl WorkerFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Start(error) => Some(error),
            Self::Capacity | Self::Stopped => None,
        }
    }
}
impl fmt::Debug for WorkerFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Start(e) => return f.debug_tuple("Start").field(&SafeDebug(e)).finish(),
            Self::Capacity => "Capacity",
            Self::Stopped => "Stopped",
        })
    }
}
/// Fits behind the name of what was to be read and behind a colon.
impl fmt::Display for WorkerFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Capacity => "got no turn, as too many others are not over",
            Self::Stopped => "was broken off, as its thread is gone",
            Self::Start(_) => "got no turn, as there was no thread for it",
        })
    }
}

/// Why the system PAC engine failed.
#[non_exhaustive]
pub enum NativePacFailure {
    /// WinHTTP reported this error code.
    WinHttp(u32),
    WinHttpStart(u32),
    /// The wait for WinHTTP's callback ran out of time.
    WinHttpWait,
    WinHttpCallbackLost,
    /// CFNetwork did not start, or gave neither an answer nor an error.
    NoCfNetworkAnswer,
    /// CFNetwork reported this error. Some of its codes do not say whether the
    /// script could not be loaded or failed when it ran.
    CfNetwork {
        domain: NativeErrorDomain,
        code: isize,
    },
    /// The wait for CFNetwork's answer ran out of time.
    CfNetworkWait,
    ScriptLocation,
    /// That of the thread that asks CFNetwork.
    Worker(WorkerFailure),
}
impl NativePacFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Worker(why) => why.source(),
            _ => None,
        }
    }
}
impl fmt::Debug for NativePacFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WinHttp(code) => return f.debug_tuple("WinHttp").field(code).finish(),
            Self::WinHttpStart(code) => return f.debug_tuple("WinHttpStart").field(code).finish(),
            Self::CfNetwork { domain, code } => {
                return f
                    .debug_struct("CfNetwork")
                    .field("domain", domain)
                    .field("code", code)
                    .finish();
            }
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::WinHttpWait => "WinHttpWait",
            Self::WinHttpCallbackLost => "WinHttpCallbackLost",
            Self::NoCfNetworkAnswer => "NoCfNetworkAnswer",
            Self::CfNetworkWait => "CfNetworkWait",
            Self::ScriptLocation => "ScriptLocation",
        })
    }
}

/// Whose error code CFNetwork reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NativeErrorDomain {
    /// `NSURLErrorDomain`.
    Url,
    /// `kCFErrorDomainCFNetwork`.
    CfNetwork,
    /// Any other. The code means nothing without its name.
    Other,
}
impl fmt::Display for NativePacFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WinHttp(code) => write!(f, "WinHTTP could not run the script (code {code})"),
            Self::WinHttpStart(code) => write!(f, "WinHTTP did not start (code {code})"),
            Self::WinHttpWait => f.write_str("WinHTTP evaluation timed out"),
            Self::WinHttpCallbackLost => f.write_str("WinHTTP evaluation callback disconnected"),
            Self::NoCfNetworkAnswer => f.write_str("no answer from CFNetwork"),
            Self::CfNetwork { domain, code } => write!(
                f,
                "CFNetwork could not run the script ({domain:?} error {code})"
            ),
            Self::CfNetworkWait => f.write_str("CFNetwork evaluation timed out"),
            Self::ScriptLocation => f.write_str("script location"),
            Self::Worker(why) => write!(f, "the CFNetwork evaluation {why}"),
        }
    }
}

/// A program of the system that knows its proxy settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SettingsHelper {
    Gsettings,
    Nmcli,
}
impl fmt::Display for SettingsHelper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Gsettings => "gsettings",
            Self::Nmcli => "nmcli",
        })
    }
}

/// Why a system proxy helper did not provide settings.
#[non_exhaustive]
pub enum SettingsProgramFailure {
    Spawn(io::Error),
    /// That of the thread that ran it, or of one more that it needed. Too many others are
    /// also programs whose output is not over yet.
    Worker(WorkerFailure),
    MissingOutput,
    /// None if the output thread disappeared before reporting a result.
    ReadOutput(Option<io::Error>),
    Wait(io::Error),
    /// It has ended and nobody can say how, so what it printed is not used. An application
    /// that ignores `SIGCHLD` never learns it, and one that reaps every child can be faster
    /// than this crate.
    Reaped(io::Error),
    Deadline,
    OutputLimit,
    InvalidUtf8,
    /// It ended with this exit code, or by a signal if there is none.
    Exit(Option<i32>),
}

impl SettingsProgramFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(error)
            | Self::ReadOutput(Some(error))
            | Self::Wait(error)
            | Self::Reaped(error) => Some(error),
            Self::Worker(why) => why.source(),
            Self::MissingOutput
            | Self::ReadOutput(None)
            | Self::Deadline
            | Self::OutputLimit
            | Self::InvalidUtf8
            | Self::Exit(_) => None,
        }
    }

    #[cfg(any(unix, windows, feature = "pac"))]
    pub(crate) fn says(&self) -> Says {
        match self {
            // The thread that read the output is gone, which says nothing of the program.
            Self::Worker(_) | Self::ReadOutput(None) => Says::Here,
            Self::Spawn(e) | Self::ReadOutput(Some(e)) if exhausted(e) => Says::Here,
            Self::Deadline => Says::Time,
            Self::Spawn(_)
            | Self::MissingOutput
            | Self::ReadOutput(Some(_))
            | Self::Wait(_)
            // It is a matter of the application, which mostly does the same to the next one.
            | Self::Reaped(_)
            | Self::OutputLimit
            | Self::InvalidUtf8
            | Self::Exit(_) => Says::Source,
        }
    }
}

impl fmt::Debug for SettingsProgramFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Spawn(e) => return f.debug_tuple("Spawn").field(&SafeDebug(e)).finish(),
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::Exit(code) => return f.debug_tuple("Exit").field(code).finish(),
            Self::MissingOutput => "MissingOutput",
            Self::ReadOutput(Some(e)) => {
                return f.debug_tuple("ReadOutput").field(&SafeDebug(e)).finish();
            }
            Self::ReadOutput(None) => "ReadOutput(None)",
            Self::Wait(e) => return f.debug_tuple("Wait").field(&SafeDebug(e)).finish(),
            Self::Reaped(e) => return f.debug_tuple("Reaped").field(&SafeDebug(e)).finish(),
            Self::Deadline => "Deadline",
            Self::OutputLimit => "OutputLimit",
            Self::InvalidUtf8 => "InvalidUtf8",
        })
    }
}

impl fmt::Display for SettingsProgramFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Spawn(_) => "could not start",
            Self::Worker(why) => return why.fmt(f),
            Self::MissingOutput => "missing standard output pipe",
            Self::ReadOutput(_) => "could not read output",
            Self::Wait(_) => "could not wait for exit",
            Self::Reaped(_) => {
                "its exit status is lost, as where the application ignores SIGCHLD or reaps every child"
            }
            Self::Deadline => "did not finish within the deadline",
            Self::OutputLimit => "output limit exceeded",
            Self::InvalidUtf8 => "output is not UTF-8",
            Self::Exit(Some(code)) => return write!(f, "failed with exit code {code}"),
            Self::Exit(None) => "was ended by a signal",
        })
    }
}

/// Why System Configuration of macOS gave no proxy settings.
#[non_exhaustive]
pub enum MacOsSettingsFailure {
    /// They could not be asked for, with the status of `SCError`.
    Store(i32),
    /// What it gave cannot be read.
    Unreadable,
    /// The time for the lookup was over.
    Deadline,
    /// That of the thread that read them.
    Worker(WorkerFailure),
}
impl MacOsSettingsFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Worker(why) => why.source(),
            Self::Store(_) | Self::Unreadable | Self::Deadline => None,
        }
    }

    #[cfg(any(unix, windows, feature = "pac"))]
    pub(crate) fn says(&self) -> Says {
        match self {
            Self::Worker(_) => Says::Here,
            Self::Deadline => Says::Time,
            Self::Store(_) | Self::Unreadable => Says::Source,
        }
    }
}
impl fmt::Debug for MacOsSettingsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Store(code) => return f.debug_tuple("Store").field(code).finish(),
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::Unreadable => "Unreadable",
            Self::Deadline => "Deadline",
        })
    }
}
impl fmt::Display for MacOsSettingsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Store(status) => {
                return write!(f, "could not be asked for (status {status})");
            }
            Self::Unreadable => "cannot be read",
            Self::Deadline => "were not read within the deadline",
            Self::Worker(why) => return why.fmt(f),
        })
    }
}

/// Why a file gave nothing: one with settings, one with a PAC script, or one that
/// this host has its name or domain in.
#[non_exhaustive]
pub enum FileFailure {
    /// What the system said. A `TimedOut` in it is the system's as well.
    Open(io::Error),
    /// The same, after it was opened.
    Read(io::Error),
    /// That of the thread that read it.
    Worker(WorkerFailure),
    /// The time for the lookup was over.
    Deadline,
    /// It has more than 1 MiB, or the settings files have together.
    TooLong,
    InvalidUtf8,
}

impl FileFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(error) | Self::Read(error) => Some(error),
            Self::Worker(why) => why.source(),
            Self::Deadline | Self::TooLong | Self::InvalidUtf8 => None,
        }
    }

    #[cfg(any(unix, windows, feature = "pac"))]
    pub(crate) fn says(&self) -> Says {
        match self {
            Self::Worker(_) => Says::Here,
            Self::Open(e) | Self::Read(e) if exhausted(e) => Says::Here,
            Self::Deadline => Says::Time,
            Self::Open(_) | Self::Read(_) | Self::TooLong | Self::InvalidUtf8 => Says::Source,
        }
    }
}

impl fmt::Debug for FileFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open(e) => return f.debug_tuple("Open").field(&SafeDebug(e)).finish(),
            Self::Read(e) => return f.debug_tuple("Read").field(&SafeDebug(e)).finish(),
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::Deadline => "Deadline",
            Self::TooLong => "TooLong",
            Self::InvalidUtf8 => "InvalidUtf8",
        })
    }
}

impl fmt::Display for FileFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Open(_) => "could not be opened",
            Self::Read(_) => "could not be read",
            Self::Worker(why) => return why.fmt(f),
            Self::Deadline => "was not read within the deadline",
            Self::TooLong => "is too long",
            Self::InvalidUtf8 => "is not UTF-8",
        })
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Debug for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let one = |f: &mut fmt::Formatter<'_>, name, field: &dyn fmt::Debug| {
            f.debug_tuple(name).field(field).finish()
        };
        match self {
            Self::Invalid(what) => one(f, "Invalid", what),
            Self::InvalidConnect(why) => one(f, "InvalidConnect", why),
            Self::InvalidLimit(why) => one(f, "InvalidLimit", why),
            Self::Unsupported(what) => one(f, "Unsupported", what),
            Self::Dial {
                target,
                step,
                source,
            } => f
                .debug_struct("Dial")
                .field("target", target)
                .field("step", step)
                .field("source", source)
                .finish(),
            Self::InvalidEnvironment(variable) => one(f, "InvalidEnvironment", variable),
            Self::InvalidSystemSettings(origin) => one(f, "InvalidSystemSettings", origin),
            Self::SettingsProgram { program, cause } => f
                .debug_struct("SettingsProgram")
                .field("program", program)
                .field("cause", cause)
                .finish(),
            Self::KdeSettings(e) => one(f, "KdeSettings", e),
            Self::MacOsSettings(why) => one(f, "MacOsSettings", why),
            Self::SystemRead(e) => one(f, "SystemRead", e),
            Self::WinHttpSettings(code) => one(f, "WinHttpSettings", code),
            Self::Io(e) => one(f, "Io", &SafeDebug(e)),
            Self::NotReady(e) => one(f, "NotReady", &SafeDebug(e)),
            Self::Timeout {
                step,
                limit,
                shared_out,
            } => f
                .debug_struct("Timeout")
                .field("step", step)
                .field("limit", limit)
                .field("shared_out", shared_out)
                .finish(),
            Self::ProxyTlsSetup(e) => one(f, "ProxyTlsSetup", &SafeDebug(e)),
            Self::ProxyTls { source, fault } => f
                .debug_struct("ProxyTls")
                .field("source", &SafeDebug(source))
                .field("fault", fault)
                .finish(),
            Self::OriginTlsSetup(e) => one(f, "OriginTlsSetup", &SafeDebug(e)),
            Self::OriginTls(e) => one(f, "OriginTls", &SafeDebug(e)),
            Self::AuthenticationRequired => f.write_str("AuthenticationRequired"),
            Self::Entropy(e) => one(f, "Entropy", e),
            Self::AuthenticationRejected { remembered } => f
                .debug_struct("AuthenticationRejected")
                .field("remembered", remembered)
                .finish(),
            Self::LoginDenied(_) => f.write_str("LoginDenied(..)"),
            Self::LoginProvider(_) => f.write_str("LoginProvider(..)"),
            Self::DigestCountExhausted => f.write_str("DigestCountExhausted"),
            Self::LoginCapacity => f.write_str("LoginCapacity"),
            Self::Refused { status } => f.debug_struct("Refused").field("status", status).finish(),
            Self::Socks(code) => one(f, "Socks", code),
            Self::Protocol(what) => one(f, "Protocol", what),
            Self::Misuse(what) => one(f, "Misuse", what),
            Self::Internal(what) => one(f, "Internal", what),
            Self::Closed => f.write_str("Closed"),
            Self::Script(what) => one(f, "Script", what),
            Self::PacLookup { discovery, cause } => f
                .debug_struct("PacLookup")
                .field("discovery", discovery)
                .field("cause", cause)
                .finish(),
            Self::MissingEngine => f.write_str("MissingEngine"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SettingsProgram { program, cause } => write!(f, "{program}: {cause}"),
            Self::SystemRead(_) => {
                f.write_str("the proxy settings of the system could not be read")
            }
            Self::KdeSettings(cause) => write!(f, "kioslaverc: {cause}"),
            Self::MacOsSettings(cause) => write!(f, "the proxy settings of macOS: {cause}"),
            Self::WinHttpSettings(code) => write!(
                f,
                "WinHttpGetIEProxyConfigForCurrentUser failed with code {code}"
            ),
            Self::InvalidSystemSettings(origin) => {
                write!(f, "invalid system proxy settings ({origin:?})")
            }
            Self::InvalidLimit(_) => f.write_str("a limit on the proxy's replies cannot be used"),
            Self::InvalidConnect(_) => f.write_str("the CONNECT request cannot be written"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Dial { target, step, .. } => f.write_str(match (target, step) {
                (DialTarget::Origin, DialStep::Lookup) => "the origin could not be looked up",
                (DialTarget::Origin, DialStep::Connect) => {
                    "no connection to the origin could be made"
                }
                (DialTarget::Proxy, DialStep::Lookup) => "the proxy could not be looked up",
                (DialTarget::Proxy, DialStep::Connect) => {
                    "no connection to the proxy could be made"
                }
            }),
            Self::InvalidEnvironment(variable) => {
                write!(f, "invalid proxy environment variable {variable}")
            }
            Self::Io(_) => f.write_str("connection to the proxy broke"),
            Self::NotReady(_) => f.write_str("the stream to the proxy is not ready"),
            Self::Timeout { step, .. } => write!(f, "the time ran out {step}"),
            Self::ProxyTlsSetup(_) => f.write_str("the TLS settings for the proxy cannot be used"),
            Self::ProxyTls { .. } => f.write_str("TLS to the proxy failed"),
            Self::OriginTlsSetup(_) => {
                f.write_str("the TLS settings for the origin cannot be used")
            }
            Self::OriginTls(_) => f.write_str("TLS to the origin failed"),
            Self::LoginProvider(_) => f.write_str("the login provider failed"),
            Self::Entropy(_) => f.write_str("there are no random numbers for the login"),
            Self::AuthenticationRequired => f.write_str("the proxy requires authentication"),
            Self::DigestCountExhausted => f.write_str("the Digest nonce count is exhausted"),
            Self::LoginCapacity => f.write_str("proxy login capacity exhausted"),
            Self::AuthenticationRejected { remembered: false } => {
                f.write_str("the proxy refused the credentials")
            }
            Self::AuthenticationRejected { remembered: true } => {
                f.write_str("these credentials were refused before, and are not sent again")
            }
            Self::LoginDenied(_) => f.write_str("the login provider refused the login"),
            Self::Refused { status } => {
                write!(f, "the proxy refused the tunnel with HTTP {status}")
            }
            Self::Socks(reply) => write!(f, "the proxy refused the tunnel ({reply})"),
            Self::Protocol(what @ ProxyViolation::HttpResponse(PeerError::OverLimit(_))) => {
                what.fmt(f)
            }
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Misuse(what) => write!(f, "proxy misuse: {what}"),
            Self::Internal(Invariant::EmptyPlan) => f.write_str("proxy connector bug: empty plan"),
            Self::Internal(what) => write!(f, "proxy handshake bug: {what}"),
            Self::Closed => f.write_str("the proxy closed the connection during setup"),
            Self::PacLookup { discovery, .. } => f.write_str(match discovery {
                PacDiscovery::Named => "the named PAC script gave no route",
                PacDiscovery::Inline => "the given PAC script gave no route",
                PacDiscovery::Wpad(None) => "discovery of a PAC script gave no route",
                PacDiscovery::Wpad(Some(WpadCandidate::Lease { index })) => {
                    return write!(
                        f,
                        "the PAC script that the network named gave no route (index {index})"
                    );
                }
                PacDiscovery::Wpad(Some(WpadCandidate::Guess { index })) => {
                    return write!(
                        f,
                        "the PAC script at a guessed address gave no route (index {index})"
                    );
                }
            }),
            Self::Script(what) => write!(f, "proxy auto-configuration failed: {what}"),
            Self::MissingEngine => {
                f.write_str("this build cannot run PAC scripts because the pac feature is off")
            }
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidConnect(error) => Some(error),
            Self::InvalidLimit(error) => Some(error),
            Self::Protocol(ProxyViolation::HttpResponse(error)) => Some(error),
            Self::SystemRead(error) => Some(error.as_ref()),
            Self::Entropy(error) => Some(error),
            Self::LoginProvider(error) | Self::LoginDenied(error) => Some(&**error),
            Self::PacLookup { cause, .. } => Some(cause.as_ref()),
            Self::SettingsProgram { cause, .. } => cause.source(),
            Self::KdeSettings(cause) => cause.source(),
            Self::MacOsSettings(cause) => cause.source(),
            Self::Script(why) => why.source(),
            Self::Dial { source, .. } => Some(source),
            Self::Io(e)
            | Self::NotReady(e)
            | Self::OriginTls(e)
            | Self::OriginTlsSetup(e)
            | Self::ProxyTlsSetup(e)
            | Self::ProxyTls { source: e, .. } => Some(e),
            Self::Invalid(_)
            | Self::Unsupported(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::WinHttpSettings(_)
            | Self::Timeout { .. }
            | Self::AuthenticationRequired
            | Self::AuthenticationRejected { .. }
            | Self::DigestCountExhausted
            | Self::LoginCapacity
            | Self::Refused { .. }
            | Self::Socks(_)
            | Self::Protocol(_)
            | Self::Misuse(_)
            | Self::Internal(_)
            | Self::Closed
            | Self::MissingEngine => None,
        }
    }
}
impl Error {
    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Dial { source, .. } => {
                source.io().map_or(io::ErrorKind::TimedOut, io::Error::kind)
            }
            Self::Io(e) | Self::NotReady(e) => e.kind(),
            Self::Timeout { .. } => io::ErrorKind::TimedOut,
            Self::Closed => io::ErrorKind::UnexpectedEof,
            Self::Invalid(_)
            | Self::InvalidConnect(_)
            | Self::InvalidLimit(_)
            | Self::InvalidEnvironment(_)
            | Self::InvalidSystemSettings(_)
            | Self::Misuse(_) => io::ErrorKind::InvalidInput,
            Self::Unsupported(_) | Self::MissingEngine => io::ErrorKind::Unsupported,
            Self::Protocol(_) => io::ErrorKind::InvalidData,
            Self::AuthenticationRequired
            | Self::AuthenticationRejected { .. }
            | Self::LoginDenied(_) => io::ErrorKind::PermissionDenied,
            Self::Refused { .. } | Self::Socks(_) => io::ErrorKind::ConnectionRefused,
            Self::DigestCountExhausted | Self::LoginCapacity => io::ErrorKind::QuotaExceeded,
            // The detail is in the wrapped error; io has no kind for these.
            Self::SettingsProgram { .. }
            | Self::KdeSettings(_)
            | Self::MacOsSettings(_)
            | Self::SystemRead(_)
            | Self::WinHttpSettings(_)
            | Self::ProxyTls { .. }
            | Self::ProxyTlsSetup(_)
            | Self::OriginTls(_)
            | Self::OriginTlsSetup(_)
            | Self::LoginProvider(_)
            | Self::Entropy(_)
            | Self::Internal(_)
            | Self::Script(_)
            | Self::PacLookup { .. } => io::ErrorKind::Other,
        }
    }
}
impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        Self::new(e.io_kind(), e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reachability_for_route_selection_and_pac_fetches() {
        let broken = || io::Error::from(io::ErrorKind::ConnectionReset);
        let dial = |target| {
            move |source| Error::Dial {
                target,
                step: DialStep::Connect,
                source,
            }
        };
        let (origin_dial, proxy_dial) = (dial(DialTarget::Origin), dial(DialTarget::Proxy));
        for (error, unreachable) in [
            (origin_dial(DialError::Unreachable(broken())), true),
            (proxy_dial(DialError::Unreachable(broken())), true),
            (proxy_dial(DialError::Silent(broken())), true),
            (proxy_dial(DialError::NoRoute(broken())), true),
            (origin_dial(DialError::NoRoute(broken())), true),
            (proxy_dial(DialError::Local(broken())), false),
            (origin_dial(DialError::Local(broken())), false),
            (Error::Io(broken()), true),
            (
                Error::Timeout {
                    step: ConnectStep::Handshake,
                    limit: TimeLimit::Connector,
                    shared_out: false,
                },
                true,
            ),
            (Error::Closed, true),
            (
                Error::ProxyTls {
                    source: broken(),
                    fault: ProxyTlsFault::Transport,
                },
                true,
            ),
            (
                Error::ProxyTls {
                    source: broken(),
                    fault: ProxyTlsFault::Certificate,
                },
                false,
            ),
            (
                Error::ProxyTls {
                    source: broken(),
                    fault: ProxyTlsFault::Handshake,
                },
                false,
            ),
            (Error::ProxyTlsSetup(broken()), false),
            (Error::OriginTls(broken()), false),
            (Error::OriginTlsSetup(broken()), false),
            (Error::LoginProvider(Error::Io(broken()).into()), false),
            (Error::AuthenticationRequired, false),
            (Error::AuthenticationRejected { remembered: false }, false),
            (Error::LoginDenied(broken().into()), false),
            (Error::NotReady(broken()), false),
            (
                Error::Refused {
                    status: straumr_http_core::status::BAD_GATEWAY,
                },
                false,
            ),
            (Error::Socks(SocksReply::V5(3.into())), false),
            (Error::Protocol(ProxyViolation::ReplyTooLong), false),
            (Error::InvalidConnect(UsageError::ReservedHeader), false),
            (
                Error::InvalidEnvironment(crate::ProxyVariable::new("HTTP_PROXY")),
                false,
            ),
        ] {
            assert_eq!(error.unreachable(), unreachable, "{error:?}");
        }
    }

    fn lookup(cause: PacFailureCause) -> Error {
        Error::PacLookup {
            discovery: PacDiscovery::Wpad(None),
            cause: Arc::new(cause),
        }
    }

    /// What a factory, a resolver or a provider says is for whoever asks.
    #[test]
    fn foreign_text_is_in_no_debug_and_no_display() {
        const MARKER: &str = "hunter2";
        let foreign = || io::Error::other(MARKER);
        for error in [
            lookup(PacFailureCause::Discovery(WpadFailure::Hostname(foreign()))),
            Error::ProxyTlsSetup(foreign()),
            Error::OriginTlsSetup(foreign()),
            Error::OriginTls(foreign()),
            Error::ProxyTls {
                source: foreign(),
                fault: ProxyTlsFault::Handshake,
            },
            Error::Io(foreign()),
            Error::Dial {
                target: DialTarget::Proxy,
                step: DialStep::Connect,
                source: DialError::Local(foreign()),
            },
            Error::LoginProvider(foreign().into()),
            Error::LoginDenied(foreign().into()),
            Error::NotReady(foreign()),
            Error::SystemRead(std::sync::Arc::new(Error::SettingsProgram {
                program: SettingsHelper::Nmcli,
                cause: SettingsProgramFailure::Spawn(foreign()),
            })),
            Error::KdeSettings(FileFailure::Read(foreign())),
            lookup(PacFailureCause::Discovery(WpadFailure::Lease(
                SettingsProgramFailure::Wait(foreign()),
            ))),
            lookup(PacFailureCause::Discovery(WpadFailure::Lease(
                SettingsProgramFailure::Reaped(foreign()),
            ))),
            lookup(PacFailureCause::Discovery(WpadFailure::Domain {
                file: Some(HostFile::ResolvConf),
                cause: FileFailure::Open(foreign()),
            })),
            lookup(PacFailureCause::Fetch(PacFetchFailure::File(
                FileFailure::Worker(WorkerFailure::Start(foreign())),
            ))),
            Error::MacOsSettings(MacOsSettingsFailure::Worker(
                WorkerFailure::Start(foreign()),
            )),
            Error::Script(ScriptFailure::WorkerStart(foreign())),
            lookup(PacFailureCause::Evaluate(ScriptFailure::WorkerStart(
                foreign(),
            ))),
            lookup(PacFailureCause::Native(NativePacFailure::Worker(
                WorkerFailure::Start(foreign()),
            ))),
        ] {
            let shown = format!("{error:?} {error:#?} {error}");
            assert!(!shown.contains(MARKER), "{shown}");
            assert!(std::error::Error::source(&error).is_some());
            let wrapped = io::Error::from(error);
            assert!(!format!("{wrapped:?}").contains(MARKER));
        }
        let known = Error::OriginTls(io::Error::other(straumr_tls::tls::Error::BadRecordMac));
        assert_eq!(
            known.tls(),
            Some((TlsPeer::Origin, &straumr_tls::tls::Error::BadRecordMac))
        );
        assert!(format!("{known:?}").contains("BadRecordMac"));
        let unowned = Error::Io(io::Error::other(straumr_tls::tls::Error::BadRecordMac));
        assert_eq!(unowned.tls(), None);
    }

    /// What the system said of a thread that it refused is at the end of the chain.
    #[test]
    fn a_refused_thread_keeps_its_cause() {
        let refused = || io::Error::other("no thread");
        let worker = || WorkerFailure::Start(refused());
        let native = || NativePacFailure::Worker(worker());
        for error in [
            Error::KdeSettings(FileFailure::Worker(worker())),
            Error::MacOsSettings(MacOsSettingsFailure::Worker(worker())),
            Error::SettingsProgram {
                program: SettingsHelper::Gsettings,
                cause: SettingsProgramFailure::Worker(worker()),
            },
            Error::Script(ScriptFailure::WorkerStart(refused())),
            lookup(PacFailureCause::Evaluate(ScriptFailure::WorkerStart(
                refused(),
            ))),
            lookup(PacFailureCause::Native(native())),
            lookup(PacFailureCause::Unreachable(PacUnreachable::Native(
                native(),
            ))),
        ] {
            let mut last: &(dyn std::error::Error + 'static) = &error;
            while let Some(source) = last.source() {
                last = source;
            }
            let system = last.downcast_ref::<io::Error>();
            let said = system.map(ToString::to_string);
            assert_eq!(said.as_deref(), Some("no thread"), "{error:?}");
        }
    }

    /// Each of them stands behind a name or a colon, and all are one sentence.
    #[test]
    fn a_failure_of_a_worker_reads_well_wherever_it_is() {
        let domain = |why| {
            lookup(PacFailureCause::Discovery(WpadFailure::Domain {
                file: Some(HostFile::ResolvConf),
                cause: FileFailure::Worker(why),
            }))
        };
        let chain = |error: &Error| {
            let cause = std::error::Error::source(error).unwrap();
            cause.to_string()
        };
        assert_eq!(
            chain(&domain(WorkerFailure::Capacity)),
            "discovery: the domain of this host cannot be read (/etc/resolv.conf got no turn, \
             as too many others are not over)"
        );
        let stopped = Error::KdeSettings(FileFailure::Worker(WorkerFailure::Stopped));
        assert_eq!(
            stopped.to_string(),
            "kioslaverc: was broken off, as its thread is gone"
        );
        let native = lookup(PacFailureCause::Native(NativePacFailure::Worker(
            WorkerFailure::Start(io::ErrorKind::WouldBlock.into()),
        )));
        assert_eq!(
            chain(&native),
            "the CFNetwork evaluation got no turn, as there was no thread for it"
        );
    }

    /// Whoever prints the chain reads nothing twice.
    #[test]
    fn a_message_does_not_repeat_its_source() {
        use straumr_http_core::PeerError;
        for error in [
            Error::InvalidConnect(UsageError::ReservedHeader),
            Error::Protocol(ProxyViolation::HttpResponse(PeerError::InvalidStatus)),
            Error::SystemRead(std::sync::Arc::new(Error::WinHttpSettings(5))),
            Error::KdeSettings(FileFailure::Read(io::ErrorKind::TimedOut.into())),
            Error::Entropy(straumr_crypto::rng::RngError::Unavailable),
            lookup(PacFailureCause::Unreachable(PacUnreachable::Native(
                NativePacFailure::WinHttp(12180),
            ))),
            lookup(PacFailureCause::Discovery(WpadFailure::Lease(
                SettingsProgramFailure::Spawn(io::ErrorKind::PermissionDenied.into()),
            ))),
            lookup(PacFailureCause::Discovery(WpadFailure::Domain {
                file: Some(HostFile::EtcHostname),
                cause: FileFailure::Read(io::ErrorKind::TimedOut.into()),
            })),
            #[cfg(feature = "pac")]
            lookup(PacFailureCause::Fetch(PacFetchFailure::Http(
                straumr_http::Error::from_dial(
                    straumr_http::ConnectStage::Dial,
                    DialError::Local(io::ErrorKind::AddrInUse.into()),
                ),
            ))),
            Error::Io(io::ErrorKind::BrokenPipe.into()),
            Error::Script(ScriptFailure::WorkerStart(io::ErrorKind::WouldBlock.into())),
            lookup(PacFailureCause::Native(NativePacFailure::Worker(
                WorkerFailure::Start(io::ErrorKind::WouldBlock.into()),
            ))),
        ] {
            let mut link: &dyn std::error::Error = &error;
            while let Some(source) = link.source() {
                let (this, below) = (link.to_string(), source.to_string());
                assert!(!this.contains(&below), "{this} / {below}");
                link = source;
            }
        }
    }
}
