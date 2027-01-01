//! Types shared by proxy operations and their reports.
use crate::socks::{Socks4Reply, Socks5Reply};
use straumr_base::ids::*;
use straumr_host::failure::SocketFailure;
use straumr_tls::model::TlsCause;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpStatusCode(pub u16);

/// Zero-based position in resolver order, including direct routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutePosition {
    index: usize,
    count: std::num::NonZeroUsize,
}

impl RoutePosition {
    pub fn new(index: usize, count: usize) -> Option<Self> {
        if index >= count {
            return None;
        }
        Some(Self {
            index,
            count: std::num::NonZeroUsize::new(count)?,
        })
    }
    pub fn index(self) -> usize {
        self.index
    }
    pub fn count(self) -> usize {
        self.count.get()
    }
}

/// What the transport had accepted when the proxy replied with 407.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardDispatch {
    NotSent,
    MaybeSent,
    Sent(ForwardLogin),
}

/// Evidence about credentials on a fully dispatched forwarded request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardLogin {
    Anonymous,
    Inconclusive,
    Refused,
    Exhausted,
}

/// A route by its place in the list that this connection got, which is the resolver's
/// order and not the one in which routes are tried. Another target can have another list, so
/// this does not say which proxy it is beyond that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyRoute {
    /// The connection that is opened, whichever route it takes in the end. An HTTP client and the
    /// diagnostics of whatever goes over it use the same number.
    pub connection: ClientConnection,
    pub position: RoutePosition,
    /// `None` for a direct route.
    pub proxy: Option<ProxyScheme>,
}

/// How a proxy is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyScheme {
    Http,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Socks5h,
}

/// Whose list of hosts that need no proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyBypassList {
    /// `ProxyConfig::no_proxy` of the application.
    Config,
    /// `NO_PROXY`, in either spelling.
    Environment,
    System(ProxySettingsOrigin),
}

/// What the system reader returned, without addresses or script contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxySettingsState {
    /// No source supplied settings.
    Absent,
    /// The source supplied no proxy or script.
    Direct(ProxySettingsOrigin),
    /// The source itself could not be interpreted.
    Unreadable(ProxySettingsOrigin, ProxySourceProblem),
    /// Which settings are present, including unreadable individual entries.
    Configured {
        origin: ProxySettingsOrigin,
        detect: bool,
        script: bool,
        proxies: bool,
    },
}

/// Redacted reason the source could not be interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxySourceProblem {
    Encoding,
    Malformed,
    Invalid,
    Unsupported,
}

/// What is new about the settings of the system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySettingsNews {
    /// They were not read before.
    First,
    /// Anything about them is not as it was when they were last read.
    Changed,
    /// They are as they were before reading them failed.
    Recovered,
}

/// Why settings could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySettingsFailure {
    /// The program that knows them could not be started.
    Spawn(straumr_base::IoCode),
    /// There was no thread for it.
    WorkerStart(straumr_base::IoCode),
    /// The thread that read them is gone.
    Stopped,
    /// Too many other reads are not over yet.
    ReaderCapacity,
    Deadline,
    Io(straumr_base::IoCode),
    /// Something else in this program has reaped the one that knows them, or `SIGCHLD` is
    /// ignored, so nobody can tell how that one ended.
    Reaped(straumr_base::IoCode),
    TooLong,
    /// What was read makes no sense.
    Unreadable,
    /// A text could not be copied to or from Core Foundation, most likely for want of memory.
    CoreFoundationCopy,
    /// The program ended with this code, or by a signal if there is none.
    Exit(Option<i32>),
    /// The code of Windows or macOS.
    System(i64),
    /// An error that a reader of the application made up.
    Other,
}

/// Where the selected proxy settings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxySettingsOrigin {
    Windows,
    MacOs,
    /// The settings that GNOME, MATE and others share.
    Gnome,
    Kde,
    NetworkManager,
    Application,
}

/// A resource released by Windows integrated proxy login.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SspiCleanup {
    FreeContextBuffer,
    DeleteSecurityContext,
    FreeCredentialsHandle,
}

/// What a program of the system was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyHelperQuery {
    /// The settings that GNOME, MATE and others share, by `gsettings`.
    GnomeSettings,
    /// Those of the active connections, by `nmcli`.
    NetworkManagerSettings,
    /// Where the DHCP lease says that the PAC script is, by `nmcli`.
    NetworkManagerLease,
}

/// How a helper terminated, before any partial output is interpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyHelperExit {
    Success,
    Inactive,
    WarnedAbsence,
    Vanished,
    Failed,
}
impl ProxyHelperQuery {
    pub const fn exit(self, code: Option<i32>) -> ProxyHelperExit {
        use ProxyHelperExit::*;
        match (self, code) {
            (_, Some(0)) => Success,
            (Self::NetworkManagerLease | Self::NetworkManagerSettings, Some(8)) => Inactive,
            (Self::NetworkManagerSettings, Some(10)) => Vanished,
            // Missing schema or message bus. Neither program has a
            // dedicated exit code for this case.
            (_, Some(1)) => WarnedAbsence,
            _ => Failed,
        }
    }
}

/// What a PAC script had to do without.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyPacShortage {
    /// The system's resolver did not answer in time. To the script the name does not exist.
    NameTimeout,
    /// The same for a name that was asked for earlier. The resolver is still at it, and
    /// nobody waited for it again.
    NamePending,
    /// The lookup failed for a reason of this host, such as too many open files, or ended without
    /// a result. The script got an exception.
    NameLookup,
    /// The resolver could not say anything about the name, as when no name server answers.
    /// To the script the name does not exist, and it is asked for again after a pause.
    NameUnavailable,
    /// No lookup began, since as many as there may be are not over yet. The script got an
    /// exception.
    NameCapacity,
    /// No lookup began for want of a thread. The script got an exception.
    NameThread,
    /// This host could not say which address of its own it would use.
    OwnAddress,
    /// The script asked for more work, or for more names, than one load or question may. It
    /// got an exception.
    WorkLimit,
}

/// Whose deadline ended a wait, and whether just this route's share expired.
/// Ties belong to the connector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyLimit {
    Connector,
    Caller,
    ConnectorShare,
    CallerShare,
}
impl ProxyLimit {
    pub fn share(self) -> Self {
        match self {
            Self::Connector | Self::ConnectorShare => Self::ConnectorShare,
            Self::Caller | Self::CallerShare => Self::CallerShare,
        }
    }
}

/// Why an open could not select a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyLookupFailure {
    Capacity,
    /// This host could not do its part, at whichever step. It had no thread for it or lost one,
    /// was out of descriptors or memory, or an engine here failed by itself, for example.
    Host,
    InvalidEnvironment,
    InvalidSettings,
    SettingsRead,
    MissingEngine,
    PacDiscovery,
    PacFetch,
    PacEvaluation,
    PacNative,
    EmptyRoutes,
    InvalidTarget,
    Internal,
    Timeout(ProxyLimit),
    BeforeNextRoute(ProxyLimit),
}

/// Failure reported for one proxy route attempt. Settings and PAC lookups come before
/// the first attempt, and TLS with the origin comes after the route was taken, so
/// neither fails a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyRouteFailure {
    OriginUnreachable(straumr_base::IoCode),
    ProxyUnreachable(straumr_base::IoCode),
    /// This host can use no address of whom it had to reach. It says nothing about
    /// them.
    NoRoute(straumr_base::IoCode),
    /// This side could not make, set up or look up for a socket.
    LocalSocket(straumr_base::IoCode),
    Socket(SocketFailure),
    Io(straumr_base::IoCode),
    Timeout(ProxyLimit),
    ProxyTls(TlsCause),
    /// This host could not prepare the TLS session.
    LocalTls(straumr_base::IoCode),
    AuthenticationRequired,
    PasswordRejected {
        remembered: bool,
    },
    HeaderRejected,
    ExchangeRejected,
    LoginDenied,
    LoginProvider,
    DigestRenewalExhausted {
        remembered: bool,
    },
    DigestCountExhausted,
    CannotCarry,
    BlockingStream,
    InvalidTarget,
    InvalidCredentials,
    UnsupportedLogin,
    HttpRefusal(HttpStatusCode),
    /// The reply code of a SOCKS proxy, whose meaning depends on the version.
    Socks4Refusal(Socks4Reply),
    Socks5Refusal(Socks5Reply),
    Closed,
    Protocol,
    /// A target, a setting or a credential that cannot be used.
    Invalid,
    LoginCapacity,
    Entropy,
    /// A handshake driven against its contract.
    Misuse,
    Internal,
}

/// Why there is no TLS with an origin over a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProxyOriginTlsFailure {
    /// The time for the connection was over.
    Timeout(ProxyLimit),
    Failed(TlsCause),
}

/// What the resolver was trying when a script did not supply routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoveryStage {
    Automatic,
    Named,
    Hostname,
    Domain,
    LeaseRead,
    LeaseFetch,
    GuessFetch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoveryCause {
    Empty,
    MissingEngine,
    WinHttp,
    CfNetwork,
    Unreachable,
    Input,
    Location,
    Deadline,
    File,
    Status(HttpStatusCode),
    Redirect,
    Content,
    Http,
    Evaluation,
    Native,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoveryAction {
    TryNamed,
    UseManualSettings,
    Fail,
}
/// One launch attempt, stable across delayed reap reports and PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HelperInvocation {
    pub query: ProxyHelperQuery,
    pub number: HelperId,
}
impl HelperInvocation {
    pub fn new(query: ProxyHelperQuery) -> Self {
        Self {
            query,
            number: HelperId::next(),
        }
    }
}

straumr_base::positions!(
    /// Zero-based position among nonempty bypass entries.
    BypassIndex: usize
);
straumr_base::positions!(
    /// Zero-based position among absolute directories in the helper PATH.
    HelperDirectoryIndex: usize
);
straumr_base::positions!(
    /// Zero-based candidate within a WPAD source.
    CandidateIndex: usize
);
straumr_base::positions!(
    /// Zero-based position in a PAC result.
    PacEntryIndex: usize
);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_route_must_belong_to_its_list() {
        assert!(RoutePosition::new(0, 0).is_none());
        assert!(RoutePosition::new(2, 2).is_none());
        assert_eq!(RoutePosition::new(1, 2).unwrap().index(), 1);
    }

    #[test]
    fn proxy_helper_exits_depend_on_the_query() {
        use ProxyHelperExit::*;
        use ProxyHelperQuery::*;
        for (query, expected) in [
            (
                GnomeSettings,
                [Success, WarnedAbsence, Failed, Failed, Failed, Failed],
            ),
            (
                NetworkManagerSettings,
                [Success, WarnedAbsence, Failed, Inactive, Vanished, Failed],
            ),
            (
                NetworkManagerLease,
                [Success, WarnedAbsence, Failed, Inactive, Failed, Failed],
            ),
        ] {
            assert_eq!(
                [Some(0), Some(1), Some(2), Some(8), Some(10), None].map(|c| query.exit(c)),
                expected
            );
        }
    }
}
