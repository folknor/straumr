//! Script discovery, transport and evaluation failures.
use super::{FileFailure, Says, SettingsHelper, SettingsProgramFailure, WorkerFailure};
#[cfg(feature = "pac")]
use std::sync::Arc;
use std::{fmt, io};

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
        index: crate::model::CandidateIndex,
    },
    /// The host `wpad` in a domain of this machine.
    Guess {
        /// Zero for the nearest domain, and one more for each parent.
        index: crate::model::CandidateIndex,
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

/// `ERROR_WINHTTP_AUTODETECTION_FAILED`: a search of WinHTTP that found no script.
pub(crate) const WINHTTP_FOUND_NO_SCRIPT: u32 = 12180;

/// How it is known that a script cannot be reached.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum PacUnreachable {
    /// The request for it got no connection, or that ended without a word.
    #[cfg(feature = "pac")]
    Http(Arc<straumr_http::Error>),
    /// WinHTTP reported a connection failure reaching the script, or that its search
    /// found none (12180).
    WinHttp(u32),
    /// A host resolution or connection error from CFNetwork.
    CfNetwork {
        domain: NativeErrorDomain,
        code: isize,
    },
}

impl PacFailureCause {
    /// What became of the HTTP request for the script, if that is what failed. Its
    /// [`origin`](straumr_http::Error::origin) is left out.
    #[cfg(feature = "pac")]
    pub fn http(&self) -> Option<&straumr_http::Error> {
        match self {
            Self::Unreachable(PacUnreachable::Http(error)) => Some(error.as_ref()),
            #[cfg(feature = "pac")]
            Self::Fetch(PacFetchFailure::Http(error)) => Some(error),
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
            Self::Unreachable(PacUnreachable::WinHttp(code)) => {
                write!(f, "the script cannot be reached (WinHTTP code {code})")
            }
            Self::Unreachable(PacUnreachable::CfNetwork { domain, code }) => {
                write!(
                    f,
                    "the script cannot be reached (CFNetwork {domain:?} error {code})"
                )
            }
            Self::Discovery(why) => write!(f, "discovery: {why}"),
            Self::Fetch(why) => write!(f, "fetch: {why}"),
            Self::Evaluate(why) => write!(f, "evaluation: {why}"),
            Self::Native(why) => why.fmt(f),
        }
    }
}

impl std::error::Error for PacFailureCause
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            #[cfg(feature = "pac")]
            Self::Unreachable(PacUnreachable::Http(error)) => Some(error.as_ref()),
            #[cfg(feature = "pac")]
            Self::Fetch(PacFetchFailure::Http(error)) => Some(error),
            Self::Discovery(WpadFailure::Hostname(error)) => Some(error),
            Self::Discovery(WpadFailure::Lease(why)) => why.source(),
            Self::Discovery(WpadFailure::Domain { cause, .. })
            | Self::Fetch(PacFetchFailure::File(cause)) => cause.source(),
            Self::Evaluate(why) => why.source(),
            Self::Native(why) => why.source(),
            Self::Unreachable(_) => None,
            Self::Fetch(_) => None,
        }
    }
}
impl straumr_base::QuotesNobody for PacFailureCause {}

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
    /// That of a thread: of the script, or of one that would have loaded or asked it. It is
    /// [`WorkerFailure::Stopped`] also after a panic in it, be that of the engine or of a clock
    /// of yours. The next question begins the script anew then.
    Worker(WorkerFailure),
    /// A standalone inline script was given discovery or download callbacks.
    DiscoveryInputs,
    /// An exception that a function of this host threw ended the load or the question. The script
    /// went over what one of them may ask for, or this host could not do what it asked for, such
    /// as looking up a name.
    Shortage(crate::model::ProxyPacShortage),
    /// While it was loaded the script had to do without something, and then it did not load.
    /// Whether that is why, and whether it works, is not known. The event `ProxyPacShortage` says what it was.
    Inconclusive,
    ExecutionLimit,
    /// The engine failed, and says so itself.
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
    pub(super) fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Worker(why) => why.source(),
            _ => None,
        }
    }
}
impl fmt::Debug for ScriptFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Worker(why) => return f.debug_tuple("Worker").field(why).finish(),
            Self::Shortage(cause) => return f.debug_tuple("Shortage").field(cause).finish(),
            Self::DoesNotLoad { at } => {
                return f.debug_struct("DoesNotLoad").field("at", at).finish();
            }
            Self::Threw { at } => return f.debug_struct("Threw").field("at", at).finish(),
            Self::TooLong => "TooLong",
            Self::BudgetSpent => "BudgetSpent",
            Self::Quarantined => "Quarantined",
            Self::NoAnswer => "NoAnswer",
            Self::LoadTimeout => "LoadTimeout",
            Self::DiscoveryInputs => "DiscoveryInputs",
            Self::Inconclusive => "Inconclusive",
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
            Self::DiscoveryInputs => (
                "hostname and fetch_resolver require resolver-managed PAC discovery or fetching",
                None,
            ),
            Self::Worker(why) => return write!(f, "the script {why}"),
            Self::Shortage(crate::model::ProxyPacShortage::WorkLimit) => {
                ("the script asked this host for too much", None)
            }
            Self::Shortage(_) => ("this host could not do what the script asked for", None),
            Self::Inconclusive => ("the script did not load without what it lacked", None),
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
            Self::Hostname(e) => f
                .debug_tuple("Hostname")
                .field(&straumr_base::Shown::new(e))
                .finish(),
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
                SettingsHelper::LEASE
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

/// Where discovery reads the name and the domain of this host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostFile {
    KernelHostname,
    EtcHostname,
    ResolvConf,
}

impl HostFile {
    pub(crate) fn path(self) -> &'static std::path::Path {
        std::path::Path::new(match self {
            Self::KernelHostname => "/proc/sys/kernel/hostname",
            Self::EtcHostname => "/etc/hostname",
            Self::ResolvConf => "/etc/resolv.conf",
        })
    }
}
impl fmt::Display for HostFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.path().display().fmt(f)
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
    /// [`Connect`](straumr_http::ErrorKind::Connect), over a [`DialError::Silent`](straumr_dial::socket::DialError::Silent).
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
    /// CFNetwork was asked, and what would have brought its answer is gone.
    CfNetworkCallbackLost,
    /// What CFNetwork is given or what it answers could not be copied to or from Core Foundation,
    /// most likely for want of memory.
    CoreFoundationCopy,
    /// CFNetwork reported this error. Some of its codes do not say whether the
    /// script could not be loaded or failed when it ran.
    CfNetwork {
        domain: NativeErrorDomain,
        code: isize,
    },
    /// The wait for CFNetwork's answer ran out of time.
    CfNetworkWait,
    ScriptLocation,
    /// That of a thread that asks the engine.
    Worker(WorkerFailure),
}
impl NativePacFailure {
    pub(super) fn says(&self) -> Says {
        match self {
            Self::Worker(why) => why.says(),
            Self::WinHttpWait | Self::CfNetworkWait => Says::Time,
            Self::WinHttpStart(_)
            | Self::WinHttpCallbackLost
            | Self::CfNetworkCallbackLost
            | Self::CoreFoundationCopy => Says::Host,
            Self::ScriptLocation
            | Self::WinHttp(_)
            | Self::CfNetwork { .. }
            | Self::NoCfNetworkAnswer => Says::Source,
        }
    }
    pub(super) fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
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
            Self::CfNetworkCallbackLost => "CfNetworkCallbackLost",
            Self::CoreFoundationCopy => "CoreFoundationCopy",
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
            Self::CfNetworkCallbackLost => f.write_str("the answer of CFNetwork was lost"),
            Self::CoreFoundationCopy => {
                f.write_str("a text could not be copied to or from Core Foundation")
            }
            Self::CfNetwork { domain, code } => write!(
                f,
                "CFNetwork could not run the script ({domain:?} error {code})"
            ),
            Self::CfNetworkWait => f.write_str("CFNetwork evaluation timed out"),
            Self::ScriptLocation => f.write_str("script location"),
            Self::Worker(why) => write!(f, "the evaluation by the system {why}"),
        }
    }
}
