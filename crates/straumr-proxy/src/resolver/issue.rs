//! What is wrong with a configuration, without any of its texts.
use crate::model::ProxyBypassList;
use crate::routing::Origin;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigOption {
    Settings,
    Environment,
    Refresh,
    SettingsFailureTtl,
    PacFailure,
    PacAutoLogon,
    LookupTimeout,
    HelperEnvironment,
    PacTls,
    PacTuning,
    DnsTimeout,
    Timeout,
}

/// A startup finding. Names are fixed by the crate. Ignored options and skipped
/// exceptions are advisory, and an invalid slot affects only targets selecting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigIssue {
    InvalidVariable(crate::routing::VariableProblem),
    SkippedBypass {
        source: ProxyBypassList,
        count: usize,
    },
    SkippedSystemBypass {
        origin: Origin,
        count: usize,
    },
    Unreadable(crate::routing::SystemProblem),
    EmptyRoutes,
    InvalidPacLocation,
    InlineScriptTooLong,
    MissingHelperPath,
    UnsupportedDesktop,
    Desktop(crate::error::DesktopIssue),
    MissingPacEngine,
    ZeroTimeout(ConfigOption),
    Ignored(ConfigOption),
    ShadowedLogins(usize),
}
