//! Structured observations of proxy operations.
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    EventSubject as Subject, Level,
    Level::{Debug, Error, Warn},
    Metadata as Meta,
};
impl ProxyRouteFailure {
    const fn diagnostic(self) -> (Level, Option<JudgementId>) {
        match self {
            Self::ProxyTls(cause) => cause.diagnostic(),
            Self::Internal => (Level::Error, None),
            Self::LocalTls(_)
            | Self::LocalSocket(_)
            | Self::Socket(_)
            | Self::LoginCapacity
            | Self::Entropy => (Level::Warn, None),
            Self::OriginUnreachable(_)
            | Self::ProxyUnreachable(_)
            | Self::NoRoute(_)
            | Self::Io(_)
            | Self::Timeout(_)
            | Self::AuthenticationRequired
            | Self::PasswordRejected { .. }
            | Self::HeaderRejected
            | Self::ExchangeRejected
            | Self::LoginDenied
            | Self::LoginProvider
            | Self::DigestRenewalExhausted { .. }
            | Self::DigestCountExhausted
            | Self::CannotCarry
            | Self::BlockingStream
            | Self::InvalidTarget
            | Self::InvalidCredentials
            | Self::UnsupportedLogin
            | Self::HttpRefusal(_)
            | Self::Socks4Refusal(_)
            | Self::Socks5Refusal(_)
            | Self::Closed
            | Self::Protocol
            | Self::Invalid
            | Self::Misuse => (Level::Debug, None),
        }
    }
}

straumr_diagnostics::events! {Event {
    /// A proxy that had been marked down has answered, if only with a connection or a refusal,
    /// and goes behind no other one for that any more. Once for each answer that ends it,
    /// however often [`ProxyMarkedDown`](Self::ProxyMarkedDown) came before. There can be a
    /// mark without this, since only so many proxies are remembered, and if both happen at
    /// the same time this can arrive first.
    ProxyAnsweredAgain {
        route: ProxyRoute,
    } => Meta::client(Debug, route.connection),
    /// An entry of a list of hosts that need no proxy cannot be read. Told when the list is
    /// taken into use, for each of them. For settings that are read again it is told anew, for
    /// each, only if anything about these entries is not as it was.
    ProxyBypassEntrySkipped {
        list: ProxyBypassList,
        /// The list says who does use the proxy. With an entry that cannot be read, everybody
        /// does.
        reversed: bool,
        /// Among the entries that are not empty, from 0.
        index: BypassIndex,
    } => Meta::new(Warn, None),
    /// Once per cached outcome, or per settings snapshot and stage for native engines.
    /// An independent WPAD load knows its search stage but may serve several settings sources.
    ProxyDiscovery {
        generation: DiscoveryGeneration,
        origin: Option<ProxySettingsOrigin>,
        stage: DiscoveryStage,
        /// Zero-based within the source, absent before a candidate exists.
        candidate: Option<CandidateIndex>,
        cause: DiscoveryCause,
        action: DiscoveryAction,
    } => Meta::new(
        if cause == DiscoveryCause::Empty {
            Debug
        } else {
            Warn
        },
        None,
    ),
    /// A settings helper started. Identify the directory by position only,
    /// since the path and other session variables can be private.
    ProxyHelperSelected {
        helper: HelperInvocation,
        pid: straumr_host::process::ProcessId,
        directory: HelperDirectoryIndex,
    } => Meta::new(Debug, Some(Subject::Helper(helper.number))),
    /// A program that knows proxy settings said that it failed, and that was taken for
    /// having nothing to say. What comes after it decides, which can be to go direct.
    ProxyHelperFailed {
        pid: straumr_host::process::ProcessId,
        helper: HelperInvocation,
        /// The exit code. `nmcli` ends with 8 if NetworkManager does not run.
        code: i32,
        exit: ProxyHelperExit,
    } => Meta::new(
        if exit == ProxyHelperExit::Inactive {
            Debug
        } else {
            Warn
        },
        Some(Subject::Helper(helper.number)),
    ),
    /// The program was not found, which was taken for the same.
    ProxyHelperMissing {
        helper: HelperInvocation,
    } => Meta::new(Warn, Some(Subject::Helper(helper.number))),
    /// A route has opened after others had failed. What the connection is for can still
    /// fail, such as TLS with the origin. A route that came first only because a proxy is
    /// passed over is not told of.
    ProxyFailedOver {
        route: ProxyRoute,
        /// So many routes failed before.
        failed: usize,
    } => Meta::client(Debug, route.connection),
    /// A login can make no further answer for its proxy, which has refused nothing.
    ProxyLoginExhausted { route: ProxyRoute, } => Meta::client(Debug,route.connection),
    /// Neither the proxy nor the wall clock provided a timestamp. The
    /// NTLM client used the Unix epoch.
    ProxyClockUnavailable => Meta::new(Warn, None),
    /// An open failed before it could attempt a route, possibly after
    /// earlier routes failed. It is a warning if this host could not do its part or had no
    /// place for it. Standalone settings and lookup calls are separate.
    ProxyLookupFailed {
        /// Absent for a route lookup before pool admission.
        connection: Option<ClientConnection>,
        cause: ProxyLookupFailure,
    } => {
        let level = match cause {
            ProxyLookupFailure::Internal => Error,
            ProxyLookupFailure::Capacity | ProxyLookupFailure::Host => Warn,
            ProxyLookupFailure::InvalidEnvironment
            | ProxyLookupFailure::InvalidSettings
            | ProxyLookupFailure::SettingsRead
            | ProxyLookupFailure::MissingEngine
            | ProxyLookupFailure::PacDiscovery
            | ProxyLookupFailure::PacFetch
            | ProxyLookupFailure::PacEvaluation
            | ProxyLookupFailure::PacNative
            | ProxyLookupFailure::EmptyRoutes
            | ProxyLookupFailure::InvalidTarget
            | ProxyLookupFailure::Timeout(_)
            | ProxyLookupFailure::BeforeNextRoute(_) => Debug,
        };
        connection.map_or(Meta::new(level, None), |id| Meta::client(level, id))
    },
    /// TLS with the origin failed over a route that was open. A policy that gives no session has
    /// no event of its own: nothing was tried then, and the caller has the error.
    ProxyOriginTlsFailed {
        route: ProxyRoute,
        cause: ProxyOriginTlsFailure,
    } => {
        let (level, id) = match cause {
            ProxyOriginTlsFailure::Failed(cause) => cause.diagnostic(),
            ProxyOriginTlsFailure::Timeout(_) => (Debug, None),
        };
        Meta::client(level, route.connection).judged(id)
    },
    /// A forwarded request received 407, even if returned as a response.
    /// A completed request need not have carried a login.
    ProxyForward407 {
        route: ProxyRoute,
        dispatch: ForwardDispatch,
    } => Meta::client(Debug, route.connection),
    /// The proxy could not be reached or did not answer. That is remembered for some minutes
    /// or until it answers, and proxies of the same list that are not down are preferred to it,
    /// unless a direct route is between them. Told when that begins
    /// for requests like the one that found out, and not for each that finds the same. It
    /// comes again if the proxy is still silent after that time, or for requests with more
    /// time.
    ProxyMarkedDown {
        route: ProxyRoute,
        cause: ProxyRouteFailure,
        /// No wait was long enough by itself, but several one after the other were. That
        /// counts for requests with about as much time for each route, or less.
        added_up: bool,
    } => Meta::client(Warn, route.connection).judged(cause.diagnostic().1),
    /// A PAC script was told less than it asked for, or was refused something. If it gave
    /// routes all the same, they can be others than it would give otherwise: many scripts
    /// take a name that cannot be looked up for one outside, and say `DIRECT`. Told once
    /// for each cause in one load of the script or one question to it, also if that failed.
    ProxyPacShortage {
        /// While the script was loaded, so that what it keeps from then can rest on this.
        loading: bool,
        cause: ProxyPacShortage,
    } => Meta::new(
        if cause == ProxyPacShortage::NamePending {
            Debug
        } else {
            Warn
        },
        None,
    ),
    /// A PAC script is not asked for this long.
    ProxyPacWorkerQuarantined {
        wait: std::time::Duration,
    } => Meta::new(Warn, None),
    /// Quarantine has no expiry.
    ProxyPacWorkerRetired => Meta::new(Warn, None),
    /// The supplied clock panicked. The next login may proceed immediately.
    ProxyPasswordBackoffSkipped { route: ProxyRoute, } => Meta::client(Debug,route.connection),
    /// A password got no verdict, and is not sent again for this long.
    ProxyPasswordBackoff {
        route: ProxyRoute,
        wait: std::time::Duration,
    } => Meta::client(Debug, route.connection),
    ProxyPasswordRefused { route: ProxyRoute, } => Meta::client(Warn,route.connection),
    ProxyRouteFailed {
        route: ProxyRoute,
        cause: ProxyRouteFailure,
    } => {
        let (level, id) = cause.diagnostic();
        Meta::client(level, route.connection).judged(id)
    },
    /// The settings of the system were read, and there is something new about them. The
    /// state says what kind of settings they are, and can be the same after a change.
    /// A source that could not be interpreted is a warning.
    ProxySettingsRead {
        news: ProxySettingsNews,
        state: ProxySettingsState,
    } => Meta::new(
        if matches!(state, ProxySettingsState::Unreadable(..)) {
            Warn
        } else {
            Debug
        },
        None,
    ),
    /// The settings of the system could not be read. Each way to fail is told once
    /// until they are read again.
    ProxySettingsReadFailed {
        /// Whose settings, or `Application` if its own reader failed.
        origin: ProxySettingsOrigin,
        cause: ProxySettingsFailure,
    } => Meta::new(Warn, None),
    /// While a tunnel was opened, the proxy of `route` was connected and no reply came from it
    /// for longer than `opened_by` then took to open a tunnel to the same target. That is
    /// remembered for this target, for which the other proxy can go first from now on. It
    /// does not say that the proxy is at fault, which is not marked down for it.
    ProxySilentForTarget {
        route: ProxyRoute,
        opened_by: ProxyRoute,
    } => Meta::client(Debug, route.connection),
    /// The connector has completed its side of TLS with an `https` proxy. Once for each such
    /// handshake, so several times for one route if a login needs a new connection.
    ///
    /// The route need not open. With TLS 1.3 the proxy can still refuse the client's certificate.
    /// It can refuse the login or the target, the time can be over, or another route can be used.
    /// This comes in no certain order with the events of other routes, nor with a
    /// [`ProxyRouteFailed`](Self::ProxyRouteFailed) of its own, and can arrive after the route was
    /// given up or the dial has ended.
    ProxyTlsEstablished {
        route: ProxyRoute,
        handshake: straumr_tls::tls::Negotiated,
    } => Meta::client(Debug, route.connection); handshake,
    ProxySspiCleanupFailed { operation:SspiCleanup, status:i32, } => Meta::new(Warn,None),
    /// No qualified host name was available for a domain search.
    ProxyWpadHostUnknown => Meta::new(Debug, None),
}}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_lookup_that_failed_here_warns() {
        use ProxyLookupFailure as Cause;
        for (cause, level) in [
            (Cause::Capacity, Warn),
            (Cause::Host, Warn),
            (Cause::Internal, Error),
            (Cause::PacFetch, Debug),
            (Cause::SettingsRead, Debug),
        ] {
            let connection = None;
            let event = Event::ProxyLookupFailed { connection, cause };
            assert_eq!(straumr_diagnostics::Event::new(event).level(), level);
        }
    }
}
