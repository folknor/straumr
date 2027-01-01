//! What the end of an attempt, or of its turn, allows and says. Nothing here knows a clock or a
//! lock, or acts on the answer.
//!
//! Two questions are asked of the same [`Standing`], and neither answer follows from the other.
//! A proxy whose TLS broke off after its first byte is held to be down, and no other route may be
//! tried. One that this host has no route to is passed over, and nothing is held against it.
#[cfg(test)]
use crate::error::HandshakeError as H;
use crate::error::{Retry, RouteError as Error};
use std::time::Duration;
#[cfg(test)]
use straumr_dial::socket::DialError;

/// How far the proxy had come. It only ever goes forward: across cancellation, reconnects and
/// retries of SOCKS addresses.
///
/// `TlsAnswered` is of proxies with TLS and `ProxyReady` of those without, so an attempt has one
/// of them at most. A proxy with TLS is `Answered` once that is there. If it became `ProxyReady`,
/// its first byte would be forgotten, and with it that no other route may be tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub(super) enum Reach {
    #[default]
    NotStarted,
    Dialing,
    /// It took the connection. It need not have said anything.
    ProxyReady,
    /// A byte came from the proxy, and its TLS is not there yet.
    TlsAnswered,
    Answered,
}

/// What a proxy is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Asked {
    Tunnel,
    Forward,
}

/// What an attempt was waiting on when its time ran out. Unlike `Reach`, this
/// goes back and forth: a reconnect prepares its TLS session again after an
/// answer. A deadline that ends a wait on this side (a login permit, a login
/// provider, loading the TLS roots) says nothing about whether the proxy
/// can be reached, so it never lets the next route be tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WaitPhase {
    Local,
    /// Addresses of the peer, of which some were never tried. The next route
    /// can be tried, but one of the others might have answered.
    PartialDial,
    /// Name service can use a route's share without ever trying the peer.
    Resolver,
    Network,
}

/// What an attempt says against its proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Evidence {
    Nothing,
    /// The proxy could not be reached.
    Failed,
    /// The proxy itself did not answer for so long.
    Silent(Duration),
    /// It took the connection, and then nothing came in answer to the request for so
    /// long. Any proxy is silent while it waits for an origin that is.
    Unanswered(Duration),
}

/// What there is to know of an attempt beside its error, at the moment that is judged.
#[derive(Clone, Copy, Debug)]
pub(super) struct Standing {
    pub reach: Reach,
    pub asked: Option<Asked>,
    /// The proxy has refused another address of the origin.
    pub refusal: Option<crate::socks::SocksReply>,
    /// What was waited on. It counts only for a timeout, as `waited` does: every other error
    /// names its own cause.
    pub phase: WaitPhase,
    /// For how long.
    pub waited: Duration,
}

impl Standing {
    /// Whether the next route may be tried after this.
    ///
    /// Before dialing, SOCKS 4 can turn out to have no way to address this target.
    /// That rules out this route alone and says nothing about the proxy's health.
    /// Otherwise the proxy must have been unreachable, silent or disconnected
    /// before its first byte, including during TLS. Any answer is final, even
    /// a refusal or a malformed reply. Local failures in socket setup, TLS
    /// setup or a wait on this side are final too.
    pub fn leaves_next(&self, error: &Error) -> bool {
        if self.refusal.is_some() || matches!(self.reach, Reach::TlsAnswered | Reach::Answered) {
            return false;
        }
        match error.assess().retry {
            Retry::CannotCarry => self.reach == Reach::NotStarted,
            Retry::Timeout => self.phase != WaitPhase::Local,
            Retry::Unreachable | Retry::Inconclusive => true,
            Retry::Final => false,
        }
    }

    /// What this says against the proxy, for an attempt that had one.
    ///
    /// It is down if it could not be reached or was silent for long enough while it was dialled,
    /// before its TLS was there, or before SOCKS 5 had greeted. It is not for want of a route from
    /// this host, nor if some of its addresses were never tried.
    ///
    /// Once an `http`, `socks4` or `socks4a` proxy has taken the connection, its silence can be
    /// that of the origin, and counts for that target alone. If it closes without a word then, it
    /// is not held to be silent, however long that took: it can be its way to refuse this target.
    pub fn evidence(&self, error: &Error) -> Evidence {
        let timeout = match error.assess().retry {
            Retry::Final | Retry::CannotCarry | Retry::Inconclusive => return Evidence::Nothing,
            Retry::Timeout => true,
            Retry::Unreachable => false,
        };
        match self.reach {
            Reach::Dialing | Reach::TlsAnswered if !timeout => Evidence::Failed,
            _ if !timeout || self.phase != WaitPhase::Network => Evidence::Nothing,
            Reach::Dialing | Reach::TlsAnswered => Evidence::Silent(self.waited),
            Reach::ProxyReady => Evidence::Unanswered(self.waited),
            Reach::NotStarted | Reach::Answered => Evidence::Nothing,
        }
    }
}

/// The error to report for an attempt. That the proxy has refused another address of the origin is
/// worth more than its silence after that.
pub(super) fn told(error: Error, refusal: Option<Error>) -> Error {
    refusal.filter(|_| error.unreachable()).unwrap_or(error)
}

#[cfg(test)]
pub(super) mod cases {
    use super::*;
    use crate::SocksReply;
    use crate::{DialStep, DialTarget, RouteStep, TimeLimit};

    pub const WAITED: Duration = Duration::from_millis(700);
    pub fn timed_out() -> Error {
        Error::Timeout {
            step: RouteStep::Handshake,
            limit: TimeLimit::Connector,
            waiting: None,
        }
    }
    pub fn failed_dial(target: DialTarget, source: DialError) -> Error {
        Error::Dial {
            target,
            step: DialStep::Connect,
            source: crate::DialFailure::new(source),
        }
    }
    pub fn proxy_dial(source: DialError) -> Error {
        failed_dial(DialTarget::Proxy, source)
    }
    pub fn origin_dial(source: DialError) -> Error {
        failed_dial(DialTarget::Origin, source)
    }
    pub fn socks(code: u8) -> Error {
        Error::Handshake(H::Socks(SocksReply::V5(
            crate::Socks5Reply::decode(code).unwrap_err(),
        )))
    }
    pub fn at(reach: Reach, phase: WaitPhase) -> Standing {
        Standing {
            reach,
            asked: None,
            refusal: None,
            phase,
            waited: WAITED,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{cases::*, *};
    use std::io;

    const REACHES: [Reach; 5] = [
        Reach::NotStarted,
        Reach::Dialing,
        Reach::TlsAnswered,
        Reach::ProxyReady,
        Reach::Answered,
    ];

    #[test]
    fn the_next_route_and_the_evidence_have_distinct_thresholds() {
        use Evidence::{Failed, Nothing, Silent, Unanswered};
        use Reach::*;
        for (reach, next, silence, closed) in [
            (NotStarted, true, Nothing, Nothing),
            (Dialing, true, Silent(WAITED), Failed),
            (TlsAnswered, false, Silent(WAITED), Failed),
            (ProxyReady, true, Unanswered(WAITED), Nothing),
            (Answered, false, Nothing, Nothing),
        ] {
            let standing = at(reach, WaitPhase::Network);
            for error in [timed_out(), Error::Handshake(H::Closed)] {
                assert_eq!(standing.leaves_next(&error), next, "{reach:?}");
            }
            assert_eq!(standing.evidence(&timed_out()), silence);
            assert_eq!(standing.evidence(&Error::Handshake(H::Closed)), closed);
            let refused = Error::Handshake(H::AuthenticationRejected { remembered: false });
            assert_eq!(standing.evidence(&refused), Nothing);
            assert!(!standing.leaves_next(&refused));
        }
    }

    #[test]
    fn only_the_undialled_address_mismatch_leaves_another_route() {
        use crate::Incompatibility::{Ipv6ThroughSocks4, ProviderScheme};
        let mismatch = Error::Handshake(H::Unsupported(Ipv6ThroughSocks4));
        for reach in REACHES {
            let mut standing = at(reach, WaitPhase::Local);
            assert_eq!(standing.leaves_next(&mismatch), reach == Reach::NotStarted);
            assert_eq!(standing.evidence(&mismatch), Evidence::Nothing);
            assert!(!standing.leaves_next(&Error::Handshake(H::Unsupported(ProviderScheme))));
            standing.refusal = Some(crate::SocksReply::V5(
                crate::Socks5Reply::decode(3).unwrap_err(),
            ));
            assert!(!standing.leaves_next(&mismatch));
        }
    }

    /// A deadline that ended a wait on this side is final and leaves the
    /// proxy's health alone, at every stage. The phase is the timeout's only: an
    /// error that names its own cause is judged by it.
    #[test]
    fn a_local_wait_that_times_out_is_final() {
        for reach in REACHES {
            let standing = at(reach, WaitPhase::Local);
            assert!(!standing.leaves_next(&timed_out()));
            assert_eq!(standing.evidence(&timed_out()), Evidence::Nothing);
            let network = at(reach, WaitPhase::Network);
            let closed = |standing: Standing| {
                let error = Error::Handshake(H::Closed);
                (standing.leaves_next(&error), standing.evidence(&error))
            };
            assert_eq!(closed(standing), closed(network));
        }
    }

    /// Whatever comes after a refusal, no other route is tried, and the refusal is told unless
    /// the proxy has said something else since.
    #[test]
    fn a_refusal_outlasts_the_silence_after_it() {
        for reach in REACHES {
            for phase in [
                WaitPhase::Local,
                WaitPhase::Resolver,
                WaitPhase::PartialDial,
                WaitPhase::Network,
            ] {
                let standing = Standing {
                    refusal: Some(crate::SocksReply::V5(
                        crate::Socks5Reply::decode(3).unwrap_err(),
                    )),
                    ..at(reach, phase)
                };
                assert!(!standing.leaves_next(&timed_out()));
                assert!(!standing.leaves_next(&Error::Handshake(H::Closed)));
            }
        }
        let no_route = proxy_dial(DialError::NoRoute(io::ErrorKind::Other.into()));
        for silence in [timed_out(), Error::Handshake(H::Closed), no_route] {
            let error = told(silence, Some(socks(3)));
            assert!(matches!(error, Error::Handshake(H::Socks(reply)) if reply.code() == 3));
        }
        let error = told(socks(5), Some(socks(3)));
        assert!(matches!(error, Error::Handshake(H::Socks(reply)) if reply.code() == 5));
        assert!(matches!(
            told(Error::Handshake(H::Closed), None),
            Error::Handshake(H::Closed)
        ));
    }

    /// A failure to dial on this side is final, on a direct route too. A
    /// proxy this host has no route to is passed over, not marked down, and
    /// what an earlier connection to it heard still counts.
    #[test]
    fn dial_failures_route_by_whose_they_are() {
        let io = || io::Error::from(io::ErrorKind::Other);
        for (dialled, next, evidence) in [
            (DialError::Local as fn(_) -> _, false, Evidence::Nothing),
            (DialError::NoRoute, true, Evidence::Nothing),
            (DialError::UnknownName, true, Evidence::Nothing),
            (DialError::Unreachable, true, Evidence::Failed),
            (DialError::Silent, true, Evidence::Failed),
        ] {
            let dialing = at(Reach::Dialing, WaitPhase::Network);
            let answered = at(Reach::Answered, WaitPhase::Network);
            let error = proxy_dial(dialled(io()));
            assert_eq!(dialing.evidence(&error), evidence);
            assert_eq!(dialing.leaves_next(&error), next);
            assert!(!answered.leaves_next(&error));
            assert_eq!(dialing.leaves_next(&origin_dial(dialled(io()))), next);
        }
        // An address that was dropped to make room for later ones might have answered.
        let dialing = at(Reach::Dialing, WaitPhase::Network);
        let retired = proxy_dial(DialError::Retired);
        assert_eq!(dialing.evidence(&retired), Evidence::Nothing);
        assert!(dialing.leaves_next(&retired));
        assert!(!at(Reach::Answered, WaitPhase::Network).leaves_next(&retired));
    }

    /// Only the transport's failures lets the next route be tried: a setting
    /// that cannot be used, a certificate, and a handshake that went wrong on
    /// either side are final, and only the transport marks the proxy down.
    #[test]
    fn proxy_tls_faults_route_by_where_they_came_from() {
        use crate::ProxyTlsFault::*;
        let broken = || io::Error::from(io::ErrorKind::ConnectionReset);
        let tls = |fault| Error::ProxyTls {
            source: broken(),
            fault,
        };
        for (error, next) in [
            (tls(Transport), true),
            (tls(Certificate), false),
            (tls(Handshake), false),
            (
                Error::ProxyTlsSetup(straumr_dial::TlsSetupError::Factory(broken()).into()),
                false,
            ),
        ] {
            let standing = at(Reach::Dialing, WaitPhase::Network);
            let expected = if next {
                Evidence::Failed
            } else {
                Evidence::Nothing
            };
            assert_eq!(standing.evidence(&error), expected);
            assert_eq!(standing.leaves_next(&error), next);
        }
    }
}
