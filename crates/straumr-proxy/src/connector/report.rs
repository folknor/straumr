//! What the diagnostics are told of a search and of its routes.
use crate::{ConnectError, DialTarget, Error, FailedRoute, Route, TimeLimit, socket::DialError};
use std::{io, sync::Arc};
use straumr_diagnostics::{ClientConnection, Event, ProxyRoute, report};

use crate::error::{Failure, Lookup, RouteFault};
use straumr_diagnostics::{ProxyLookupFailure, ProxyRouteFailure};

pub(super) struct SelectionFailure {
    error: Error,
    cause: ProxyLookupFailure,
    earlier: Vec<FailedRoute>,
}
impl SelectionFailure {
    pub fn lookup(error: Error) -> Self {
        Self::new(error, None)
    }
    pub fn new(error: Error, earlier: Option<Vec<FailedRoute>>) -> Self {
        use crate::PacFailureCause as Pac;
        use ProxyLookupFailure as Cause;
        let cause = match error.failure() {
            Failure::Timeout(_, limit, shared_out) => Cause::Timeout {
                caller: limit == TimeLimit::Caller,
                shared_out,
                routes_known: earlier.is_some(),
            },
            Failure::Invalid(crate::InvalidInput::EmptyRouteList) => Cause::EmptyRoutes,
            Failure::Invalid(_) => Cause::InvalidTarget,
            Failure::Internal => Cause::Internal,
            Failure::Lookup(reason) => match reason {
                Lookup::Environment => Cause::InvalidEnvironment,
                Lookup::System => Cause::InvalidSettings,
                Lookup::Capacity => Cause::Capacity,
                Lookup::Read => Cause::SettingsRead,
                Lookup::Missing => Cause::MissingEngine,
                Lookup::Script => Cause::PacEvaluation,
                Lookup::Pac(pac) => match pac {
                    Pac::Discovery(_) => Cause::PacDiscovery,
                    Pac::Fetch(_) | Pac::Unreachable(_) => Cause::PacFetch,
                    Pac::Native(_) => Cause::PacNative,
                    Pac::Evaluate(_) => Cause::PacEvaluation,
                },
            },
            Failure::Route(_) | Failure::Origin(_) => Cause::Other,
        };
        Self {
            error,
            cause,
            earlier: earlier.unwrap_or_default(),
        }
    }
    pub fn report(self, connection: Option<ClientConnection>) -> ConnectError {
        report!(Event::ProxyLookupFailed {
            connection,
            cause: self.cause
        });
        ConnectError::new(self.error, None, Arc::new(self.earlier))
    }
}

/// How an event names the route at `index`, for this connection.
pub(super) fn place(connection: ClientConnection, routes: &[Route], index: usize) -> ProxyRoute {
    ProxyRoute {
        connection,
        position: straumr_diagnostics::RoutePosition::new(index, routes.len()).unwrap(),
        proxy: match &routes[index] {
            Route::Direct => None,
            Route::Proxy(proxy) => Some(proxy.scheme().into()),
        },
    }
}

pub(super) fn route_failure(error: &Error) -> Option<straumr_diagnostics::ProxyRouteFailure> {
    use straumr_diagnostics::ProxyRouteFailure as Cause;
    match error.failure() {
        Failure::Route(route) => Some(route_failure_cause(route)),
        Failure::Invalid(_) => Some(Cause::Invalid),
        Failure::Internal => Some(Cause::Internal),
        Failure::Timeout(..) => Some(Cause::Timeout),
        Failure::Lookup(_) | Failure::Origin(_) => None,
    }
}
fn route_failure_cause(fault: RouteFault<'_>) -> ProxyRouteFailure {
    use ProxyRouteFailure as Cause;
    use RouteFault as R;
    match fault {
        R::Dial(target, _, source) => match (source, target) {
            (DialError::Expired(_), _) => Cause::Timeout,
            (DialError::Retired, _) => Cause::Io(source.io_kind()),
            (DialError::Local(e), _) => source
                .socket_failure()
                .map_or_else(|| Cause::LocalSocket(e.kind()), Cause::Socket),
            (DialError::NoRoute(e), _) => Cause::NoRoute(e.kind()),
            (DialError::Unreachable(e) | DialError::Silent(e), DialTarget::Origin) => {
                Cause::OriginUnreachable(e.kind())
            }
            (DialError::Unreachable(e) | DialError::Silent(e), DialTarget::Proxy) => {
                Cause::ProxyUnreachable(e.kind())
            }
            // Not known here, so nobody is blamed.
            (source, _) => Cause::Io(source.io().map_or(io::ErrorKind::Other, io::Error::kind)),
        },
        R::BlockingSetup(error) => Cause::LocalSocket(error.kind()),
        R::Stream(error) => {
            // What the socket said, before a timeout that ended the stream got
            // another kind for whoever would go on after one.
            let error = straumr_tls::transport_error(error).unwrap_or(error);
            Cause::Io(straumr_time::ended_by(error).unwrap_or(error).kind())
        }
        R::ProxyTls(Some(source)) => Cause::ProxyTls(straumr_tls::failure_cause(source)),
        R::ProxyTls(None) | R::Invalid => Cause::Invalid,
        R::Login => Cause::Authentication,
        R::Refused(status) => {
            Cause::HttpRefusal(straumr_diagnostics::HttpStatusCode(status.as_u16()))
        }
        R::Socks(reply) => match reply {
            crate::SocksReply::V4(_) => Cause::Socks4Refusal(reply.code()),
            crate::SocksReply::V5(_) => Cause::Socks5Refusal(reply.code()),
        },
        R::Closed => Cause::Closed,
        R::Protocol => Cause::Protocol,
        R::Unsupported => Cause::Unsupported,
        R::Capacity => Cause::LoginCapacity,
        R::Entropy => Cause::Entropy,
        R::Misuse => Cause::Misuse,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        super::{proxy_tls::fault, verdict::cases::*},
        *,
    };

    /// Whose failure it was, for whom looks at the diagnostics.
    #[test]
    fn a_route_failure_is_reported_by_whose_it_is() {
        use straumr_diagnostics::ProxyRouteFailure as Cause;
        let kind = io::ErrorKind::Other;
        let cause = |error: &Error| route_failure(error).unwrap();
        assert!(route_failure(&Error::MissingEngine).is_none());
        assert!(route_failure(&Error::OriginTls(io::Error::other("tls"))).is_none());
        for (dialled, proxy, origin) in [
            (
                DialError::Unreachable as fn(_) -> _,
                Cause::ProxyUnreachable(kind),
                Cause::OriginUnreachable(kind),
            ),
            (
                DialError::Silent,
                Cause::ProxyUnreachable(kind),
                Cause::OriginUnreachable(kind),
            ),
            (
                DialError::NoRoute,
                Cause::NoRoute(kind),
                Cause::NoRoute(kind),
            ),
            (
                DialError::Local,
                Cause::LocalSocket(kind),
                Cause::LocalSocket(kind),
            ),
        ] {
            assert_eq!(cause(&proxy_dial(dialled(kind.into()))), proxy);
            assert_eq!(cause(&origin_dial(dialled(kind.into()))), origin);
        }
        // Of TLS with the proxy it is told whether that failed or the connection under it.
        let tls = |source| Error::ProxyTls {
            source,
            fault: fault(&io::ErrorKind::ConnectionReset.into()),
        };
        let under = cause(&tls(io::ErrorKind::ConnectionReset.into()));
        let reset = straumr_diagnostics::TlsCause::Transport(io::ErrorKind::ConnectionReset);
        assert_eq!(under, Cause::ProxyTls(reset));
        let cut = straumr_tls::tls::Error::Truncated;
        let own = cause(&tls(io::Error::other(cut)));
        let truncated = straumr_diagnostics::TlsFailure::Truncated;
        assert_eq!(
            own,
            Cause::ProxyTls(straumr_diagnostics::TlsCause::Tls(truncated))
        );
        // A socket that timed out is not one that somebody aborted.
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset] {
            let error = Error::Io(straumr_time::over(kind.into()));
            assert_eq!(cause(&error), Cause::Io(kind));
        }
    }
}
