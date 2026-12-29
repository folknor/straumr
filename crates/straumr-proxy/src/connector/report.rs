//! What the diagnostics are told of a search and of its routes.
use crate::{ConnectError, DialTarget, Error, FailedRoute, Route, TimeLimit, socket::DialError};
use std::{io, sync::Arc};
use straumr_diagnostics::{ClientConnection, Event, ProxyRoute, report};

pub(super) fn selection_failure(
    connection: Option<ClientConnection>,
    error: Error,
    earlier: Option<Vec<FailedRoute>>,
) -> ConnectError {
    use crate::PacFailureCause as Pac;
    use straumr_diagnostics::ProxyLookupFailure as Cause;
    report!(Event::ProxyLookupFailed {
        connection,
        cause: match &error {
            Error::Timeout {
                limit, shared_out, ..
            } => Cause::Timeout {
                caller: *limit == TimeLimit::Caller,
                shared_out: *shared_out,
                routes_known: earlier.is_some()
            },
            Error::InvalidEnvironment(_) => Cause::InvalidEnvironment,
            Error::InvalidSystemSettings(_) => Cause::InvalidSettings,
            Error::LookupCapacity => Cause::Capacity,
            Error::SystemRead(_)
            | Error::SettingsThread(_)
            | Error::SettingsProgram { .. }
            | Error::KdeSettings { .. }
            | Error::MacOsSettings(_)
            | Error::WinHttpSettings(_) => Cause::SettingsRead,
            Error::MissingEngine => Cause::MissingEngine,
            Error::PacLookup { cause, .. } => match &**cause {
                Pac::Discovery(_) => Cause::PacDiscovery,
                Pac::Fetch(_) | Pac::Unreachable(_) => Cause::PacFetch,
                Pac::Native(_) => Cause::PacNative,
                Pac::Evaluate(_) => Cause::PacEvaluation,
            },
            Error::Script(_) => Cause::PacEvaluation,
            Error::Invalid(crate::InvalidInput::EmptyRouteList) => Cause::EmptyRoutes,
            Error::Invalid(_) => Cause::InvalidTarget,
            Error::Internal(_) => Cause::Internal,
            Error::InvalidConnect(_)
            | Error::InvalidLimit(_)
            | Error::Unsupported(_)
            | Error::Dial { .. }
            | Error::Io(_)
            | Error::NotReady(_)
            | Error::ProxyTlsSetup(_)
            | Error::ProxyTls { .. }
            | Error::OriginTlsSetup(_)
            | Error::OriginTls(_)
            | Error::AuthenticationRequired
            | Error::Entropy(_)
            | Error::AuthenticationRejected { .. }
            | Error::LoginDenied(_)
            | Error::LoginProvider(_)
            | Error::DigestCountExhausted
            | Error::LoginCapacity
            | Error::Refused { .. }
            | Error::Socks(_)
            | Error::Closed
            | Error::Protocol(_)
            | Error::Misuse(_) => Cause::Other,
        }
    });
    ConnectError::new(error, None, Arc::new(earlier.unwrap_or_default()))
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
    Some(match error {
        Error::Dial { target, source, .. } => match (source, target) {
            (DialError::Expired, _) => Cause::Timeout,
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
        Error::Io(error) | Error::NotReady(error) => {
            // What the socket said, before a timeout that ended the stream got
            // another kind for whoever would go on after one.
            let error = straumr_tls::transport_error(error).unwrap_or(error);
            Cause::Io(straumr_time::ended_by(error).unwrap_or(error).kind())
        }
        Error::Timeout { .. } => Cause::Timeout,
        Error::ProxyTls { source, .. } => Cause::ProxyTls(straumr_tls::failure_cause(source)),
        Error::ProxyTlsSetup(_) => Cause::Invalid,
        Error::AuthenticationRequired
        | Error::DigestCountExhausted
        | Error::AuthenticationRejected { .. }
        | Error::LoginDenied(_)
        | Error::LoginProvider(_) => Cause::Authentication,
        Error::Refused { status } => {
            Cause::HttpRefusal(straumr_diagnostics::HttpStatusCode(status.as_u16()))
        }
        Error::Socks(reply) => match reply {
            crate::SocksReply::V4(_) => Cause::Socks4Refusal(reply.code()),
            crate::SocksReply::V5(_) => Cause::Socks5Refusal(reply.code()),
        },
        Error::Closed => Cause::Closed,
        Error::Protocol(_) => Cause::Protocol,
        Error::Invalid(_) | Error::InvalidConnect(_) | Error::InvalidLimit(_) => Cause::Invalid,
        Error::Unsupported(_) => Cause::Unsupported,
        Error::LoginCapacity => Cause::LoginCapacity,
        Error::Entropy(_) => Cause::Entropy,
        Error::Misuse(_) => Cause::Misuse,
        Error::Internal(_) => Cause::Internal,
        // Discovery precedes the first attempt. Only the HTTP connector sets
        // up origin TLS, after the connector has selected its route.
        Error::OriginTls(_)
        | Error::OriginTlsSetup(_)
        | Error::InvalidEnvironment(_)
        | Error::InvalidSystemSettings(_)
        | Error::SettingsProgram { .. }
        | Error::KdeSettings { .. }
        | Error::MacOsSettings(_)
        | Error::SystemRead(_)
        | Error::LookupCapacity
        | Error::SettingsThread(_)
        | Error::WinHttpSettings(_)
        | Error::Script(_)
        | Error::PacLookup { .. }
        | Error::MissingEngine => return None,
    })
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
