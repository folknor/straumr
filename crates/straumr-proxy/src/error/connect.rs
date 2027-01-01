//! Why no connection was opened, and by which route that was.
use crate::error::{ConnectStep, LookupError, RouteError, TimeLimit};
use crate::proxy::{ProxyAddress, Route};
use std::{fmt, io, sync::Arc};
use straumr_dial::TlsPeer;

/// A [`Route`] as it is told afterwards, without the login that may be in one.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RouteTaken {
    Direct,
    Proxy(ProxyAddress),
}
impl From<&Route> for RouteTaken {
    fn from(route: &Route) -> Self {
        match route {
            Route::Direct => Self::Direct,
            Route::Proxy(proxy) => Self::Proxy(proxy.address().clone()),
        }
    }
}

/// A route that was tried and did not lead to a connection.
#[derive(Debug)]
#[non_exhaustive]
pub struct FailedRoute {
    pub route: RouteTaken,
    pub error: RouteError,
}

/// The operation that stopped the connector. Only a tried route carries a route identity.
#[non_exhaustive]
pub enum ConnectFailure {
    /// The default driver clock was unavailable before route selection.
    Clock(straumr_dial::ClockError),
    Lookup(LookupError),
    LookupTimeout(TimeLimit),
    BeforeNextRoute(TimeLimit),
    EmptyPlan,
    ProxyTlsSetup(Arc<straumr_dial::TlsSetupError>),
    OriginTlsSetup(Arc<straumr_dial::TlsSetupError>),
    OriginSetupTimeout(TimeLimit),
    Route(FailedRoute),
    OriginTls {
        route: RouteTaken,
        source: straumr_base::IoCause,
    },
    OriginTimeout {
        route: RouteTaken,
        limit: TimeLimit,
    },
}
impl ConnectFailure {
    pub fn step(&self) -> Option<ConnectStep> {
        match self {
            Self::Route(f) => f.error.step().map(ConnectStep::Route),
            Self::Lookup(_) | Self::LookupTimeout(_) | Self::BeforeNextRoute(_) => {
                Some(ConnectStep::Routes)
            }
            Self::Clock(_) | Self::EmptyPlan => None,
            Self::ProxyTlsSetup(_) => Some(ConnectStep::Route(crate::error::RouteStep::ProxyTls)),
            Self::OriginTlsSetup(_)
            | Self::OriginSetupTimeout(_)
            | Self::OriginTimeout { .. }
            | Self::OriginTls { .. } => Some(ConnectStep::OriginTls),
        }
    }
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        match self {
            Self::OriginTls { source, .. } => {
                Some((TlsPeer::Origin, straumr_tls::tls::Error::of(source)?))
            }
            Self::ProxyTlsSetup(e) => Some((TlsPeer::Proxy, e.tls()?)),
            Self::OriginTlsSetup(e) => Some((TlsPeer::Origin, e.tls()?)),
            Self::Lookup(e) => e.tls(),
            Self::Route(f) => f.error.tls(),
            _ => None,
        }
    }
    pub(crate) fn io_kind(&self) -> io::ErrorKind {
        match self {
            Self::Lookup(e) => e.io_kind(),
            Self::Route(f) => f.error.io_kind(),
            Self::LookupTimeout(_)
            | Self::BeforeNextRoute(_)
            | Self::OriginTimeout { .. }
            | Self::OriginSetupTimeout(_) => io::ErrorKind::TimedOut,
            Self::Clock(_) => io::ErrorKind::InvalidInput,
            Self::ProxyTlsSetup(e) | Self::OriginTlsSetup(e) => e.fault().io_kind(),
            Self::OriginTls { source, .. } => super::tls_io_kind(source),
            Self::EmptyPlan => io::ErrorKind::Other,
        }
    }
}
impl fmt::Debug for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OriginTls { source, route } => f
                .debug_struct("OriginTls")
                .field("route", route)
                .field("source", source)
                .finish(),
            Self::Route(failed) => failed.fmt(f),
            Self::Lookup(e) => e.fmt(f),
            Self::OriginTimeout { route, limit } => f
                .debug_tuple("OriginTimeout")
                .field(route)
                .field(limit)
                .finish(),
            Self::OriginSetupTimeout(limit) => {
                f.debug_tuple("OriginSetupTimeout").field(limit).finish()
            }
            Self::LookupTimeout(limit) => f.debug_tuple("LookupTimeout").field(limit).finish(),
            Self::BeforeNextRoute(limit) => f.debug_tuple("BeforeNextRoute").field(limit).finish(),
            Self::OriginTlsSetup(e) => f.debug_tuple("OriginTlsSetup").field(e).finish(),
            Self::ProxyTlsSetup(e) => f.debug_tuple("ProxyTlsSetup").field(e).finish(),
            Self::Clock(e) => f.debug_tuple("Clock").field(e).finish(),
            Self::EmptyPlan => f.write_str("EmptyPlan"),
        }
    }
}
impl fmt::Display for ConnectFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lookup(_) => "proxy route lookup failed",
            Self::LookupTimeout(_) => "the time ran out looking up proxy routes",
            Self::BeforeNextRoute(_) => "the time ran out before the next route could be tried",
            Self::Clock(_) => "cannot start the proxy connector",
            Self::EmptyPlan => "proxy connector bug: empty plan",
            Self::ProxyTlsSetup(_) => "could not prepare TLS for the proxy",
            Self::OriginTlsSetup(_) => "could not prepare TLS for the origin",
            Self::OriginSetupTimeout(_) => "the time ran out preparing TLS for the origin",
            Self::OriginTimeout { .. } => "the time ran out negotiating TLS with the origin",
            Self::OriginTls { .. } => "TLS to the origin failed",
            Self::Route(failed) => match failed.route {
                RouteTaken::Direct => "the direct connection failed",
                RouteTaken::Proxy(_) => "the connection through the proxy failed",
            },
        })
    }
}
impl std::error::Error for ConnectFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Clock(e) => Some(e),
            Self::Lookup(e) => Some(e),
            Self::Route(f) => Some(&f.error),
            Self::OriginTls { source, .. } => Some(&**source),
            Self::OriginTlsSetup(e) | Self::ProxyTlsSetup(e) => Some(e.as_ref()),
            Self::OriginTimeout { .. }
            | Self::LookupTimeout(_)
            | Self::BeforeNextRoute(_)
            | Self::OriginSetupTimeout(_)
            | Self::EmptyPlan => None,
        }
    }
}
impl straumr_base::QuotesNobody for ConnectFailure {}

/// Why no connection to a target was opened, or why one failed that had just been
/// opened.
///
/// The source is the cause of [`Self::error`], when it has one. `Display` names
/// no host. Inspect the routes explicitly for proxy addresses.
pub struct ConnectError(Box<Inner>);

struct Inner {
    error: ConnectFailure,
    others: Arc<Vec<FailedRoute>>,
}
impl ConnectError {
    pub(crate) fn new(error: ConnectFailure, others: Arc<Vec<FailedRoute>>) -> Self {
        Self(Box::new(Inner { error, others }))
    }
    pub(crate) fn before(error: ConnectFailure) -> Self {
        Self::new(error, Arc::default())
    }
    pub(crate) fn lookup(error: LookupError) -> Self {
        Self::before(ConnectFailure::Lookup(error))
    }
    /// What ended the attempt.
    pub fn error(&self) -> &ConnectFailure {
        &self.0.error
    }
    /// Keep the deciding failure and its route, discarding the other attempts.
    pub fn into_error(self) -> ConnectFailure {
        self.0.error
    }
    /// The error of the deciding route, if it was an attempt that failed.
    pub fn route_error(&self) -> Option<&RouteError> {
        match self.error() {
            ConnectFailure::Route(f) => Some(&f.error),
            _ => None,
        }
    }
    /// Whether the proxy did not take the login: see [`HandshakeError::login_refusal`](crate::HandshakeError::login_refusal).
    pub fn login_refusal(&self) -> Option<straumr_dial::LoginRefusal> {
        match self.route_error()? {
            RouteError::Handshake(e) => e.login_refusal(),
            _ => None,
        }
    }
    /// The selected route, including when TLS with the origin failed over it.
    pub fn route(&self) -> Option<&RouteTaken> {
        match self.error() {
            ConnectFailure::Route(f) => Some(&f.route),
            ConnectFailure::OriginTimeout { route, .. }
            | ConnectFailure::OriginTls { route, .. } => Some(route),
            _ => None,
        }
    }
    /// The other routes that failed, in the order in which they were tried. Most often all
    /// came before the one that [`Self::error`] is about. One that comes after it either
    /// began while that one was still waited for, or failed to make up for that error: a
    /// proxy that was asked later than the [`Resolver`](crate::Resolver) has it, because of
    /// what is remembered of proxies that did not answer.
    pub fn others(&self) -> &[FailedRoute] {
        &self.0.others
    }
    /// As [`ConnectFailure::tls`] of [`Self::error`].
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        self.0.error.tls()
    }
}
impl fmt::Debug for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectError")
            .field("error", &self.0.error)
            .field("other_attempts", &self.0.others.len())
            .finish()
    }
}
impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let others = self.0.others.len();
        self.0.error.fmt(f)?;
        match others {
            0 => Ok(()),
            1 => f.write_str(", and so did another one"),
            n => write!(f, ", and so did {n} others"),
        }
    }
}
impl std::error::Error for ConnectError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.error.source()
    }
}
impl straumr_base::QuotesNobody for ConnectError {}
/// With the kind that [`ConnectError::error`] has, and all of this as the payload.
impl From<ConnectError> for io::Error {
    fn from(e: ConnectError) -> Self {
        Self::new(e.0.error.io_kind(), e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_cause_survives_until_the_last_connector_report() {
        use std::error::Error;
        use straumr_test_wait::hostile::Payload;

        for unwind in [false, true] {
            let (cause, drops) = Payload::counted();
            let previous = |error| FailedRoute {
                route: RouteTaken::Direct,
                error,
            };
            let routes = Arc::new(vec![
                previous(RouteError::BlockingSetup(
                    io::Error::other(cause.another()).into(),
                )),
                previous(RouteError::Handshake(crate::HandshakeError::Io(
                    io::Error::other(cause.another()).into(),
                ))),
                previous(RouteError::ProxyTls(
                    io::Error::from_raw_os_error(13).into(),
                )),
            ]);
            let report = Arc::new(ConnectError::new(
                ConnectFailure::OriginTls {
                    route: RouteTaken::Direct,
                    source: io::Error::new(io::ErrorKind::BrokenPipe, cause).into(),
                },
                Arc::clone(&routes),
            ));
            let last = Arc::clone(&report);
            drop(routes);
            drop(report);
            assert_eq!(drops.count(), 0);
            let original = last.source().unwrap().downcast_ref::<io::Error>().unwrap();
            assert_eq!(original.kind(), io::ErrorKind::BrokenPipe);
            assert!(original.get_ref().unwrap().is::<Payload>());
            let os = last.others()[2]
                .error
                .source()
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap();
            assert_eq!(os.raw_os_error(), Some(13));
            if unwind {
                let outer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    let _report = last;
                    panic!("outer");
                }))
                .unwrap_err();
                assert_eq!(outer.downcast_ref::<&str>(), Some(&"outer"));
            } else {
                drop(last);
            }
            assert_eq!(drops.count(), 3);
        }
    }

    #[test]
    fn a_failure_of_routes_stays_small() {
        assert_eq!(size_of::<ConnectError>(), size_of::<usize>());
    }
}
