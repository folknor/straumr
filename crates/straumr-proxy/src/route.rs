//! Which way a connection took, and what went wrong on the ways before it.
use crate::{Error, ProxyAddress, Route};
use std::{fmt, io, sync::Arc};
use straumr_http::TlsPeer;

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
    pub error: Error,
}

/// The route that a connection has, and those that were tried before it.
#[derive(Clone)]
pub(crate) struct Way {
    pub route: RouteTaken,
    /// The same for an event.
    #[cfg(feature = "http-connector")]
    pub place: straumr_diagnostics::ProxyRoute,
    pub others: Arc<Vec<FailedRoute>>,
}
impl Way {
    pub fn blocking(
        self,
        result: io::Result<crate::BlockingTunnel>,
    ) -> Result<crate::BlockingTunnel, ConnectError> {
        result.map_err(|error| self.failed(Error::BlockingSetup(error)))
    }
    pub fn failed(self, error: Error) -> ConnectError {
        ConnectError::new(error, Some(self.route), self.others)
    }
}

/// Why no connection to a target was opened, or why one failed that had just been
/// opened.
///
/// The `source()` is [`Self::error`], what ended the attempt. `Display` names no
/// host. Inspect the routes explicitly for proxy addresses.
pub struct ConnectError(Box<Inner>);

struct Inner {
    error: Error,
    route: Option<RouteTaken>,
    others: Arc<Vec<FailedRoute>>,
}

impl ConnectError {
    pub(crate) fn new(
        error: Error,
        route: Option<RouteTaken>,
        others: Arc<Vec<FailedRoute>>,
    ) -> Self {
        Self(Box::new(Inner {
            error,
            route,
            others,
        }))
    }
    /// Before any route was chosen.
    pub(crate) fn without_route(error: Error) -> Self {
        Self::new(error, None, Arc::default())
    }

    /// What ended the attempt.
    pub fn error(&self) -> &Error {
        &self.0.error
    }
    /// The same without the route and the other ones.
    pub fn into_error(self) -> Error {
        self.0.error
    }
    /// The route that [`Self::error`] is about. `None` if it is about no single one:
    /// the lookup of the routes failed, or the time was over before the next could
    /// be tried.
    pub fn route(&self) -> Option<&RouteTaken> {
        self.0.route.as_ref()
    }
    /// The other routes that failed, in the order in which they were tried. Most often all
    /// came before the one that [`Self::error`] is about. One that comes after it either
    /// began while that one was still waited for, or failed to make up for that error: a
    /// proxy that was asked later than the [`Resolver`](crate::Resolver) has it, because of
    /// what is remembered of proxies that did not answer.
    pub fn others(&self) -> &[FailedRoute] {
        &self.0.others
    }
    /// As [`Error::tls`] of [`Self::error`].
    pub fn tls(&self) -> Option<(TlsPeer, &straumr_tls::tls::Error)> {
        self.0.error.tls()
    }
}
impl fmt::Debug for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectError")
            .field("error", &self.0.error)
            .field("route", &self.0.route)
            .field("other_attempts", &self.0.others.len())
            .finish()
    }
}
impl fmt::Display for ConnectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let others = self.0.others.len();
        f.write_str(match self.0.route {
            None if others == 0 => "no route to the target could be tried",
            None => "no further route to the target could be tried",
            Some(RouteTaken::Direct) => "the direct connection failed",
            Some(RouteTaken::Proxy(_)) => "the connection through the proxy failed",
        })?;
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
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0.error)
    }
}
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
    fn a_failure_of_routes_stays_small() {
        assert_eq!(size_of::<ConnectError>(), size_of::<usize>());
    }
}
