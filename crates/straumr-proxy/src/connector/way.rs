//! The way that a connection took.
use crate::connector::BlockingTunnel;
use crate::error::{ConnectError, ConnectFailure, FailedRoute, RouteError, RouteTaken};
use std::{io, sync::Arc};

/// The route that a connection has, and those that were tried before it.
#[derive(Clone)]
pub(crate) struct Way {
    pub route: RouteTaken,
    /// The same for an event.
    #[cfg(feature = "http-connector")]
    pub place: crate::model::ProxyRoute,
    pub others: Arc<Vec<FailedRoute>>,
}
impl Way {
    pub fn blocking(
        self,
        result: io::Result<BlockingTunnel>,
    ) -> Result<BlockingTunnel, ConnectError> {
        result.map_err(|error| self.failed(RouteError::BlockingSetup(error.into())))
    }
    pub fn failed(self, error: impl Into<RouteError>) -> ConnectError {
        ConnectError::new(
            ConnectFailure::Route(FailedRoute {
                route: self.route,
                error: error.into(),
            }),
            self.others,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Proxy;
    #[test]
    fn blocking_setup_preserves_route_and_local_cause() {
        use std::{error::Error as _, io};
        for route in [
            RouteTaken::Direct,
            RouteTaken::Proxy(Proxy::parse("p.test").unwrap().address().clone()),
        ] {
            let way = Way {
                route: route.clone(),
                #[cfg(feature = "http-connector")]
                place: crate::logins::test_route(),
                others: Arc::default(),
            };
            let error = way
                .blocking(Err(io::ErrorKind::PermissionDenied.into()))
                .unwrap_err();
            assert_eq!(error.route(), Some(&route));
            assert_eq!(error.error().step(), None);
            assert!(
                error
                    .route_error()
                    .unwrap()
                    .to_string()
                    .contains("blocking I/O")
            );
            assert_eq!(
                error
                    .route_error()
                    .unwrap()
                    .source()
                    .unwrap()
                    .downcast_ref::<io::Error>()
                    .unwrap()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                io::Error::from(error).kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }
}
