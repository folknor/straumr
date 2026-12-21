//! Deadline-bound stream establishment for callers that drive their own protocol.

use super::*;
use crate::clock::Deadline;
#[cfg(feature = "blocking")]
use futures_lite::future;
use std::{fmt, sync::Arc};

/// A direct route or a connector that establishes its own route to the origin.
#[derive(Clone)]
pub enum ConnectRoute {
    /// Resolve, dial and authenticate the origin directly.
    Direct(TlsPolicy),
    /// Delegate routing and origin authentication to the connector.
    Custom(Arc<dyn Connector>),
}

/// The phase in which a connection attempt failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectStage {
    /// Resolving the origin address.
    Resolve,
    /// Opening a TCP connection.
    Tcp,
    /// Negotiating TLS and authenticating the origin.
    Tls,
    /// Establishing a custom route.
    Connector,
}

/// A failure before the transport was ready for the caller's protocol.
#[derive(Debug)]
pub enum RouteError {
    Timeout(ConnectStage),
    Connect(io::Error),
    Tls(io::Error),
    Connector(Error),
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout(stage) => write!(f, "connection timed out during {stage:?}"),
            Self::Connect(error) => write!(f, "connection failed: {error}"),
            Self::Tls(error) => write!(f, "origin TLS failed: {error}"),
            Self::Connector(error) => write!(f, "connector failed: {error}"),
        }
    }
}

impl std::error::Error for RouteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Timeout(_) => None,
            Self::Connect(error) | Self::Tls(error) => Some(error),
            Self::Connector(error) => Some(error),
        }
    }
}

impl ConnectRoute {
    /// Establishes a stream using the blocking driver, including any proxy
    /// negotiation. Existing connectors run on the blocking driver's reactor.
    /// The returned transport can be polled after this call returns.
    ///
    /// # Errors
    ///
    /// Returns the failed phase or connector error. The absolute deadline
    /// in `target` covers the entire attempt, using the supplied clock.
    #[cfg(feature = "blocking")]
    pub fn connect_blocking(
        &self,
        mut target: Target,
        clock: &dyn Clock,
    ) -> std::result::Result<Transport, RouteError> {
        target.driver = Driver::Blocking;
        future::block_on(self.connect(target, clock))
    }

    /// Establishes a stream on the selected driver within the target deadline.
    ///
    /// # Errors
    ///
    /// Returns the failed phase or connector error.
    pub async fn connect(
        &self,
        target: Target,
        clock: &dyn Clock,
    ) -> std::result::Result<Transport, RouteError> {
        let deadline = Deadline::new(target.deadline, clock, target.driver);
        match self {
            Self::Custom(connector) => {
                deadline
                    .race(
                        async {
                            connector.connect(target).await.map_err(|error| {
                                if error.kind() == ErrorKind::ConnectTimeout {
                                    RouteError::Timeout(
                                        error.connect_stage().unwrap_or(ConnectStage::Connector),
                                    )
                                } else {
                                    RouteError::Connector(error)
                                }
                            })
                        },
                        RouteError::Timeout(ConnectStage::Connector),
                    )
                    .await
            }
            Self::Direct(policy) => {
                target
                    .validate_origin_scheme()
                    .map_err(RouteError::Connect)?;
                let addresses = if let Some(address) = target.address {
                    vec![address]
                } else {
                    deadline
                        .race(
                            async { target.resolve(None).await.map_err(RouteError::Connect) },
                            RouteError::Timeout(ConnectStage::Resolve),
                        )
                        .await?
                };
                let socket = deadline
                    .race(
                        async {
                            socket::dial(addresses, target.driver, target.keepalive)
                                .await
                                .map_err(RouteError::Connect)
                        },
                        RouteError::Timeout(ConnectStage::Tcp),
                    )
                    .await?;
                deadline
                    .race(
                        async { target.origin(socket, policy).await.map_err(RouteError::Tls) },
                        RouteError::Timeout(ConnectStage::Tls),
                    )
                    .await
            }
        }
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;

    struct FailingConnector(Error);

    impl Connector for FailingConnector {
        fn connect(&self, _: Target) -> Connect {
            let error = self.0.clone();
            Box::pin(async move { Err(error) })
        }
    }

    fn target(url: &str) -> Target {
        Target {
            url: Url::parse(url).unwrap(),
            address: Some("127.0.0.1:1".parse().unwrap()),
            protocol: Protocol::Http1,
            keepalive: None,
            driver: Driver::Blocking,
            deadline: Instant::now() + Duration::from_secs(1),
            tunnel: false,
        }
    }

    #[test]
    fn connector_timeout_uses_kind_and_stage_even_with_a_source() {
        let source = || io::Error::from(io::ErrorKind::TimedOut);
        for (error, stage) in [
            (
                Error::with_source(ErrorKind::ConnectTimeout, source()),
                ConnectStage::Connector,
            ),
            (
                Error::with_connect_source(ErrorKind::ConnectTimeout, ConnectStage::Tls, source()),
                ConnectStage::Tls,
            ),
        ] {
            let route = ConnectRoute::Custom(Arc::new(FailingConnector(error)));
            assert!(matches!(
                route.connect_blocking(target("https://example.test"), &SystemClock),
                Err(RouteError::Timeout(actual)) if actual == stage
            ));
        }
        let error = Error::with_source(ErrorKind::Connect, source());
        let route = ConnectRoute::Custom(Arc::new(FailingConnector(error)));
        assert!(matches!(
            route.connect_blocking(target("https://example.test"), &SystemClock),
            Err(RouteError::Connector(error)) if error.kind() == ErrorKind::Connect
        ));
    }

    #[test]
    fn unsupported_direct_scheme_is_invalid_before_dial() {
        let target = target("ftp://example.test");
        assert!(matches!(
            future::block_on(Direct::default().connect(target.clone())),
            Err(error) if error.kind() == ErrorKind::Invalid
        ));
        assert!(matches!(
            ConnectRoute::Direct(TlsPolicy::default()).connect_blocking(target, &SystemClock),
            Err(RouteError::Connect(error)) if error.kind() == io::ErrorKind::InvalidInput
        ));
    }
}
