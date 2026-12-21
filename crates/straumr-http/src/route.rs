//! Deadline-bound stream establishment for callers that drive their own protocol.

use super::*;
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

/// The phase in which a connection attempt timed out.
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
        let driver = target.driver;
        let deadline = target.deadline;
        match self {
            Self::Custom(connector) => {
                until(driver, deadline, clock, ConnectStage::Connector, async {
                    connector.connect(target).await.map_err(|error| {
                        if error.kind() == ErrorKind::ConnectTimeout
                            && std::error::Error::source(&error).is_none()
                        {
                            RouteError::Timeout(ConnectStage::Connector)
                        } else {
                            RouteError::Connector(error)
                        }
                    })
                })
                .await
            }
            Self::Direct(policy) => {
                let addresses = if let Some(address) = target.address {
                    vec![address]
                } else {
                    until(driver, deadline, clock, ConnectStage::Resolve, async {
                        target.resolve(None).await.map_err(RouteError::Connect)
                    })
                    .await?
                };
                let socket = until(driver, deadline, clock, ConnectStage::Tcp, async {
                    socket::dial(addresses, target.driver, target.keepalive)
                        .await
                        .map_err(RouteError::Connect)
                })
                .await?;
                until(driver, deadline, clock, ConnectStage::Tls, async {
                    target.origin(socket, policy).await.map_err(RouteError::Tls)
                })
                .await
            }
        }
    }
}

async fn until<T>(
    driver: Driver,
    deadline: Instant,
    clock: &dyn Clock,
    stage: ConnectStage,
    work: impl Future<Output = std::result::Result<T, RouteError>>,
) -> std::result::Result<T, RouteError> {
    if clock.now_on(driver) >= deadline {
        return Err(RouteError::Timeout(stage));
    }
    future::or(
        async {
            clock.sleep_on(deadline, driver).await;
            Err(RouteError::Timeout(stage))
        },
        work,
    )
    .await
}
