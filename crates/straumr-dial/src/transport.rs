//! Route selection, origin security and protocol negotiation.
use super::*;

use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};
use straumr_base::panics::{contain, discard};
use straumr_tls::tls::HandshakeInfo;

/// A local failure at the transport boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransportFailure {
    UnexpectedAlpn,
}

impl std::fmt::Display for TransportFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::UnexpectedAlpn => "TLS selected a protocol outside the HTTP offer",
        })
    }
}
impl std::error::Error for TransportFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for TransportFailure {}

mod connectors;
mod deadline;
pub use connectors::*;
pub use deadline::held_to;
mod endpoint;
mod negotiation;
mod stream;
pub use endpoint::*;
pub use negotiation::*;
pub use stream::*;

/// Which routes and protocols the caller can use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteRequirement {
    /// Either HTTP version, including absolute-form forwarding for HTTP.
    Any,
    /// Permit forwarding, but reject an origin protocol other than HTTP/1.1.
    Http1,
    /// Require an origin stream speaking exactly [Target::preferred_protocol].
    Tunnel,
}

#[derive(Clone)]
pub struct Target {
    pub origin: OriginHost,
    pub address: Option<SocketAddr>,
    /// The version to ask for. Over TLS it heads the ALPN offer, with HTTP/1.1 after
    /// HTTP/2, and what the connection speaks is what the server selected: HTTP/1.1
    /// if it selected nothing. An `http` origin is asked nothing, so there this is what
    /// is spoken from the first byte, and HTTP/2 is prior knowledge.
    pub preferred_protocol: HttpProtocol,
    /// For every lookup and every dial on the way to the origin, that of a proxy
    /// included. A connector that has another one do the work passes it on with the
    /// target.
    pub context: DialContext,
    /// What the stream will be driven by. For [`Driver::Blocking`] that can be a thread which parks
    /// between two polls. So the stream has to go on by itself there: nothing that leads to the
    /// wake of a poll may need the thread that polled, as the tasks of a Tokio runtime can. And a
    /// `poll_close` that is through has ended the output for good.
    pub driver: Driver,
    /// The time for resolution, every route and both TLS layers together,
    /// with the clock that all of them are judged by.
    pub deadline: Cutoff,
    /// Use [RouteRequirement::Tunnel] for a protocol upgrade such as a
    /// WebSocket. A proxy must tunnel it and the HTTP version must match.
    pub requirement: RouteRequirement,
}
pub type Connect<'a> = Pin<Box<dyn Future<Output = ConnectResult<Transport>> + Send + 'a>>;
/// Establish a ready origin stream. A TLS connector authenticates the URL
/// host even if the physical address is overridden. Proxy setup, including
/// any CONNECT negotiation, finishes before returning. The stream keeps to what [`Duplex`] and
/// [`Target::driver`] ask of it.
///
/// Whoever wants a connection calls [`Target::connect`], which holds the connector
/// to the deadline. A connector around another one calls that one's
/// [`connect`](Self::connect) with the target it was given.
pub trait Connector: Send + Sync {
    /// Validate settings independent of the target without blocking.
    fn check(&self) -> ConnectResult<()> {
        Ok(())
    }

    /// Whether the HTTP client may bypass this connector for direct TCP
    /// under `HttpsOrLoopback`. Return false for a fixed transport such as a
    /// Unix socket. Wrappers should delegate this decision to their connector.
    fn allows_loopback_bypass(&self) -> bool {
        true
    }

    /// What the connector says of the ways to an origin, asked once for each connection that a
    /// request needs and from the origin alone. It has the count of the changes of network, by which a
    /// client knows the work that is from before one, and a [`Router`] if the way depends on the
    /// path. Without that a connection is good for all paths, and a router sees a path only when the
    /// pool cannot reuse a remembered connection.
    ///
    /// None, the default, is for a connector that hears of no changes and has one way. One around
    /// another gives what that one gives, with [`RouteSource::around`] and [`Routed::wrap`] if it has
    /// something to add. Otherwise requests from after a change can share the failure of a dial from
    /// before it.
    fn routes(&self, _origin: RouteOrigin<'_>) -> Option<RouteSource<'_>> {
        None
    }

    /// The [context](Target::context) of the target has what the caller has set for lookups and
    /// dials. A connector that looks names up or dials does it with that.
    ///
    /// It can leave it to [`Target::connect`] to end it at the target's deadline, which
    /// is then a timeout in [`ConnectorStage::Connector`]. One that wants to report which
    /// step ran out of time asks the deadline before each step and ends by itself. It
    /// still can when the deadline is seen to have passed: it is polled once more after
    /// that. Nothing new may begin then, nor in a first poll that comes too late.
    ///
    /// A timeout names its owner with [`ConnectLimit`].
    fn connect(&self, target: Target) -> Connect<'_>;
}

// A worker can start after the timer fires, even after cancellation.
// Attribute the wait to what was happening while there was time left.
impl Target {
    /// Has `connector` open a connection, and gives up at the deadline whatever the
    /// connector does about that. A stream that comes too late is a timeout as well.
    ///
    /// Rejects an incompatible route with [ConnectReason::InvalidRoute] before
    /// reporting a handshake, after one attempt to close the stream. HTTPS requires [Transport::origin_tls] or
    /// [Hop::Opaque] and never permits forwarding.
    ///
    /// The diagnostics hear of a connection with an
    /// [`origin_handshake`](Transport::origin_handshake) here, so a connector around another one
    /// does not call this: see [`Connector`].
    pub async fn connect(self, connector: &dyn Connector) -> ConnectResult<Transport> {
        if self.requirement == RouteRequirement::Http1
            && self.preferred_protocol != HttpProtocol::Http1
        {
            return Err(ConnectError::new(ConnectReason::InvalidRoute));
        }
        let deadline = self.deadline.clone();
        let connection = self.context.connection();
        let scheme = self.origin.scheme();
        let requirement = self.requirement;
        let preferred = self.preferred_protocol;
        // A close can wake the last reader. Detach the caller before a late
        // result or an incompatible stream is given up.
        let work = straumr_base::wakers::relayed(connector.connect(self));
        let transport = held_to(&deadline, Box::pin(work)).await?;
        transport.check(scheme, requirement, preferred)?;
        if let Some(info) = transport.origin_handshake() {
            straumr_diagnostics::report!(crate::telemetry::Event::DialTlsEstablished {
                connection,
                handshake: info.negotiated,
            });
        }
        Ok(transport)
    }

    /// Set [RouteRequirement::Tunnel] and return only the origin stream and
    /// its security. The caller can start speaking the requested protocol.
    /// Success hands shutdown to the caller. Dropping the parts alone does not close the stream gracefully.
    pub async fn connect_tunnel(mut self, connector: &dyn Connector) -> ConnectResult<TunnelParts> {
        self.requirement = RouteRequirement::Tunnel;
        let parts = self.connect(connector).await?.into_parts();
        Ok(TunnelParts {
            io: parts.io,
            security: parts.security,
        })
    }

    async fn dial(&self) -> ConnectResult<socket::Socket> {
        let list = match self.address {
            Some(addr) => socket::Addresses::try_from(vec![addr]).map_err(|e| {
                ConnectError::from_dial(ConnectorStage::Dial, e.into(), self.deadline.end())
            })?,
            None => self
                .context
                .resolve_until(
                    self.origin.dial_host(),
                    self.origin.port(),
                    &self.deadline,
                    &Default::default(),
                )
                .await
                .map_err(|e| {
                    ConnectError::from_dial(ConnectorStage::Resolve, e.into(), self.deadline.end())
                })?,
        };
        self.context
            .dial(list, self.driver, &self.deadline, &Default::default())
            .await
            .map_err(|e| self.dial_failed(e))
    }

    /// The error for a [dial](DialContext::dial) that a connector made by itself with the
    /// context and the deadline of this target. A local failure that the race still had when
    /// the time was over is a timeout: another address was open, and could have answered.
    pub fn dial_failed(&self, error: socket::DialError) -> ConnectError {
        let (stage, end) = (ConnectorStage::Dial, self.deadline.end());
        if matches!(error, socket::DialError::Local(_)) && self.deadline.expired() {
            return ConnectError::spoiled_dial(stage, error, end);
        }
        ConnectError::from_dial(stage, error, end)
    }

    async fn phase<T>(
        &self,
        stage: ConnectorStage,
        work: impl Future<Output = ConnectResult<T>>,
    ) -> ConnectResult<T> {
        let work = async { work.await.map_err(|e| e.at_stage(stage)) };
        self.deadline
            .race(
                work,
                ConnectError::timeout(stage, ConnectLimit::Deadline(self.deadline.end())),
            )
            .await
    }

    /// Cleartext fixes the first protocol byte. TLS makes an ordered offer.
    pub fn plan(&self) -> OriginPlan {
        use straumr_http_core::Transport as Kind;
        match self.origin.scheme().transport() {
            Kind::Plain => OriginPlan::Plain(self.preferred_protocol),
            Kind::Tls => OriginPlan::Tls(TlsOffer {
                origin: self.origin.clone(),
                preferred: self.preferred_protocol,
            }),
        }
    }

    async fn session(&self, policy: &TlsPolicy) -> ConnectResult<OriginSession> {
        match self.plan() {
            OriginPlan::Plain(protocol) => Ok(OriginSession::Plain(protocol)),
            OriginPlan::Tls(offer) => {
                self.phase(ConnectorStage::Tls, async {
                    offer
                        .prepare(policy)
                        .await
                        .map(OriginSession::Tls)
                        .map_err(ConnectError::setup)
                })
                .await
            }
        }
    }
    async fn start(
        &self,
        session: OriginSession,
        io: impl Duplex + 'static,
    ) -> ConnectResult<Transport> {
        match session {
            OriginSession::Plain(protocol) => Ok(Transport::origin(io, protocol)),
            OriginSession::Tls(session) => {
                self.phase(ConnectorStage::Tls, async {
                    session
                        .open(io)
                        .await
                        .map_err(|e| ConnectError::from_tls(TlsPeer::Origin, e))
                })
                .await
            }
        }
    }
}
#[cfg(all(test, feature = "blocking"))]
mod tests;
