//! What a connection is opened for: a tunnel, or the requests of an HTTP client.
use super::{
    Tunnel,
    choice::{Choice, Decision, Forward},
    tunnel::Inner,
    way::Way,
};
use crate::auth::RouteLogin;
use crate::connector::ProxyConnector;
use crate::proxy::Proxy;
use crate::unclaimed::Unclaimed;

/// A standalone tunnel has no forwarding case. The login for it is
/// selected lazily when the attempt starts, as for any mandatory tunnel.
pub(crate) trait Service: Send + Sized + 'static {
    type Opened;
    fn target(tunnel: Tunnel) -> Self::Opened;
    fn forward(self, inner: Unclaimed<Inner>, way: Way) -> Self::Opened;
    fn select(choice: &Choice, connector: &ProxyConnector, proxy: &Proxy) -> Decision<Self>;
    fn login(&self) -> &Forward;
}
impl Service for std::convert::Infallible {
    type Opened = Tunnel;
    fn target(tunnel: Tunnel) -> Tunnel {
        tunnel
    }
    fn forward(self, _: Unclaimed<Inner>, _: Way) -> Tunnel {
        match self {}
    }
    fn select(_: &Choice, connector: &ProxyConnector, proxy: &Proxy) -> Decision<Self> {
        Decision::Tunnel(RouteLogin::select(proxy, connector.config.provider.clone()))
    }
    fn login(&self) -> &Forward {
        match *self {}
    }
}
#[cfg(feature = "http-connector")]
impl Service for Forward {
    type Opened = Opened;
    fn target(tunnel: Tunnel) -> Opened {
        Opened::Target(tunnel)
    }
    fn forward(self, inner: Unclaimed<Inner>, way: Way) -> Opened {
        Opened::Forward(inner, way, self)
    }
    fn select(choice: &Choice, connector: &ProxyConnector, proxy: &Proxy) -> Decision<Self> {
        choice.select(connector, proxy).clone()
    }
    fn login(&self) -> &Forward {
        self
    }
}

#[cfg(feature = "http-connector")]
pub(crate) enum Opened {
    Target(Tunnel),
    Forward(Unclaimed<Inner>, Way, Forward),
}
/// The stream comes first, so that it is dropped before the login is let go of: another
/// connection can try the password from then on.
pub(super) enum Reached<F> {
    Target(Unclaimed<Inner>),
    Forward(Unclaimed<Inner>, F),
}
