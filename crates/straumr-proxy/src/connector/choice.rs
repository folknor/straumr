//! Whether a proxy forwards a request or opens a tunnel, and with which login.
use crate::auth::{Gate, LoginProvider, RouteLogin};
use crate::connector::ProxyConnector;
use crate::credentials::{HttpLogin, Login};
use crate::down::Contender;
use crate::error::HandshakeResult;
use crate::logins::Key;
#[cfg(feature = "http-connector")]
use crate::logins::{Admitted, Writing};
use crate::proxy::{Proxy, Route};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Tunnel,
    Forward,
}

impl Mode {
    #[cfg(feature = "http-connector")]
    pub fn for_request(
        enabled: bool,
        request: &straumr_dial::Target,
        target: &crate::target::Target,
    ) -> Self {
        if enabled
            && request.requirement != straumr_dial::RouteRequirement::Tunnel
            && matches!(
                target.scheme(),
                crate::target::TargetScheme::Web(straumr_http_core::WebScheme::Http)
            )
            && request.address.is_none()
            && request.preferred_protocol == straumr_dial::HttpProtocol::Http1
        {
            Self::Forward
        } else {
            Self::Tunnel
        }
    }

    pub fn allows_forwarding(self, proxy: &Proxy) -> bool {
        self == Self::Forward && proxy.connect_headers.is_empty()
    }
}

/// A proxy that is there for the requests of a connection.
///
/// It has no turn with the login. Nobody knows when the next request comes, or whether, and
/// others would wait for that.
#[cfg_attr(
    not(feature = "http-connector"),
    expect(dead_code, reason = "Consumed by the HTTP integration")
)]
#[derive(Clone)]
pub(crate) enum Forward {
    Anonymous,
    Header(http::HeaderValue),
    Password(Key),
}

impl Forward {
    /// Wait before dialing, but take the turn only once a request is ready.
    pub async fn prepare(&self, connector: &ProxyConnector) -> HandshakeResult<()> {
        if let Self::Password(key) = self {
            connector.login_is_free(key).await?;
        }
        Ok(())
    }
    /// The turn to use the login, for a request that is there. `writing` is that of the stream.
    #[cfg(feature = "http-connector")]
    pub async fn admit(
        self,
        route: crate::model::ProxyRoute,
        connector: ProxyConnector,
        writing: Arc<Writing>,
    ) -> HandshakeResult<Admitted> {
        match self {
            Self::Anonymous => Ok(Admitted::anonymous(writing)),
            Self::Header(header) => Ok(Admitted::header(header, writing)),
            Self::Password(key) => {
                let logins = &connector.config.memory.logins;
                let backoff = connector.config.login_backoff;
                logins.admit_forward(route, key, backoff, writing).await
            }
        }
    }
}

/// The complete route choice. A forwarding connection can carry
/// neither a provider nor a SOCKS login.
#[derive(Clone)]
pub(crate) enum Decision<F = Forward> {
    Tunnel(RouteLogin),
    Forward(F),
}
impl Decision {
    pub fn select(
        mode: Mode,
        proxy: &Proxy,
        provider: Option<straumr_base::Shared<dyn LoginProvider>>,
    ) -> Self {
        let login = RouteLogin::select(proxy, provider);
        if !mode.allows_forwarding(proxy) {
            return Self::Tunnel(login);
        }
        match login {
            Login::Http(HttpLogin::Anonymous) => Self::Forward(Forward::Anonymous),
            Login::Http(HttpLogin::Header(header)) => Self::Forward(Forward::Header(header)),
            Login::Http(HttpLogin::Password(c)) => {
                Self::Forward(Forward::Password(Key::new(proxy.address(), &c)))
            }
            Login::Http(HttpLogin::Provider(_)) | Login::Socks4(_) | Login::Socks5(_) => {
                Self::Tunnel(login)
            }
        }
    }
    pub fn needs_turn(&self) -> bool {
        match self {
            Self::Tunnel(login) => matches!(login.gate(), Gate::Immediate(_)),
            Self::Forward(Forward::Password(_)) => true,
            Self::Forward(Forward::Anonymous | Forward::Header(_)) => false,
        }
    }
}

/// A provider can change its answer. Ordering and dialing see only
/// its first answer for this candidate, even across SOCKS retries.
#[derive(Clone)]
pub(crate) struct Choice {
    mode: Mode,
    decision: Arc<OnceLock<Decision>>,
}
impl Choice {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            decision: Arc::default(),
        }
    }
    pub fn select(&self, connector: &ProxyConnector, proxy: &Proxy) -> &Decision {
        self.decision
            .get_or_init(|| Decision::select(self.mode, proxy, connector.config.provider.clone()))
    }
    pub fn tunnels(&self, connector: &ProxyConnector, proxy: &Proxy) -> bool {
        // Ordering alone need not consult a provider on a mandatory tunnel.
        !self.mode.allows_forwarding(proxy)
            || matches!(self.select(connector, proxy), Decision::Tunnel(_))
    }
}

/// Resolver identity stays with the same login decision through reordering.
#[derive(Clone)]
pub(super) struct RouteCandidate<'a> {
    pub route: &'a Route,
    pub choice: Choice,
    position: crate::model::RoutePosition,
}
impl<'a> RouteCandidate<'a> {
    pub fn list(routes: &'a [Route], mode: Mode) -> Vec<Self> {
        let candidate = |(i, route)| Self {
            route,
            choice: Choice::new(mode),
            position: crate::model::RoutePosition::new(i, routes.len()).expect("enumerated route"),
        };
        routes.iter().enumerate().map(candidate).collect()
    }
    /// For the memory of proxies. `tunnels` says whether it is a tunnel that the proxy is asked for.
    pub fn contender(&self, tunnels: impl Fn(&Choice, &Proxy) -> bool) -> Contender<'a> {
        let (proxy, compares_tunnels) = match self.route {
            Route::Direct => (None, false),
            Route::Proxy(proxy) => (Some(proxy.address()), tunnels(&self.choice, proxy)),
        };
        Contender {
            position: self.index(),
            proxy,
            compares_tunnels,
        }
    }
    pub fn place(
        &self,
        connection: straumr_base::ids::ClientConnection,
    ) -> crate::model::ProxyRoute {
        crate::model::ProxyRoute {
            connection,
            position: self.position,
            proxy: match self.route {
                Route::Direct => None,
                Route::Proxy(proxy) => Some(proxy.scheme().into()),
            },
        }
    }
    pub fn index(&self) -> usize {
        self.position.index()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Resolver;
    #[test]
    fn ordering_and_admission_share_a_provider_decision() {
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
        struct Alternating(AtomicUsize);
        impl LoginProvider for Alternating {
            fn select(&self, _: &Proxy) -> Option<crate::LoginIdentity> {
                if self.0.fetch_add(1, SeqCst) == 0 {
                    Some(crate::LoginIdentity::INDEPENDENT)
                } else {
                    None
                }
            }

            fn start(
                &self,
                _: crate::LoginScheme,
                _: &Proxy,
            ) -> std::result::Result<Box<dyn crate::Exchange>, crate::LoginError> {
                unreachable!()
            }
        }
        let provider = Arc::new(Alternating(AtomicUsize::new(0)));
        let connector = ProxyConnector::new(Resolver::direct())
            .with_login(Arc::<Alternating>::clone(&provider));
        let proxy = Proxy::parse("u:p@p.test").unwrap();
        let choice = Choice::new(Mode::Forward);
        assert!(choice.tunnels(&connector, &proxy));
        let copy = choice.clone();
        let Decision::Tunnel(login) = copy.select(&connector, &proxy) else {
            panic!("provider requires tunnel")
        };
        assert!(matches!(login.gate(), Gate::Deferred(_)));
        assert_eq!(provider.0.load(SeqCst), 1);
        assert!(matches!(
            Choice::new(Mode::Forward).select(&connector, &proxy),
            Decision::Forward(Forward::Password(_))
        ));
    }

    #[test]
    fn forwarding_excludes_socks_and_connect_only_headers() {
        let plain = Proxy::parse("http://p").unwrap();
        let custom = plain.clone().with_header("X-Proxy", "value").unwrap();
        let auth = plain
            .clone()
            .with_header("Proxy-Authorization", "Other abc")
            .unwrap();
        for proxy in [custom, Proxy::parse("socks5h://p").unwrap()] {
            assert!(matches!(
                Decision::select(Mode::Forward, &proxy, None),
                Decision::Tunnel(_)
            ));
        }
        for proxy in [plain, auth, Proxy::parse("https://p").unwrap()] {
            assert!(matches!(
                Decision::select(Mode::Forward, &proxy, None),
                Decision::Forward(_)
            ));
            assert!(matches!(
                Decision::select(Mode::Tunnel, &proxy, None),
                Decision::Tunnel(_)
            ));
        }
    }
}
