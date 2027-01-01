//! ureq 3 transport for use after TCP, a proxy tunnel or a custom transport.
//! The family releases together. A separate adapter crate would still require
//! the same release on a ureq change, so the optional dependency stops here.
use crate::tls::trust::NameCheck;
use crate::tls::{ClientConfig, HandshakeInfo, ReferenceName};
use alloc::sync::Arc;
use std::fmt;
use ureq::{
    Agent, Error,
    unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
    unversioned::transport::{
        ConnectProxyConnector, ConnectionDetails, Connector, NextTimeout, SocksConnector,
        TcpConnector, Transport,
    },
};

mod bridge;
mod failure;
use failure::Failure;
pub use failure::{UreqFailure, UreqReport, UreqRole, UreqStage};

/// Which buffer of a ureq transport has zero capacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UreqBuffer {
    Input,
    Output,
}

// The agent checks its defaults, a request can override them, and the TLS
// connector can also be installed on its own in a custom chain.
fn check_buffers(config: &ureq::config::Config, role: UreqRole) -> Result<(), Error> {
    let buffer = if config.input_buffer_size() == 0 {
        UreqBuffer::Input
    } else if config.output_buffer_size() == 0 {
        UreqBuffer::Output
    } else {
        return Ok(());
    };
    Err(Failure::ZeroBuffer(buffer).at(role))
}

/// Agent-wide routing. A per-request proxy can still override this.
pub enum UreqRouting {
    /// Override even a proxy already on the builder.
    Direct,
    /// Use this proxy and its exceptions.
    Proxy(ureq::Proxy),
    /// Accept the builder's selection, including ambient discovery by default.
    Builder,
}

/// TLS for ureq, as the last of a chain of connectors.
///
/// Everything about it is in the [`ClientConfig`]: whom it trusts, what it offers, its clock.
/// Whoever has one has settings that can be used, so nothing about them is left to be found
/// once there is a connection. The `tls_config` of ureq is not read, whether it asks for less
/// verification or for other roots.
///
/// A body without a length that is cut off before the server's close_notify is an error, and
/// not the end that ureq would make of it.
///
/// If TLS or the connection under it fails, that is a `ureq::Error::Timeout`, or an
/// `Error::Other` that [`UreqFailure::of`] reads.
///
/// It goes to every server that a URL, a redirect or a proxy leads to, and so do an exemption
/// or a verifier in the configuration.
#[derive(Clone)]
pub struct TlsConnector {
    config: ClientConfig,
    observer: Option<straumr_base::Shared<Observer>>,
    proxy_resolver: Option<ProxyMarker>,
}

type Observer = dyn Fn(&Secured<'_>) + Send + Sync;

/// A connection that [`TlsConnector`] has just secured, for
/// [`TlsConnector::on_handshake`].
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct Secured<'a> {
    /// The name or address in the URL. The server has authenticated as that unless
    /// the connector was told to skip the check.
    pub server_name: &'a ReferenceName,
    /// The port in the URL, or 443. A resolver or a proxy may have led elsewhere.
    pub port: u16,
    pub handshake: HandshakeInfo,
}

impl fmt::Debug for Secured<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Secured")
            .field("handshake", &self.handshake.negotiated)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let names = self.config.trust().auth().names();
        f.debug_struct("TlsConnector")
            .field("insecure", &names.is_none())
            .field("any_hostname", &(names == Some(NameCheck::Exempt)))
            .finish_non_exhaustive()
    }
}
/// Why the configuration cannot be shared by all requests of a ureq agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectorError {
    Identity,
    Alpn,
}
impl fmt::Display for ConnectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Identity => "a connector for any server cannot have a client identity",
            Self::Alpn => "the connector speaks http/1.1 alone",
        })
    }
}
impl core::error::Error for ConnectorError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for ConnectorError {}
impl TlsConnector {
    /// Connects with `config`, whose server name is replaced by that in the URL.
    ///
    /// Without ALPN protocols in it `http/1.1` is offered. With any other than that it is
    /// [`ConnectorError::Alpn`]. One with an identity is
    /// [`ConnectorError::Identity`]: it would authenticate to whatever server asks.
    ///
    /// ```
    /// # #[cfg(feature = "webpki-roots")] {
    /// use straumr_pki::RootCertStore;
    /// use straumr_tls::{TlsConnector, tls::{ClientConfig, ClientPolicy, Trust}};
    /// let trust = Trust::roots(RootCertStore::mozilla())?;
    /// let config = ClientConfig::builder(ClientPolicy::public(), trust).build()?;
    /// let settings = ureq::Agent::config_builder()
    ///     // Bound the handshake too. By default ureq has no global deadline.
    ///     .timeout_global(Some(std::time::Duration::from_secs(10)));
    /// let agent = TlsConnector::new(&config)?.agent(straumr_tls::UreqRouting::Direct, settings)?;
    /// # }
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(config: &ClientConfig) -> Result<Self, ConnectorError> {
        if config.settings.identity.is_some() {
            return Err(ConnectorError::Identity);
        }
        let http = crate::ALPN_HTTP_11;
        if config.alpn_protocols().iter().any(|name| name != http) {
            return Err(ConnectorError::Alpn);
        }
        let config = config.for_http1();
        Ok(Self {
            config,
            observer: None,
            proxy_resolver: None,
        })
    }

    /// Builds a ureq agent with the default resolver, that goes to the server directly or
    /// through the proxy selected by `routing`, or in the configuration of a request. An `https` URL
    /// whose host cannot be verified as a name or an address fails before it is looked up or a
    /// proxy hears of it.
    ///
    /// With [`UreqRouting::Builder`], ureq looks for a proxy in the environment, and with its `win-system-proxy` in the
    /// settings of Windows, unless the configuration is built with one or with `proxy(None)`
    /// for none. SOCKS proxies work too. TLS to an HTTPS proxy is that of this connector, and so
    /// has to satisfy the same [`ClientConfig`].
    ///
    /// An HTTP or HTTPS proxy is asked for a tunnel with `CONNECT` for an `https` URL. A request
    /// for an `http` URL is forwarded: the proxy gets it with the full URL, and a refusal such as
    /// 403 or 407 is an ordinary response, of which ureq makes `ureq::Error::StatusCode` unless
    /// told otherwise. For a tunnel there as well, give the configuration a proxy that was built
    /// with `force_tunnel(true)` of `ureq::ProxyBuilder`.
    ///
    /// ureq reads the variables by a rule of its own, and nothing here changes that. It uses
    /// `HTTP_PROXY` under CGI too, where whoever sends a request can choose it with a `Proxy`
    /// header, and it passes over a value that it cannot read, so it can go to the server
    /// directly. Where that matters, give the configuration a proxy that you made yourself, or
    /// `proxy(None)`.
    /// [Proxy discovery](https://github.com/folknor/straumr/blob/main/docs/proxy-discovery.md#ureq-reads-the-variables-by-its-own-rule)
    /// compares this rule with that of straumr-proxy.
    ///
    /// For a transport of your own, chain this connector after it and construct the agent with
    /// `Agent::with_parts`. A host that cannot be verified is then refused once the chain
    /// comes to this connector, and [`UreqFailure`] knows less about a lookup or a dial that
    /// failed. A proxy is used only if the chain has a connector for it: without one, ureq may
    /// go to the server directly.
    ///
    /// A zero input or output buffer returns [UreqFailure::ZeroBuffer].
    /// Custom connectors before this one must check their own buffer sizes.
    pub fn agent(
        mut self,
        routing: UreqRouting,
        builder: ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
    ) -> Result<Agent, Error> {
        let config = match routing {
            UreqRouting::Direct => builder.proxy(None),
            UreqRouting::Proxy(proxy) => builder.proxy(Some(proxy)),
            UreqRouting::Builder => builder,
        }
        .build();
        check_buffers(&config, UreqRole::Unknown)?;
        // Whichever has a connection first is the way, and the rest pass it on.
        let way =
            ().chain(SocksConnector::default())
                .chain(ConnectProxyConnector::default())
                .chain(TcpConnector::default());
        let proxy = ProxyMarker(Arc::new(NamedHosts(
            DefaultResolver::default(),
            UreqRole::Proxy,
        )));
        self.proxy_resolver = Some(proxy.clone());
        Ok(Agent::with_parts(
            config,
            Dialler(way, proxy).chain(self),
            NamedHosts(DefaultResolver::default(), UreqRole::Origin),
        ))
    }

    /// Calls `observer` after every handshake that this connector and its later
    /// clones complete, for example to see which key-exchange group a server
    /// chose. It runs on the thread of the request, which waits for it. Its time
    /// counts towards the connection deadline, checked when it returns. The deadline
    /// cannot interrupt a blocked observer. A panic unwinds through the request.
    ///
    /// ureq does not tell which connection a response came over. A request over a
    /// pooled connection makes no call, and one with redirects can make several. If
    /// this connector secures the connection to a proxy, it reports the proxy.
    pub fn on_handshake(mut self, observer: impl Fn(&Secured<'_>) + Send + Sync + 'static) -> Self {
        self.observer = Some(straumr_base::Shared::new(Arc::new(observer)));
        self
    }
}

/// Whom the server at `uri` has to be.
fn reference_name(uri: &ureq::http::Uri) -> Result<ReferenceName, Failure> {
    let host = uri.host().ok_or(Failure::ServerName)?;
    // URI brackets denote IPv6 only. Never turn bracketed input into DNS.
    match host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        Some(ip) => ip
            .parse::<core::net::Ipv6Addr>()
            .ok()
            .map(|ip| ReferenceName::Ip(ip.into())),
        None => ReferenceName::parse(host).ok(),
    }
    .ok_or(Failure::ServerName)
}

/// Only the resolver has no transport details to consult.
fn checked_destination(
    uri: &ureq::http::Uri,
    needs_tls: bool,
) -> Result<Option<(ReferenceName, u16)>, Failure> {
    let target = destination(uri)?;
    if needs_tls != target.is_some() {
        return Err(Failure::TlsMismatch);
    }
    Ok(target)
}

fn destination(uri: &ureq::http::Uri) -> Result<Option<(ReferenceName, u16)>, Failure> {
    const HTTPS_PORT: u16 = 443;
    if uri.scheme() != Some(&ureq::http::uri::Scheme::HTTPS) {
        return Ok(None);
    }
    Ok(Some((
        reference_name(uri)?,
        uri.port_u16().unwrap_or(HTTPS_PORT),
    )))
}

/// Looks up no host for TLS that could not be verified afterwards.
#[derive(Debug)]
struct NamedHosts(DefaultResolver, UreqRole);
// CONNECT forwards our resolver by reference to its nested chain. Keep
// that allocation alive throughout and compare only with the proxy.
#[derive(Debug, Clone)]
struct ProxyMarker(Arc<NamedHosts>);
const _: () = assert!(core::mem::size_of::<NamedHosts>() > 0);
impl ProxyMarker {
    fn role(&self, d: &ConnectionDetails) -> UreqRole {
        if core::ptr::addr_eq(self.0.as_ref() as &dyn Resolver, d.resolver) {
            UreqRole::Proxy
        } else {
            UreqRole::Origin
        }
    }
}
impl Resolver for NamedHosts {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        destination(uri).map_err(|e| e.at(self.1))?;
        self.0
            .resolve(uri, config, timeout)
            .map_err(|e| looked_up(e, self.1))
    }
}
fn looked_up(error: Error, role: UreqRole) -> Error {
    match error {
        Error::Io(error) => Failure::Lookup(error.into()).at(role),
        error => error,
    }
}

/// The way to the server, that says of what the system refused that it was the connection.
///
/// It asks no proxy for a host that could not be verified afterwards. Most proxies look up the
/// host themselves, and then [`NamedHosts`] is never asked about it.
#[derive(Debug)]
struct Dialler<C>(C, ProxyMarker);
impl<In: Transport, C: Connector<In>> Connector<In> for Dialler<C> {
    type Out = C::Out;
    fn connect(
        &self,
        details: &ConnectionDetails,
        previous: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        let role = self.1.role(details);
        check_buffers(details.config, role)?;
        checked_destination(details.uri, details.needs_tls()).map_err(|e| e.at(role))?;
        // The target has already been resolved. CONNECT asks this resolver
        // about the proxy and passes it to the nested connector chain. The
        // outer TLS connector still receives the original details.
        let nested = ConnectionDetails {
            uri: details.uri,
            addrs: details.addrs.clone(),
            config: details.config,
            resolver: self.1.0.as_ref(),
            request_level: details.request_level,
            now: details.now,
            timeout: details.timeout,
            current_time: std::sync::Arc::clone(&details.current_time),
            run_connector: std::sync::Arc::clone(&details.run_connector),
            register_shutdown: std::sync::Arc::clone(&details.register_shutdown),
        };
        self.0
            .connect(&nested, previous)
            .map_err(|e| dialled(e, role))
    }
}
/// What has no code of the system stays as it is, since ureq says things of its own here: that
/// the agent was shut down, a refusal where there was no address to try, and what a SOCKS
/// proxy answered.
///
/// On macOS the code can be `EINVAL` for a peer that resets at once: it is what the system
/// says to `TCP_NODELAY` then, which ureq sets after the connect. A connect can fail with it
/// for reasons of its own, so it is not made a reset here.
fn dialled(error: Error, role: UreqRole) -> Error {
    match error {
        Error::Io(error) if error.raw_os_error().is_some() => Failure::Dial(error.into()).at(role),
        error => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use std::io;
    use ureq::Timeout;

    #[test]
    fn ureq_destination_matches_the_transport() {
        use ureq::unversioned::transport::time::Instant;
        let resolver = DefaultResolver::default();
        let config = Agent::config_builder().proxy(None).build();
        for (url, port) in [
            ("http://localhost/", None),
            ("https://localhost/", Some(443)),
            ("https://[::1]:8443/", Some(8443)),
        ] {
            let details = ConnectionDetails {
                uri: &url.parse().unwrap(),
                config: &config,
                addrs: resolver.empty(),
                resolver: &resolver,
                request_level: false,
                now: Instant::AlreadyHappened,
                current_time: Arc::new(|| Instant::AlreadyHappened),
                timeout: NextTimeout::default(),
                run_connector: Arc::new(|_| unreachable!()),
                register_shutdown: Arc::new(|_| unreachable!()),
            };
            let target = destination(details.uri).unwrap();
            assert_eq!(details.needs_tls(), target.is_some());
            assert!(matches!(
                checked_destination(details.uri, !details.needs_tls()),
                Err(Failure::TlsMismatch)
            ));
            assert_eq!(target.map(|(_, p)| p), port);
        }
    }

    use crate::tls::{ClientPolicy, Identity, IssuerPolicy, SigningKey, Trust};

    fn trusting_a_stranger() -> crate::tls::ClientConfigBuilder {
        ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
    }

    #[test]
    fn connector_reuses_the_offer_without_announcing_the_key_log_again() {
        let sink = Arc::new(crate::tls::WriterKeyLog::new(std::io::sink()));
        let config = trusting_a_stranger().key_log(sink).build().unwrap();
        let (connector, events) =
            straumr_test_events::observed(|| TlsConnector::new(&config).unwrap());
        assert!(events.is_empty());
        assert!(connector.config.logs_keys());
        assert!(config.alpn_protocols().is_empty());
        assert!(Arc::ptr_eq(
            &config.engines.plan,
            &connector.config.engines.plan
        ));
        assert_eq!(
            connector.config.engines.common.alpn_protocols.names(),
            [crate::ALPN_HTTP_11]
        );
    }

    /// Nothing that was decided about trust is added to or lost.
    #[test]
    fn the_configuration_decides() {
        let build = |builder: crate::tls::ClientConfigBuilder| {
            TlsConnector::new(&builder.build().unwrap()).unwrap()
        };
        let connector =
            build(trusting_a_stranger().policy(|p| p.issuers(IssuerPolicy::refuse_p256())));
        let config = &connector.config;
        let roots = |config: &ClientConfig| config.trust().as_roots().unwrap().root_store().len();
        assert_eq!(roots(config), 1);
        assert_eq!(config.trust().auth().names(), Some(NameCheck::Required));
        assert_eq!(
            *config.engines.common.rules.issuers(),
            IssuerPolicy::refuse_p256()
        );
        assert_eq!(config.alpn_protocols(), [crate::ALPN_HTTP_11]);
        // Any name, but still from the same root alone.
        let lax = Trust::in_a_stranger().dangerously_accept_invalid_hostnames();
        let lax = build(trusting_a_stranger().trust(lax));
        assert_eq!(roots(&lax.config), 1);
        assert!(alloc::format!("{lax:?}").contains("insecure: false, any_hostname: true"));
        let unchecked = Trust::dangerously_accept_invalid_certificates();
        let unchecked = build(trusting_a_stranger().trust(unchecked));
        assert!(alloc::format!("{unchecked:?}").contains("insecure: true"));
    }

    #[test]
    fn a_connector_for_any_server_speaks_http1_and_shows_nobody_an_identity() {
        let refusal = |builder: crate::tls::ClientConfigBuilder| {
            TlsConnector::new(&builder.build().unwrap()).err()
        };
        let http1 = || crate::ALPN_HTTP_11.to_vec();
        let alpn = Some(ConnectorError::Alpn);
        for (protocols, expected) in [
            (vec![], None),
            (vec![http1()], None),
            (vec![b"h2".to_vec()], alpn),
            (vec![b"h2".to_vec(), http1()], alpn),
        ] {
            assert_eq!(refusal(trusting_a_stranger().alpn(protocols)), expected);
        }
        let (cert, key) =
            crate::x509::Certificate::loopback_server(&crate::test_dates::validity(), &[]).unwrap();
        let own = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
        let expected = Some(ConnectorError::Identity);
        assert_eq!(refusal(trusting_a_stranger().identity(own)), expected);
    }

    #[test]
    fn a_lookup_and_a_dial_are_marked_on_the_word_of_the_system() {
        let own = || io::Error::new(io::ErrorKind::ConnectionRefused, "ureq's own");
        let system = || io::Error::from_raw_os_error(1);
        assert!(matches!(
            UreqFailure::of(&looked_up(own().into(), UreqRole::Origin)),
            Some(UreqFailure::Lookup(Some(_)))
        ));
        assert!(matches!(
            UreqFailure::of(&dialled(system().into(),UreqRole::Origin)),
            Some(UreqFailure::Connection(e)) if e.raw_os_error() == Some(1)
        ));
        assert!(matches!(
            UreqFailure::of(&dialled(own().into(), UreqRole::Origin)),
            Some(UreqFailure::Io(_))
        ));
        for mark in [looked_up, dialled] {
            let error = mark(Error::Timeout(Timeout::Global), UreqRole::Origin);
            assert!(matches!(error, Error::Timeout(Timeout::Global)));
        }
    }

    /// Known before the lookup, which would say something else or find somebody.
    #[test]
    fn a_host_that_cannot_be_verified_is_not_looked_up() {
        let connector = TlsConnector::new(&trusting_a_stranger().build().unwrap()).unwrap();
        let agent = connector
            .agent(UreqRouting::Direct, Agent::config_builder())
            .unwrap();
        for url in ["https://1.2.3/", "https://0x7f000001/"] {
            let error = agent.get(url).call();
            let error = error.unwrap_err();
            let failure = UreqFailure::of(&error);
            assert!(matches!(failure, Some(UreqFailure::ServerName)), "{url}");
        }
    }
}
