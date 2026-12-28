//! ureq 3 transport for use after TCP, a proxy tunnel or a custom transport.
use crate::tls::trust::{NameCheck, ServerAuth};
use crate::{
    TlsStream,
    stream::transport_error,
    tls::{self, ClientConfig, ConfigError, Connection, HandshakeInfo, ReferenceName},
};
use alloc::{boxed::Box, sync::Arc, vec};
use std::{
    fmt,
    io::{self, Read, Write},
};
// unranked: nobody locks it, see `Secure`.
use straumr_base::Lock;
use ureq::{
    Agent, Error, Timeout,
    unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
    unversioned::transport::{
        Buffers, ConnectProxyConnector, ConnectionDetails, Connector, LazyBuffers, NextTimeout,
        SocksConnector, TcpConnector, Transport,
        time::{Duration, Instant},
    },
};

mod failure;
use failure::Failure;
pub use failure::UreqFailure;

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
    observer: Option<Arc<Observer>>,
}

type Observer = dyn Fn(&Secured<'_>) + Send + Sync;

/// A connection that [`TlsConnector`] has just secured, for
/// [`TlsConnector::on_handshake`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Secured<'a> {
    /// The name or address in the URL. The server has authenticated as that unless
    /// the connector was told to skip the check.
    pub server_name: &'a ReferenceName,
    /// The port in the URL, or 443. A resolver or a proxy may have led elsewhere.
    pub port: u16,
    pub handshake: HandshakeInfo,
}

impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let auth = self.config.trust.auth();
        f.debug_struct("TlsConnector")
            .field("insecure", &matches!(auth, ServerAuth::Dangerous))
            .field("any_hostname", &(auth.name_check() == NameCheck::Exempt))
            .finish_non_exhaustive()
    }
}
impl TlsConnector {
    /// Connects with `config`, whose server name is replaced by that in the URL.
    ///
    /// Without ALPN protocols in it `http/1.1` is offered. With any other than that it is
    /// [`ConfigError::ConnectorAlpn`]. One with an identity is
    /// [`ConfigError::ConnectorIdentity`]: it would authenticate to whatever server asks.
    ///
    /// ```
    /// # #[cfg(feature = "webpki-roots")] {
    /// use straumr_tls::{TlsConnector, tls::{ClientConfig, ClientPolicy, RootCertStore, Trust}};
    /// let trust = Trust::roots(RootCertStore::mozilla())?;
    /// let config = ClientConfig::builder(ClientPolicy::public(), trust).build()?;
    /// // ureq takes a proxy from the environment here, see `agent`.
    /// let settings = ureq::Agent::config_builder()
    ///     // Bound the handshake too. By default ureq has no global deadline.
    ///     .timeout_global(Some(std::time::Duration::from_secs(10)))
    ///     .build();
    /// let agent = TlsConnector::new(&config)?.agent(settings);
    /// # }
    /// # Ok::<(), straumr_tls::tls::ConfigError>(())
    /// ```
    pub fn new(config: &ClientConfig) -> Result<Self, ConfigError> {
        if config.settings.identity.is_some() {
            return Err(ConfigError::ConnectorIdentity);
        }
        let http = crate::ALPN_HTTP_11;
        if config.alpn_protocols().iter().any(|name| name != http) {
            return Err(ConfigError::ConnectorAlpn);
        }
        let config = config.to_builder().alpn(vec![http.to_vec()]).build()?;
        Ok(Self {
            config,
            observer: None,
        })
    }

    /// Builds a ureq agent with the default resolver, that goes to the server directly or
    /// through the proxy in `config`, or in the configuration of a request. An `https` URL
    /// whose host cannot be verified as a name or an address fails before it is looked up or a
    /// proxy hears of it.
    ///
    /// ureq looks for a proxy in the environment, and with its `win-system-proxy` in the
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
    // A proxy from the environment is honoured and not refused. ureq says that one is, but not
    // from which variable, nor whether the caller asked for it. Leaving it out would go
    // around a proxy that the host needs, and refusing it would fail for whoever has one.
    pub fn agent(self, config: ureq::config::Config) -> Agent {
        // Whichever has a connection first is the way, and the rest pass it on.
        let way =
            ().chain(SocksConnector::default())
                .chain(ConnectProxyConnector::default())
                .chain(TcpConnector::default());
        Agent::with_parts(
            config,
            Dialler(way).chain(self),
            NamedHosts(DefaultResolver::default()),
        )
    }

    /// Calls `observer` after every handshake that this connector and its later
    /// clones complete, for example to see which key-exchange group a server
    /// chose. It runs on the thread of the request, which waits for it. Its time
    /// counts towards the connection deadline, checked when it returns.
    ///
    /// ureq does not tell which connection a response came over. A request over a
    /// pooled connection makes no call, and one with redirects can make several. If
    /// this connector secures the connection to a proxy, it reports the proxy.
    pub fn on_handshake(mut self, observer: impl Fn(&Secured<'_>) + Send + Sync + 'static) -> Self {
        self.observer = Some(Arc::new(observer));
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
        None => ReferenceName::parse(host),
    }
    .ok_or(Failure::ServerName)
}

/// What [`reference_name`] refuses, for whoever comes before TLS.
fn named(uri: &ureq::http::Uri) -> Result<(), Failure> {
    if uri.scheme() == Some(&ureq::http::uri::Scheme::HTTPS) {
        reference_name(uri)?;
    }
    Ok(())
}

/// Looks up no host for TLS that could not be verified afterwards.
#[derive(Debug)]
struct NamedHosts(DefaultResolver);
impl Resolver for NamedHosts {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        named(uri)?;
        self.0.resolve(uri, config, timeout).map_err(looked_up)
    }
}
fn looked_up(error: Error) -> Error {
    match error {
        Error::Io(error) => Failure::Lookup(error).into(),
        error => error,
    }
}

/// The way to the server, that says of what the system refused that it was the connection.
///
/// It asks no proxy for a host that could not be verified afterwards. Most proxies look up the
/// host themselves, and then [`NamedHosts`] is never asked about it.
#[derive(Debug)]
struct Dialler<C>(C);
impl<In: Transport, C: Connector<In>> Connector<In> for Dialler<C> {
    type Out = C::Out;
    fn connect(
        &self,
        details: &ConnectionDetails,
        previous: Option<In>,
    ) -> Result<Option<Self::Out>, Error> {
        named(details.uri)?;
        self.0.connect(details, previous).map_err(dialled)
    }
}
/// What has no code of the system stays as it is, since ureq says things of its own here: that
/// the agent was shut down, a refusal where there was no address to try, and what a SOCKS
/// proxy answered.
///
/// On macOS the code can be `EINVAL` for a peer that resets at once: it is what the system
/// says to `TCP_NODELAY` then, which ureq sets after the connect. A connect can fail with it
/// for reasons of its own, so it is not made a reset here.
fn dialled(error: Error) -> Error {
    match error {
        Error::Io(error) if error.raw_os_error().is_some() => Failure::Dial(error).into(),
        error => error,
    }
}

impl<T: Transport> Connector<T> for TlsConnector {
    type Out = Box<dyn Transport>;
    fn connect(
        &self,
        d: &ConnectionDetails,
        previous: Option<T>,
    ) -> Result<Option<Self::Out>, Error> {
        let Some(t) = previous else { return Ok(None) };
        if !d.needs_tls() || t.is_tls() {
            return Ok(Some(t.boxed()));
        }
        let name = reference_name(d.uri)?;
        let cfg = self.config.with_server_name(name.clone());
        // The host is the caller's to add to an error.
        let conn = Connection::client(&cfg).map_err(tls::Error::into_io);
        let conn = conn.map_err(Failure::Stream)?;
        let wire = Wire {
            transport: t.boxed(),
            clock: Arc::clone(&d.current_time),
            started: d.now,
            timeout: d.timeout,
            write_failed: false,
        };
        wire.remaining()?;
        let mut stream = TlsStream::new(wire, conn).map_err(reported)?;
        if let Some(observer) = &self.observer
            && let Some(handshake) = stream.connection().handshake_info()
        {
            observer(&Secured {
                server_name: &name,
                port: d.uri.port_u16().unwrap_or(443),
                handshake,
            });
        }
        // Finishing the handshake and reporting it may have taken the last
        // of the connect budget after the final transport operation.
        stream.get_mut().remaining()?;
        Ok(Some(Box::new(Secure {
            // unranked: as above.
            stream: Lock::new(stream),
            buffers: LazyBuffers::new(d.config.input_buffer_size(), d.config.output_buffer_size()),
        })))
    }
}
/// ureq's transport as TLS needs it. ureq gives its timeouts the kind `Other`,
/// and what TLS may ask for again goes by the kind.
struct Wire {
    transport: Box<dyn Transport>,
    clock: Arc<dyn Fn() -> Instant + Send + Sync>,
    started: Instant,
    timeout: NextTimeout,
    write_failed: bool,
}

impl Wire {
    // During setup the start is the one supplied by ureq. Its public
    // TransportAdapter::set_timeout would start the clock over.
    fn remaining(&self) -> Result<NextTimeout, Error> {
        let mut timeout = self.timeout;
        if let Duration::Exact(limit) = timeout.after {
            let now = (self.clock)();
            let elapsed = match (self.started, now) {
                (Instant::Exact(start), Instant::Exact(end)) => {
                    end.saturating_duration_since(start)
                }
                _ if now > self.started => limit,
                _ => core::time::Duration::ZERO,
            };
            if elapsed >= limit {
                return Err(Error::Timeout(timeout.reason));
            }
            timeout.after = Duration::Exact(limit - elapsed);
        }
        Ok(timeout)
    }

    fn set_timeout(&mut self, timeout: NextTimeout) {
        self.started = (self.clock)();
        self.timeout = timeout;
    }
}

/// The limit that ureq's `error` says has run out.
fn timeout(error: &io::Error) -> Option<Timeout> {
    match failure::carried(error)? {
        Error::Timeout(reason) => Some(*reason),
        _ => None,
    }
}

impl Read for Wire {
    /// ureq goes on after some of its timeouts: it sends the body if no `100
    /// Continue` has come in time.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.remaining()
            .and_then(|timeout| self.transport.maybe_await_input(timeout))
            .map_err(Error::into_io)
            .map_err(|error| match timeout(&error) {
                Some(reason) => io::Error::new(io::ErrorKind::TimedOut, Error::Timeout(reason)),
                None => error,
            })?;
        let buffers = self.transport.buffers();
        let input = buffers.input();
        let n = input.len().min(buf.len());
        buf[..n].copy_from_slice(&input[..n]);
        buffers.input_consume(n);
        Ok(n)
    }
}
impl Write for Wire {
    /// A transport of ureq is given a block whole and cannot say how much of
    /// it is gone, so no failure of its can be made up for by a second try.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.write_failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        let output = self.transport.buffers().output();
        let n = output.len().min(buf.len());
        output[..n].copy_from_slice(&buf[..n]);
        self.remaining()
            .and_then(|timeout| self.transport.transmit_output(n, timeout))
            .map_err(|error| {
                self.write_failed = true;
                let error = error.into_io();
                let kind = straumr_time::lasting(error.kind());
                if kind == error.kind() {
                    error
                } else {
                    io::Error::new(kind, Error::Io(error))
                }
            })?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The error for ureq, which knows its own timeouts by their type and looks into nothing else
/// that is here.
fn reported(error: io::Error) -> Error {
    // Of a read, which can be made again.
    if let Some(reason) = timeout(&error) {
        return Error::Timeout(reason);
    }
    match transport_error(&error).and_then(timeout) {
        // An answer to the peer could not be sent in that time. For ureq this
        // limit would be the signal to send the body, on a stream that is over.
        Some(Timeout::Await100) | None => Failure::Stream(error).into(),
        Some(reason) => Error::Timeout(reason),
    }
}

// An outstanding external signing operation is Send but need not be Sync.
// Transport requires Sync, and all access here is exclusive.
struct Secure {
    // unranked: as above.
    stream: Lock<TlsStream<Wire>>,
    buffers: LazyBuffers,
}
impl fmt::Debug for Secure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("straumr TLS")
    }
}
impl Transport for Secure {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }
    fn transmit_output(&mut self, n: usize, timeout: NextTimeout) -> Result<(), Error> {
        let s = self.stream.get_mut();
        s.get_mut().set_timeout(timeout);
        s.write_all(
            self.buffers
                .output()
                .get(..n)
                .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?,
        )
        .map_err(reported)?;
        // The stream has taken the last record even if the transport has not.
        // ureq starts another clock after this.
        s.flush().map_err(reported)
    }
    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, Error> {
        let s = self.stream.get_mut();
        s.get_mut().set_timeout(timeout);
        let n = s.read(self.buffers.input_append_buf()).map_err(reported)?;
        self.buffers.input_appended(n);
        Ok(n > 0)
    }
    fn is_open(&mut self) -> bool {
        let s = self.stream.get_mut();
        // ureq probes the socket and checks its HTTP buffer. Account for
        // read-ahead between those two, including the transport under TLS.
        if !self.buffers.input().is_empty() || !s.reusable_client() {
            return false;
        }
        let wire = &mut s.get_mut().transport;
        wire.buffers().input().is_empty() && wire.is_open()
    }
    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::{ClientPolicy, Identity, IssuerPolicy, SigningKey, Trust};

    fn trusting_a_stranger() -> crate::tls::ClientConfigBuilder {
        ClientConfig::builder(ClientPolicy::public(), Trust::in_a_stranger())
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
        let roots = |config: &ClientConfig| config.trust.auth().roots().unwrap().len();
        assert_eq!(roots(config), 1);
        assert_eq!(config.trust.auth().name_check(), NameCheck::Required);
        assert_eq!(
            config.engines.common.issuer_policy,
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
        let alpn = Some(ConfigError::ConnectorAlpn);
        for (protocols, expected) in [
            (vec![], None),
            (vec![http1()], None),
            (vec![b"h2".to_vec()], alpn.clone()),
            (vec![b"h2".to_vec(), http1()], alpn),
        ] {
            assert_eq!(refusal(trusting_a_stranger().alpn(protocols)), expected);
        }
        let (cert, key) =
            crate::x509::Certificate::loopback_server(&crate::test_dates::validity(), &[]).unwrap();
        let own = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
        let expected = Some(ConfigError::ConnectorIdentity);
        assert_eq!(refusal(trusting_a_stranger().identity(own)), expected);
    }

    #[test]
    fn a_lookup_and_a_dial_are_marked_on_the_word_of_the_system() {
        let own = || io::Error::new(io::ErrorKind::ConnectionRefused, "ureq's own");
        let system = || io::Error::from_raw_os_error(1);
        assert!(matches!(
            UreqFailure::of(&looked_up(own().into())),
            Some(UreqFailure::Lookup(Some(_)))
        ));
        assert!(matches!(
            UreqFailure::of(&dialled(system().into())),
            Some(UreqFailure::Connection(e)) if e.raw_os_error() == Some(1)
        ));
        assert!(matches!(
            UreqFailure::of(&dialled(own().into())),
            Some(UreqFailure::Io(_))
        ));
        for mark in [looked_up, dialled] {
            let error = mark(Error::Timeout(Timeout::Global));
            assert!(matches!(error, Error::Timeout(Timeout::Global)));
        }
    }

    /// Known before the lookup, which would say something else or find somebody.
    #[test]
    fn a_host_that_cannot_be_verified_is_not_looked_up() {
        let connector = TlsConnector::new(&trusting_a_stranger().build().unwrap()).unwrap();
        let config = Agent::config_builder().proxy(None).build();
        for url in ["https://1.2.3/", "https://0x7f000001/"] {
            let error = connector.clone().agent(config.clone()).get(url).call();
            let error = error.unwrap_err();
            let failure = UreqFailure::of(&error);
            assert!(matches!(failure, Some(UreqFailure::ServerName)), "{url}");
        }
    }
}
