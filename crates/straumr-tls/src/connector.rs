//! ureq 3 transport for use after TCP, a proxy tunnel or a custom transport.
use crate::tls::config::{NameCheck, PlatformVerifier, ServerAuth};
use crate::{
    TlsStream,
    stream::{invalid, transport_error},
    tls::{
        CertificateVerifier, ClientConfig, ClientPolicy, Connection, HandshakeInfo, IssuerPolicy,
        ReferenceName, RootCertStore,
    },
};
use alloc::{boxed::Box, sync::Arc, vec};
use std::{
    fmt,
    io::{self, Read, Write},
    sync::{Mutex, OnceLock},
};
use ureq::{
    Agent, Error, Timeout,
    unversioned::resolver::DefaultResolver,
    unversioned::transport::{
        Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, TcpConnector, Transport,
        TransportAdapter,
        time::{Duration, Instant},
    },
};

/// Uses Mozilla roots by default. Native and custom trust are explicit.
#[derive(Clone, Default)]
pub struct TlsConnector {
    trust: Trust,
    allow_legacy_ems: bool,
    policy: ClientPolicy,
    /// In place of the rule in `policy`, if it was set.
    issuers: Option<IssuerPolicy>,
    observer: Option<Arc<Observer>>,
    /// The configuration every connection starts from, built on first use and
    /// shared by clones. Each connection only adds its server name.
    base: Arc<OnceLock<ClientConfig>>,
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

#[derive(Clone, Default)]
struct Trust {
    auth: ServerAuth,
    roots: Option<RootCertStore>,
}
impl fmt::Debug for TlsConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConnector")
            .field(
                "insecure",
                &matches!(self.trust.auth, ServerAuth::Dangerous),
            )
            .field(
                "any_hostname",
                &(self.trust.auth.name_check() == NameCheck::Exempt),
            )
            .finish_non_exhaustive()
    }
}
impl TlsConnector {
    /// Builds a ureq agent with the default resolver and TCP followed by TLS.
    ///
    /// Set `config` with `proxy(None)` for direct requests. For proxy tunnels
    /// or custom transports, chain this connector after the appropriate
    /// transport and construct the agent with `Agent::with_parts`.
    pub fn agent(self, config: ureq::config::Config) -> Agent {
        Agent::with_parts(
            config,
            ().chain(TcpConnector::default()).chain(self),
            DefaultResolver::default(),
        )
    }

    /// Set to false only for legacy peers. Disables exporters if the TLS 1.2
    /// handshake completes without EMS.
    pub fn require_extended_master_secret(mut self, required: bool) -> Self {
        self.allow_legacy_ems = !required;
        self.base = Arc::default();
        self
    }
    /// Which versions, groups, suites and signatures to permit, in place of
    /// [`ClientPolicy::public`]. One that cannot be used fails every request with
    /// `InvalidInput`.
    pub fn with_policy(mut self, policy: ClientPolicy) -> Self {
        self.policy = policy;
        self.base = Arc::default();
        self
    }
    /// Decide which keys the issuers of a server's certificate may have, see
    /// [`ClientPolicy::issuers`]. It counts instead of the rule in the policy, whichever
    /// is set first.
    pub fn issuer_policy(mut self, policy: IssuerPolicy) -> Self {
        self.issuers = Some(policy);
        self.base = Arc::default();
        self
    }
    /// Calls `observer` after every handshake that this connector and its later
    /// clones complete, for example to see which key-exchange group a server
    /// chose. It runs on the thread of the request, which waits for it.
    ///
    /// ureq does not tell which connection a response came over. A request over a
    /// pooled connection makes no call, and one with redirects can make several. If
    /// this connector secures the connection to a proxy, it reports the proxy.
    pub fn on_handshake(mut self, observer: impl Fn(&Secured<'_>) + Send + Sync + 'static) -> Self {
        self.observer = Some(Arc::new(observer));
        self
    }
    pub fn with_roots(roots: RootCertStore) -> Self {
        Self {
            trust: Trust {
                roots: Some(roots),
                ..Trust::default()
            },
            ..Self::default()
        }
    }
    /// Delegate trust to the platform as in
    /// [`ClientConfigBuilder::platform_verifier`](crate::tls::ClientConfigBuilder::platform_verifier).
    pub fn with_platform_verifier(verifier: Arc<dyn CertificateVerifier>) -> Self {
        Self::delegating(PlatformVerifier::Opaque(verifier))
    }
    pub(crate) fn delegating(verifier: PlatformVerifier) -> Self {
        Self {
            trust: Trust {
                auth: ServerAuth::Platform(verifier, NameCheck::Required),
                roots: None,
            },
            ..Self::default()
        }
    }
    /// Disables server authentication, allowing active interception.
    pub fn dangerously_accept_invalid_certificates(self) -> Self {
        Self {
            trust: Trust {
                auth: ServerAuth::Dangerous,
                roots: None,
            },
            base: Arc::default(),
            ..self
        }
    }
    /// Accept certificates issued for another name, from every server this
    /// connector reaches, redirects included. The rest of the trust chosen
    /// before still counts, see
    /// [`ClientConfigBuilder::dangerously_accept_invalid_hostnames`](crate::tls::ClientConfigBuilder::dangerously_accept_invalid_hostnames).
    ///
    /// After `dangerously_accept_invalid_certificates` there is no trust left
    /// to keep, so every certificate is refused.
    pub fn dangerously_accept_invalid_hostnames(self) -> Self {
        let roots = match &self.trust.auth {
            // `None` would mean the Mozilla roots, which nobody chose.
            ServerAuth::Dangerous => Some(RootCertStore::new()),
            _ => self.trust.roots,
        };
        Self {
            trust: Trust {
                auth: self.trust.auth.exempt_name(),
                roots,
            },
            base: Arc::default(),
            ..self
        }
    }

    fn base(&self) -> io::Result<&ClientConfig> {
        if let Some(config) = self.base.get() {
            return Ok(config);
        }
        let policy = match &self.issuers {
            Some(issuers) => self.policy.clone().issuers(issuers.clone()),
            None => self.policy.clone(),
        };
        let cfg = ClientConfig::builder(policy)
            .require_extended_master_secret(!self.allow_legacy_ems)
            .alpn(vec![crate::ALPN_HTTP_11.to_vec()]);
        let cfg = match &self.trust.auth {
            ServerAuth::Dangerous => cfg.dangerously_accept_invalid_certificates(),
            ServerAuth::Platform(v, _) => cfg.delegate(v.clone()),
            ServerAuth::Builtin(_) => match &self.trust.roots {
                Some(r) => cfg.roots(r.clone()),
                #[cfg(feature = "webpki-roots")]
                None => cfg.roots(RootCertStore::mozilla()),
                #[cfg(not(feature = "webpki-roots"))]
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        crate::tls::ConfigError::MissingTrust,
                    ));
                }
            },
        };
        let cfg = match self.trust.auth.name_check() {
            NameCheck::Required => cfg,
            NameCheck::Exempt => cfg.dangerously_accept_invalid_hostnames(),
        };
        let built = cfg
            .build()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(self.base.get_or_init(|| built))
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
        let host = d
            .uri
            .host()
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        // URI brackets denote IPv6 only. Never turn bracketed input into DNS.
        let name = match host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            Some(ip) => ip
                .parse::<core::net::Ipv6Addr>()
                .ok()
                .map(|ip| crate::tls::ReferenceName::Ip(ip.into())),
            None => crate::tls::ReferenceName::parse(host),
        }
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                crate::tls::ConfigError::InvalidServerName,
            )
        })?;
        let cfg = self.base()?.with_server_name(name.clone());
        // Errors stay as ureq and callers recognise them (a timeout, a
        // certificate error to downcast); wrapping them to add the host
        // would hide both, so the host is the caller's to add.
        let conn = Connection::client(&cfg).map_err(invalid)?;
        let mut adapter = Wire(TransportAdapter::new(
            t.boxed(),
            std::sync::Arc::<
                dyn core::ops::Fn() -> ureq::unversioned::transport::time::Instant
                    + core::marker::Send
                    + core::marker::Sync,
            >::clone(&d.current_time),
        ));
        let mut timeout = d.timeout;
        if let (Duration::Exact(limit), Instant::Exact(start), Instant::Exact(now)) =
            (timeout.after, d.now, (d.current_time)())
        {
            let left = limit.saturating_sub(now.saturating_duration_since(start));
            if left.is_zero() {
                return Err(Error::Timeout(timeout.reason));
            }
            timeout.after = Duration::Exact(left);
        }
        adapter.0.set_timeout(timeout);
        let stream = TlsStream::new(adapter, conn)?;
        if let Some(observer) = &self.observer
            && let Some(handshake) = stream.connection().handshake_info()
        {
            observer(&Secured {
                server_name: &name,
                port: d.uri.port_u16().unwrap_or(443),
                handshake,
            });
        }
        Ok(Some(Box::new(Secure {
            stream: Mutex::new(stream),
            buffers: LazyBuffers::new(d.config.input_buffer_size(), d.config.output_buffer_size()),
        })))
    }
}
/// ureq's transport as TLS needs it. ureq gives its timeouts the kind `Other`,
/// and what TLS may ask for again goes by the kind.
struct Wire(TransportAdapter);

/// The limit that ureq's `error` says has run out.
fn timeout(error: &io::Error) -> Option<Timeout> {
    match error.get_ref()?.downcast_ref()? {
        Error::Timeout(reason) => Some(*reason),
        _ => None,
    }
}

impl Read for Wire {
    /// ureq goes on after some of its timeouts: it sends the body if no `100
    /// Continue` has come in time.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf).map_err(|error| match timeout(&error) {
            Some(reason) => io::Error::new(io::ErrorKind::TimedOut, Error::Timeout(reason)),
            None => error,
        })
    }
}
impl Write for Wire {
    /// A transport of ureq is given a block whole and cannot say how much of
    /// it is gone, so no failure of its can be made up for by a second try.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf).map_err(|error| match error.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => {
                io::Error::other(Error::Io(error))
            }
            _ => error,
        })
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// The error for ureq, which knows its own timeouts by their type.
fn reported(error: io::Error) -> Error {
    match transport_error(&error).and_then(timeout) {
        // An answer to the peer could not be sent in that time. For ureq this
        // limit would be the signal to send the body, on a stream that is over.
        Some(Timeout::Await100) | None => Error::from(error),
        Some(reason) => Error::Timeout(reason),
    }
}

// An outstanding external signing operation is Send but need not be Sync.
// Transport requires Sync, and all access here is exclusive.
struct Secure {
    stream: Mutex<TlsStream<Wire>>,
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
        let s = self
            .stream
            .get_mut()
            .map_err(|_| io::Error::other("TLS stream lock poisoned"))?;
        s.get_mut().0.set_timeout(timeout);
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
        let s = self
            .stream
            .get_mut()
            .map_err(|_| io::Error::other("TLS stream lock poisoned"))?;
        s.get_mut().0.set_timeout(timeout);
        let n = s.read(self.buffers.input_append_buf()).map_err(reported)?;
        self.buffers.input_appended(n);
        Ok(n > 0)
    }
    fn is_open(&mut self) -> bool {
        let Ok(s) = self.stream.get_mut() else {
            return false;
        };
        !s.has_failed()
            && !s.connection().received_close_notify()
            && s.get_mut().0.get_mut().is_open()
    }
    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Narrowing "any certificate" to "any name" leaves no trust, and in
    /// particular not the bundled roots, which nobody chose.
    #[test]
    fn hostname_exemption_gains_no_roots() {
        let narrowed = TlsConnector::default()
            .dangerously_accept_invalid_certificates()
            .dangerously_accept_invalid_hostnames();
        let config = narrowed.base().unwrap();
        assert!(config.settings.roots.is_empty());
        assert!(matches!(
            config.settings.server_auth,
            ServerAuth::Builtin(NameCheck::Exempt)
        ));
        let widened = narrowed.dangerously_accept_invalid_certificates();
        let config = widened.base().unwrap();
        assert!(matches!(config.settings.server_auth, ServerAuth::Dangerous));
    }

    /// What is chosen later about the trust keeps the rule for issuers.
    #[test]
    fn the_issuer_policy_stays() {
        let strict = || {
            TlsConnector::with_roots(RootCertStore::new())
                .issuer_policy(IssuerPolicy::refuse_p256())
        };
        let rule = |config: &ClientConfig| config.engines.common.issuer_policy.clone();
        for connector in [
            strict(),
            strict().with_policy(ClientPolicy::public().issuers(IssuerPolicy::accept_p256())),
            strict().require_extended_master_secret(false),
            strict().dangerously_accept_invalid_hostnames(),
            strict().dangerously_accept_invalid_certificates(),
        ] {
            let config = connector.base().unwrap();
            assert_eq!(rule(config), IssuerPolicy::refuse_p256());
            // A changed clone has a configuration of its own.
            let lax = connector.clone().issuer_policy(IssuerPolicy::accept_p256());
            let changed = lax.base().unwrap();
            assert_eq!(rule(changed), IssuerPolicy::accept_p256());
            assert_eq!(rule(config), IssuerPolicy::refuse_p256());
        }
    }
    /// The policy decides what is offered, also for a connector that was used before, and one
    /// that cannot be used fails before anything is said to a server.
    #[test]
    fn a_policy_replaces_the_offer() {
        use crate::tls::{ConfigError, NamedGroup, PolicySetting};
        let connector = TlsConnector::with_roots(RootCertStore::new());
        let offer = |connector: &TlsConnector| connector.base().unwrap().offer().groups.clone();
        assert_eq!(offer(&connector).len(), 4);
        let private = connector.clone().with_policy(ClientPolicy::private());
        assert_eq!(offer(&private), [NamedGroup::X25519MlKem768]);
        assert_eq!(offer(&connector).len(), 4);
        // No rule was set for the connector, so that of the policy stays.
        let rule = &private.base().unwrap().engines.common.issuer_policy;
        assert_eq!(*rule, IssuerPolicy::refuse_p256());

        for (refused, setting) in [
            (
                private.clone().issuer_policy(IssuerPolicy::accept_p256()),
                PolicySetting::Issuers,
            ),
            (
                private.clone().require_extended_master_secret(false),
                PolicySetting::ExtendedMasterSecret,
            ),
            (
                private.clone().dangerously_accept_invalid_certificates(),
                PolicySetting::UncheckedCertificates,
            ),
            (
                private.dangerously_accept_invalid_hostnames(),
                PolicySetting::UncheckedNames,
            ),
        ] {
            let error = refused.base().err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let cause = error.get_ref().unwrap().downcast_ref::<ConfigError>();
            assert_eq!(cause, Some(&ConfigError::NotInProfile(setting)));
        }
    }
}
