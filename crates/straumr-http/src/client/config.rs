//! Configuration and compilation of the protocol settings.
use super::*;
use straumr_base::time::Timeout;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Redirect {
    #[default]
    Manual,
    SameOrigin(NonZeroUsize),
    Follow(NonZeroUsize),
}
/// Why automatic redirect handling returned the redirect response.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectRefusal {
    /// The destination has a different origin and the policy is same-origin only.
    CrossOrigin,
    /// Following to a different origin would forward the request body.
    CrossOriginBody,
    /// Preserving an unsafe method would strip an HTTP condition or Idempotency-Key.
    CrossOriginPrecondition,
    /// The redirect would repeat an unsafe method at another origin, even with no body.
    CrossOriginMethod,
    /// Following requires replaying a body that can only be sent once.
    UnreplayableBody,
    /// As many redirects were followed as [`Redirect`] allows.
    TooManyRedirects,
    /// The response came over HTTPS and points to a URL without it.
    Downgrade,
    /// There is more than one `Location`, or it is no URL that a request can be
    /// sent to.
    InvalidLocation,
    /// This client sends no request like the one asked for: its URL has
    /// credentials or a scheme that [`Config::scheme_policy`] refuses, or it is
    /// over a limit.
    Inadmissible(AdmissionFailure),
}

/// Whether the client makes a request again by itself. Redirects are a matter of
/// [`Redirect`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Replay {
    /// Every failure is the caller's to deal with.
    #[default]
    Never,
    /// Make a request once more if the pooled connection that it was given turns out
    /// to be gone. A server can close one just as a request starts on it.
    ///
    /// All of this has to hold:
    /// - The connection came from inventory or another caller's completed dial.
    /// - It closed, broke or did not answer an HTTP/2 ping, or the server's `GOAWAY`
    ///   left the request out: [`ErrorKind::ConnectionClosed`],
    ///   [`Transport`](ErrorKind::Transport), [`Truncated`](ErrorKind::Truncated),
    ///   [`PingTimeout`](ErrorKind::PingTimeout) or `GoAway`.
    /// - Nothing had come that is known to belong to an answer to this request, not even
    ///   a part of its head.
    /// - The method is idempotent (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`, `QUERY`),
    ///   or the client knows that the server did not process the request.
    /// - The body was made with [`Body::bytes`] or [`Body::empty`], as those of
    ///   [`Request::json`] and [`Request::form`] are. One that is read from somewhere,
    ///   a [`Multipart`] among them, cannot be sent twice.
    ///
    /// The second attempt goes to a connection that came into the pool after the first
    /// was lost, and to a new one if there is none. So it does not meet another that
    /// has been as idle as that. It counts towards the same total timeout, and every
    /// redirect that is followed can have one too. It is the last: if it fails, that is
    /// the error, with the first one in [`Error::lost_attempts`]. It can also find no
    /// connection, or no place for one ([`ErrorKind::PoolFull`]).
    ///
    /// The server may have acted on the first attempt. A repeated `DELETE` can return
    /// 404 because the first attempt already deleted the resource, and a `PUT` with a
    /// condition 412 because the first attempt already changed it. See
    /// [`Response::lost_attempts`] for the evidence from that attempt.
    StaleConnection,
}

/// Allowed URL schemes for requests and redirect destinations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SchemePolicy {
    #[default]
    Any,
    HttpsOnly,
    /// Require HTTPS except for direct loopback HTTP. These HTTP requests use
    /// TCP directly, bypassing the configured connector. Validation rejects
    /// connectors that forbid this, including the Unix socket connector.
    HttpsOrLoopback,
}

/// Which version of HTTP to ask a server for. [`Response::protocol`] says which one
/// it was.
///
/// A connector of the application's own can return a connection that speaks another
/// version than it was asked for, and that is used as it is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolPolicy {
    #[default]
    Http1,
    /// Offer HTTP/2 and HTTP/1.1 to `https` servers by ALPN, and speak what they
    /// select, or HTTP/1.1 if they select nothing. Speak HTTP/1.1 to `http` servers.
    #[cfg(feature = "h2")]
    NegotiateHttp2OverTls,
    /// Treat `https` servers as [`Self::NegotiateHttp2OverTls`] does, with the fallback to
    /// HTTP/1.1. Speak HTTP/2 to `http` servers without asking.
    ///
    /// That goes for every `http` server that the client gets to, by a redirect too.
    /// Use this only if every one of them accepts that on its `http` port. That a server
    /// selects HTTP/2 over TLS does not tell.
    #[cfg(feature = "h2")]
    Http2PriorKnowledgeOnHttp,
}

impl ProtocolPolicy {
    /// For [`Target::preferred_protocol`](crate::Target::preferred_protocol).
    pub(super) fn preferred(self, scheme: straumr_http_core::Scheme) -> HttpProtocol {
        match (self, scheme) {
            (Self::Http1, _) => HttpProtocol::Http1,
            #[cfg(feature = "h2")]
            (Self::NegotiateHttp2OverTls, straumr_http_core::Scheme::Http) => HttpProtocol::Http1,
            #[cfg(feature = "h2")]
            (Self::NegotiateHttp2OverTls | Self::Http2PriorKnowledgeOnHttp, _) => {
                HttpProtocol::Http2
            }
        }
    }
}

/// Retention policy for idle pooled connections. Each idle connection on the
/// blocking driver keeps its own system thread with the default stack.
#[derive(Debug, Clone, Copy)]
pub struct IdlePool {
    pub timeout: Timeout<NonZeroDuration>,
    /// How many idle connections one origin keeps, whatever route or runtime they
    /// are for. One that becomes idle beyond that stays for 1 s, for the next
    /// of several requests at once, and is closed then if the limit still leaves no
    /// room for it. So bursts that come closer than that can find their
    /// connections again. This is what is kept in the long run, and no bound on the
    /// sockets and threads there are at any time: those are
    /// [`Config::max_connections_per_host`] and
    /// [`ClientLimits::connections`](crate::ClientLimits::connections). A new
    /// connection that would go over them takes the place of an idle one, and
    /// first of one that is beyond this limit.
    pub max_per_host: NonZeroUsize,
}

/// Pool, connector and timeout policy shared by clones. The total deadline
/// spans queueing, DNS, redirects, headers and the last read of the body.
///
/// [`straumr_base::time::Timeout::Off`] turns off any of the times here, in [`IdlePool`], in
/// [`DialOptions::attempt_delay`] and in
/// a [`Request`], and nothing else does. Any other value is a limit, however
/// large. A time that cannot be zero is a [`NonZeroDuration`].
#[derive(Clone)]
pub struct Config {
    /// Default: `ClientLimits::default()`.
    ///
    /// HTTP/2 also limits the complete outgoing field section to 256 KiB,
    /// including pseudo-fields such as the request path and the per-field
    /// overhead. Exceeding it reports [`crate::LimitKind::RequestFieldBytes`]
    /// even when the configured field and URL budgets allow the request.
    pub limits: crate::ClientLimits,
    /// Every time here runs on this clock, except what the system does by itself
    /// for [`DialOptions::keepalive`]. Without one it is the driver's own, which
    /// is [`Driver::try_clock`]. A connector gets it with
    /// [`Target::deadline`](crate::Target::deadline).
    ///
    /// A blocking client needs timers that advance while its thread waits.
    /// A blocking client rejects a clock that needs its runtime to advance.
    /// Default: system clock for blocking, current runtime clock for Tokio.
    pub clock: Option<Arc<dyn Clock>>,
    /// Default: HTTP/1.1.
    pub protocol: ProtocolPolicy,
    /// Every request needs a connection, so there has to be some time for it.
    /// Default: 10 s.
    pub connect_timeout: Timeout<NonZeroDuration>,
    /// Default: 120 s.
    pub head_timeout: Timeout,
    /// Default: 30 s.
    pub idle_timeout: Timeout,
    /// Default: 600 s.
    pub total_timeout: Timeout,
    /// With `Request::expect_continue`, wait this long for `100 Continue` from
    /// when the connection takes the request. If the head is still being sent
    /// when the wait expires, the body can follow it immediately.
    /// Default: 1 s.
    pub continue_timeout: Timeout,
    /// Options shared by origin and proxy dials. Pinned addresses take precedence.
    /// Default: `DialOptions::default()`.
    pub dial: DialOptions,
    /// How long an HTTP/2 connection is silent before it is sent a `PING`. With
    /// [`straumr_base::time::Timeout::Off`] there are none.
    /// Default: 30 s.
    #[cfg(feature = "h2")]
    pub ping_interval: Timeout<NonZeroDuration>,
    /// How long the answer to a `PING` may take. With [`straumr_base::time::Timeout::Off`] one is
    /// sent, and nothing ends the connection for want of an answer.
    /// Default: 10 s.
    #[cfg(feature = "h2")]
    pub ping_timeout: Timeout<NonZeroDuration>,
    /// Idle connection retention. `None` disables reuse, while a timeout of
    /// [`straumr_base::time::Timeout::Off`] keeps connections for ever.
    /// Default: 60 s, up to 8 idle connections per host.
    pub idle_pool: Option<IdlePool>,
    /// Connections to one origin that wait to be dialed, are being dialed,
    /// take requests or still have one under way. One that is only closing no
    /// longer counts. At least 1.
    ///
    /// A request that would need one more is refused at once with
    /// [`ErrorKind::PoolFull`] and does not wait. A connection becomes free when
    /// whoever has the response on it has read that or let go of it, which can be
    /// the very caller that asks, or one that is waiting for it. A wait for that
    /// might end with nothing but the timeout. What a request does wait for ends by
    /// itself: a dial that it can share, a place that is offered to somebody else for
    /// a moment, and a connection that is closing. One that could share a dial but
    /// comes after a [change of network](straumr_dial::RouteChanges::advance) has its own
    /// beside that. If there is no room for both, it waits for the older one to end, never
    /// gets the failure of that, and then uses a connection that there is or asks for room
    /// again, as if it had just come. Shared dial queues are bounded
    /// by [`ClientLimits::pending_dials`]. To have requests wait in line, put
    /// a semaphore in front of the client with as many permits as may be under way,
    /// and hold one until the body was read. The refused attempt has sent nothing,
    /// but a redirect or an attempt before it can have: see
    /// [`Error::unprocessed`].
    /// Default: 64 across the 256 total connections allowed by default.
    pub max_connections_per_host: ConnectionsPerHost,
    /// Where a host is dialed, whatever the port in the URL, instead of looking
    /// it up. The host as `Url::host_str` gives it: in lower case, an
    /// international name in its `xn--` form, an IPv6 address in brackets, and
    /// with a final dot only for URLs that have one. No URL has any other, so
    /// that is an invalid setting. The host must pass origin validation and the
    /// socket address must have a nonzero port.
    /// Default: empty.
    pub addresses: AddressPins,
    /// Its future is polled by the request that needs the connection. If that is not
    /// polled itself while others wait for the dial, a task on the same Tokio runtime does
    /// it, so do not count on task-local values. If it panics there, the panic goes on in
    /// that request.
    /// Default: direct.
    pub connector: Arc<dyn Connector>,
    /// Default: manual.
    pub redirects: Redirect,
    /// Whether a request is made again if its pooled connection is gone.
    /// Default: never.
    pub replay: Replay,
    /// Default: any HTTP or HTTPS origin.
    pub scheme_policy: SchemePolicy,
    /// Limit representation bytes before content decoding.
    /// Default: 2 GiB.
    pub wire_limit: WireBytes,
    /// Default: enabled.
    pub decode: bool,
    /// Limit body bytes after content decoding. [`Request::decoded_limit`]
    /// overrides it.
    /// Default: 2 GiB.
    pub decoded_limit: DecodedBytes,
    /// Default: none.
    pub user_agent: Option<HeaderValue>,
}
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("Config");
        out.field("limits", &self.limits)
            .field("protocol", &self.protocol)
            .field("connect_timeout", &self.connect_timeout)
            .field("head_timeout", &self.head_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("continue_timeout", &self.continue_timeout)
            .field("dial", &self.dial);
        #[cfg(feature = "h2")]
        out.field("ping_interval", &self.ping_interval)
            .field("ping_timeout", &self.ping_timeout);
        out.field("idle_pool", &self.idle_pool)
            .field("max_connections_per_host", &self.max_connections_per_host)
            .field("redirects", &self.redirects)
            .field("replay", &self.replay)
            .field("scheme_policy", &self.scheme_policy)
            .field("wire_limit", &self.wire_limit)
            .field("decode", &self.decode)
            .field("decoded_limit", &self.decoded_limit)
            .finish_non_exhaustive()
    }
}
/// Host overrides, keyed by the exact spelling used by URL serialization.
#[derive(Clone, Default)]
pub struct AddressPins(HashMap<String, PinAddress>);
#[derive(Clone, Copy)]
struct PinAddress {
    socket: SocketAddr,
    local: Option<policy::LocalAddress>,
    loopback_host: bool,
}
impl<const N: usize> TryFrom<[(&str, SocketAddr); N]> for AddressPins {
    type Error = InvalidSetting;
    fn try_from(entries: [(&str, SocketAddr); N]) -> std::result::Result<Self, Self::Error> {
        let mut pins = Self::default();
        for (host, socket) in entries {
            pins.insert(host, socket)?;
        }
        Ok(pins)
    }
}
impl AddressPins {
    /// Replace a pin only after both the host and port have been admitted.
    pub fn insert(
        &mut self,
        host: &str,
        socket: SocketAddr,
    ) -> std::result::Result<Option<SocketAddr>, InvalidSetting> {
        let parsed = url::Host::parse(host).map_err(|_| InvalidSetting::Host)?;
        let name = straumr_http_core::grammar::WebAuthority::parse(host)
            .ok_or(InvalidSetting::Host)?
            .host();
        if parsed.to_string() != host {
            return Err(InvalidSetting::Host);
        }
        if socket.port() == 0 {
            return Err(InvalidSetting::Port);
        }
        let pin = PinAddress {
            socket,
            local: policy::LocalAddress::new(socket),
            loopback_host: name.map_name(|_| host).loopback().is_some(),
        };
        Ok(self.0.insert(host.to_owned(), pin).map(|old| old.socket))
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn get(&self, host: &str) -> Option<SocketAddr> {
        self.0.get(host).map(|pin| pin.socket)
    }
    pub fn remove(&mut self, host: &str) -> Option<SocketAddr> {
        self.0.remove(host).map(|pin| pin.socket)
    }
}

impl Config {
    /// Check client settings before constructing a client. A conflict between
    /// the scheme policy and a pin or connector gives
    /// [`ErrorKind::Invalid`] with an [`InvalidSetting`] as its source.
    ///
    /// After those checks, any error from [`Connector::check`] is returned
    /// unchanged, including [`ErrorKind::TlsSetup`]. A successful check
    /// cannot guarantee that loading roots or running a factory will succeed.
    ///
    /// Each setting has to be usable by itself, for HTTP/1.1 and HTTP/2 alike
    /// and whatever `protocol` asks for, since a connector can return either.
    /// A request that the settings together leave no room for is refused when
    /// it is sent.
    pub fn validate(&self) -> Result<()> {
        if self.scheme_policy == SchemePolicy::HttpsOrLoopback {
            if self
                .addresses
                .0
                .values()
                .any(|pin| pin.loopback_host && pin.local.is_none())
            {
                return Err(Error::new(Reason::Setting(InvalidSetting::NonlocalPin)));
            }
            if !self.connector.allows_loopback_bypass() {
                return Err(Error::new(Reason::Setting(InvalidSetting::ConnectorPolicy)));
            }
        }
        self.connector.check().map_err(Error::from)
    }
}

impl From<&Config> for session::SessionConfig {
    fn from(c: &Config) -> Self {
        Self {
            h1: c.limits.http1(),
            #[cfg(feature = "h2")]
            h2: c.limits.http2(),
            h1_read_ahead: c.limits.h1_read_ahead,
            #[cfg(feature = "h2")]
            ping_timeout: c.ping_timeout,
            #[cfg(feature = "h2")]
            ping_interval: c.ping_interval,
            head_timeout: c.head_timeout,
            idle_timeout: c.idle_timeout,
            continue_timeout: c.continue_timeout,
            idle_pool: c.idle_pool.map(|pool| pool.timeout.get()),
        }
    }
}
pub(crate) struct Settings {
    pub(super) session: Arc<session::SessionConfig>,
    config: Config,
}

impl Settings {
    pub(super) fn local_pin(&self, host: &str) -> Option<policy::LocalAddress> {
        self.addresses.0.get(host).and_then(|pin| pin.local)
    }
    pub(crate) fn new(config: Config) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            session: Arc::new((&config).into()),
            config,
        })
    }
}

impl std::ops::Deref for Settings {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.config
    }
}

/// Whom a client connects through that names no connector.
pub(super) fn direct() -> Direct {
    Direct::default()
}

impl Default for Config {
    fn default() -> Self {
        use crate::limits as defaults;
        Self {
            limits: crate::ClientLimits::default(),
            clock: None,
            protocol: ProtocolPolicy::default(),
            connect_timeout: const {
                Timeout::After(
                    NonZeroDuration::new(crate::socket::DEFAULT_CONNECT_TIMEOUT).unwrap(),
                )
            },
            head_timeout: Timeout::After(defaults::HEAD_TIMEOUT),
            idle_timeout: Timeout::After(defaults::IDLE_TIMEOUT),
            total_timeout: Timeout::After(defaults::TOTAL_TIMEOUT),
            continue_timeout: Timeout::After(defaults::CONTINUE_TIMEOUT),
            dial: DialOptions::default(),
            #[cfg(feature = "h2")]
            ping_interval: Timeout::After(NonZeroDuration::new(defaults::PING_INTERVAL).unwrap()),
            #[cfg(feature = "h2")]
            ping_timeout: Timeout::After(NonZeroDuration::new(defaults::PING_TIMEOUT).unwrap()),
            idle_pool: Some(IdlePool {
                timeout: Timeout::After(NonZeroDuration::new(defaults::IDLE_RETENTION).unwrap()),
                max_per_host: NonZeroUsize::new(defaults::IDLE_PER_HOST).unwrap(),
            }),
            max_connections_per_host: ConnectionsPerHost::new(defaults::PER_HOST).unwrap(),
            addresses: AddressPins::default(),
            connector: Arc::new(direct()),
            redirects: Redirect::default(),
            replay: Replay::default(),
            scheme_policy: SchemePolicy::default(),
            wire_limit: WireBytes(DEFAULT_REPRESENTATION_LIMIT),
            decode: true,
            decoded_limit: DecodedBytes(DEFAULT_REPRESENTATION_LIMIT),
            user_agent: None,
        }
    }
}

#[cfg(feature = "blocking")]
impl Config {
    /// For the fetch of a PAC script by straumr-proxy, which gives the request a cutoff of its
    /// own, on `clock`. It names every field, so that whoever adds one decides here whether its
    /// default will do. The caller cannot: some fields exist only with `h2`.
    #[doc(hidden)]
    pub fn pac_script(
        connector: Arc<dyn Connector>,
        clock: Arc<dyn Clock>,
        resolver: Option<Arc<dyn straumr_dial::Resolver>>,
        redirects: NonZeroUsize,
        decoded_limit: DecodedBytes,
    ) -> Self {
        let usual = Self::default();
        Self {
            limits: usual.limits,
            clock: Some(clock),
            protocol: ProtocolPolicy::Http1,
            // The cutoff is the only limit, also when it is long or off.
            connect_timeout: Timeout::Off,
            head_timeout: Timeout::Off,
            idle_timeout: Timeout::Off,
            total_timeout: Timeout::Off,
            // This and the options of the dial end no request that could go on: one lets a body
            // begin, and the others find out that the host of the server is gone.
            continue_timeout: usual.continue_timeout,
            dial: DialOptions {
                resolver,
                dns: usual.dial.dns,
                attempt_delay: usual.dial.attempt_delay,
                keepalive: usual.dial.keepalive,
            },
            // Without effect under `ProtocolPolicy::Http1`.
            #[cfg(feature = "h2")]
            ping_interval: Timeout::Off,
            #[cfg(feature = "h2")]
            ping_timeout: usual.ping_timeout,
            idle_pool: None,
            max_connections_per_host: usual.max_connections_per_host,
            addresses: usual.addresses,
            connector,
            redirects: Redirect::Follow(redirects),
            replay: Replay::Never,
            scheme_policy: SchemePolicy::Any,
            wire_limit: usual.wire_limit,
            decode: true,
            decoded_limit,
            // HTTP asks for none, and whoever answers a search learns nothing from it.
            user_agent: None,
        }
    }
}
