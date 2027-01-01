//! Configuration and compilation of the protocol settings.
use super::*;
mod policies;
pub use policies::*;
mod settings;
pub(crate) use settings::Settings;
use straumr_base::time::Timeout;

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
    pub clock: Option<straumr_base::Shared<dyn Clock>>,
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
    /// With `RequestBuilder::expect_continue`, wait this long for `100 Continue` from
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
    pub connector: straumr_base::Shared<dyn Connector>,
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
    /// Limit body bytes after content decoding. [`RequestBuilder::decoded_limit`]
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
            connector: straumr_base::Shared::new(Arc::new(direct())),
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
        connector: straumr_base::Shared<dyn Connector>,
        clock: straumr_base::Shared<dyn Clock>,
        resolver: Option<straumr_base::Shared<dyn straumr_dial::Resolver>>,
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
