//! Configuration and compilation of the protocol settings.
use super::*;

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
    /// - The connection was in the pool, and was not dialled for this request.
    /// - It closed, broke or did not answer an HTTP/2 ping, or the server's `GOAWAY`
    ///   left the request out: [`ErrorKind::ConnectionClosed`],
    ///   [`Transport`](ErrorKind::Transport), [`Truncated`](ErrorKind::Truncated),
    ///   [`PingTimeout`](ErrorKind::PingTimeout) or [`GoAway`](ErrorKind::GoAway).
    /// - Nothing had come that is known to belong to an answer to this request, not even
    ///   a part of its head.
    /// - The method is idempotent (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`, `QUERY`),
    ///   or it is certain that nobody acted on the request, which then can be any.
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
    /// The server can have acted on the first attempt, so a `DELETE` that is made again
    /// can be answered 404, and a `PUT` with a condition 412, though it was this very
    /// request that did it. [`Response::lost_attempts`] tells.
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
pub enum ProtocolPolicy {
    #[default]
    Http1,
    /// Offer HTTP/2 and HTTP/1.1 to `https` servers by ALPN, and speak what they
    /// select, or HTTP/1.1 if they select nothing. Speak HTTP/1.1 to `http` servers.
    NegotiateHttp2OverTls,
    /// Treat `https` servers as [`Self::NegotiateHttp2OverTls`] does, with the fallback to
    /// HTTP/1.1. Speak HTTP/2 to `http` servers without asking.
    ///
    /// That goes for every `http` server that the client gets to, by a redirect too.
    /// Use this only if every one of them accepts that on its `http` port. That a server
    /// selects HTTP/2 over TLS does not tell.
    Http2PriorKnowledgeOnHttp,
}

impl ProtocolPolicy {
    /// For [`Target::preferred_protocol`](crate::Target::preferred_protocol).
    pub(super) fn preferred(self, scheme: straumr_http_core::Scheme) -> Protocol {
        match (self, scheme) {
            (Self::Http1, _) | (Self::NegotiateHttp2OverTls, straumr_http_core::Scheme::Http) => {
                Protocol::Http1
            }
            (Self::NegotiateHttp2OverTls | Self::Http2PriorKnowledgeOnHttp, _) => Protocol::Http2,
        }
    }
}

/// Retention policy for idle pooled connections. Each idle connection on the
/// blocking driver keeps its own system thread with the default stack.
#[derive(Debug, Clone, Copy)]
pub struct IdlePool {
    pub timeout: NonZeroDuration,
    /// How many idle connections one origin keeps, whatever route or runtime they
    /// are for. One that becomes idle beyond that stays for a second, for the next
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
/// [`Duration::MAX`] turns off any of the times here, in [`IdlePool`], in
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
    /// is [`Driver::clock`]. A connector gets it with
    /// [`Target::deadline`](crate::Target::deadline).
    ///
    /// A blocking client needs timers that advance while its thread waits.
    /// Avoid a Tokio runtime's clock here for blocking calls, since the
    /// waiting thread may be the one that has to drive that runtime.
    /// Default: system clock for blocking, current runtime clock for Tokio.
    pub clock: Option<Arc<dyn Clock>>,
    /// Default: HTTP/1.1.
    pub protocol: ProtocolPolicy,
    /// Every request needs a connection, so there has to be some time for it.
    /// Default: 10 s.
    pub connect_timeout: NonZeroDuration,
    /// Default: 120 s.
    pub head_timeout: Duration,
    /// Default: 30 s.
    pub idle_timeout: Duration,
    /// Default: 600 s.
    pub total_timeout: Duration,
    /// With `Request::expect_continue`, wait this long for `100 Continue` from
    /// when the connection takes the request. If the head is still being sent
    /// when the wait expires, the body can follow it immediately.
    /// Default: 1 s.
    pub continue_timeout: Duration,
    /// Options shared by origin and proxy dials. Pinned addresses take precedence.
    /// Default: `DialOptions::default()`.
    pub dial: DialOptions,
    /// How long an HTTP/2 connection is silent before it is sent a `PING`. With
    /// [`Duration::MAX`] there are none.
    /// Default: 30 s.
    pub ping_interval: NonZeroDuration,
    /// How long the answer to a `PING` may take. With [`Duration::MAX`] one is
    /// sent, and nothing ends the connection for want of an answer.
    /// Default: 10 s.
    pub ping_timeout: NonZeroDuration,
    /// Idle connection retention. `None` disables reuse, while a timeout of
    /// [`Duration::MAX`] keeps connections for ever.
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
    /// a moment, and a connection that is closing. Shared dial queues are bounded
    /// by [`ClientLimits::pending_dials`]. To have requests wait in line, put
    /// a semaphore in front of the client with as many permits as may be under way,
    /// and hold one until the body was read. The refused attempt has sent nothing,
    /// but a redirect or an attempt before it can have: see
    /// [`Error::unprocessed`].
    /// Default: 64 across the 256 total connections allowed by default.
    pub max_connections_per_host: usize,
    /// Where a host is dialed, whatever the port in the URL, instead of looking
    /// it up. The host as `Url::host_str` gives it: in lower case, an
    /// international name in its `xn--` form, an IPv6 address in brackets, and
    /// with a final dot only for URLs that have one. No URL has any other, so
    /// that is an invalid setting. The host must pass origin validation and the
    /// socket address must have a nonzero port.
    /// Default: empty.
    pub addresses: HashMap<String, SocketAddr>,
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
        f.debug_struct("Config")
            .field("limits", &self.limits)
            .field("protocol", &self.protocol)
            .field("connect_timeout", &self.connect_timeout)
            .field("head_timeout", &self.head_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("continue_timeout", &self.continue_timeout)
            .field("dial", &self.dial)
            .field("ping_interval", &self.ping_interval)
            .field("ping_timeout", &self.ping_timeout)
            .field("idle_pool", &self.idle_pool)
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
impl Config {
    /// Check client settings before constructing a client. A rejected limit,
    /// pin or combination of scheme policy and connector gives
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
        self.derive().map(drop)
    }

    /// The limits of both cores, if every setting is valid.
    fn derive(&self) -> Result<(h1::Limits, h2::conn::Config)> {
        let invalid =
            |setting| Error::with_source(ErrorKind::Invalid, InvalidSetting::new(setting));
        let limits = &self.limits;
        // Pool and response reader settings are consumed by their owners.
        // Decode the protocol units here, so streams and bytes cannot be exchanged.
        let crate::ClientLimits {
            origins: OriginCount(origins),
            connections: ConnectionCount(connections),
            h1_read_ahead: ReadAheadBytes(read_ahead),
            h2_streams: StreamCount(streams),
            h2_stream_window: StreamWindow(stream_window),
            h2_connection_window: ConnectionWindow(connection_window),
            h1_response_head_bytes,
            h1_response_fields,
            h2_response_header_list_size,
            interim,
            request_fields: _,
            request_field_bytes: _,
            url_bytes,
            buffered_body: _,
            pending_dials: _,
        } = *limits;
        use ClientSetting::*;
        for (id, valid) in [
            (Origins, origins > 0),
            (Connections, connections > 0),
            (UrlBytes, url_bytes >= "http://a/".len()),
            (H1ReadAhead, read_ahead > 0),
            (MaxConnectionsPerHost, self.max_connections_per_host > 0),
        ] {
            if !valid {
                return Err(invalid(id));
            }
        }
        // Silently ignoring an invalid pin would let DNS choose the destination.
        if let Some((host, _)) = self
            .addresses
            .iter()
            .find(|(host, addr)| addr.port() == 0 || !is_url_host(host))
        {
            return Err(Error::with_source(
                ErrorKind::Invalid,
                InvalidSetting::address(host),
            ));
        }
        macro_rules! apply {
            ($builder:expr, $method:ident, $field:ident,$id:ident) => {
                $builder.$method($field).map_err(|why| {
                    Error::with_source(ErrorKind::Invalid, InvalidSetting::protocol($id, why))
                })
            };
        }
        let h1 = h1::Limits::new()
            .with_max_body(h1::BodyLimit(u64::MAX))
            .with_max_interim(interim);
        let h1 = apply!(
            h1,
            try_with_max_header_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_headers,
            h1_response_fields,
            H1ResponseFields
        )?;
        // One setting is for all of these, so they also go up with it, which the
        // core would not have them do by itself.
        let h1 = apply!(
            h1,
            try_with_max_trailer_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_chunk_extension_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_interim_bytes,
            h1_response_head_bytes,
            H1ResponseHeadBytes
        )?;
        let h1 = apply!(
            h1,
            try_with_max_trailer_fields,
            h1_response_fields,
            H1ResponseFields
        )?;
        // The engine derives separate limits on encoded bytes and CONTINUATION
        // frames from the decoded list size. A block must satisfy all three.
        // Even a small list can be split across too many frames.
        let h2 = h2::conn::Config::new().max_interim(interim);
        let h2 = apply!(
            h2,
            try_max_header_list_size,
            h2_response_header_list_size,
            H2ResponseHeaderListSize
        )?;
        let h2 = apply!(h2, try_max_concurrent_streams, streams, H2Streams)?
            .client_stream_limit(streams);
        let h2 = apply!(h2, try_stream_window, stream_window, H2StreamWindow)?;
        let h2 = apply!(
            h2,
            try_connection_window,
            connection_window,
            H2ConnectionWindow
        )?;
        if self.scheme_policy == crate::SchemePolicy::HttpsOrLoopback
            && !self.connector.allows_loopback_bypass()
        {
            return Err(invalid(ClientSetting::SchemePolicy));
        }
        self.connector.check()?;
        Ok((h1, h2))
    }
}

/// Whether a URL can have this very host, in this spelling.
fn is_url_host(host: &str) -> bool {
    Url::parse(&format!("http://{host}/"))
        .is_ok_and(|url| url.host_str() == Some(host) && OriginHost::from_url(url).is_ok())
}

/// A configuration that has been found valid, with the limits of both cores worked
/// out from it. Nothing can change it, so a connection that has been made finds no
/// limit it cannot use.
pub(crate) struct Settings {
    config: Config,
    pub(crate) h1: h1::Limits,
    pub(crate) h2: h2::conn::Config,
}

impl Settings {
    pub(crate) fn new(config: Config) -> Result<Self> {
        let (h1, h2) = config.derive()?;
        Ok(Self { config, h1, h2 })
    }
}

impl std::ops::Deref for Settings {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.config
    }
}

impl Default for Config {
    fn default() -> Self {
        use crate::limits as defaults;
        Self {
            limits: crate::ClientLimits::default(),
            clock: None,
            protocol: ProtocolPolicy::default(),
            connect_timeout: const {
                NonZeroDuration::new(crate::socket::DEFAULT_CONNECT_TIMEOUT).unwrap()
            },
            head_timeout: defaults::HEAD_TIMEOUT,
            idle_timeout: defaults::IDLE_TIMEOUT,
            total_timeout: defaults::TOTAL_TIMEOUT,
            continue_timeout: defaults::CONTINUE_TIMEOUT,
            dial: DialOptions::default(),
            ping_interval: NonZeroDuration::new(defaults::PING_INTERVAL).unwrap(),
            ping_timeout: NonZeroDuration::new(defaults::PING_TIMEOUT).unwrap(),
            idle_pool: Some(IdlePool {
                timeout: NonZeroDuration::new(defaults::IDLE_RETENTION).unwrap(),
                max_per_host: NonZeroUsize::new(defaults::IDLE_PER_HOST).unwrap(),
            }),
            max_connections_per_host: defaults::PER_HOST,
            addresses: HashMap::new(),
            connector: Arc::new(Direct::default()),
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
