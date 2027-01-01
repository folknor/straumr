//! Transport ownership, stream contracts and forward proxy exchanges.
use super::*;
/// The next HTTP/1.1 request goes out once a read of this has found nothing, or what lies
/// there already would pass for its answer. So a `Pending` means that there is nothing. A
/// stream of your own that ends a read for another reason, to give other tasks a turn, does
/// it with `straumr_host::stream::come_again`. The sockets and the TLS of this family do, and a
/// stream that hands each call on to one of them has nothing to add.
///
/// A parked connection must report the peer's end promptly. Leave every
/// [`TlsStream`] at its default. The TLS 1.2 reply can still be on
/// its way when the stream is closed, as the client does with every one that still works.
///
/// For a declared plain stream, a read that fails with a bare `ConnectionReset` or
/// `BrokenPipe` is taken for the end of what the peer sends, as it is from a socket: see
/// `Error::connection_ended_without_input`. A stream of your own that repeats a failed write
/// to whoever reads gives that error a payload.
///
/// After a failed write or flush the client goes on reading for a moment, since the answer can
/// still come. A stream whose directions fail apart keeps such a read `Pending`, and one that
/// fails it ends the wait. An asynchronous `TlsStream` that has lost only its output does the
/// former for this client, also one that you open yourself, and also below a stream of yours that
/// hands each read on. A stream
/// that polls another connection in its own `poll_read` does that within
/// `straumr_host::stream::apart`, or a loss there is taken for one of this connection.
/// For a forwarder every accepted byte counts towards proxy authorization.
///
/// A write that is `Pending` or fails with `ErrorKind::Interrupted` has taken
/// nothing. The next one can offer other bytes, since a request that waits for a
/// forward proxy may get a new head. One for [`Driver::Blocking`] promises [more](Target::driver).
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
/// The proxy of a connection that carries requests in absolute form, one after the other and all
/// to one origin. Credentials stay outside the origin request.
///
/// It is there for as long as the connection, also while that is idle or is handed on to
/// somebody else. So it holds nothing that other connections wait for: what a request needs of
/// that is with its [`ForwardRequest`].
pub trait ForwardProxy: Send {
    /// For the next request of the connection. A driver asks for it once that request is there
    /// and not before, and only when the [`ForwardExchange`] of the last one has heard its
    /// response or is gone. `origin` has the URL of the request, and `deadline` is what the
    /// request has left of its connect time.
    fn request(&mut self, origin: &OriginHost, deadline: &Cutoff) -> Box<dyn ForwardRequest>;
}
/// One request to a forward proxy, before its head is made.
///
/// It can hold what other connections wait for, such as the turn to try a
/// password. A driver that does not go on with this very request drops it at once, and likewise
/// the [`ForwardExchange`] that comes of it.
pub trait ForwardRequest: Send {
    /// Whether the credentials can be settled now, or have to wait, as for a request on another
    /// connection that tries the same password. A driver calls [`authorize`](Self::authorize)
    /// when this is ready. It goes on with the connection and with the deadline of the request
    /// meanwhile.
    ///
    /// Once ready it stays so. What went wrong is for `authorize` to say.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let _ = cx;
        Poll::Ready(())
    }
    /// Settles the credentials of the request with this method and absolute-form
    /// target. Digest answers each request on its own.
    ///
    /// If it fails, nothing of this request may be sent. The connection is there for the next.
    /// An implementation that cannot make the credentials it should send says so
    /// with an error: a [`header`](PreparedForward::header) of `None` lets the
    /// request go out without any.
    /// The driver calls this once and drops the request immediately afterwards.
    fn authorize(&mut self, method: &http::Method, uri: &str) -> ConnectResult<PreparedForward>;
}
/// From [`ForwardRequest::authorize`]. Nothing of the request has been sent yet, nor is its
/// head made.
#[must_use = "the request needs this header, and its exchange hears what becomes of it"]
pub struct PreparedForward {
    /// The `Proxy-Authorization` value. `None` if the request is meant to go
    /// without one.
    pub header: Option<HeaderValue>,
    pub exchange: straumr_base::panics::Contained<Box<dyn ForwardExchange>>,
}
/// One exchange over a forward proxy, from the choice of its credentials to the
/// head of the final response. If the request is given up before that, also because
/// its head cannot be made, it is dropped.
///
/// When it is dropped or hears the response, no write of the head may be under way, nor
/// may one follow: another connection can try the same password from then on. That holds
/// for a buffer or a task of the driver's own too.
///
/// Each attempt to write a part of the head is approved first, also with no credentials in
/// it and after an attempt that took nothing. [`before_first_write`](Self::before_first_write)
/// does it as long as the driver can still replace the whole head, and
/// [`before_write`](Self::before_write) from then on. The attempt is made at once or not at all.
/// After an error nothing more may be written, though a part can have gone before.
pub trait ForwardExchange: Send {
    /// Whether the head may go out, of which nothing was taken yet. What another connection has
    /// learned since the head was made can call for other credentials.
    ///
    /// Not to be asked once the transport can have taken a byte. A driver that cannot replace a
    /// head asks [`before_write`](Self::before_write) from the start. It misses newer credentials
    /// then, and the exchange can refuse the old ones.
    ///
    /// An exchange whose credentials never change answers with `before_write` and
    /// [`BeforeWrite::Go`]. One that wraps another has to hand on both calls.
    fn before_first_write(&mut self, head: UnsentHead<'_>) -> ConnectResult<BeforeWrite>;
    /// Whether the rest of the head may still go out, as it is.
    fn before_write(&mut self) -> ConnectResult<()>;
    /// The head of the final response, with its `Proxy-Authenticate` values in
    /// `challenges`. What is left of the request's head by then may not be sent any
    /// more. After an error the caller does not get the response, and the connection ends.
    ///
    /// `asked` says what of the request's head the response can be an answer to.
    /// [`Dispatch::Sent`]: all of it had gone before the first byte of this response
    /// came. [`Dispatch::NotSent`]: none of it was handed to the transport.
    /// [`Dispatch::MaybeSent`]: anything else. A response to a request that was not
    /// all there says nothing about the credentials in it.
    ///
    /// Gone is what [Duplex] took. What waits in a buffer in front of that has
    /// not gone.
    /// This is the final call. The driver then drops the exchange.
    fn response(
        &mut self,
        status: straumr_http_core::Status,
        challenges: &[&[u8]],
        asked: Dispatch,
    ) -> ConnectResult<()>;
}
/// The method and the absolute-form target of a request whose head can still be replaced: those
/// that [`ForwardRequest::authorize`] was given and that are in the head.
#[derive(Clone, Copy)]
pub struct UnsentHead<'a> {
    pub method: &'a http::Method,
    pub uri: &'a str,
}
/// From [`ForwardExchange::before_first_write`]. Either way the next attempt to write is approved,
/// and only that one. Closed on purpose: whoever writes has to deal with both.
#[must_use = "the head that was made may not be the one to send"]
pub enum BeforeWrite {
    /// The head goes out as it is.
    Go,
    /// This is the `Proxy-Authorization` value now, in place of the one before or of none. The
    /// exchange goes by it already. So the old head may not be sent any more, and a driver
    /// that cannot make the new one gives the request up.
    Replace(HeaderValue),
}
/// Whom [Duplex] leads to, and what is spoken there.
pub enum TransportRoute {
    /// To the origin itself, also through a tunnel.
    Origin(HttpProtocol),
    /// To a proxy that forwards. The connection is for requests in absolute form, each
    /// prepared with this. Such a request is always HTTP/1.1.
    ///
    /// Whoever takes the proxy out has to see that the stream is not used for anything
    /// else afterwards. Taking the `Transport` apart by value is the way.
    ///
    /// A connector that puts a stream of its own around the `io` of another's `Transport`
    /// and keeps this may not take bytes there that the stream inside has not taken: how
    /// far the request came decides what an answer says about its credentials.
    Forward(straumr_base::panics::Contained<Box<dyn ForwardProxy>>),
}
impl TransportRoute {
    pub const fn protocol(&self) -> HttpProtocol {
        match self {
            Self::Origin(protocol) => *protocol,
            Self::Forward(_) => HttpProtocol::Http1,
        }
    }
}
/// The stream below an HTTP connection, before any origin handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hop {
    Plain,
    ProxyTls,
    /// The connector owns stream security and error handling. For an HTTPS
    /// target it promises to have authenticated the origin itself.
    Opaque,
}

/// What the connector declares about the stream, including whose TLS
/// failures a driver can attribute and which handshake a response carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    Hop(Hop),
    Origin(Option<HandshakeInfo>),
}

impl Security {
    // PAC fetches can fail with TlsPeer::PacServer during discovery.
    // They are never a hop of the resulting connection.
    pub fn tls_peer(self) -> Option<TlsPeer> {
        match self {
            Security::Origin(_) => Some(TlsPeer::Origin),
            Security::Hop(Hop::ProxyTls) => Some(TlsPeer::Proxy),
            Security::Hop(Hop::Plain | Hop::Opaque) => None,
        }
    }
    pub fn origin_handshake(self) -> Option<HandshakeInfo> {
        match self {
            Security::Origin(info) => info,
            Security::Hop(_) => None,
        }
    }
    pub fn is_plain(self) -> bool {
        matches!(self, Self::Hop(Hop::Plain))
    }
}

/// A connected stream awaiting its HTTP driver. Until a driver takes the parts, dropping it
/// tries one close without waiting (except during unwinding), then drops the
/// stream before its route. A forwarder has no login turn until a request.
pub struct Transport(Option<TransportParts>);

impl Drop for Transport {
    fn drop(&mut self) {
        let Some(TransportParts { mut io, route, .. }) = self.0.take() else {
            return;
        };
        // No request can be stuck yet. A TLS peer can hear that the end
        // was meant (RFC 8446 section 6.1). Neither a foreign close nor
        // either destructor may replace the error that ended the dial.
        if !std::thread::panicking() {
            straumr_base::ambient::foreign(|| {
                contain(|| {
                    let mut cx = Context::from_waker(Waker::noop());
                    if let Poll::Ready(Err(error)) = Pin::new(&mut io).poll_close(&mut cx) {
                        discard(error);
                    }
                });
            });
        }
        discard(io);
        discard(route);
    }
}

/// The driver owns shutdown from here on. Left together, the fields drop
/// in declaration order. Once separated, their owner must keep stream and
/// route paired and stop all possible writes of a request head before
/// releasing its [ForwardExchange], including on cancellation. Bindings
/// made by destructuring drop in reverse order.
pub struct TransportParts {
    pub io: Box<dyn Duplex>,
    pub route: TransportRoute,
    pub security: Security,
}

/// An origin stream speaking exactly the protocol requested by
/// [Target::connect_tunnel]. No forwarding exchange is needed.
pub struct TunnelParts {
    pub io: Box<dyn Duplex>,
    pub security: Security,
}
impl Transport {
    pub(super) fn check(
        &self,
        scheme: straumr_http_core::Scheme,
        requirement: RouteRequirement,
        preferred: HttpProtocol,
    ) -> ConnectResult<()> {
        let http = scheme == straumr_http_core::Scheme::Http;
        // HTTP needs no origin authentication. A connector can still supply
        // it. For HTTPS, TLS to a proxy alone cannot vouch for the origin.
        let valid = match &self.parts().route {
            TransportRoute::Forward(_) => http && requirement != RouteRequirement::Tunnel,
            TransportRoute::Origin(protocol) => {
                // ProtocolPolicy permits custom connectors to settle on either
                // version. An upgrade needs the exact protocol it asked for.
                let protocol_ok = match requirement {
                    RouteRequirement::Any => true,
                    RouteRequirement::Tunnel => *protocol == preferred,
                    RouteRequirement::Http1 => *protocol == HttpProtocol::Http1,
                };
                let secure = matches!(
                    self.parts().security,
                    Security::Origin(_) | Security::Hop(Hop::Opaque)
                );
                protocol_ok && (http || secure)
            }
        };
        if valid {
            Ok(())
        } else {
            Err(ConnectError::new(ConnectReason::InvalidRoute))
        }
    }

    fn parts(&self) -> &TransportParts {
        self.0.as_ref().expect("taken only on consumption")
    }

    /// A plain origin stream. Custom streams must follow the [Duplex] contract.
    pub fn origin(io: impl Duplex + 'static, protocol: HttpProtocol) -> Self {
        Self::tunnel(io, protocol, Hop::Plain)
    }
    /// A fixed protocol over the indicated underlying stream.
    pub fn tunnel(io: impl Duplex + 'static, protocol: HttpProtocol, hop: Hop) -> Self {
        Self(Some(TransportParts {
            io: Box::new(io),
            route: TransportRoute::Origin(protocol),
            security: Security::Hop(hop),
        }))
    }
    /// An authenticated origin stream with its negotiated protocol.
    pub fn origin_tls(
        io: impl Duplex + 'static,
        protocol: HttpProtocol,
        handshake: Option<HandshakeInfo>,
    ) -> Self {
        Self(Some(TransportParts {
            io: Box::new(io),
            route: TransportRoute::Origin(protocol),
            security: Security::Origin(handshake),
        }))
    }
    /// A forwarding stream cannot carry an origin handshake.
    pub fn forward(io: impl Duplex + 'static, proxy: Box<dyn ForwardProxy>, hop: Hop) -> Self {
        Self(Some(TransportParts {
            io: Box::new(io),
            route: TransportRoute::Forward(straumr_base::panics::Contained::new(proxy)),
            security: Security::Hop(hop),
        }))
    }
    /// Preserve the route, byte acceptance and TLS attribution when wrapping I/O.
    pub fn wrap<S: Duplex + 'static>(self, wrap: impl FnOnce(Box<dyn Duplex>) -> S) -> Self {
        let TransportParts {
            io,
            route,
            security,
        } = self.into_parts();
        let mut route = straumr_base::panics::Contained::new(Some(route));
        let io = Box::new(wrap(io));
        Self(Some(TransportParts {
            io,
            route: route.take().expect("still held"),
            security,
        }))
    }
    pub fn protocol(&self) -> HttpProtocol {
        self.parts().route.protocol()
    }
    pub fn tls_peer(&self) -> Option<TlsPeer> {
        self.parts().security.tls_peer()
    }
    pub fn origin_handshake(&self) -> Option<HandshakeInfo> {
        self.parts().security.origin_handshake()
    }
    /// Transfers responsibility for closing the stream to the driver.
    pub fn into_parts(mut self) -> TransportParts {
        self.0.take().expect("taken only on consumption")
    }
}
