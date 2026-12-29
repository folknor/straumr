//! What a caller has said about lookups and dials, in one piece, so that none of it is
//! lost on the way to the socket.
use super::{DEFAULT_ATTEMPT_DELAY, DEFAULT_TCP_KEEPALIVE, DialError, DnsPool, Driver, Socket};
use super::{DialWait, DialWaitObserver};
use crate::{ClientConnection, ClientPurpose, Cutoff};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

/// What [`Resolver::resolve`] returns.
pub type Resolve = Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, DialError>> + Send>>;

/// A name lookup in place of the system's. It is asked for the name of whatever is
/// dialled from here: the origin of a direct connection, a proxy, and the origin behind a
/// SOCKS proxy that takes addresses only. It is not asked about a [known host](known_host).
///
/// [`DialError::lookup`] makes the error of an I/O error. An empty list is a name that did
/// not resolve. A resolver does not know the deadline of the request, so
/// [`Expired`](DialError::Expired) can only mean a limit of its own, and is taken for
/// [`Silent`](DialError::Silent).
///
/// Which error it is decides whether a proxy connector goes on to its next route, and
/// whether a proxy whose name was asked for counts as down. [`Local`](DialError::Local) does
/// neither. It is for a failure on this side, such as a queue that is full, and for a name
/// that nobody may connect to. `Silent` is for a question that got no answer.
///
/// Both constructing and polling the returned future run on the caller's
/// executor. Neither may block. Offload synchronous name service calls.
pub trait Resolver: Send + Sync {
    fn resolve(&self, host: &str, port: u16) -> Resolve;
}

/// The addresses of a host that no lookup is needed for: an address without brackets,
/// `localhost` and every name below it.
///
/// Those names are loopback without asking DNS (RFC 6761 section 6.3), so a resolver or a
/// network cannot point them elsewhere. Version 4 first: a local server bound only to
/// 127.0.0.1 is the common case.
pub fn known_addresses(host: &str) -> Option<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(vec![ip]);
    }
    straumr_http_core::grammar::Host::Name(host)
        .loopback()
        .map(|_| vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()])
}

/// The [known addresses](known_addresses) with a port for dialing.
pub fn known_host(host: &str, port: u16) -> Option<Vec<SocketAddr>> {
    Some(
        known_addresses(host)?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect(),
    )
}

/// How names are looked up and sockets are opened. A connector is given these with its
/// target and passes them on to whatever it dials.
#[derive(Clone)]
pub struct DialOptions {
    /// Asked in place of the system.
    /// Default: none.
    pub resolver: Option<Arc<dyn Resolver>>,
    /// Whose permits a lookup by the system takes.
    /// Default: the 16 that are shared.
    pub dns: DnsPool,
    /// Time between the starts of two attempts at different addresses.
    /// [`Duration::MAX`] waits for one to fail before the next.
    /// Default: 250 ms.
    pub attempt_delay: Duration,
    /// Idle time before TCP probes the peer. [`Duration::MAX`] leaves the setting of the
    /// system as it is. Any other time is rounded up to a positive whole second on Unix or
    /// millisecond on Windows, and down to 32767 seconds.
    /// Default: 60 s.
    pub keepalive: Duration,
}
impl Default for DialOptions {
    fn default() -> Self {
        Self {
            resolver: None,
            dns: DnsPool::default(),
            attempt_delay: DEFAULT_ATTEMPT_DELAY,
            keepalive: DEFAULT_TCP_KEEPALIVE,
        }
    }
}
impl fmt::Debug for DialOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DialOptions")
            .field("attempt_delay", &self.attempt_delay)
            .field("keepalive", &self.keepalive)
            .finish_non_exhaustive()
    }
}

/// What one connection is dialled with: the options, and what the connection is called in the
/// diagnostics from its first step on. Clones are for the same connection.
///
/// Its lookups and dials belong together, so make one for each connection. A connector is given
/// one with its `Target`.
#[derive(Clone, Debug)]
pub struct DialContext {
    connection: ClientConnection,
    options: DialOptions,
}

impl DialContext {
    /// For a new connection of the application's.
    pub fn new(options: DialOptions) -> Self {
        Self::of(ClientConnection::next(ClientPurpose::Application), options)
    }

    pub(crate) fn of(connection: ClientConnection, options: DialOptions) -> Self {
        Self {
            connection,
            options,
        }
    }

    pub fn connection(&self) -> ClientConnection {
        self.connection
    }

    pub fn options(&self) -> &DialOptions {
        &self.options
    }

    /// Resolve a host within the given time. A system call already in
    /// progress keeps its DNS permit until the worker returns.
    pub async fn resolve_until(
        &self,
        host: &str,
        port: u16,
        cutoff: &Cutoff,
        observer: &DialWaitObserver,
    ) -> Result<Vec<SocketAddr>, DialError> {
        cutoff
            .race(self.resolve(host, port, observer), DialError::Expired)
            .await
    }

    /// Untimed lookup for callers that manage their own cancellation.
    /// The addresses of a host, at least one. `waits` hears nothing for a
    /// [known host](known_host).
    pub async fn resolve(
        &self,
        host: &str,
        port: u16,
        observer: &DialWaitObserver,
    ) -> Result<Vec<SocketAddr>, DialError> {
        if let Some(list) = known_host(host, port) {
            return Ok(list);
        }
        let list = if let Some(resolver) = &self.options.resolver {
            // Before the call, which can already do some of the work.
            observer.on(DialWait::Resolver);
            match resolver.resolve(host, port).await {
                Err(DialError::Expired) => Err(DialError::Silent(DialError::Expired.into())),
                result => result,
            }
        } else {
            let dns = &self.options.dns;
            dns.lookup(self.connection, host, port, observer).await
        }?;
        super::Addresses::try_from(list).map(super::Addresses::into_vec)
    }

    /// At most 256 input addresses, including duplicates. Excess is a local quota error.
    /// Exact duplicates are skipped. Up to eight attempts start per poll and eight
    /// stay live. At saturation the next stagger retires the oldest unanswered
    /// attempt as silent so later addresses still get a turn.
    ///
    /// The first address to accept wins. Another attempt joins whenever one fails or
    /// [`DialOptions::attempt_delay`] passes, as in RFC 8305. If none does, a
    /// [`DialError::Local`] among the failures is the result, then a
    /// [`DialError::Expired`], then a [`DialError::Silent`], then a
    /// [`DialError::Unreachable`], and finally [`DialError::NoRoute`]. Neither the order
    /// of the addresses nor that of their failures changes which of these it is.
    ///
    /// The cutoff bounds completion, including the last pending address.
    /// A previous local failure takes precedence over expiration.
    ///
    /// `waits` hears `Peer` at the first address and at the last one, and `Local`
    /// for good at the first local failure: from then on a deadline cuts short a
    /// dial that this side had already spoiled.
    pub async fn dial(
        &self,
        list: Vec<SocketAddr>,
        reactor: Driver,
        cutoff: &Cutoff,
        observer: &DialWaitObserver,
    ) -> Result<Socket, DialError> {
        self.attempts(list, reactor, super::Window::Complete(cutoff), observer)
            .await
    }

    /// Schedule attempts with a last-start cutoff only. The caller owns
    /// completion and must cancel pending sockets at its deadline.
    pub async fn start_attempts(
        &self,
        list: Vec<SocketAddr>,
        reactor: Driver,
        cutoff: &Cutoff,
        observer: &DialWaitObserver,
    ) -> Result<Socket, DialError> {
        self.attempts(list, reactor, super::Window::Start(cutoff), observer)
            .await
    }

    async fn attempts(
        &self,
        list: Vec<SocketAddr>,
        reactor: Driver,
        window: super::Window<'_>,
        observer: &DialWaitObserver,
    ) -> Result<Socket, DialError> {
        let (super::Window::Start(cutoff) | super::Window::Complete(cutoff)) = window;
        let DialOptions {
            keepalive,
            attempt_delay: delay,
            ..
        } = self.options;
        let connect = |addr, attempt| -> super::Attempt<Socket> {
            Box::pin(super::connect::connect(
                addr,
                attempt,
                reactor,
                keepalive,
                cutoff.clone(),
            ))
        };
        super::race(
            self.connection,
            list.try_into()?,
            delay,
            window,
            observer,
            connect,
        )
        .await
    }
}
