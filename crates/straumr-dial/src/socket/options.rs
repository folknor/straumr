//! What a caller has said about lookups and dials, in one piece, so that none of it is
//! lost on the way to the socket.
use super::{DEFAULT_ATTEMPT_DELAY, DEFAULT_TCP_KEEPALIVE, DialError, DnsPool, Driver, Socket};
use super::{DialWaitObserver, Resolver};
use crate::{ClientConnection, ClientPurpose, Cutoff};
use std::fmt;
use straumr_base::time::Timeout;

/// How names are looked up and sockets are opened. A connector is given these with its
/// target and passes them on to whatever it dials.
#[derive(Clone)]
pub struct DialOptions {
    /// Asked in place of the system.
    /// Default: none.
    pub resolver: Option<straumr_base::Shared<dyn Resolver>>,
    /// Whose permits a lookup by the system takes.
    /// Defaults to the shared pool. Use [DnsPool::new] for an independent budget.
    pub dns: DnsPool,
    /// Time between the starts of two attempts at different addresses.
    /// [`straumr_base::time::Timeout::Off`] waits for one to fail before the next.
    /// Default: 250 ms.
    pub attempt_delay: Timeout,
    /// Idle time before TCP probes the peer. [`straumr_base::time::Timeout::Off`] leaves the setting of the
    /// system as it is. Any other time is rounded up to a positive whole second on Unix or
    /// millisecond on Windows, and down to 32767 seconds.
    /// Default: 60 s.
    /// A finite setting fails as unsupported on OpenBSD, Haiku and Vita.
    /// An OS error setting the idle time can leave probes enabled.
    pub keepalive: Timeout,
}
impl Default for DialOptions {
    fn default() -> Self {
        Self {
            resolver: None,
            dns: DnsPool::default(),
            attempt_delay: Timeout::After(DEFAULT_ATTEMPT_DELAY),
            keepalive: Timeout::After(DEFAULT_TCP_KEEPALIVE),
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

    /// Attach options to the connection number already assigned by the caller.
    pub fn of(connection: ClientConnection, options: DialOptions) -> Self {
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

    /// The endpoints have passed the address count and port checks.
    /// Exact duplicates are skipped. Up to eight attempts start per poll and eight
    /// stay live. At saturation the next stagger retires the oldest unanswered
    /// attempt as [`DialError::Retired`] so later addresses still get a turn.
    ///
    /// The first address to accept wins. Another attempt joins whenever one fails or
    /// [`DialOptions::attempt_delay`] passes, as in RFC 8305. If none does, a
    /// [`DialError::Local`] among the failures is the result, then a
    /// [`DialError::Expired`], then [`DialError::Silent`] or [`DialError::Retired`], then a
    /// [`DialError::Unreachable`], and finally [`DialError::NoRoute`]. Neither the order
    /// of the addresses nor that of their failures changes which of these it is.
    ///
    /// The cutoff bounds completion, including the last pending address.
    /// A previous local failure takes precedence over expiration.
    ///
    /// `observer` hears `Peer` at the first address and at the last one, and `Local`
    /// for good at the first local failure: from then on a deadline cuts short a
    /// dial that this side had already spoiled.
    pub async fn dial(
        &self,
        list: super::Addresses,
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
        list: super::Addresses,
        reactor: Driver,
        cutoff: &Cutoff,
        observer: &DialWaitObserver,
    ) -> Result<Socket, DialError> {
        self.attempts(list, reactor, super::Window::Start(cutoff), observer)
            .await
    }

    async fn attempts(
        &self,
        list: super::Addresses,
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
        super::race(self.connection, list, delay, window, observer, connect).await
    }
}
