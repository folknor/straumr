//! What a connection starts with.
//!
//! Nothing here is checked as a whole. No value of one setting forbids one of another. What
//! belongs to one connection alone is an argument where that is made: its number, and the
//! source of its masking keys. A deadline belongs to one opening, and the clock is chosen with
//! the driver.

use straumr_base::{entropy::EntropyError, ids::ConnectionId, time::Timeout};

use crate::engine::{Connection, Keepalive, Limits};

/// The settings of a connection, for one or for any number of the same kind. A server has them in
/// its [`AcceptPolicy`](crate::AcceptPolicy::with_connection) and a client in its
/// [`ClientOptions`](crate::ClientRequest::with_connection).
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use straumr_ws::{Connection, ConnectionOptions, Keepalive, Limits};
///
/// let options = ConnectionOptions::new()
///     .with_limits(Limits::new().with_max_message(64 * 1024))
///     .with_keepalive(Keepalive::new().with_idle_timeout(Duration::from_secs(75)))
///     .with_write_timeout(Duration::from_secs(30));
/// let connection = options.server();
/// assert_eq!(connection.limits().max_message(), 64 * 1024);
/// assert_eq!(Connection::server().limits(), ConnectionOptions::new().limits());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionOptions {
    limits: Limits,
    keepalive: Keepalive,
    write_timeout: Timeout,
    close_search: usize,
}

impl Default for ConnectionOptions {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionOptions {
    /// Default byte budget for finding Close after the deadline: 1 MiB.
    pub const DEFAULT_CLOSE_SEARCH: usize = crate::tuning::DEFAULT_CLOSE_SEARCH;

    /// Minimum charge per read against the late Close search budget.
    pub const MIN_CLOSE_SEARCH_READ: usize = crate::tuning::SEARCH_READ;

    /// The defaults of [`Limits`] and [`Keepalive`], with no write timeout.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            limits: Limits::new(),
            keepalive: Keepalive::new(),
            write_timeout: Timeout::Off,
            close_search: Self::DEFAULT_CLOSE_SEARCH,
        }
    }

    /// Sets the size budgets. They hold from the first byte behind the opening.
    /// [`Connection::set_limits`] changes them later.
    #[must_use]
    pub const fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The size budgets.
    #[must_use]
    pub const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Sets Pings and the timeouts of what comes in. [`Connection::set_keepalive`] changes them
    /// later.
    ///
    /// # Examples
    ///
    /// See [`Connection::on_time`].
    #[must_use]
    pub const fn with_keepalive(mut self, keepalive: Keepalive) -> Self {
        self.keepalive = keepalive;
        self
    }

    /// Pings and the timeouts of what comes in.
    #[must_use]
    pub const fn keepalive(&self) -> &Keepalive {
        &self.keepalive
    }

    /// Ends the connection with [`WsError::WriteTimeout`](crate::WsError::WriteTimeout) once the
    /// transport has taken no output for `timeout`, though there was some all the time. Off
    /// without this, and with [`Timeout::Off`].
    ///
    /// It covers all that is sent: messages, and the Pongs, Pings and Closes that the
    /// connection sends by itself. Every byte that the transport takes, and every flush that
    /// is done, starts the time over. The drivers look at it when a write finds no room, so
    /// a caller that stayed away for longer has not lost a peer that has room now, and
    /// nothing ends while nobody calls. A stream that keeps bytes to itself, as TLS
    /// does, has taken them, so over one it can last up to twice as long.
    ///
    /// On the blocking driver it holds as the timers of the keepalive do, see
    /// [Timers](crate::blocking#timers). A write timeout of the stream itself still only
    /// ends the call.
    ///
    /// Without a driver, say [`Connection::output_blocked`] and [`Connection::output_flushed`].
    ///
    /// It is no part of the [`Keepalive`], so a change of that leaves it as it is.
    ///
    /// # Examples
    ///
    /// See [`Connection::output_blocked`].
    #[must_use]
    pub fn with_write_timeout(mut self, timeout: impl Into<Timeout>) -> Self {
        self.write_timeout = timeout.into();
        self
    }

    /// The write timeout.
    #[must_use]
    pub const fn write_timeout(&self) -> Timeout {
        self.write_timeout
    }

    /// Sets the read allowance for finding a peer Close after the close deadline. It is that of
    /// the whole connection, so there is no change of it later.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::ConnectionOptions::new().with_close_search(0).close_search(), 0);
    /// ```
    #[must_use]
    pub const fn with_close_search(mut self, bytes: usize) -> Self {
        self.close_search = bytes;
        self
    }

    /// The post-deadline read allowance.
    #[must_use]
    pub const fn close_search(&self) -> usize {
        self.close_search
    }

    /// The server end of a connection whose opening handshake succeeded, with a number of its own.
    #[must_use]
    pub fn server(&self) -> Connection {
        self.server_numbered(ConnectionId::next())
    }

    /// As [`server`](Self::server) for the connection that has this number already. It is the one
    /// that diagnostic events name, and it never changes.
    #[must_use]
    pub fn server_numbered(&self, id: ConnectionId) -> Connection {
        Connection::for_server(self, id)
    }

    /// The client end, with a number of its own and masking keys from the operating system's
    /// cryptographic random source.
    ///
    /// # Errors
    ///
    /// [`EntropyError`] when that source cannot supply the first batch of masking keys.
    pub fn client(&self) -> Result<Connection, EntropyError> {
        self.client_numbered(
            ConnectionId::next(),
            straumr_base::entropy::SharedEntropy::default(),
        )
    }

    /// As [`client`](Self::client), with the number that the connection has already and
    /// masking batches from the caller's cryptographically secure source, including refills after
    /// idle release.
    ///
    /// # Errors
    ///
    /// [`EntropyError`] when it cannot supply the first batch.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_ws::{ConnectionId, ConnectionOptions, entropy::SharedEntropy};
    ///
    /// let id = ConnectionId::next();
    /// let connection = ConnectionOptions::new().client_numbered(id, SharedEntropy::default())?;
    /// assert_eq!(connection.id(), id);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn client_numbered(
        &self,
        id: ConnectionId,
        masks: straumr_base::entropy::SharedEntropy,
    ) -> Result<Connection, EntropyError> {
        Connection::for_client(self, id, masks)
    }
}
