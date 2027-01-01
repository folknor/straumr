//! What an application can set, for every driver.
use crate::{BodyLimit, Clocks, HeadErrors, Limits, NonZeroDuration, Timeout, tuning};
use std::time::Duration;
use straumr_host::socket::{Keepalive, OptionName, UserTimeout, set_option};

/// Connection budgets shared by all transports. A zero linger time
/// disables discarding, while finishing writes retains its write budget.
///
/// Here and in every other configuration of this crate, a timeout of
/// [`straumr_base::time::Timeout::Off`] is off. A pause before another try, such as
/// [`Admission::accept_retry`], always ends, after a day at most.
#[derive(Clone, Debug)]
pub struct TransportConfig {
    pub clocks: Clocks,
    /// Time for everything a connection does, from its acceptance on: waiting
    /// for a slot, a TLS handshake, every exchange and an upgrade. The only
    /// budget that also covers the time the server itself takes to get to the
    /// peer. It ends every wait for the peer, in the admission queue as well
    /// as in a parked session. On the Tokio listeners it also cuts off async
    /// handlers and upgrades. Application code on a thread cannot be
    /// interrupted. It finds out when it next uses the connection. If that is
    /// the connection's own thread, the slot stays taken until it returns.
    /// A connection that waits for a request then, the first or another, is closed and has not failed,
    /// unless the head of one has begun.
    pub connection_timeout: Timeout,
    /// Time between two looks of a blocking read for what cannot end its wait,
    /// capped at one day: a stop of your own on a connection that you drive
    /// yourself, the calls of a stream that was taken over, and a clock that does not
    /// keep the system's time. A stop of a server ends the reads of its connections at
    /// once, but on Windows only at a tenth of a second. A TLS read may also have to send a record.
    /// Cutting that write short at a slice boundary would lose the stream,
    /// so it keeps the full time left for the operation.
    pub read_slice: NonZeroDuration,
    /// Maximum time waiting for the peer per 16 KiB of output, including a final partial block.
    /// It begins anew with the next bytes once the peer has taken all there was, of a reply that is
    /// streamed for one. Linux and Android tell when TCP has sent everything. Elsewhere a socket
    /// that has room again counts, and of a stream of your own that you drive yourself, that it is flushed.
    /// On HTTP/2 the connection and each stream have independent timers.
    /// A web reply can override its own timer with `Reply::write_timeout`.
    /// Interim replies also obey the upload deadline.
    pub write_timeout: Timeout,
    pub linger_timeout: Timeout,
    pub linger_bytes: usize,
    pub tcp: TcpOptions,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            clocks: Clocks::default(),
            connection_timeout: Timeout::Off,
            read_slice: NonZeroDuration::new(straumr_host::SAMPLE).unwrap(),
            write_timeout: Timeout::After(tuning::DEFAULT_WRITE_TIMEOUT),
            linger_timeout: Timeout::After(tuning::DEFAULT_LINGER_TIMEOUT),
            linger_bytes: tuning::DEFAULT_LINGER_BYTES,
            tcp: TcpOptions::default(),
        }
    }
}

/// HTTP policy. The default serves a single bounded request.
#[derive(Clone, Copy, Debug)]
pub struct ExchangeConfig {
    /// What one message may be. The web servers hold a request to these over
    /// HTTP/2 as well, except for those on chunks.
    pub limits: Limits,
    pub head_errors: HeadErrors,
    pub head_timeouts: HeadTimeouts,
    pub keep_alive: bool,
    /// Let the handler see unknown expectations instead of sending 417.
    pub route_unknown_expectations: bool,
}
impl Default for ExchangeConfig {
    fn default() -> Self {
        Self {
            limits: Limits::new(),
            head_errors: HeadErrors::Detailed,
            head_timeouts: HeadTimeouts::default(),
            keep_alive: false,
            route_unknown_expectations: false,
        }
    }
}
impl ExchangeConfig {
    /// Persistent connections with route-specific upload limits.
    pub fn streaming() -> Self {
        Self {
            limits: Limits::new().with_max_body(BodyLimit(u64::MAX)),
            head_timeouts: HeadTimeouts {
                head: Timeout::After(tuning::STREAMING_HEAD_TIMEOUT),
                idle: Some(Timeout::After(tuning::STREAMING_IDLE_TIMEOUT)),
            },
            keep_alive: true,
            ..Self::default()
        }
    }
}

/// Admission and shutdown policy shared by the blocking and Tokio listeners.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    /// Concurrent connections including handshakes and upgrades.
    /// Zero rejects all new connections.
    pub max_connections: usize,
    /// Accepted peers that may wait for a connection slot. Zero disables
    /// queuing, and with it that others make room, see
    /// [`head_grace`](Self::head_grace).
    pub max_pending: usize,
    /// Time an accepted peer may wait for a slot, if `connection_timeout` is
    /// not shorter.
    pub admission_timeout: Timeout,
    /// Time to complete the TLS handshake, or the accept hook of the Tokio
    /// listeners. It starts once the connection has its slot and is taken up
    /// there, so waiting for one costs nothing of it. Plain connections have
    /// no handshake and ignore it.
    pub handshake_timeout: Timeout,
    /// How long a peer may take for a request head before it can lose its
    /// place to one that waits. For the first head it starts once the
    /// connection has its slot, a handshake included, and for a later one with
    /// its first byte. A connection between two requests makes room at once,
    /// and before any of these. One that has to go gets no answer, and none
    /// goes whose request the application has.
    ///
    /// Free places count first. A connection that was told to go counts for at
    /// most one peer, and only for one that waited by then, since it may take
    /// its time to leave. If connections leave in another order, close by
    /// themselves or outlast somebody's wait, more of them may have gone than
    /// were needed in the end, late ones among them. Their places are for
    /// those that come next, for whom nobody has to go.
    ///
    /// Without a queue ([`max_pending`](Self::max_pending) or
    /// [`admission_timeout`](Self::admission_timeout) of zero) nobody waits,
    /// and so nobody makes room. `straumr_base::time::Timeout::Off` lets only idle connections go.
    pub head_grace: Timeout,
    /// How long a listener pauses after an accept that failed for want of a resource of the
    /// host or for an unknown reason, by the time of the system. A single connection that
    /// failed before it was accepted pauses nothing, and a listener that is broken itself
    /// is retired.
    pub accept_retry: NonZeroDuration,
    /// Server-wide pause when polling blocking listeners fails.
    pub listener_poll_retry: NonZeroDuration,
    /// Server-wide pause after failing to reserve a blocking worker.
    pub worker_retry: NonZeroDuration,
    /// Time for admitted exchanges to finish after the listener stops.
    pub drain_timeout: Timeout,
}
impl Default for Admission {
    fn default() -> Self {
        Self {
            max_connections: tuning::DEFAULT_MAX_CONNECTIONS,
            max_pending: tuning::DEFAULT_MAX_PENDING,
            admission_timeout: Timeout::After(tuning::DEFAULT_ADMISSION_TIMEOUT),
            handshake_timeout: Timeout::After(tuning::DEFAULT_HANDSHAKE_TIMEOUT),
            head_grace: Timeout::After(tuning::DEFAULT_HEAD_GRACE),
            accept_retry: NonZeroDuration::new(tuning::DEFAULT_ACCEPT_RETRY).unwrap(),
            listener_poll_retry: const { NonZeroDuration::new(tuning::DEFAULT_ACCEPT_RETRY).unwrap() },
            worker_retry: const { NonZeroDuration::new(tuning::DEFAULT_ACCEPT_RETRY).unwrap() },
            drain_timeout: Timeout::After(tuning::DEFAULT_DRAIN_TIMEOUT),
        }
    }
}

/// Read budgets for the first request and for requests on a reused connection.
#[derive(Clone, Copy, Debug)]
pub struct HeadTimeouts {
    /// Budget to receive a complete head. For the first it starts when the
    /// server is ready to read it, on every driver: the connection has its
    /// slot and any handshake is done. Neither counts against the peer here,
    /// see [`Admission`]. For each later head it starts once reading begins. A head that has
    /// begun and is late is a failure. A connection that has sent nothing of one is idle, and
    /// is closed without a word.
    pub head: Timeout,
    /// Separate budget for the first byte between requests. With `None`,
    /// the head budget also covers the wait for that byte. An empty line, as
    /// old clients send after a request, is not one and extends nothing.
    // None means: the head budget
    pub idle: Option<Timeout>,
}
impl Default for HeadTimeouts {
    fn default() -> Self {
        Self {
            head: Timeout::After(tuning::DEFAULT_HEAD_TIMEOUT),
            idle: None,
        }
    }
}

/// Kernel TCP timers for accepted connections. Unix sockets ignore these options.
#[derive(Clone, Copy, Debug)]
pub struct TcpOptions {
    /// Enable keepalive after this much idle time. [`straumr_base::time::Timeout::Off`] leaves
    /// the setting of the system as it is. Rounded up to a positive
    /// whole second on Unix or millisecond on Windows, and down to 32767
    /// seconds, a little over nine hours, since Linux takes no more. The
    /// interval between probes is the system default on Unix and one second
    /// on Windows.
    /// A finite setting fails as unsupported on OpenBSD, Haiku and Vita.
    /// An OS error setting the idle time can leave probes enabled.
    pub keepalive: Timeout,
    /// On Linux and Android, bound unacknowledged data by the larger of
    /// this floor (90 seconds by default) and the current write timeout.
    /// Rounded up to positive milliseconds and capped at i32::MAX ms.
    /// Turning off the write timeout clears TCP_USER_TIMEOUT.
    pub user_timeout_floor: Duration,
}
impl Default for TcpOptions {
    fn default() -> Self {
        Self {
            keepalive: if Keepalive::SUPPORTS_IDLE {
                Timeout::After(straumr_host::socket::DEFAULT_TCP_KEEPALIVE)
            } else {
                Timeout::Off
            },
            user_timeout_floor: tuning::DEFAULT_USER_TIMEOUT_FLOOR,
        }
    }
}
impl TcpOptions {
    /// Rounded keepalive idle time. Off leaves the socket setting unchanged.
    #[must_use]
    pub fn effective_keepalive(self) -> Timeout {
        match Keepalive::new(self.keepalive) {
            Keepalive::Inherit => Timeout::Off,
            Keepalive::Set(idle) => Timeout::After(idle.duration()),
        }
    }
    /// The TCP user timeout this server will request for an accepted socket.
    /// This describes the platform policy before any socket option error.
    #[must_use]
    pub fn effective_user_timeout(self, write_timeout: Timeout) -> UserTimeout {
        UserTimeout::new(match write_timeout {
            Timeout::After(write) => Timeout::After(write.max(self.user_timeout_floor)),
            Timeout::Off => Timeout::Off,
        })
    }

    /// What is capped or ignored here is no diagnostic. Only Linux and Android know the floor, so every start elsewhere would
    /// warn of nothing anybody can change. The caps are hours or weeks long and
    /// harmless, and the options say so themselves.
    ///
    /// A connection that is over takes no option on macOS. There it goes on without them.
    pub(crate) fn apply(
        self,
        socket: &socket2::SockRef<'_>,
        write_timeout: Timeout,
    ) -> std::io::Result<()> {
        #[expect(
            clippy::disallowed_methods,
            reason = "`apply` knows what a refusal means"
        )]
        set_option(OptionName::NoDelay, socket.set_tcp_nodelay(true))?;
        set_option(
            OptionName::Keepalive,
            Keepalive::new(self.keepalive).apply(socket),
        )?;
        self.apply_write(socket, write_timeout)
    }

    pub(crate) fn apply_write(
        self,
        socket: &socket2::Socket,
        write_timeout: Timeout,
    ) -> std::io::Result<()> {
        let timer = self.effective_user_timeout(write_timeout);
        set_option(OptionName::UserTimeout, timer.apply(socket)).map(drop)
    }
}

#[test]
fn tcp_options_describe_host_policy() {
    let options = TcpOptions {
        keepalive: Timeout::After(Duration::ZERO),
        user_timeout_floor: Duration::ZERO,
    };
    assert_eq!(
        options.effective_keepalive(),
        Timeout::After(if cfg!(windows) {
            Duration::from_millis(1)
        } else {
            Duration::from_secs(1)
        })
    );
    assert_eq!(
        options.effective_user_timeout(Timeout::After(Duration::ZERO)),
        UserTimeout::new(Duration::from_millis(1))
    );
    assert_eq!(
        TcpOptions::default().effective_user_timeout(Timeout::Off),
        if UserTimeout::SUPPORTED {
            UserTimeout::Clear
        } else {
            UserTimeout::Unsupported
        }
    );
}

/// The kernel counts milliseconds in a signed integer, and zero is its own
/// default.
#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[test]
fn tcp_timers_take_every_budget() {
    let ms = Duration::from_millis;
    let longest = ms(i32::MAX as u64);
    for (floor, write, set) in [
        (Timeout::After(ms(9)), Timeout::After(ms(5)), Some(ms(9))),
        (Timeout::After(ms(5)), Timeout::After(ms(9)), Some(ms(9))),
        (
            Timeout::After(ms(5)),
            Timeout::After(Duration::from_micros(9100)),
            Some(ms(10)),
        ),
        (
            Timeout::After(Duration::ZERO),
            Timeout::After(Duration::ZERO),
            Some(ms(1)),
        ),
        (
            Timeout::After(Duration::ZERO),
            Timeout::After(Duration::from_nanos(1)),
            Some(ms(1)),
        ),
        (
            Timeout::After(ms(5)),
            Timeout::After(longest + ms(1)),
            Some(longest),
        ),
        (Timeout::After(ms(5)), Timeout::Off, None),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = socket2::SockRef::from(&socket);
        let options = TcpOptions {
            keepalive: Timeout::Off,
            user_timeout_floor: floor.expect("finite floor"),
        };
        let limit = match options.effective_user_timeout(write) {
            UserTimeout::Set(limit) => Some(limit.duration()),
            UserTimeout::Clear => None,
            UserTimeout::Unsupported => panic!("this system has it"),
        };
        assert_eq!(limit, set);
        options.apply(&socket, ms(99).into()).unwrap();
        options.apply_write(&socket, write).unwrap();
        assert_eq!(
            socket.tcp_user_timeout().unwrap(),
            set,
            "{floor:?} {write:?}"
        );
        assert!(!socket.keepalive().unwrap());
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
#[test]
fn tcp_keepalive_rounds_up_to_what_the_kernel_takes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let socket = socket2::SockRef::from(&stream);
    for (millis, seconds) in [
        (0, 1),
        (1, 1),
        (1000, 1),
        (1001, 2),
        (32_766_001, 32_767),
        (32_767_000, 32_767),
        (32_767_001, 32_767),
        (u64::MAX, 32_767),
    ] {
        TcpOptions {
            keepalive: Timeout::After(Duration::from_millis(millis)),
            ..TcpOptions::default()
        }
        .apply(&socket, Timeout::After(tuning::DEFAULT_WRITE_TIMEOUT))
        .unwrap();
        assert!(socket.keepalive().unwrap());
        assert_eq!(
            socket.tcp_keepalive_time().unwrap(),
            Duration::from_secs(seconds)
        );
    }
}

#[cfg(all(test, feature = "web"))]
#[test]
fn server_timeouts_and_retries() {
    let blocking = crate::blocking::Config::default();
    assert_eq!(
        blocking.body_timeout,
        Timeout::After(Duration::from_secs(30))
    );
    assert_eq!(
        blocking.admission.accept_retry.get(),
        Duration::from_millis(25)
    );
    assert_eq!(
        crate::web::Config::default().upload_timeout,
        Timeout::After(Duration::from_secs(30))
    );
    assert_eq!(crate::BLOCK, 16 * 1024);
}
