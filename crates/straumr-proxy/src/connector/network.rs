//! What the connector asks of the network, and who answers.
use crate::{DialError, DialTarget, locks::TermLock};
use futures_lite::{AsyncRead, AsyncWrite};
#[cfg(test)]
use std::time::Duration;
use std::{
    fmt, io,
    net::{SocketAddr, TcpStream},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll},
};
use straumr_http::{
    DialContext, Driver,
    socket::{DialWait, DialWaitObserver, ResolutionError, Socket},
};
use straumr_time::Cutoff;

/// What [`Network::lookup`] returns.
pub type Looking = Pin<Box<dyn Future<Output = Result<Found, ResolutionError>> + Send>>;
/// What [`Network::connect`] returns.
pub type Dialling = Pin<Box<dyn Future<Output = Result<NetworkStream, DialError>> + Send>>;

/// The network as a [`ProxyConnector`](crate::ProxyConnector) sees it: every lookup and
/// every connection it makes goes through one. The default is [`SystemNetwork`]. Another
/// is for connections that are no sockets of this host, or for tests without any.
///
/// Routes, logins, TLS, time and failover stay the connector's. What a
/// [`Resolver`](crate::Resolver) does to find the routes, such as fetching a script or
/// reading the settings of the system, does not go through this, nor does what a
/// [`LoginProvider`](crate::LoginProvider) does.
///
/// ```
/// use straumr_proxy::{Dial, Dialling, Found, Looking, Lookup, Network, NetworkStream};
/// use std::sync::Mutex;
///
/// /// Hands out one stream, whoever is dialled.
/// struct Wire<S>(Mutex<Option<S>>);
/// impl<S> Network for Wire<S>
/// where
///     S: futures_lite::AsyncRead + futures_lite::AsyncWrite + Unpin + Send + 'static,
/// {
///     fn lookup(&self, _: Lookup) -> Looking {
///         Box::pin(async { Ok(Found::ByName) })
///     }
///     fn connect(&self, _: Dial) -> Dialling {
///         let stream = self.0.lock().unwrap().take().expect("one connection");
///         Box::pin(async { Ok(NetworkStream::new(stream)) })
///     }
/// }
/// ```
///
/// # Failures and time
///
/// The connector decides by the [`DialError`] whether the next route is tried and whether
/// a proxy is remembered as down: never after [`DialError::Local`], which is for whatever
/// goes wrong on this side. [`DialError::Expired`] is for the [`Cutoff`] of the request and
/// nothing else. Said before that has passed, it counts as a local failure. An
/// implementation can give up on an address earlier, but then goes on to the next. After
/// the last one that is [`DialError::Silent`].
///
/// The connector can poll the future once more after the cutoff, to see how what is under
/// way has ended, and then drops it. Nothing else may begin in that poll: ask [`Lookup::asking`] or
/// [`Dial::trying`] before each try. What becomes of the route depends on what was waited
/// for, which only the implementation knows. Until it says otherwise, with these two, it is
/// something on this side, and then no route behind it is tried. A dial that is to look like
/// that of a silent proxy has to say `trying`.
///
/// The task that polls a future of these can change from one poll to the next. If a proxy is
/// asked with a password that was never seen to work, other connections with it have to wait, and
/// they poll the attempt that they wait for. Under tokio its runtime is entered for
/// each poll, whoever does it.
pub trait Network: Send + Sync {
    /// Find the addresses of a name. Not asked about an address, nor about `localhost`
    /// and the names below it, which are this host.
    fn lookup(&self, ask: Lookup) -> Looking;
    /// Open a connection. It has to be there when this is done: a stream that fails to
    /// set itself up later is taken for one that broke.
    fn connect(&self, ask: Dial) -> Dialling;
}

/// The answer to a [`Lookup`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    /// In order of preference. The port that was asked for replaces those in here. An
    /// empty list is a name that does not resolve.
    Addresses(Vec<SocketAddr>),
    /// Complete local TCP endpoints in preference order, as supplied by
    /// the HTTP resolver. SOCKS destinations still use the requested port.
    Endpoints(straumr_http::socket::Addresses),
    /// [`Network::connect`] goes by the name. Not for a lookup that
    /// [needs an address](Lookup::purpose), which fails with this.
    ByName,
}

/// What will use a lookup result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupPurpose {
    Dial,
    SocksDestination,
}

/// What the caller will take from the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    Duplex,
    BlockingSocket,
}

pub use straumr_http::socket::Coverage;

/// Validated addresses in preference order. There is always a first address.
#[derive(Clone, Debug)]
pub(crate) struct Addresses(pub(super) straumr_http::socket::Addresses);
impl Addresses {
    pub(crate) fn new(
        mut addresses: Vec<SocketAddr>,
        port: Option<u16>,
    ) -> Result<Self, DialError> {
        if let Some(port) = port {
            for address in &mut addresses {
                address.set_port(port);
            }
        }
        Ok(Self(straumr_http::socket::Addresses::try_from(addresses)?))
    }
    pub fn as_slice(&self) -> &[SocketAddr] {
        &self.0
    }
    pub(crate) fn split(self) -> (SocketAddr, std::vec::IntoIter<SocketAddr>) {
        let mut addresses = self.0.into_vec().into_iter();
        (
            addresses.next().expect("validated nonempty addresses"),
            addresses,
        )
    }
}

/// Where a request goes.
#[derive(Clone)]
struct Peer {
    target: DialTarget,
    host: String,
    port: u16,
    end: Cutoff,
    report: Report,
}

macro_rules! peer {
    () => {
        /// Whom this is for.
        pub fn target(&self) -> DialTarget {
            self.peer.target
        }
        /// A name, or an address without brackets.
        pub fn host(&self) -> &str {
            &self.peer.host
        }
        pub fn port(&self) -> u16 {
            self.peer.port
        }
        /// When the time for this is up, and on which clock.
        pub fn cutoff(&self) -> &Cutoff {
            &self.peer.end
        }
        /// From now on this waits for something on this side, such as a place in a queue.
        /// So it is from the start. After the cutoff that is final for the attempt.
        pub fn waiting_here(&self) {
            self.peer.report.pass_on(DialWait::Local, &self.peer.end);
        }
    };
}

/// A name to look up. Clones are the same request.
#[derive(Clone)]
pub struct Lookup {
    peer: Peer,
    context: DialContext,
    purpose: LookupPurpose,
}
impl Lookup {
    pub(crate) fn new(
        target: DialTarget,
        (host, port): (&str, u16),
        purpose: LookupPurpose,
        context: DialContext,
        end: Cutoff,
        report: Report,
    ) -> Self {
        Self {
            peer: Peer {
                target,
                host: host.to_owned(),
                port,
                end,
                report,
            },
            context,
            purpose,
        }
    }
    peer!();
    /// The number of the connection that is opened, and what the client has set for lookups, such
    /// as a resolver of its own. [`SystemNetwork`] goes by it. Another network that does not pass
    /// the request on has to do so itself.
    pub fn context(&self) -> &DialContext {
        &self.context
    }
    /// The address itself is asked for, to be sent to a SOCKS proxy that takes no names.
    /// Otherwise it is only for [`Network::connect`].
    pub fn purpose(&self) -> LookupPurpose {
        self.purpose
    }
    /// Call this right before a resolver is asked. From then on it is what is waited for.
    /// Fails with [`ResolutionError::QueueExpired`] if it is too late for that, which changes nothing
    /// about what was waited for before.
    pub fn asking(&self) -> Result<(), ResolutionError> {
        self.peer
            .begin(|left| News::Asked { left })
            .ok_or(ResolutionError::QueueExpired)
    }
}
impl fmt::Debug for Lookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Lookup(..)")
    }
}

/// A connection to open. Clones are the same request.
#[derive(Clone)]
pub struct Dial {
    peer: Peer,
    addresses: Option<Addresses>,
    means: Means,
}
impl Dial {
    pub(crate) fn new(
        target: DialTarget,
        (host, port): (&str, u16),
        addresses: Option<Addresses>,
        means: Means,
        end: Cutoff,
        report: Report,
    ) -> Self {
        Self {
            peer: Peer {
                target,
                host: host.to_owned(),
                port,
                end,
                report,
            },
            addresses,
            means,
        }
    }
    peer!();
    /// Where to connect to, whatever the host is called. None only if the lookup
    /// said [`Found::ByName`].
    pub fn addresses(&self) -> Option<&[SocketAddr]> {
        self.addresses.as_ref().map(Addresses::as_slice)
    }
    /// Which sockets the caller can use.
    pub fn driver(&self) -> Driver {
        self.means.driver
    }
    /// The number of the connection that is opened, and what the client has set for it: the TCP
    /// keepalive, and the time between two addresses.
    pub fn context(&self) -> &DialContext {
        &self.means.context
    }
    /// Only a stream of [`SystemNetwork`] will do, since blocking code gets its socket.
    /// Any other fails with
    /// [`UnsupportedFeature::BlockingStream`](crate::UnsupportedFeature::BlockingStream).
    pub fn stream_kind(&self) -> StreamKind {
        self.means.stream_kind
    }
    /// Call this right before an address, or the name, is tried. From then on the peer is
    /// what is waited for. With [partial coverage](Coverage::Partial) there is another one that might
    /// have answered, so its silence is not held against a proxy.
    ///
    /// Fails with [`DialError::Expired`] if it is too late for that, which changes nothing
    /// about what was waited for before.
    ///
    /// Once an address has met a [`DialError::Local`], that is what the dial fails with if
    /// no other one answers. From then on ask [`Self::cutoff`] in place of this, after
    /// [`Self::waiting_here`].
    pub fn trying(&self, coverage: Coverage) -> Result<(), DialError> {
        let all_tried = coverage == Coverage::All;
        self.peer
            .begin(|left| News::Peer { all_tried, left })
            .ok_or(DialError::Expired(DialWait::Local))
    }
}
impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dial(..)")
    }
}
impl Peer {
    fn begin(&self, news: impl FnOnce(straumr_time::Remaining) -> News) -> Option<()> {
        let left = self.end.left();
        if left.is_zero() {
            return None;
        }
        self.report.say(news(left));
        Some(())
    }
}

/// What kind of connection the caller can use.
#[derive(Clone)]
pub(crate) struct Means {
    pub driver: Driver,
    pub context: DialContext,
    pub stream_kind: StreamKind,
}

/// What a lookup or a dial has come to wait on, and how much time was `left` then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum News {
    /// Something on this side.
    Here { left: straumr_time::Remaining },
    /// A worker thread is about to ask the resolver. Too late if nothing is left.
    Resolver { left: straumr_time::Remaining },
    /// A resolver is asked, in time.
    Asked { left: straumr_time::Remaining },
    /// An address is tried, in time.
    Peer {
        all_tried: bool,
        left: straumr_time::Remaining,
    },
}

/// Tells the attempt what is waited on, for as long as the [`Term`] lasts. A worker
/// thread can outlive the future that it works for.
#[derive(Clone)]
pub(crate) struct Report {
    /// One for the whole term, whatever has a part in it.
    turn: Arc<TermLock<()>>,
    /// Whether that lasts, and each part within the one before. They change with the turn.
    live: Vec<Arc<AtomicBool>>,
    sink: Sink,
}

#[derive(Clone)]
enum Sink {
    Attempt(crate::connector::WaitSink),
    #[cfg(test)]
    Log(Arc<std::sync::Mutex<Vec<News>>>),
}
impl Report {
    fn say(&self, news: News) {
        // Held while it is heard, so that nothing is after the end of the term.
        let _turn = self.turn.lock();
        if self.live.iter().all(|live| live.load(Relaxed)) {
            match &self.sink {
                Sink::Attempt(wait) => wait.record(news),
                #[cfg(test)]
                Sink::Log(log) => log.lock().unwrap().push(news),
            }
        }
    }
    fn pass_on(&self, wait: DialWait, end: &Cutoff) {
        // The clock is asked first. It is the code of others, and must not run under
        // the lock that the end of the term waits for.
        self.say(match wait {
            DialWait::Local => News::Here { left: end.left() },
            DialWait::Resolver => News::Resolver { left: end.left() },
            DialWait::Peer(coverage) => News::Peer {
                all_tried: coverage == Coverage::All,
                left: end.left(),
            },
        });
    }
    /// For a part of the same work, which can end before the rest.
    fn part(&self) -> Term {
        let mut part = self.clone();
        part.live.push(Arc::new(true.into()));
        Term(part)
    }
}
/// How long a [`Report`] and its clones are listened to.
pub(crate) struct Term(Report);
impl Term {
    pub fn new(wait: crate::connector::WaitSink) -> Self {
        Self::with_sink(Sink::Attempt(wait))
    }
    fn with_sink(sink: Sink) -> Self {
        Self(Report {
            turn: Arc::default(),
            live: vec![Arc::new(true.into())],
            sink,
        })
    }
    pub fn report(&self) -> Report {
        self.0.clone()
    }
    fn observer(&self, end: &Cutoff) -> DialWaitObserver {
        let (report, end) = (self.report(), end.clone());
        DialWaitObserver::new(move |wait| report.pass_on(wait, &end))
    }
}
impl Drop for Term {
    fn drop(&mut self) {
        let _turn = self.0.turn.lock();
        if let Some(own) = self.0.live.last() {
            own.store(false, Relaxed);
        }
    }
}

/// The resolver and the TCP sockets of this host. Another [`Network`] can pass a request
/// on to it.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemNetwork;
impl Network for SystemNetwork {
    fn lookup(&self, ask: Lookup) -> Looking {
        let term = ask.peer.report.part();
        Box::pin(async move {
            // Another Network can hand us the request after waiting locally.
            // Even the first poll of this future can be past the cutoff.
            if ask.cutoff().expired() {
                return Err(ResolutionError::QueueExpired);
            }
            let observer = term.observer(ask.cutoff());
            let lookup = ask.context.resolve(ask.host(), ask.port(), &observer);
            let list = lookup.await?;
            Ok(Found::Endpoints(list))
        })
    }
    fn connect(&self, ask: Dial) -> Dialling {
        let term = ask.peer.report.part();
        Box::pin(async move {
            let Some(Addresses(addresses)) = ask.addresses else {
                // Whoever wanted to go by the name has to.
                return Err(DialError::Invalid(
                    straumr_http::socket::InvalidAddress::Missing,
                ));
            };
            let Means {
                driver, context, ..
            } = ask.means;
            let observer = term.observer(&ask.peer.end);
            let dial = context.start_attempts(addresses, driver, &ask.peer.end, &observer);
            let socket = dial.await?;
            Ok(NetworkStream(Kind::Socket(socket)))
        })
    }
}

trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}

/// An open connection from a [`Network`]. From here on it is the way to the peer: whatever
/// it waits for or fails with counts as the connection's doing and not as this side's, and
/// can let the next route be tried if a proxy has not answered. What its stream says with
/// `ErrorKind::TimedOut` or `Interrupted` is dealt with as for a socket: the first ends the
/// connection, and the second is tried again.
///
/// When the connector gives up a connection on which it has TLS with an `https` proxy, it can
/// poll the stream once to write a `close_notify`, and once to flush if all of that was taken.
/// It waits for neither, does not come back for the rest, and does not close the stream before
/// it drops it. That can be where the connector's future is dropped, on any thread and outside
/// of a task.
pub struct NetworkStream(Kind);
enum Kind {
    Socket(Socket),
    Other(Box<dyn Duplex>),
}
impl NetworkStream {
    pub fn new(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        Self(Kind::Other(Box::new(stream)))
    }
    pub(crate) fn is_socket(&self) -> bool {
        matches!(self.0, Kind::Socket(_))
    }
    pub(crate) fn into_std(self) -> io::Result<TcpStream> {
        match self.0 {
            Kind::Socket(socket) => socket.into_std(),
            Kind::Other(_) => Err(io::ErrorKind::Unsupported.into()),
        }
    }
}
impl fmt::Debug for NetworkStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NetworkStream(..)")
    }
}
macro_rules! each {
    ($this:expr, $cx:expr, $s:ident => $do:expr) => {
        match &mut $this.get_mut().0 {
            Kind::Socket($s) => $do,
            Kind::Other($s) => straumr_time::poll_stream($do, $cx),
        }
    };
}
impl AsyncRead for NetworkStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, cx, s => Pin::new(s).poll_read(cx, buf))
    }
}
impl AsyncWrite for NetworkStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, cx, s => Pin::new(s).poll_write(cx, buf))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, cx, s => Pin::new(s).poll_flush(cx))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, cx, s => Pin::new(s).poll_close(cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Whoever is left behind by the work it was for says nothing about what comes after,
    /// in the same lookup or in the next.
    #[test]
    fn a_report_ends_with_its_part_of_the_work() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&heard);
        let whole = Term::with_sink(Sink::Log(log));
        let part = whole.report().part();
        let left_over = Duration::from_secs(1);
        let resolver = News::Resolver {
            left: straumr_time::Remaining::For(left_over),
        };
        let asked = News::Asked {
            left: straumr_time::Remaining::For(left_over),
        };
        let here = News::Here {
            left: straumr_time::Remaining::For(left_over),
        };
        let (left, ask) = (part.report(), whole.report());
        left.say(here);
        drop(part);
        std::thread::scope(|scope| {
            scope.spawn(move || left.say(resolver));
        });
        ask.say(asked);
        let later = whole.report().part().report();
        later.say(resolver);
        let nested = whole.report().part();
        drop(whole);
        ask.say(here);
        nested.report().say(resolver);
        assert_eq!(*heard.lock().unwrap(), [here, asked]);
    }

    /// A clock can wait for whoever is about to drop the lookup.
    #[test]
    fn no_clock_is_asked_under_the_lock_of_a_term() {
        for wait in [DialWait::Resolver, DialWait::Local] {
            let ending = Arc::new(Mutex::new(None::<Term>));
            let ends = Arc::clone(&ending);
            let clock = straumr_test_support::HandClock::asked(move |_| {
                drop(ends.lock().unwrap().take());
            });
            let end = Cutoff::after(clock.handle(), Duration::from_secs(60));
            let heard = Arc::new(Mutex::new(Vec::new()));
            let term = Term::with_sink(Sink::Log(Arc::clone(&heard)));
            let report = term.report();
            *ending.lock().unwrap() = Some(term);
            report.pass_on(wait, &end);
            assert!(ending.lock().unwrap().is_none());
            assert!(heard.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn a_deferred_lookup_does_not_start_after_its_cutoff() {
        struct Unexpected;
        impl straumr_http::Resolver for Unexpected {
            fn resolve(&self, _: &str, _: u16) -> straumr_http::Resolve {
                panic!("lookup started after the cutoff")
            }
        }
        let clock = straumr_test_support::HandClock::new();
        let delay = Duration::from_secs(1);
        let heard = Arc::new(Mutex::new(Vec::new()));
        let term = Term::with_sink(Sink::Log(Arc::clone(&heard)));
        let ask = Lookup::new(
            DialTarget::Proxy,
            ("proxy.test", 80),
            LookupPurpose::Dial,
            DialContext::new(straumr_http::DialOptions {
                resolver: Some(Arc::new(Unexpected)),
                ..Default::default()
            }),
            Cutoff::after(clock.handle(), delay),
            term.report(),
        );
        let lookup = SystemNetwork.lookup(ask);
        clock.advance(delay);
        assert!(matches!(
            futures_lite::future::block_on(lookup),
            Err(ResolutionError::QueueExpired)
        ));
        assert!(heard.lock().unwrap().is_empty());
    }

    #[test]
    fn requests_cross_threads() {
        fn both<T: Send + Sync>() {}
        both::<Lookup>();
        both::<Dial>();
    }
}
