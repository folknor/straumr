//! What the connector asks of the network, and who answers.
use crate::error::DialTarget;
use crate::locks::TermLock;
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
use straumr_base::time::Cutoff;
use straumr_dial::socket::DialError;
use straumr_dial::{
    DialContext, Driver,
    socket::{DialWait, DialWaitObserver, ResolutionError, Socket},
};

// A bare future does not say whose silence would end the attempt.
macro_rules! operation {
    ($name:ident, $value:ty, $error:ty) => {
        pub struct $name(Pin<Box<dyn Future<Output = Result<$value, $error>> + Send>>);
        impl $name {
            /// Work on this side, including a queue or an immediate result.
            pub fn local(
                work: impl Future<Output = Result<$value, $error>> + Send + 'static,
            ) -> Self {
                Self(Box::pin(work))
            }
        }
        impl Future for $name {
            type Output = Result<$value, $error>;
            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
                self.0.as_mut().poll(cx)
            }
        }
    };
}
operation!(Looking, Found, ResolutionError);
operation!(Dialling, NetworkStream, DialError);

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
///         Looking::local(async { Ok(Found::ByName) })
///     }
///     fn connect(&self, _: Dial) -> Dialling {
///         let stream = self.0.lock().unwrap().take().expect("one connection");
///         Dialling::local(async { Ok(NetworkStream::new(stream)) })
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
/// way has ended, and then drops it. Wrap each network wait with [`Lookup::asking`] or
/// [`Dial::trying`]. They check the cutoff before polling the work. For work that
/// only waits here use [`Looking::local`] or [`Dialling::local`].
///
/// ```compile_fail
/// fn silent() -> straumr_proxy::Dialling {
///     Box::pin(std::future::pending())
/// }
/// ```
///
/// ```compile_fail
/// fn silent() -> straumr_proxy::Looking {
///     Box::pin(std::future::pending())
/// }
/// ```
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
    /// In order of preference. The requested port is used. An
    /// empty list is a name that does not resolve.
    Addresses(Vec<std::net::IpAddr>),
    /// Complete local TCP endpoints in preference order, as supplied by
    /// the HTTP resolver. SOCKS destinations still use the requested port.
    Endpoints(straumr_dial::socket::Addresses),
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

use straumr_dial::socket::Coverage;

/// Validated addresses in preference order. There is always a first address.
#[derive(Clone, Debug)]
pub(crate) struct Addresses(straumr_dial::socket::Addresses);
impl From<straumr_dial::socket::Addresses> for Addresses {
    fn from(addresses: straumr_dial::socket::Addresses) -> Self {
        Self(addresses)
    }
}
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
        Ok(Self(straumr_dial::socket::Addresses::try_from(addresses)?))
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
    /// Wait for the resolver. A late first poll never starts the lookup.
    pub fn asking(
        &self,
        work: impl Future<Output = Result<Found, ResolutionError>> + Send + 'static,
    ) -> Looking {
        let peer = self.peer.clone();
        Looking(Box::pin(async move {
            let mut active = peer
                .begin(DialWait::Resolver)
                .ok_or(ResolutionError::QueueExpired)?;
            let result = work.await;
            // Said too early it is an end like any other: nothing waits for the resolver now.
            if matches!(
                result,
                Err(ResolutionError::QueueExpired | ResolutionError::ResolverExpired)
            ) && peer.end.expired()
            {
                active.expired();
            } else {
                active.finished();
            }
            result
        }))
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
    /// [`RouteError::BlockingStream`](crate::RouteError::BlockingStream).
    pub fn stream_kind(&self) -> StreamKind {
        self.means.stream_kind
    }
    /// Wait for the peer. With partial coverage a different address might still
    /// answer. After a local failure later waits count as local, even on clones.
    pub fn trying(
        &self,
        coverage: Coverage,
        work: impl Future<Output = Result<NetworkStream, DialError>> + Send + 'static,
    ) -> Dialling {
        let peer = self.peer.clone();
        Dialling(Box::pin(async move {
            let mut active = peer
                .begin(DialWait::Peer(coverage))
                .ok_or(DialError::Expired(DialWait::Local))?;
            let result = work.await;
            match result {
                Err(DialError::Expired(_)) if peer.end.expired() => active.expired(),
                // Said too early it is a local failure, as `Network` has it.
                Err(DialError::Local(_) | DialError::Expired(_)) => active.failed(),
                _ => active.finished(),
            }
            result
        }))
    }
}
impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Dial(..)")
    }
}
impl Peer {
    fn begin(&self, wait: DialWait) -> Option<Active<'_>> {
        let left = self.end.left();
        if left.is_zero() {
            return None;
        }
        let mut active = Active {
            peer: self,
            id: None,
            left,
        };
        let mut state = self.report.state.lock();
        if !state.failed && self.report.live() {
            let id = Arc::new(());
            state.waits.push((Arc::clone(&id), wait));
            active.id = Some(id);
            self.report.publish(WaitSample { wait, left });
        }
        Some(active)
    }
}

/// A custom network may race addresses or cancel just one future. Removing
/// the current wait restores any other live wait. Once a local failure is
/// known, no later address can turn silence into evidence against the peer.
#[derive(Default)]
struct TermState {
    waits: Vec<(Arc<()>, DialWait)>,
    failed: bool,
}
struct Active<'a> {
    peer: &'a Peer,
    left: straumr_base::time::Remaining,
    id: Option<Arc<()>>,
}
impl Active<'_> {
    // Cancellation uses the last sample. Never run an application clock in Drop.
    fn finished(&mut self) {
        self.left = self.peer.end.left();
    }
    // Preserve the interrupted wait for the timeout judgement.
    fn expired(&mut self) {
        self.id = None;
    }
    fn failed(&mut self) {
        let report = &self.peer.report;
        let left = self.peer.end.left();
        let mut state = report.state.lock();
        if report.live() {
            state.failed = true;
            state.waits.clear();
            report.publish(WaitSample {
                wait: DialWait::Local,
                left,
            });
        }
        self.id = None;
    }
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        let Some(id) = self.id.take() else {
            return;
        };
        let report = &self.peer.report;
        let left = self.left;
        let mut state = report.state.lock();
        if state.failed || !report.live() {
            return;
        }
        let current = state
            .waits
            .last()
            .is_some_and(|(other, _)| Arc::ptr_eq(other, &id));
        state.waits.retain(|(other, _)| !Arc::ptr_eq(other, &id));
        if current {
            let wait = state
                .waits
                .last()
                .map_or(DialWait::Local, |(_, wait)| *wait);
            report.publish(WaitSample { wait, left });
        }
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
pub(crate) struct WaitSample {
    pub wait: DialWait,
    pub left: straumr_base::time::Remaining,
}

/// Tells the attempt what is waited on, for as long as the [`Term`] lasts. A worker
/// thread can outlive the future that it works for.
#[derive(Clone)]
pub(crate) struct Report {
    /// One for the whole term, whatever has a part in it.
    state: Arc<TermLock<TermState>>,
    /// Whether that lasts, and each part within the one before. They change with the state.
    live: Vec<Arc<AtomicBool>>,
    listener: Arc<dyn Listener>,
}

/// Who is told what a lookup or a dial has come to wait on.
///
/// It is told under the lock of the term, so that nothing is heard after that has ended. So it
/// must not ask a clock, tell an observer or go to the network: any of these can run code that
/// waits for the end of the term.
pub(crate) trait Listener: Send + Sync {
    fn heard(&self, sample: WaitSample);
}
impl Report {
    fn say(&self, sample: WaitSample) {
        // Held while it is heard, so that nothing is after the end of the term.
        let state = self.state.lock();
        if !state.failed && self.live() {
            self.publish(sample);
        }
    }
    fn live(&self) -> bool {
        self.live.iter().all(|live| live.load(Relaxed))
    }
    // Caller holds the term lock.
    fn publish(&self, sample: WaitSample) {
        self.listener.heard(sample);
    }
    fn pass_on(&self, wait: DialWait, end: &Cutoff) {
        // The clock is asked first. It is the code of others, and must not run under
        // the lock that the end of the term waits for.
        self.say(WaitSample {
            wait,
            left: end.left(),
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
    pub fn new(listener: Arc<dyn Listener>) -> Self {
        Self(Report {
            state: Arc::default(),
            live: vec![Arc::new(true.into())],
            listener,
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
        let _state = self.0.state.lock();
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
        Looking::local(async move {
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
        Dialling::local(async move {
            let Some(Addresses(addresses)) = ask.addresses else {
                // Whoever wanted to go by the name has to.
                return Err(DialError::Invalid(
                    straumr_dial::socket::InvalidAddress::Missing,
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
            Kind::Other($s) => straumr_host::stream::poll_stream($do, $cx),
        }
    };
}
impl AsyncRead for NetworkStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let read = each!(self, cx, s => Pin::new(s).poll_read(cx, buf));
        read.map(|read| straumr_base::Transfer::Read.count(buf.len(), read))
    }
}
impl AsyncWrite for NetworkStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let wrote = each!(self, cx, s => Pin::new(s).poll_write(cx, buf));
        wrote.map(|wrote| straumr_base::Transfer::Write.count(buf.len(), wrote))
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

    impl Listener for Mutex<Vec<WaitSample>> {
        fn heard(&self, sample: WaitSample) {
            self.lock().unwrap().push(sample);
        }
    }

    /// Whoever is left behind by the work it was for says nothing about what comes after,
    /// in the same lookup or in the next.
    #[test]
    fn a_report_ends_with_its_part_of_the_work() {
        let heard = Arc::new(Mutex::new(Vec::new()));
        let whole = Term::new(Arc::<Mutex<_>>::clone(&heard));
        let part = whole.report().part();
        let left_over = Duration::from_secs(1);
        let resolver = WaitSample {
            wait: DialWait::Resolver,
            left: straumr_base::time::Remaining::For(left_over),
        };
        let asked = WaitSample {
            wait: DialWait::Resolver,
            left: straumr_base::time::Remaining::For(left_over),
        };
        let here = WaitSample {
            wait: DialWait::Local,
            left: straumr_base::time::Remaining::For(left_over),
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
            let term = Term::new(Arc::<Mutex<_>>::clone(&heard));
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
        impl straumr_dial::Resolver for Unexpected {
            fn resolve(&self, _: &str, _: u16) -> straumr_dial::Resolve {
                panic!("lookup started after the cutoff")
            }
        }
        let clock = straumr_test_support::HandClock::new();
        let delay = Duration::from_secs(1);
        let heard = Arc::new(Mutex::new(Vec::new()));
        let term = Term::new(Arc::<Mutex<_>>::clone(&heard));
        let ask = Lookup::new(
            DialTarget::Proxy,
            ("proxy.test", 80),
            LookupPurpose::Dial,
            DialContext::new(straumr_dial::DialOptions {
                resolver: Some(straumr_base::Shared::new(Arc::new(Unexpected))),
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
    fn cancellation_restores_the_wait_and_local_failure_is_final() {
        use futures_lite::future::{block_on, poll_once};
        let log = Arc::new(Mutex::new(Vec::new()));
        let term = Term::new(Arc::<Mutex<_>>::clone(&log));
        let dial = Dial::new(
            DialTarget::Proxy,
            ("p.test", 80),
            None,
            Means {
                driver: Driver::Blocking,
                context: DialContext::new(Default::default()),
                stream_kind: StreamKind::Duplex,
            },
            Cutoff::after(Arc::new(straumr_host::SystemClock), Duration::from_secs(60)),
            term.report(),
        );
        let mut first = dial.trying(Coverage::Partial, std::future::pending());
        assert!(block_on(poll_once(&mut first)).is_none());
        let second = dial.trying(Coverage::All, std::future::pending());
        assert!(block_on(poll_once(second)).is_none());
        drop(first);
        let failed = dial.trying(Coverage::Partial, async {
            Err(DialError::Local(io::ErrorKind::Other.into()))
        });
        assert!(block_on(failed).is_err());
        assert!(
            block_on(poll_once(
                dial.clone().trying(Coverage::All, std::future::pending())
            ))
            .is_none()
        );
        let heard: Vec<_> = log
            .lock()
            .unwrap()
            .iter()
            .map(|sample| sample.wait)
            .collect();
        let partial = DialWait::Peer(Coverage::Partial);
        assert_eq!(
            heard,
            [
                partial,
                DialWait::Peer(Coverage::All),
                partial,
                DialWait::Local,
                partial,
                DialWait::Local
            ]
        );
    }

    /// Kept as the wait of the peer, it would come back after the next one, and the proxy
    /// would be held to be silent while nobody waits for it.
    #[test]
    fn an_expiry_that_is_said_too_early_leaves_no_wait_behind() {
        use futures_lite::future::block_on;
        let clock = straumr_test_support::HandClock::new();
        let end = Cutoff::after(clock.handle(), Duration::from_secs(60));
        let waits = |log: &Mutex<Vec<WaitSample>>| -> Vec<_> {
            log.lock()
                .unwrap()
                .iter()
                .map(|sample| sample.wait)
                .collect()
        };
        let context = || DialContext::new(Default::default());

        let log = Arc::new(Mutex::new(Vec::new()));
        let term = Term::new(Arc::<Mutex<_>>::clone(&log));
        let lookup = Lookup::new(
            DialTarget::Proxy,
            ("p.test", 80),
            LookupPurpose::Dial,
            context(),
            end.clone(),
            term.report(),
        );
        let early = lookup.asking(async { Err(ResolutionError::ResolverExpired) });
        assert!(block_on(early).is_err());
        block_on(lookup.asking(async { Ok(Found::ByName) })).unwrap();
        assert_eq!(
            waits(&log),
            [
                DialWait::Resolver,
                DialWait::Local,
                DialWait::Resolver,
                DialWait::Local
            ]
        );

        let log = Arc::new(Mutex::new(Vec::new()));
        let term = Term::new(Arc::<Mutex<_>>::clone(&log));
        let means = Means {
            driver: Driver::Blocking,
            context: context(),
            stream_kind: StreamKind::Duplex,
        };
        let peer = ("p.test", 80);
        let dial = Dial::new(DialTarget::Proxy, peer, None, means, end, term.report());
        let expired = || async { Err(DialError::Expired(DialWait::Local)) };
        assert!(block_on(dial.trying(Coverage::Partial, expired())).is_err());
        assert!(block_on(dial.trying(Coverage::All, expired())).is_err());
        let partial = DialWait::Peer(Coverage::Partial);
        assert_eq!(waits(&log), [partial, DialWait::Local, DialWait::Local]);
    }

    #[test]
    fn a_stream_cannot_say_more_than_it_was_given() {
        struct Boast;
        impl AsyncRead for Boast {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len() + 1))
            }
        }
        impl AsyncWrite for Boast {
            fn poll_write(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len() + 1))
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        use futures_lite::{AsyncReadExt, AsyncWriteExt, future::block_on};
        let mut stream = NetworkStream::new(Boast);
        for said in [
            block_on(stream.read(&mut [0; 4])),
            block_on(stream.write(b"abcd")),
        ] {
            let error = said.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            let count = error.get_ref().unwrap();
            let count = count.downcast_ref::<straumr_base::BadCount>().unwrap();
            assert_eq!((count.offered, count.reported), (4, 5));
        }
    }

    #[test]
    fn requests_cross_threads() {
        fn both<T: Send + Sync>() {}
        both::<Lookup>();
        both::<Dial>();
    }
}
