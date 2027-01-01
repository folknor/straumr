//! What the tests of the servers share: one that runs, how it is stopped and what it tells of
//! that, and the clients that trust it.
use std::{
    io::{ErrorKind, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::mpsc::Receiver,
    thread::{self, JoinHandle},
    time::Duration,
};
use straumr_server::{ListenerEvent, ServerStats, blocking::ShutdownHandle};
use straumr_test_host::Peer;
use straumr_test_support::{eventually, patience};

/// For a setting that is not to end anything in a test, however patient that is.
pub const BEYOND: Duration = Duration::from_secs(3600);

/// What a server does at once takes less, on a busy machine too. It is no
/// [`patience`]: whatever else could bring the same about takes longer than this.
pub const PROMPT: Duration = Duration::from_secs(5);

/// How somebody tells a server to stop, from any thread and any number of times.
pub trait Stop {
    fn stop(&self);
}
impl Stop for ShutdownHandle {
    fn stop(&self) {
        self.shutdown();
    }
}
pub type AnyStop = Box<dyn Fn() + Send + Sync>;
impl Stop for AnyStop {
    fn stop(&self) {
        self();
    }
}
#[cfg(feature = "tokio")]
impl Stop for tokio::sync::watch::Sender<bool> {
    fn stop(&self) {
        self.send_replace(true);
    }
}

/// A server on a thread of its own.
pub struct Running<S = ShutdownHandle> {
    pub addr: SocketAddr,
    pub stop: S,
    /// Ends with how many connections the server has left behind.
    pub join: JoinHandle<usize>,
}

impl<S: Stop> Running<S> {
    pub fn on_thread(
        addr: SocketAddr,
        stop: S,
        serve: impl FnOnce() -> usize + Send + 'static,
    ) -> Self {
        let join = thread::spawn(serve);
        Self { addr, stop, join }
    }

    pub fn stop(&self) {
        self.stop.stop();
    }

    /// Stops it, and nothing is left of it.
    #[track_caller]
    pub fn finish(self) {
        self.stop();
        assert_eq!(self.ended(), 0);
    }

    /// Waits until it has ended, and says how many connections it has left behind. A panic of
    /// the server is one of the test.
    #[track_caller]
    pub fn ended(self) -> usize {
        straumr_test_support::joined("server", patience(), self.join)
    }

    pub fn connect(&self) -> Peer {
        connect(self.addr)
    }

    /// A client that has sent this.
    pub fn send(&self, request: impl AsRef<[u8]>) -> Peer {
        let mut peer = self.connect();
        peer.write_all(request.as_ref()).unwrap();
        peer
    }

    /// Everything the server sends for one request before it closes.
    #[cfg(feature = "web")]
    pub fn ask(&self, request: impl AsRef<[u8]>) -> String {
        let mut peer = self.send(request);
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        out
    }
}

impl<S: Stop + Send + Sync + 'static> Running<S> {
    /// The same for every kind of server.
    #[cfg(all(feature = "web", feature = "tokio"))]
    pub fn any(self) -> Running<AnyStop> {
        let Self { addr, stop, join } = self;
        let stop = Box::new(move || stop.stop());
        Running { addr, stop, join }
    }
}

#[cfg(feature = "web")]
impl Running {
    /// With a listener of its own, behind those that it has.
    pub fn start(server: straumr_server::web::blocking::Server) -> Self {
        let (listener, addr) = loopback();
        Self::serving(addr, server.tcp(listener))
    }

    /// It has all its listeners. The clients here use the one at `addr`.
    pub fn serving(addr: SocketAddr, server: straumr_server::web::blocking::Server) -> Self {
        let stop = server.shutdown_handle();
        Self::on_thread(addr, stop, move || server.serve().unwrap().survivors())
    }
}

/// Ends once a server on Tokio is to stop.
#[cfg(feature = "tokio")]
pub type Stopped = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

#[cfg(feature = "tokio")]
impl Running<tokio::sync::watch::Sender<bool>> {
    /// On a runtime of its own, with one thread. The listeners are made in there, by
    /// [`on_tokio`].
    pub fn on_runtime<T, F: Future<Output = std::io::Result<T>>>(
        addr: SocketAddr,
        serve: impl FnOnce(Stopped) -> F + Send + 'static,
    ) -> Self {
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let stopped = Box::pin(async move {
            stopped.wait_for(|stop| *stop).await.unwrap();
        });
        Self::on_thread(addr, stop, move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async { serve(stopped).await }).unwrap();
            0
        })
    }
}

/// Bound the connect itself as well as later reads and writes.
pub fn connect(addr: SocketAddr) -> Peer {
    Peer::new(
        TcpStream::connect_timeout(&addr, patience()).unwrap(),
        patience(),
    )
}

/// A client and the stream for a driver that takes one connection.
#[cfg(feature = "web")]
pub fn connection() -> (Peer, TcpStream) {
    let (listener, addr) = loopback();
    let peer = connect(addr);
    let deadline = std::time::Instant::now() + patience();
    let stream = straumr_test_host::accept_until(&listener, deadline).unwrap();
    (peer, stream)
}

pub fn loopback() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

#[cfg(feature = "tokio")]
pub fn on_tokio(listener: TcpListener) -> tokio::net::TcpListener {
    listener.set_nonblocking(true).unwrap();
    tokio::net::TcpListener::from_std(listener).unwrap()
}

/// Returns once the server has so many connections, and so many of them are idle. That there is
/// none says that all are gone only if they were there before.
#[track_caller]
pub fn until_open(stats: &ServerStats, open: u32, idle: u32) {
    eventually(&format!("{open} connections, {idle} idle"), || {
        let now = stats.connections();
        (now.open, now.idle) == (open, idle)
    });
}

/// A connection, with TLS or without.
#[cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
pub trait Stream: Read + Write + Send {}
#[cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
impl<S: Read + Write + Send> Stream for S {}

/// What still comes until the connection is over, however that ends. A read that only takes too
/// long says that it is not.
#[track_caller]
pub fn until_over(stream: &mut (impl Read + ?Sized)) -> Vec<u8> {
    let mut out = Vec::new();
    if let Err(error) = stream.read_to_end(&mut out) {
        is_over(&error);
    }
    out
}

/// Whether a failed read says that the connection has ended, and not that it goes on.
#[track_caller]
pub fn is_over(error: &std::io::Error) {
    let late = [ErrorKind::WouldBlock, ErrorKind::TimedOut];
    assert!(!late.contains(&error.kind()), "it is still open");
}

/// A client of `localhost` that trusts this certificate alone.
#[cfg(feature = "tls")]
pub fn trusting(
    policy: straumr_tls::tls::ClientPolicy,
    identity: &straumr_server::tls::Identity,
) -> straumr_tls::tls::ClientTargetBuilder {
    use straumr_pki::RootCertStore;
    use straumr_tls::tls::{ClientConfig, Trust};
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    ClientConfig::builder(policy, Trust::roots(roots).unwrap()).server_name("localhost")
}

/// Runs all of them at once, and says which it was that failed, and how.
#[track_caller]
#[cfg(all(feature = "web", feature = "tls", feature = "tokio"))]
pub fn everywhere<T: Copy + std::fmt::Debug + Send>(
    all: impl IntoIterator<Item = T>,
    test: impl Fn(T) + Sync,
) {
    let failed: Vec<_> = thread::scope(|scope| {
        let test = &test;
        let runs: Vec<_> = all
            .into_iter()
            .map(|at| (at, scope.spawn(move || test(at))))
            .collect();
        let failed = runs.into_iter().filter_map(|(at, run)| {
            let panic = run.join().err()?;
            let text = panic.downcast_ref::<String>().cloned();
            let text = text.or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()));
            Some((at, text))
        });
        failed.collect()
    });
    assert!(failed.is_empty(), "{failed:?}");
}

/// What a server tells of its own end, apart from everything else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Stopping,
    Forced,
    Drained,
}

/// The next event that is not that the server listens.
#[track_caller]
pub fn next(events: &Receiver<ListenerEvent>) -> ListenerEvent {
    loop {
        match events
            .recv_timeout(patience())
            .expect("nothing was reported")
        {
            ListenerEvent::Listening { .. } => {}
            other => return other,
        }
    }
}

/// The events without that of its start, which comes before all others, and without those of the
/// end of the server, and these in their order. Anything else that a server says of itself, such
/// as a wait that has failed, stays with the others.
#[track_caller]
pub fn split(events: impl IntoIterator<Item = ListenerEvent>) -> (Vec<ListenerEvent>, Vec<End>) {
    let (mut rest, mut end) = (Vec::new(), Vec::new());
    for event in events {
        match event {
            ListenerEvent::Listening { .. } => {
                assert!(rest.is_empty() && end.is_empty(), "{end:?} {rest:?}");
            }
            ListenerEvent::Stopping {
                kind: straumr_server::StopKind::Graceful,
            } => end.push(End::Stopping),
            ListenerEvent::Stopping {
                kind: straumr_server::StopKind::Forced,
            } => end.push(End::Forced),
            ListenerEvent::Drained { .. } => end.push(End::Drained),
            other => rest.push(other),
        }
    }
    (rest, end)
}

/// The same for a server that has run to its end, which has to say so.
#[track_caller]
pub fn without_the_end(events: impl IntoIterator<Item = ListenerEvent>) -> Vec<ListenerEvent> {
    let (rest, end) = split(events);
    let orders: [&[End]; 3] = [
        &[End::Stopping, End::Drained],
        &[End::Stopping, End::Forced, End::Drained],
        &[End::Forced, End::Drained],
    ];
    assert!(orders.contains(&&end[..]), "{end:?} {rest:?}");
    rest
}
