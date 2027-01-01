use std::{
    io::{self, Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};
use straumr_dial::*;
use straumr_http::*;
use straumr_http::{ErrorKind, LocalKind};
#[cfg(feature = "h2")]
use straumr_http_core::h2;
use straumr_test_host::{Peer, read_head};
use straumr_test_support::HandClock;
use straumr_test_wait::patience;

#[path = "driver/bodies.rs"]
mod bodies;
#[path = "driver/deadlines.rs"]
mod deadlines;
#[path = "driver/downloads.rs"]
mod downloads;
#[cfg(feature = "h2")]
#[path = "driver/http2.rs"]
mod http2;
#[path = "driver/pool.rs"]
mod pool;
#[path = "driver/redirects.rs"]
mod redirects;
#[cfg(feature = "tokio")]
#[path = "driver/runtimes.rs"]
mod runtimes;
#[path = "driver/settings.rs"]
mod settings;
#[cfg(unix)]
#[path = "driver/unix.rs"]
mod unix;

#[cfg(feature = "h2")]
#[path = "driver/evidence.rs"]
mod evidence;
#[path = "driver/forwarding.rs"]
mod forwarding;
#[path = "driver/requests.rs"]
mod requests;
#[path = "driver/sockets.rs"]
mod sockets;
// Process observers live in separate child processes even in this binary.
// A gathering scope delivers too late to wake a peer waiting for retirement.
// The Tokio dial tests run separately because they also run without blocking.
#[path = "driver/diagnostics.rs"]
mod diagnostics;
#[cfg(feature = "h2")]
#[path = "driver/established.rs"]
mod established;
#[cfg(feature = "h2")]
#[path = "driver/retired.rs"]
mod retired;
const PROTOCOLS: &[HttpProtocol] = &[
    HttpProtocol::Http1,
    #[cfg(feature = "h2")]
    HttpProtocol::Http2,
];
const T: Duration = Duration::from_millis(70);
/// Later than every deadline here that is on a clock moved by hand.
#[cfg(feature = "h2")]
const PAST_ALL: Duration = Duration::from_secs(3600);
fn setup() -> Config {
    Config {
        total_timeout: straumr_base::time::Timeout::After(patience()),
        ..Config::default()
    }
}
fn accept(listener: &TcpListener) -> Peer {
    Peer::accept(listener, patience())
}
fn head(s: &mut Peer) -> String {
    read_head(s).to_ascii_lowercase()
}
/// Say no more, and read until the client hangs up. Closing with the client's
/// frames unread or still on their way makes the system reset the connection,
/// and a reset on Windows discards what the client had not read yet: the answer
/// under test.
fn until_closed(s: &mut Peer) {
    drop(s.shutdown(std::net::Shutdown::Write));
    drop(io::copy(s, &mut io::sink()));
}
/// Why the dial failed, which is the direct cause.
fn dialled(error: &Error) -> &socket::DialError {
    std::error::Error::source(error)
        .and_then(|e| e.downcast_ref())
        .unwrap()
}
fn server(f: impl FnOnce(Peer) + Send + 'static) -> (String, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    (url, thread::spawn(move || f(accept(&l))))
}
#[expect(
    clippy::unwrap_in_result,
    reason = "A malformed fixture request or a panicked peer must fail the test independently of the HTTP result"
)]
fn exchange(cfg: Config, serve: impl FnOnce(&mut Peer) + Send + 'static) -> Result<Vec<u8>> {
    let (url, t) = server(move |mut s| {
        head(&mut s);
        serve(&mut s);
    });
    let result = BlockingClient::try_new(cfg)
        .unwrap()
        .send(Request::get(&url).build().unwrap())
        .and_then(BlockingResponse::bytes);
    straumr_test_wait::joined("the peer", patience(), t);
    result
}

/// What makes a client speak this to the `http` servers here.
fn spoken(protocol: HttpProtocol) -> ProtocolPolicy {
    match protocol {
        HttpProtocol::Http1 => ProtocolPolicy::Http1,
        #[cfg(feature = "h2")]
        HttpProtocol::Http2 => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        _ => unreachable!("{protocol:?}"),
    }
}
struct Never(AtomicUsize);
impl Connector for Never {
    fn connect(&self, _: Target) -> Connect<'_> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}
/// How many sleeps there are for this very time.
fn waiting_for(clock: &HandClock, end: straumr_base::time::Reading) -> usize {
    clock.pending().iter().filter(|at| **at == end).count()
}
/// Release blocked peers before failing so scoped joins can finish.
#[track_caller]
fn until(what: &str, done: impl Fn() -> bool, release: impl FnOnce()) {
    let begun = std::time::Instant::now();
    while !done() {
        if begun.elapsed() >= patience() {
            release();
            panic!("waiting for {what}");
        }
        thread::yield_now();
    }
}
/// Reads until the client has had enough. A peer that hung up after a while
/// could be found gone before the timeout under test is judged.
fn hold(s: &mut Peer) {
    drop(io::copy(s, &mut io::sink()));
}
#[cfg(feature = "h2")]
mod peer;
#[cfg(feature = "h2")]
use peer::frame;
#[cfg(feature = "h2")]
fn read_frame(s: &mut Peer) -> (u8, Vec<u8>) {
    let (kind, _, body) = peer::read(s);
    (kind, body)
}
#[cfg(feature = "h2")]
fn h2_peer(f: impl FnOnce(&mut Peer) + Send + 'static) -> (String, thread::JoinHandle<()>) {
    server(move |mut s| {
        peer::preface(&mut s);
        assert_eq!(peer::request(&mut s), 1);
        s.write_all(&frame(4, 0, 0, &[])).unwrap();
        f(&mut s);
    })
}
#[expect(
    clippy::unwrap_in_result,
    reason = "A malformed fixture request or a panicked peer must fail the test independently of HTTP/2 handling"
)]
#[cfg(feature = "h2")]
fn h2_result(data: Vec<u8>) -> Result<Vec<u8>> {
    let (url, t) = h2_peer(move |s| {
        drop(s.write_all(&data));
        until_closed(s);
    });
    let result = BlockingClient::try_new(Config {
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        ..setup()
    })
    .unwrap()
    .send(Request::get(&url).build().unwrap())
    .and_then(BlockingResponse::bytes);
    straumr_test_wait::joined("the peer", patience(), t);
    if let Err(e) = &result {
        assert_eq!(e.dispatch(), Some(Dispatch::Sent));
        assert!(!e.redirected());
        assert_eq!(e.origin(), Some(&Url::parse(&url).unwrap().origin()));
        assert_eq!(e.stream(), h2::frame::StreamId::new(1));
    }
    result
}
