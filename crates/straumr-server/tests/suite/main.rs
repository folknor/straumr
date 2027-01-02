//! Tests that own process state run separately.

use straumr_test_server as support;
use straumr_test_server::bind;
#[cfg(all(
    feature = "web",
    feature = "tokio",
    feature = "json",
    feature = "form",
    feature = "multipart"
))]
use straumr_test_server::dial;
#[cfg(all(feature = "web", feature = "tokio"))]
use straumr_test_server::drivers;

mod callback;
mod callback_cancellation;
mod callback_server;
mod concurrency;
mod disconnect;
mod extract;
mod failures;
mod filter;
#[cfg(feature = "h2")]
mod http2;
mod making_room;
mod refusals;
use straumr_test_server::script;
mod streams;
mod stub;
mod upgraded;
mod web;
mod web_blocking;

// These constructors need the web feature. The shared kit must leave the
// features of straumr-server to the target being tested.
#[cfg(feature = "web")]
fn start(server: straumr_server::web::blocking::Server) -> support::Running {
    let (listener, addr) = support::loopback();
    serving(addr, server.tcp(listener))
}

#[cfg(feature = "web")]
fn serving(
    addr: std::net::SocketAddr,
    server: straumr_server::web::blocking::Server,
) -> support::Running {
    support::Running::on_thread(addr, server.shutdown_handle(), move || {
        server.serve().unwrap().survivors()
    })
}

/// Queue the bytes before the first head budget starts. The blocking reader
/// checks its clock between slices. Let those checks spend the budget even
/// when the peer has no more bytes, but charge nothing for being descheduled.
fn queued_head(
    config: &mut straumr_server::blocking::Config,
    input: &[u8],
) -> (std::net::TcpListener, straumr_test_host::Peer) {
    use std::{io::Write, time::Duration};
    let (listener, addr) = support::loopback();
    let mut peer = support::connect(addr);
    peer.write_all(input).unwrap();
    let tick = Duration::from_millis(1);
    config.transport.clocks.monotonic =
        Some(straumr_test_support::HandClock::ticking(tick).handle());
    config.transport.read_slice = straumr_server::NonZeroDuration::new(tick).unwrap();
    (listener, peer)
}
