#![cfg(target_os = "linux")]
//! What idle connections cost on the blocking application server.
use crate::bind::Loopback as _;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};
use straumr_server::{
    BodyLimit, Response,
    web::{App, blocking::Server},
};
use straumr_test_server::bind;

fn status(key: &str) -> usize {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|s| s.starts_with(key))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}
fn exchange(s: &mut (impl Read + Write)) {
    s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n").unwrap();
    let head = straumr_test_host::read_head(s);
    assert!(head.starts_with("HTTP/1.1 204"), "{head:?}");
}

#[test]
#[ignore = "24,000 descriptors, run with brokkr test -p straumr-server scale_idle_blocking"]
#[expect(clippy::print_stdout, reason = "report blocking server measurements")]
fn scale_idle_blocking() {
    const N: usize = 12000;
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let mut server = Server::new(app).tcp(listener);
    server.admission.max_connections = N + 1;
    server.config.exchange.head_timeouts.idle =
        Some(straumr_base::time::Timeout::After(Duration::from_secs(180)));
    let stop = server.shutdown_handle();
    let running = std::thread::spawn(move || server.serve());
    let (rss, threads) = (status("VmRSS:"), status("Threads:"));
    let start = Instant::now();
    let mut clients = Vec::new();
    // In batches below the listen backlog, past which the SYNs wait a second
    // to be sent again.
    for _ in 0..N / 100 {
        let batch: Vec<_> = (0..100)
            .map(|_| TcpStream::connect_timeout(&addr, straumr_test_wait::patience()).unwrap())
            .collect();
        for mut s in batch {
            exchange(&mut s);
            clients.push(s);
        }
    }
    let opened = start.elapsed();
    let mut idle_threads = 0;
    straumr_test_wait::eventually("the threads to go, for so many idle peers", || {
        idle_threads = status("Threads:");
        idle_threads < threads + N / 10
    });
    println!(
        "{N} idle in {opened:?}: RSS KiB including loopback clients {rss} -> {}, threads {threads} -> {}",
        status("VmRSS:"),
        idle_threads
    );
    let start = Instant::now();
    for s in &mut clients {
        exchange(s);
    }
    println!("a second request on each in {:?}", start.elapsed());
    let mut extra = straumr_test_host::Peer::loopback(addr);
    exchange(&mut extra);
    stop.shutdown();
    assert_eq!(
        straumr_test_wait::joined("running", straumr_test_wait::patience(), running)
            .unwrap()
            .survivors(),
        0
    );
}
