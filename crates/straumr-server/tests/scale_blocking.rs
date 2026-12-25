#![cfg(all(feature = "web", target_os = "linux"))]
//! What idle connections cost on the blocking application server.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant},
};
use straumr_server::{
    BodyLimit, Response,
    web::{App, blocking::Server},
};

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
    let mut head = vec![];
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).unwrap();
        head.push(byte[0]);
        assert!(head.len() < 4096);
    }
    assert!(head.starts_with(b"HTTP/1.1 204"), "{head:?}");
}

#[test]
#[ignore = "24,000 descriptors, run with brokkr test -p straumr-server scale_idle_blocking"]
fn scale_idle_blocking() {
    const N: usize = 12000;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), |_| {
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
    });
    let mut server = Server::new(app).tcp(listener);
    server.admission.max_connections = N + 1;
    server.config.exchange.head_timeouts.idle = Some(Duration::from_secs(180));
    let stop = server.shutdown_handle();
    let running = std::thread::spawn(move || server.serve());
    let (rss, threads) = (status("VmRSS:"), status("Threads:"));
    let start = Instant::now();
    let mut clients = Vec::new();
    // In batches below the listen backlog, past which the SYNs wait a second
    // to be sent again.
    for _ in 0..N / 100 {
        let batch: Vec<_> = (0..100)
            .map(|_| TcpStream::connect(addr).unwrap())
            .collect();
        for mut s in batch {
            exchange(&mut s);
            clients.push(s);
        }
    }
    let opened = start.elapsed();
    std::thread::sleep(Duration::from_millis(500));
    let idle_threads = status("Threads:");
    assert!(
        idle_threads < threads + N / 10,
        "{idle_threads} threads for {N} idle peers"
    );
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
    let mut extra = straumr_test_support::Peer::connect(addr, Duration::from_secs(2));
    exchange(&mut extra);
    stop.shutdown();
    assert_eq!(running.join().unwrap().unwrap(), 0);
}
