#![cfg(target_os = "linux")]

use crate::bind::Loopback as _;
use crate::dial::Dial as _;
use std::time::Duration;
use straumr_server::{
    BodyLimit, Response,
    web::{App, Reply, runtime::Server},
};
use straumr_test_server::bind;
use straumr_test_server::dial;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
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

fn rss() -> usize {
    status("VmRSS:")
}

async fn head(peer: &mut TcpStream) -> String {
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(peer.read_u8().await.unwrap());
        assert!(head.len() < 4096);
    }
    String::from_utf8(head).unwrap()
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "20,000 descriptors, run with brokkr test -p straumr-server scale_idle_tokio"]
#[expect(clippy::print_stdout, reason = "report idle server measurements")]
async fn scale_idle_tokio() {
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let mut server = Server::new(app);
    server.admission.max_connections = 10000;
    server.config.exchange.head_timeouts.idle =
        Some(straumr_base::time::Timeout::After(Duration::from_secs(180)));
    let (tx, rx) = oneshot::channel();
    let running = tokio::spawn(server.tcp(listener, async { rx.await.unwrap() }));
    let mut clients = Vec::new();
    let start = rss();
    let threads = status("Threads:");
    for _ in 0..10000 {
        let mut s = TcpStream::dial(addr).await.unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        assert!(head(&mut s).await.starts_with("HTTP/1.1 204"));
        clients.push(s);
    }
    straumr_test_wait::eventually_async("the threads to go, for so many idle peers", async || {
        status("Threads:") < threads + clients.len() / 10
    })
    .await;
    println!(
        "10000 idle, RSS KiB including loopback clients {start} -> {}",
        rss()
    );
    for s in &mut clients {
        s.write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
            .await
            .unwrap();
        assert!(head(s).await.starts_with("HTTP/1.1 204"));
    }
    let mut extra = TcpStream::dial(addr).await.unwrap();
    extra
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .await
        .unwrap();
    assert!(
        straumr_test_wait::woken_within(straumr_test_wait::patience(), head(&mut extra))
            .await
            .unwrap()
            .starts_with("HTTP/1.1 204")
    );
    tx.send(()).unwrap();
    running.await.unwrap().unwrap();
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "2 GiB loopback, run with brokkr test -p straumr-server scale_stream"]
#[expect(clippy::print_stdout, reason = "report streaming server measurements")]
async fn scale_stream() {
    const N: u64 = 1 << 30;
    let listener = TcpListener::loopback();
    let addr = listener.local_addr().unwrap();
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(N),
        straumr_server::web::Handler::future(|mut req| async move {
            use futures_lite::AsyncReadExt;
            let mut buf = vec![0; 32768];
            let mut total = 0;
            loop {
                let n = req.reader().read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                assert!(buf[..n].iter().all(|b| *b == 42));
                total += n as u64;
            }
            assert_eq!(total, N);
            Reply::reader(
                straumr_server::FinalStatus::OK,
                Some(N),
                std::io::Read::take(std::io::repeat(17), N),
            )
        }),
    );
    let (tx, rx) = oneshot::channel();
    let running = tokio::spawn(Server::new(app).tcp(listener, async { rx.await.unwrap() }));
    let mut s = TcpStream::dial(addr).await.unwrap();
    s.write_all(format!("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: {N}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut samples = vec![];
    let mut data = vec![42; 65536];
    for i in 0..N / 65536 {
        s.write_all(&data).await.unwrap();
        if i % 32 == 31 {
            // real-time: the pace of the transfer, whose memory is what is measured.
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
        if i % 1024 == 1023 {
            samples.push(rss());
            // real-time: as above.
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }
    assert!(head(&mut s).await.starts_with("HTTP/1.1 200"));
    for i in 0..N / 65536 {
        s.read_exact(&mut data).await.unwrap();
        assert!(data.iter().all(|b| *b == 17));
        if i % 32 == 31 {
            // real-time: the pace of the transfer, whose memory is what is measured.
            tokio::time::sleep(Duration::from_millis(4)).await;
        }
        if i % 1024 == 1023 {
            samples.push(rss());
            // real-time: as above.
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
    println!(
        "RSS KiB every 64 MiB, upload {:?}, download {:?}",
        &samples[..16],
        &samples[16..]
    );
    assert!(samples.iter().max().unwrap() - samples.iter().min().unwrap() < 16384);
    tx.send(()).unwrap();
    running.await.unwrap().unwrap();
}
