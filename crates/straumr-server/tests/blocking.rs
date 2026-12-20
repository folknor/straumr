use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use straumr_server::blocking::{
    BodyError, Config, Decision, ListenerEvent, Server, Stream, serve_connection,
};
use straumr_server::{RequestHead, Response};

type Answer = Decision<fn(Result<Vec<u8>, BodyError>) -> Response>;
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";

fn echo(_: &RequestHead<'_>) -> Answer {
    Decision::ReadBody(|body| match body {
        Ok(bytes) => Response::new(200).body(bytes),
        Err(BodyError::Timeout) => Response::new(408),
        Err(_) => Response::new(400),
    })
}

fn connect(addr: std::net::SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    stream
}

fn head(stream: &mut TcpStream) -> Vec<u8> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
    }
    bytes
}

#[test]
fn test_expect_keep_alive_and_curl() {
    let config = Config {
        keep_alive: true,
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|req| -> Answer {
                if req.method_str() == "GET" {
                    return Decision::Respond(Response::new(200));
                }
                echo(req)
            })
            .unwrap()
    });

    let mut stream = connect(addr);
    stream.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n").unwrap();
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 100 "));
    stream.write_all(b"one").unwrap();
    stream.write_all(GET).unwrap();
    stream.write_all(GET).unwrap();
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    let mut body = [0; 3];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"one");
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    stream.shutdown(Shutdown::Both).unwrap();

    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--noproxy",
            "*",
            "--http1.1",
            "--max-time",
            "3",
            "-H",
            "Expect: 100-continue",
            "--data-binary",
            "curl-body",
            &format!("http://{addr}/"),
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(&output.stdout, b"curl-body");
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn test_slow_head_and_body_use_total_deadlines() {
    let config = Config {
        head_timeout: Duration::from_millis(180),
        body_timeout: Duration::from_millis(180),
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || server.serve(echo).unwrap());

    for (prefix, drip) in [
        (&b"GET /"[..], b'a'),
        (
            &b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\n"[..],
            b'b',
        ),
    ] {
        let mut stream = connect(addr);
        stream.write_all(prefix).unwrap();
        let mut sender = stream.try_clone().unwrap();
        let drip_thread = thread::spawn(move || {
            for _ in 0..25 {
                if sender.write_all(&[drip]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
        });
        let start = Instant::now();
        assert!(head(&mut stream).starts_with(b"HTTP/1.1 408 "));
        assert!(start.elapsed() < Duration::from_millis(600));
        stream.shutdown(Shutdown::Both).unwrap();
        drip_thread.join().unwrap();
    }
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn test_early_refusal_reaches_a_client_uploading_a_large_body() {
    let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|_| -> Answer { Decision::Respond(Response::text(403, "denied")) })
            .unwrap()
    });
    let mut stream = connect(addr);
    stream
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 524288\r\n\r\n")
        .unwrap();
    let mut writer = stream.try_clone().unwrap();
    let sender = thread::spawn(move || {
        for _ in 0..128 {
            writer.write_all(&[b'a'; 4096]).unwrap();
        }
        writer.shutdown(Shutdown::Write).unwrap();
    });
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
    assert!(response.ends_with(b"\r\n\r\ndenied"));
    sender.join().unwrap();

    let mut expect = connect(addr);
    expect.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 524288\r\nExpect: 100-continue\r\n\r\n").unwrap();
    response.clear();
    expect.read_to_end(&mut response).unwrap();
    assert!(response.starts_with(b"HTTP/1.1 403 "));
    assert!(response.ends_with(b"\r\n\r\ndenied"));
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn test_connection_cap_and_shutdown_drain_deadline_under_load() {
    let config = Config {
        max_connections: 1,
        drain_timeout: Duration::from_millis(120),
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (entered, waiting) = mpsc::channel();
    let (rejected, rejection) = mpsc::channel();
    let join = thread::spawn(move || {
        server
            .serve_with_events(
                move |req| {
                    entered.send(()).unwrap();
                    echo(req)
                },
                |event| {
                    if matches!(event, ListenerEvent::Rejected(_)) {
                        rejected.send(()).unwrap();
                    }
                },
            )
            .unwrap();
    });
    let mut active = connect(addr);
    active
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n")
        .unwrap();
    waiting.recv_timeout(Duration::from_secs(2)).unwrap();
    for _ in 0..8 {
        let mut excess = connect(addr);
        rejection.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(excess.read(&mut [0]).unwrap(), 0);
    }
    let start = Instant::now();
    stop.shutdown();
    join.join().unwrap();
    assert!(start.elapsed() >= config.drain_timeout);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert_eq!(active.read(&mut [0]).unwrap(), 0);
}

struct SlowWriter<'a> {
    request: &'a [u8],
    written: usize,
}

impl Read for SlowWriter<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.request.read(buf)
    }
}

impl Write for SlowWriter<'_> {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        thread::sleep(Duration::from_millis(5));
        self.written += 1;
        Ok(1)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Stream for SlowWriter<'_> {
    fn read_timeout(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn write_timeout(&mut self, _: Duration) -> io::Result<()> {
        Ok(())
    }
    fn finish_writing(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn test_slow_response_progress_does_not_refresh_write_deadline() {
    let stream = SlowWriter {
        request: GET,
        written: 0,
    };
    let config = Config {
        write_timeout: Duration::from_millis(60),
        ..Config::default()
    };
    let start = Instant::now();
    let error = serve_connection(stream, config, |_| -> Answer {
        Decision::Respond(Response::text(200, &"x".repeat(4096)))
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn test_shutdown_drains_an_admitted_request() {
    let server = Server::bind("127.0.0.1:0", Config::default()).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (entered, waiting) = mpsc::channel();
    let join = thread::spawn(move || {
        server
            .serve(move |req| {
                entered.send(()).unwrap();
                echo(req)
            })
            .unwrap();
    });
    let mut stream = connect(addr);
    stream
        .write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3\r\n\r\n")
        .unwrap();
    waiting.recv_timeout(Duration::from_secs(2)).unwrap();
    stop.shutdown();
    stream.write_all(b"one").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    assert!(head(&mut stream).starts_with(b"HTTP/1.1 200 "));
    let mut body = Vec::new();
    stream.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"one");
    join.join().unwrap();
}

#[test]
fn test_unaccepted_expectation_and_oversize_never_send_continue() {
    let config = Config {
        limits: straumr_server::Limits::new().with_max_body(8),
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let join = thread::spawn(move || {
        server
            .serve(|_| -> Answer { panic!("rejected request reached the handler") })
            .unwrap()
    });
    for (length, expect, status) in [(1, "unknown", 417), (9, "100-continue", 413)] {
        let mut stream = connect(addr);
        write!(stream, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\nExpect: {expect}\r\n\r\n").unwrap();
        assert!(head(&mut stream).starts_with(format!("HTTP/1.1 {status} ").as_bytes()));
    }
    stop.shutdown();
    join.join().unwrap();
}

#[test]
fn test_tcp_backpressure_ends_the_response_write() {
    let config = Config {
        write_timeout: Duration::from_millis(150),
        ..Config::default()
    };
    let server = Server::bind("127.0.0.1:0", config).unwrap();
    let addr = server.local_addr().unwrap();
    let stop = server.shutdown_handle();
    let (done, finished) = mpsc::channel();
    let join = thread::spawn(move || {
        server
            .serve_with_events(
                |_| -> Answer {
                    Decision::Respond(Response::new(200).body(vec![0; 16 * 1024 * 1024]))
                },
                |event| {
                    if let ListenerEvent::ConnectionError(error) = event {
                        done.send(error.kind()).unwrap();
                    }
                },
            )
            .unwrap();
    });
    let mut stream = connect(addr);
    stream.write_all(GET).unwrap();
    // Read a little at a time while the response fills the transport buffers.
    for _ in 0..5 {
        stream.read_exact(&mut [0]).unwrap();
        thread::sleep(Duration::from_millis(30));
    }
    assert!(matches!(
        finished.recv_timeout(Duration::from_secs(2)).unwrap(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ));
    stop.shutdown();
    join.join().unwrap();
}
