//! An application on the blocking server: plain threads, no runtime.
#![cfg(feature = "web")]
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::mpsc::{self, Receiver},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use straumr_server::{
    BodyError, BodyLimit, EventSink, ListenerEvent, Phase, Response,
    blocking::ShutdownHandle,
    web::{
        App, Concurrency, Peer, Reply, Request, Upgraded,
        blocking::{Event, Next, Notify, Server, Stream},
        sse,
    },
};
use straumr_test_support::Peer as Client;
use straumr_ws::{
    AcceptPolicy, CloseCode, Connection, Endpoint, Message, Transport, blocking::WebSocket,
};

mod lifecycle;

const TIME: Duration = Duration::from_secs(5);
const SHORT: Duration = Duration::from_millis(200);

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").into_bytes()
}

struct Running {
    addr: SocketAddr,
    stop: ShutdownHandle,
    join: JoinHandle<io::Result<usize>>,
}
impl Running {
    fn start(server: Server) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = server.tcp(listener);
        let stop = server.shutdown_handle();
        let join = thread::spawn(move || server.serve());
        Self { addr, stop, join }
    }
    fn connect(&self) -> Client {
        Client::connect(self.addr, TIME)
    }
    /// Everything the server sends for one request before it closes.
    fn ask(&self, request: &[u8]) -> String {
        let mut peer = self.connect();
        peer.write_all(request).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        out
    }
    fn ended(self) -> usize {
        let start = Instant::now();
        while !self.join.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(2), "slow shutdown");
            thread::sleep(Duration::from_millis(5));
        }
        self.join.join().unwrap().unwrap()
    }
    fn finish(self) {
        self.stop.shutdown();
        assert_eq!(self.ended(), 0);
    }
}

/// One response head, and whatever body came with it.
fn head(peer: &mut impl Read) -> String {
    let mut out = Vec::new();
    while !out.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        peer.read_exact(&mut byte).unwrap();
        out.push(byte[0]);
    }
    String::from_utf8(out).unwrap()
}

#[test]
fn plain_handlers_layers_and_errors() {
    fn echo(req: Request) -> io::Result<Response> {
        let data = req.body.blocking().collect(BodyLimit(1 << 20))?;
        Ok(Response::new(straumr_server::FinalStatus::OK).body(data))
    }
    let mut app = App::default();
    let (tx, errors) = mpsc::channel();
    app.sync_layer(move |req, next| {
        let main = thread::current().id();
        let reply = next.run(req);
        assert_eq!(thread::current().id(), main);
        if let Some(error) = reply.error() {
            tx.send(error.kind()).unwrap();
        }
        reply.header("seen", "yes")
    });
    app.blocking_route(
        straumr_server::Method::POST,
        "/echo",
        BodyLimit(100_000),
        echo,
    );
    app.blocking_route(
        straumr_server::Method::GET,
        "/fail",
        BodyLimit(0),
        |_| -> io::Result<Reply> { Err(ErrorKind::NotFound.into()) },
    );
    app.sync_route(
        straumr_server::Method::GET,
        "/none",
        BodyLimit(0),
        &Concurrency::new(0),
        |_| -> Response { unreachable!() },
    );
    app.route(
        straumr_server::Method::GET,
        "/async",
        BodyLimit(0),
        |_| async {
            futures_lite::future::yield_now().await;
            Response::text(straumr_server::FinalStatus::OK, "async")
        },
    );
    let server = Running::start(Server::new(app));

    // An upload larger than any buffer, after a Continue, on one connection.
    let mut peer = server.connect();
    let data: Vec<u8> = (0..90_000u32).map(|n| n.to_le_bytes()[0]).collect();
    for _ in 0..2 {
        peer.write_all(b"POST /echo HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 90000\r\n\r\n")
            .unwrap();
        assert!(head(&mut peer).starts_with("HTTP/1.1 100"));
        peer.write_all(&data).unwrap();
        let reply = head(&mut peer);
        assert!(reply.starts_with("HTTP/1.1 200") && reply.contains("seen: yes"));
        let mut back = vec![0; data.len()];
        peer.read_exact(&mut back).unwrap();
        assert!(back == data);
    }
    peer.write_all(&get("/async")).unwrap();
    assert!(head(&mut peer).starts_with("HTTP/1.1 200"));
    drop(peer);

    let chunked = "POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    let ok = server.ask(format!("{chunked}2\r\nab\r\n1\r\nc\r\n0\r\n\r\n").as_bytes());
    assert!(ok.ends_with("\r\n\r\nabc"), "{ok}");
    // The failed read decides the status, whatever `?` made of it.
    let large = format!(
        "{chunked}{:x}\r\n{}\r\n0\r\n\r\n",
        100_001,
        "x".repeat(100_001)
    );
    assert!(server.ask(large.as_bytes()).starts_with("HTTP/1.1 413"));
    let bad = server.ask(format!("{chunked}nothex\r\n").as_bytes());
    assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
    assert!(server.ask(&get("/fail")).starts_with("HTTP/1.1 500"));
    let kinds: Vec<_> = errors.try_iter().collect();
    let invalid = ErrorKind::InvalidData;
    assert_eq!(kinds, [invalid, invalid, ErrorKind::NotFound]);
    assert!(server.ask(&get("/none")).starts_with("HTTP/1.1 503"));
    server.finish();
}

#[test]
fn several_listeners_share_one_server() {
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), |req| {
        let peer = match req.info.peer {
            Peer::Tcp(addr) => addr.ip().to_string(),
            Peer::Unix => "unix".into(),
            Peer::InProcess => unreachable!(),
        };
        Response::text(
            straumr_server::FinalStatus::OK,
            &format!("{peer} {} {}", req.info.id, req.info.listener),
        )
    });
    let second = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = second.local_addr().unwrap();
    let server = Server::new(app).tcp(second);
    #[cfg(unix)]
    let scratch = straumr_test_support::Scratch::new("threads");
    #[cfg(unix)]
    let path = scratch.path().join("s.sock");
    #[cfg(unix)]
    let server = server.bind_unix(&path).unwrap();
    // Listeners count from the first number in the order they were added, and
    // `Running::start` adds the last one.
    let last = if cfg!(unix) { 12 } else { 11 };
    let mut server = server;
    server.listener = 10;
    let mut server = Running::start(server);
    let mut ids = Vec::new();
    // The number of the connection is between the two others.
    let mut answered = |out: &str, peer: &str, listener: usize| {
        let body = out.rsplit("\r\n").next().unwrap();
        let parts: Vec<_> = body.split(' ').collect();
        assert_eq!(
            (parts[0], parts[2]),
            (peer, &*listener.to_string()),
            "{out}"
        );
        ids.push(parts[1].parse::<u64>().unwrap());
    };
    answered(&server.ask(&get("/")), "127.0.0.1", last);
    let first = std::mem::replace(&mut server.addr, other);
    answered(&server.ask(&get("/")), "127.0.0.1", 10);
    #[cfg(unix)]
    {
        let mut peer = std::os::unix::net::UnixStream::connect(&path).unwrap();
        peer.write_all(&get("/")).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        answered(&out, "unix", 11);
    }
    assert!(ids[0] != 0 && ids.is_sorted_by(|a, b| a < b), "{ids:?}");
    server.finish();
    assert!(TcpStream::connect(first).is_err());
    #[cfg(unix)]
    assert!(!std::path::Path::new(&path).exists());
    assert!(Server::new(App::default()).serve().is_err());
}

/// Whoever starts next can have it, and nobody finds a path that no listener is
/// behind, for however long the requests in progress take.
#[cfg(unix)]
#[test]
fn a_socket_path_goes_with_its_listener_and_not_after_the_drain() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    let (finish, finished) = mpsc::channel::<()>();
    let finished = std::sync::Mutex::new(finished);
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        entered.send(()).unwrap();
        finished.lock().unwrap().recv_timeout(TIME).unwrap();
        Response::text(straumr_server::FinalStatus::OK, "finished")
    });
    let scratch = straumr_test_support::Scratch::new("drain-path");
    let path = scratch.path().join("s.sock");
    let mut server = Server::new(app).bind_unix(&path).unwrap();
    server.admission.drain_timeout = TIME * 2;
    let server = Running::start(server);
    let mut peer = server.connect();
    peer.write_all(&get("/")).unwrap();
    seen.recv_timeout(TIME).unwrap();
    server.stop.shutdown();
    let start = Instant::now();
    while path.exists() {
        assert!(start.elapsed() < TIME / 2, "the path outlives its listener");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(!server.join.is_finished(), "nothing was in progress");
    let next = Server::new(App::default()).bind_unix(&path).unwrap();
    finish.send(()).unwrap();
    let mut out = String::new();
    peer.read_to_string(&mut out).unwrap();
    assert!(out.ends_with("finished"), "{out}");
    assert_eq!(server.ended(), 0);
    assert!(path.exists(), "it is the next server's by now");
    drop(next);
    assert!(!path.exists());
}

#[test]
fn shutdown_with_requests_in_flight() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    app.blocking_route(
        straumr_server::Method::GET,
        "/slow",
        BodyLimit(0),
        move |req| {
            entered.send(()).unwrap();
            assert!(req.info.wait_stop(TIME));
            thread::sleep(Duration::from_millis(50));
            Response::text(straumr_server::FinalStatus::OK, "finished")
        },
    );
    app.blocking_route(
        straumr_server::Method::POST,
        "/upload",
        BodyLimit(10),
        |req| -> io::Result<Response> {
            let data = req.body.blocking().collect(BodyLimit(10))?;
            Ok(Response::new(straumr_server::FinalStatus::OK).body(data))
        },
    );
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), |_| {
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
    });
    let server = Running::start(Server::new(app));
    let mut idle = server.connect();
    idle.write_all(&get("/")).unwrap();
    head(&mut idle);
    let mut partial = server.connect();
    partial.write_all(b"GET / HT").unwrap();
    let mut slow = server.connect();
    slow.write_all(&get("/slow")).unwrap();
    seen.recv_timeout(TIME).unwrap();
    let mut upload = server.connect();
    upload
        .write_all(b"POST /upload HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n")
        .unwrap();
    assert!(head(&mut upload).starts_with("HTTP/1.1 100"));
    let addr = server.addr;
    server.stop.shutdown();
    for peer in [&mut idle, &mut partial] {
        assert_eq!(peer.read(&mut [0; 8]).unwrap_or(0), 0);
    }
    upload.write_all(b"abc").unwrap();
    for (peer, body) in [(&mut slow, "finished"), (&mut upload, "abc")] {
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        assert!(
            out.contains("connection: close") && out.ends_with(body),
            "{out}"
        );
    }
    assert_eq!(server.ended(), 0);
    assert!(TcpStream::connect(addr).is_err());
}

#[test]
fn drain_ends_on_time() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    let (release, gate) = mpsc::channel::<()>();
    let gate = std::sync::Mutex::new(gate);
    app.blocking_route(
        straumr_server::Method::GET,
        "/stuck",
        BodyLimit(0),
        move |_| {
            entered.send(()).unwrap();
            let _lock_result = gate.lock().unwrap().recv();
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        },
    );
    app.blocking_route(straumr_server::Method::POST, "/", BodyLimit(10), |req| {
        // A cancelled read must end `read_to_end`, not spin in it.
        let error = req.body.blocking().read_to_end(&mut Vec::new());
        assert_eq!(error.unwrap_err().kind(), ErrorKind::ConnectionAborted);
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
    });
    let mut server = Server::new(app);
    server.admission.drain_timeout = SHORT;
    let server = Running::start(server);
    let mut stuck = server.connect();
    stuck.write_all(&get("/stuck")).unwrap();
    seen.recv_timeout(TIME).unwrap();
    let mut upload = server.connect();
    upload
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
        )
        .unwrap();
    head(&mut upload);
    let stop = server.stop.clone();
    let start = Instant::now();
    stop.shutdown();
    let left = server.ended();
    assert!((1..=2).contains(&left), "{left}");
    assert!(start.elapsed() >= SHORT);
    for peer in [&mut stuck, &mut upload] {
        assert_eq!(peer.read(&mut [0; 8]).unwrap_or(0), 0);
    }
    release.send(()).unwrap();
    assert_eq!(stop.wait(TIME), 0);
}

#[test]
fn slow_clients() {
    let mut app = App::default();
    let (tx, reads) = mpsc::channel();
    app.blocking_route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(100),
        move |req| {
            let result = req.body.blocking().collect(BodyLimit(100));
            tx.send(result.as_ref().err().map(BodyError::io_kind))
                .unwrap();
            result.map(|data| Response::new(straumr_server::FinalStatus::OK).body(data))
        },
    );
    app.blocking_route(straumr_server::Method::GET, "/large", BodyLimit(0), |_| {
        Reply::reader(
            Response::new(straumr_server::FinalStatus::OK),
            None,
            io::repeat(7),
        )
    });
    let (events, failures) = mpsc::sync_channel(16);
    let mut server = Server::new(app).with_events(events);
    server.config.exchange.head_timeouts.head = SHORT;
    server.config.upload_timeout = SHORT;
    server.config.transport.write_timeout = SHORT;
    server.config.transport.linger_timeout = SHORT;
    let server = Running::start(server);

    // Drips do not extend the budget of a head or a body.
    for (first, rest) in [
        (&b"GET / HTTP/1.1\r\nX: "[..], b'x'),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 90\r\n\r\n",
            b'y',
        ),
    ] {
        let start = Instant::now();
        let mut peer = server.connect();
        peer.write_all(first).unwrap();
        let mut drip = peer.try_clone().unwrap();
        let drip = thread::spawn(move || {
            while drip.write_all(&[rest]).is_ok() && start.elapsed() < TIME {
                thread::sleep(Duration::from_millis(20));
            }
        });
        assert!(head(&mut peer).starts_with("HTTP/1.1 408"));
        assert!(start.elapsed() >= SHORT && start.elapsed() < SHORT * 5);
        drop(peer);
        drop(drip.join());
    }
    assert_eq!(reads.recv().unwrap(), Some(ErrorKind::TimedOut));

    let mut peer = server.connect();
    peer.write_all(&get("/large")).unwrap();
    let deadline = Instant::now() + TIME;
    loop {
        let event = failures
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap();
        if let ListenerEvent::Failure { phase, error, .. } = event
            && phase == Phase::Response
        {
            assert_eq!(error.kind(), ErrorKind::TimedOut);
            break;
        }
    }
    drop(peer);
    server.finish();
}

#[test]
fn idle_peers_make_room_and_busy_ones_do_not() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), |_| {
        Response::new(straumr_server::FinalStatus::NO_CONTENT)
    });
    app.blocking_route(
        straumr_server::Method::GET,
        "/hold",
        BodyLimit(0),
        move |req| {
            entered.send(()).unwrap();
            req.info.wait_stop(TIME);
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        },
    );
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = Server::new(app).with_events(tx);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout = SHORT;
    let server = Running::start(server);
    let mut idle = server.connect();
    idle.write_all(&get("/")).unwrap();
    head(&mut idle);
    thread::sleep(Duration::from_millis(30));
    let mut busy = server.connect();
    busy.write_all(&get("/hold")).unwrap();
    seen.recv_timeout(TIME).unwrap();
    assert_eq!(idle.read(&mut [0; 8]).unwrap_or(0), 0);

    // One may wait in vain, the next is turned away at once.
    let start = Instant::now();
    let mut waiting = server.connect();
    thread::sleep(Duration::from_millis(30));
    let mut refused = server.connect();
    assert_eq!(refused.read(&mut [0; 8]).unwrap_or(0), 0);
    assert!(start.elapsed() < SHORT);
    assert_eq!(waiting.read(&mut [0; 8]).unwrap_or(0), 0);
    assert!(start.elapsed() >= SHORT - Duration::from_millis(50));
    // The one with nothing to do has gone for the second.
    let evicted = lifecycle::next(&events, TIME);
    let ListenerEvent::Evicted { ids } = evicted else {
        panic!("{evicted:?}")
    };
    let [first] = ids[..] else { panic!("{ids:?}") };
    // The last that came is the first to be turned away.
    let mut before = u64::MAX;
    for expected in [1, 2] {
        match lifecycle::next(&events, TIME) {
            ListenerEvent::Rejected { id, total, .. } => {
                assert_eq!(total, expected);
                assert!(first < id && id < before);
                before = id;
            }
            other => panic!("{other:?}"),
        }
    }
    server.finish();
    assert!(head(&mut busy).starts_with("HTTP/1.1 204"));
}

fn producers() -> App {
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/lines", BodyLimit(0), |_| {
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            None,
            |out| {
                writeln!(out, "one")?;
                out.flush()?;
                out.flush()?;
                writeln!(out, "two")
            },
        )
    });
    for (path, len) in [("/exact", 40_000), ("/short", 40_001), ("/long", 39_999)] {
        app.blocking_route(straumr_server::Method::GET, path, BodyLimit(0), move |_| {
            Reply::writer(
                Response::new(straumr_server::FinalStatus::OK),
                Some(len),
                |out| out.write_all(&[b'x'; 40_000]),
            )
        });
    }
    app.blocking_route(straumr_server::Method::GET, "/late", BodyLimit(0), |_| {
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            Some(3),
            |out| {
                out.write_all(b"abc")?;
                out.flush()?;
                Err(ErrorKind::Other.into())
            },
        )
    });
    app.blocking_route(straumr_server::Method::GET, "/failed", BodyLimit(0), |_| {
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            None,
            |out| {
                out.write_all(b"abc")?;
                out.flush()?;
                Err(ErrorKind::Other.into())
            },
        )
    });
    app.blocking_route(straumr_server::Method::GET, "/zero", BodyLimit(0), |_| {
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            Some(0),
            |out| out.write_all(b"x"),
        )
    });
    app
}

#[test]
fn written_bodies_end_only_on_success() {
    let memory = producers();
    let server = Running::start(Server::new(producers()));
    let both = |request: &[u8], check: &dyn Fn(&str, bool)| {
        check(&server.ask(request), true);
        let out = futures_lite::future::block_on(memory.exchange(request, Default::default()));
        match out {
            Ok(out) => check(&String::from_utf8(out).unwrap(), true),
            Err(_) => check("", false),
        }
    };
    both(&get("/lines"), &|out, _| {
        assert!(
            out.ends_with("\r\n\r\n4\r\none\n\r\n4\r\ntwo\n\r\n0\r\n\r\n"),
            "{out}"
        );
    });
    both(&get("/exact"), &|out, _| {
        assert_eq!(out.split_once("\r\n\r\n").unwrap().1.len(), 40_000);
    });
    // The client has to notice, so the announced length never arrives.
    for (path, len) in [("/short", 40_001), ("/long", 39_999), ("/late", 3)] {
        both(&get(path), &|out, complete| {
            if complete {
                assert!(out.split_once("\r\n\r\n").unwrap().1.len() < len, "{path}");
            }
        });
    }
    both(&get("/failed"), &|out, complete| {
        if complete {
            assert!(out.ends_with("\r\n\r\n3\r\nabc\r\n"), "{out}");
        }
    });
    both(&get("/zero"), &|out, _| {
        assert!(out.starts_with("HTTP/1.1 500"), "{out}");
    });
    both(b"HEAD /failed HTTP/1.1\r\nHost: a\r\n\r\n", &|out, _| {
        assert!(out.starts_with("HTTP/1.1 200") && out.ends_with("\r\n\r\n"));
    });
    server.finish();
}

#[test]
fn event_stream_ends_with_the_server() {
    let mut app = App::default();
    app.blocking_route(
        straumr_server::Method::GET,
        "/events",
        BodyLimit(0),
        |req| {
            let info = req.info;
            Reply::events(move |out| {
                loop {
                    out.write_all(sse::HEARTBEAT)?;
                    out.flush()?;
                    if info.wait_stop(TIME) {
                        break;
                    }
                }
                out.write_all(sse::event(None, None, "bye")?.as_bytes())
            })
        },
    );
    let server = Running::start(Server::new(app));
    let mut peer = server.connect();
    peer.write_all(&get("/events")).unwrap();
    assert!(head(&mut peer).contains("content-type: text/event-stream"));
    let mut beat = [0; 19];
    peer.read_exact(&mut beat).unwrap();
    assert_eq!(&beat, b"e\r\n: keep-alive\n\n\r\n");
    server.finish();
    let mut rest = String::new();
    peer.read_to_string(&mut rest).unwrap();
    assert!(rest.ends_with("data: bye\n\n\r\n0\r\n\r\n"), "{rest}");
}

#[test]
fn a_body_does_not_outlive_its_handler() {
    let mut app = App::default();
    let (tx, reads): (_, Receiver<JoinHandle<io::Result<usize>>>) = mpsc::channel();
    app.blocking_route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(100),
        move |req| {
            let mut body = req.body.blocking();
            tx.send(thread::spawn(move || body.read(&mut [0; 8])))
                .unwrap();
            thread::sleep(Duration::from_millis(50));
            Response::new(straumr_server::FinalStatus::FORBIDDEN)
        },
    );
    let mut server = Server::new(app);
    server.config.transport.linger_timeout = SHORT;
    let server = Running::start(server);
    let mut peer = server.connect();
    let start = Instant::now();
    peer.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\n")
        .unwrap();
    let reply = head(&mut peer);
    assert!(reply.starts_with("HTTP/1.1 403") && reply.contains("connection: close"));
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(reads.recv().unwrap().join().unwrap().is_err());
    drop(peer);
    server.finish();
}

#[test]
fn one_worker_serves_nested_synchronous_calls() {
    let mut app = App::default();
    app.max_workers(1);
    for _ in 0..2 {
        app.sync_layer(|req, next| next.run(req));
    }
    app.blocking_route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(10),
        |req| -> io::Result<Response> {
            Ok(Response::new(straumr_server::FinalStatus::OK)
                .body(req.body.blocking().collect(BodyLimit(10))?))
        },
    );
    let request = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc";
    let ask = |app: &App| {
        let out = futures_lite::future::block_on(app.exchange(request, Default::default()));
        String::from_utf8(out.unwrap()).unwrap()
    };
    assert!(ask(&app).ends_with("\r\n\r\nabc"));
    app.max_workers(0);
    assert!(ask(&app).starts_with("HTTP/1.1 503"));
    // The blocking server has no use for workers.
    let server = Running::start(Server::new(app));
    assert!(server.ask(request).ends_with("\r\n\r\nabc"));
    server.finish();
}

fn session(up: Upgraded<Stream>, connection: Connection) -> io::Result<()> {
    let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
    loop {
        match ws.read() {
            Ok(message) if message.is_data() => ws.send(&message).map_err(io::Error::other)?,
            Ok(_) => {}
            Err(e) if e.is_timeout() && up.info.stopping() => {
                ws.close(CloseCode::GOING_AWAY, "")
                    .map_err(io::Error::other)?;
                ws.finish().map_err(io::Error::other)?;
                return ws.get_mut().close();
            }
            Err(straumr_ws::Error::Closed) => return ws.get_mut().close(),
            Err(e) => return Err(io::Error::other(e)),
        }
    }
}
fn sockets() -> App {
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/ws", BodyLimit(0), |req| {
        let (head, connection) = match AcceptPolicy::new()
            .with_endpoint(Endpoint::Known(Transport::Plain))
            .upgrade(&req.head.view(), req.info.id)
        {
            Ok(upgrade) => upgrade.into_parts(),
            Err(refused) => return refused.response().into(),
        };
        Reply::takeover(head, move |up| session(up, connection))
    });
    app.blocking_route(straumr_server::Method::GET, "/tokio", BodyLimit(0), |_| {
        Reply::upgrade(Response::switching_protocols("websocket"), ())
    });
    app
}

#[test]
fn websocket_refusals_preserve_policy_and_version() {
    let app = sockets();
    let request = |origin: &str, version: &str| {
        let head = format!(
            "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: {version}\r\n\
             Origin: {origin}\r\n\r\n"
        );
        let out = futures_lite::future::block_on(app.exchange(head.as_bytes(), Default::default()));
        String::from_utf8(out.unwrap())
            .unwrap()
            .to_ascii_lowercase()
    };
    let foreign = request("http://evil.example", "13");
    assert!(foreign.starts_with("http/1.1 403 "), "{foreign}");
    assert!(!foreign.contains("sec-websocket-accept"));
    let old = request("http://a", "8");
    assert!(old.starts_with("http/1.1 426 "), "{old}");
    // RFC 9110 section 15.5.22: a 426 names the protocol that is required.
    for field in [
        "sec-websocket-version: 13",
        "upgrade: websocket",
        "connection: upgrade",
        "connection: close",
    ] {
        assert!(old.contains(&format!("\r\n{field}\r\n")), "{field}: {old}");
    }
}

#[test]
fn websocket_sessions_drain() {
    let server = Running::start(Server::new(sockets()));
    // A frame in the same packet as the handshake.
    let mut peer = server.connect();
    peer.write_all(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x81\x01\x02\x03\x04Y").unwrap();
    assert!(head(&mut peer).starts_with("HTTP/1.1 101"));
    let mut frame = [0; 3];
    peer.read_exact(&mut frame).unwrap();
    assert_eq!(&frame, b"\x81\x01X");
    drop(peer);

    let mut ws = straumr_ws::blocking::connect(server.connect().into_timed(), "a", "/ws").unwrap();
    ws.send_text("hello").unwrap();
    assert_eq!(ws.read().unwrap().as_text(), Some("hello"));
    server.stop.shutdown();
    let Message::Close(Some(frame)) = ws.read().unwrap() else {
        panic!("no goodbye");
    };
    assert_eq!(frame.code, CloseCode::GOING_AWAY);
    assert_eq!(server.ended(), 0);
}

#[test]
fn foreign_upgrades_and_abort() {
    let request = |path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
    };
    let memory = futures_lite::future::block_on(
        sockets().exchange(request("/ws").as_bytes(), Default::default()),
    );
    assert!(memory.unwrap().starts_with(b"HTTP/1.1 500"));
    let server = Running::start(Server::new(sockets()));
    let refused = server.ask(request("/tokio").as_bytes());
    assert!(refused.starts_with("HTTP/1.1 500"), "{refused}");
    let mut ws = straumr_ws::blocking::connect(server.connect().into_timed(), "a", "/ws").unwrap();
    server.stop.abort();
    assert!(ws.read().is_err());
    let stop = server.stop.clone();
    server.ended();
    assert_eq!(stop.wait(TIME), 0);
}

fn parked(subscribers: std::sync::Arc<std::sync::Mutex<Vec<Notify>>>) -> App {
    let mut app = App::default();
    app.blocking_route(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        move |req| {
            let subscribers = std::sync::Arc::<_>::clone(&subscribers);
            let (head, connection) = match AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(Transport::Plain))
                .upgrade(&req.head.view(), req.info.id)
            {
                Ok(upgrade) => upgrade.into_parts(),
                Err(refused) => return refused.response().into(),
            };
            Reply::session(head, move |up, notify| {
                subscribers.lock().unwrap().push(notify);
                let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
                Ok(move |event: Event| {
                    let failed = io::Error::other;
                    match event {
                        Event::Notified => ws.send_text("news").map_err(failed)?,
                        Event::Stopping => {
                            ws.close(CloseCode::GOING_AWAY, "").map_err(failed)?;
                        }
                        Event::Readable => {}
                    }
                    loop {
                        match ws.read() {
                            Ok(message) if message.is_data() => {
                                ws.send(&message).map_err(failed)?;
                            }
                            Ok(_) => {}
                            Err(e) if e.is_timeout() => return Ok(Next::Wait),
                            Err(straumr_ws::Error::Closed) => {
                                ws.get_mut().close()?;
                                return Ok(Next::Close);
                            }
                            Err(e) => return Err(failed(e)),
                        }
                    }
                })
            })
        },
    );
    app
}

#[test]
fn parked_sessions_echo_hear_news_and_drain() {
    let subscribers = std::sync::Arc::default();
    let server = Running::start(Server::new(parked(std::sync::Arc::clone(&subscribers))));
    // A frame in the same packet as the handshake.
    let mut peer = server.connect();
    peer.write_all(b"GET /ws HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n\x81\x81\x01\x02\x03\x04Y").unwrap();
    assert!(head(&mut peer).starts_with("HTTP/1.1 101"));
    let mut frame = [0; 3];
    peer.read_exact(&mut frame).unwrap();
    assert_eq!(&frame, b"\x81\x01X");
    // Half a frame, then the rest: the session waits in between.
    peer.write_all(b"\x81\x82\x01\x02").unwrap();
    thread::sleep(Duration::from_millis(20));
    peer.write_all(b"\x03\x04ok").unwrap();
    peer.read_exact(&mut [0; 4]).unwrap();
    drop(peer);

    let mut clients: Vec<_> = (0..20)
        .map(|_| straumr_ws::blocking::connect(server.connect().into_timed(), "a", "/ws").unwrap())
        .collect();
    for (i, ws) in clients.iter_mut().enumerate() {
        ws.send_text(&format!("hello {i}")).unwrap();
        assert_eq!(ws.read().unwrap().as_text(), Some(&*format!("hello {i}")));
    }
    for notify in subscribers.lock().unwrap().iter() {
        notify.notify();
        notify.notify();
    }
    for ws in &mut clients {
        assert_eq!(ws.read().unwrap().as_text(), Some("news"));
    }
    server.stop.shutdown();
    for ws in &mut clients {
        // A second ring may have come apart from the first.
        let message = match ws.read().unwrap() {
            news if news.as_text() == Some("news") => ws.read().unwrap(),
            message => message,
        };
        let Message::Close(Some(frame)) = message else {
            panic!("no goodbye: {message:?}");
        };
        assert_eq!(frame.code, CloseCode::GOING_AWAY);
        assert!(matches!(ws.read(), Err(straumr_ws::Error::Closed)));
    }
    assert_eq!(server.ended(), 0);
}

/// Sixteen megabytes, more than the buffers of any socket between the two.
const FLOOD: usize = 16 << 20;

/// A server of parked sessions, and connections that have switched to one.
fn demo<S: straumr_server::web::blocking::Session>(
    configure: impl FnOnce(&mut Server),
    open: impl Fn(Upgraded<Stream>, Notify) -> io::Result<S> + Clone + Send + Sync + 'static,
) -> (Running, impl Fn(&Running) -> Client) {
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        Reply::session(Response::switching_protocols("demo"), open.clone())
    });
    let mut server = Server::new(app);
    configure(&mut server);
    let connect = |server: &Running| {
        // A small window that stays so, or there may be room for it all.
        let mut peer = Client::connect_with_buffer(server.addr, 1 << 16, TIME);
        peer.write_all(
            b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n",
        )
        .unwrap();
        assert!(head(&mut peer).starts_with("HTTP/1.1 101"));
        peer
    };
    (Running::start(server), connect)
}

#[test]
fn a_parked_session_holds_no_thread_for_a_peer_that_takes_nothing() {
    let (tx, ended) = mpsc::channel();
    let (server, connect) = demo(
        |_| {},
        move |up, _| {
            let (tx, mut stream) = (tx.clone(), up.stream);
            let mut first = true;
            Ok(move |_: Event| {
                if std::mem::take(&mut first) {
                    let start = Instant::now();
                    let result = stream.write_all(&vec![7; FLOOD]);
                    tx.send((result.is_ok(), start.elapsed())).unwrap();
                }
                match stream.read(&mut [0; 8]) {
                    Ok(0) => Ok(Next::Close),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(Next::Wait),
                    other => panic!("{other:?}"),
                }
            })
        },
    );
    let peers: Vec<_> = (0..4).map(|_| connect(&server)).collect();
    for _ in &peers {
        let (sent, took) = ended.recv_timeout(TIME * 4).unwrap();
        assert!(sent && took < TIME, "sent {sent}, after {took:?}");
    }
    // Together: each has only so long until it has to take something.
    thread::scope(|scope| {
        for mut peer in peers {
            scope.spawn(move || {
                peer.shutdown(Shutdown::Write).unwrap();
                let mut got = Vec::new();
                peer.read_to_end(&mut got).unwrap();
                assert!(got.len() == FLOOD && got.iter().all(|b| *b == 7));
            });
        }
    });
    server.finish();
}

/// The time is up before the write begins. Whatever the session makes of that,
/// it is not called again.
#[test]
fn a_parked_session_ends_with_a_write_that_has_no_time_left() {
    use straumr_server::FailureCause;
    let spend = |stream: &mut Stream, how: &str| {
        stream.set_write_timeout(Duration::ZERO);
        let error = match how {
            "write" => stream.write(b"x").unwrap_err(),
            "flush" => stream.flush().unwrap_err(),
            _ => stream.close().unwrap_err(),
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
    };
    for how in ["write", "flush", "close", "opening", "elsewhere"] {
        let (tx, calls) = mpsc::channel();
        let (failed, events) = mpsc::sync_channel(4);
        let (lend, lent) = mpsc::channel();
        let (server, connect) = demo(
            |server| {
                *server =
                    std::mem::replace(server, Server::new(App::default())).with_events(failed);
            },
            move |up, _| {
                let tx = tx.clone();
                let mut stream = Some(up.stream);
                if how == "opening" {
                    spend(stream.as_mut().unwrap(), "write");
                } else if how == "elsewhere" {
                    lend.send(stream.take().unwrap()).unwrap();
                }
                Ok(move |_: Event| {
                    tx.send(()).unwrap();
                    if let Some(stream) = &mut stream {
                        spend(stream, how);
                    }
                    Ok(Next::Wait)
                })
            },
        );
        let mut peer = connect(&server);
        // Whoever holds it keeps its place, but not the peer waiting.
        let held = (how == "elsewhere").then(|| {
            let mut stream = lent.recv_timeout(TIME).unwrap();
            calls.recv_timeout(TIME).unwrap();
            // It is most likely parked by then, and ends the same if not.
            thread::sleep(SHORT / 4);
            spend(&mut stream, "write");
            stream
        });
        assert_eq!(peer.read(&mut [0]).unwrap(), 0, "{how}");
        match lifecycle::next(&events, TIME) {
            ListenerEvent::Failure { phase, cause, .. } => {
                assert_eq!(
                    (phase, cause),
                    (Phase::Upgrade, FailureCause::Timeout),
                    "{how}"
                );
            }
            other => panic!("{other:?}"),
        }
        drop(held);
        server.finish();
        let called = usize::from(!matches!(how, "opening" | "elsewhere"));
        assert_eq!(calls.try_iter().count(), called, "{how}");
        assert!(lifecycle::without_the_end(events).is_empty(), "{how}");
    }
}

/// A session that fails and tries to say so is not to have its reason replaced
/// by what became of that.
#[test]
fn a_parked_session_keeps_the_reason_it_had_before_its_output_failed() {
    use straumr_server::FailureCause;
    for passed_on in [true, false] {
        let (failed, events) = mpsc::sync_channel(4);
        let (server, connect) = demo(
            |server| {
                *server =
                    std::mem::replace(server, Server::new(App::default())).with_events(failed);
            },
            move |up, _| {
                let mut stream = up.stream;
                Ok(move |_: Event| -> io::Result<Next> {
                    let own = io::Error::other("out of news");
                    stream.set_write_timeout(Duration::ZERO);
                    let output = stream.write(b"no more").unwrap_err();
                    Err(if passed_on {
                        io::Error::other(output)
                    } else {
                        own
                    })
                })
            },
        );
        let _peer = connect(&server);
        match lifecycle::next(&events, TIME) {
            ListenerEvent::Failure {
                phase,
                cause,
                error,
                ..
            } => {
                assert_eq!(phase, Phase::Upgrade);
                let expected = if passed_on {
                    FailureCause::Timeout
                } else {
                    FailureCause::Application
                };
                assert_eq!(cause, expected, "{error:?}");
                assert_eq!(error.to_string() == "out of news", !passed_on);
            }
            other => panic!("{other:?}"),
        }
        server.finish();
        assert!(lifecycle::without_the_end(events).is_empty());
    }
}

/// It is not called while its output waits, whatever happens, and hears of it
/// all then. The goodbye comes after what was sent before.
#[test]
fn a_parked_session_hears_of_a_ring_and_a_stop_once_its_output_is_out() {
    let (tx, events) = mpsc::channel();
    let (go, gate) = mpsc::channel::<()>();
    let gate = std::sync::Arc::new(std::sync::Mutex::new(gate));
    let (server, connect) = demo(
        |_| {},
        move |up, notify| {
            let (tx, mut stream) = (tx.clone(), up.stream);
            let mut gate = Some(std::sync::Arc::clone(&gate));
            Ok(move |event: Event| {
                // By then the peer has sent two bytes. Each is answered at
                // length, so the second is refused until that is out.
                if let Some(gate) = gate.take() {
                    gate.lock().unwrap().recv().unwrap();
                }
                let mut seen = Vec::new();
                let mut byte = [0];
                loop {
                    match stream.read(&mut byte) {
                        Ok(n) => {
                            assert_eq!(n, 1);
                            seen.push(byte[0]);
                            stream.write_all(&vec![7; FLOOD])?;
                        }
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
                let next = if event == Event::Stopping {
                    stream.write_all(b"bye")?;
                    stream.close()?;
                    let late = stream.write(b"x").unwrap_err();
                    assert_eq!(late.kind(), ErrorKind::BrokenPipe);
                    Next::Close
                } else {
                    Next::Wait
                };
                tx.send((event, seen, notify.clone())).unwrap();
                Ok(next)
            })
        },
    );
    let mut peer = connect(&server);
    peer.write_all(b"ab").unwrap();
    // The bytes are there once the peer's own system has handed them over.
    thread::sleep(SHORT / 4);
    go.send(()).unwrap();
    let hear = || events.recv_timeout(TIME).unwrap();
    let (event, seen, notify) = hear();
    assert_eq!((event, &seen[..]), (Event::Readable, &b"a"[..]));
    for _ in 0..1000 {
        notify.notify();
    }
    assert!(events.recv_timeout(SHORT / 2).is_err());
    let mut got = vec![0; FLOOD];
    peer.read_exact(&mut got).unwrap();
    // The read comes first, whatever else there is.
    let (event, seen, _) = hear();
    assert_eq!((event, &seen[..]), (Event::Readable, &b"b"[..]));
    server.stop.shutdown();
    assert!(events.recv_timeout(SHORT / 2).is_err());
    got.clear();
    peer.read_to_end(&mut got).unwrap();
    assert!(got.len() == FLOOD + 3 && got.ends_with(b"\x07bye"));
    assert_eq!(hear().0, Event::Stopping);
    assert!(events.try_recv().is_err());
    assert_eq!(server.ended(), 0);
}

/// A ring that comes while output waits is not lost.
#[test]
fn a_parked_session_goes_on_with_more_when_it_rings_itself() {
    const PARTS: usize = 4;
    let (tx, calls) = mpsc::channel();
    let (server, connect) = demo(
        |server| server.session_output = FLOOD,
        move |up, notify| {
            let (tx, mut stream) = (tx.clone(), up.stream);
            let mut parts = 0;
            Ok(move |event: Event| {
                assert_eq!(event == Event::Readable, parts == 0);
                stream.write_all(&vec![7; FLOOD])?;
                parts += 1;
                tx.send(()).unwrap();
                if parts == PARTS {
                    return Ok(Next::Close);
                }
                notify.notify();
                Ok(Next::Wait)
            })
        },
    );
    let mut peer = connect(&server);
    let mut part = vec![0; FLOOD];
    for _ in 0..PARTS {
        calls.recv_timeout(TIME).unwrap();
        peer.read_exact(&mut part).unwrap();
    }
    assert_eq!(peer.read(&mut part).unwrap(), 0);
    server.finish();
}

/// Also what it sent before it was there, or on its way out.
#[test]
fn a_session_that_is_done_with_has_sent_everything() {
    struct Last(Option<Stream>, Option<io::Result<Next>>, mpsc::Sender<()>);
    impl straumr_server::web::blocking::Session for Last {
        fn on(&mut self, _: Event) -> io::Result<Next> {
            self.0.as_mut().unwrap().write_all(&vec![7; FLOOD])?;
            self.1.take().unwrap()
        }
    }
    impl Drop for Last {
        fn drop(&mut self) {
            if let Some(stream) = &mut self.0 {
                stream.write_all(b"last").unwrap();
                self.2.send(()).unwrap();
            }
        }
    }
    for how in ["close", "error", "opening"] {
        let (gone, left) = mpsc::channel();
        let (tx, events) = mpsc::sync_channel(4);
        let (server, connect) = demo(
            |server| {
                *server = std::mem::replace(server, Server::new(App::default())).with_events(tx);
            },
            move |mut up, _| {
                let end = || io::Error::new(ErrorKind::InvalidData, "done");
                if how == "opening" {
                    up.stream.write_all(&vec![7; FLOOD])?;
                    up.stream.write_all(b"last")?;
                    gone.send(()).unwrap();
                    return Err(end());
                }
                let next = if how == "close" {
                    Ok(Next::Close)
                } else {
                    Err(end())
                };
                Ok(Last(Some(up.stream), Some(next), gone.clone()))
            },
        );
        let mut peer = connect(&server);
        // Before the peer has read any of it.
        left.recv_timeout(TIME).unwrap();
        let mut got = Vec::new();
        peer.read_to_end(&mut got).unwrap();
        assert!(
            got.len() == FLOOD + 4 && got.ends_with(b"\x07last"),
            "{how}"
        );
        if how != "close" {
            match lifecycle::next(&events, TIME) {
                ListenerEvent::Failure { error, .. } => {
                    assert_eq!(error.kind(), ErrorKind::InvalidData);
                }
                other => panic!("{other:?}"),
            }
        }
        server.finish();
        assert!(lifecycle::without_the_end(events).is_empty(), "{how}");
    }
}

#[test]
fn a_parked_session_ends_when_its_peer_takes_nothing_for_the_write_timeout() {
    use straumr_server::{Cancelled, FailureCause};
    for total in [None, Some(SHORT)] {
        let (tx, events) = mpsc::sync_channel(4);
        let (server, connect) = demo(
            |server| {
                server.config.transport.write_timeout = if total.is_none() {
                    SHORT
                } else {
                    Duration::MAX
                };
                server.config.transport.connection_timeout = total;
                server.admission.max_connections = 1;
                *server = std::mem::replace(server, Server::new(App::default())).with_events(tx);
            },
            |mut up, _| {
                Ok(move |_: Event| {
                    up.stream.write_all(&vec![7; FLOOD])?;
                    Ok(Next::Wait)
                })
            },
        );
        let peer = connect(&server);
        let ListenerEvent::Failure { phase, cause, .. } = lifecycle::next(&events, TIME) else {
            panic!("another event");
        };
        let expected = match total {
            None => (Phase::Upgrade, FailureCause::Timeout),
            Some(_) => (
                Phase::Connection,
                FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            ),
        };
        assert_eq!((phase, cause), expected);
        // The slot is free although the peer is still there.
        drop(connect(&server));
        drop(peer);
        server.stop.abort();
        server.ended();
    }
}

/// The peer reads none of it until it has sent all. The small messages may
/// come with the end of the big one or be refused until that is answered.
#[test]
fn a_parked_websocket_answers_a_peer_that_sends_first() {
    let server = Running::start(Server::new(parked(std::sync::Arc::default())));
    let mut peer =
        straumr_ws::blocking::connect(server.connect().into_timed(), "a", "/ws").unwrap();
    let big = vec![7; FLOOD / 2];
    for round in 0..3 {
        peer.send_binary(&big).unwrap();
        for small in 0..10 {
            peer.send_text(&format!("{round}.{small}")).unwrap();
        }
        thread::sleep(SHORT / 4);
        assert!(matches!(peer.read().unwrap(), Message::Binary(got) if got == big));
        for small in 0..10 {
            let expected = format!("{round}.{small}");
            assert_eq!(peer.read().unwrap().as_text(), Some(&*expected));
        }
    }
    server.stop.shutdown();
    assert!(matches!(peer.read().unwrap(), Message::Close(_)));
    assert!(matches!(peer.read(), Err(straumr_ws::Error::Closed)));
    assert_eq!(server.ended(), 0);
}

/// It has a queue that is too small, so it waits, but not for ever.
#[test]
fn a_session_that_sends_more_than_it_may_leave_waits_for_its_peer() {
    let (tx, sent) = mpsc::channel();
    let (server, connect) = demo(
        |server| server.session_output = 0,
        move |mut up, _| {
            let tx = tx.clone();
            Ok(move |_: Event| {
                tx.send(Duration::ZERO).unwrap();
                let start = Instant::now();
                up.stream.write_all(&vec![7; FLOOD])?;
                up.stream.close()?;
                tx.send(start.elapsed()).unwrap();
                Ok(Next::Close)
            })
        },
    );
    let mut peer = connect(&server);
    sent.recv_timeout(TIME).unwrap();
    thread::sleep(SHORT);
    let mut got = Vec::new();
    peer.read_to_end(&mut got).unwrap();
    assert_eq!(got.len(), FLOOD);
    assert!(sent.recv_timeout(TIME).unwrap() >= SHORT / 2);
    server.finish();
}

#[test]
fn limited_routes_share_the_app_offload_budget() {
    let mut app = App::default();
    app.max_workers(0);
    app.sync_route(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        &Concurrency::new(1),
        |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
    );
    let request = get("/");
    let reply = futures_lite::future::block_on(app.exchange(&request, Default::default())).unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 503"));
    app.max_workers(1);
    let reply = futures_lite::future::block_on(app.exchange(&request, Default::default())).unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 204"));
    app.max_workers(0);
    let server = Running::start(Server::new(app));
    assert!(server.ask(&request).starts_with("HTTP/1.1 204"));
    server.finish();
}

/// A layer that reads the body itself has to start it, on any driver.
#[test]
fn a_layer_that_wraps_a_body_stays_under_the_worker_limit() {
    fn writer() -> Reply {
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            None,
            |out| out.write_all(b"escaped"),
        )
    }
    let mut app = App::default();
    app.layer(|req, next| async move {
        let reply = next.run(req).await;
        if reply.response().status() != 200 {
            return reply;
        }
        match reply.into_reader() {
            Ok(reader) => {
                Reply::stream(Response::new(straumr_server::FinalStatus::OK), None, reader)
            }
            Err(error) => error.into(),
        }
    });
    // What a layer makes in place of the handler is no different, also where
    // there is no handler.
    app.layer(|req, next| async move {
        if req.head.view().target() == "/body" {
            return next.run(req).await;
        }
        writer()
    });
    app.route(
        straumr_server::Method::GET,
        "/body",
        BodyLimit(0),
        |_| async { writer() },
    );
    let ask = |app: &App, path: &str| {
        let out = futures_lite::future::block_on(app.exchange(&get(path), Default::default()));
        String::from_utf8(out.unwrap()).unwrap()
    };
    for path in ["/body", "/missing"] {
        app.max_workers(0);
        let out = ask(&app, path);
        assert!(out.starts_with("HTTP/1.1 503"), "{out}");
        app.max_workers(1);
        assert!(ask(&app, path).contains("escaped"));
    }
    app.max_workers(0);
    let server = Running::start(Server::new(app));
    assert!(server.ask(&get("/body")).starts_with("HTTP/1.1 503"));
    server.finish();
}

/// Like one that is not compressed. Other drivers need a worker for both.
#[cfg(feature = "compression")]
#[test]
fn compressed_writer_runs_on_the_thread_of_its_connection() {
    let mut app = App::default();
    app.max_workers(0);
    let (tx, rx) = mpsc::channel();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |req| {
        let (tx, handler) = (tx.clone(), thread::current().id());
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            None,
            move |out| {
                tx.send(handler == thread::current().id()).unwrap();
                out.write_all(b"in place")
            },
        )
        .compress(&req.head.view())
    });
    let server = Running::start(Server::new(app));
    let reply = server.ask(b"HEAD / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n");
    assert!(reply.starts_with("HTTP/1.1 200"));
    assert!(reply.contains("content-encoding: gzip"));
    let mut peer = server.connect();
    peer.write_all(
        b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .unwrap();
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).unwrap();
    assert!(wire.starts_with(b"HTTP/1.1 200"));
    assert!(wire.ends_with(b"\r\n0\r\n\r\n"));
    let head = wire.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let (mut rest, mut member) = (&wire[head..], Vec::new());
    loop {
        let line = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let size = std::str::from_utf8(&rest[..line]).unwrap();
        let size = usize::from_str_radix(size, 16).unwrap();
        if size == 0 {
            break;
        }
        member.extend_from_slice(&rest[line + 2..][..size]);
        rest = &rest[line + 2 + size + 2..];
    }
    if let Some(decoder) = straumr_test_support::test_peer("gzip") {
        let mut gzip = decoder
            .command()
            .arg("-dc")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        gzip.stdin.take().unwrap().write_all(&member).unwrap();
        let plain = gzip.wait_with_output().unwrap();
        assert!(plain.status.success());
        assert_eq!(plain.stdout, b"in place");
    }
    assert!(rx.recv().unwrap());
    assert!(rx.try_recv().is_err(), "HEAD ran the body");
    server.finish();
}

/// On a worker a stalled body has the silence budget.
#[cfg(feature = "compression")]
#[test]
fn compressed_writer_silence_ends_a_connection_that_needs_a_worker() {
    let mut app = App::default();
    let (release, gate) = mpsc::channel::<()>();
    let gate = std::sync::Mutex::new(Some(gate));
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |req| {
        let gate = gate.lock().unwrap().take().unwrap();
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            None,
            move |_| {
                // Not for ever, should the budget not end it.
                let _released = gate.recv_timeout(Duration::from_secs(10));
                Ok(())
            },
        )
        .compress(&req.head.view())
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n")
        .unwrap();
    let config = straumr_server::web::Config {
        silence: Duration::from_millis(50),
        ..Default::default()
    };
    let socket = straumr_server::blocking::Socket::new(listener.accept().unwrap().0).unwrap();
    let served = straumr_server::web::serve_connection(
        socket,
        &app,
        config,
        Default::default(),
        EventSink::default(),
    );
    assert_eq!(served.err().unwrap().error.kind(), ErrorKind::TimedOut);
    let mut wire = Vec::new();
    peer.read_to_end(&mut wire).unwrap();
    assert!(wire.starts_with(b"HTTP/1.1 200") && !wire.ends_with(b"0\r\n\r\n"));
    // The producer may never have been started.
    drop(release);
}

#[test]
fn fixed_writer_cannot_flush_the_last_block_on_an_empty_write() {
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/full", BodyLimit(0), |_| {
        Reply::writer(
            Response::new(straumr_server::FinalStatus::OK),
            Some(16_384),
            |out| {
                out.write_all(&[b'x'; 16_384])?;
                assert_eq!(out.write(&[])?, 0);
                out.flush()?;
                Err(ErrorKind::Other.into())
            },
        )
    });
    app.blocking_route(
        straumr_server::Method::GET,
        "/ignored",
        BodyLimit(0),
        |_| {
            Reply::writer(
                Response::new(straumr_server::FinalStatus::OK),
                Some(0),
                |out| {
                    assert!(out.write_all(b"x").is_err());
                    Ok(())
                },
            )
        },
    );
    let server = Running::start(Server::new(app));
    let wire = server.ask(&get("/full"));
    assert!(wire.starts_with("HTTP/1.1 200") && wire.ends_with("\r\n\r\n"));
    assert!(server.ask(&get("/ignored")).starts_with("HTTP/1.1 500"));
    server.finish();
}

#[test]
fn connection_deadline_ends_upload_without_retrying_the_read_slice() {
    use straumr_server::{Cancelled, FailureCause};
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::POST, "/", BodyLimit(1), |req| {
        let error = req.body.blocking().collect(BodyLimit(1)).unwrap_err();
        assert_eq!(error.io_kind(), ErrorKind::TimedOut);
        Response::new(straumr_server::FinalStatus::BAD_REQUEST)
    });
    let (tx, events) = mpsc::sync_channel(4);
    let mut server = Server::new(app).with_events(tx);
    server.config.transport.connection_timeout = Some(SHORT);
    let server = Running::start(server);
    let mut peer = server.connect();
    peer.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n")
        .unwrap();
    assert!(matches!(
        lifecycle::next(&events, Duration::from_secs(1)),
        ListenerEvent::Failure {
            phase: Phase::Connection,
            cause: FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            ..
        }
    ));
    assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
    server.finish();
}

#[test]
fn connection_timeout_ends_the_waits_of_a_silent_peer() {
    use straumr_server::{Cancelled, FailureCause};
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = Server::new(parked(std::sync::Arc::default())).with_events(tx);
    server.config.transport.connection_timeout = Some(SHORT * 2);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout = Duration::from_secs(3600);
    let server = Running::start(server);
    let mut session =
        straumr_ws::blocking::connect(server.connect().into_timed(), "a", "/ws").unwrap();
    let start = Instant::now();
    // The session never uses its stream again.
    assert!(session.read().is_err());
    assert!(start.elapsed() < TIME / 2, "the session outlived its time");
    assert!(matches!(
        lifecycle::next(&events, TIME),
        ListenerEvent::Failure {
            phase: Phase::Connection,
            cause: FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            ..
        }
    ));
    // Its slot is free again.
    drop(straumr_ws::blocking::connect(server.connect().into_timed(), "a", "/ws").unwrap());
    server.finish();
}

/// It tries again after every timeout, as sessions do, so the end of the
/// connection must not look like one.
#[test]
fn a_session_that_took_over_hears_that_its_time_is_up() {
    use straumr_server::{Cancelled, FailureCause};
    let (heard, end) = mpsc::channel();
    let mut app = App::default();
    app.blocking_route(
        straumr_server::Method::GET,
        "/ws",
        BodyLimit(0),
        move |req| {
            let heard = heard.clone();
            let upgrade = AcceptPolicy::new()
                .with_endpoint(Endpoint::Known(Transport::Plain))
                .upgrade(&req.head.view(), req.info.id)
                .unwrap();
            let (head, connection) = upgrade.into_parts();
            Reply::takeover(head, move |mut up| {
                up.stream.set_read_timeout(SHORT / 8);
                let mut ws = WebSocket::from_upgraded(up.stream, &up.leftover, connection);
                let mut timeouts = 0;
                let error = loop {
                    match ws.read() {
                        Err(error) if error.is_timeout() => timeouts += 1,
                        result => break result.unwrap_err(),
                    }
                };
                heard.send(timeouts).unwrap();
                Err(io::Error::new(
                    ErrorKind::ConnectionAborted,
                    match error {
                        straumr_ws::Error::Io(error) => {
                            assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
                            *error
                                .get_ref()
                                .unwrap()
                                .downcast_ref::<Cancelled>()
                                .unwrap()
                        }
                        error => panic!("{error:?}"),
                    },
                ))
            })
        },
    );
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = Server::new(app).with_events(tx);
    server.config.transport.connection_timeout = Some(SHORT);
    let server = Running::start(server);
    let _session =
        straumr_ws::blocking::connect(server.connect().into_timed(), "a", "/ws").unwrap();
    let timeouts = end.recv_timeout(TIME).expect("the session goes on");
    assert!((1..100).contains(&timeouts), "{timeouts}");
    assert!(matches!(
        lifecycle::next(&events, TIME),
        ListenerEvent::Failure {
            cause: FailureCause::Cancelled(Cancelled::ConnectionDeadline),
            ..
        }
    ));
    server.finish();
}

/// Its own server has shut the socket, which reads as the end of the peer.
#[test]
fn a_session_that_took_over_hears_that_it_is_cut_off() {
    use straumr_server::Cancelled;
    let (heard, end) = mpsc::channel();
    let mut app = App::default();
    app.blocking_route(straumr_server::Method::GET, "/", BodyLimit(0), move |_| {
        let heard = heard.clone();
        let head = Response::switching_protocols("demo");
        Reply::takeover(head, move |mut up| {
            heard.send(None).unwrap();
            let error = up.stream.read(&mut [0; 8]).unwrap_err();
            let cause = error.get_ref().and_then(|e| e.downcast_ref::<Cancelled>());
            heard.send(Some((error.kind(), cause.copied()))).unwrap();
            Ok(())
        })
    });
    let server = Running::start(Server::new(app));
    let mut peer = server.connect();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: demo\r\n\r\n")
        .unwrap();
    assert_eq!(end.recv_timeout(TIME).unwrap(), None);
    // It is most likely in its read by then, and hears the same if not.
    thread::sleep(Duration::from_millis(50));
    server.stop.abort();
    assert_eq!(
        end.recv_timeout(TIME).unwrap(),
        Some((ErrorKind::ConnectionAborted, Some(Cancelled::Forced)))
    );
    drop(server.join.join().unwrap());
}

#[test]
fn connection_timeout_ends_the_wait_for_a_slot() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    app.blocking_route(
        straumr_server::Method::GET,
        "/hold",
        BodyLimit(0),
        move |req| {
            entered.send(()).unwrap();
            // Nobody can interrupt this, so the slot stays taken.
            assert!(req.info.wait_stop(TIME * 2));
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        },
    );
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = Server::new(app).with_events(tx);
    server.config.transport.connection_timeout = Some(SHORT);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout = Duration::from_secs(3600);
    let server = Running::start(server);
    let mut busy = server.connect();
    busy.write_all(&get("/hold")).unwrap();
    seen.recv_timeout(TIME).unwrap();
    let mut waiting = server.connect();
    assert_eq!(waiting.read(&mut [0; 8]).unwrap(), 0);
    assert!(matches!(
        lifecycle::next(&events, TIME),
        ListenerEvent::Rejected { total: 1, .. }
    ));
    server.finish();
}

/// The connection's thread is a different one after each wait, and may block
/// every time.
#[test]
fn the_blocking_server_needs_no_worker_whatever_thread_it_is_on() {
    let mut app = App::default();
    app.max_workers(0);
    app.sync_layer(|req, next| next.run(req));
    app.layer(|req, next| async move { next.run(req).await });
    app.sync_layer(|req, next| next.run(req));
    app.blocking_route(
        straumr_server::Method::POST,
        "/",
        BodyLimit(10),
        |req| -> io::Result<Response> {
            Ok(Response::new(straumr_server::FinalStatus::OK)
                .body(req.body.blocking().collect(BodyLimit(10))?))
        },
    );
    let server = Running::start(Server::new(app));
    let mut peer = server.connect();
    for (request, status) in [
        (
            &b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n"[..],
            "200",
        ),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n",
            "200",
        ),
        (b"GET /missing HTTP/1.1\r\nHost: a\r\n\r\n", "404"),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc",
            "200",
        ),
    ] {
        thread::sleep(Duration::from_millis(30));
        peer.write_all(request).unwrap();
        let reply = head(&mut peer);
        assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
    }
    peer.read_exact(&mut [0; 3]).unwrap();
    server.finish();
}

/// Also without a listener, and on a stream of the caller's own.
#[test]
fn a_silent_source_ends_with_its_budget_or_the_connection() {
    use straumr_server::{
        Cancelled, FailureCause,
        blocking::Socket,
        web::{Config, ContextInfo, serve_connection},
    };
    for (silence, total) in [(SHORT, None), (TIME * 4, Some(SHORT))] {
        let mut app = App::default();
        app.route(straumr_server::Method::GET, "/", BodyLimit(0), |_| async {
            Reply::stream(Response::new(straumr_server::FinalStatus::OK), None, Silent)
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        peer.write_all(&get("/")).unwrap();
        let mut cfg = Config {
            silence,
            ..Config::default()
        };
        cfg.transport.connection_timeout = total;
        let start = Instant::now();
        let stream = Socket::new(listener.accept().unwrap().0).unwrap();
        let error = serve_connection(
            stream,
            &app,
            cfg,
            ContextInfo::default(),
            EventSink::default(),
        )
        .err()
        .expect("the source never ends");
        // The application's in the one case, and nobody's in the other.
        let cause = match total {
            None => FailureCause::Application,
            Some(_) => FailureCause::Cancelled(Cancelled::ConnectionDeadline),
        };
        assert_eq!(error.cause, cause);
        assert_eq!(error.error.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() >= SHORT && start.elapsed() < TIME);
    }
}
struct Silent;
impl futures_lite::AsyncRead for Silent {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Pending
    }
}
