//! An application on the blocking server: plain threads, no runtime.
#![cfg(feature = "web")]
use crate::bind::Loopback as _;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    sync::mpsc::{self, Receiver},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use straumr_server::{
    BodyError, BodyLimit, ListenerEvent, Phase, Response,
    web::{
        App, Concurrency, Peer, Reply, Request, Upgraded,
        blocking::{Event, Next, Notify, Server, Stream},
        sse,
    },
};
use straumr_test_host::{Peer as Client, read_head};
use straumr_test_support::{HandClock, eventually, patience};
use straumr_ws::{
    AcceptPolicy, CloseCode, Connection, Endpoint, Message, Transport, blocking::WebSocket,
};

use crate::support;
use support::{BEYOND, PROMPT, Running};

mod sessions;

const SHORT: Duration = Duration::from_millis(200);

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: a\r\n\r\n").into_bytes()
}

#[test]
fn plain_handlers_layers_and_errors() {
    fn echo(req: Request) -> io::Result<Response> {
        let data = req.body().blocking().collect(BodyLimit(1 << 20))?;
        Ok(Response::new(straumr_server::FinalStatus::OK).body(data))
    }
    let mut app = App::default();
    let (tx, errors) = mpsc::channel();
    app.routes.sync_layer(move |req, next| {
        let main = thread::current().id();
        let reply = next.run(req);
        assert_eq!(thread::current().id(), main);
        if let Some(error) = reply.outcome().failure() {
            tx.send(error.kind()).unwrap();
        }
        reply.header("seen", "yes")
    });
    app.routes.add(
        straumr_server::Method::POST,
        "/echo",
        BodyLimit(100_000),
        straumr_server::web::Handler::blocking(echo),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/fail",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| -> io::Result<Reply> {
            Err(ErrorKind::NotFound.into())
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/none",
        BodyLimit(0),
        straumr_server::web::Handler::limited(&Concurrency::new(0), |_| -> Response {
            unreachable!()
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/async",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async {
            futures_lite::future::yield_now().await;
            Response::text(straumr_server::FinalStatus::OK, "async")
        }),
    );
    let server = Running::start(Server::new(app));

    // An upload larger than any buffer, after a Continue, on one connection.
    let mut peer = server.connect();
    let data: Vec<u8> = (0..90_000u32).map(|n| n.to_le_bytes()[0]).collect();
    for _ in 0..2 {
        peer.write_all(b"POST /echo HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 90000\r\n\r\n")
            .unwrap();
        assert!(read_head(&mut peer).starts_with("HTTP/1.1 100"));
        peer.write_all(&data).unwrap();
        let reply = read_head(&mut peer);
        assert!(reply.starts_with("HTTP/1.1 200") && reply.contains("seen: yes"));
        let mut back = vec![0; data.len()];
        peer.read_exact(&mut back).unwrap();
        assert!(back == data);
    }
    peer.write_all(&get("/async")).unwrap();
    assert!(read_head(&mut peer).starts_with("HTTP/1.1 200"));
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
    assert!(server.ask(get("/fail")).starts_with("HTTP/1.1 500"));
    let kinds: Vec<_> = errors.try_iter().collect();
    let invalid = ErrorKind::InvalidData;
    assert_eq!(kinds, [invalid, invalid, ErrorKind::NotFound]);
    assert!(server.ask(get("/none")).starts_with("HTTP/1.1 503"));
    server.finish();
}

#[test]
fn several_listeners_share_one_server() {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|req| {
            let peer = match req.info().connection.peer {
                Peer::Tcp(addr) => addr.ip().to_string(),
                Peer::Unix => "unix".into(),
                Peer::InProcess => unreachable!(),
            };
            Response::text(
                straumr_server::FinalStatus::OK,
                &format!(
                    "{peer} {} {}",
                    req.info().connection.id.unwrap(),
                    req.info().connection.listener.0
                ),
            )
        }),
    );
    let second = TcpListener::loopback();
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
    server.listener = straumr_server::ListenerId(10);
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
    answered(&server.ask(get("/")), "127.0.0.1", last);
    let first = std::mem::replace(&mut server.addr, other);
    answered(&server.ask(get("/")), "127.0.0.1", 10);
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
    assert!(TcpStream::connect_timeout(&first, straumr_test_support::patience()).is_err());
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
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            entered.send(()).unwrap();
            finished.lock().unwrap().recv_timeout(patience()).unwrap();
            Response::text(straumr_server::FinalStatus::OK, "finished")
        }),
    );
    let scratch = straumr_test_support::Scratch::new("drain-path");
    let path = scratch.path().join("s.sock");
    let mut server = Server::new(app).bind_unix(&path).unwrap();
    server.admission.drain_timeout = straumr_base::time::Timeout::After(BEYOND);
    let server = Running::start(server);
    let mut peer = server.connect();
    peer.write_all(&get("/")).unwrap();
    seen.recv_timeout(patience()).unwrap();
    server.stop.shutdown();
    eventually("the path to go with its listener", || !path.exists());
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
    let (finish, finished) = mpsc::channel::<()>();
    let finished = std::sync::Mutex::new(finished);
    app.routes.add(
        straumr_server::Method::GET,
        "/slow",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            entered.send(()).unwrap();
            assert!(req.info().wait_stop(BEYOND));
            finished.lock().unwrap().recv_timeout(patience()).unwrap();
            Response::text(straumr_server::FinalStatus::OK, "finished")
        }),
    );
    app.routes.add(
        straumr_server::Method::POST,
        "/upload",
        BodyLimit(10),
        straumr_server::web::Handler::blocking(|req| -> io::Result<Response> {
            let data = req.body().blocking().collect(BodyLimit(10))?;
            Ok(Response::new(straumr_server::FinalStatus::OK).body(data))
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let server = Running::start(Server::new(app));
    let mut idle = server.connect();
    idle.write_all(&get("/")).unwrap();
    read_head(&mut idle);
    let mut partial = server.connect();
    partial.write_all(b"GET / HT").unwrap();
    let mut slow = server.connect();
    slow.write_all(&get("/slow")).unwrap();
    seen.recv_timeout(patience()).unwrap();
    let mut upload = server.connect();
    upload
        .write_all(b"POST /upload HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n")
        .unwrap();
    assert!(read_head(&mut upload).starts_with("HTTP/1.1 100"));
    let addr = server.addr;
    let stopped = Instant::now();
    server.stop.shutdown();
    for peer in [&mut idle, &mut partial] {
        assert_eq!(support::until_over(peer), b"");
    }
    upload.write_all(b"abc").unwrap();
    // The slow one goes on for longer than all the others.
    for (peer, body) in [(&mut upload, "abc"), (&mut slow, "finished")] {
        if body == "finished" {
            finish.send(()).unwrap();
        }
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        assert!(
            out.contains("connection: close") && out.ends_with(body),
            "{out}"
        );
    }
    assert_eq!(server.ended(), 0);
    // And not with the drain time.
    assert!(stopped.elapsed() < PROMPT);
    assert!(TcpStream::connect_timeout(&addr, straumr_test_support::patience()).is_err());
}

/// Neither has a thread meanwhile, and the server wakes both.
#[test]
fn async_code_awaits_the_stop_without_a_runtime() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |req| {
            let entered = entered.clone();
            async move {
                entered.send(()).unwrap();
                req.info().stop.stopped().await;
                Response::text(straumr_server::FinalStatus::OK, "stopped")
            }
        }),
    );
    let server = Running::start(Server::new(app));
    let token = server.stop.token();
    let mut peers = [server.connect(), server.connect()];
    for peer in &mut peers {
        peer.write_all(&get("/")).unwrap();
        seen.recv_timeout(patience()).unwrap();
    }
    assert!(!token.stopping());
    server.stop.shutdown();
    assert!(token.stopping());
    for peer in &mut peers {
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        assert!(out.ends_with("stopped"), "{out}");
    }
    assert_eq!(server.ended(), 0);
}

#[test]
fn drain_ends_on_time() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    let (release, gate) = mpsc::channel::<()>();
    let gate = std::sync::Mutex::new(gate);
    app.routes.add(
        straumr_server::Method::GET,
        "/stuck",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |_| {
            entered.send(()).unwrap();
            let _lock_result = gate.lock().unwrap().recv();
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(10),
        straumr_server::web::Handler::blocking(|req| {
            // A cancelled read must end `read_to_end`, not spin in it.
            let error = req.body().blocking().read_to_end(&mut Vec::new());
            assert_eq!(error.unwrap_err().kind(), ErrorKind::ConnectionAborted);
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let mut server = Server::new(app);
    server.admission.drain_timeout = straumr_base::time::Timeout::After(SHORT);
    let server = Running::start(server);
    let mut stuck = server.connect();
    stuck.write_all(&get("/stuck")).unwrap();
    seen.recv_timeout(patience()).unwrap();
    let mut upload = server.connect();
    upload
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n",
        )
        .unwrap();
    read_head(&mut upload);
    let stop = server.stop.clone();
    let start = Instant::now();
    stop.shutdown();
    let left = server.ended();
    let took = start.elapsed();
    assert!((1..=2).contains(&left), "{left}");
    assert!(took >= SHORT && took < PROMPT, "{took:?}");
    for peer in [&mut stuck, &mut upload] {
        assert_eq!(support::until_over(peer), b"");
    }
    release.send(()).unwrap();
    assert_eq!(stop.wait(straumr_base::time::Timeout::After(patience())), 0);
}

#[test]
fn slow_clients() {
    let mut app = App::default();
    let (tx, reads) = mpsc::channel();
    let (entered, begun) = mpsc::channel();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(1 << 20),
        straumr_server::web::Handler::blocking(move |req| {
            entered.send(()).unwrap();
            let result = req.body().blocking().collect(BodyLimit(1 << 20));
            tx.send(result.as_ref().err().map(BodyError::io_kind))
                .unwrap();
            result.map(|data| Response::new(straumr_server::FinalStatus::OK).body(data))
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/large",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::reader(straumr_server::FinalStatus::OK, None, io::repeat(7))
        }),
    );
    let (events, failures) = mpsc::sync_channel(16);
    let mut server = Server::new(app).with_events(events);
    server.config.exchange.head_timeouts.head = straumr_base::time::Timeout::After(SHORT);
    server.config.upload_timeout = straumr_base::time::Timeout::After(SHORT);
    // The clock goes on while a 408 is written.
    server.config.transport.write_timeout = straumr_base::time::Timeout::After(BEYOND);
    server.config.transport.linger_timeout = straumr_base::time::Timeout::After(SHORT);
    let clock = HandClock::new();
    server.config.transport.clocks.monotonic = Some(clock.handle());
    let server = Running::start(server);

    // Drips do not extend the budget of a head or a body. They never make a whole one, however
    // late the server gets to look.
    for (first, rest) in [
        (&b"GET / HTTP/1.1\r\nX: "[..], b'x'),
        (
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000000\r\n\r\n",
            b'y',
        ),
    ] {
        let start = clock.time();
        let mut peer = server.connect();
        peer.write_all(first).unwrap();
        if first.starts_with(b"POST") {
            // The time for its head is over by then.
            begun.recv_timeout(patience()).unwrap();
        }
        let mut drip = peer.try_clone().unwrap();
        let time = std::sync::Arc::clone(&clock);
        let drip = thread::spawn(move || {
            let begun = Instant::now();
            while drip.write_all(&[rest]).is_ok() && begun.elapsed() < patience() {
                // They come over the whole of the budget, and go on for ever if each buys more.
                // real-time: nothing tells the client that one has been read.
                thread::sleep(Duration::from_millis(10));
                time.advance(SHORT / 8);
            }
        });
        assert!(read_head(&mut peer).starts_with("HTTP/1.1 408"));
        assert!(clock.time() >= start + SHORT);
        drop(peer);
        straumr_test_support::joined("drip", patience(), drip);
    }
    assert_eq!(reads.recv().unwrap(), Some(ErrorKind::TimedOut));

    let mut peer = server.connect();
    peer.write_all(&get("/large")).unwrap();
    assert!(read_head(&mut peer).starts_with("HTTP/1.1 200"));
    let mut ended = None;
    eventually("the end of a reply that nobody takes", || {
        clock.advance(BEYOND / 8);
        ended = failures.try_iter().find_map(|event| match event {
            ListenerEvent::Failure {
                phase: Phase::Response,
                error,
                ..
            } => Some(error.kind()),
            _ => None,
        });
        ended.is_some()
    });
    assert_eq!(ended, Some(ErrorKind::TimedOut));
    drop(peer);
    server.finish();
}

#[test]
fn idle_peers_make_room_and_busy_ones_do_not() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/hold",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            entered.send(()).unwrap();
            req.info().wait_stop(BEYOND);
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = Server::new(app).with_events(tx);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout = straumr_base::time::Timeout::After(SHORT);
    let clock = HandClock::new();
    server.config.transport.clocks.monotonic = Some(clock.handle());
    let server = Running::start(server);
    let mut idle = server.connect();
    idle.write_all(&get("/")).unwrap();
    read_head(&mut idle);
    let mut busy = server.connect();
    busy.write_all(&get("/hold")).unwrap();
    seen.recv_timeout(patience()).unwrap();
    assert_eq!(idle.read(&mut [0; 8]).unwrap_or(0), 0);

    // One may wait in vain, the next is turned away at once.
    // The busy one may have waited for the end of its time as well. That was another moment.
    clock.advance(SHORT / 2);
    let mut waiting = server.connect();
    eventually("the second to wait", || {
        clock.waiting(straumr_test_support::Wait::One(SHORT))
    });
    let mut refused = server.connect();
    assert_eq!(refused.read(&mut [0; 8]).unwrap_or(0), 0);
    // The other one goes with its time and not before, as it has the place to wait until then.
    assert!(clock.waiting(straumr_test_support::Wait::One(SHORT)));
    clock.advance(SHORT);
    assert_eq!(waiting.read(&mut [0; 8]).unwrap_or(0), 0);
    // The one with nothing to do has gone for the second.
    let evicted = support::next(&events);
    let ListenerEvent::Evicted { ids } = evicted else {
        panic!("{evicted:?}")
    };
    let [first] = ids[..] else { panic!("{ids:?}") };
    // The last that came is the first to be turned away.
    let mut before = None;
    for expected in [1, 2] {
        match support::next(&events) {
            ListenerEvent::Rejected {
                info: straumr_server::ConnectionInfo { id: Some(id), .. },
                total,
                ..
            } => {
                assert_eq!(total, expected);
                assert!(first < id && before.is_none_or(|old| id < old));
                before = Some(id);
            }
            other => panic!("{other:?}"),
        }
    }
    server.finish();
    assert!(read_head(&mut busy).starts_with("HTTP/1.1 204"));
}

fn producers() -> App {
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::GET,
        "/lines",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::writer(straumr_server::FinalStatus::OK, None, |out| {
                writeln!(out, "one")?;
                out.flush()?;
                out.flush()?;
                writeln!(out, "two")
            })
        }),
    );
    for (path, len) in [("/exact", 40_000), ("/short", 40_001), ("/long", 39_999)] {
        app.routes.add(
            straumr_server::Method::GET,
            path,
            BodyLimit(0),
            straumr_server::web::Handler::blocking(move |_| {
                Reply::writer(straumr_server::FinalStatus::OK, Some(len), |out| {
                    out.write_all(&[b'x'; 40_000])
                })
            }),
        );
    }
    app.routes.add(
        straumr_server::Method::GET,
        "/late",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::writer(straumr_server::FinalStatus::OK, Some(3), |out| {
                out.write_all(b"abc")?;
                out.flush()?;
                Err(ErrorKind::Other.into())
            })
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/failed",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::writer(straumr_server::FinalStatus::OK, None, |out| {
                out.write_all(b"abc")?;
                out.flush()?;
                Err(ErrorKind::Other.into())
            })
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/zero",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::writer(straumr_server::FinalStatus::OK, Some(0), |out| {
                out.write_all(b"x")
            })
        }),
    );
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
    app.routes.add(
        straumr_server::Method::GET,
        "/events",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|req| {
            let info = req.info().clone();
            Reply::events(move |out| {
                loop {
                    out.write_all(sse::HEARTBEAT)?;
                    out.flush()?;
                    if info.wait_stop(BEYOND) {
                        break;
                    }
                }
                out.write_all(sse::Event::new("bye").encode().as_bytes())
            })
        }),
    );
    let server = Running::start(Server::new(app));
    let mut peer = server.connect();
    peer.write_all(&get("/events")).unwrap();
    assert!(read_head(&mut peer).contains("content-type: text/event-stream"));
    let mut beat = [0; 19];
    peer.read_exact(&mut beat).unwrap();
    assert_eq!(&beat, b"e\r\n: keep-alive\n\n\r\n");
    let stopped = Instant::now();
    server.finish();
    assert!(stopped.elapsed() < PROMPT);
    let mut rest = String::new();
    peer.read_to_string(&mut rest).unwrap();
    assert!(rest.ends_with("data: bye\n\n\r\n0\r\n\r\n"), "{rest}");
}

#[test]
fn a_body_does_not_outlive_its_handler() {
    let mut app = App::default();
    let (tx, reads): (_, Receiver<JoinHandle<io::Result<usize>>>) = mpsc::channel();
    let (go, waits) = mpsc::channel::<()>();
    let waits = std::sync::Mutex::new(waits);
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(100),
        straumr_server::web::Handler::blocking(move |req| {
            let mut body = req.body().blocking();
            tx.send(thread::spawn(move || body.read(&mut [0; 8])))
                .unwrap();
            waits.lock().unwrap().recv_timeout(patience()).unwrap();
            Response::new(straumr_server::FinalStatus::FORBIDDEN)
        }),
    );
    let mut server = Server::new(app);
    server.config.transport.linger_timeout = straumr_base::time::Timeout::After(SHORT);
    let server = Running::start(server);
    let mut peer = server.connect();
    let start = Instant::now();
    peer.write_all(
        b"POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\n",
    )
    .unwrap();
    // Somebody has begun to read, and waits for the peer.
    assert!(read_head(&mut peer).starts_with("HTTP/1.1 100"));
    go.send(()).unwrap();
    let reply = read_head(&mut peer);
    assert!(reply.starts_with("HTTP/1.1 403") && reply.contains("connection: close"));
    assert!(start.elapsed() < PROMPT);
    assert!(
        straumr_test_support::joined(
            "body reader",
            patience(),
            reads.recv_timeout(patience()).unwrap()
        )
        .is_err()
    );
    drop(peer);
    server.finish();
}

#[test]
fn one_worker_serves_nested_synchronous_calls() {
    let mut app = App::default();
    app.max_workers(1);
    for _ in 0..2 {
        app.routes.sync_layer(|req, next| next.run(req));
    }
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(10),
        straumr_server::web::Handler::blocking(|req| -> io::Result<Response> {
            Ok(Response::new(straumr_server::FinalStatus::OK)
                .body(req.body().blocking().collect(BodyLimit(10))?))
        }),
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

#[test]
fn limited_routes_share_the_app_offload_budget() {
    let mut app = App::default();
    app.max_workers(0);
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::limited(&Concurrency::new(1), |_| {
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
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
        Reply::writer(straumr_server::FinalStatus::OK, None, |out| {
            out.write_all(b"escaped")
        })
    }
    let mut app = App::default();
    app.routes.layer(|req, next| async move {
        let reply = next.run(req).await;
        if reply.response().status() != 200 {
            return reply;
        }
        match reply.into_forwarded_reader() {
            Ok(reader) => Reply::stream(straumr_server::FinalStatus::OK, None, reader),
            Err(error) => error.into(),
        }
    });
    // What a layer makes in place of the handler is no different, also where
    // there is no handler.
    app.routes.layer(|req, next| async move {
        if req.head().target() == "/body" {
            return next.run(req).await;
        }
        writer()
    });
    app.routes.add(
        straumr_server::Method::GET,
        "/body",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { writer() }),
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
    assert!(server.ask(get("/body")).starts_with("HTTP/1.1 503"));
    server.finish();
}

/// Like one that is not compressed. Other drivers need a worker for both.
#[cfg(feature = "compression")]
#[test]
fn compressed_writer_runs_on_the_thread_of_its_connection() {
    let mut app = App::default();
    app.max_workers(0);
    let (tx, rx) = mpsc::channel();
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            let (tx, handler) = (tx.clone(), thread::current().id());
            Reply::writer(straumr_server::FinalStatus::OK, None, move |out| {
                tx.send(handler == thread::current().id()).unwrap();
                out.write_all(b"in place")
            })
            .compress(&req.head())
        }),
    );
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
    if let Some(decoder) = straumr_test_support::test_peer(straumr_test_support::HostTool::Gzip) {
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
    app.routes.add(
        straumr_server::Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            let gate = gate.lock().unwrap().take().unwrap();
            Reply::writer(straumr_server::FinalStatus::OK, None, move |_| {
                // Not for ever, should the budget not end it.
                let _released = gate.recv_timeout(patience());
                Ok(())
            })
            .compress(&req.head())
        }),
    );
    let listener = TcpListener::loopback();
    let mut peer = TcpStream::connect_timeout(
        &listener.local_addr().unwrap(),
        straumr_test_support::patience(),
    )
    .unwrap();
    peer.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nAccept-Encoding: gzip\r\n\r\n")
        .unwrap();
    let config = straumr_server::web::Config {
        silence: straumr_base::time::Timeout::After(Duration::from_millis(50)),
        ..Default::default()
    };
    let socket = straumr_server::blocking::Socket::new(listener.accept().unwrap().0).unwrap();
    let served = straumr_server::web::serve_connection(
        socket,
        &app,
        config,
        Default::default(),
        Default::default(),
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
    app.routes.add(
        straumr_server::Method::GET,
        "/full",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::writer(straumr_server::FinalStatus::OK, Some(16_384), |out| {
                out.write_all(&[b'x'; 16_384])?;
                assert_eq!(out.write(&[])?, 0);
                out.flush()?;
                Err(ErrorKind::Other.into())
            })
        }),
    );
    app.routes.add(
        straumr_server::Method::GET,
        "/ignored",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(|_| {
            Reply::writer(straumr_server::FinalStatus::OK, Some(0), |out| {
                assert!(out.write_all(b"x").is_err());
                Ok(())
            })
        }),
    );
    let server = Running::start(Server::new(app));
    let wire = server.ask(get("/full"));
    assert!(wire.starts_with("HTTP/1.1 200") && wire.ends_with("\r\n\r\n"));
    assert!(server.ask(get("/ignored")).starts_with("HTTP/1.1 500"));
    server.finish();
}

#[test]
fn connection_deadline_ends_upload_without_retrying_the_read_slice() {
    use straumr_server::{Cancelled, FailureCause};
    let mut app = App::default();
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(1),
        straumr_server::web::Handler::blocking(|req| {
            let error = req.body().blocking().collect(BodyLimit(1)).unwrap_err();
            assert_eq!(error.io_kind(), ErrorKind::TimedOut);
            Response::new(straumr_server::FinalStatus::BAD_REQUEST)
        }),
    );
    let (tx, events) = mpsc::sync_channel(4);
    let mut server = Server::new(app).with_events(tx);
    server.config.transport.connection_timeout = straumr_base::time::Timeout::After(SHORT);
    let server = Running::start(server);
    let mut peer = server.connect();
    peer.write_all(b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n")
        .unwrap();
    assert!(matches!(
        support::next(&events),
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
fn connection_timeout_ends_the_wait_for_a_slot() {
    let mut app = App::default();
    let (entered, seen) = mpsc::channel();
    app.routes.add(
        straumr_server::Method::GET,
        "/hold",
        BodyLimit(0),
        straumr_server::web::Handler::blocking(move |req| {
            entered.send(()).unwrap();
            // Nobody can interrupt this, so the slot stays taken.
            assert!(req.info().wait_stop(BEYOND));
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        }),
    );
    let (tx, events) = mpsc::sync_channel(8);
    let mut server = Server::new(app).with_events(tx);
    server.config.transport.connection_timeout = straumr_base::time::Timeout::After(SHORT);
    server.admission.max_connections = 1;
    server.admission.max_pending = 1;
    server.admission.admission_timeout =
        straumr_base::time::Timeout::After(Duration::from_secs(3600));
    let clock = HandClock::new();
    server.config.transport.clocks.monotonic = Some(clock.handle());
    let server = Running::start(server);
    let mut busy = server.connect();
    busy.write_all(&get("/hold")).unwrap();
    seen.recv_timeout(patience()).unwrap();
    // The end of the busy one is that of another moment.
    clock.advance(SHORT / 2);
    let mut waiting = server.connect();
    eventually("the second to wait", || {
        clock.waiting(straumr_test_support::Wait::One(SHORT))
    });
    clock.advance(SHORT);
    assert_eq!(waiting.read(&mut [0; 8]).unwrap(), 0);
    assert!(matches!(
        support::next(&events),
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
    app.routes.sync_layer(|req, next| next.run(req));
    app.routes
        .layer(|req, next| async move { next.run(req).await });
    app.routes.sync_layer(|req, next| next.run(req));
    app.routes.add(
        straumr_server::Method::POST,
        "/",
        BodyLimit(10),
        straumr_server::web::Handler::blocking(|req| -> io::Result<Response> {
            Ok(Response::new(straumr_server::FinalStatus::OK)
                .body(req.body().blocking().collect(BodyLimit(10))?))
        }),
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
        // The answers are the same if the connection has yet to wait without a thread.
        // real-time: nothing tells when it does.
        thread::sleep(Duration::from_millis(30));
        peer.write_all(request).unwrap();
        let reply = read_head(&mut peer);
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
    for (silence, total) in [
        (SHORT, straumr_base::time::Timeout::Off),
        (BEYOND, straumr_base::time::Timeout::After(SHORT)),
    ] {
        let mut app = App::default();
        app.routes.add(
            straumr_server::Method::GET,
            "/",
            BodyLimit(0),
            straumr_server::web::Handler::future(|_| async {
                Reply::stream(straumr_server::FinalStatus::OK, None, Silent)
            }),
        );
        let listener = TcpListener::loopback();
        let mut peer = TcpStream::connect_timeout(
            &listener.local_addr().unwrap(),
            straumr_test_support::patience(),
        )
        .unwrap();
        peer.write_all(&get("/")).unwrap();
        let mut cfg = Config {
            silence: straumr_base::time::Timeout::After(silence),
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
            Default::default(),
        )
        .err()
        .expect("the source never ends");
        // The application's in the one case, and nobody's in the other.
        let cause = if total == straumr_base::time::Timeout::Off {
            FailureCause::Application
        } else {
            FailureCause::Cancelled(Cancelled::ConnectionDeadline)
        };
        assert_eq!(error.cause, cause);
        assert_eq!(error.error.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() >= SHORT && start.elapsed() < patience());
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
