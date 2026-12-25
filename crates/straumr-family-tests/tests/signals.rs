//! Signals that come far more often than a timeout passes, and a peer that says
//! nothing: every blocking driver over a `TimedSocket` still gets its timeout.
// Others number their signals differently.
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::{
    ffi::{c_int, c_ulong},
    io::{self, BufRead, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use straumr_server::tls::{Acceptor, Identity};
use straumr_time::TimedSocket;
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, RootCertStore},
};
use straumr_ws::{ClientHandshake, Keepalive, NonZeroDuration, WsError, blocking};

const LIMIT: Duration = Duration::from_secs(20);
const TIMEOUT: Duration = Duration::from_millis(100);
const BETWEEN: Duration = Duration::from_millis(2);
const SIGUSR1: c_int = 10;
const SIGCONT: c_int = 18;
const SIGSTOP: c_int = 19;

unsafe extern "C" {
    // It installs the handler with SA_RESTART.
    fn signal(signal: c_int, handler: extern "C" fn(c_int)) -> usize;
    safe fn pthread_self() -> c_ulong;
    safe fn kill(process: c_int, signal: c_int) -> c_int;
    fn pthread_kill(thread: c_ulong, signal: c_int) -> c_int;
}
extern "C" fn nothing(_: c_int) {}

/// Do `work` in a thread that gets a signal all the time until it is done. If that
/// does not happen, the test fails with the signals still coming.
fn under_signals<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    // SAFETY: the handler does nothing, so it can interrupt anything.
    unsafe { signal(SIGUSR1, nothing) };
    let done = Arc::new(AtomicBool::new(false));
    let (started, start) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let worker = thread::spawn({
        let done = Arc::clone(&done);
        move || {
            started.send(pthread_self()).unwrap();
            let result = work();
            done.store(true, Ordering::SeqCst);
            // The thread has to be there for as long as anybody signals it.
            released.recv().ok();
            result
        }
    });
    let id = start.recv().unwrap();
    let begun = Instant::now();
    while !done.load(Ordering::SeqCst) && !worker.is_finished() {
        assert!(begun.elapsed() < LIMIT, "the timeout never came");
        // SAFETY: the thread is not joined, and so its ID is valid, before this ends.
        assert_eq!(unsafe { pthread_kill(id, SIGUSR1) }, 0);
        thread::sleep(BETWEEN);
    }
    drop(release);
    worker.join().unwrap()
}

/// Connected to a listener that never accepts.
fn silent() -> (TcpStream, TcpListener) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    // A bare socket, to see what the system does with it.
    #[expect(clippy::disallowed_methods, reason = "nobody has accepted it yet")]
    socket.set_read_timeout(Some(TIMEOUT)).unwrap(); // held-peer
    #[expect(clippy::disallowed_methods, reason = "nobody has accepted it yet")]
    socket.set_write_timeout(Some(TIMEOUT)).unwrap(); // held-peer
    (socket, listener)
}

#[test]
fn a_bare_socket_starts_over_and_a_timed_one_does_not() {
    let (mut bare, _listener) = silent();
    let error = under_signals(move || bare.read(&mut [0]).unwrap_err());
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);

    let (socket, _listener) = silent();
    let (read, written, took) = under_signals(move || {
        let mut socket = TimedSocket::new(socket).unwrap();
        let start = Instant::now();
        let read = socket.read_exact(&mut [0]).unwrap_err();
        let took = start.elapsed();
        // Until there is no more room.
        let written = io::copy(&mut io::repeat(0), &mut socket).unwrap_err();
        (read, written, took)
    });
    assert_eq!(read.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(written.kind(), io::ErrorKind::WouldBlock);
    assert!(took >= TIMEOUT, "{took:?}");
}

#[test]
fn every_blocking_handshake_gets_its_timeout() {
    let (socket, _listener) = silent();
    let error = under_signals(move || {
        let config = ClientConfig::builder(ClientPolicy::public())
            .roots(RootCertStore::new())
            .server_name("localhost")
            .build()
            .unwrap();
        let socket = TimedSocket::new(socket).unwrap();
        TlsStream::new(socket, Connection::client(&config).unwrap()).unwrap_err()
    });
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);

    let (socket, _listener) = silent();
    let result = under_signals(move || {
        let proxy = straumr_proxy::Proxy::parse("http://proxy.test").unwrap();
        let target = straumr_proxy::Target::parse("https://origin.test/").unwrap();
        let mut handshake = straumr_proxy::Handshake::new(&proxy, &target).unwrap();
        straumr_proxy::drive(&mut TimedSocket::new(socket).unwrap(), &mut handshake)
    });
    assert!(
        matches!(result, Err(straumr_proxy::Error::NotReady(_))),
        "{result:?}"
    );

    let (socket, _listener) = silent();
    let error = under_signals(move || {
        blocking::connect(TimedSocket::new(socket).unwrap(), "localhost", "/").unwrap_err()
    });
    assert!(error.is_timeout(), "{error:?}");
    // One deadline for all of it, however long the timeouts are.
    let (socket, _listener) = silent();
    let error = under_signals(move || {
        let mut socket = TimedSocket::new(socket).unwrap();
        socket.set_read_timeout(None);
        let handshake = ClientHandshake::try_new().unwrap();
        blocking::connect_until(
            socket,
            "localhost",
            "/",
            &handshake,
            Instant::now() + TIMEOUT,
        )
        .unwrap_err()
    });
    assert!(error.is_timeout(), "{error:?}");
}

/// TLS keeps an interruption to itself, so only a timeout lets the timers above it run.
#[test]
fn the_keepalive_of_a_websocket_ticks_over_tls() {
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let acceptor = Acceptor::new(identity).unwrap();
    let (socket, listener) = silent();
    let server = thread::spawn(move || {
        let mut stream = acceptor
            .accept(listener.accept().unwrap().0, LIMIT)
            .unwrap();
        // All it ever hears is a Ping and the Close.
        let mut heard = Vec::new();
        stream.set_read_timeout(LIMIT);
        let end = stream.read_to_end(&mut heard);
        (heard, end.map_err(|error| error.kind()))
    });
    let config = ClientConfig::builder(ClientPolicy::public())
        .roots(roots)
        .server_name("localhost")
        .build()
        .unwrap();
    let mut socket = TimedSocket::new(socket).unwrap();
    socket.set_read_timeout(Some(LIMIT));
    let mut tls = TlsStream::new(socket, Connection::client(&config).unwrap()).unwrap();
    let error = under_signals(move || {
        tls.get_mut().set_read_timeout(Some(TIMEOUT / 2));
        let keepalive = Keepalive::new()
            .with_ping_interval(NonZeroDuration::new(TIMEOUT).unwrap())
            .with_idle_timeout(TIMEOUT * 15);
        let connection = ClientHandshake::try_new().unwrap().connection().unwrap();
        let mut ws =
            blocking::WebSocket::from_upgraded(tls, &[], connection).with_keepalive(keepalive);
        let error = loop {
            match ws.read() {
                Err(error) if error.is_timeout() => {}
                result => break result.unwrap_err(),
            }
        };
        ws.into_inner().close().unwrap();
        error
    });
    assert!(
        matches!(error, straumr_ws::Error::Protocol(WsError::IdleTimeout)),
        "{error:?}"
    );
    let (heard, end) = server.join().unwrap();
    end.unwrap();
    // A masked frame of eight bytes, and one of two or more.
    assert_eq!(heard[0], 0x89, "a Ping");
    assert_eq!(heard[14], 0x88, "a Close");
}

/// What was written before and after a write timeout arrives once and in order, also
/// through TLS, which keeps the rest of a record.
#[test]
fn a_write_goes_on_after_its_timeout_without_loss_or_repetition() {
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&identity.certificate_pem()).unwrap();
    let acceptor = Acceptor::new(identity).unwrap();
    let (socket, listener) = silent();
    let (go_on, wait) = mpsc::channel::<()>();
    let server = thread::spawn(move || {
        let mut stream = acceptor
            .accept(listener.accept().unwrap().0, LIMIT)
            .unwrap();
        stream.set_read_timeout(LIMIT);
        wait.recv().unwrap();
        let mut heard = Vec::new();
        stream.read_to_end(&mut heard).unwrap();
        heard
    });
    let config = ClientConfig::builder(ClientPolicy::public())
        .roots(roots)
        .server_name("localhost")
        .build()
        .unwrap();
    let mut socket = TimedSocket::new(socket).unwrap();
    socket.set_read_timeout(Some(LIMIT));
    let mut tls = TlsStream::new(socket, Connection::client(&config).unwrap()).unwrap();
    let sent = under_signals(move || {
        let pattern = |from: usize| -> Vec<u8> {
            (from..from + 8192)
                .map(|n| u8::try_from(n % 251).unwrap())
                .collect()
        };
        let mut sent = 0;
        let (error, took) = loop {
            let start = Instant::now();
            match tls.write(&pattern(sent)) {
                Ok(n) => sent += n,
                Err(error) => break (error, start.elapsed()),
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert!(took >= TIMEOUT, "{took:?}");
        assert!(tls.output_owed());
        go_on.send(()).unwrap();
        tls.get_mut().set_write_timeout(Some(LIMIT));
        let data = pattern(sent);
        tls.write_all(&data).unwrap();
        tls.close().unwrap();
        sent + data.len()
    });
    let heard = server.join().unwrap();
    assert_eq!(heard.len(), sent);
    assert!(
        heard
            .iter()
            .enumerate()
            .all(|(n, byte)| usize::from(*byte) == n % 251)
    );
}

/// A process of its own that runs [`the_child_reads`].
struct Reader {
    child: Child,
    peer: TcpStream,
}
impl Reader {
    fn new(timeout: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "the_child_reads", "--ignored", "--nocapture"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let port = listener.local_addr().unwrap().port();
        writeln!(stdin, "{port} {}", timeout.as_millis()).unwrap();
        // It is about to read once this has something.
        let mut peer = listener.accept().unwrap().0;
        peer.read_exact(&mut [0]).unwrap();
        Self { child, peer }
    }
    fn signal(&self, signal: c_int) {
        // Nobody has waited for the child yet, so the ID is still its own.
        assert_eq!(kill(c_int::try_from(self.child.id()).unwrap(), signal), 0);
    }
    /// Until not one of its threads runs any more.
    fn stop(&self) {
        self.signal(SIGSTOP);
        let begun = Instant::now();
        let threads = format!("/proc/{}/task", self.child.id());
        let stopped = || {
            std::fs::read_dir(&threads).unwrap().all(|thread| {
                let stat = std::fs::read_to_string(thread.unwrap().path().join("stat")).unwrap();
                // The state follows the name, which is in brackets.
                stat.rsplit_once(") ").unwrap().1.starts_with('T')
            })
        };
        while !stopped() {
            assert!(begun.elapsed() < LIMIT, "it goes on");
            thread::sleep(BETWEEN);
        }
    }
    fn said(mut self) -> String {
        let mut said = String::new();
        let mut stdout = self.child.stdout.take().unwrap();
        stdout.read_to_string(&mut said).unwrap();
        said
    }
}
impl Drop for Reader {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

#[test]
#[ignore = "run in a process of its own by the tests that stop it"]
fn the_child_reads() {
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line).unwrap();
    if line.is_empty() {
        // Nobody who runs it for its own sake has a peer for it.
        return;
    }
    let mut words = line.split_whitespace();
    let port: u16 = words.next().unwrap().parse().unwrap();
    let timeout = Duration::from_millis(words.next().unwrap().parse().unwrap());
    let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut socket = TimedSocket::new(socket).unwrap();
    socket.set_read_timeout(Some(timeout));
    socket.write_all(b"!").unwrap();
    let read = socket.read(&mut [0]).map_err(|error| error.kind());
    println!("the read gave {read:?}");
}

/// Job control or a debugger does it, and no handler is needed.
#[test]
fn a_process_that_is_stopped_all_the_time_gets_its_timeout() {
    let mut reader = Reader::new(TIMEOUT);
    let begun = Instant::now();
    while reader.child.try_wait().unwrap().is_none() {
        assert!(begun.elapsed() < LIMIT, "the timeout never came");
        reader.signal(SIGSTOP);
        thread::sleep(BETWEEN);
        reader.signal(SIGCONT);
        thread::sleep(BETWEEN);
    }
    let said = reader.said();
    assert!(said.contains("the read gave Err(WouldBlock)"), "{said}");
}

#[test]
fn what_came_while_the_process_was_stopped_is_read() {
    let timeout = TIMEOUT * 5;
    let mut reader = Reader::new(timeout);
    thread::sleep(timeout / 10);
    reader.stop();
    reader.peer.write_all(b"x").unwrap();
    thread::sleep(timeout * 2);
    reader.signal(SIGCONT);
    let said = reader.said();
    assert!(said.contains("the read gave Ok(1)"), "{said}");
}
