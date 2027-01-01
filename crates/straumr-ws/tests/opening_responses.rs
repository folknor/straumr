//! All clients read informational responses through the same bounded parser.

use std::io::{Cursor, Read, Write};

use straumr_ws::{
    ClientHandshake, ClientOpening, ConnectionOptions, Error, Fed, Message, NotOpened,
    OpeningResponse,
    blocking::{self, TimedSocket},
};

const INTERIM: &[u8] =
    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
const SWITCH: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\x81\x02hi";
const REFUSAL: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 17\r\n\r\nbody";

fn cases() -> impl Iterator<Item = (Vec<u8>, bool)> {
    [(SWITCH, true), (REFUSAL, false)]
        .into_iter()
        .map(|(reply, switches)| ([INTERIM, reply].concat(), switches))
}

fn assert_refused(error: Error) {
    let Error::Refused(reply) = error else {
        panic!("{error:?}");
    };
    assert_eq!(reply.status(), 503);
    assert_eq!(reply.header("retry-after"), Some(&b"17"[..]));
    assert_eq!(reply.header("link"), None);
}

fn sample_opening(handshake: ClientHandshake) -> ClientOpening {
    ClientOpening::new(
        handshake,
        straumr_ws::Destination::new("example.com", "/").unwrap(),
    )
    .unwrap()
}

/// What the opening goes on with.
#[track_caller]
fn more(fed: Fed<ClientOpening, straumr_ws::Opened<'_>>) -> ClientOpening {
    match fed {
        Fed::More(opening) => opening,
        Fed::Done(_) => panic!("the head is complete"),
    }
}

#[derive(Debug)]
struct Scripted(Cursor<Vec<u8>>);

impl straumr_host::stream::BoundedIo for Scripted {
    fn bounded(&self) -> bool {
        false
    }
}
impl Read for Scripted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Scripted {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn protocol_contract_opening_retries_flush_without_replaying_request() {
    use straumr_base::{BadCount, Transfer};
    #[derive(Debug)]
    struct Stream {
        input: Cursor<&'static [u8]>,
        output: Vec<u8>,
        flushes: usize,
        overreport: Option<Transfer>,
    }

    impl straumr_host::stream::BoundedIo for Stream {
        fn bounded(&self) -> bool {
            false
        }
    }
    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.overreport == Some(Transfer::Read) {
                return Ok(buf.len() + 1);
            }
            self.input.read(buf)
        }
    }

    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.overreport == Some(Transfer::Write) {
                return Ok(buf.len() + 1);
            }
            let n = buf.len().min(7);
            self.output.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushes += 1;
            if self.flushes == 1 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Ok(())
        }
    }

    let client = sample_options();
    let connect = |overreport| {
        let stream = Stream {
            input: Cursor::new(SWITCH),
            output: Vec::new(),
            flushes: 0,
            overreport,
        };
        blocking::connect_until(
            stream,
            straumr_ws::Destination::new("example.com", "/").unwrap(),
            &client,
            &cutoff(straumr_base::time::Timeout::Off),
        )
    };
    let (mut ws, _) = connect(None).unwrap();
    let mut request = Vec::new();
    ClientHandshake::with_nonce(*b"the sample nonce")
        .write_request(
            straumr_ws::Destination::new("example.com", "/").unwrap(),
            &mut request,
        )
        .unwrap();
    assert_eq!(ws.get_mut().flushes, 2);
    assert_eq!(ws.get_mut().output, request);
    for transfer in [Transfer::Write, Transfer::Read] {
        let Error::Io(error) = connect(Some(transfer)).unwrap_err() else {
            panic!("expected a transport count error");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        let count = error.get_ref().unwrap().downcast_ref::<BadCount>().unwrap();
        assert_eq!(count.transfer, transfer);
        assert_eq!(count.reported, count.offered + 1);
        if transfer == Transfer::Write {
            assert_eq!(count.offered, request.len());
        }
    }
}

#[test]
fn one_shot_and_incremental_agree_at_every_interim_and_final_cut() {
    let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
    for (wire, switches) in cases() {
        let end = wire.len() - 4;
        let mut opening = sample_opening(ClientHandshake::with_nonce(*b"the sample nonce"));
        for cut in 0..end {
            assert_eq!(handshake.verify_head(&wire[..cut]), Ok(None), "cut {cut}");
            if let Some(byte) = cut.checked_sub(1) {
                opening = more(opening.feed(&wire[byte..cut]).unwrap());
            }
            // In two pieces, and the second has the rest of all.
            let opening = sample_opening(ClientHandshake::with_nonce(*b"the sample nonce"));
            let opening = more(opening.feed(&wire[..cut]).unwrap());
            match opening.feed(&wire[cut..]) {
                Ok(Fed::Done(opened)) if switches => {
                    assert_eq!(opened.leftover, &wire[end..]);
                    assert!(opened.protocol.is_none());
                }
                Err(NotOpened::Refused(reply)) if !switches => {
                    assert_refused(Error::Refused(reply));
                }
                other => panic!("cut {cut}: {other:?}"),
            }
        }
        match opening.feed(&wire[end - 1..end]) {
            Ok(Fed::Done(opened)) if switches => {
                assert_eq!(opened.leftover, b"");
                assert!(opened.protocol.is_none());
            }
            Err(NotOpened::Refused(reply)) if !switches => assert_refused(Error::Refused(reply)),
            other => panic!("{other:?}"),
        }
        let (answer, consumed) = handshake.verify_head(&wire).unwrap().unwrap();
        assert_eq!(consumed, end);
        match answer {
            OpeningResponse::Opened { protocol } => {
                assert!(switches);
                assert_eq!(protocol, None);
                assert_eq!(&wire[consumed..], b"\x81\x02hi");
            }
            OpeningResponse::Refused(reply) => {
                assert!(!switches);
                assert_eq!(&wire[consumed..], b"body");
                assert_refused(Error::Refused(reply));
            }
        }
    }
}

#[test]
fn refusal_keeps_order_case_and_bytes_without_disclosing_values() {
    let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
    let wire = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: first\r\nwww-authenticate: second\r\nSet-Cookie: secret\xff\r\nX-Empty:\r\n\r\n";
    let fields = [
        ("WWW-Authenticate", &b"first"[..]),
        ("www-authenticate", b"second"),
        ("Set-Cookie", b"secret\xff"),
        ("X-Empty", b""),
    ];
    let (answer, len) = handshake.verify_head(wire).unwrap().unwrap();
    assert_eq!(len, wire.len());
    assert_eq!(
        handshake.verify(straumr_http_core::status::EARLY_HINTS, fields),
        Ok(None)
    );
    assert_eq!(
        handshake
            .verify(straumr_http_core::status::UNAUTHORIZED, fields)
            .unwrap()
            .as_ref(),
        Some(&answer)
    );
    let OpeningResponse::Refused(reply) = answer else {
        panic!("unexpected upgrade")
    };
    assert_eq!(reply.headers().collect::<Vec<_>>(), fields);
    assert_eq!(reply.header("WWW-AUTHENTICATE"), Some(&b"first"[..]));
    assert!(!format!("{reply:?}").contains("secret"));
    assert_eq!(reply.headers().collect::<Vec<_>>(), fields);
}

#[test]
fn incomplete_response_at_eof_and_failed_refusal_write() {
    let handshake = sample_options();
    let stream = Scripted(Cursor::new(INTERIM.to_vec()));
    let err = blocking::connect_until(
        stream,
        straumr_ws::Destination::new("example.com", "/").unwrap(),
        &handshake,
        &cutoff(straumr_base::time::Timeout::Off),
    )
    .unwrap_err();
    assert!(matches!(err, Error::Io(e) if e.kind() == std::io::ErrorKind::UnexpectedEof));

    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a\r\n\r\n")
        .unwrap();
    let stream = TimedSocket::new(listener.accept().unwrap().0).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let result = blocking::accept(stream);
    assert!(matches!(
        result,
        Err(Error::Request(straumr_ws::RequestRefusal::NotGet))
    ));
}

#[test]
fn test_blocking_opening_responses() {
    let handshake = sample_options();
    for (reply, switches) in cases() {
        let stream = Scripted(Cursor::new(reply));
        match blocking::connect_until(
            stream,
            straumr_ws::Destination::new("example.com", "/").unwrap(),
            &handshake,
            &cutoff(straumr_base::time::Timeout::Off),
        ) {
            Ok((mut ws, _)) if switches => assert_eq!(ws.read().unwrap(), Message::text("hi")),
            Err(error) if !switches => assert_refused(error),
            _ => panic!("unexpected handshake outcome"),
        }
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_tokio_opening_responses() {
    use tokio::io::AsyncWriteExt;

    let handshake = sample_options();
    for (reply, switches) in cases() {
        let (client, mut server) = tokio::io::duplex(4096);
        server.write_all(&reply).await.unwrap();
        match straumr_ws::tokio::connect_with(
            client,
            straumr_ws::Destination::new("example.com", "/").unwrap(),
            &handshake,
        )
        .await
        {
            Ok((mut ws, _)) if switches => {
                assert_eq!(ws.recv().await.unwrap().unwrap(), Message::text("hi"));
            }
            Err(error) if !switches => assert_refused(error),
            _ => panic!("unexpected handshake outcome"),
        }
    }
}

#[test]
fn test_tcp_opening_deadline() {
    use std::net::{TcpListener, TcpStream};
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let stream = listener.accept().unwrap().0;
    let error = blocking::accept_until(
        TimedSocket::new(stream).unwrap(),
        straumr_ws::ServerOpening::new(),
        &straumr_ws::AcceptPolicy::new(),
        &cutoff(std::time::Duration::ZERO),
    )
    .err()
    .unwrap();
    assert!(error.is_timeout());
    assert_eq!(
        error.interruption(),
        Some(straumr_ws::Interruption {
            resume: straumr_ws::Resume::RestartOpening,
            cause: straumr_ws::InterruptionCause::Timeout
        })
    );
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn test_tokio_opening_deadline() {
    use std::time::Duration;
    use tokio::time::Instant;

    let (server, _client) = tokio::io::duplex(4096);
    let (start, limit) = (Instant::now(), Duration::from_secs(2));
    let error = straumr_ws::tokio::accept_until(
        server,
        straumr_ws::ServerOpening::new(),
        &straumr_ws::AcceptPolicy::new(),
        &within(limit),
    )
    .await
    .err()
    .unwrap();
    assert!(error.is_timeout());
    assert_eq!(
        error.interruption(),
        Some(straumr_ws::Interruption {
            resume: straumr_ws::Resume::RestartOpening,
            cause: straumr_ws::InterruptionCause::Timeout
        })
    );
    assert!(start.elapsed() >= limit);
}

/// The system gave up on the connection, with all of the time left.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_dead_stream_is_not_the_deadline_of_the_opening() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Whether writes work.
    struct Dead(bool);
    fn dead<T>() -> Poll<io::Result<T>> {
        Poll::Ready(Err(ErrorKind::TimedOut.into()))
    }
    impl AsyncRead for Dead {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            dead()
        }
    }
    impl AsyncWrite for Dead {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.0 {
                return Poll::Ready(Ok(bytes.len()));
            }
            dead()
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let deadline = within(Duration::from_secs(60));
    let handshake = sample_options();
    let mut errors = Vec::new();
    for writes in [false, true] {
        let stream = Dead(writes);
        let result = straumr_ws::tokio::connect_until(
            stream,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        errors.extend(result.await.err());
    }
    let policy = straumr_ws::AcceptPolicy::new();
    let result = straumr_ws::tokio::accept_until(
        Dead(true),
        straumr_ws::ServerOpening::new(),
        &policy,
        &deadline,
    );
    errors.extend(result.await.err());
    assert_eq!(errors.len(), 3);
    for error in errors {
        assert!(!error.is_timeout(), "{error:?}");
        let Error::Io(error) = error else {
            panic!("{error:?}")
        };
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted);
        let timeout = straumr_host::stream::ended_by(&error).unwrap();
        assert_eq!(timeout.kind(), ErrorKind::TimedOut);
    }
}

#[cfg(feature = "tokio")]
fn within(limit: std::time::Duration) -> straumr_ws::Cutoff {
    let clock = std::sync::Arc::new(straumr_ws::tokio::TokioClock::current());
    straumr_ws::Cutoff::after(clock, limit)
}

/// The other end is in the middle of its opening by then, most likely.
fn meanwhile() {
    // real-time: nothing tells that it waits at the socket. If not, a test shows less.
    std::thread::sleep(std::time::Duration::from_millis(50));
}

/// Only the deadline counts, also one that never comes, and what the socket had is back after it.
#[test]
fn an_opening_by_a_deadline_passes_over_the_timeouts() {
    use std::{
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let server = thread::spawn(move || {
        let stream = listener.accept().unwrap().0;
        meanwhile();
        blocking::accept(TimedSocket::new(stream).unwrap()).unwrap()
    });
    let mut client = TimedSocket::new(client).unwrap();
    client.set_read_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    client.set_write_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
    let handshake = ClientHandshake::template();
    let (mut ws, _) = blocking::connect_until(
        client,
        straumr_ws::Destination::new("localhost", "/").unwrap(),
        &handshake,
        &cutoff(straumr_base::time::Timeout::Off),
    )
    .unwrap();
    assert!(ws.read().unwrap_err().is_timeout());
    assert_eq!(
        ws.get_ref().write_timeout(),
        straumr_base::time::Timeout::After(Duration::ZERO)
    );
    drop(straumr_test_support::joined(
        "the server",
        straumr_test_support::patience(),
        server,
    ));
}

/// The last instants of the clock, in both drivers. The opening is late, so
/// its wait is armed.
#[test]
fn test_opening_deadline_can_be_the_last_instant() {
    use std::{
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let huge = Duration::MAX - Duration::from_nanos(1);
    let last = cutoff(huge);
    let peer = thread::spawn(move || {
        for _ in 0..2 {
            let stream = TimedSocket::new(TcpStream::connect(addr).unwrap()).unwrap();
            meanwhile();
            blocking::connect(
                stream,
                straumr_ws::Destination::new("localhost", "/").unwrap(),
            )
            .unwrap();
        }
    });
    let policy = straumr_ws::AcceptPolicy::new();
    let stream = listener.accept().unwrap().0;
    blocking::accept_until(
        TimedSocket::new(stream).unwrap(),
        straumr_ws::ServerOpening::new(),
        &policy,
        &last,
    )
    .unwrap();
    let stream = listener.accept().unwrap().0;
    #[cfg(not(feature = "tokio"))]
    blocking::accept_until(
        TimedSocket::new(stream).unwrap(),
        straumr_ws::ServerOpening::new(),
        &policy,
        &last,
    )
    .unwrap();
    #[cfg(feature = "tokio")]
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            stream.set_nonblocking(true).unwrap();
            let stream = tokio::net::TcpStream::from_std(stream).unwrap();
            straumr_ws::tokio::accept_until(
                stream,
                straumr_ws::ServerOpening::new(),
                &policy,
                &within(huge),
            )
            .await
            .unwrap();
        });
    straumr_test_support::joined("the peer", straumr_test_support::patience(), peer);
}

/// A deadline days away is waited for in steps, without starting over.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn test_tokio_opening_survives_the_steps_of_its_wait() {
    let (server, mut client) = tokio::io::duplex(4096);
    let deadline = within(straumr_base::time::MAX_WAIT * 3);
    let request = b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    let policy = straumr_ws::AcceptPolicy::new();
    let accept = straumr_ws::tokio::accept_until(
        server,
        straumr_ws::ServerOpening::new(),
        &policy,
        &deadline,
    );
    let send = async {
        use tokio::io::AsyncWriteExt;
        client.write_all(&request[..40]).await.unwrap();
        straumr_test_support::paused::pass(straumr_base::time::MAX_WAIT * 2).await;
        client.write_all(&request[40..]).await.unwrap();
        client
    };
    let (accepted, _client) = straumr_test_support::join_woken!(accept, send);
    accepted.unwrap();
    assert!(!deadline.expired());
}

#[test]
fn test_opening_response_budget_is_cumulative() {
    use straumr_ws::ResponseRejected;
    const MOST: usize = ClientHandshake::DEFAULT_MAX_RESPONSE_HEAD;
    let handshake = || ClientHandshake::with_nonce(*b"the sample nonce");

    let filler = b"HTTP/1.1 100 Continue\r\nX-Pad: ";
    let mut large = filler.to_vec();
    large.resize(MOST - 10, b'x');
    large.extend_from_slice(b"\r\n\r\n");
    let interim = large.len();
    large.extend_from_slice(SWITCH);
    assert!(matches!(
        handshake().verify_head(&large),
        Err(ResponseRejected::HeadTooLarge(_))
    ));
    let too_large = |opening: ClientOpening| {
        let opening = more(opening.feed(&large[..interim]).unwrap());
        let answer = opening.feed(&large[interim..]);
        matches!(
            answer,
            Err(NotOpened::Response(ResponseRejected::HeadTooLarge(_)))
        )
    };
    assert!(too_large(sample_opening(handshake())));
    let raised = || handshake().try_with_max_response_head(large.len()).unwrap();
    assert!(raised().verify_head(&large).unwrap().is_some());
    let opening = more(sample_opening(raised()).feed(&large[..interim]).unwrap());
    let opened = opening.feed(&large[interim..]).unwrap().done().unwrap();
    assert_eq!(opened.leftover, b"\x81\x02hi");
    let small = handshake().try_with_max_response_head(1000).unwrap();
    assert!(matches!(
        sample_opening(small).feed(&large),
        Err(NotOpened::Response(ResponseRejected::HeadTooLarge(_)))
    ));
}

/// The refusal of a website, with its policy and cookies, is a refusal.
#[test]
fn a_large_refusal_is_read_up_to_the_budget() {
    use straumr_ws::ResponseRejected;
    let refusal = |len: usize| {
        let mut wire = b"HTTP/1.1 403 Forbidden\r\nContent-Security-Policy: ".to_vec();
        wire.resize(len - 4, b'p');
        wire.extend_from_slice(b"\r\n\r\n");
        wire
    };
    let default = sample_options();
    let raised = default.clone().try_with_max_response_head(100_000).unwrap();
    for (handshake, most) in [(default, 64 * 1024), (raised, 100_000)] {
        let connect = |wire| {
            let stream = Scripted(Cursor::new(wire));
            blocking::connect_until(
                stream,
                straumr_ws::Destination::new("example.com", "/").unwrap(),
                &handshake,
                &cutoff(straumr_base::time::Timeout::Off),
            )
            .unwrap_err()
        };
        assert!(matches!(connect(refusal(most)), Error::Refused(r) if r.status() == 403));
        let error = connect(refusal(most + 1));
        assert!(matches!(
            error,
            Error::Response(ResponseRejected::HeadTooLarge(_))
        ));
        assert_eq!(
            error.to_string(),
            "the server's answer is larger than this client reads"
        );
    }
}

/// The drivers go by the opening that they get, by its budget and its number, however the request is cut.
#[test]
fn a_server_reads_a_large_request_if_it_is_told_to() {
    use straumr_ws::{AcceptPolicy, ConnectionId, RequestRefusal, ServerOpening};
    let accept = |opening: ServerOpening| {
        let id = opening.connection();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let client = std::thread::spawn(move || {
            let cookie = [b'c'; 40_000];
            let handshake = ClientHandshake::template()
                .try_with_max_request_head(50_000)
                .unwrap()
                .with_header("cookie", &cookie)
                .unwrap();
            let stream = TimedSocket::new(stream).unwrap();
            blocking::connect_with(
                stream,
                straumr_ws::Destination::new("localhost", "/").unwrap(),
                &handshake,
            )
            .map(drop)
        });
        let stream = TimedSocket::new(listener.accept().unwrap().0).unwrap();
        let end = cutoff(straumr_test_support::patience());
        let accepted = blocking::accept_until(stream, opening, &AcceptPolicy::new(), &end)
            .map(|(_, request)| assert_eq!(request.connection(), id));
        (
            accepted,
            straumr_test_support::joined("the client", straumr_test_support::patience(), client),
        )
    };
    let raised = ServerOpening::try_new(ConnectionId::next(), 50_000).unwrap();
    let (server, client) = accept(raised);
    server.unwrap();
    client.unwrap();
    let (server, client) = accept(ServerOpening::new());
    assert!(matches!(
        server,
        Err(Error::Request(RequestRefusal::HeadTooLarge(_)))
    ));
    assert!(matches!(client, Err(Error::Refused(r)) if r.status() == 431));
}

#[test]
fn an_opening_by_a_deadline_leaves_the_options_of_the_socket_alone() {
    use std::{
        net::{TcpListener, TcpStream},
        time::Duration,
    };

    for accepting in [true, false] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        #[expect(clippy::disallowed_methods, reason = "the peer is held here")]
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap(); // held-peer
        let observer = stream.try_clone().unwrap();
        // Somebody else changes one while the opening waits.
        let changed = Some(Duration::from_secs(5));
        let peer = std::thread::spawn(move || {
            meanwhile();
            #[expect(clippy::disallowed_methods, reason = "this thread has both ends")]
            observer.set_read_timeout(changed).unwrap(); // held-peer
            let request = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
            peer.write_all(if accepting { request } else { REFUSAL })
                .unwrap();
            (observer, peer)
        });
        let deadline = cutoff(Duration::from_secs(60));
        if accepting {
            let error = blocking::accept_until(
                TimedSocket::new(stream).unwrap(),
                straumr_ws::ServerOpening::new(),
                &straumr_ws::AcceptPolicy::new(),
                &deadline,
            )
            .err()
            .unwrap();
            assert!(matches!(error, Error::Request(_)));
        } else {
            let handshake = sample_options();
            let error = blocking::connect_until(
                TimedSocket::new(stream).unwrap(),
                straumr_ws::Destination::new("localhost", "/").unwrap(),
                &handshake,
                &deadline,
            )
            .err()
            .unwrap();
            assert_refused(error);
        }
        let (observer, _peer) =
            straumr_test_support::joined("the peer", straumr_test_support::patience(), peer);
        assert_eq!(observer.read_timeout().unwrap(), changed);
        assert_eq!(
            observer.write_timeout().unwrap(),
            Some(Duration::from_secs(3))
        );
    }
}

#[test]
fn client_opening_consumes_deltas_and_transfers_the_connection() {
    use straumr_ws::{Event, Limits, Role};

    let template = ClientHandshake::template()
        .with_protocols(&["chat"])
        .unwrap()
        .with_connection(ConnectionOptions::new().with_limits(Limits::new().with_max_message(512)));
    let source = straumr_base::entropy::entropy_source(|dest| {
        if dest.len() == 16 {
            dest.copy_from_slice(b"the sample nonce");
        } else {
            dest.fill(0x73);
        }
        Ok(())
    });
    let mut opening = ClientOpening::with_entropy(
        &template,
        straumr_ws::Destination::new("example.com", "/chat").unwrap(),
        source,
    )
    .unwrap();
    let (request, len) = straumr_ws::ServerHandshake::from_head(opening.request())
        .unwrap()
        .unwrap();
    assert_eq!(len, opening.request().len());
    assert_eq!(request.target(), "/chat");
    let policy = straumr_ws::AcceptPolicy::new()
        .with_protocols(&["chat"])
        .unwrap();
    let mut reply = INTERIM.to_vec();
    policy.check(&request).unwrap().write_response(&mut reply);
    for byte in &reply[..reply.len() - 1] {
        opening = more(opening.feed(std::slice::from_ref(byte)).unwrap());
    }
    let tail = b"\n\x81\x02hi";
    let opened = opening.feed(tail).unwrap().done().unwrap();
    assert_eq!(opened.leftover, &tail[1..]);
    assert_eq!(opened.protocol.as_deref(), Some("chat"));
    let mut connection = opened.connection;
    assert_eq!(connection.role(), Role::Client);
    assert_eq!(connection.limits().max_message(), 512);
    connection.feed_all(opened.leftover);
    assert!(matches!(connection.poll(), Ok(Event::Text("hi"))));
    connection.send_text("ok").unwrap();
    assert_eq!(&connection.output()[2..6], &[0x73; 4]);
}

#[test]
fn client_opening_terminal_results_and_budget() {
    use straumr_ws::ResponseRejected;
    const MOST: usize = ClientHandshake::DEFAULT_MAX_RESPONSE_HEAD;

    let new = || sample_opening(ClientHandshake::with_nonce(*b"the sample nonce"));
    let refused = more(new().feed(INTERIM).unwrap());
    let Err(NotOpened::Refused(reply)) = refused.feed(REFUSAL) else {
        panic!("it was refused")
    };
    assert_refused(Error::Refused(reply));
    assert!(matches!(
        new().feed(b"HTTP/1.1 999\r\n\r\n"),
        Err(NotOpened::Response(ResponseRejected::HttpHead(
            straumr_http_core::HttpRule::InvalidStatus
        )))
    ));
    let large = more(new().feed(INTERIM).unwrap());
    let mut wire = b"HTTP/1.1 403\r\nX: ".to_vec();
    wire.resize(MOST - INTERIM.len(), b'a');
    assert!(matches!(
        large.feed(&wire),
        Err(NotOpened::Response(ResponseRejected::HeadTooLarge(_)))
    ));
    let mut wire = SWITCH.to_vec();
    wire.resize(4 * MOST, 0);
    let opened = new().feed(&wire).unwrap().done().unwrap();
    assert!(std::ptr::eq(opened.leftover, &wire[SWITCH.len() - 4..]));

    use std::sync::atomic::{AtomicUsize, Ordering};
    use straumr_base::entropy::{EntropyError, entropy_source};
    for fail_at in 0..2 {
        let draws = AtomicUsize::new(0);
        let source = entropy_source(move |dest| {
            if draws.fetch_add(1, Ordering::Relaxed) == fail_at {
                return Err(EntropyError::Unavailable);
            }
            dest.fill(1);
            Ok(())
        });
        let result = ClientOpening::with_entropy(
            &ClientHandshake::template(),
            straumr_ws::Destination::new("x", "/").unwrap(),
            source,
        );
        assert!(matches!(
            result,
            Err(straumr_ws::PreparationError::Setup(
                EntropyError::Unavailable
            ))
        ));
    }
}

/// The answer has a second from the failure, and no more than the opening has.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn failed_opening_write_waits_a_second_for_the_answer() {
    use straumr_host::stream::LAST_ANSWER_TIME as SECOND;
    use tokio::io::{AsyncWriteExt, duplex, join, split};
    use tokio::time::{Duration, Instant};

    #[derive(PartialEq)]
    enum End {
        Refused,
        Broken,
        TimedOut,
    }
    let handshake = sample_options();
    let minute = Duration::from_secs(60);
    let halves = REFUSAL.split_at(20);
    let cases: [(&[&[u8]], Duration, End, Duration); 5] = [
        (&[REFUSAL], minute, End::Refused, Duration::ZERO),
        (&[halves.0, halves.1], minute, End::Refused, SECOND * 2 / 5),
        // What is no final answer gives it no more time.
        (&[INTERIM; 9], minute, End::Broken, SECOND),
        (&[INTERIM, SWITCH], minute, End::Broken, SECOND * 2 / 5),
        (&[INTERIM; 9], SECOND / 2, End::TimedOut, SECOND / 2),
    ];
    for (reply, limit, end, took) in cases {
        let (client, mut server) = duplex(4096);
        let (reader, _writer) = split(client);
        let (writer, peer) = duplex(1);
        drop(peer);
        let deadline = within(limit);
        let stream = join(reader, writer);
        let opening = straumr_ws::tokio::connect_until(
            stream,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        let start = Instant::now();
        let answer = async {
            for part in reply {
                server.write_all(part).await.unwrap();
                straumr_test_support::paused::pass(SECOND * 2 / 5).await;
            }
            std::future::pending::<()>().await;
        };
        let error = tokio::select! {
            // By its own wakes, and not by those of the answer.
            opened = straumr_test_support::when_woken(opening) => opened.unwrap_err(),
            () = answer => unreachable!(),
        };
        assert_eq!(start.elapsed(), took);
        match end {
            End::Refused => assert_refused(error),
            End::Broken => {
                assert!(
                    matches!(error, Error::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe)
                );
            }
            End::TimedOut => assert!(error.is_timeout()),
        }
    }
}

/// TLS can find out in a read that it has lost its output.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn a_loss_beside_a_read_is_a_failed_write() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    struct Lost(&'static [u8], ErrorKind);
    impl AsyncRead for Lost {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let kind = self.1;
            straumr_host::stream::say_loss(|| kind.into());
            if self.0.is_empty() {
                return Poll::Pending;
            }
            buf.put_slice(std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Lost {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let handshake = sample_options();
    let second = straumr_host::stream::LAST_ANSWER_TIME;
    let (reset, aborted) = (ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted);
    for (reply, wait, says, told) in [
        (REFUSAL, std::time::Duration::ZERO, reset, reset),
        // Nothing can be sent on it.
        (SWITCH, std::time::Duration::ZERO, reset, reset),
        (INTERIM, second, reset, reset),
        (b"", second, reset, reset),
        // What the stream calls a timeout is its end, and not that of the time for the opening.
        (b"", second, ErrorKind::TimedOut, aborted),
        (b"", second, ErrorKind::WouldBlock, aborted),
    ] {
        let start = tokio::time::Instant::now();
        let opened = straumr_ws::tokio::connect_with(
            Lost(reply, says),
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
        );
        let error = opened.await.unwrap_err();
        assert_eq!(start.elapsed(), wait);
        if reply == REFUSAL {
            assert_refused(error);
        } else {
            assert!(!error.is_timeout());
            assert!(matches!(error, Error::Io(e) if e.kind() == told));
        }
    }
}

/// The end of the input that comes with the loss is the end of the wait. The stream has nothing more
/// to say, and need not repeat that.
#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn an_opening_that_has_ended_both_ways_waits_for_nothing() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// What it still has to give, and whether it has ended.
    struct Ends(&'static [u8], bool);
    impl AsyncRead for Ends {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            assert!(!self.1, "it is read past its end");
            straumr_host::stream::say_loss(|| ErrorKind::BrokenPipe.into());
            self.1 = self.0.is_empty();
            buf.put_slice(std::mem::take(&mut self.0));
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Ends {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let handshake = sample_options();
    for reply in [b"", INTERIM] {
        let start = tokio::time::Instant::now();
        let stream = Ends(reply, false);
        let opened = straumr_ws::tokio::connect_with(
            stream,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
        )
        .await;
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
        assert!(matches!(opened, Err(Error::Io(e)) if e.kind() == ErrorKind::BrokenPipe));
    }
}

/// The time of the opening can run out while the driver is at work, and then nobody has looked at
/// it before the search for an answer is over.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn an_opening_that_is_out_of_time_says_so_behind_a_failed_write() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
        time::Duration,
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// The write takes so long and fails, and the read takes so long and gives the end.
    struct Slow(
        std::sync::Arc<straumr_test_support::HandClock>,
        [Duration; 2],
    );
    impl AsyncRead for Slow {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0.advance(self.1[1]);
            Poll::Ready(Ok(()))
        }
    }
    impl AsyncWrite for Slow {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.advance(self.1[0]);
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let handshake = sample_options();
    let limit = Duration::from_millis(700);
    let half = limit / 2;
    for (took, late) in [
        ([half, Duration::ZERO], false),
        ([limit, Duration::ZERO], true),
        ([limit * 2, Duration::ZERO], true),
        ([Duration::ZERO, half], false),
        ([half, half], true),
        ([half, limit], true),
    ] {
        let clock = straumr_test_support::HandClock::new();
        let deadline = straumr_ws::Cutoff::after(clock.handle(), limit);
        let stream = Slow(clock, took);
        let opening = straumr_ws::tokio::connect_until(
            stream,
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        let error = opening.await.map(drop).unwrap_err();
        assert_eq!(error.is_timeout(), late, "{error:?}");
        if !late {
            assert!(matches!(error, Error::Io(e) if e.kind() == ErrorKind::BrokenPipe));
        }
    }
}

/// A read that was put off or interrupted has not said that there is no answer. One that says
/// nothing else does not keep the failure back for longer.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn failed_opening_write_searches_past_reads_that_say_nothing() {
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    /// Whether each read in turn is interrupted, and not put off, and how many there are.
    /// The time is over once many have been made.
    struct Broken(
        &'static [bool],
        usize,
        std::sync::Arc<straumr_test_support::HandClock>,
    );
    impl AsyncRead for Broken {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.1 == 0 {
                buf.put_slice(REFUSAL);
                return Poll::Ready(Ok(()));
            }
            self.1 -= 1;
            if usize::MAX - self.1 == 1000 {
                self.2.advance(straumr_host::stream::LAST_ANSWER_TIME);
            }
            if self.0[self.1 % self.0.len()] {
                Poll::Ready(Err(ErrorKind::Interrupted.into()))
            } else {
                straumr_host::stream::come_again(cx)
            }
        }
    }
    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(io::Error::new(ErrorKind::BrokenPipe, "write")))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }

    let handshake = sample_options();
    for how in [&[false][..], &[true], &[false, true]] {
        for (times, found) in [(3, true), (usize::MAX, false)] {
            let clock = straumr_test_support::HandClock::new();
            let never = straumr_ws::Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off);
            let stream = Broken(how, times, clock);
            let opening = straumr_ws::tokio::connect_until(
                stream,
                straumr_ws::Destination::new("a.test", "/").unwrap(),
                &handshake,
                &never,
            );
            let error = opening.await.unwrap_err();
            if found {
                assert_refused(error);
            } else {
                assert!(
                    matches!(error, Error::Io(e) if e.to_string() == "write"),
                    "{how:?}"
                );
            }
        }
    }
}

/// A connection with an answer that the system has received, and that the
/// reactor has not been polled for. The server's end has to be kept.
#[cfg(feature = "tokio")]
fn answered_unheard() -> (tokio::net::TcpStream, std::net::TcpStream) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let mut server = listener.accept().unwrap().0;
    server.write_all(REFUSAL).unwrap();
    // This waits for it.
    assert_ne!(client.peek(&mut [0]).unwrap(), 0);
    client.set_nonblocking(true).unwrap();
    (tokio::net::TcpStream::from_std(client).unwrap(), server)
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn failed_opening_write_finds_a_reply_before_the_reactor_does() {
    use tokio::io::{duplex, join, split};

    let handshake = sample_options();
    let (writer, peer) = duplex(1);
    drop(peer);
    let (client, _server) = answered_unheard();
    let (reader, _writer) = split(client);
    let stream = join(reader, writer);
    let error = straumr_ws::tokio::connect_with(
        stream,
        straumr_ws::Destination::new("a.example", "/").unwrap(),
        &handshake,
    )
    .await
    .unwrap_err();
    assert_refused(error);
}

#[cfg(all(feature = "dial", feature = "tokio"))]
#[tokio::test]
async fn failed_opening_write_finds_a_reply_through_the_dialler() {
    use futures_lite::{AsyncRead, AsyncWrite};
    use std::{
        io::{self, ErrorKind},
        pin::Pin,
        task::{Context, Poll, ready},
    };
    use straumr_dial::{Connect, Connector, HttpProtocol, Target, Transport};
    use straumr_ws::{DialError, Dialer};

    struct Broken {
        socket: tokio::net::TcpStream,
        _server: std::net::TcpStream,
    }
    impl AsyncRead for Broken {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let mut buf = tokio::io::ReadBuf::new(buf);
            let socket = Pin::new(&mut self.get_mut().socket);
            ready!(tokio::io::AsyncRead::poll_read(socket, cx, &mut buf))?;
            Poll::Ready(Ok(buf.filled().len()))
        }
    }
    impl AsyncWrite for Broken {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct Answered;
    impl Connector for Answered {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async {
                let (socket, _server) = answered_unheard();
                let broken = Broken { socket, _server };
                Ok(Transport::origin(broken, HttpProtocol::Http1))
            })
        }
    }
    let dialer = Dialer::new().with_connector(std::sync::Arc::new(Answered));
    let error = straumr_ws::tokio::dial("ws://a.example/", &ClientHandshake::template(), &dialer)
        .await
        .unwrap_err();
    assert!(
        matches!(&error.reason, DialError::Refused(reply) if reply.status() == 503),
        "{error:?}"
    );
}

#[cfg(feature = "dial")]
#[test]
fn failed_opening_write_preserves_the_diallers_tls_peer() {
    use std::io::{self, ErrorKind};
    use straumr_dial::{Connect, Connector, HttpProtocol, Target, TlsPeer, Transport};
    use straumr_tls::tls::{AlertDescription, Error as TlsError};
    use straumr_ws::{DialError, Dialer};

    /// The request does not get out, and behind that lies the reason.
    struct Rejecting;
    impl Read for Rejecting {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            let alert = TlsError::AlertReceived(AlertDescription::CertificateRequired);
            Err(io::Error::new(ErrorKind::InvalidData, alert))
        }
    }
    impl Write for Rejecting {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(ErrorKind::ConnectionReset.into())
        }
    }
    struct Alert;
    impl Connector for Alert {
        fn connect(&self, _: Target) -> Connect<'_> {
            Box::pin(async {
                let stream = futures_lite::io::AssertAsync::new(Rejecting);
                Ok(Transport::origin_tls(stream, HttpProtocol::Http1, None))
            })
        }
    }
    let dialer = Dialer::new().with_connector(std::sync::Arc::new(Alert));
    let error =
        blocking::dial("wss://a.example/", &ClientHandshake::template(), &dialer).unwrap_err();
    assert!(matches!(error.reason, DialError::Tls(_)), "{error:?}");
    assert!(matches!(
        error.reason.tls(),
        Some((
            TlsPeer::Origin,
            TlsError::AlertReceived(AlertDescription::CertificateRequired)
        ))
    ));
}

/// The server says nothing. Whichever is first ends the wait, the deadline or the timeout of the
/// stream.
#[test]
fn an_opening_over_any_stream_has_the_deadline_and_the_timeouts() {
    use std::time::{Duration, Instant};
    let short = Duration::from_millis(50);
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let handshake = sample_options();
    for (timeout, deadline) in [(None, Some(short)), (Some(short), None)] {
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut stream = TimedSocket::new(stream).unwrap();
        stream.set_read_timeout(timeout.map_or(straumr_base::time::Timeout::Off, Into::into));
        let start = Instant::now();
        let deadline = cutoff(deadline.map_or(straumr_base::time::Timeout::Off, Into::into));
        let opened = blocking::connect_until(
            blocking::Untimed(stream),
            straumr_ws::Destination::new("a.example", "/").unwrap(),
            &handshake,
            &deadline,
        );
        assert!(opened.unwrap_err().is_timeout());
        assert!(start.elapsed() >= short);
    }
}

fn sample_options() -> straumr_ws::ClientOptions {
    ClientHandshake::template().with_entropy(straumr_base::entropy::entropy_source(|bytes| {
        if bytes.len() == 16 {
            bytes.copy_from_slice(b"the sample nonce");
        } else {
            bytes.fill(7);
        }
        Ok(())
    }))
}

#[test]
fn test_request_size_is_checked_before_cloning_or_entropy() {
    use straumr_ws::ConfigError::RequestTooLarge;
    let options = ClientHandshake::template()
        .with_header("cookie", &[b'a'; 256])
        .unwrap();
    assert!(matches!(
        options.try_with_max_request_head(256),
        Err(RequestTooLarge { limit: 256, .. })
    ));
    let small = ClientHandshake::template()
        .try_with_max_request_head(256)
        .unwrap();
    assert!(matches!(
        small.clone().with_header("cookie", &[b'a'; 256]),
        Err(RequestTooLarge { limit: 256, .. })
    ));
    let source = straumr_base::entropy::entropy_source(|_| panic!("size precedes entropy"));
    let path = format!("/{}", "a".repeat(256));
    assert!(matches!(
        straumr_ws::ClientOpening::with_entropy(
            &small,
            straumr_ws::Destination::new("a", &path).unwrap(),
            source
        ),
        Err(straumr_ws::PreparationError::Config(RequestTooLarge {
            limit: 256,
            ..
        }))
    ));
}

#[test]
fn test_stream_options_draw_nonce_then_masks_each_time() {
    use std::sync::{Arc, Mutex};
    let draws = Arc::new(Mutex::new(Vec::new()));
    let observed = std::sync::Arc::clone(&draws);
    let options = ClientHandshake::template().with_entropy(straumr_base::entropy::entropy_source(
        move |bytes| {
            let mut log = observed.lock().unwrap();
            log.push(bytes.len());
            bytes.fill(u8::try_from(log.len()).unwrap());
            Ok(())
        },
    ));
    for _ in 0..2 {
        let stream = Scripted(Cursor::new(Vec::new()));
        assert!(
            blocking::connect_until(
                stream,
                straumr_ws::Destination::new("a", "/").unwrap(),
                &options,
                &cutoff(straumr_base::time::Timeout::Off)
            )
            .is_err()
        );
    }
    let log = draws.lock().unwrap();
    assert_eq!(log.len(), 4);
    assert_eq!(&log[..2], &log[2..]);
    assert_eq!(log[0], 16);
    assert!(log[1] > 16);
}

fn cutoff(time: impl Into<straumr_base::time::Timeout>) -> straumr_ws::Cutoff {
    straumr_ws::Cutoff::after(
        std::sync::Arc::clone(straumr_host::SystemClock::shared()),
        time,
    )
}
