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

use straumr_test_ws::line::{Blocking, Line};

fn scripted(reply: &[u8]) -> blocking::Untimed<Blocking> {
    blocking::Untimed(Blocking(Line::reply(reply)))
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
fn incomplete_response_at_eof_and_failed_refusal_write() {
    let handshake = sample_options();
    let stream = scripted(INTERIM);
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

fn check_opening(result: Result<Message, Error>, switches: bool) {
    if switches {
        assert_eq!(result.unwrap(), Message::text("hi"));
    } else {
        assert_refused(result.unwrap_err());
    }
}

#[test]
fn test_blocking_opening_responses() {
    for (reply, switches) in cases() {
        let result = blocking::connect_until(
            scripted(&reply),
            straumr_ws::Destination::new("example.com", "/").unwrap(),
            &sample_options(),
            &cutoff(straumr_base::time::Timeout::Off),
        )
        .and_then(|(mut ws, _)| ws.read());
        check_opening(result, switches);
    }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn test_tokio_opening_responses() {
    for (reply, switches) in cases() {
        let result = straumr_ws::tokio::connect_with(
            Line::reply(&reply),
            straumr_ws::Destination::new("example.com", "/").unwrap(),
            &sample_options(),
        )
        .await;
        let result = match result {
            Ok((mut ws, _)) => ws.recv().await.expect("message after switch"),
            Err(error) => Err(error),
        };
        check_opening(result, switches);
    }
}

#[cfg(feature = "tokio")]
fn within(limit: std::time::Duration) -> straumr_ws::Cutoff {
    let clock = std::sync::Arc::new(straumr_ws::tokio::TokioClock::try_current().unwrap());
    straumr_ws::Cutoff::after(clock, limit)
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
        let connect = |wire: Vec<u8>| {
            let stream = scripted(&wire);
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
        let stream = scripted(&[]);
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

mod deadlines;
mod failed_output;
mod parser;
