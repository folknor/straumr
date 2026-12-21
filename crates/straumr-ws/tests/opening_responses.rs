//! All clients read informational responses through the same bounded parser.

use std::io::{Cursor, Read, Write};

use straumr_ws::{ClientHandshake, Error, Message, blocking};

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

struct Scripted(Cursor<Vec<u8>>);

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
fn test_blocking_opening_responses() {
    let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
    for (reply, switches) in cases() {
        let stream = Scripted(Cursor::new(reply));
        match blocking::connect_with(stream, "example.com", "/", &handshake) {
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

    let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
    for (reply, switches) in cases() {
        let (client, mut server) = tokio::io::duplex(4096);
        server.write_all(&reply).await.unwrap();
        match straumr_ws::tokio::connect_with(client, "example.com", "/", &handshake).await {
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
    use std::{
        net::{TcpListener, TcpStream},
        time::Instant,
    };
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let _client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let stream = listener.accept().unwrap().0;
    let error =
        blocking::accept_tcp_until(stream, &straumr_ws::AcceptPolicy::new(), Instant::now())
            .err()
            .unwrap();
    assert!(error.is_timeout());
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn test_tokio_opening_deadline() {
    use std::time::Duration;
    use tokio::time::Instant;

    let (server, _client) = tokio::io::duplex(4096);
    let deadline = Instant::now() + Duration::from_secs(2);
    let error = straumr_ws::tokio::accept_until(server, &straumr_ws::AcceptPolicy::new(), deadline)
        .await
        .err()
        .unwrap();
    assert!(error.is_timeout());
    assert!(Instant::now() >= deadline);
}

#[test]
fn test_opening_response_budget_is_cumulative() {
    use straumr_ws::{HeadReadError, HeadReader, ResponseRejected, ServerHandshake};
    let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
    let mut reader = HeadReader::new();
    let ordinary = [INTERIM, SWITCH].concat();
    for end in 0..ordinary.len() - 4 {
        assert!(
            reader
                .client(&handshake, &ordinary[..end])
                .unwrap()
                .is_none()
        );
    }
    let (_, len) = reader.client(&handshake, &ordinary).unwrap().unwrap();
    assert_eq!(&ordinary[len..], b"\x81\x02hi");

    reader.reset();
    let filler = b"HTTP/1.1 100 Continue\r\nX-Pad: ";
    let mut large = filler.to_vec();
    large.resize(ServerHandshake::MAX_HEAD - 10, b'x');
    large.extend_from_slice(b"\r\n\r\n");
    assert!(reader.client(&handshake, &large).unwrap().is_none());
    large.extend_from_slice(SWITCH);
    assert_eq!(
        reader.client(&handshake, &large),
        Err(HeadReadError::Rejected(ResponseRejected::HeadTooLarge))
    );
}

#[test]
fn test_tcp_opening_restores_timeouts_after_refusal() {
    use std::{
        net::{TcpListener, TcpStream},
        time::{Duration, Instant},
    };

    for accepting in [true, false] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        stream.set_read_timeout(None).unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let observer = stream.try_clone().unwrap();
        let original = (
            stream.read_timeout().unwrap(),
            stream.write_timeout().unwrap(),
        );
        if accepting {
            peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .unwrap();
        } else {
            peer.write_all(REFUSAL).unwrap();
        }
        let deadline = Instant::now() + Duration::from_millis(500);
        if accepting {
            let error =
                blocking::accept_tcp_until(stream, &straumr_ws::AcceptPolicy::new(), deadline)
                    .err()
                    .unwrap();
            assert!(matches!(error, Error::Request(_)));
        } else {
            let handshake = ClientHandshake::with_nonce(*b"the sample nonce");
            let error = blocking::connect_tcp_until(stream, "localhost", "/", &handshake, deadline)
                .err()
                .unwrap();
            assert_refused(error);
        }
        assert_eq!(
            (
                observer.read_timeout().unwrap(),
                observer.write_timeout().unwrap()
            ),
            original
        );
    }
}
