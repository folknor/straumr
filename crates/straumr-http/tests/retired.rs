#![cfg(all(feature = "high-level-client", feature = "blocking"))]
//! The observer is one for the whole process, so this has a test binary of its own.

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Mutex, mpsc},
    thread,
    time::Duration,
};
use straumr_diagnostics::{Event, HttpFailure, HttpRetirement as Retirement};
use straumr_http::{BlockingClient, BlockingResponse, Config, ErrorKind, ProtocolPolicy, Request};
use straumr_test_support::Peer;

const LIMIT: Duration = Duration::from_secs(10);

fn frame(kind: u8, flags: u8, stream: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..].to_vec();
    data.extend_from_slice(&[kind, flags]);
    data.extend_from_slice(&stream.to_be_bytes());
    data.extend_from_slice(bytes);
    data
}

/// A request is answered, and then the peer says this to a connection that nobody
/// uses. No error of any request has it.
#[test]
fn a_connection_that_fails_while_idle_tells_why() {
    static EVENTS: Mutex<Option<mpsc::Sender<Event>>> = Mutex::new(None);
    straumr_diagnostics::set_observer(|event| {
        if matches!(event, Event::HttpConnectionRetired { .. })
            && let Some(events) = &*EVENTS.lock().unwrap()
        {
            // The test that waits for it may be gone.
            events.send(event).ok();
        }
    })
    .unwrap();

    for (last_words, reason, failure, code) in [
        // DATA belongs to a stream.
        (
            frame(0, 0, 0, &[]),
            Retirement::Failure,
            Some(HttpFailure::Protocol),
            None,
        ),
        (
            frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 11]),
            Retirement::GoAway,
            None,
            Some(11),
        ),
    ] {
        let (tx, events) = mpsc::channel();
        *EVENTS.lock().unwrap() = Some(tx);
        let (answered, idle) = mpsc::channel();
        let (seen, done) = mpsc::channel::<()>();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let mut peer = Peer::accept(&listener, LIMIT);
            peer.read_exact(&mut [0; 24]).unwrap();
            loop {
                let mut head = [0; 9];
                peer.read_exact(&mut head).unwrap();
                let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
                let mut payload = vec![0; usize::try_from(length).unwrap()];
                peer.read_exact(&mut payload).unwrap();
                // HEADERS
                if head[3] == 1 {
                    break;
                }
            }
            // SETTINGS, and `:status: 200` with the end of the stream.
            peer.write_all(&frame(4, 0, 0, &[])).unwrap();
            peer.write_all(&frame(1, 5, 1, &[0x88])).unwrap();
            idle.recv_timeout(LIMIT).unwrap();
            peer.write_all(&last_words).unwrap();
            // It stays, so that nothing else ends the connection.
            assert!(done.recv_timeout(LIMIT).is_err());
        });
        let client = BlockingClient::new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            total_timeout: LIMIT,
            ..Config::default()
        });
        let body = client
            .send(Request::get(&url).unwrap())
            .and_then(BlockingResponse::bytes)
            .unwrap();
        assert!(body.is_empty());
        answered.send(()).unwrap();
        let event = events.recv_timeout(LIMIT).unwrap();
        let Event::HttpConnectionRetired { connection, .. } = event else {
            unreachable!("{event:?}")
        };
        assert_ne!(connection, 0);
        let expected = Event::HttpConnectionRetired {
            connection,
            reason,
            failure,
            code,
        };
        assert!(event == expected, "{event:?}, expected {expected:?}");
        drop(seen);
        server.join().unwrap();
    }

    // A head that is refused is told here too, and not only to its caller. This one
    // has a length and chunks, by which others could cut the stream differently.
    let (tx, events) = mpsc::channel();
    *EVENTS.lock().unwrap() = Some(tx);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let mut peer = Peer::accept(&listener, LIMIT);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            peer.read_exact(&mut byte).unwrap();
            head.push(byte[0]);
        }
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
        peer.write_all(reply).unwrap();
        // The connection ends with it.
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    });
    let client = BlockingClient::new(Config {
        total_timeout: LIMIT,
        ..Config::default()
    });
    let error = client.send(Request::get(&url).unwrap()).err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert_eq!(
        events.recv_timeout(LIMIT).unwrap(),
        Event::HttpConnectionRetired {
            connection: error.connection().unwrap(),
            reason: Retirement::Failure,
            failure: Some(HttpFailure::Protocol),
            code: None,
        }
    );
    server.join().unwrap();
}
