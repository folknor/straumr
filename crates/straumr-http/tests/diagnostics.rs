#![cfg(all(feature = "high-level-client", feature = "blocking"))]
//! The observer is one for the whole process, so this has a test binary of its own.

use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpListener},
    sync::Mutex,
    thread,
    time::Duration,
};
use straumr_diagnostics::{Event, HttpCoding as Coding, HttpDecodeRejection as Cause};
use straumr_http::{BlockingClient, BlockingResponse, Config, ErrorKind, LimitKind, Request};
use straumr_test_support::Peer;

const LIMIT: Duration = Duration::from_secs(10);

/// Serve one response with this content, and read it.
fn fetch(coding: &str, content: &[u8]) -> Option<(ErrorKind, u64)> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let length = content.len();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Length: {length}\r\n\r\n"
    );
    let reply = [head.as_bytes(), content].concat();
    let server = thread::spawn(move || {
        let mut peer = Peer::accept(&listener, LIMIT);
        let (mut request, mut byte) = (Vec::new(), [0]);
        while !request.ends_with(b"\r\n\r\n") {
            peer.read_exact(&mut byte).unwrap();
            request.push(byte[0]);
        }
        peer.write_all(&reply).unwrap();
        // Until the client hangs up, so that no reset discards the reply.
        drop(peer.shutdown(Shutdown::Write));
        drop(io::copy(&mut peer, &mut io::sink()));
    });
    let client = BlockingClient::new(Config {
        total_timeout: LIMIT,
        ..Config::default()
    });
    let read = client
        .send(Request::get(&url).unwrap())
        .and_then(BlockingResponse::bytes);
    drop(client);
    server.join().unwrap();
    read.err()
        .map(|error| (error.kind(), error.connection().unwrap()))
}

/// Each refused body is told once, with its coding and the reason that the error has.
#[test]
fn a_refused_coding_is_reported_once_with_its_reason() {
    static EVENTS: Mutex<Vec<Event>> = Mutex::new(Vec::new());
    straumr_diagnostics::set_observer(|event| {
        if matches!(
            event,
            Event::HttpDecodeRejected { .. } | Event::HttpInvariant { .. }
        ) {
            EVENTS.lock().unwrap().push(event);
        }
    })
    .unwrap();

    let window = ErrorKind::Limit(LimitKind::DecoderWindow);
    for (name, content, coding, cause, kind) in [
        (
            "gzip",
            &b"no gzip in here at all"[..],
            Coding::Gzip,
            Cause::Corrupt,
            ErrorKind::Decode,
        ),
        (
            "gzip",
            b"\x1f",
            Coding::Gzip,
            Cause::EndsEarly,
            ErrorKind::Decode,
        ),
        (
            "br",
            b"\x06x",
            Coding::Brotli,
            Cause::TrailingData,
            ErrorKind::Decode,
        ),
        // Zstd content is a series of frames, so a byte after one is the start of
        // a frame that was cut short.
        (
            "zstd",
            b"\x28\xb5\x2f\xfd\x20\0\x01\0\0x",
            Coding::Zstd,
            Cause::EndsEarly,
            ErrorKind::Decode,
        ),
        // A frame that names a dictionary, and one with a window of 32 MiB.
        (
            "zstd",
            b"\x28\xb5\x2f\xfd\x21\x05\0\x01\0\0",
            Coding::Zstd,
            Cause::DictionaryRequired,
            ErrorKind::Decode,
        ),
        (
            "zstd",
            b"\x28\xb5\x2f\xfd\0\x78\x01\0\0",
            Coding::Zstd,
            Cause::Window,
            window,
        ),
    ] {
        let (refused, connection) = fetch(name, content).unwrap();
        assert_eq!(refused, kind, "{coding:?} {cause:?}");
        let events = std::mem::take(&mut *EVENTS.lock().unwrap());
        let expected = [Event::HttpDecodeRejected {
            connection,
            coding,
            cause,
        }];
        assert!(events == expected, "{events:?}, expected {expected:?}");
    }
    // Content that is what it says, and content nobody decodes.
    let frame = b"\x28\xb5\x2f\xfd\x20\0\x01\0\0";
    assert_eq!(fetch("zstd", &frame.repeat(2)), None);
    assert_eq!(fetch("br", b"\x06"), None);
    assert_eq!(fetch("deflate", b"whatever"), None);
    assert!(EVENTS.lock().unwrap().is_empty());
}
