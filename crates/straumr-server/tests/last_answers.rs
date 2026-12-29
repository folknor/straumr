//! What a WebSocket on an upgraded TLS stream still hears once the server can send nothing.
#![cfg(feature = "tls")]
#[path = "support/bind.rs"]
mod bind;
use crate::bind::Loopback as _;
use std::{
    io::{ErrorKind, Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};
use straumr_server::tls::{Acceptor, Identity, Stream};
use straumr_test_support::{eventually, patience, watched};
use straumr_time::{LAST_ANSWER_TIME, read_until_loss};
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection as Session, Trust},
};
use straumr_ws::{CloseCode, Connection, Error, Message, blocking::WebSocket};

/// A wait of [`LAST_ANSWER_TIME`] may take less than this, which leaves room for a busy machine.
const OVER: Duration = Duration::from_secs(4);

/// The server's end cannot send any more, and the client is in a thread of its own. That returns
/// its stream, so whoever judges before dropping it, and finds no panic there, knows that nothing
/// ended because the client has closed.
fn pair(
    client: impl FnOnce(&mut TlsStream<TcpStream>) + Send + 'static,
) -> (Stream, thread::JoinHandle<TlsStream<TcpStream>>) {
    let acceptor = Acceptor::new(Identity::self_signed(&["localhost"]).unwrap()).unwrap();
    let trust = Trust::dangerously_accept_invalid_certificates();
    let config = ClientConfig::builder(ClientPolicy::public(), trust)
        .server_name("localhost")
        .build()
        .unwrap();
    let listener = TcpListener::loopback();
    let socket = TcpStream::connect_timeout(
        &listener.local_addr().unwrap(),
        straumr_test_support::patience(),
    )
    .unwrap();
    let session = Session::client(&config).unwrap();
    let peer = thread::spawn(move || {
        let mut tls = TlsStream::new(socket, session).unwrap();
        client(&mut tls);
        tls
    });
    let near = acceptor.accept(listener.accept().unwrap().0, patience());
    let near = near.unwrap();
    near.socket().shutdown(Shutdown::Write).unwrap();
    (near, peer)
}

/// The answer to the peer fails in the very read that has data to give.
#[test]
fn a_loss_is_told_beside_the_data_that_came_with_it() {
    let (go, gone) = std::sync::mpsc::channel();
    let (mut near, peer) = pair(move |tls| {
        gone.recv().unwrap();
        tls.request_key_update().unwrap();
        tls.write_all(b"data").unwrap();
        tls.flush().unwrap();
    });
    go.send(()).unwrap();
    let _open = straumr_test_support::joined("peer", patience(), peer);
    // The system can hold the second record back until the first is acknowledged. Either has 22
    // bytes around what it says, and a KeyUpdate has five.
    let both = (5 + 22) + (4 + 22);
    eventually("both records", || {
        near.socket().peek(&mut [0; 128]).is_ok_and(|n| n >= both)
    });
    let mut out = [0; 8];
    let (read, lost) = read_until_loss(|| near.read(&mut out));
    assert_eq!((read.unwrap(), &out[..4]), (4, &b"data"[..]));
    assert_eq!(lost.unwrap().kind(), ErrorKind::BrokenPipe);
}

/// TLS has to answer the peer in the middle of a read, or a write has failed before. The peer says
/// why only a while later, or nothing.
#[test]
fn an_upgraded_stream_hears_a_late_close_after_a_loss() {
    for (reading, answers) in [(true, true), (true, false), (false, true), (false, false)] {
        let (go, gone) = std::sync::mpsc::channel();
        let (near, peer) = pair(move |tls| {
            gone.recv().unwrap();
            if reading {
                tls.request_key_update().unwrap();
                tls.flush().unwrap();
            }
            // real-time: the other end waits by the time of the system.
            thread::sleep(Duration::from_millis(200));
            if answers {
                tls.write_all(&[0x88, 2, 0x03, 0xF0]).unwrap();
                tls.flush().unwrap();
            }
        });
        let connection = Connection::try_client().unwrap();
        let mut ws = WebSocket::from_upgraded(near, &[], connection).with_bounded_reads();
        let went =
            |error: Error| matches!(error, Error::Io(e) if e.kind() == ErrorKind::BrokenPipe);
        if !reading {
            assert!(went(ws.send_text("x").unwrap_err()));
        }
        let start = Instant::now();
        go.send(()).unwrap();
        watched(patience(), move || {
            if answers {
                let Message::Close(Some(close)) = ws.read().unwrap() else {
                    panic!("no Close")
                };
                assert_eq!(close.code(), CloseCode::POLICY_VIOLATION);
            }
            assert!(went(ws.read().unwrap_err()));
            let took = start.elapsed();
            assert!(
                took < OVER && (answers || took >= LAST_ANSWER_TIME),
                "{took:?}"
            );
        });
        drop(straumr_test_support::joined("peer", patience(), peer));
    }
}
