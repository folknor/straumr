//! The process observer runs in a child test.

use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    collections::VecDeque,
    io::{self, Read, Write},
    net::TcpListener,
    pin::Pin,
    sync::{Arc, Mutex, mpsc},
    task::{Context, Poll, Waker},
    thread,
    time::Duration,
};
use straumr_base::time::Timeout;
use straumr_dial::{Connect, Connector, HttpProtocol, Target, Transport};
use straumr_http::model::{
    HttpConnectionEnd as End, HttpFailure, HttpLimit, HttpRetiredProtocol,
    HttpRetirement as Retirement,
};
use straumr_http::telemetry::Event;
use straumr_http::{
    BlockingClient, BlockingResponse, Config, ErrorKind, NonZeroDuration, ProtocolPolicy, Request,
};
use straumr_test_host::{Peer, read_head};
use straumr_test_wait::patience;

static EVENTS: Mutex<Option<mpsc::Sender<Event>>> = Mutex::new(None);

use super::peer::{self, frame};

fn failed(failure: HttpFailure) -> End {
    End::Failed {
        earlier: None,
        failure,
    }
}

// A request is answered, and then the peer says this to a connection that nobody
// uses. No error of any request has it.
straumr_test_wait::isolated_test!(
    a_connection_that_fails_while_idle_tells_why,
    run_a_connection_that_fails_while_idle_tells_why
);

fn run_a_connection_that_fails_while_idle_tells_why() {
    straumr_diagnostics::set_observer(|event| {
        if let Some(event @ Event::HttpConnectionRetired { .. }) = event.get()
            && let Some(events) = &*EVENTS.lock().unwrap()
        {
            // The test that waits for it may be gone.
            events.send(event).ok();
        }
    })
    .unwrap();

    let short = NonZeroDuration::new(Duration::from_millis(50)).unwrap();
    let default = Config::default().ping_interval;
    for (last_words, ping_interval, end, code) in [
        // DATA belongs to a stream.
        (
            frame(0, 0, 0, &[]),
            default,
            failed(HttpFailure::Protocol),
            None,
        ),
        (
            frame(7, 0, 0, &[0, 0, 0, 1, 0, 0, 0, 11]),
            default,
            End::Retired(Retirement::GoAway),
            Some(11),
        ),
        // PRIORITY is allowed, and nobody needs so many.
        (
            frame(2, 0, 1, &[0; 5]).repeat(5000),
            default,
            failed(HttpFailure::Limit(HttpLimit::H2ControlFrames)),
            None,
        ),
        // It says nothing any more.
        (
            Vec::new(),
            Timeout::After(short),
            failed(HttpFailure::PingTimeout),
            None,
        ),
    ] {
        let (tx, events) = mpsc::channel();
        *EVENTS.lock().unwrap() = Some(tx);
        let (answered, idle) = mpsc::channel();
        let (seen, done) = mpsc::channel::<()>();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            let mut peer = Peer::accept(&listener, patience());
            peer::preface(&mut peer);
            assert_eq!(peer::request(&mut peer), 1);
            // SETTINGS, and `:status: 200` with the end of the stream.
            peer.write_all(&frame(4, 0, 0, &[])).unwrap();
            peer.write_all(&frame(1, 5, 1, &[0x88])).unwrap();
            idle.recv_timeout(patience()).unwrap();
            // The client can be gone before the last of it.
            let said = peer.write_all(&last_words);
            assert!(said.is_ok() || code.is_none());
            // It stays, so that nothing else ends the connection.
            assert!(done.recv_timeout(patience()).is_err());
        });
        let client = BlockingClient::try_new(Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            total_timeout: Timeout::After(patience()),
            ping_interval,
            ping_timeout: Timeout::After(NonZeroDuration::new(Duration::from_millis(500)).unwrap()),
            ..Config::default()
        })
        .unwrap();
        let body = client
            .send(Request::get(&url).build().unwrap())
            .and_then(BlockingResponse::bytes)
            .unwrap();
        assert!(body.is_empty());
        answered.send(()).unwrap();
        let event = events.recv_timeout(patience()).unwrap();
        let Event::HttpConnectionRetired { connection, .. } = event else {
            unreachable!("{event:?}")
        };
        let expected = Event::HttpConnectionRetired {
            connection,
            protocol: HttpRetiredProtocol::Http2 {
                last_goaway: code.map(straumr_http::model::H2ErrorCode),
            },
            requests: 1,
            end,
        };
        assert!(event == expected, "{event:?}, expected {expected:?}");
        drop(seen);
        straumr_test_wait::joined("the server", patience(), server);
    }

    // A head that is refused is told here too, and not only to its caller. This one
    // has a length and chunks, by which others could cut the stream differently.
    let (tx, events) = mpsc::channel();
    *EVENTS.lock().unwrap() = Some(tx);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let mut peer = Peer::accept(&listener, patience());
        read_head(&mut peer);
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n";
        peer.write_all(reply).unwrap();
        // The connection ends with it.
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    });
    let client = BlockingClient::try_new(Config {
        total_timeout: Timeout::After(patience()),
        ..Config::default()
    })
    .unwrap();
    let error = client
        .send(Request::get(&url).build().unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Protocol);
    assert_eq!(
        events.recv_timeout(patience()).unwrap(),
        Event::HttpConnectionRetired {
            connection: error.connection().unwrap(),
            protocol: HttpRetiredProtocol::Http1,
            requests: 1,
            end: failed(HttpFailure::Protocol),
        }
    );
    straumr_test_wait::joined("the server", patience(), server);

    a_failed_write_that_nobody_waits_for();
}

/// A server in memory, to which writes fail once it is cut.
#[derive(Clone, Default)]
struct Wire(Arc<Mutex<Wired>>);
#[derive(Default)]
struct Wired {
    input: VecDeque<u8>,
    reader: Option<Waker>,
    output: Vec<u8>,
    cut: bool,
}
impl Wired {
    /// Whether HEADERS are in the output, behind the preface.
    fn asked(&self) -> bool {
        let mut rest = self.output.get(24..).unwrap_or_default();
        while let Some((&[a, b, c, kind, ..], behind)) = rest.split_first_chunk::<9>() {
            if kind == 1 {
                return true;
            }
            let length = u32::from_be_bytes([0, a, b, c]) as usize;
            rest = behind.get(length..).unwrap_or_default();
        }
        false
    }
}
impl Wire {
    fn say(&self, bytes: &[u8]) {
        let mut wire = self.0.lock().unwrap();
        wire.input.extend(bytes);
        if let Some(reader) = wire.reader.take() {
            reader.wake();
        }
    }
}
impl AsyncRead for Wire {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut wire = self.0.lock().unwrap();
        if wire.input.is_empty() {
            wire.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(wire.input.read(out))
    }
}
impl AsyncWrite for Wire {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut wire = self.0.lock().unwrap();
        if wire.cut {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let before = wire.asked();
        wire.output.extend(bytes);
        let answers = !before && wire.asked();
        drop(wire);
        if answers {
            self.say(&frame(1, 5, 1, &[0x88]));
        }
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl Connector for Wire {
    fn connect(&self, _: Target) -> Connect<'_> {
        Box::pin(async { Ok(Transport::origin(self.clone(), HttpProtocol::Http2)) })
    }
}

/// The answer to a PING does not go out, and there is no request that could have the error.
fn a_failed_write_that_nobody_waits_for() {
    let (tx, events) = mpsc::channel();
    *EVENTS.lock().unwrap() = Some(tx);
    let wire = Wire::default();
    wire.say(&frame(4, 0, 0, &[]));
    let client = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::new(wire.clone())),
        protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
        total_timeout: Timeout::After(patience()),
        ..Config::default()
    })
    .unwrap();
    let request = Request::get("http://a.test/").build().unwrap();
    assert!(client.send(request).unwrap().bytes().unwrap().is_empty());
    wire.0.lock().unwrap().cut = true;
    wire.say(&frame(6, 0, 0, &[0; 8]));
    let Event::HttpConnectionRetired { end, requests, .. } =
        events.recv_timeout(patience()).unwrap()
    else {
        unreachable!()
    };
    let broken = HttpFailure::Transport(Some(io::ErrorKind::BrokenPipe.into()));
    assert_eq!((end, requests), (failed(broken), 1));
}
