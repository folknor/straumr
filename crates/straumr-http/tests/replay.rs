//! `Replay::StaleConnection` against servers that give up a connection without a word.
#![cfg(feature = "blocking")]
#[cfg(feature = "h2")]
use std::collections::HashSet;
use std::{
    io::{self, Read, Write},
    net::TcpListener,
    num::NonZeroUsize,
    sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::Duration,
};
use straumr_dial::*;
use straumr_http::ErrorKind;
use straumr_http::*;
use straumr_test_support::{HandClock, Peer, patience, read_head, watched};

/// Of one read and one write of a server here, and of a whole call.
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

type Script = Box<dyn FnOnce(&mut Peer) + Send>;

/// Each connection has its own script, in the order in which they come. A client that
/// makes one too many is refused.
struct Origin {
    url: String,
    dials: Arc<AtomicUsize>,
    peers: thread::JoinHandle<()>,
}
struct Counted(Arc<AtomicUsize>);
impl Connector for Counted {
    fn connect(&self, target: Target) -> Connect<'_> {
        self.0.fetch_add(1, SeqCst);
        Tcp.connect(target)
    }
}
/// On reuse the stream takes no bytes and ends. The peer must see EOF.
struct Once(Box<dyn Duplex>, bool, bool);
impl futures_lite::AsyncRead for Once {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &mut [u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.2 {
            return std::task::Poll::Ready(Ok(0));
        }
        let read = std::pin::Pin::new(&mut self.0).poll_read(cx, bytes);
        self.1 |= matches!(read, std::task::Poll::Ready(Ok(1..)));
        read
    }
}
impl futures_lite::AsyncWrite for Once {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bytes: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.1 {
            self.2 = true;
            return std::task::Poll::Ready(Ok(0));
        }
        std::pin::Pin::new(&mut self.0).poll_write(cx, bytes)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_close(cx)
    }
}
struct EndsOnReuse(Counted);
impl Connector for EndsOnReuse {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let io = self.0.connect(target).await?.into_parts().io;
            Ok(Transport::origin(
                Once(io, false, false),
                HttpProtocol::Http1,
            ))
        })
    }
}
impl Origin {
    fn new(scripts: Vec<Script>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let peers = thread::spawn(move || {
            let peers: Vec<_> = scripts
                .into_iter()
                .map(|script| {
                    let mut peer = Peer::accept(&listener, patience());
                    thread::spawn(move || script(&mut peer))
                })
                .collect();
            drop(listener);
            for peer in peers {
                straumr_test_support::joined("the peer", patience(), peer);
            }
        });
        Self {
            url,
            dials: Arc::default(),
            peers,
        }
    }
    fn config(&self) -> Config {
        Config {
            connector: Arc::new(Counted(Arc::clone(&self.dials))),
            total_timeout: straumr_base::time::Timeout::After(patience()),
            replay: Replay::StaleConnection,
            ..Config::default()
        }
    }
    fn ends_on_reuse(&self) -> Config {
        Config {
            connector: Arc::new(EndsOnReuse(Counted(Arc::clone(&self.dials)))),
            ..self.config()
        }
    }
    fn client(&self) -> BlockingClient {
        BlockingClient::try_new(self.config()).unwrap()
    }
    /// Every script ran to its end, and there was a connection for each.
    fn done(self, client: BlockingClient, dials: usize) {
        drop(client);
        straumr_test_support::joined("the peers", patience(), self.peers);
        assert_eq!(self.dials.load(SeqCst), dials);
    }
}

/// Answers one request, reads the next and is gone, behind `last`.
fn stale(last: &'static [u8]) -> Script {
    Box::new(move |s| {
        read_head(s);
        s.write_all(OK).unwrap();
        read_head(s);
        s.write_all(last).unwrap();
    })
}
/// Answers one request, whose first line it is, and waits for the client to hang up.
fn answers(line: &'static str) -> Script {
    Box::new(move |s| {
        let request = read_head(s);
        assert!(request.starts_with(line), "{request}");
        s.write_all(OK).unwrap();
        drop(io::copy(s, &mut io::sink()));
    })
}
fn warm(client: &BlockingClient, url: &str) {
    assert_eq!(client.get(url).send().unwrap().bytes().unwrap(), b"ok");
}

#[test]
fn a_request_lost_with_a_pooled_connection_is_made_once_more() {
    for (method, line) in [
        (Method::GET, "GET /again "),
        (Method::PUT, "PUT /again "),
        (Method::DELETE, "DELETE /again "),
    ] {
        let origin = Origin::new(vec![stale(b""), answers(line)]);
        let client = origin.client();
        warm(&client, &origin.url);
        let url = format!("{}again", origin.url);
        let response = client.request(method, &url).send().unwrap();
        let [lost] = response.lost_attempts() else {
            panic!("{:?}", response.lost_attempts())
        };
        // The close can also be found as a reset.
        assert!(matches!(
            lost.kind(),
            ErrorKind::Truncated | ErrorKind::Transport
        ));
        assert_eq!(lost.connection_reused(), Some(true));
        assert_eq!(lost.dispatch(), Some(Dispatch::Sent));
        assert!(!lost.unprocessed(), "the server can have acted on it");
        assert_eq!(response.bytes().unwrap(), b"ok");
        origin.done(client, 2);
    }
}

#[test]
fn a_write_that_took_nothing_permits_any_method() {
    for (method, line) in [
        (Method::GET, "GET /again "),
        (Method::PUT, "PUT /again "),
        (Method::DELETE, "DELETE /again "),
        (Method::POST, "POST /again "),
        (Method::PATCH, "PATCH /again "),
    ] {
        let origin = Origin::new(vec![answers("GET "), answers(line)]);
        let client = BlockingClient::try_new(origin.ends_on_reuse()).unwrap();
        warm(&client, &origin.url);
        let url = format!("{}again", origin.url);
        let response = client.request(method, &url).send().unwrap();
        let [lost] = response.lost_attempts() else {
            panic!("{:?}", response.lost_attempts())
        };
        // The close can also be found as a reset.
        assert!(matches!(
            lost.kind(),
            ErrorKind::Truncated | ErrorKind::Transport
        ));
        assert_eq!(lost.connection_reused(), Some(true));
        assert_eq!(lost.dispatch(), Some(Dispatch::NotSent));
        assert!(lost.unprocessed());
        assert_eq!(response.bytes().unwrap(), b"ok");
        origin.done(client, 2);
    }
}

/// None of these sends anything twice.
#[test]
fn what_could_do_harm_or_was_not_asked_for_is_left_to_the_caller() {
    type Make = fn(&BlockingClient, &str) -> RequestBuilder<BlockingClient>;
    let cases: [(&str, &[u8], Make); 6] = [
        ("off for this request", b"", |client, url| {
            client
                .get(url)
                .edit(|request| request.replay = Some(Replay::Never))
        }),
        ("not idempotent", b"", |client, url| {
            client.post(url).body(Body::empty())
        }),
        ("a body that is gone", b"", |client, url| {
            let reader = futures_lite::io::Cursor::new(b"abc");
            client.put(url).body(Body::stream(reader, Some(3)))
        }),
        ("part of a head", b"HTTP/1.1 2", |client, url| {
            client.get(url)
        }),
        (
            "an interim answer",
            b"HTTP/1.1 103 Early Hints\r\n\r\n",
            |client, url| client.get(url),
        ),
        ("one byte", b"H", |client, url| client.get(url)),
    ];
    for (what, last, make) in cases {
        let origin = Origin::new(vec![stale(last)]);
        let client = origin.client();
        warm(&client, &origin.url);
        let error = make(&client, &origin.url).send().err().unwrap();
        assert_eq!(error.connection_reused(), Some(true), "{what}");
        assert!(error.lost_attempts().is_empty(), "{what}");
        assert!(!error.unprocessed(), "{what}");
        if !last.is_empty() {
            // So this kind on a reused connection does not say that nothing came.
            assert_eq!(error.kind(), ErrorKind::Truncated, "{what}");
        }
        origin.done(client, 1);
    }
    // The connection was made for this very request.
    let origin = Origin::new(vec![Box::new(|s| drop(read_head(s)))]);
    let client = origin.client();
    let error = client.get(&origin.url).send().err().unwrap();
    assert_eq!(error.connection_reused(), Some(false));
    assert!(error.lost_attempts().is_empty());
    origin.done(client, 1);
}

/// A server that starts again leaves all of its connections dead. The second attempt
/// must not find the next one of them.
#[test]
fn the_second_attempt_takes_no_connection_that_was_idle_at_the_first() {
    const IDLE: usize = 4;
    // Nobody answers before all have been asked, so none can take another's place.
    let all = Arc::new(Barrier::new(IDLE));
    let mut scripts: Vec<Script> = Vec::new();
    for _ in 0..IDLE {
        let all = Arc::clone(&all);
        scripts.push(Box::new(move |s| {
            read_head(s);
            all.wait();
            s.write_all(OK).unwrap();
            // Asked again, or given up with the client.
            while !matches!(s.read(&mut [0]), Ok(0) | Err(_)) {
                if s.read(&mut [0; 1024]).is_ok() {
                    return;
                }
            }
        }));
    }
    scripts.push(answers("GET "));
    let origin = Origin::new(scripts);
    let client = origin.client();
    thread::scope(|scope| {
        for _ in 0..IDLE {
            scope.spawn(|| warm(&client, &origin.url));
        }
    });
    let response = client.get(&origin.url).send().unwrap();
    assert_eq!(response.lost_attempts().len(), 1);
    assert_eq!(response.bytes().unwrap(), b"ok");
    origin.done(client, IDLE + 1);
}

/// The error is that of the second attempt, and speaks for both.
#[test]
fn a_second_attempt_that_fails_is_the_last() {
    const HEAD: Duration = Duration::from_secs(1);
    for silent in [false, true] {
        watched(patience(), move || {
            let clock = HandClock::new();
            let second = Arc::clone(&clock);
            let origin = Origin::new(vec![
                stale(b""),
                Box::new(move |s| {
                    read_head(s);
                    if silent {
                        // Neither the pooled attempt nor the new dial spends any head time.
                        second.advance(HEAD);
                        drop(io::copy(s, &mut io::sink()));
                    }
                }),
            ]);
            let client = BlockingClient::try_new(Config {
                clock: Some(clock.handle()),
                total_timeout: straumr_base::time::Timeout::After(HEAD * 2),
                ..origin.config()
            })
            .unwrap();
            warm(&client, &origin.url);
            let mut request = client.get(&origin.url);
            if silent {
                request = request
                    .edit(|r| r.head_timeout = Some(straumr_base::time::Timeout::After(HEAD)));
            }
            let error = request.send().err().unwrap();
            assert_eq!(error.kind() == ErrorKind::HeadTimeout, silent);
            assert_eq!(error.connection_reused(), Some(false));
            assert_eq!(error.lost_attempts().len(), 1);
            assert_eq!(error.lost_attempts()[0].connection_reused(), Some(true));
            origin.done(client, 2);
        });
    }
    // Nobody listens any more. The request may have been acted on all the same.
    let origin = Origin::new(vec![stale(b"")]);
    let client = origin.client();
    warm(&client, &origin.url);
    let error = client.get(&origin.url).send().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Connect);
    assert_eq!(error.connection_reused(), None);
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    assert!(!error.unprocessed() && !error.redirected());
    assert_eq!(error.lost_attempts().len(), 1);
    origin.done(client, 2);
}

/// Every request of the call has one, and what the caller chose holds for all of them.
#[test]
fn a_redirect_can_be_made_again_too() {
    let redirect = |line: &'static str| -> Script {
        Box::new(move |s| {
            assert!(read_head(s).starts_with(line));
            s.write_all(b"HTTP/1.1 302 Found\r\nLocation: /b\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
            assert!(read_head(s).starts_with("GET /b "));
        })
    };
    let origin = Origin::new(vec![stale(b""), redirect("GET /a "), answers("GET /b ")]);
    let config = Config {
        redirects: Redirect::Follow(NonZeroUsize::MIN),
        ..origin.config()
    };
    let client = BlockingClient::try_new(config.clone()).unwrap();
    warm(&client, &origin.url);
    let url = format!("{}a", origin.url);
    let response = client.get(&url).send().unwrap();
    assert_eq!(response.lost_attempts().len(), 2);
    let after_redirect = &response.lost_attempts()[1];
    // It speaks of its own attempt alone.
    assert!(!after_redirect.redirected() && !after_redirect.unprocessed());
    assert_eq!(response.bytes().unwrap(), b"ok");
    origin.done(client, 3);

    // The client would, and this request does not, behind the redirect either.
    let origin = Origin::new(vec![redirect("GET /a ")]);
    let client = BlockingClient::try_new(Config {
        connector: Arc::new(Counted(Arc::clone(&origin.dials))),
        ..config
    })
    .unwrap();
    let request = client.get(&format!("{}a", origin.url));
    let request = request.edit(|request| request.replay = Some(Replay::Never));
    let error = request.send().err().unwrap();
    assert!(error.redirected() && error.lost_attempts().is_empty());
    origin.done(client, 1);
}

#[cfg(feature = "h2")]
fn frame(kind: u8, flags: u8, id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut data = u32::try_from(bytes.len()).unwrap().to_be_bytes()[1..].to_vec();
    data.extend_from_slice(&[kind, flags]);
    data.extend_from_slice(&id.to_be_bytes());
    data.extend_from_slice(bytes);
    data
}
/// The kind and the stream of the next frame.
#[cfg(feature = "h2")]
fn read_frame(s: &mut Peer) -> (u8, u32) {
    let mut h = [0; 9];
    s.read_exact(&mut h).unwrap();
    let mut b = vec![0; u32::from_be_bytes([0, h[0], h[1], h[2]]) as usize];
    s.read_exact(&mut b).unwrap();
    (h[3], u32::from_be_bytes([h[5], h[6], h[7], h[8]]))
}
#[cfg(feature = "h2")]
fn preface(s: &mut Peer) {
    s.read_exact(&mut [0; 24]).unwrap();
    s.write_all(&frame(4, 0, 0, &[])).unwrap();
}
#[cfg(feature = "h2")]
fn request(s: &mut Peer) -> u32 {
    loop {
        if let (1, stream) = read_frame(s) {
            return stream;
        }
    }
}
#[cfg(feature = "h2")]
fn no_content(stream: u32) -> Vec<u8> {
    frame(1, 5, stream, b"\x89")
}
#[cfg(feature = "h2")]
const H2: ProtocolPolicy = ProtocolPolicy::Http2PriorKnowledgeOnHttp;

/// All streams go down with their connection, and share the next one.
#[test]
#[cfg(feature = "h2")]
fn streams_lost_together_share_one_new_connection() {
    const CALLERS: usize = 24;
    let origin = Origin::new(vec![
        Box::new(|s| {
            preface(s);
            let stream = request(s);
            s.write_all(&no_content(stream)).unwrap();
            for _ in 0..CALLERS {
                request(s);
            }
        }),
        Box::new(|s| {
            preface(s);
            let streams: HashSet<_> = (0..CALLERS).map(|_| request(s)).collect();
            assert_eq!(streams.len(), CALLERS);
            for stream in streams {
                s.write_all(&no_content(stream)).unwrap();
            }
            drop(io::copy(s, &mut io::sink()));
        }),
    ]);
    let client = BlockingClient::try_new(Config {
        protocol: H2,
        ..origin.config()
    })
    .unwrap();
    client.get(&origin.url).send().unwrap();
    thread::scope(|scope| {
        for _ in 0..CALLERS {
            scope.spawn(|| {
                let response = client.get(&origin.url).send().unwrap();
                assert_eq!(response.status, 204);
                assert_eq!(response.lost_attempts().len(), 1);
            });
        }
    });
    origin.done(client, 2);
}

/// The server's word that it did nothing with a request is enough for any method. A
/// part of an answer takes only its own stream out.
#[test]
#[cfg(feature = "h2")]
fn a_goaway_and_a_partial_answer_are_about_their_streams() {
    let origin = Origin::new(vec![
        Box::new(|s| {
            preface(s);
            let stream = request(s);
            s.write_all(&no_content(stream)).unwrap();
            request(s);
            // GOAWAY that has seen the first stream only, without an error.
            let goaway = [0, 0, 0, 1, 0, 0, 0, 0];
            s.write_all(&frame(7, 0, 0, &goaway)).unwrap();
            drop(io::copy(s, &mut io::sink()));
        }),
        Box::new(|s| {
            preface(s);
            let stream = request(s);
            s.write_all(&no_content(stream)).unwrap();
            drop(io::copy(s, &mut io::sink()));
        }),
    ]);
    let client = BlockingClient::try_new(Config {
        protocol: H2,
        ..origin.config()
    })
    .unwrap();
    client.get(&origin.url).send().unwrap();
    let post = client.post(&origin.url).json(&["a"]).send().unwrap();
    let [lost] = post.lost_attempts() else {
        panic!("{:?}", post.lost_attempts())
    };
    assert!(matches!(lost.kind(), ErrorKind::GoAway(_)) && lost.unprocessed());
    drop(post);
    origin.done(client, 2);

    let origin = Origin::new(vec![Box::new(|s| {
        preface(s);
        let stream = request(s);
        s.write_all(&no_content(stream)).unwrap();
        let stream = request(s);
        // HEADERS without END_HEADERS, and nothing after them.
        s.write_all(&frame(1, 0, stream, b"\x88")).unwrap();
    })]);
    let client = BlockingClient::try_new(Config {
        protocol: H2,
        ..origin.config()
    })
    .unwrap();
    client.get(&origin.url).send().unwrap();
    let error = client.get(&origin.url).send().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::Truncated);
    assert!(error.lost_attempts().is_empty());
    origin.done(client, 1);
}

#[cfg(feature = "tokio")]
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Both lose the same connection. One of them has a new one by the time that the other
/// is polled again, and that has to do for both: what counts is when the connection was
/// lost, and not when a caller heard of it.
#[cfg(feature = "tokio")]
#[test]
#[cfg(feature = "h2")]
fn a_caller_that_hears_late_of_a_loss_uses_the_connection_there_is() {
    let origin = Origin::new(vec![
        Box::new(|s| {
            preface(s);
            let stream = request(s);
            s.write_all(&no_content(stream)).unwrap();
            request(s);
            request(s);
        }),
        Box::new(|s| {
            preface(s);
            for _ in 0..2 {
                let stream = request(s);
                s.write_all(&no_content(stream)).unwrap();
            }
            drop(io::copy(s, &mut io::sink()));
        }),
    ]);
    let runtime = runtime();
    runtime.block_on(async {
        let client = Client::try_tokio(Config {
            protocol: H2,
            ..origin.config()
        })
        .unwrap();
        drop(client.get(&origin.url).send().await.unwrap());
        let mut late = Box::pin(client.get(&origin.url).send());
        let polled = futures_lite::future::poll_once(&mut late).await;
        assert!(polled.is_none(), "it is on its way");
        for lost in [client.get(&origin.url).send().await, late.await] {
            assert_eq!(lost.unwrap().lost_attempts().len(), 1);
        }
    });
    drop(runtime);
    origin.done(BlockingClient::default(), 2);
}

/// Each attempt takes less than the total, and both together more.
#[cfg(feature = "tokio")]
#[test]
fn both_attempts_share_one_total() {
    const SHARE: Duration = Duration::from_secs(6);
    let clock = HandClock::new();
    let [first, second] = [(); 2].map(|()| Arc::clone(&clock));
    let origin = Origin::new(vec![
        Box::new(move |s| {
            read_head(s);
            s.write_all(OK).unwrap();
            read_head(s);
            first.advance(SHARE);
        }),
        Box::new(move |s| {
            read_head(s);
            second.advance(SHARE);
            // In time only if the second attempt had a total of its own. The client can
            // have hung up by now.
            drop(s.write_all(OK));
            drop(io::copy(s, &mut io::sink()));
        }),
    ]);
    let runtime = runtime();
    let error = runtime.block_on(async {
        let client = Client::try_tokio(Config {
            clock: Some(clock.handle()),
            total_timeout: straumr_base::time::Timeout::After(SHARE * 2 - Duration::from_secs(1)),
            ..origin.config()
        })
        .unwrap();
        let first = client.get(&origin.url).send().await.unwrap();
        assert_eq!(first.bytes().await.unwrap(), b"ok");
        client.get(&origin.url).send().await.err().unwrap()
    });
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    assert_eq!(error.lost_attempts().len(), 1);
    assert_eq!(error.dispatch(), Some(Dispatch::Sent));
    drop(runtime);
    origin.done(BlockingClient::default(), 2);
}

#[test]
fn a_probed_empty_reader_is_not_retried_on_a_stale_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let peer = std::thread::spawn(move || {
        let mut peer = Peer::accept_within(&listener, patience());
        drop(listener);
        read_head(&mut peer);
        peer.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        assert!(read_head(&mut peer).starts_with("PUT / "));
    });
    let client = BlockingClient::try_new(Config {
        replay: Replay::StaleConnection,
        total_timeout: straumr_base::time::Timeout::After(patience()),
        ..Config::default()
    })
    .unwrap();
    let warm = client.send(Request::get(&url).unwrap()).unwrap();
    assert!(warm.bytes().unwrap().is_empty());
    let request = Request::new(Method::PUT, &url)
        .unwrap()
        .body(Body::stream(futures_lite::io::empty(), Some(0)));
    let error = client.send(request).err().unwrap();
    straumr_test_support::joined("the peer", patience(), peer);
    assert!(matches!(
        error.kind(),
        ErrorKind::Truncated | ErrorKind::Transport
    ));
    assert_eq!(error.connection_reused(), Some(true));
    assert!(error.lost_attempts().is_empty());
}

#[test]
fn a_probed_empty_reader_is_not_replayed_for_a_preserved_method() {
    let origin = Origin::new(vec![Box::new(|peer| {
        assert!(read_head(peer).starts_with("PUT / "));
        peer.write_all(b"HTTP/1.1 307 Redirect\r\nLocation: /again\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    })]);
    let client = BlockingClient::try_new(Config {
        redirects: Redirect::Follow(NonZeroUsize::MIN),
        ..origin.config()
    })
    .unwrap();
    let request = Request::new(Method::PUT, &origin.url)
        .unwrap()
        .body(Body::stream(futures_lite::io::empty(), Some(0)));
    let response = client.send(request).unwrap();
    assert_eq!(response.status, 307);
    assert_eq!(
        response.redirect_refused,
        Some(RedirectRefusal::UnreplayableBody)
    );
    assert!(response.bytes().unwrap().is_empty());
    origin.done(client, 1);
}
