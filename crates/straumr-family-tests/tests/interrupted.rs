//! Streams of a caller whose calls are interrupted, below every asynchronous layer that
//! takes one. An interruption says nothing, so the call is made again. If it never ends, the
//! task still gives up its turn, or no timeout could ever run out.

use std::{
    future::poll_fn,
    io,
    pin::{Pin, pin},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use straumr_base::time::Cutoff;
use straumr_test_support::{HandClock, Supervised, with_peers};
use straumr_test_tls::ServerCertificate;
use straumr_tls::{
    TlsStream,
    tls::{ClientConfig, ClientPolicy, Connection, ServerConfig, ServerPolicy, Trust},
};
use straumr_ws::{AcceptPolicy, ClientHandshake, Message, tokio as ws};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

const SECOND: Duration = Duration::from_secs(1);
/// More calls than any layer makes in one turn.
const FAR_TOO_MANY: usize = 4096;

/// What becomes of the calls of some streams.
#[derive(Default)]
struct Calls {
    /// Every one is interrupted, and not every other one of a direction.
    all: AtomicBool,
    /// How many were since the last look.
    cut: AtomicUsize,
}

/// The calls of `io`, of which the first is interrupted and then every other one in the same
/// direction, or all.
struct Cut<S> {
    io: S,
    calls: Arc<Calls>,
    next: [bool; 2],
}
impl<S> Cut<S> {
    fn new(io: S) -> (Self, Arc<Calls>) {
        let calls = Arc::<Calls>::default();
        let cut = Self {
            io,
            calls: Arc::clone(&calls),
            next: [true; 2],
        };
        (cut, calls)
    }
    /// For calls that never get anywhere.
    fn all(io: S) -> (Self, Arc<Calls>) {
        let (cut, calls) = Self::new(io);
        calls.all.store(true, SeqCst);
        (cut, calls)
    }
    fn begin(&mut self, way: usize) -> io::Result<()> {
        let cut = self.next[way];
        self.next[way] = !cut;
        if !cut && !self.calls.all.load(SeqCst) {
            return Ok(());
        }
        let before = self.calls.cut.fetch_add(1, SeqCst);
        assert!(before < FAR_TOO_MANY, "nobody else gets a turn");
        Err(io::ErrorKind::Interrupted.into())
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for Cut<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.begin(0)?;
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for Cut<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.begin(1)?;
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.begin(1)?;
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.begin(1)?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// The same for the layers that take the traits of futures-io.
struct Lite(Cut<DuplexStream>);
impl futures_lite::AsyncRead for Lite {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(buf);
        let read = Pin::new(&mut self.0).poll_read(cx, &mut buf);
        read.map_ok(|()| buf.filled().len())
    }
}
impl futures_lite::AsyncWrite for Lite {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[derive(Default)]
struct Woken(AtomicBool);
impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, SeqCst);
    }
}

/// `work` waits on a stream all of whose calls are interrupted. Each poll of it ends, has
/// tried, and asks for the next one, and the limit around it holds.
fn goes_on_until_its_time_is_up<T>(what: &str, calls: &Calls, work: impl Future<Output = T>) {
    let clock = HandClock::new();
    let limit = Cutoff::after(clock.handle(), SECOND);
    let work = async {
        work.await;
        Err::<(), _>("it came to an end")
    };
    let mut limited = pin!(limit.race(work, "its time is up"));
    let woken = Arc::<Woken>::default();
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);
    for _ in 0..3 {
        calls.cut.store(0, SeqCst);
        woken.0.store(false, SeqCst);
        assert_eq!(limited.as_mut().poll(&mut cx), Poll::Pending, "{what}");
        assert!(calls.cut.load(SeqCst) > 0, "{what}: it has not tried");
        // Before the clock moves, which wakes it too.
        assert!(woken.0.load(SeqCst), "{what}: nobody polls it again");
    }
    clock.advance(SECOND);
    let ended = limited.as_mut().poll(&mut cx);
    assert_eq!(ended, Poll::Ready(Err("its time is up")), "{what}");
}

fn tls() -> (Connection, Connection) {
    let client = ClientConfig::builder(
        ClientPolicy::public(),
        Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("localhost")
    .build()
    .unwrap();
    let identity = ServerCertificate::loopback(&[]).identity();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    (
        Connection::client(&client).unwrap(),
        Connection::server(&server),
    )
}

#[tokio::test]
async fn tls_goes_on() {
    let (near, _far) = tokio::io::duplex(1024);
    let (near, calls) = Cut::all(near);
    let opening = TlsStream::new_async(near, tls().0);
    goes_on_until_its_time_is_up("handshake", &calls, opening);

    let (near, far) = tokio::io::duplex(1024);
    let ((near, calls), (far, _)) = (Cut::new(near), Cut::new(far));
    let (client, server) = tls();
    let (near, far) = straumr_test_support::join_woken!(
        TlsStream::new_async(near, client),
        TlsStream::new_async(far, server)
    );
    let (mut near, mut far) = (near.unwrap(), far.unwrap());
    let mut heard = [0; 5000];
    for _ in 0..2 {
        let (sent, read) = straumr_test_support::join_woken!(
            async {
                near.write_all(&[7; 5000]).await?;
                near.flush().await
            },
            far.read_exact(&mut heard)
        );
        sent.unwrap();
        read.unwrap();
        assert_eq!(heard, [7; 5000]);
        std::mem::swap(&mut near, &mut far);
    }

    calls.all.store(true, SeqCst);
    goes_on_until_its_time_is_up("read", &calls, near.read(&mut heard));
    let writing = async {
        near.write_all(&heard).await.unwrap();
        near.flush().await.unwrap();
    };
    goes_on_until_its_time_is_up("write", &calls, writing);
    goes_on_until_its_time_is_up("close", &calls, near.shutdown());
    calls.all.store(false, SeqCst);
    let (closed, rest) = straumr_test_support::join_woken!(near.shutdown(), async {
        let mut rest = Vec::new();
        far.read_to_end(&mut rest).await.map(|_| rest)
    });
    closed.unwrap();
    // Whatever of it was accepted before the write was given up, and the end.
    assert!(heard.starts_with(&rest.unwrap()));
}

#[tokio::test]
async fn websockets_go_on() {
    let clock = HandClock::new();
    let within = Cutoff::after(clock.handle(), SECOND);
    let handshake = ClientHandshake::template();
    let policy = AcceptPolicy::new();

    let (near, _far) = tokio::io::duplex(1024);
    let (near, calls) = Cut::all(near);
    let opening = ws::connect_until(
        near,
        straumr_ws::Destination::new("a.test", "/").unwrap(),
        &handshake,
        &within,
    );
    goes_on_until_its_time_is_up("connect", &calls, opening);
    let (_near, far) = tokio::io::duplex(1024);
    let (far, calls) = Cut::all(far);
    let opening = ws::accept_until(far, straumr_ws::ServerOpening::new(), &policy, &within);
    goes_on_until_its_time_is_up("accept", &calls, opening);

    let (near, far) = tokio::io::duplex(1024);
    let ((near, calls), (far, _)) = (Cut::new(near), Cut::new(far));
    let handshake = ClientHandshake::template();
    let (near, far) = straumr_test_support::join_woken!(
        ws::connect_until(
            near,
            straumr_ws::Destination::new("a.test", "/").unwrap(),
            &handshake,
            &within
        ),
        ws::accept_until(far, straumr_ws::ServerOpening::new(), &policy, &within)
    );
    let (mut near, mut far) = (near.unwrap().0, far.unwrap().0);
    let (sent, heard) =
        straumr_test_support::join_woken!(near.send(Message::text("one")), far.recv());
    sent.unwrap();
    assert_eq!(heard.unwrap().unwrap(), Message::text("one"));

    calls.all.store(true, SeqCst);
    goes_on_until_its_time_is_up("receive", &calls, near.recv());
    goes_on_until_its_time_is_up("send", &calls, near.send(Message::text("two")));
    goes_on_until_its_time_is_up("finish", &calls, near.finish());
    calls.all.store(false, SeqCst);
    let (closed, heard) = straumr_test_support::join_woken!(near.finish(), async {
        let heard = far.recv().await.unwrap().unwrap();
        far.finish().await.unwrap();
        heard
    });
    closed.unwrap();
    assert_eq!(heard, Message::text("two"));
}

/// Speaks for a server on `io`: `answer` gives what follows one request of the length that
/// `whole` finds.
async fn answers(
    mut io: DuplexStream,
    whole: impl Fn(&[u8]) -> Option<usize>,
    answer: impl Fn(&[u8]) -> Vec<u8>,
) {
    let mut heard = Vec::new();
    while io.read_buf(&mut heard).await.unwrap() > 0 {
        while let Some(n) = whole(&heard) {
            let request: Vec<u8> = heard.drain(..n).collect();
            io.write_all(&answer(&request)).await.unwrap();
        }
    }
}

/// One SFTP message with its length in front.
fn sftp_message(heard: &[u8]) -> Option<usize> {
    let n = 4 + straumr_family_tests::sftp_contract::request_length(*heard.first_chunk()?).unwrap();
    (heard.len() >= n).then_some(n)
}

#[tokio::test]
async fn sftp_goes_on() {
    use straumr_sftp::{RemotePath, SessionOptions, proto::kinds, tokio::Sftp};
    let options = |clock: &Arc<HandClock>| SessionOptions {
        clock: Some(clock.handle()),
        ..SessionOptions::default()
    };
    let clock = HandClock::new();
    let (near, _far) = tokio::io::duplex(1024);
    let (near, calls) = Cut::all(near);
    let (read, write) = tokio::io::split(near);
    let opening = Sftp::from_io(read, write, options(&clock));
    goes_on_until_its_time_is_up("connect", &calls, opening);

    let (near, far) = tokio::io::duplex(1024);
    with_peers(async |peers| {
        peers.start(answers(far, sftp_message, |request| {
            if request[4] == kinds::INIT {
                return straumr_family_tests::sftp_contract::VERSION.to_vec();
            }
            // The attributes, which are a size of 9.
            let mut reply = vec![0, 0, 0, 17, kinds::ATTRS];
            reply.extend_from_slice(&request[5..9]);
            reply.extend_from_slice(b"\0\0\0\x01\0\0\0\0\0\0\0\x09");
            reply
        }));
        let (near, calls) = Cut::new(near);
        let (read, write) = tokio::io::split(near);
        let mut sftp = Sftp::from_io(read, write, options(&clock)).await.unwrap();
        let place = || RemotePath::new("/a").unwrap();
        assert_eq!(
            sftp.stat(place())
                .await
                .unwrap()
                .size
                .map(straumr_sftp::ByteCount::get),
            Some(9)
        );
        calls.all.store(true, SeqCst);
        goes_on_until_its_time_is_up("request", &calls, sftp.stat(place()));
        drop(sftp);
    })
    .await;
}

fn http_head(heard: &[u8]) -> Option<usize> {
    let end = heard.windows(4).position(|part| part == b"\r\n\r\n")?;
    Some(end + 4)
}

/// Every connection leads there.
struct Network(Arc<dyn Fn() -> Lite + Send + Sync>);
impl straumr_proxy::Network for Network {
    fn lookup(&self, _: straumr_proxy::Lookup) -> straumr_proxy::Looking {
        straumr_proxy::Looking::local(async { Ok(straumr_proxy::Found::ByName) })
    }
    fn connect(&self, _: straumr_proxy::Dial) -> straumr_proxy::Dialling {
        let stream = (self.0)();
        straumr_proxy::Dialling::local(async { Ok(straumr_proxy::NetworkStream::new(stream)) })
    }
}

/// The tunnel of a proxy is made over the stream, and leads through it afterwards.
#[tokio::test]
async fn proxies_go_on() {
    use straumr_proxy::{Proxy, ProxyConnector, Resolver, Route, Target};
    let clock = HandClock::new();
    let through = |place: &str, open: Arc<dyn Fn() -> Lite + Send + Sync>| {
        let route = Route::Proxy(Proxy::parse(place).unwrap());
        ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
            .with_network(Arc::new(Network(open)))
    };
    let origin = Target::new("x", "o.test", 25).unwrap();
    // One by https loads its roots on another thread first, and is TLS as above then.
    for proxy in ["http://proxy.test", "socks5h://proxy.test"] {
        let (near, _far) = tokio::io::duplex(1024);
        let (near, calls) = Cut::all(near);
        let near = std::sync::Mutex::new(Some(Lite(near)));
        let routes = through(
            proxy,
            Arc::new(move || near.lock().unwrap().take().unwrap()),
        );
        goes_on_until_its_time_is_up(proxy, &calls, routes.connect_tokio(&origin));
    }

    let (near, mut far) = tokio::io::duplex(1024);
    with_peers(async |peers| {
        peers.start(async move {
            let mut heard = Vec::new();
            while http_head(&heard).is_none() {
                assert!(far.read_buf(&mut heard).await.unwrap() > 0);
            }
            far.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut asked = [0; 4];
            far.read_exact(&mut asked).await.unwrap();
            far.write_all(&asked).await.unwrap();
            assert_eq!(far.read_buf(&mut heard).await.unwrap(), 0);
        });
        let (near, calls) = Cut::new(near);
        let near = std::sync::Mutex::new(Some(Lite(near)));
        let open = Arc::new(move || near.lock().unwrap().take().unwrap());
        let routes = through("http://proxy.test", open);
        let mut tunnel = routes.connect_tokio(&origin).await.unwrap();
        let mut heard = [0; 4];
        futures_lite::AsyncWriteExt::write_all(&mut tunnel, b"echo")
            .await
            .unwrap();
        futures_lite::AsyncWriteExt::flush(&mut tunnel)
            .await
            .unwrap();
        futures_lite::AsyncReadExt::read_exact(&mut tunnel, &mut heard)
            .await
            .unwrap();
        assert_eq!(&heard, b"echo");
        calls.all.store(true, SeqCst);
        let reading = futures_lite::AsyncReadExt::read(&mut tunnel, &mut heard);
        goes_on_until_its_time_is_up("tunnel", &calls, reading);
        drop(tunnel);
    })
    .await;
}

struct Connector(
    straumr_dial::HttpProtocol,
    Arc<dyn Fn() -> Cut<DuplexStream> + Send + Sync>,
);
impl straumr_dial::Connector for Connector {
    fn connect(&self, _: straumr_dial::Target) -> straumr_dial::Connect<'_> {
        let transport = straumr_dial::Transport::origin(Lite((self.1)()), self.0);
        Box::pin(async { Ok(transport) })
    }
}

/// The connection has a task of its own here, so what shows that it gives up its turn is
/// that another one gets any.
#[tokio::test]
async fn http_goes_on() {
    use straumr_dial::HttpProtocol;
    use straumr_http::{Client, Config, ErrorKind, ProtocolPolicy, Request};
    let client = |protocol, clock: &Arc<HandClock>, open| {
        Client::try_tokio(Config {
            clock: Some(clock.handle()),
            protocol: match protocol {
                HttpProtocol::Http1 => ProtocolPolicy::Http1,
                HttpProtocol::Http2 => ProtocolPolicy::Http2PriorKnowledgeOnHttp,
                _ => unreachable!("{protocol:?}"),
            },
            connector: Arc::new(Connector(protocol, open)),
            ..Config::default()
        })
        .unwrap()
    };
    for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
        let clock = HandClock::new();
        let calls = Arc::<Calls>::default();
        calls.all.store(true, SeqCst);
        let counted = Arc::clone(&calls);
        let open = Arc::new(move || Cut {
            io: tokio::io::duplex(1024).0,
            calls: Arc::clone(&counted),
            next: [true; 2],
        });
        let client = client(protocol, &clock, open);
        let within = Cutoff::after(clock.handle(), SECOND);
        let request = Request::get("http://o.test/").build().unwrap();
        let others = async {
            let mut turns = 0;
            for around in 0.. {
                if turns == 10 {
                    break;
                }
                assert!(around < FAR_TOO_MANY, "the connection sleeps");
                turns += usize::from(calls.cut.swap(0, SeqCst) > 0);
                yield_now().await;
            }
            clock.advance(SECOND);
        };
        let (answer, ()) =
            straumr_test_support::join_woken!(client.send_within(request, &within), others);
        assert_eq!(answer.err().unwrap().kind(), ErrorKind::TotalTimeout);
    }

    with_peers(async |peers| {
        let servers = peers.clone();
        let open = Arc::new(move || {
            let (near, far) = tokio::io::duplex(1024);
            servers.start(answers(far, http_head, |_| {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
            }));
            Cut::new(near).0
        });
        let client = client(HttpProtocol::Http1, &HandClock::new(), open);
        for _ in 0..2 {
            let request = Request::get("http://o.test/").build().unwrap();
            let response = client.send(request).await.unwrap();
            assert_eq!(response.text().await.unwrap(), "ok");
        }
        drop(client);
    })
    .await;
}

/// Reads of `io` are put off while `hold` is set, as our sockets do with an interruption.
struct Held<S> {
    io: S,
    hold: Arc<AtomicBool>,
    /// How many were.
    held: Arc<AtomicUsize>,
    /// The interruption itself is handed on, for whoever is above to deal with.
    bare: bool,
}
impl<S: futures_lite::AsyncRead + Unpin> futures_lite::AsyncRead for Held<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if self.hold.load(SeqCst) {
            self.held.fetch_add(1, SeqCst);
            let cut = Poll::Ready(Err(io::ErrorKind::Interrupted.into()));
            return if self.bare {
                cut
            } else {
                straumr_host::stream::poll_again(cut, cx)
            };
        }
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl<S: futures_lite::AsyncWrite + Unpin> futures_lite::AsyncWrite for Held<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_close(cx)
    }
}

/// `layers` of TLS over a stream that can be held, and between any two of them one of an
/// application, which knows nothing of all this and only hands every call on.
struct Layered {
    layers: usize,
    bare: bool,
    hold: Arc<AtomicBool>,
    held: Arc<AtomicUsize>,
    peers: Supervised,
    stray: std::sync::Mutex<Option<Stray>>,
}
impl straumr_dial::Connector for Layered {
    fn connect(&self, _: straumr_dial::Target) -> straumr_dial::Connect<'_> {
        Box::pin(async {
            let (near, far) = tokio::io::duplex(1 << 16);
            let mut near: Box<dyn straumr_dial::Duplex> = Box::new(Held {
                io: Lite(Cut {
                    io: near,
                    calls: Arc::default(),
                    next: [true; 2],
                }),
                hold: Arc::clone(&self.hold),
                held: Arc::clone(&self.held),
                bare: self.bare,
            });
            let mut far: Box<dyn Both> = Box::new(far);
            for _ in 0..self.layers {
                let (client, server) = tls();
                let (inner, outer) = straumr_test_support::join_woken!(
                    TlsStream::new_futures(near, client),
                    TlsStream::new_async(far, server)
                );
                near = Box::new(Held {
                    io: inner.unwrap(),
                    hold: Arc::default(),
                    held: Arc::default(),
                    bare: false,
                });
                far = Box::new(outer.unwrap());
            }
            self.peers
                .start(answers_twice(far, self.stray.lock().unwrap().take()));
            Ok(straumr_dial::Transport::origin(
                near,
                straumr_dial::HttpProtocol::Http1,
            ))
        })
    }
}
trait Both: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> Both for S {}

/// When a server is to send the response that nobody asked for, and that it has.
#[derive(Clone, Default)]
struct Stray {
    send: Arc<tokio::sync::Notify>,
    sent: Arc<tokio::sync::Notify>,
}

/// A server that sends one more response than it was asked for.
async fn answers_twice(mut io: Box<dyn Both>, stray: Option<Stray>) {
    let mut heard = Vec::new();
    while http_head(&heard).is_none() {
        assert!(io.read_buf(&mut heard).await.unwrap() > 0);
    }
    io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        .await
        .unwrap();
    io.flush().await.unwrap();
    // Only the first connection gets an unsolicited reply. The replacement
    // has no second notification to wait for.
    if let Some(stray) = stray {
        stray.send.notified().await;
        io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nstray")
            .await
            .unwrap();
        io.flush().await.unwrap();
        stray.sent.notify_one();
    }
    // Keep the transport open until the client discards it. Dropping a TLS
    // transport without close_notify can surface as an unexpected EOF.
    match io.read_buf(&mut heard).await {
        Ok(0) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        other => panic!("unexpected read after response: {other:?}"),
    }
}

/// A response that nobody asked for lies there, and the read that would find it is put off. How
/// far below the client that happens makes no difference.
#[tokio::test]
async fn a_stray_response_behind_a_read_that_was_put_off_answers_nothing() {
    use straumr_http::{Client, Config, ProtocolPolicy, Request};
    for layers in 0..=2 {
        for bare in [false, true] {
            let hold = Arc::<AtomicBool>::default();
            let held = Arc::<AtomicUsize>::default();
            let stray = Stray::default();
            with_peers(async |peers| {
                let client = Client::try_tokio(Config {
                    protocol: ProtocolPolicy::Http1,
                    connector: Arc::new(Layered {
                        layers,
                        bare,
                        hold: Arc::clone(&hold),
                        held: Arc::clone(&held),
                        peers: peers.clone(),
                        stray: std::sync::Mutex::new(Some(stray.clone())),
                    }),
                    ..Config::default()
                })
                .unwrap();
                let request = || Request::get("http://o.test/").build().unwrap();
                let first = client.send(request()).await.unwrap();
                assert_eq!(first.text().await.unwrap(), "ok");
                hold.store(true, SeqCst);
                stray.send.notify_one();
                // Runs after the request is on its way, and has the connection look for more than
                // one poll with the response there.
                let release = async {
                    stray.sent.notified().await;
                    let before = held.load(SeqCst);
                    for around in 0.. {
                        if held.load(SeqCst) > before + 100 {
                            break;
                        }
                        assert!(around < FAR_TOO_MANY, "the connection sleeps");
                        yield_now().await;
                    }
                    hold.store(false, SeqCst);
                };
                let (second, ()) =
                    straumr_test_support::join_woken!(client.send(request()), release);
                // It fails with the connection that it waited for.
                let refused = match second {
                    Ok(response) => panic!("{layers} {bare}: {:?}", response.text().await),
                    Err(error) => error,
                };
                assert_eq!(refused.dispatch(), Some(straumr_dial::Dispatch::NotSent));
                let third = client.send(request()).await.unwrap();
                assert_eq!(third.text().await.unwrap(), "ok");
                drop(client);
            })
            .await;
        }
    }
}

/// Once around all other tasks.
async fn yield_now() {
    let mut yielded = false;
    poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            return Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}
