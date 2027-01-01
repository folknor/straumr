//! A server that reads no more of an upload, and says why only later, behind TLS of its own, TLS
//! of a proxy, or both. The client finds out in a write, or while TLS answers the peer in a read.

use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    io::{self, Read, Write},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        mpsc,
    },
    task::{Context, Poll, Waker},
    thread,
    time::Duration,
};
use straumr_dial::TlsPolicy;
use straumr_http::{Body, Client, Config, Method, ProtocolPolicy, Request};
use straumr_proxy::{HttpConnector, Proxy, ProxyConnector, Resolver, Route};
use straumr_test_host::{Peer, read_head};
use straumr_test_support::HandClock;
use straumr_test_tls::ServerCertificate;
use straumr_test_wait::{eventually, patience, watched};
use straumr_tls::{
    TlsStream,
    tls::{Connection, ServerConfig, ServerPolicy, Trust},
};
use tokio::net::TcpStream;

/// What becomes of the client's writes.
#[derive(Default)]
struct Output {
    lost: AtomicBool,
    /// The upload waits for that.
    uploads: Mutex<Option<Waker>>,
    /// One has failed since.
    failed: AtomicBool,
    /// How many reads have found nothing after that.
    empty: AtomicUsize,
}
impl Output {
    fn lose(&self) {
        self.lost.store(true, SeqCst);
        let upload = self.uploads.lock().unwrap().take();
        if let Some(upload) = upload {
            upload.wake();
        }
    }
}
/// A stream whose caller has no limit of its own makes two such reads.
const LOOKS: usize = 5;
/// How long the client waits for an answer after a failed write.
const WAIT: Duration = Duration::from_secs(1);

/// The two directions of it fail apart, as those of a Unix socket do.
struct Near(TcpStream, Arc<Output>);
impl AsyncRead for Near {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(buf);
        let read = tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut buf);
        // Without any budget Tokio may not have looked.
        let empty = read.is_pending() && tokio::task::coop::has_budget_remaining();
        if empty && self.1.failed.load(SeqCst) && self.1.empty.fetch_add(1, SeqCst) < LOOKS {
            // As a socket does that is woken for nothing.
            cx.waker().wake_by_ref();
        }
        read.map_ok(|()| buf.filled().len())
    }
}
impl AsyncWrite for Near {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.1.lost.load(SeqCst) {
            self.1.failed.store(true, SeqCst);
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

/// Every connection leads there.
struct Network(std::net::SocketAddr, Arc<Output>);
impl straumr_proxy::Network for Network {
    fn lookup(&self, _: straumr_proxy::Lookup) -> straumr_proxy::Looking {
        straumr_proxy::Looking::local(async { Ok(straumr_proxy::Found::ByName) })
    }
    fn connect(&self, ask: straumr_proxy::Dial) -> straumr_proxy::Dialling {
        let (address, output) = (self.0, Arc::clone(&self.1));
        ask.trying(straumr_dial::socket::Coverage::All, async move {
            let socket = TcpStream::connect(address).await;
            let socket =
                socket.map_err(|e| straumr_dial::socket::DialError::Unreachable(e.into()))?;
            Ok(straumr_proxy::NetworkStream::new(Near(socket, output)))
        })
    }
}

/// How the client is to find out.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Finds {
    /// It has more to send.
    Writing,
    /// The outermost TLS asks for an answer, and the client has nothing else to send.
    Answering,
}

fn session() -> Connection {
    let identity = ServerCertificate::loopback(&[]).identity();
    let config = ServerConfig::builder(ServerPolicy::public(), identity);
    Connection::server(&config.build().unwrap())
}

struct Server {
    output: Arc<Output>,
    finds: Finds,
    /// With an answer, or it says nothing until the time of the client is up.
    refuses: bool,
    clock: Arc<HandClock>,
    /// The client has what became of its request.
    ended: mpsc::Receiver<()>,
}
impl Server {
    /// Takes the head of a request and reads no more. `ask` has the TLS next to the socket ask
    /// for new keys.
    fn serve<S: Read + Write>(self, mut io: S, ask: impl FnOnce(&mut S)) {
        read_head(&mut io);
        self.output.lose();
        if self.finds == Finds::Answering {
            ask(&mut io);
        }
        eventually("a client that waits after a failed write", || {
            self.output.empty.load(SeqCst) >= LOOKS
                && self.clock.waiting(straumr_test_support::Wait::One(WAIT))
        });
        if self.refuses {
            let answer = b"HTTP/1.1 413 No\r\nContent-Length: 2\r\n\r\nno";
            io.write_all(answer).unwrap();
            io.flush().unwrap();
        } else {
            self.clock.advance(WAIT);
        }
        // The connection stays till then, so its end is not what ends the wait.
        let ended = self.ended.recv_timeout(patience());
        ended.expect("a client that ends by itself");
    }
}
fn ask<S: Read + Write>(tls: &mut TlsStream<S>) {
    tls.request_key_update().unwrap();
    tls.flush().unwrap();
}

/// Never at its end. It has nothing to give before the output is lost, or ever if it is `quiet`.
struct Upload {
    quiet: bool,
    output: Arc<Output>,
}
impl AsyncRead for Upload {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let before = self
            .output
            .uploads
            .lock()
            .unwrap()
            .replace(cx.waker().clone());
        drop(before);
        if self.quiet || !self.output.lost.load(SeqCst) {
            return Poll::Pending;
        }
        Poll::Ready(Ok(buf.len()))
    }
}

#[test]
fn a_client_waits_for_a_late_refusal_through_tls_and_not_for_ever() {
    for (secure, proxied) in [(true, false), (false, true), (true, true)] {
        for (finds, refuses) in [
            (Finds::Writing, true),
            (Finds::Writing, false),
            (Finds::Answering, true),
            (Finds::Answering, false),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let output = Arc::<Output>::default();
            // The time of the client passes by hand alone, so a slow machine changes nothing.
            let clock = HandClock::new();
            let (end, ended) = mpsc::channel();
            let server = Server {
                output: Arc::clone(&output),
                finds,
                refuses,
                clock: Arc::clone(&clock),
                ended,
            };
            let server = thread::spawn(move || {
                let socket = Peer::accept(&listener, patience());
                let mut outer = TlsStream::new(socket, session()).unwrap();
                if proxied {
                    read_head(&mut outer);
                    outer.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                    outer.flush().unwrap();
                }
                if secure && proxied {
                    let inner = TlsStream::new(outer, session()).unwrap();
                    server.serve(inner, |tls| ask(tls.get_mut()));
                } else {
                    server.serve(outer, ask);
                }
            });
            let route = if proxied {
                Route::Proxy(Proxy::parse("https://proxy.test:1").unwrap())
            } else {
                Route::Direct
            };
            let upload = Upload {
                quiet: finds == Finds::Answering,
                output: Arc::clone(&output),
            };
            let trust = Trust::dangerously_accept_invalid_certificates();
            let routes =
                ProxyConnector::new_with_clock(Resolver::routes(vec![route]), clock.handle())
                    .with_network(Arc::new(Network(address, output)))
                    .with_tls(TlsPolicy::with_trust(trust));
            let config = Config {
                connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(routes))),
                clock: Some(straumr_base::Shared::new(clock)),
                protocol: ProtocolPolicy::Http1,
                ..Config::default()
            };
            let scheme = if secure { "https" } else { "http" };
            let request = Request::builder(Method::POST, &format!("{scheme}://origin.test/"))
                .body(Body::stream(upload, None))
                .build()
                .unwrap();
            let sent = async move {
                let answer = Client::try_tokio(config).unwrap().send(request).await?;
                Ok::<_, straumr_http::Error>((answer.status, answer.text().await?))
            };
            let case = format!("{secure} {proxied} {finds:?}");
            // Longer than the server waits, which tells more of what is missing.
            let answer = watched(patience() * 3, move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(sent)
            });
            // The server is gone if it has failed, which its thread tells.
            let told = end.send(());
            if refuses {
                let (status, body) = answer.unwrap_or_else(|error| panic!("{case}: {error:?}"));
                assert_eq!((status.as_u16(), &*body), (413, "no"), "{case}");
            } else {
                let error = answer.unwrap_err();
                assert_eq!(error.kind(), straumr_http::ErrorKind::Transport, "{case}");
                // It is what the write said, below one TLS or two.
                assert!(format!("{error:?}").contains("BrokenPipe"), "{error:?}");
            }
            straumr_test_wait::joined("server", patience(), server);
            told.unwrap();
        }
    }
}
