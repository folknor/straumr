//! A server over TLS 1.2 says goodbye and takes nothing any more, while output of the client is
//! stuck. The client owes it an answer that cannot leave. The connection is over all the same, and
//! no request may begin on it.

use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    task::{Context, Poll},
};
use straumr_dial::TlsPolicy;
use straumr_http::{Client, Config, ProtocolPolicy, Request};
use straumr_test_tls::ServerCertificate;
use straumr_test_wait::{Supervised, with_peers};
use straumr_tls::{
    TlsStream,
    tls::{Connection, ProtocolVersion, ServerConfig, ServerPolicy, Trust},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// What the client writes, and what becomes of it.
#[derive(Default)]
struct Room {
    release: Arc<tokio::sync::Notify>,
    full: AtomicBool,
    /// Told when a write has found no room.
    stuck: tokio::sync::Notify,
    /// The peer has said goodbye.
    ended: Arc<AtomicBool>,
}

struct Near(DuplexStream, Arc<Room>);
impl futures_lite::AsyncRead for Near {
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
impl futures_lite::AsyncWrite for Near {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        // It stays full, so there is nobody to wake.
        if self.1.full.load(SeqCst) {
            self.1.stuck.notify_one();
            return Poll::Pending;
        }
        Pin::new(&mut self.0).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn server() -> Connection {
    let identity = ServerCertificate::loopback(&[]).identity();
    let policy = ServerPolicy::public().versions(&[ProtocolVersion::TLSv1_2]);
    Connection::server(&ServerConfig::builder(policy, identity).build().unwrap())
}

/// TLS with the origin, or that within TLS with a proxy, which is then the one that ends.
struct Connector {
    peers: Supervised,
    release: Arc<tokio::sync::Notify>,
    proxied: bool,
    dials: AtomicUsize,
    /// That of the first connection.
    ended: Arc<AtomicBool>,
}
impl straumr_dial::Connector for Connector {
    fn connect(&self, _: straumr_dial::Target) -> straumr_dial::Connect<'_> {
        Box::pin(async {
            let first = self.dials.fetch_add(1, SeqCst) == 0;
            let policy = TlsPolicy::with_trust(Trust::dangerously_accept_invalid_certificates());
            let (near, far) = tokio::io::duplex(1 << 16);
            let room = Arc::new(Room {
                release: Arc::clone(&self.release),
                ended: Arc::clone(&self.ended),
                ..Room::default()
            });
            let near = Near(near, Arc::clone(&room));
            let (near, far) = straumr_test_wait::join_woken!(
                policy.connect(near, "localhost", &[]),
                TlsStream::new_async(far, server())
            );
            let (near, far) = (near.unwrap(), far.unwrap());
            let near: Box<dyn straumr_dial::Duplex> = if self.proxied {
                let (near, far) = straumr_test_wait::join_woken!(
                    policy.connect(near, "localhost", &[]),
                    TlsStream::new_async(far, server())
                );
                self.peers
                    .start(serve(far.unwrap(), first.then(|| Arc::clone(&room))));
                Box::new(near.unwrap())
            } else {
                self.peers
                    .start(serve(far, first.then(|| Arc::clone(&room))));
                Box::new(near)
            };
            room.full.store(first, SeqCst);
            Ok(straumr_dial::Transport::origin(
                near,
                straumr_dial::HttpProtocol::Http1,
            ))
        })
    }
}

/// The stream whose goodbye it is.
trait Ends: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn outermost(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>>;
}
impl Ends for TlsStream<DuplexStream> {
    fn outermost(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(self.shutdown())
    }
}
impl Ends for TlsStream<TlsStream<DuplexStream>> {
    fn outermost(&mut self) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(self.get_mut().shutdown())
    }
}

/// Answers one request. With `stuck` that is once the request has found no room, which comes to
/// the same for the client, and the goodbye lies right behind the answer.
async fn serve(mut io: impl Ends, stuck: Option<Arc<Room>>) {
    if let Some(room) = stuck {
        room.stuck.notified().await;
        io.write_all(ANSWER).await.unwrap();
        io.flush().await.unwrap();
        io.outermost().await.unwrap();
        room.ended.store(true, SeqCst);
        // The connection stays, and nothing is read from it.
        return room.release.notified().await;
    }
    let mut heard = Vec::new();
    while !heard.ends_with(b"\r\n\r\n") {
        assert!(io.read_buf(&mut heard).await.unwrap() > 0);
    }
    io.write_all(ANSWER).await.unwrap();
    io.flush().await.unwrap();
    // The client can have what it wants and be gone.
    drop(io.read_buf(&mut heard).await);
}

/// All of it runs on one thread and nothing holds up the server, so the goodbye is there before the
/// caller of the client can send again.
#[tokio::test]
async fn no_request_begins_behind_a_goodbye_whose_answer_is_stuck() {
    for proxied in [false, true] {
        with_peers(async |peers| {
            let connector = Arc::new(Connector {
                peers,
                release: Arc::default(),
                proxied,
                dials: AtomicUsize::new(0),
                ended: Arc::default(),
            });
            let client = Client::try_tokio(Config {
                protocol: ProtocolPolicy::Http1,
                connector: straumr_base::Shared::new(Arc::<Connector>::clone(&connector)),
                ..Config::default()
            })
            .unwrap();
            for dials in 1..=2 {
                let request = Request::get("http://o.test/").build().unwrap();
                let response = client.send(request).await.unwrap();
                assert_eq!(response.text().await.unwrap(), "ok");
                assert_eq!(connector.dials.load(SeqCst), dials, "proxied: {proxied}");
                assert!(connector.ended.load(SeqCst), "proxied: {proxied}");
            }
            connector.release.notify_one();
        })
        .await;
    }
}
