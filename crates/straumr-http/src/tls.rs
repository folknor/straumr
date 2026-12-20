//! TLS over any futures-io stream, for the proxy and for the origin.
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    fmt,
    future::poll_fn,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::{Context, Poll, ready},
};
use straumr_tls::tls::{Config, Connection, RootCertStore, Step};

/// Well above what any handshake takes.
const MAX_QUIET: usize = 1 << 20;

type Make = dyn Fn(&str, &[&[u8]]) -> io::Result<Config> + Send + Sync;
/// How a TLS peer is authenticated. The default trusts the root sets that
/// are compiled in, see the `webpki-roots` and `native-roots` features.
#[derive(Clone, Default)]
pub struct TlsPolicy {
    make: Option<Arc<Make>>,
    configured: Arc<async_lock::Mutex<Option<RootCertStore>>>,
    /// Overrides what the configuration says about Extended Master Secret.
    ems: Option<bool>,
}
impl fmt::Debug for TlsPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsPolicy(..)")
    }
}
fn alpn(offer: &[&[u8]]) -> Vec<Vec<u8>> {
    offer.iter().map(|p| p.to_vec()).collect()
}
impl TlsPolicy {
    /// Trust exactly these roots.
    pub fn with_roots(roots: RootCertStore) -> Self {
        Self::custom(move |name, offer| {
            Ok(Config::builder()
                .os_rng()
                .roots(roots.clone())
                .server_name(name)
                .alpn(alpn(offer))
                .build())
        })
    }
    /// Trust what this machine trusts: Windows itself decides on Windows, the
    /// installed root bundle counts elsewhere. Windows may look for revocation
    /// data, so there the handshake runs on the blocking pool. A timeout ends
    /// the wait for it, not the lookup.
    #[cfg(feature = "system-trust")]
    pub fn with_system_trust(trust: straumr_tls::SystemTrust) -> Self {
        Self::custom(move |name, offer| {
            Ok(Config::builder()
                .os_rng()
                .system_trust(&trust)
                .server_name(name)
                .alpn(alpn(offer))
                .build())
        })
    }
    /// Accept any certificate, which lets anyone on the path read and change
    /// the traffic.
    pub fn dangerously_accept_invalid_certificates() -> Self {
        Self::custom(|name, offer| {
            Ok(Config::builder()
                .os_rng()
                .server_name(name)
                .alpn(alpn(offer))
                .dangerously_accept_invalid_certificates()
                .build())
        })
    }
    /// Build the configuration for a server name and the ALPN protocols to
    /// offer. Use this for a client identity or another verifier. The closure
    /// runs on the executor, where no timeout can interrupt it, so it must not
    /// block. A verifier that says it [blocks] runs on the blocking pool,
    /// whichever constructor built the policy.
    ///
    /// [blocks]: straumr_tls::tls::CertificateVerifier::blocks
    pub fn custom(
        make: impl Fn(&str, &[&[u8]]) -> io::Result<Config> + Send + Sync + 'static,
    ) -> Self {
        Self {
            make: Some(Arc::new(make)),
            ..Self::default()
        }
    }
    /// Set to false only to reach TLS 1.2 servers that predate RFC 7627.
    /// Such a session cannot resume or export keying material. Applies over
    /// whatever the configuration says, for every constructor.
    pub fn require_extended_master_secret(self, required: bool) -> Self {
        Self {
            ems: Some(required),
            ..self
        }
    }
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        name: &str,
        offer: &[&[u8]],
        heard: &AtomicBool,
    ) -> io::Result<TlsStream<S>> {
        let name = name.strip_suffix('.').unwrap_or(name);
        let config = self.config(name, offer).await?;
        let conn = Connection::client(&config).map_err(invalid)?;
        let blocks = conn.verifier_blocks();
        let stream = TlsStream::handshake(io, conn, heard, blocks).await?;
        if stream.protocol().is_some_and(|p| !offer.contains(&p)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ALPN",
            ));
        }
        Ok(stream)
    }
    async fn config(&self, name: &str, offer: &[&[u8]]) -> io::Result<Config> {
        let mut config = if let Some(make) = &self.make {
            make(name, offer)?
        } else {
            let mut cache = self.configured.lock().await;
            if cache.is_none() {
                *cache = Some(blocking::unblock(RootCertStore::configured).await?);
            }
            Config::builder()
                .os_rng()
                .roots(cache.as_ref().unwrap().clone())
                .server_name(name)
                .alpn(alpn(offer))
                .build()
        };
        if let Some(required) = self.ems {
            config.require_extended_master_secret = required;
        }
        Ok(config)
    }
}
fn invalid(e: straumr_tls::tls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}
pub fn is_certificate_error(e: &io::Error) -> bool {
    e.get_ref()
        .and_then(|e| e.downcast_ref::<straumr_tls::tls::Error>())
        .is_some_and(straumr_tls::tls::Error::is_certificate_error)
}

/// A TLS session over an async stream.
pub struct TlsStream<S> {
    io: S,
    conn: Connection,
    plain: Vec<u8>,
    read: usize,
    wire: Vec<u8>,
    written: usize,
    closed: bool,
    failed: bool,
    /// Bytes taken in since the last data came out.
    quiet: usize,
}
impl<S> fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsStream(..)")
    }
}
impl<S> TlsStream<S> {
    /// The ALPN protocol the server chose.
    pub fn protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_selected()
    }
    /// The stream, the session and the decrypted bytes nobody has read.
    /// Only for a session with no ciphertext left to write.
    pub fn into_parts(mut self) -> io::Result<(S, Connection, Vec<u8>)> {
        self.check()?;
        self.pull()?;
        if self.written < self.wire.len() {
            return Err(io::Error::other("TLS output is still queued"));
        }
        self.plain.drain(..self.read);
        Ok((self.io, self.conn, self.plain))
    }
    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
    /// Collect what the session has to send.
    fn pull(&mut self) -> io::Result<()> {
        if self.written == self.wire.len() {
            self.wire.clear();
            self.written = 0;
        }
        self.conn.pop_into(&mut self.wire).map_err(invalid)?;
        Ok(())
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// `heard` is set once the peer has sent anything. With `blocks`, what the
    /// peer sends is processed on the blocking pool.
    async fn handshake(
        io: S,
        conn: Connection,
        heard: &AtomicBool,
        blocks: bool,
    ) -> io::Result<Self> {
        let mut s = Self {
            io,
            conn,
            plain: Vec::new(),
            read: 0,
            wire: Vec::new(),
            written: 0,
            closed: false,
            failed: false,
            quiet: 0,
        };
        loop {
            let step = s.conn.drive().map_err(invalid)?;
            poll_fn(|cx| s.poll_wire(cx)).await?;
            match step {
                Step::WantWrite => {}
                Step::WantRead if blocks => {
                    let mut buf = vec![0; 16384];
                    let n = poll_fn(|cx| s.poll_receive(cx, heard, &mut buf)).await?;
                    let mut conn = s.conn;
                    let (conn, result) = blocking::unblock(move || {
                        let result = conn.feed(&buf[..n]).map(|_| ());
                        (conn, result)
                    })
                    .await;
                    s.conn = conn;
                    poll_fn(|cx| Poll::Ready(s.settle(cx, result.clone()))).await?;
                }
                Step::WantRead => poll_fn(|cx| s.poll_feed(cx, heard)).await?,
                Step::Complete => return Ok(s),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "external TLS signer",
                    ));
                }
            }
        }
    }
    /// Write all queued ciphertext, then flush. A failure is permanent since
    /// part of a record may be gone.
    fn poll_wire(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.pull()?;
        while self.written < self.wire.len() {
            let left = &self.wire[self.written..];
            match ready!(Pin::new(&mut self.io).poll_write(cx, left)) {
                Ok(0) => {
                    self.failed = true;
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                Ok(n) => self.written += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => {
                    self.failed = true;
                    return Poll::Ready(Err(e));
                }
            }
        }
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        heard: &AtomicBool,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.io).poll_read(cx, buf))?;
        if n == 0 {
            self.failed = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TLS EOF without close_notify",
            )));
        }
        heard.store(true, Relaxed);
        // Tickets and key updates cost the peer little and give the reader
        // nothing, so there is an end to them.
        self.quiet += n;
        if self.quiet > MAX_QUIET {
            self.failed = true;
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too much TLS traffic without data",
            )));
        }
        Poll::Ready(Ok(n))
    }
    /// Act on what the session made of received bytes.
    fn settle(
        &mut self,
        cx: &mut Context<'_>,
        result: Result<(), straumr_tls::tls::Error>,
    ) -> io::Result<()> {
        result.map_err(|e| {
            // Tell the peer why if the stream takes it at once.
            if self.pull().is_ok() {
                let _ = self.poll_wire(cx);
            }
            self.failed = true;
            invalid(e)
        })
    }
    fn poll_feed(&mut self, cx: &mut Context<'_>, heard: &AtomicBool) -> Poll<io::Result<()>> {
        let mut buf = [0; 16384];
        let n = ready!(self.poll_receive(cx, heard, &mut buf))?;
        let result = self.conn.feed(&buf[..n]).map(|_| ());
        Poll::Ready(self.settle(cx, result))
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut turns = 0;
        while s.read == s.plain.len() {
            s.check()?;
            s.plain = s.conn.recv().map_err(invalid)?;
            s.read = 0;
            if !s.plain.is_empty() {
                s.quiet = 0;
                break;
            }
            if s.conn.received_close_notify() {
                return Poll::Ready(Ok(0));
            }
            // A peer that is always ready must not keep timers from running.
            turns += 1;
            if turns > 16 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            ready!(s.poll_feed(cx, &AtomicBool::new(true)))?;
            // Replies to the peer, such as a key update. A full socket must
            // not hold up reading, and the next write sends the rest.
            if let Poll::Ready(result) = s.poll_wire(cx) {
                result?;
            }
        }
        let n = out.len().min(s.plain.len() - s.read);
        out[..n].copy_from_slice(&s.plain[s.read..s.read + n]);
        s.read += n;
        Poll::Ready(Ok(n))
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        s.check()?;
        if s.closed || s.conn.received_close_notify() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        // At most one record is queued, so a slow peer holds the writer back.
        ready!(s.poll_wire(cx))?;
        let n = buf.len().min(16384);
        if n > 0 {
            s.conn.send(&buf[..n]).map_err(invalid)?;
            if let Poll::Ready(result) = s.poll_wire(cx) {
                result?;
            }
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        s.check()?;
        s.poll_wire(cx)
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        if !s.closed && !s.failed {
            s.conn.close().map_err(invalid)?;
            s.closed = true;
        }
        if !s.failed {
            ready!(s.poll_wire(cx))?;
        }
        Pin::new(&mut s.io).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        net::{TcpListener, TcpStream},
        sync::mpsc,
        thread,
        time::Duration,
    };
    use straumr_tls::{
        tls::{AlertDescription, CertificateVerifier, Error, PeerCertificates, SigningKey},
        x509::{Certificate, Time, Validity},
    };

    /// Takes as long as it takes the executor to notice.
    struct Slow {
        asked: async_channel::Sender<mpsc::Sender<()>>,
        verdict: Result<(), AlertDescription>,
    }
    impl CertificateVerifier for Slow {
        fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), AlertDescription> {
            let (reply, noticed) = mpsc::channel();
            self.asked.try_send(reply).unwrap();
            noticed
                .recv_timeout(Duration::from_secs(20))
                .map_err(|_| AlertDescription::InternalError)?;
            self.verdict
        }
        fn blocks(&self) -> bool {
            true
        }
    }

    fn connect(
        policy: TlsPolicy,
        also: impl Future<Output = ()>,
    ) -> (
        io::Result<TlsStream<async_io::Async<TcpStream>>>,
        io::Result<()>,
    ) {
        let valid = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2044, 1, 1, 0, 0, 0),
        );
        let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
        let server = Config::builder()
            .os_rng()
            .identity(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key))
            .build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let socket = listener.accept().unwrap().0;
            socket
                .set_read_timeout(Some(Duration::from_secs(30)))
                .unwrap();
            straumr_tls::TlsStream::new(socket, Connection::server(&server).unwrap()).map(|_| ())
        });
        let client = futures_lite::future::block_on(futures_lite::future::or(
            async {
                let io = async_io::Async::<TcpStream>::connect(address)
                    .await
                    .unwrap();
                policy
                    .connect(io, "127.0.0.1", &[], &AtomicBool::default())
                    .await
            },
            async {
                also.await;
                futures_lite::future::pending().await
            },
        ));
        (client, peer.join().unwrap())
    }

    #[test]
    fn blocking_verifier_leaves_the_executor_alone() {
        for verdict in [Ok(()), Err(AlertDescription::UNKNOWN_CA)] {
            let (asked, questions) = async_channel::unbounded();
            let slow = Arc::new(Slow { asked, verdict });
            // Built with `custom`: the verifier alone says it blocks.
            let policy = TlsPolicy::custom(move |name, _| {
                Ok(Config::builder()
                    .os_rng()
                    .server_name(name)
                    .platform_verifier(slow.clone())
                    .build())
            });
            let (client, server) = connect(policy, async move {
                // Only runs while the handshake is waiting.
                while let Ok(reply) = questions.recv().await {
                    reply.send(()).unwrap();
                }
            });
            match verdict {
                Ok(()) => {
                    client.unwrap();
                    server.unwrap();
                }
                Err(alert) => {
                    let e = client.unwrap_err();
                    assert!(is_certificate_error(&e), "{e:?}");
                    let told = server.unwrap_err();
                    let told = told.get_ref().unwrap().downcast_ref::<Error>();
                    assert_eq!(told, Some(&Error::AlertReceived(alert)));
                }
            }
        }
    }

    /// The switch reaches the configuration whichever constructor built the
    /// policy, and a policy that never set it leaves the configuration alone.
    /// What the setting does in a TLS 1.2 handshake is straumr-tls's to test.
    #[test]
    fn extended_master_secret_switch_reaches_every_config() {
        let lax = |b: bool| {
            Ok(Config::builder()
                .os_rng()
                .require_extended_master_secret(b)
                .build())
        };
        let ems = |policy: &TlsPolicy| {
            futures_lite::future::block_on(policy.config("example.com", &[]))
                .unwrap()
                .require_extended_master_secret
        };
        let roots = || TlsPolicy::with_roots(RootCertStore::new());
        assert!(ems(&roots()));
        assert!(!ems(&roots().require_extended_master_secret(false)));
        assert!(!ems(&TlsPolicy::dangerously_accept_invalid_certificates()
            .require_extended_master_secret(false)));
        assert!(!ems(&TlsPolicy::custom(move |_, _| lax(false))));
        assert!(ems(
            &TlsPolicy::custom(move |_, _| lax(false)).require_extended_master_secret(true)
        ));
    }

    #[cfg(feature = "system-trust")]
    #[test]
    fn system_trust_refuses_a_stranger() {
        let trust = straumr_tls::SystemTrust::new().unwrap();
        let (client, _) = connect(TlsPolicy::with_system_trust(trust), async {});
        let e = client.unwrap_err();
        let e = e.get_ref().unwrap().downcast_ref::<Error>().unwrap();
        assert_eq!(
            e.certificate_rejection(),
            Some(AlertDescription::UNKNOWN_CA)
        );
    }
}
