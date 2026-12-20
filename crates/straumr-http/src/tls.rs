//! TLS over any futures-io stream, for the proxy and for the origin.
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    fmt, io,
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
pub struct TlsPolicy(
    Option<Arc<Make>>,
    Arc<async_lock::Mutex<Option<RootCertStore>>>,
);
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
    /// offer. Use this for a client identity or another verifier. It runs on
    /// the executor, where no timeout can interrupt it, so it must not block.
    pub fn custom(
        make: impl Fn(&str, &[&[u8]]) -> io::Result<Config> + Send + Sync + 'static,
    ) -> Self {
        Self(Some(Arc::new(make)), Arc::default())
    }
    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        io: S,
        name: &str,
        offer: &[&[u8]],
        heard: &AtomicBool,
    ) -> io::Result<TlsStream<S>> {
        let name = name.strip_suffix('.').unwrap_or(name);
        let config = if let Some(make) = &self.0 {
            make(name, offer)?
        } else {
            let mut cache = self.1.lock().await;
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
        let conn = Connection::client(&config).map_err(invalid)?;
        let stream = TlsStream::handshake(io, conn, heard).await?;
        if stream.protocol().is_some_and(|p| !offer.contains(&p)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected ALPN",
            ));
        }
        Ok(stream)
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
    /// `heard` is set once the peer has sent anything.
    async fn handshake(io: S, conn: Connection, heard: &AtomicBool) -> io::Result<Self> {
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
        std::future::poll_fn(|cx| {
            loop {
                match s.conn.drive().map_err(invalid)? {
                    Step::WantWrite => ready!(s.poll_wire(cx))?,
                    Step::WantRead => {
                        ready!(s.poll_wire(cx))?;
                        ready!(s.poll_feed(cx, heard))?;
                    }
                    Step::Complete => return s.poll_wire(cx),
                    _ => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "external TLS signer",
                        )));
                    }
                }
            }
        })
        .await?;
        Ok(s)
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
    fn poll_feed(&mut self, cx: &mut Context<'_>, heard: &AtomicBool) -> Poll<io::Result<()>> {
        let mut buf = [0; 16384];
        let n = ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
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
        if let Err(e) = self.conn.feed(&buf[..n]) {
            // Tell the peer why if the stream takes it at once.
            if self.pull().is_ok() {
                let _ = self.poll_wire(cx);
            }
            self.failed = true;
            return Poll::Ready(Err(invalid(e)));
        }
        Poll::Ready(Ok(()))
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
