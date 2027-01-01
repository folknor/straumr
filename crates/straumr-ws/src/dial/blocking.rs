use super::*;
use crate::blocking::WebSocket;
pub use straumr_host::stream::Blocking;
use straumr_host::{BlockingClock, stream::SelfDriven};

/// Opens a connection to a `ws://` or `wss://` URL and returns it ready
/// to use, with the subprotocol the server selected.
///
/// `handshake` carries the subprotocols, headers, `Origin`, limits and
/// keepalive. It can be used again: every call sends a fresh nonce in
/// place of its own.
///
/// In async Tokio code, run both `dial` and all operations on the returned
/// WebSocket inside `tokio::task::spawn_blocking` to avoid blocking a task
/// that must yield before a TLS read can resume.
///
/// The deadline of `dialer` ends with this call. After it the keepalive runs by itself
/// while [`WebSocket::read`] waits. [`Blocking::set_read_timeout`] on
/// [`get_mut`](WebSocket::get_mut) is for a read that is to return before anything comes. The
/// timeouts of the stream go by the clock of the [`Dialer`](Dialer::with_clock).
///
/// # Errors
///
/// [`DialFailure`].
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, Dialer, Message, blocking};
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?;
/// # let server = std::thread::spawn(move || {
/// #     let mut ws = blocking::accept(
/// #         blocking::TimedSocket::new(listener.accept().unwrap().0).unwrap(),
/// #     )
/// #     .unwrap();
/// #     ws.send_text("hello").unwrap();
/// # });
/// let url = format!("ws://{addr}/devtools/page/1");
/// let (mut ws, _) = blocking::dial(&url, &ClientHandshake::template(), &Dialer::new())?;
/// assert_eq!(ws.read()?, Message::text("hello"));
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn dial(
    url: &str,
    handshake: &crate::opening::client::ClientOptions,
    dialer: &Dialer,
) -> Result<
    (
        WebSocket<Blocking<Dialled>>,
        Option<crate::opening::client::SelectedProtocol>,
    ),
    DialFailure,
> {
    let opened = dialer.open_blocking(url, handshake)?;
    // The same one that was looked at before the dial.
    let clock = BlockingClock::require(Arc::clone(&opened.clock));
    let stream = Blocking::new(Dialled(opened.stream), clock);
    let ws = WebSocket::opened(stream, opened.driver, opened.clock);
    Ok((ws, opened.protocol))
}

/// What a connection made by [`dial`] runs over. [`Blocking`] makes a blocking stream of it.
///
/// # Examples
///
/// ```no_run
/// # use straumr_ws::{ClientHandshake, Dialer, blocking};
/// use std::time::Duration;
///
/// let (mut ws, _) = blocking::dial("wss://a.example/", &ClientHandshake::template(), &Dialer::new())?;
/// println!("{:?}", ws.get_ref().get_ref().handshake());
/// ws.get_mut().set_read_timeout(straumr_base::time::Timeout::After(Duration::from_secs(5)));
/// match ws.read() {
///     Err(e) if e.is_timeout() => println!("nothing yet"),
///     other => println!("{other:?}"),
/// }
/// # Ok::<(), straumr_ws::DialFailure>(())
/// ```
pub struct Dialled(pub(super) Connected);

/// A connector is asked for no less when it gets a target of the blocking driver, see
/// [`Connector`]. Nobody else can make one of these.
impl SelfDriven for Dialled {}

impl Dialled {
    /// Whose TLS [`crate::Error::tls`] is about for this stream: the server's for
    /// `wss`, that of the proxy for `ws` through an `https` proxy. `None`
    /// without TLS, or if the connector did not say.
    #[must_use]
    pub fn tls_peer(&self) -> Option<TlsPeer> {
        self.0.tls_peer
    }

    /// What the TLS handshake with the server settled: the version, the cipher
    /// suite, the group of the key exchange and more. `None` for `ws`, or if the
    /// connector did not say.
    #[must_use]
    pub fn handshake(&self) -> Option<HandshakeInfo> {
        self.0.handshake
    }
}

impl fmt::Debug for Dialled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialled").finish_non_exhaustive()
    }
}

impl AsyncRead for Dialled {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.0.read(cx, buf)
    }
}

impl AsyncWrite for Dialled {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.close(cx)
    }
}
