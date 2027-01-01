use super::*;
use crate::driver::opening;
use crate::opening::Destination;
use crate::opening::server::{Negotiated, ServerOpening};
use straumr_base::time::Cutoff;

pub(super) struct TokioStream<'a, S>(pub &'a mut S);
impl<S: AsyncRead + AsyncWrite + Unpin> crate::driver::port::Stream for TokioStream<'_, S> {
    fn read(&mut self, cx: &mut Context<'_>, bytes: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(bytes);
        ready!(Pin::new(&mut *self.0).poll_read(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
    fn write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, bytes)
    }
    fn flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }
    fn end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }
}

/// Accepts a WebSocket on `stream` with the default policy
/// ([`AcceptPolicy::new`]: same-origin): reads the request head, writes the
/// `101` or the refusal, and returns the connection.
///
/// All of it has [`OPENING_TIMEOUT`](crate::OPENING_TIMEOUT), and so have [`accept_with`],
/// [`connect`] and [`connect_with`]. Use [`accept_until`] or [`connect_until`] for any other
/// time, or for none.
///
/// These four run on the clock of the runtime they are called in, and return [`Error::Runtime`]
/// without a runtime with timers. [`accept_until`] and [`connect_until`] run on that of their deadline.
///
/// After a refusal this shuts `stream` down and throws away what still comes, until the
/// client closes too. Otherwise the system could reset the connection, and the client might
/// lose the refusal. That takes a second and a mebibyte at most, both within the
/// time for the opening. A client that goes on sending past that can still see a reset, and so
/// can any if this future is dropped before it is done.
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over;
/// [`Error::Request`] after attempting to write the refusal, also if the time ran out over
/// that.
///
/// # Examples
///
/// See the [module](crate::tokio).
pub async fn accept<S>(stream: S) -> Result<WebSocket<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    Ok(accept_with(stream, &AcceptPolicy::new()).await?.0)
}

/// As [`accept`] with a policy; also returns the request, for routing on its
/// target.
///
/// # Errors
///
/// As [`accept`].
///
/// # Examples
///
/// ```
/// use straumr_ws::{AcceptPolicy, ClientHandshake, Destination, tokio as ws};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let (client, server) = tokio::io::duplex(1024);
/// let policy = AcceptPolicy::new().with_protocols(&["jmap"])?;
/// let offer = ClientHandshake::template()
///     .with_protocols(&["jmap"])?
///     .with_header("authorization", b"Bearer t")?;
/// let (accepted, connected) = tokio::join!(
///     ws::accept_with(server, &policy),
///     ws::connect_with(client, Destination::new("a.example", "/ws")?, &offer),
/// );
/// assert_eq!(accepted?.1.target(), "/ws");
/// assert_eq!(connected?.1.as_deref(), Some("jmap"));
/// # Ok(())
/// # }
/// ```
pub async fn accept_with<S>(
    stream: S,
    policy: &AcceptPolicy,
) -> Result<(WebSocket<S>, Negotiated), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_until(stream, ServerOpening::new(), policy, &by_default()?).await
}

/// Accepts an upgrade within one absolute deadline, including the reply. The
/// connection goes on with the clock of the deadline.
///
/// `opening` reads the request. So it has the number of the connection, and the most bytes that the
/// request may have: [`ServerOpening::new`] has those of [`accept`]. It can have read the
/// beginning already.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from [`accept_with`].
///
/// # Examples
///
/// ```
/// use std::{sync::Arc, time::Duration};
/// use straumr_ws::{AcceptPolicy, Cutoff, ServerOpening, tokio as ws};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let (_silent, server) = tokio::io::duplex(1024);
/// let clock = Arc::new(ws::TokioClock::current());
/// let deadline = Cutoff::after(clock, Duration::from_millis(10));
/// let accepted = ws::accept_until(server, ServerOpening::new(), &AcceptPolicy::new(), &deadline).await;
/// assert!(accepted.unwrap_err().is_timeout());
/// # }
/// ```
pub async fn accept_until<S>(
    mut stream: S,
    opening: ServerOpening,
    policy: &AcceptPolicy,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Negotiated), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (driver, request) = opening::drive_polled(
        &mut Session::opening(opening::Server::new(opening, policy), deadline.end()),
        deadline,
        TokioStream(&mut stream),
    )
    .await?;
    Ok((
        WebSocket::opened(stream, driver, Arc::clone(deadline.clock())),
        request,
    ))
}

fn by_default() -> Result<Cutoff, Error> {
    Ok(Cutoff::after(
        own_clock()?,
        crate::driver::opening::OPENING_TIMEOUT,
    ))
}

/// Opens a WebSocket over `stream` as a client: writes the request for what
/// [`WsUrl::over`](crate::WsUrl::over) makes of a URL with a fresh nonce, verifies the `101`,
/// and returns the connection. The time for it is that
/// of [`accept`].
///
/// # Errors
///
/// [`Error::Io`], which [is a timeout](Error::is_timeout) once the time is over, [`Error::Refused`], [`Error::Response`], [`Error::Config`] or
/// [`Error::Setup`] if the random source fails. If the request cannot be written, the server has
/// up to a second to say why, and its refusal is the error then.
///
/// # Examples
///
/// See the [module](crate::tokio).
pub async fn connect<S>(stream: S, to: Destination<'_>) -> Result<WebSocket<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let handshake = ClientHandshake::template();
    Ok(connect_with(stream, to, &handshake).await?.0)
}

/// As [`connect`] with reusable [`crate::ClientOptions`] (subprotocols, `Origin`,
/// extra headers, limits, keepalive); also returns the selected subprotocol.
/// Each connection draws a fresh nonce from the configured source.
///
/// # Errors
///
/// As [`connect`].
///
/// # Examples
///
/// See [`accept_with`].
pub async fn connect_with<S>(
    stream: S,
    to: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
) -> Result<
    (
        WebSocket<S>,
        Option<crate::opening::client::SelectedProtocol>,
    ),
    Error,
>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_until(stream, to, handshake, &by_default()?).await
}

/// Opens a client handshake within one absolute deadline. The connection goes
/// on with the clock of the deadline.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from [`connect_with`].
///
/// # Examples
///
/// See [`accept_until`].
pub async fn connect_until<S>(
    stream: S,
    to: Destination<'_>,
    handshake: &crate::opening::client::ClientOptions,
    deadline: &Cutoff,
) -> Result<
    (
        WebSocket<S>,
        Option<crate::opening::client::SelectedProtocol>,
    ),
    Error,
>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = stream;
    let client = opening::client(to, handshake)?;
    let (driver, protocol) = opening::drive_polled(
        &mut Session::opening(opening::Client::new(client), deadline.end()),
        deadline,
        TokioStream(&mut stream),
    )
    .await?;
    Ok((
        WebSocket::opened(stream, driver, Arc::clone(deadline.clock())),
        protocol,
    ))
}

#[test]
fn guide_opening_cap_respects_the_remaining_budget() {
    super::super::driver::opening::check_cap();
}

#[cfg(test)]
#[::tokio::test]
async fn test_opening_shares_one_turn_across_write_flush_and_read() {
    use std::task::Waker;
    struct Counts(usize);
    impl AsyncWrite for Counts {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0 += 1;
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.0 += 1;
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    impl AsyncRead for Counts {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0 += 1;
            Poll::Ready(Err(io::ErrorKind::Interrupted.into()))
        }
    }
    let mut stream = Counts(0);
    {
        let mut opening = pin!(connect(&mut stream, Destination::new("a", "/").unwrap()));
        assert!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(stream.0, straumr_host::stream::Budget::LIMIT);
}
