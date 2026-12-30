use super::*;
use crate::Negotiated;
use crate::driver::opening::{self, OpeningIo, RefusingIo, Unopened};
use straumr_time::{Cutoff, over};

/// A stream that is polled waits with `Pending`. What it calls a timeout itself
/// is its end, and not that of the deadline of the opening.
struct TokioIo<'a, S>(&'a mut S, Cutoff, straumr_time::Budget);

impl<S: AsyncRead + AsyncWrite + Unpin> OpeningIo for TokioIo<'_, S> {
    fn allowance(&mut self) -> Option<&mut straumr_time::Budget> {
        Some(&mut self.2)
    }
    fn poll_read(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = ReadBuf::new(chunk);
        ready!(Pin::new(&mut *self.0).poll_read(cx, &mut buf)).map_err(over)?;
        Poll::Ready(Ok(buf.filled().len()))
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0).poll_write(cx, bytes).map_err(over)
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_flush(cx).map_err(over)
    }

    fn cutoff(&self) -> Option<&Cutoff> {
        Some(&self.1)
    }

    fn cap(&mut self, time: straumr_time::Timeout) -> Option<Cutoff> {
        self.1 = self.1.within(time);
        Some(self.1.clone())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> RefusingIo for TokioIo<'_, S> {
    fn poll_end_output(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0).poll_shutdown(cx)
    }

    fn poll_discard(&mut self, cx: &mut Context<'_>, chunk: &mut [u8]) -> Poll<io::Result<usize>> {
        self.poll_read(cx, chunk)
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
/// These four run on the clock of the runtime they are called in, and return an I/O error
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
/// use straumr_ws::{AcceptPolicy, ClientHandshake, tokio as ws};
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
///     ws::connect_with(client, "a.example", "/ws", &offer),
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
    accept_until(stream, policy, &by_default()?).await
}

/// Accepts an upgrade within one absolute deadline, including the reply. The
/// connection goes on with the clock of the deadline.
///
/// # Errors
///
/// Returns an I/O timeout if the deadline elapses, or an error from [`accept_with`].
///
/// # Examples
///
/// ```
/// use std::{sync::Arc, time::Duration};
/// use straumr_ws::{AcceptPolicy, Cutoff, tokio as ws};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let (_silent, server) = tokio::io::duplex(1024);
/// let clock = Arc::new(ws::TokioClock::current());
/// let deadline = Cutoff::after(clock, Duration::from_millis(10));
/// let accepted = ws::accept_until(server, &AcceptPolicy::new(), &deadline).await;
/// assert!(accepted.unwrap_err().is_timeout());
/// # }
/// ```
pub async fn accept_until<S>(
    mut stream: S,
    policy: &AcceptPolicy,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Negotiated), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connection = crate::conn::fresh_id();
    // Only this race decides what the caller hears. A refusal that came out of it stands,
    // whatever becomes of the time after that.
    let mut io = TokioIo(
        &mut stream,
        deadline.clone(),
        straumr_time::Budget::default(),
    );
    let opened = {
        let opening = pin!(opening::accept(&mut io, policy, connection));
        deadline.race(opening, Unopened::Failed(too_late())).await
    };
    let accepted = opening::complete_accept(&mut io, connection, opened).await?;
    let ws = WebSocket::from_upgraded_with_clock(
        stream,
        &[],
        accepted.connection,
        Arc::clone(deadline.clock()),
    );
    Ok((ws, accepted.handshake))
}

fn by_default() -> Result<Cutoff, Error> {
    Ok(Cutoff::after(own_clock()?, crate::OPENING_TIMEOUT))
}

/// Opens a WebSocket over `stream` as a client: writes the request for `path`
/// on `host` with a fresh nonce, verifies the `101`, and returns the
/// connection. [`WsUrl`](crate::WsUrl) takes both out of a URL. The time for it is that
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
pub async fn connect<S>(stream: S, host: &str, path: &str) -> Result<WebSocket<S>, Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let handshake = ClientHandshake::template();
    Ok(connect_with(stream, host, path, &handshake).await?.0)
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
    host: &str,
    path: &str,
    handshake: &crate::ClientOptions,
) -> Result<(WebSocket<S>, Option<crate::SelectedProtocol>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    connect_until(stream, host, path, handshake, &by_default()?).await
}

async fn connect_on<S>(
    mut stream: S,
    destination: crate::Destination<'_>,
    handshake: &crate::ClientOptions,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Option<crate::SelectedProtocol>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut io = TokioIo(
        &mut stream,
        deadline.clone(),
        straumr_time::Budget::default(),
    );
    let (connection, protocol) = opening::connect(&mut io, destination, handshake).await?;
    let ws =
        WebSocket::from_upgraded_with_clock(stream, &[], connection, Arc::clone(deadline.clock()));
    Ok((ws, protocol))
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
    host: &str,
    path: &str,
    handshake: &crate::ClientOptions,
    deadline: &Cutoff,
) -> Result<(WebSocket<S>, Option<crate::SelectedProtocol>), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let opening = pin!(connect_on(
        stream,
        crate::Destination::new(host, path)?,
        handshake,
        deadline
    ));
    deadline.race(opening, too_late()).await
}

fn too_late() -> Error {
    Error::opening(crate::IoOperation::Opening, io::ErrorKind::TimedOut.into())
}

#[test]
fn guide_opening_cap_respects_the_remaining_budget() {
    let clock = straumr_test_support::HandClock::new();
    let (mut stream, _other) = ::tokio::io::duplex(1);
    let end = Cutoff::after(clock.handle(), Duration::from_secs(5));
    clock.advance(Duration::from_secs(2));
    for limit in [1, 8] {
        let mut opening = TokioIo(&mut stream, end.clone(), straumr_time::Budget::default());
        let capped = opening
            .cap(straumr_time::Timeout::After(Duration::from_secs(limit)))
            .unwrap();
        let expected = Duration::from_secs(limit.min(3));
        assert_eq!(capped.left(), straumr_time::Remaining::For(expected));
        assert_eq!(
            opening.cutoff().unwrap().left(),
            straumr_time::Remaining::For(expected)
        );
    }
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
        let mut opening = pin!(connect(&mut stream, "a", "/"));
        assert!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }
    assert_eq!(stream.0, straumr_time::Budget::LIMIT);
}
