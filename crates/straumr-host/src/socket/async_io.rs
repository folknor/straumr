//! A Unix socket on the async-io reactor, whose writer hears that there will never be room
//! again.
use super::look::Look;
use crate::stream::{lasting, poll_again};
use async_io::Async;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    fmt,
    io::{self, ErrorKind, Read, Write},
    net::Shutdown,
    os::fd::{AsFd, BorrowedFd},
    os::unix::net,
    pin::Pin,
    task::{Context, Poll, ready},
};

/// A Unix socket on the async-io reactor, for output as well that finds no room.
///
/// Linux tells nobody who waits for room that the write side was shut down, or that the peer
/// has shut down reading and keeps the socket. A write that waits for the reactor alone waits
/// for ever then, unless a timeout ends it. One to this looks again at intervals of [`crate::SAMPLE`],
/// and fails with [`BrokenPipe`](ErrorKind::BrokenPipe).
///
/// The connector `Unix` of straumr-dial uses it on the blocking driver. In a connector of your own,
/// put the socket into one before anything else is done with it, and TLS over that. On Tokio
/// the `UnixStream` of `straumr_host::socket::tokio` does the same.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use straumr_host::socket::async_io::UnixStream;
///
/// let socket = async_io::Async::<std::os::unix::net::UnixStream>::connect("/run/a.sock").await?;
/// let stream = UnixStream::from(socket);
/// # drop(stream);
/// # Ok(())
/// # }
/// ```
pub struct UnixStream {
    socket: Async<net::UnixStream>,
    look: Look,
}

impl From<Async<net::UnixStream>> for UnixStream {
    fn from(socket: Async<net::UnixStream>) -> Self {
        Self {
            socket,
            look: Look::default(),
        }
    }
}
impl fmt::Debug for UnixStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnixStream(..)")
    }
}
impl AsFd for UnixStream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

impl AsyncRead for UnixStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        read_ready(
            cx,
            || self.socket.get_ref().read(buf),
            |cx| self.socket.poll_readable(cx),
        )
    }
}

fn read_ready(
    cx: &mut Context<'_>,
    mut read: impl FnMut() -> io::Result<usize>,
    mut readable: impl FnMut(&mut Context<'_>) -> Poll<io::Result<()>>,
) -> Poll<io::Result<usize>> {
    let mut left = crate::tuning::READS;
    loop {
        match read() {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                ready!(readable(cx)).map_err(unwatched)?;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted && left > 0 => left -= 1,
            read => return poll_again(Poll::Ready(read), cx),
        }
    }
}
impl AsyncWrite for UnixStream {
    /// Asks the system in every poll, so a look only has to come back here.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let Self { socket, look } = &mut *self;
        write_ready(socket, cx, data, |cx| look.poll_due(cx))
    }
    /// Nothing is kept here.
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        poll_again(
            Poll::Ready(self.socket.get_ref().shutdown(Shutdown::Write)),
            cx,
        )
    }
}

fn write_ready(
    socket: &Async<net::UnixStream>,
    cx: &mut Context<'_>,
    data: &[u8],
    mut due: impl FnMut(&mut Context<'_>) -> Poll<()>,
) -> Poll<io::Result<usize>> {
    if data.is_empty() {
        return Poll::Ready(Ok(0));
    }
    loop {
        match socket.get_ref().write(data) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            written => return poll_again(Poll::Ready(written), cx),
        }
        match socket.poll_writable(cx) {
            Poll::Ready(room) => room.map_err(unwatched)?,
            Poll::Pending => ready!(due(cx)),
        }
    }
}

/// The reactor could not watch the socket. That is final, whatever the kind says: the reactor
/// has kept the waker by then, and does not try again for the same one.
fn unwatched(error: io::Error) -> io::Error {
    match lasting(error.kind()) {
        kind if kind == error.kind() => error,
        kind => io::Error::new(kind, error),
    }
}

#[cfg(test)]
impl UnixStream {
    pub(super) fn waits(&self) -> bool {
        self.look.is_set()
    }
}

#[test]
fn settings_unix_retries() {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut calls = 0;
    assert!(
        read_ready(
            &mut cx,
            || {
                calls += 1;
                Err(ErrorKind::Interrupted.into())
            },
            |_| unreachable!()
        )
        .is_pending()
    );
    assert_eq!(calls, crate::tuning::READS + 1);
    let (near, _peer) = Async::<net::UnixStream>::pair().unwrap();
    while write_ready(&near, &mut cx, &[1; 1 << 16], |_| Poll::Pending).is_ready() {}
    let mut looks = 0;
    let result = write_ready(&near, &mut cx, b"x", |_| {
        looks += 1;
        if looks == 1 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    });
    assert!(result.is_pending());
    assert_eq!(looks, 2);
}
