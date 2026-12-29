//! A Unix socket on the async-io reactor, whose writer hears that there will never be room
//! again.
use async_io::Async;
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    fmt,
    io::{self, ErrorKind, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    pin::Pin,
    task::{Context, Poll, ready},
};
use straumr_time::{lasting, poll_again, sockets::Look};

/// A Unix socket on the async-io reactor, for output as well that finds no room.
///
/// Linux tells nobody who waits for room that the write side was shut down, or that the peer
/// has shut down reading and keeps the socket. A write that waits for the reactor alone waits
/// for ever then, unless a timeout ends it. One to this looks again at intervals of [`straumr_time::sockets::SAMPLE`],
/// and fails with [`BrokenPipe`](ErrorKind::BrokenPipe).
///
/// The connector `Unix` uses it on the blocking driver. In a connector of your own,
/// put the socket into one before anything else is done with it, and TLS over that. On Tokio
/// `straumr_time::UnixStream` does the same.
///
/// ```no_run
/// # async fn run() -> std::io::Result<()> {
/// use straumr_http::socket::AsyncIoUnixStream;
///
/// let socket = async_io::Async::<std::os::unix::net::UnixStream>::connect("/run/a.sock").await?;
/// let stream = AsyncIoUnixStream::from(socket);
/// # drop(stream);
/// # Ok(())
/// # }
/// ```
pub struct AsyncIoUnixStream {
    socket: Async<UnixStream>,
    look: Look,
}

impl From<Async<UnixStream>> for AsyncIoUnixStream {
    fn from(socket: Async<UnixStream>) -> Self {
        Self {
            socket,
            look: Look::default(),
        }
    }
}
impl fmt::Debug for AsyncIoUnixStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AsyncIoUnixStream(..)")
    }
}

impl AsyncRead for AsyncIoUnixStream {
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
    let mut left = super::tuning::READS;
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
impl AsyncWrite for AsyncIoUnixStream {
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
    socket: &Async<UnixStream>,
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
mod tests {
    use super::*;
    use futures_lite::{
        AsyncReadExt, AsyncWriteExt,
        future::{block_on, poll_fn, poll_once, zip},
    };
    use straumr_test_support::{patience, watched};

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
        assert_eq!(calls, super::super::tuning::READS + 1);
        let (near, _peer, _) = block_on(full());
        let mut looks = 0;
        let result = write_ready(&near.socket, &mut cx, b"x", |_| {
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

    /// With no room left.
    async fn full() -> (AsyncIoUnixStream, Async<UnixStream>, usize) {
        let (near, far) = Async::<UnixStream>::pair().unwrap();
        let mut near = AsyncIoUnixStream::from(near);
        assert_eq!(
            format!("{near:?} {near:#?}"),
            "AsyncIoUnixStream(..) AsyncIoUnixStream(..)"
        );
        let mut sent = 0;
        while let Some(n) = poll_once(near.write(&[1; 1 << 16])).await {
            sent += n.unwrap();
        }
        (near, far, sent)
    }

    #[test]
    fn a_socket_that_is_shut_down_ends_a_wait_for_room() {
        // On macOS the peer's end of reading says nothing to whoever writes.
        let peers: &[bool] = if cfg!(target_os = "linux") {
            &[false, true]
        } else {
            &[false]
        };
        for &by_the_peer in peers {
            let ended = watched(patience(), move || {
                block_on(async {
                    let (mut near, far, _) = full().await;
                    let own = near.socket.get_ref().try_clone().unwrap();
                    let mut polls = 0;
                    // It has found no room twice and a look is set. No timer of the test can wake it.
                    let ended = poll_fn(|cx| {
                        let written = Pin::new(&mut near).poll_write(cx, b"x");
                        polls += 1;
                        if polls == 2 {
                            assert!(written.is_pending());
                            if by_the_peer {
                                far.get_ref().shutdown(Shutdown::Read).unwrap();
                            } else {
                                own.shutdown(Shutdown::Write).unwrap();
                            }
                        }
                        written
                    });
                    ended.await
                })
            });
            assert_eq!(ended.unwrap_err().kind(), ErrorKind::BrokenPipe);
        }
    }

    /// With the usual buffers Linux does not tell of as little room as this makes either. What goes out is what the caller has by then.
    #[test]
    fn a_look_that_finds_room_sends_what_there_is_now() {
        watched(patience(), || {
            block_on(async {
                let (mut near, mut far, sent) = full().await;
                let mut taken = vec![0; 1 << 16];
                let mut polls = 0;
                let write = poll_fn(|cx| {
                    polls += 1;
                    let data = if polls == 1 { b"zz" } else { b"ab" };
                    Pin::new(&mut near).poll_write(cx, data)
                });
                let (n, first) = zip(write, far.read(&mut taken)).await;
                let (n, first) = (n.unwrap(), first.unwrap());
                assert!(n > 0 && polls > 1);
                near.close().await.unwrap();
                let mut rest = Vec::new();
                far.read_to_end(&mut rest).await.unwrap();
                assert_eq!(first + rest.len(), sent + n);
                let (old, new) = rest.split_at(sent - first);
                assert!(taken[..first].iter().chain(old).all(|b| *b == 1));
                assert_eq!(new, &b"ab"[..n]);
            });
        });
    }

    #[test]
    fn empty_output_is_written_at_once() {
        block_on(async {
            let (mut near, _far, _) = full().await;
            assert_eq!(poll_once(near.write(b"")).await.unwrap().unwrap(), 0);
        });
    }
}
