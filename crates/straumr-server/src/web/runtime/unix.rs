//! A Unix socket on Tokio, whose writer hears that there will never be room again.
use rustix::net::{SendFlags, send};
use std::{
    io::{self, IoSlice},
    os::fd::{AsFd, BorrowedFd},
    pin::Pin,
    task::{Context, Poll, ready},
    time::Instant,
};
use straumr_time::{Clock, Sleep, SystemClock, sockets::SAMPLE};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Tokio's Unix socket, for output as well that finds no room.
///
/// Linux tells nobody who waits for room that the write side was shut down, or that the peer
/// has shut down reading and keeps the socket. A write to Tokio's own waits for ever then,
/// unless a timeout ends it. One to this looks again every tenth of a second, and fails with
/// [`BrokenPipe`](io::ErrorKind::BrokenPipe).
///
/// The [`Server`](super::Server) serves the connections of its Unix listeners over it. Give
/// one to [`serve_connection`](super::serve_connection), or return it from the hook of
/// [`tcp_with`](super::Server::tcp_with), if there is a Unix socket below:
///
/// ```no_run
/// # async fn run(listener: tokio::net::UnixListener) -> std::io::Result<()> {
/// use straumr_server::web::runtime::UnixStream;
///
/// let (socket, _) = listener.accept().await?;
/// let stream = UnixStream::from(socket);
/// # drop(stream);
/// # Ok(())
/// # }
/// ```
pub struct UnixStream {
    socket: tokio::net::UnixStream,
    /// When to look again. It stays over a write that goes well, so that a busy socket sets
    /// no timer for each.
    look: Option<Sleep>,
}
impl UnixStream {
    /// Tokio's socket alone. A write to that can wait for ever.
    pub fn into_inner(self) -> tokio::net::UnixStream {
        self.socket
    }
    /// Who the peer is, as the system says.
    pub fn peer_cred(&self) -> io::Result<tokio::net::unix::UCred> {
        self.socket.peer_cred()
    }
    /// Tokio had no room for `data`, and wakes the task once it hears of some. Try the socket
    /// itself if it is time to.
    ///
    /// Tokio asks the system only if it was told of room, so this goes past it. Its reactor may
    /// not hear of what comes of that. Nothing here relies on it: for as long as the write
    /// waits, the next look is set, whatever else wakes the task.
    fn poll_look(&mut self, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        // Without the flag it is as with Tokio's own write there.
        #[cfg(any(target_vendor = "apple", target_os = "redox"))]
        const FLAGS: SendFlags = SendFlags::DONTWAIT;
        #[cfg(not(any(target_vendor = "apple", target_os = "redox")))]
        const FLAGS: SendFlags = SendFlags::DONTWAIT.union(SendFlags::NOSIGNAL);
        loop {
            // real-time: it samples the socket. Tokio's time may be paused.
            let next = || SystemClock.sleep_until(Instant::now() + SAMPLE);
            let look = self.look.get_or_insert_with(next);
            ready!(look.as_mut().poll(cx));
            self.look = None;
            match send(&self.socket, data, FLAGS).map_err(io::Error::from) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                sent => return Poll::Ready(sent),
            }
        }
    }
}
impl From<tokio::net::UnixStream> for UnixStream {
    fn from(socket: tokio::net::UnixStream) -> Self {
        Self { socket, look: None }
    }
}
impl AsFd for UnixStream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}
impl std::fmt::Debug for UnixStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("UnixStream").field(&self.socket).finish()
    }
}
impl AsyncRead for UnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}
impl AsyncWrite for UnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match Pin::new(&mut self.socket).poll_write(cx, data) {
            Poll::Pending => self.poll_look(cx, data),
            written => written,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        // The system takes so many slices at a time, and if those are all empty it says that
        // nothing was written.
        let Some(first) = data.iter().position(|part| !part.is_empty()) else {
            return Poll::Ready(Ok(0));
        };
        let data = &data[first..];
        match Pin::new(&mut self.socket).poll_write_vectored(cx, data) {
            Poll::Pending => self.poll_look(cx, &data[0]),
            written => written,
        }
    }
    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, net::Shutdown, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    /// A test that hangs fails.
    const LONG: Duration = Duration::from_secs(10);

    /// With no room left.
    async fn full() -> (UnixStream, tokio::net::UnixStream, usize) {
        let (near, far) = tokio::net::UnixStream::pair().unwrap();
        let mut near = UnixStream::from(near);
        let mut sent = 0;
        while let Some(n) = futures_lite::future::poll_once(near.write(&[1; 1 << 16])).await {
            sent += n.unwrap();
        }
        assert!(near.look.is_some());
        (near, far, sent)
    }

    #[tokio::test]
    async fn a_socket_that_is_shut_down_ends_a_wait_for_room() {
        // On macOS the peer's end of reading says nothing to whoever writes.
        let peers: &[bool] = if cfg!(target_os = "linux") {
            &[false, true]
        } else {
            &[false]
        };
        for &by_the_peer in peers {
            for vectored in [false, true] {
                let (mut near, far, _) = full().await;
                let own = near.as_fd().try_clone_to_owned().unwrap();
                let shut = async {
                    // The write waits by then, and has looked in vain.
                    tokio::time::sleep(SAMPLE * 3 / 2).await;
                    let (socket, side) = if by_the_peer {
                        (far.as_fd(), Shutdown::Read)
                    } else {
                        (own.as_fd(), Shutdown::Write)
                    };
                    socket2::SockRef::from(&socket).shutdown(side).unwrap();
                };
                let write = async {
                    if vectored {
                        near.write_vectored(&[IoSlice::new(b""), IoSlice::new(b"x")])
                            .await
                    } else {
                        near.write(b"x").await
                    }
                };
                let both = async { tokio::join!(write, shut).0 };
                let ended = timeout(LONG, both).await.expect("nobody noticed");
                assert_eq!(ended.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
            }
        }
    }

    /// What a look sends is counted once, and is what the caller has by then.
    #[tokio::test]
    async fn what_a_look_sends_arrives_once() {
        let (mut near, mut far, mut sent) = full().await;
        // Too little for the system to tell of it on Linux.
        let mut taken = vec![0; 1 << 16];
        let first = far.read(&mut taken).await.unwrap();
        assert!(taken[..first].iter().all(|b| *b == 1));
        let n = timeout(LONG, near.write(b"ab")).await.unwrap().unwrap();
        assert!(n > 0);
        sent += n;
        let rest = vec![3; 1 << 20];
        let write = async {
            near.write_all(&rest).await.unwrap();
            near.shutdown().await.unwrap();
        };
        let mut all = Vec::new();
        let both = async { tokio::join!(write, far.read_to_end(&mut all)).1 };
        timeout(LONG, both).await.unwrap().unwrap();
        assert_eq!(first + all.len(), sent + rest.len());
        let (old, new) = all.split_at(sent - n - first);
        assert!(old.iter().all(|b| *b == 1));
        assert_eq!(new[..n], b"ab"[..n]);
        assert!(new[n..].iter().all(|b| *b == 3));
    }

    /// Nothing to write needs no room, and is no sign that the socket takes nothing.
    #[tokio::test]
    async fn empty_output_is_written_at_once() {
        let (mut near, _far, _) = full().await;
        let mut slices = vec![IoSlice::new(b""); 1 << 11];
        assert_eq!(near.write(b"").await.unwrap(), 0);
        assert_eq!(near.write_vectored(&slices).await.unwrap(), 0);
        let (near, _far) = tokio::net::UnixStream::pair().unwrap();
        let mut near = UnixStream::from(near);
        slices.push(IoSlice::new(b"x"));
        assert_eq!(near.write_vectored(&slices).await.unwrap(), 1);
    }

    /// A socket that nobody reads is not asked all the time.
    #[tokio::test]
    async fn a_wait_looks_now_and_then() {
        let (mut near, _far, _) = full().await;
        let mut polls = 0;
        let write = poll_fn(|cx| {
            polls += 1;
            Pin::new(&mut near).poll_write(cx, b"x")
        });
        assert!(timeout(SAMPLE * 7 / 2, write).await.is_err());
        assert!((2..=6).contains(&polls), "{polls}");
    }
}
