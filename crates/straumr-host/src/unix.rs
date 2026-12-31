//! A Unix socket on Tokio, whose writer hears that there will never be room again.
use crate::{poll_again, sockets::Look};
use rustix::net::{SendFlags, send};
use std::{
    io::{self, IoSlice},
    os::fd::{AsFd, BorrowedFd},
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    task::coop::has_budget_remaining,
};

/// Tokio's Unix socket, for output as well that finds no room.
///
/// Linux tells nobody who waits for room that the write side was shut down, or that the peer
/// has shut down reading and keeps the socket. A write to Tokio's own waits for ever then,
/// unless a timeout ends it. One to this looks again at intervals of [crate::SAMPLE], and fails with
/// [`BrokenPipe`](io::ErrorKind::BrokenPipe).
///
/// Only what holds the socket itself can look. So put a Unix socket into this before anything
/// else is done with it, and TLS, a WebSocket or a server over this:
///
/// ```no_run
/// # async fn run(listener: tokio::net::UnixListener) -> std::io::Result<()> {
/// use straumr_host::UnixStream;
///
/// let (socket, _) = listener.accept().await?;
/// let stream = UnixStream::from(socket);
/// # drop(stream);
/// # Ok(())
/// # }
/// ```
///
/// The servers of straumr-server and the Unix connector of straumr-http do so by themselves.
pub struct UnixStream {
    socket: tokio::net::UnixStream,
    look: Look,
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
    /// What becomes of a write of which Tokio said `written`. `data` is what the caller has,
    /// or the first part of it.
    fn written(
        &mut self,
        cx: &mut Context<'_>,
        data: &[u8],
        written: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        // Without budget it is not room that is waited for: Tokio gives the budget back if the
        // socket is not ready, so it has put the task off itself, and wakes it.
        if written.is_pending() && has_budget_remaining() {
            return self.poll_look(cx, data);
        }
        poll_again(written, cx)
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
            ready!(self.look.poll_due(cx));
            match send(&self.socket, data, FLAGS).map_err(io::Error::from) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                sent => return poll_again(Poll::Ready(sent), cx),
            }
        }
    }
}
impl From<tokio::net::UnixStream> for UnixStream {
    fn from(socket: tokio::net::UnixStream) -> Self {
        Self {
            socket,
            look: Look::default(),
        }
    }
}
impl AsFd for UnixStream {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.socket.as_fd()
    }
}
impl std::fmt::Debug for UnixStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnixStream(..)")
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
        let written = Pin::new(&mut self.socket).poll_write(cx, data);
        self.written(cx, data, written)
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
        let written = Pin::new(&mut self.socket).poll_write_vectored(cx, data);
        self.written(cx, &data[0], written)
    }
    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sockets::SAMPLE;
    use std::{
        future::{Future, poll_fn},
        net::Shutdown,
        pin::pin,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        task::{Wake, Waker},
    };
    use straumr_test_wait::{patience, woken_within};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn it_can_be_shared_as_tokios_can() {
        fn both<T: Send + Sync + Unpin>() {}
        both::<UnixStream>();
    }

    /// With no room left.
    async fn full() -> (UnixStream, tokio::net::UnixStream, usize) {
        let (near, far) = tokio::net::UnixStream::pair().unwrap();
        let mut near = UnixStream::from(near);
        assert_eq!(
            format!("{near:?} {near:#?}"),
            "UnixStream(..) UnixStream(..)"
        );
        let mut sent = 0;
        loop {
            match futures_lite::future::poll_once(near.write(&[1; 1 << 16])).await {
                Some(n) => sent += n.unwrap(),
                None if near.look.is_set() => break,
                // Cooperative exhaustion can defer a write before trying the socket.
                None => tokio::task::yield_now().await,
            }
        }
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
                let peer = far.as_fd().try_clone_to_owned().unwrap();
                let (socket, side) = if by_the_peer {
                    (peer, Shutdown::Read)
                } else {
                    (own, Shutdown::Write)
                };
                let mut vain = 0;
                // It has found no room twice and a look is set. No timer of the test can wake it.
                let write = poll_fn(move |cx| {
                    let near = Pin::new(&mut near);
                    let written = if vectored {
                        near.poll_write_vectored(cx, &[IoSlice::new(b""), IoSlice::new(b"x")])
                    } else {
                        near.poll_write(cx, b"x")
                    };
                    // Without budget it has not been to the socket.
                    if written.is_pending() && has_budget_remaining() {
                        vain += 1;
                        if vain == 2 {
                            socket2::SockRef::from(&socket).shutdown(side).unwrap();
                        }
                    }
                    written
                });
                let ended = woken_within(patience(), write).await;
                let ended = ended.expect("nobody noticed");
                drop(far);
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
        let write = tokio::spawn(async move {
            let n = near.write(b"ab").await.unwrap();
            (near, n)
        });
        let (mut near, n) = woken_within(patience(), write).await.unwrap().unwrap();
        assert!(n > 0);
        sent += n;
        const REST: usize = 1 << 20;
        // In a task of its own, or the reader's wakes would poll it too.
        let write = tokio::spawn(async move {
            near.write_all(&vec![3; REST]).await.unwrap();
            near.shutdown().await.unwrap();
        });
        let mut all = Vec::new();
        let read = woken_within(patience(), far.read_to_end(&mut all)).await;
        read.expect("nobody wakes the write").unwrap();
        write.await.unwrap();
        assert_eq!(first + all.len(), sent + REST);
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
        // real-time: a look goes by the system's clock.
        assert!(woken_within(SAMPLE * 7 / 2, write).await.is_err());
        assert!((2..=6).contains(&polls), "{polls}");
    }

    /// Tokio puts off a task that has used its share of a turn. A look that is due does not go
    /// past that, and the write goes on in the next turn with nothing else to wake it.
    #[tokio::test]
    async fn a_look_leaves_the_turn_to_others() {
        let (mut near, mut far, sent) = full().await;
        // real-time: the look goes by the system's clock, and has to be due from here on.
        tokio::time::sleep(SAMPLE * 3 / 2).await;
        far.read_exact(&mut vec![0; sent]).await.unwrap();
        // So has the reactor.
        near.socket.writable().await.unwrap();
        // Of this write alone, so that nothing else can pass for its wake.
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        let waker = Waker::from(Arc::clone(&woken));
        poll_fn(|cx| {
            while has_budget_remaining() {
                let used = pin!(tokio::task::coop::consume_budget()).poll(cx);
                assert!(used.is_ready());
            }
            let mut cx = Context::from_waker(&waker);
            let written = Pin::new(&mut near).poll_write(&mut cx, b"x");
            assert!(written.is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(near.look.is_set());
        let wake = async {
            while !woken.0.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        };
        woken_within(patience(), wake)
            .await
            .expect("nobody wakes the write");
        let nothing = far.try_read(&mut [0]).unwrap_err();
        assert_eq!(nothing.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(near.write(b"x").await.unwrap(), 1);
        assert_eq!(far.read(&mut [0; 2]).await.unwrap(), 1);
    }

    struct Woken(AtomicBool);
    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }
}
