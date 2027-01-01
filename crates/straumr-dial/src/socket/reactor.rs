//! Sockets of the async-io reactor, and a wake for it that Windows needs.
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    future::poll_fn,
    io,
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Instant,
};

/// The reactor still shares the socket at the point of extraction.
#[derive(Debug)]
pub struct SharedSocket;
impl std::fmt::Display for SharedSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the socket is shared")
    }
}
impl std::error::Error for SharedSocket
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for SharedSocket {}

/// Sees to it that the reactor learns of a wait for a socket.
///
/// On Windows it can miss one. `polling` 3.12.0 puts the wait in a queue if
/// nobody polls the system at the moment. If the reactor's thread empties the
/// queue between that question and the push, and then blocks, nothing watches
/// the socket until something else wakes the reactor. The connection stalls
/// until its deadline, or for good without one:
/// <https://github.com/smol-rs/polling/issues/271>.
///
/// So each wait is followed by a timer. The reactor ends its round for it, and
/// begins the next one with the queue. This rests on what async-io 2.7.0 does: a
/// new timer notifies the reactor at once, and a timer that is due ends the round
/// as well. A reactor that did neither would need another remedy.
///
/// It can go once this crate requires a `polling` that has the fix. An update of
/// the lockfile here is not enough, since those who depend on this crate have
/// their own.
#[derive(Debug, Default)]
struct Rearm(Option<async_io::Timer>);

impl Rearm {
    /// To be given what each poll of the socket returned.
    fn after<T>(&mut self, polled: Poll<T>) -> Poll<T> {
        if cfg!(windows) && polled.is_pending() {
            // An interval that has begun registers its next instant in its first
            // poll, however long the thread was held up before that. It wakes
            // nobody and is not polled again, so it fires once.
            // real-time: the reactor has to go on also while the client's clock is paused.
            let begin = Instant::now();
            // real-time: as above.
            let mut timer = async_io::Timer::interval_at(begin, super::tuning::REARM);
            let mut cx = Context::from_waker(Waker::noop());
            let _begun = futures_lite::Stream::poll_next(Pin::new(&mut timer), &mut cx);
            self.0 = Some(timer);
        }
        polled
    }
}

/// Waits for the reactor in the name of a socket.
pub(super) async fn rearmed<T>(wait: impl Future<Output = T>) -> T {
    let mut wait = pin!(wait);
    let mut rearm = Rearm::default();
    poll_fn(|cx| rearm.after(wait.as_mut().poll(cx))).await
}

/// A TCP connection on the async-io reactor. What is below it is not given out:
/// on Windows a wait that this type does not know of can be missed.
pub(super) struct AsyncIoStream {
    socket: async_net::TcpStream,
    rearm: Rearm,
}

impl std::fmt::Debug for AsyncIoStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AsyncIoStream(..)")
    }
}

impl AsyncIoStream {
    pub(super) fn new(socket: async_io::Async<std::net::TcpStream>) -> Self {
        Self {
            socket: socket.into(),
            rearm: Rearm::default(),
        }
    }

    /// Off the reactor, and still non-blocking.
    pub(super) fn into_std(self) -> io::Result<std::net::TcpStream> {
        let shared: Arc<async_io::Async<std::net::TcpStream>> = self.socket.into();
        Arc::try_unwrap(shared)
            .map_err(|_| io::Error::other(SharedSocket))?
            .into_inner()
    }
}

impl AsyncRead for AsyncIoStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.rearm.after(straumr_host::stream::poll_stream(
            Pin::new(&mut this.socket).poll_read(cx, buf),
            cx,
        ))
    }
}

impl AsyncWrite for AsyncIoStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.rearm.after(straumr_host::stream::poll_stream(
            Pin::new(&mut this.socket).poll_write(cx, buf),
            cx,
        ))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        // TCP has no userspace buffer. Flushing async-net would also drop the
        // writable future that a pending poll_write registered with the reactor.
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.rearm.after(straumr_host::stream::poll_stream(
            Pin::new(&mut this.socket).poll_close(cx),
            cx,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, net::TcpListener, sync::mpsc, task::Wake};
    use straumr_test_host::Peer;
    use straumr_test_support::patience;

    #[test]
    fn flushing_keeps_the_wake_for_a_pending_write() {
        struct Signal(mpsc::Sender<()>);
        impl Wake for Signal {
            fn wake(self: Arc<Self>) {
                let _sent = self.0.send(());
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let far = Peer::connect_with_buffer(listener.local_addr().unwrap(), 16384, patience());
        let (near, _) = listener.accept().unwrap();
        let mut near = AsyncIoStream::new(async_io::Async::new(near).unwrap());
        let mut near = Pin::new(&mut near);
        let (signal, wake) = mpsc::channel();
        let waker = Waker::from(Arc::new(Signal(signal)));
        let mut cx = Context::from_waker(&waker);
        let mut sent = 0;
        let data = [1; 1 << 16];
        while let Poll::Ready(written) = near.as_mut().poll_write(&mut cx, &data) {
            let n = written.unwrap();
            assert_ne!(n, 0);
            sent += n;
        }
        assert_ne!(sent, 0);
        assert!(matches!(near.poll_flush(&mut cx), Poll::Ready(Ok(()))));
        drop(waker);

        // Only the blocked write can wake us when the peer makes room.
        let sent = u64::try_from(sent).unwrap();
        assert_eq!(
            io::copy(&mut far.take(sent), &mut io::sink()).unwrap(),
            sent
        );
        wake.recv_timeout(patience()).unwrap();
    }
}
