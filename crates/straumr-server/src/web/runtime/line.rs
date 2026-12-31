//! A connection of the Tokio driver as the HTTP/2 layer sees it.
use super::{Owner, Socket, h2};
use crate::{Stopped, time::Deadline};
use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use straumr_base::time::Alarm;
use tokio::io::{AsyncRead, AsyncWrite};

/// The socket of an HTTP/2 connection, with what it waits for besides. Waiters
/// for a notification keep their place in the queue only while they live.
pub(super) struct Line<'p, S, O> {
    pub(super) socket: Socket<'p, S, O>,
    evicted: Pin<Box<dyn Future<Output = ()> + Send>>,
    alarm: Alarm,
}
impl<'p, S, O> Line<'p, S, O> {
    pub(super) fn new(socket: Socket<'p, S, O>) -> Self {
        let wake = Arc::clone(&socket.wake);
        let alarm = Alarm::off(Arc::clone(socket.cfg.transport.clocks.clock()));
        Self {
            socket,
            evicted: Box::pin(async move { wake.notified().await }),
            alarm,
        }
    }
}
/// What is left of the line once HTTP/2 has let go of the stream. Work on the requests can go
/// on, and has the place of the connection for as long.
pub(super) struct Ashore {
    stop: Stopped,
    alarm: Alarm,
}
impl h2::Stay for Ashore {
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.alarm.poll_until(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.stop).poll(cx)
    }
}

/// The connection has a bound of its own on how long it goes on. The budget of
/// its task may be used up by a request that is polled before the socket, every
/// time.
fn unbudgeted<T>(
    cx: &mut Context<'_>,
    poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> h2::Operation<T> {
    let polled = std::pin::pin!(tokio::task::unconstrained(poll_fn(poll))).poll(cx);
    straumr_host::poll_again(polled, cx).map(crate::time::step)
}
impl<S: AsyncRead + AsyncWrite + Unpin, O: Owner> h2::Stay for Line<'_, S, O> {
    fn poll_wait(&mut self, cx: &mut Context<'_>, end: Deadline) -> Poll<()> {
        self.alarm.poll_until(cx, end)
    }
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        Pin::new(&mut self.socket.stop).poll(cx)
    }
}
impl<'p, S: AsyncRead + AsyncWrite + Unpin, O: Owner> h2::Link for Line<'p, S, O> {
    type Wire = Socket<'p, S, O>;
    type Left = Ashore;
    fn wire(&mut self) -> &mut Self::Wire {
        &mut self.socket
    }
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> h2::Operation<usize> {
        let Socket { inlet, stream, .. } = &mut self.socket;
        unbudgeted(cx, |cx| inlet.poll_read(cx, stream, buf))
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, data: &[u8]) -> h2::Operation<usize> {
        let data = crate::blocking::endpoint::first(data);
        let stream = &mut self.socket.stream;
        unbudgeted(cx, |cx| Pin::new(&mut *stream).poll_write(cx, data))
    }
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> h2::Operation<()> {
        let stream = &mut self.socket.stream;
        unbudgeted(cx, |cx| Pin::new(&mut *stream).poll_flush(cx))
    }
    fn has_left(&self) -> bool {
        self.socket.tcp.has_left(&self.socket.stream)
    }
    fn poll_evicted(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        self.evicted.as_mut().poll(cx)
    }
    fn shared(&self) -> Option<h2::Shared> {
        self.socket.owner.shared()
    }
    fn release(self) -> Ashore {
        Ashore {
            stop: self.socket.stop,
            alarm: self.alarm,
        }
    }
}
