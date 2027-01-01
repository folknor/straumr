//! Asynchronous wire and task fixtures.
use super::*;
use crate::stream::asynchronous::{Both, Wire};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    task::Wake,
};
use straumr_base::panics::discard;
use straumr_test_support::hostile;

/// One waker per direction, as sockets and pipes have.
enum Lone {}
impl Lone {
    fn poll<T>(
        io: &mut Pipe,
        cx: &Context<'_>,
        way: usize,
        op: impl FnOnce(&mut Pipe) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        io.give_way();
        match op(io) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                io.wakers[way] = Some(cx.waker().clone());
                Poll::Pending
            }
            result => Poll::Ready(result),
        }
    }
}
impl Wire<Pipe> for Lone {
    fn read(io: &mut Pipe, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if let Some((left, Cue::PutOff)) = io.script[Direction::Read as usize].front_mut() {
            *left -= 1;
            if *left == 0 {
                io.script[Direction::Read as usize].pop_front();
            }
            return straumr_host::stream::come_again(cx);
        }
        Self::poll(io, cx, 0, |io| Read::read(io, buf))
    }
    fn write(io: &mut Pipe, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Self::poll(io, cx, 1, |io| Write::write(io, buf))
    }
    fn flush(io: &mut Pipe, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll(io, cx, 1, Write::flush)
    }
    fn close(io: &mut Pipe, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll(io, cx, 1, |io| {
            io.cue(Direction::Close)?;
            io.closes += 1;
            io.flushes.extend(core::mem::take(&mut io.lost));
            let kind = core::mem::replace(&mut io.closing, ErrorKind::NotConnected);
            Err(kind.into())
        })
    }
}

impl Wire<Lent> for Lone {
    fn read(io: &mut Lent, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        <Self as Wire<Pipe>>::read(&mut io.0.borrow_mut(), cx, buf)
    }
    fn write(io: &mut Lent, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        <Self as Wire<Pipe>>::write(&mut io.0.borrow_mut(), cx, buf)
    }
    fn flush(io: &mut Lent, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <Self as Wire<Pipe>>::flush(&mut io.0.borrow_mut(), cx)
    }
    fn close(io: &mut Lent, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <Self as Wire<Pipe>>::close(&mut io.0.borrow_mut(), cx)
    }
}

#[derive(Default)]
struct Task(AtomicUsize);
impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}
struct Tasks {
    reader: Arc<Task>,
    writer: Arc<Task>,
}
impl Tasks {
    fn new() -> Self {
        Self {
            reader: Arc::default(),
            writer: Arc::default(),
        }
    }
    /// Whether each was woken since the last time.
    fn woken(&self) -> (bool, bool) {
        let woken = |task: &Task| task.0.swap(0, Ordering::Relaxed) > 0;
        (woken(&self.reader), woken(&self.writer))
    }
    fn read(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.reader));
        s.poll_plain::<Lone>(&mut Context::from_waker(&waker), <[u8]>::len)
    }
    fn write(&self, s: &mut TlsStream<Pipe>, data: &[u8]) -> Poll<io::Result<usize>> {
        let waker = Waker::from(Arc::clone(&self.writer));
        s.poll_send::<Lone>(&mut Context::from_waker(&waker), data)
    }
    fn flush(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.writer));
        s.poll_flush_all::<Lone>(&mut Context::from_waker(&waker))
    }
    fn close(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.writer));
        s.attempt_end::<Lone>(&mut Context::from_waker(&waker))
            .into_poll()
            .map_ok(drop)
    }
}
fn room(s: &mut TlsStream<Pipe>, room: usize) {
    s.get_mut().room = room;
    if let Some(waker) = s.get_mut().wakers[1].take() {
        waker.wake();
    }
}
fn failed<T: fmt::Debug>(poll: Poll<io::Result<T>>) -> ErrorKind {
    match poll {
        Poll::Ready(result) => kind(result),
        Poll::Pending => panic!("it goes on"),
    }
}

/// What each call was interrupted since the last look.
fn cuts(s: &mut TlsStream<Pipe>) -> [usize; 3] {
    core::mem::take(&mut s.get_mut().interrupted)
}
const ONCE: usize = crate::stream::limits::RETRIES + 1;

mod budgets;
mod closing;
mod handshake;
mod loss;
mod wakers;
