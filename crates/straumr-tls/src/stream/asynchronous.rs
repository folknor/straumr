//! One asynchronous TLS driver for both trait families, over the rules in
//! [`drive`](super::drive). It is written once against [`Wire`], and tokio's and futures-io's
//! traits are thin shells over it, so a stream built over a tokio transport implements
//! tokio's traits and one over a futures-io transport implements those.
use super::crew::{Reserved, wait_ready};
use super::drive::{AsyncReadMode, Next, Port, Search, Shaking, Stop};
use super::signing::Schedule;
use super::*;
use core::{
    future::poll_fn,
    marker::PhantomData,
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker, ready},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    task::Wake,
};
use straumr_base::{
    nothing_locked,
    panics::{contain, discard, run_both},
};
use straumr_time::{Asked, Clock, SystemClock, apart, ask, put_off};

/// How the driver reaches a transport of type `S`.
pub(super) trait Wire<S> {
    fn read(io: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
    fn write(io: &mut S, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
    fn flush(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn close(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
}

#[cfg(feature = "tokio")]
pub(super) enum Tokio {}
#[cfg(feature = "tokio")]
impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Wire<S> for Tokio {
    fn read(io: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut buf = tokio::io::ReadBuf::new(buf);
        ready!(Pin::new(io).poll_read(cx, &mut buf))?;
        Poll::Ready(Ok(buf.filled().len()))
    }
    fn write(io: &mut S, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(io).poll_write(cx, buf)
    }
    fn flush(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_flush(cx)
    }
    fn close(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_shutdown(cx)
    }
}

#[cfg(feature = "futures-io")]
pub(super) enum Futures {}
#[cfg(feature = "futures-io")]
impl<S: futures_io::AsyncRead + futures_io::AsyncWrite + Unpin> Wire<S> for Futures {
    fn read(io: &mut S, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        Pin::new(io).poll_read(cx, buf)
    }
    fn write(io: &mut S, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(io).poll_write(cx, buf)
    }
    fn flush(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_flush(cx)
    }
    fn close(io: &mut S, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(io).poll_close(cx)
    }
}

/// How often calls of the transport in one direction are made again at once within a poll,
/// because they were interrupted. That says nothing: neither that something moved nor that
/// there is nothing to read or no room. So it is asked again, but a transport that is
/// interrupted every time must not keep timers from running.
struct Again(usize);

impl Default for Again {
    fn default() -> Self {
        Self(crate::tls::limits::scheduling::RETRIES)
    }
}

impl Again {
    /// Whether to make the call again now.
    fn now(&mut self) -> bool {
        let left = self.0 > 0;
        self.0 = self.0.saturating_sub(1);
        left
    }
}

/// Why a poll ends without an answer.
pub(super) enum Halt {
    /// The transport has nothing now, and wakes the task. A reader is told this of its output
    /// whatever became of that.
    Nothing,
    /// It has not said, and the task was woken to look again in its next poll. Whoever returns
    /// `Pending` for this says so, for a caller that [asks](ask).
    PutOff,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputContext {
    Reader,
    Shared,
    WriterOnly,
    Final,
}

/// A transport for one poll.
struct Polled<'a, 'cx, W> {
    cx: &'a mut Context<'cx>,
    /// Whether this is a reader of an open stream. All that its caller can ask about is the
    /// input, so nothing is passed on of what the output says.
    output: OutputContext,
    /// Of the other side, if that waits. A transport remembers one waker for its output, so it
    /// is given one for both.
    other: Option<&'a Waker>,
    both: Option<Waker>,
    writing: Again,
    /// Apart from the one for output, so that a transport which is interrupted there all the
    /// time does not keep a read from looking for input.
    reading: Again,
    reads: usize,
    writes: usize,
    /// Something that the stream owed was sent or flushed.
    moved: bool,

    wire: PhantomData<W>,
}

impl<'a, 'cx, W> Polled<'a, 'cx, W> {
    fn new(cx: &'a mut Context<'cx>) -> Self {
        Self {
            cx,
            output: OutputContext::Shared,
            other: None,
            both: None,
            writing: Again::default(),
            reading: Again::default(),
            reads: 0,
            writes: 0,
            moved: false,

            wire: PhantomData,
        }
    }

    /// From here on the other side has no part in the output, and hears nothing of it.
    fn alone(&mut self) {
        self.output = OutputContext::WriterOnly;
        (self.other, self.both) = (None, None);
    }

    /// Calls the transport for its output.
    fn output<T>(
        &mut self,
        mut call: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Result<T, Stop<Halt>> {
        if self.both.is_none()
            && let Some(other) = self.other
            && !other.will_wake(self.cx.waker())
        {
            self.both = Some(Both::of(other, self.cx.waker()));
        }
        loop {
            let both = self.both.as_ref();
            let mut call = |cx: &mut Context<'_>| match both {
                Some(both) => call(&mut Context::from_waker(both)),
                None => call(cx),
            };
            // It is this task that asks. The other one is only to hear from the transport.
            let result = if self.output != OutputContext::Reader {
                call(self.cx)
            } else if let Asked::Ready(result) = ask(self.cx, call) {
                Poll::Ready(result)
            } else {
                Poll::Pending
            };
            match result {
                Poll::Ready(Ok(done)) => {
                    self.moved |=
                        matches!(self.output, OutputContext::Shared | OutputContext::Reader);
                    return Ok(done);
                }
                Poll::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                    straumr_time::discard_foreign(e);
                    let again = &mut self.writing;
                    if again.now() {
                        continue;
                    }
                    if self.output != OutputContext::Final {
                        straumr_time::repoll(both.unwrap_or(self.cx.waker()));
                    }
                    return Err(Stop::Later(if self.output == OutputContext::Reader {
                        Halt::Nothing
                    } else {
                        Halt::PutOff
                    }));
                }
                Poll::Ready(Err(e)) => return Err(e.into()),
                // Unless this is a reader, a mark of the transport's own passes on by itself.
                Poll::Pending => return Err(Stop::Later(Halt::Nothing)),
            }
        }
    }

    fn come_again(&self) -> Halt {
        straumr_time::repoll(self.cx.waker());
        Halt::PutOff
    }
}

impl<S, W: Wire<S>> Port<S> for Polled<'_, '_, W> {
    type Halt = Halt;
    const BLOCKS: bool = false;
    type ReadMode = AsyncReadMode;

    fn read(&mut self, io: &mut S, buf: &mut [u8]) -> Result<usize, Stop<Halt>> {
        loop {
            match ask(self.cx, |cx| W::read(io, cx, buf)) {
                Asked::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                    straumr_time::discard_foreign(e);
                    let again = &mut self.reading;
                    if !again.now() {
                        return Err(Stop::Later(self.come_again()));
                    }
                }
                Asked::Ready(result) => return result.map_err(Stop::Failed),
                Asked::Nothing => return Err(Stop::Later(Halt::Nothing)),
                Asked::PutOff => return Err(Stop::Later(Halt::PutOff)),
            }
        }
    }
    fn write(&mut self, io: &mut S, buf: &[u8]) -> Result<usize, Stop<Halt>> {
        if self.writes >= crate::tls::limits::scheduling::WRITES {
            if self.output != OutputContext::Final {
                straumr_time::repoll(self.both.as_ref().unwrap_or(self.cx.waker()));
            }
            return Err(Stop::Later(if self.output == OutputContext::Reader {
                Halt::Nothing
            } else {
                Halt::PutOff
            }));
        }
        let n = self.output(|cx| W::write(io, cx, buf))?;
        self.writes += 1;
        Ok(n)
    }
    fn flush(&mut self, io: &mut S) -> Result<(), Stop<Halt>> {
        self.output(|cx| W::flush(io, cx))
    }

    // No poll waits.
    fn no_room(&mut self, _: Halt) {}
    fn may_wait(&mut self) {}

    fn turn(&mut self) -> Result<(), Halt> {
        if self.reads == crate::tls::limits::scheduling::READS {
            return Err(self.come_again());
        }
        self.reads += 1;
        Ok(())
    }

    fn news_of_loss(&self) -> Option<Halt> {
        None
    }

    fn look_again(&mut self, halt: &Halt, search: &mut Search) -> Option<Halt> {
        match halt {
            // There may be input, so this is no reason to report lost output. But the
            // search for the peer's last words has to end.
            Halt::PutOff => {
                search.unheard += 1;
                (search.unheard <= crate::tls::limits::scheduling::LOSS_POLLS)
                    .then_some(Halt::PutOff)
            }
            // A failed write can beat the reactor's notice of the peer's last input. Look
            // once more without waiting for a socket wake, once until input comes, so that
            // this ends. Even futures-io can have a Tokio socket underneath it.
            Halt::Nothing if !search.retried => {
                search.retried = true;
                #[cfg(feature = "tokio")]
                if core::pin::pin!(tokio::task::yield_now())
                    .poll(self.cx)
                    .is_pending()
                {
                    return Some(Halt::PutOff);
                }
                Some(self.come_again())
            }
            Halt::Nothing => None,
        }
    }

    fn last_words(&mut self) {
        self.alone();

        self.writing = Again::default();
        self.output = OutputContext::Final;
    }
}

/// The poll that has come to `result`.
fn settle<T>(result: Result<T, Stop<Halt>>) -> Poll<io::Result<T>> {
    match result {
        Ok(done) => Poll::Ready(Ok(done)),
        Err(Stop::Failed(error)) => Poll::Ready(Err(error)),
        Err(Stop::Later(halt)) => {
            if matches!(halt, Halt::PutOff) {
                put_off();
            }
            Poll::Pending
        }
    }
}

mod wake;
use wake::Side;
pub(super) use wake::{Both, Ending, Waiters};
mod handshake;
#[cfg(test)]
pub(super) use handshake::Turn;

impl<S> TlsStream<S> {
    /// Has the asynchronous reads give the end as soon as the peer's close_notify has
    /// come and its data is read. Before TLS 1.3 they give it only once our answer to
    /// that is out, for which the peer has to go on reading.
    ///
    /// The answer is still offered to the transport once. What that does not take goes out
    /// with the next flush or shutdown, so from here on the caller has to shut the stream
    /// down if the peer is to have it. A peer that waits for it otherwise sees its
    /// connection cut off, though all its data was taken.
    ///
    /// It makes no difference to the blocking reads, which try once in any case.
    pub fn end_before_answer(&mut self) {
        self.answer = AsyncReadMode::Once;
    }

    /// Hand decrypted bytes to `put`, which says how many it took. Ready
    /// without calling `put` at the end of the stream.
    pub(super) fn poll_plain<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        put: impl FnOnce(&[u8]) -> usize,
    ) -> Poll<io::Result<()>> {
        self.attend::<W, _>(cx, Side::Reader, |s, port| {
            s.read_plain(port, s.answer, put).map(drop)
        })
    }

    pub(super) fn poll_send<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| s.send(port, buf))
    }

    /// What was written is sent and flushed by either side. The transport may
    /// have output of its own besides, as TLS below answers a key update, which
    /// nobody else sees. So this asks it as well, and it is the writer alone
    /// who does: a reader could finish that flush each time before the writer
    /// hears of it, who would then begin another. One that has an answer to
    /// flush after every single record can still do that. A peer that wants to
    /// hold up a flush so has the simpler way of taking nothing.
    pub(super) fn poll_flush_all<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| {
            s.drain(port)?;
            s.flush_transport(port)
        })
    }

    fn flush_transport<W: Wire<S>>(
        &mut self,
        port: &mut Polled<'_, '_, W>,
    ) -> Result<(), Stop<Halt>> {
        port.alone();
        port.flush(&mut self.io).map_err(|stop| self.not_sent(stop))
    }

    pub(super) fn poll_end<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| {
            // The transport is not closed after a failure: closing sends what
            // it still holds, such as the rest of a record that was given up.
            // Dropping it ends the connection.
            s.finish(port)?;
            if matches!(s.ending, Ending::Open | Ending::Closing) {
                s.ending = Ending::Closing;
                port.alone();
                s.ending = match port.output(|cx| W::close(&mut s.io, cx)) {
                    Ok(()) => Ending::Closed,
                    // The peer was first, and nothing is left to shut down.
                    Err(Stop::Failed(e)) if e.kind() == ErrorKind::NotConnected => Ending::Unsure,
                    Err(stop) => return Err(s.not_sent(stop)),
                };
            }
            if s.ending == Ending::Unsure {
                s.flush_transport(port)?;
                s.ending = Ending::Closed;
            }
            Ok(())
        })
    }
}

#[cfg(feature = "tokio")]
mod tokio_io;

#[cfg(feature = "futures-io")]
mod futures_impl;
