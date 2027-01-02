//! One asynchronous TLS driver for both trait families, over the rules in
//! [`drive`](super::drive). It is written once against [`Wire`], and tokio's and futures-io's
//! traits are thin shells over it, so a stream built over a tokio transport implements
//! tokio's traits and one over a futures-io transport implements those.
use super::crew::{Reserved, wait_ready};
use super::drive::{Next, Port, ReadMode, Search, Shaking, Stop};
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
use straumr_base::time::Clock;
use straumr_base::{panics::run_both, wakers::CallerWaker};
use straumr_host::{
    SystemClock,
    stream::{Asked, ask, put_off},
};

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

pub(super) mod budget;
use budget::{Budget, Reads, Retries, Shared, Steps, Writes};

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
    writing: Budget<Retries>,
    /// Apart from the one for output, so that a transport which is interrupted there all the
    /// time does not keep a read from looking for input.
    reading: Budget<Retries>,
    reads: Budget<Reads>,
    writes: Budget<Writes>,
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
            writing: Budget::default(),
            reading: Budget::default(),
            reads: Budget::default(),
            writes: Budget::default(),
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
                    straumr_base::panics::discard(e);
                    let again = &mut self.writing;
                    if again.take() {
                        continue;
                    }
                    return Err(self.exhausted());
                }
                Poll::Ready(Err(e)) => return Err(e.into()),
                // Unless this is a reader, a mark of the transport's own passes on by itself.
                Poll::Pending => return Err(Stop::Later(Halt::Nothing)),
            }
        }
    }

    fn exhausted(&self) -> Stop<Halt> {
        if self.output != OutputContext::Final {
            straumr_base::time::repoll(self.both.as_ref().unwrap_or(self.cx.waker()));
        }
        Stop::Later(if self.output == OutputContext::Reader {
            Halt::Nothing
        } else {
            Halt::PutOff
        })
    }
    fn come_again(&self) -> Halt {
        straumr_base::time::repoll(self.cx.waker());
        Halt::PutOff
    }
}

impl<S, W: Wire<S>> Port<S> for Polled<'_, '_, W> {
    type Halt = Halt;
    const BLOCKS: bool = false;

    fn read(&mut self, io: &mut S, buf: &mut [u8]) -> Result<usize, Stop<Halt>> {
        loop {
            match ask(self.cx, |cx| W::read(io, cx, buf)) {
                Asked::Ready(Err(e)) if e.kind() == ErrorKind::Interrupted => {
                    straumr_base::panics::discard(e);
                    let again = &mut self.reading;
                    if !again.take() {
                        return Err(Stop::Later(self.come_again()));
                    }
                }
                Asked::Ready(result) => return result.map_err(Stop::from),
                Asked::Nothing => return Err(Stop::Later(Halt::Nothing)),
                Asked::PutOff => return Err(Stop::Later(Halt::PutOff)),
            }
        }
    }
    fn write(&mut self, io: &mut S, buf: &[u8]) -> Result<usize, Stop<Halt>> {
        if !self.writes.available() {
            return Err(self.exhausted());
        }
        let n = self.output(|cx| W::write(io, cx, buf))?;
        self.writes.take();
        Ok(n)
    }
    fn flush(&mut self, io: &mut S) -> Result<(), Stop<Halt>> {
        self.output(|cx| W::flush(io, cx))
    }

    // No poll waits.
    fn no_room(&mut self, _: Halt) {}
    fn may_wait(&mut self) {}

    fn turn(&mut self) -> Result<(), Halt> {
        if !self.reads.take() {
            return Err(self.come_again());
        }
        Ok(())
    }

    fn news_of_loss(&self) -> Option<Halt> {
        None
    }

    fn look_again(&mut self, halt: Halt, search: &mut Search) -> Result<Halt, Halt> {
        match halt {
            // There may be input, so this is no reason to report lost output. But the
            // search for the peer's last words has to end.
            Halt::PutOff if search.unheard.take() => Ok(Halt::PutOff),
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
                    return Ok(Halt::PutOff);
                }
                Ok(self.come_again())
            }
            halt @ (Halt::PutOff | Halt::Nothing) => Err(halt),
        }
    }

    fn last_words(&mut self) {
        self.alone();
        // No later poll can finish the queued suffix and the fatal alert.
        self.writes = Budget::default();
        self.writing = Budget::default();
        self.output = OutputContext::Final;
    }
}

/// The poll that has come to `result`.
fn settle<T>(result: Result<T, Stop<Halt>>) -> Poll<io::Result<T>> {
    match result {
        Ok(done) => Poll::Ready(Ok(done)),
        Err(Stop::Failed(error)) => Poll::Ready(Err(error.take())),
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
pub(super) use wake::{Both, Waiters};
mod handshake;
#[cfg(test)]
pub(super) use handshake::Turn;

impl<S> TlsStream<S> {
    /// Wait for the TLS 1.2 reply before reporting the peer's end.
    /// Only use this when the peer keeps reading. Pooled connections
    /// need the default prompt end, followed by explicit shutdown.
    pub fn wait_for_answer(&mut self) {
        self.answer = ReadMode::WaitForAnswer;
    }

    pub(super) fn poll_plain<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        put: impl FnOnce(&[u8]) -> usize,
    ) -> Poll<io::Result<()>> {
        self.attend::<W, _>(cx, Side::Reader, |s, port| {
            s.read_plain(port, s.answer, put)
        })
        .into_poll()
        .map_ok(drop)
    }

    pub(super) fn poll_send<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| s.send(port, buf))
            .into_poll()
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
        self.attempt_flush::<W>(cx).into_poll()
    }
    fn attempt_flush<W: Wire<S>>(&mut self, cx: &mut Context<'_>) -> Attempt<(), ()> {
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

    pub(super) fn attempt_end<W: Wire<S>>(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Attempt<straumr_host::stream::Delivery, ()> {
        self.attend::<W, _>(cx, Side::Writer, |s, port| {
            // The transport is not closed after a failure: closing sends what
            // it still holds, such as the rest of a record that was given up.
            // Dropping it ends the connection.
            s.finish(port)?;
            use straumr_host::stream::OutputEnd;
            port.alone();
            loop {
                let mut end = match s.output {
                    Output::Transport(OutputEnd::Complete(done)) => return Ok(done),
                    Output::Transport(end) => end,
                    _ => OutputEnd::Shutdown,
                };
                s.output = Output::Transport(end);
                let result = if end == OutputEnd::Flush {
                    port.output(|cx| W::flush(&mut s.io, cx))
                } else {
                    port.output(|cx| W::close(&mut s.io, cx))
                };
                let result = match result {
                    Ok(()) => Ok(()),
                    Err(Stop::Later(h)) => return Err(Stop::Later(h)),
                    Err(Stop::Failed(e)) => Err(e.take()),
                };
                end.advance(result).map_err(|e| s.fail_output(e))?;
                s.output = Output::Transport(end);
            }
        })
    }
}

impl<T> Attempt<T, ()> {
    pub fn into_poll(self) -> Poll<io::Result<T>> {
        match self {
            Self::Done(t) => Poll::Ready(Ok(t)),
            Self::Later { .. } => Poll::Pending,
            Self::Failed(e) => Poll::Ready(Err(e.into_io())),
        }
    }
}

macro_rules! calls {
    ($wire:ty,$read:ident,$write:ident,$flush:ident,$end:ident,$update:ident) => {
        /// Poll for authenticated input, distinguishing an empty buffer from an end.
        pub fn $read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Attempt<Received, ()> {
            if out.is_empty() {
                return Attempt::Done(Received::EmptyBuffer);
            }
            self.attend::<$wire, _>(cx, Side::Reader, |s, port| {
                s.read_plain(port, s.answer, |plain| {
                    let n = out.len().min(plain.len());
                    out[..n].copy_from_slice(&plain[..n]);
                    n
                })
            })
        }
        pub fn $write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Attempt<usize, ()> {
            self.attend::<$wire, _>(cx, Side::Writer, |s, port| s.send(port, buf))
        }
        pub fn $flush(&mut self, cx: &mut Context<'_>) -> Attempt<(), ()> {
            self.attempt_flush::<$wire>(cx)
        }
        /// A disconnect is reported only after a successful fallback flush.
        pub fn $end(
            &mut self,
            cx: &mut Context<'_>,
        ) -> Attempt<straumr_host::stream::Delivery, ()> {
            self.attempt_end::<$wire>(cx)
        }
        /// Once accepted the update is queued exactly once. Flush to ensure delivery.
        pub fn $update(&mut self, cx: &mut Context<'_>) -> Attempt<(), ()> {
            self.attend::<$wire, _>(cx, Side::Writer, |s, port| {
                s.submit(port, Connection::request_key_update)
            })
        }
    };
}
#[cfg(feature = "tokio")]
mod tokio_io;

#[cfg(feature = "futures-io")]
mod futures_impl;
