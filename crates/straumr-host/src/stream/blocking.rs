//! A stream that is polled, for blocking code.
use super::{
    Asked, BoundedIo, Confirmation, EndCall, OutputEnd, Punctual, WriteEnd, ask, poll_stream,
    put_off,
    transport::{Attempt, Attempts, Pacing, TransportWaits, Watch, Woke, WrongClock},
    verdict::{AfterWrite, after_write},
};
use crate::BlockingClock;
use futures_lite::{AsyncRead, AsyncWrite, future};
use std::{
    fmt,
    future::poll_fn,
    io,
    ops::ControlFlow,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
    time::Duration,
};
use straumr_base::{
    Transfer,
    time::{Alarm, Clock, Deadline, Reading, Timeout, now},
    wakers::{CallerWaker, wake_all},
};

/// What a stream promises to a thread that blocks for it, see [`Blocking`]. The traits of the
/// interface say none of it, so there is no implementation for every stream that has them.
///
/// - No poll waits. One over a socket in blocking mode would, past every timeout.
/// - Once a poll has returned `Pending`, nothing that leads to its wake needs the thread that
///   polled. A reactor or an executor that only goes on when that thread comes back to it never
///   does, since the thread is parked. So a stream of a Tokio runtime is none of these. To wake
///   the task within the poll is allowed.
/// - A write that is `Pending` has taken nothing, and the next one can offer other bytes.
/// - A `poll_close` that is through has ended the output for good, that of the socket below too.
///
/// Nobody checks this. A stream that breaks it can hold up the thread for ever.
pub trait SelfDriven: AsyncRead + AsyncWrite + Unpin {}

/// A blocking stream over one that is polled, with a timeout for each call on a clock of the
/// application's choice.
///
/// It is a [`BoundedIo`], so a driver with timers of its own can use it, and takes part in
/// [`without_waiting`](super::without_waiting) and [`exchange`](super::exchange). When the time of a call is
/// up, that is [`WouldBlock`](io::ErrorKind::WouldBlock), and the call can be made again. What the stream
/// itself calls a timeout is its end.
///
/// A stream may be interrupted, or pend and wake itself to give others
/// a turn, though it has input. When the time is up a read looks once more, and again
/// each time that happens, but only so often. Exhaustion returns
/// [`deferred`](super::deferred). Retry on a later turn.
///
/// The stream inside can be looked at and not be changed, since this keeps how far its output got.
/// If this is dropped, so is the stream, and nobody closes it.
///
/// ```
/// use futures_lite::io::Cursor;
/// use std::{io::{self, Read}, pin::Pin, task::{Context, Poll}};
/// use straumr_host::{BlockingClock, stream::{Blocking, SelfDriven}};
///
/// /// Bytes in memory are always ready.
/// struct Bytes(Cursor<Vec<u8>>);
/// impl futures_lite::AsyncRead for Bytes {
///     fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
///         Pin::new(&mut self.0).poll_read(cx, buf)
///     }
/// }
/// impl futures_lite::AsyncWrite for Bytes {
///     fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
///         Pin::new(&mut self.0).poll_write(cx, buf)
///     }
///     fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
///         Pin::new(&mut self.0).poll_flush(cx)
///     }
///     fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
///         Pin::new(&mut self.0).poll_close(cx)
///     }
/// }
/// impl SelfDriven for Bytes {}
///
/// let clock = BlockingClock::system();
/// let mut stream = Blocking::new(Bytes(Cursor::new(vec![7])), clock);
/// let mut byte = [0];
/// stream.read_exact(&mut byte)?;
/// assert_eq!(byte, [7]);
/// # Ok::<(), io::Error>(())
/// ```
pub struct Blocking<D> {
    io: D,
    read_timeout: Timeout,
    end: OutputEnd,
    line: Line,
}

/// What its calls have in common, apart from the stream.
struct Line {
    clock: straumr_base::Shared<dyn Clock>,
    write_timeout: Timeout,
    waits: TransportWaits,
    wakes: Arc<Wakes>,
    /// Output has pended and not gone on since.
    room_awaited: bool,
}

impl<D: SelfDriven> Blocking<D> {
    /// Without timeouts. The clock has to go on while the thread waits, and its type says so.
    pub fn new(io: D, clock: BlockingClock) -> Self {
        Self {
            io,
            read_timeout: Timeout::Off,
            end: OutputEnd::default(),
            line: Line {
                clock: clock.into_inner(),
                write_timeout: Timeout::Off,
                waits: TransportWaits::default(),
                wakes: Arc::default(),
                room_awaited: false,
            },
        }
    }
}

impl<D> Blocking<D> {
    /// The stream inside, to ask it something.
    #[must_use]
    pub fn get_ref(&self) -> &D {
        &self.io
    }

    /// The stream inside. What this knew of it is lost: an end of the output that has begun and is
    /// not through can only be begun again, which not every stream takes.
    #[must_use]
    pub fn into_inner(self) -> D {
        self.io
    }

    #[must_use]
    pub fn read_timeout(&self) -> Timeout {
        self.read_timeout
    }

    #[must_use]
    pub fn write_timeout(&self) -> Timeout {
        self.line.write_timeout
    }

    /// The longest that one read waits, from the next one on, after which it is
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) and can be made again.
    /// `Timeout::Off` waits without a limit.
    pub fn set_read_timeout(&mut self, timeout: Timeout) {
        self.read_timeout = timeout;
    }

    /// The same for one write or flush, which then took no bytes. Apart from
    /// [`deferred`](super::deferred), any other error of theirs is the end of the stream.
    pub fn set_write_timeout(&mut self, timeout: Timeout) {
        self.line.write_timeout = timeout;
    }
}

impl<D: SelfDriven> Blocking<D> {
    /// Ends the output: a TLS close, then that of the socket, within the
    /// write timeout. When that timeout passes the close may have begun:
    /// nothing more can be written, and another call goes on with it.
    ///
    /// # Errors
    ///
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) for the timeout, or what
    /// the stream reports, as the failure of an earlier write.
    pub fn shutdown(&mut self, confirmation: Confirmation) -> io::Result<()> {
        // In its place, or a panic of the flush would have the next call close the stream again.
        let Self { io, end, line, .. } = self;
        let wakes = Arc::clone(&line.wakes);
        line.output(|cx| {
            loop {
                let step = end.poll_step(cx, confirmation, |call, cx| {
                    let before = wakes.count();
                    let polled = match call {
                        EndCall::Shutdown => Pin::new(&mut *io).poll_close(cx),
                        EndCall::Flush => Pin::new(&mut *io).poll_flush(cx),
                    };
                    if polled.is_pending() && wakes.count() != before {
                        put_off();
                    }
                    polled
                });
                if let ControlFlow::Break(done) = step {
                    return done;
                }
            }
        })
    }
}

impl Line {
    fn output<T>(
        &mut self,
        poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> io::Result<T> {
        let steps = Polled::new(&self.wakes, &self.clock, poll);
        let done = self.waits.write(self.write_timeout, &self.clock, steps);
        match &done {
            Err(error) if matches!(after_write(error), AfterWrite::NoRoom) => {
                self.room_awaited = true;
            }
            // The success takes the wake with it that a wait for room counts
            // on, and more may be waiting for that room than this call knows.
            Ok(_) if self.room_awaited => {
                self.room_awaited = false;
                self.wakes.wake_by_ref();
            }
            _ => {}
        }
        done
    }
}

impl<D> fmt::Debug for Blocking<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blocking")
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.line.write_timeout)
            .finish_non_exhaustive()
    }
}

impl<D: SelfDriven> BoundedIo for Blocking<D> {
    fn bounded(&self) -> bool {
        true
    }
}
impl<D: SelfDriven> Punctual for Blocking<D> {
    /// That of the socket too, which cannot be reached by itself.
    fn say_goodbye(&mut self, confirmation: Confirmation) -> io::Result<()> {
        self.shutdown(confirmation)
    }
    fn shut_output(&self) -> io::Result<WriteEnd> {
        Ok(WriteEnd::Sent)
    }
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        io::Read::read(self, chunk)
    }
}

impl<D: SelfDriven> io::Read for Blocking<D> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let (io, line) = (&mut self.io, &self.line);
        let steps = Polled::new(&line.wakes, &line.clock, |cx: &mut Context<'_>| {
            Pin::new(&mut *io)
                .poll_read(cx, buf)
                .map(|read| Transfer::Read.count(buf.len(), read))
        });
        line.waits.read(self.read_timeout, &line.clock, steps)
    }
}

impl<D: SelfDriven> io::Write for Blocking<D> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let io = &mut self.io;
        self.line.output(|cx| {
            Pin::new(&mut *io)
                .poll_write(cx, buf)
                .map(|written| Transfer::Write.count(buf.len(), written))
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        let io = &mut self.io;
        self.line.output(|cx| Pin::new(&mut *io).poll_flush(cx))
    }
}

/// Counts what wakes the polls of the stream. Nobody polls or wakes anything with this locked.
#[derive(Default)]
struct Wakes(crate::locks::WokenLock<Count>);
#[derive(Default)]
struct Count {
    wakes: u64,
    /// Of these a wait of an exchange has told already. Nobody else may take a wake for told: it
    /// can be for the output, of which a read that looks meanwhile knows nothing.
    told: u64,
    waiter: Option<CallerWaker>,
}

impl Wakes {
    fn with<T>(&self, look: impl FnOnce(&mut Count) -> T) -> T {
        look(&mut self.0.lock())
    }

    fn count(&self) -> u64 {
        self.with(|count| count.wakes)
    }

    /// Ready if there was a wake since this was last ready, however long ago.
    fn poll_new(&self, cx: &Context<'_>) -> Poll<()> {
        self.poll_by(cx, |count| {
            std::mem::replace(&mut count.told, count.wakes) != count.wakes
        })
    }

    /// Ready if there was a wake since so many were [counted](Self::count).
    fn poll_since(&self, seen: u64, cx: &Context<'_>) -> Poll<()> {
        self.poll_by(cx, |count| count.wakes != seen)
    }

    /// It looks and begins to wait at once, so that no wake falls in between.
    fn poll_by(&self, cx: &Context<'_>, new: impl FnOnce(&mut Count) -> bool) -> Poll<()> {
        let waiter = Some(CallerWaker::new(cx.waker()));
        let (new, before) =
            self.with(|count| (new(count), std::mem::replace(&mut count.waiter, waiter)));
        drop(before);
        if new { Poll::Ready(()) } else { Poll::Pending }
    }
}

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiter = self.with(|count| {
            count.wakes = count.wakes.wrapping_add(1);
            count.waiter.take()
        });
        wake_all(waiter);
    }
}

/// Waits for a wake of either direction, or for the time on the stream's clock, in an exchange.
struct Woken {
    wakes: Arc<Wakes>,
    clock: straumr_base::Shared<dyn Clock>,
}

impl Watch for Woken {
    fn now(&self) -> Reading {
        now(self.clock.as_ref())
    }

    fn pause(&self, length: Duration) -> Result<(), WrongClock> {
        // real-time: a clock that stands still must not hold up what has come by now.
        std::thread::sleep(length);
        Ok(())
    }

    fn wait(&self, end: Deadline) -> io::Result<Woke> {
        let mut alarm = Alarm::off(self.clock.clone());
        alarm.set(end);
        Ok(future::block_on(poll_fn(|cx| {
            if self.wakes.poll_new(cx).is_ready() {
                return Poll::Ready(Woke::MaybeReady);
            }
            alarm.poll(cx).map(|()| Woke::NothingSeen)
        })))
    }
}

/// One call of a stream that is polled.
///
/// Only a poll is ever abandoned. One that was pending took none of the
/// caller's bytes and gave none, but the stream may have moved: TLS sends
/// what it still holds and begins its close before it waits. It keeps how
/// far it got, so the same call made again goes on from there. What the stream itself calls a
/// timeout is its end.
struct Polled<'a, P> {
    wakes: &'a Arc<Wakes>,
    /// That of the stream, which counts the wakes.
    waker: Waker,
    alarm: Alarm,
    clock: &'a straumr_base::Shared<dyn Clock>,
    /// How many wakes there were when the last poll began, which has made up for them.
    seen: u64,
    poll: P,
}

impl<'a, P> Polled<'a, P> {
    fn new(wakes: &'a Arc<Wakes>, clock: &'a straumr_base::Shared<dyn Clock>, poll: P) -> Self {
        Self {
            waker: Waker::from(Arc::clone(wakes)),
            wakes,
            alarm: Alarm::off(clock.clone()),
            clock,
            seen: 0,
            poll,
        }
    }
}

impl<T, P: FnMut(&mut Context<'_>) -> Poll<io::Result<T>>> Attempts for Polled<'_, P> {
    type Done = T;
    const PACING: Pacing = Pacing::LAYERED;

    /// A stream that was interrupted or gives up its turn has not said that there is nothing. It
    /// says so itself, or only wakes whoever polls it. One that has done neither waits for its peer,
    /// and however often that sends a little, the row is over.
    fn attempt(&mut self) -> io::Result<Attempt<T>> {
        self.seen = self.wakes.count();
        let mut cx = Context::from_waker(&self.waker);
        Ok(match ask(&mut cx, |cx| poll_stream((self.poll)(cx), cx)) {
            Asked::Ready(done) => Attempt::Done(done?),
            Asked::PutOff => Attempt::Interrupted,
            Asked::Nothing if self.wakes.count() != self.seen => Attempt::Interrupted,
            Asked::Nothing => Attempt::NotNow,
        })
    }

    fn wait(&mut self, end: Deadline) -> io::Result<Woke> {
        self.alarm.set(end);
        Ok(future::block_on(poll_fn(|cx| {
            if self.wakes.poll_since(self.seen, cx).is_ready() {
                return Poll::Ready(Woke::MaybeReady);
            }
            self.alarm.poll(cx).map(|()| Woke::NothingSeen)
        })))
    }

    fn pause(&mut self, length: Duration) -> io::Result<()> {
        // real-time: it is about a thread that would spin.
        std::thread::sleep(length);
        Ok(())
    }

    fn watch(&self, _: Deadline) -> Box<dyn Watch> {
        // budget: fixed: two handles in a box
        Box::new(Woken {
            wakes: Arc::clone(self.wakes),
            clock: self.clock.clone(),
        })
    }
}

#[cfg(test)]
mod tests;
