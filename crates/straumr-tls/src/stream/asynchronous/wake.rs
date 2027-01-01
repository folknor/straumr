//! Split-task wake coordination.
use super::*;
/// Who drives the stream. After a split the two are different tasks, and both
/// send: a read has answers to deliver.
#[derive(Clone, Copy)]
pub(super) enum Side {
    Reader,
    Writer,
}

/// Registrations of the two halves.
#[derive(Default)]
pub(in crate::stream) struct Waiters {
    reader: Option<Waiter>,
    writer: Option<Waiter>,
}
impl Waiters {
    fn slot(&mut self, side: Side) -> &mut Option<Waiter> {
        match side {
            Side::Reader => &mut self.reader,
            Side::Writer => &mut self.writer,
        }
    }
}

pub(in crate::stream) struct Waiter {
    task: CallerWaker,
    /// Output was in its way, or could not leave.
    output: bool,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Reader => Self::Writer,
            Self::Writer => Self::Reader,
        }
    }
}

/// The wakers of both sides in one. The transport can be the last that has this, and drop it as it
/// wakes it.
pub(in crate::stream) struct Both([CallerWaker; 2]);
impl Both {
    pub(in crate::stream) fn of(first: &Waker, second: &Waker) -> Waker {
        alloc::sync::Arc::new(Self([CallerWaker::new(first), CallerWaker::new(second)])).into()
    }
}
impl Wake for Both {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        self.0.iter().for_each(CallerWaker::signal);
    }
}

impl<S> TlsStream<S> {
    /// Runs one poll of `side`, notes whether it waits, and wakes the other
    /// side if that would get another answer now than when it went to sleep.
    ///
    /// That wake comes in the middle of a poll, and so can those of the transport
    /// through [`Both`]. Whatever lock a splitter has around this poll is still held
    /// then, and nothing here can know when it goes. The documentation of the stream
    /// says what follows for splitters that block. A split of our own could wake after
    /// its lock, but only for those who use it instead of their runtime's.
    pub(super) fn attend<W, T>(
        &mut self,
        cx: &mut Context<'_>,
        side: Side,
        poll: impl FnOnce(&mut Self, &mut Polled<'_, '_, W>) -> Result<T, Stop<Halt>>,
    ) -> Attempt<T, ()> {
        let before = self.status();
        let mut waiters = core::mem::take(&mut self.waiters);
        // panic: goes on, once the stream has ended and both sides know.
        let polled = catch_unwind(AssertUnwindSafe(|| {
            let mut port = Polled::new(cx);
            if matches!(side, Side::Reader) {
                port.output = OutputContext::Reader;
            }
            port.other = waiters.slot(side.other()).as_ref().map(|w| w.task.waker());
            let result = poll(self, &mut port);
            (result, port.moved)
        }));
        let (result, moved) = match polled {
            Ok(polled) => polled,
            Err(panic) => {
                self.end_after_panic();
                let Waiters { reader, writer } = waiters;
                let (own, other) = match side {
                    Side::Reader => (reader, writer),
                    Side::Writer => (writer, reader),
                };
                if let Some(other) = other {
                    other.task.signal();
                }
                drop(own);
                // panic: goes on.
                resume_unwind(panic);
            }
        };
        self.waiters = waiters;
        let result = match result {
            Ok(value) => Attempt::Done(value),
            Err(Stop::Failed(error)) => Attempt::Failed(StreamError(error.take())),
            Err(Stop::Later(halt)) => {
                let needs = match halt {
                    Halt::PutOff => {
                        put_off();
                        Needs::Retry
                    }
                    Halt::Nothing
                        if matches!(side, Side::Writer)
                            || matches!(self.input, Input::Answering) =>
                    {
                        Needs::Room
                    }
                    Halt::Nothing if self.output_owed() => Needs::Either,
                    Halt::Nothing => Needs::Input,
                };
                Attempt::Later { needs, reason: () }
            }
        };
        let changed = before != self.status();
        // A writer never waits for anything else.
        let output = matches!(side, Side::Writer) || self.output_owed();
        let other = self
            .waiters
            .slot(side.other())
            .take_if(|waiter| changed || moved && waiter.output);
        let own = self.waiters.slot(side);
        let register = || match own {
            _ if !matches!(result, Attempt::Later { .. }) => *own = None,
            Some(waiter) if waiter.task.will_wake(cx.waker()) => waiter.output = output,
            _ => {
                *own = Some(Waiter {
                    task: CallerWaker::new(cx.waker()),
                    output,
                });
            }
        };
        // The clone of a waker can panic, and the other side hears all the same.
        run_both(register, || {
            if let Some(other) = other {
                other.task.signal();
            }
        });
        result
    }
}
