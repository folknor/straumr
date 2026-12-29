//! Split-task wake coordination.
use super::*;
/// Who drives the stream. After a split the two are different tasks, and both
/// send: a read has answers to deliver.
#[derive(Clone, Copy)]
pub(super) enum Side {
    Reader,
    Writer,
}

/// How far closing the transport has come.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::stream) enum Ending {
    Open,
    Closing,
    /// It said that it was closed already. If it means lost output of its own
    /// by that, as TLS does, its flush says so too, and is asked from now on.
    Unsure,
    Closed,
}

/// Whoever got `Pending` last on each side. A transport remembers one waker
/// for its output, so the side that polled it before would sleep on.
///
/// The waker of a future that was dropped stays until the next poll of its
/// side ends. It costs a wake for nothing and hides nobody else's.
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
    task: Task,
    /// Output was in its way, or could not leave.
    output: bool,
}

/// The waker of a task, to keep. All that is done with one can run any code, which has no part in
/// the read that runs. A panic as it is woken or dropped is not for whoever happens to do that: a
/// transport can wake it in the middle of a call, and the connection would end for the panic of a
/// task that is long gone.
struct Task(Waker);
impl Task {
    /// A panic of the clone goes on.
    fn of(waker: &Waker) -> Self {
        apart(|| {
            nothing_locked();
            Self(waker.clone())
        })
    }
    fn waker(&self) -> &Waker {
        &self.0
    }
    /// It keeps the waker, as whoever wakes [`Both`] may do so again.
    fn notify(&self) {
        contain(|| straumr_time::repoll(self.waker()));
    }
}
impl Drop for Task {
    fn drop(&mut self) {
        let waker = core::mem::replace(&mut self.0, Waker::noop().clone());
        apart(|| discard(waker));
    }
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
pub(in crate::stream) struct Both([Task; 2]);
impl Both {
    pub(in crate::stream) fn of(first: &Waker, second: &Waker) -> Waker {
        alloc::sync::Arc::new(Self([Task::of(first), Task::of(second)])).into()
    }
}
impl Wake for Both {
    fn wake(self: alloc::sync::Arc<Self>) {
        self.wake_by_ref();
    }
    fn wake_by_ref(self: &alloc::sync::Arc<Self>) {
        self.0.iter().for_each(Task::notify);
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
    ) -> Poll<io::Result<T>> {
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
                    other.task.notify();
                }
                drop(own);
                // panic: goes on.
                resume_unwind(panic);
            }
        };
        self.waiters = waiters;
        let result = settle(result);
        let changed = before != self.status();
        // A writer never waits for anything else.
        let output = matches!(side, Side::Writer) || self.output_owed();
        let other = self
            .waiters
            .slot(side.other())
            .take_if(|waiter| changed || moved && waiter.output);
        let own = self.waiters.slot(side);
        let register = || match own {
            _ if result.is_ready() => *own = None,
            Some(waiter) if waiter.task.waker().will_wake(cx.waker()) => waiter.output = output,
            _ => {
                *own = Some(Waiter {
                    task: Task::of(cx.waker()),
                    output,
                });
            }
        };
        // The clone of a waker can panic, and the other side hears all the same.
        run_both(register, || {
            if let Some(other) = other {
                other.task.notify();
            }
        });
        result
    }
}
