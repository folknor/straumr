//! One call of a blocking transport, from its first attempt to the error that says why it ended.
use super::{Own, TransportWaits, Until, Vain, Watch, Way, Woke, WrongClock};
use crate::stream::Budget;
use std::{
    io::{self, ErrorKind},
    time::Duration,
};
use straumr_base::time::{Clock, Deadline, Reading, Remaining, Timeout, now};

/// How long a transport is left alone that said twice in a row that it is ready and was not. A wait
/// that took at least as long is one that waited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pacing(Duration);

impl Pacing {
    /// For a bare socket. Whatever it is ready for is there for the attempt, unless another
    /// reader was faster or the system is wrong.
    pub const SOCKET: Self = Self(crate::tuning::PACE);
    /// For a transport with layers above its socket. There a wait can be over early and for
    /// nothing with no fault of the socket: a part of a TLS record has come, which nobody is told.
    pub const LAYERED: Self = Self(crate::tuning::LAYERED_PACE);

    #[must_use]
    pub const fn length(self) -> Duration {
        self.0
    }
}
/// What the sample immediately before an I/O attempt permits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Opportunity {
    Barred,
    AttemptOnly,
    AttemptAndWait,
}

/// What came of an attempt that never waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt<T> {
    Done(T),
    /// There is no input, or no room.
    NotNow,
    /// It was cut short, or put off, and says nothing. It is made again at once, for a turn at most.
    Interrupted,
}

/// What a read or a write of a blocking transport is made of, for [`TransportWaits::read`] and
/// [`TransportWaits::write`]. They decide how often it is attempted and for how long, and what its
/// error says. A transport only knows how to do each step.
///
/// The steps are part of the call. None of them is done [`apart`](crate::stream::apart): an attempt would
/// then no longer know that it may not wait, and nobody else can end it.
pub trait Attempts {
    type Done;
    const PACING: Pacing;

    /// Asked before each attempt: when whatever the transport belongs to is over, such as the
    /// connection of a server. Once that has passed this is asked again in place of an attempt,
    /// and has to fail then. An error ends the call as it is.
    /// A deadline on another time base ends the call with [`InvalidInput`](ErrorKind::InvalidInput) before the attempt.
    fn look(&mut self) -> io::Result<Deadline> {
        Ok(Deadline::Never)
    }

    /// The call itself, which never waits. It can repeat a system call that was interrupted, for
    /// a turn at most. Nobody looks at the time during an attempt: one that began in time counts,
    /// however late it ends. An error ends the call as it is, also [`deferred`](crate::stream::deferred) and
    /// [`recalled`](crate::stream::recalled), after which the caller can make another.
    fn attempt(&mut self) -> io::Result<Attempt<Self::Done>>;

    /// Waits until the transport may be ready for what the last attempt lacked, or until `end` on its
    /// clock. It may come back before that. What happened since the last attempt
    /// began must end the wait. An error is final, except [`Interrupted`](ErrorKind::Interrupted).
    fn wait(&mut self, end: Deadline) -> io::Result<Woke>;

    /// Leaves the transport alone, for no more than `length` of the system's time: this is
    /// about a thread that would spin, and a clock that stands still must not hold it.
    /// Errors as in [`wait`](Self::wait).
    fn pause(&mut self, length: Duration) -> io::Result<()>;

    /// How an [`exchange`](crate::stream::exchange) waits in place of a read that may not. `outer` is what the last
    /// [`look`](Self::look) said.
    fn watch(&self, outer: Deadline) -> Box<dyn Watch>;

    /// What the lengths of the waits are measured with, whatever the clock of the transport
    /// says. Only a scripted test has another time.
    #[doc(hidden)]
    fn measure(&self) -> Reading {
        // real-time: it is about a thread that would spin.
        Reading::system()
    }
}

fn until(timeout: Timeout, clock: &straumr_base::Shared<dyn Clock>) -> Deadline {
    match timeout {
        Timeout::Off => Deadline::Never,
        Timeout::After(_) => Deadline::after(now(clock.as_ref()), timeout),
    }
}

/// When a call ends, and whether it may wait until then.
struct Limits {
    end: Deadline,
    /// Nothing is begun once this was seen to have passed. It is not before `end`.
    bar: Deadline,
    may_wait: bool,
}

impl Limits {
    /// By one sample for both ends. The bar takes precedence over the ordinary last look. `None`
    /// if `now` is of another clock, which allows nothing.
    fn opportunity(&self, now: Reading) -> Option<Opportunity> {
        let (barred, expired) = (self.bar.passed(now)?, self.end.passed(now)?);
        Some(if barred {
            Opportunity::Barred
        } else if !self.may_wait || expired {
            Opportunity::AttemptOnly
        } else {
            Opportunity::AttemptAndWait
        })
    }
}

enum Ended<T> {
    Done(T),
    /// With the last answer of [`Attempts::look`].
    NotNow(Deadline),
}

impl TransportWaits {
    /// A read of a transport that has a `timeout` for it on `clock`, which is the clock of the
    /// transport.
    ///
    /// Interruptions start nothing over. Silence is only said of an attempt that began after the
    /// end, since the process can have been stopped at any point. It is a
    /// [`WouldBlock`](ErrorKind::WouldBlock), whichever end it was, and the same read can be made again. A
    /// full turn of [interrupted](Attempt::Interrupted) attempts in a row is
    /// [`deferred`](crate::stream::deferred), also with time left. While the waits are
    /// [suspended](Self::suspended) nothing waits. And a read that has found nothing ends with the
    /// [news](Self::news_of_loss), if there is any.
    ///
    /// ```
    /// use std::{io, sync::{Arc, mpsc}, time::Duration};
    /// use straumr_base::time::{Clock, Deadline, Timeout, now};
    /// use straumr_host::{SystemClock, stream::transport::{Attempt, Attempts, Pacing, TransportWaits, Watch, Woke}};
    ///
    /// struct Bytes<'a>(&'a mpsc::Receiver<u8>, Option<u8>);
    /// impl Attempts for Bytes<'_> {
    ///     type Done = u8;
    ///     const PACING: Pacing = Pacing::SOCKET;
    ///     fn attempt(&mut self) -> io::Result<Attempt<u8>> {
    ///         match self.1.take().map_or_else(|| self.0.try_recv(), Ok) {
    ///             Ok(byte) => Ok(Attempt::Done(byte)),
    ///             Err(mpsc::TryRecvError::Empty) => Ok(Attempt::NotNow),
    ///             Err(_) => Err(io::ErrorKind::UnexpectedEof.into()),
    ///         }
    ///     }
    ///     fn wait(&mut self, end: Deadline) -> io::Result<Woke> {
    ///         let left = end.left(now(&SystemClock)).expect("the clock of the call");
    ///         self.1 = self.0.recv_timeout(left.capped(Duration::from_secs(1))).ok();
    ///         Ok(if self.1.is_some() { Woke::MaybeReady } else { Woke::NothingSeen })
    ///     }
    ///     fn pause(&mut self, length: Duration) -> io::Result<()> {
    ///         Ok(std::thread::sleep(length))
    ///     }
    ///     fn watch(&self, _: Deadline) -> Box<dyn Watch> {
    ///         unreachable!("it has no output, so nobody exchanges anything")
    ///     }
    /// }
    ///
    /// let (sender, bytes) = mpsc::channel();
    /// let (waits, clock): (_, straumr_base::Shared<dyn Clock>) = (TransportWaits::default(), Arc::new(SystemClock).into());
    /// let read = || {
    ///     let timeout = Timeout::After(Duration::from_millis(5));
    ///     waits.read(timeout, &clock, Bytes(&bytes, None))
    /// };
    /// sender.send(7).unwrap();
    /// assert_eq!(read().unwrap(), 7);
    /// assert_eq!(read().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    /// ```
    pub fn read<A: Attempts>(
        &self,
        timeout: Timeout,
        clock: &straumr_base::Shared<dyn Clock>,
        steps: A,
    ) -> io::Result<A::Done> {
        self.read_by(Own::set(until(timeout, clock)), clock, steps)
    }

    /// As [`read`](Self::read) for a write, a flush or the end of the output, whose want of room is
    /// [`no_room`](Self::no_room). No attempt begins after the [bar](super::Until::bar). While
    /// the waits are suspended, no bound counts.
    pub fn write<A: Attempts>(
        &self,
        timeout: Timeout,
        clock: &straumr_base::Shared<dyn Clock>,
        steps: A,
    ) -> io::Result<A::Done> {
        // A call that does not wait has no use for it, and asks no clock.
        let end = if self.suspended() {
            Deadline::Never
        } else {
            until(timeout, clock)
        };
        self.write_by(Own::set(end), clock, steps)
    }

    pub(in crate::stream) fn read_by<A: Attempts>(
        &self,
        own: Own,
        clock: &straumr_base::Shared<dyn Clock>,
        mut steps: A,
    ) -> io::Result<A::Done> {
        let until = self.until_by(Way::Read, own, clock);
        let limits = Limits {
            end: until.end(),
            // What has come by the end is found, whatever may be written then.
            bar: Deadline::Never,
            may_wait: !self.suspended(),
        };
        match complete(&mut steps, clock, &limits, || self.news_of_loss(&until))? {
            Ended::Done(done) => Ok(done),
            Ended::NotNow(outer) => {
                self.no_input(&until, || steps.watch(outer));
                Err(self.nothing_by(&until))
            }
        }
    }

    pub(in crate::stream) fn write_by<A: Attempts>(
        &self,
        own: Own,
        clock: &straumr_base::Shared<dyn Clock>,
        mut steps: A,
    ) -> io::Result<A::Done> {
        own.end().check(clock.as_ref());
        // It does not wait then, so nothing but the transport and a deadline of its own ends it.
        let until = (!self.suspended()).then(|| self.until_by(Way::Write, own, clock));
        let limits = Limits {
            end: until.as_ref().map_or(own.end(), Until::end),
            bar: until.as_ref().map_or(own.given, Until::bar),
            may_wait: until.is_some(),
        };
        match complete(&mut steps, clock, &limits, || None)? {
            Ended::Done(done) => Ok(done),
            Ended::NotNow(_) => Err(match until {
                Some(until) => self.no_room_by(&until),
                None => self.no_room(),
            }),
        }
    }
}

/// Attempts until one says more than "not now", or the end has passed. This is the one loop of
/// every blocking transport. An interruption comes back to its top, where the end is known, and
/// starts nothing over.
///
/// `news` is asked for behind each attempt that came to nothing, for an error that is to end the call.
fn complete<A: Attempts>(
    steps: &mut A,
    clock: &straumr_base::Shared<dyn Clock>,
    limits: &Limits,
    news: impl Fn() -> Option<io::Error>,
) -> io::Result<Ended<A::Done>> {
    let now = || now(clock.as_ref());
    // An error queue that nobody empties says for ever that the socket is ready.
    let mut vain = Vain::new(A::PACING.length());
    let mut cuts = Budget::default();
    let mut turn_over = Ok(());
    loop {
        let outer = steps.look()?;
        let turn = if [outer, limits.end, limits.bar] == [Deadline::Never; 3] {
            if limits.may_wait {
                Opportunity::AttemptAndWait
            } else {
                Opportunity::AttemptOnly
            }
        } else {
            // One sample for all of them, or the attempt could begin after an end that was seen.
            let now = now();
            if outer.passed(now).ok_or(WrongClock)? {
                // It has just passed, and the next look says why.
                continue;
            }
            limits.opportunity(now).ok_or(WrongClock)?
        };
        if turn == Opportunity::Barred {
            return Ok(Ended::NotNow(outer));
        }
        // The last interruption can have taken until the bar, and then that is what ended the call.
        turn_over?;
        let attempt = steps.attempt()?;
        if let Attempt::Done(done) = attempt {
            return Ok(Ended::Done(done));
        }
        // It claims no silence, so an attempt that was cut short has it too.
        if let Some(news) = news() {
            return Err(news);
        }
        if matches!(attempt, Attempt::Interrupted) {
            turn_over = cuts.retry();
            continue;
        }
        // It has said something, so the row of interruptions is over.
        (cuts, turn_over) = (Budget::default(), Ok(()));
        if turn == Opportunity::AttemptOnly {
            return Ok(Ended::NotNow(outer));
        }
        let end = limits.end.earlier(outer).ok_or(WrongClock)?;
        let left = match end {
            Deadline::Never => Remaining::Unlimited,
            Deadline::At(_) => end.left(now()).ok_or(WrongClock)?,
        };
        if left.is_zero() {
            continue;
        }
        let waited = if vain.failed() {
            // What is there after it is taken, and not waited for.
            steps.pause(left.capped(A::PACING.length()))
        } else {
            let start = steps.measure();
            steps.wait(end).map(|woke| {
                let took = steps.measure().saturating_duration_since(start);
                vain.waited(woke, took.expect("one measure"));
            })
        };
        match waited {
            Ok(()) => {}
            // It has waited all the same, and the end stays where it is. A profiler or a timer with
            // a handler does this many times a second for as long as nothing comes.
            Err(error) if error.kind() == ErrorKind::Interrupted => {
                straumr_base::panics::discard(error);
            }
            // The system cannot wait, and may never again. That is no want of input or room.
            Err(error) => return Err(crate::stream::conclude(error)),
        }
    }
}

#[cfg(test)]
mod traces_tests;
