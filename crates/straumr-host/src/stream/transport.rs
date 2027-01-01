//! What it takes to make a blocking transport that keeps to the bounds of its driver.
//!
//! A transport has a [`TransportWaits`], puts the steps of a call into an [`Attempts`] and makes its
//! calls with [`TransportWaits::read`] and [`TransportWaits::write`].
mod call;
mod plan;
mod vain;

use super::{
    bounds::{self, Kept, Mark, Own, TransportTimeout, WritePolicy},
    suspension::{self, Silence},
    verdict::{NoRoom, news, nothing},
};
pub use call::{Attempt, Attempts, Pacing};
use std::{
    fmt,
    io::{self, ErrorKind},
    thread,
    time::Duration,
};
use straumr_base::{
    ids::TransportId,
    panics::Contained,
    time::{Clock, Cutoff, Deadline, Remaining},
};
pub use vain::{Vain, Woke};

/// The direction of a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    Read,
    /// A write or a flush.
    Write,
}

/// The end of one wait of a transport, from [`TransportWaits::until`].
#[derive(Clone, Debug)]
pub struct Until {
    transport: TransportId,
    end: Deadline,
    own: Own,
    way: Way,
    bar: Deadline,
    mark: Option<Mark>,
    /// The mark is that of an earlier call, so there is no end to remember.
    inherited: bool,
}

impl Until {
    fn marked(&self, call: straumr_base::ids::WaitId) -> Mark {
        Mark {
            call,
            saved: Some(Kept {
                transport: self.transport,
                way: self.way,
                own: self.own,
            }),
        }
    }

    /// The direction for which this plan was made.
    #[must_use]
    pub fn way(&self) -> Way {
        self.way
    }

    fn check(&self, waits: &TransportWaits, way: Way) {
        assert!(
            self.way == way && self.transport == waits.0,
            "a wait belongs to one transport and direction"
        );
    }

    /// On the clock of the transport.
    #[must_use]
    pub fn end(&self) -> Deadline {
        self.end
    }

    /// A write, a flush or the end of the output begins nothing once it has seen that this
    /// has passed, on the clock of the transport. Until then it may try once more when it has
    /// waited until [`end`](Self::end). It is the first end of the bounds without a
    /// [`WritePolicy::FinalAttempt`], and never before `end`. It can matter although
    /// something else ended the wait, if the thread was held up behind that.
    ///
    /// A read looks once more in any case. So does a call that may not wait now, see
    /// [`without_waiting`](super::without_waiting), which asks for no bounds.
    #[must_use]
    pub fn bar(&self) -> Deadline {
        self.bar
    }

    /// Whether the end is that of a [`Bound`](super::Bound), or the call goes on for one that a bound
    /// has ended. It says what ended the wait, and not what may have forbidden a last try.
    #[must_use]
    pub fn bounded(&self) -> bool {
        self.mark.is_some()
    }
}

/// A transport measured time across different time bases.
/// As an I/O error this is [`InvalidInput`](ErrorKind::InvalidInput).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrongClock;

impl fmt::Display for WrongClock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the transport used a different clock")
    }
}

impl std::error::Error for WrongClock
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for WrongClock {}

impl From<WrongClock> for io::Error {
    fn from(error: WrongClock) -> Self {
        Self::new(ErrorKind::InvalidInput, error)
    }
}

/// The way to wait for a transport from outside of its calls, see
/// [`TransportWaits::no_input`]. It is used on the thread it was made on, and not kept.
pub trait Watch {
    /// The time until `end` on the clock of the transport, as [`Deadline::left`].
    /// A finite deadline on another time base gives [`WrongClock`].
    /// [`Deadline::Never`] is unlimited on every clock.
    fn left(&self, end: Deadline) -> Result<Remaining, WrongClock> {
        end.left(self.now()).ok_or(WrongClock)
    }

    /// Time on the transport clock. Override this and [`Self::pause`] together
    /// for virtual time, including waits without a deadline.
    fn now(&self) -> straumr_base::time::Reading {
        // real-time: for a transport that waits in the system. Any other says its own.
        straumr_base::time::Reading::system()
    }

    /// Lets time pass after repeated immediate wakeups without progress. It may take less than
    /// `length`, for a transport that has something else to look at.
    /// Return [`WrongClock`] if a deadline used to shorten the pause belongs to another clock.
    fn pause(&self, length: Duration) -> Result<(), WrongClock> {
        // real-time: as `now`.
        thread::sleep(length);
        Ok(())
    }

    /// Waits until there may be input, or room for output that found none, or until
    /// `end`. It may come back before `end` with [`NothingSeen`](Woke::NothingSeen), after a while
    /// of its own choice, and whoever waits tries both again. That without a wait makes the
    /// thread spin. An error is final, except
    /// [`Interrupted`](ErrorKind::Interrupted), which is one more way to come back early.
    fn wait(&self, end: Deadline) -> io::Result<Woke>;
}

/// The waits of one blocking transport, for whoever makes such a transport. With it a
/// driver above can look for input although its output has no room, see
/// [`without_waiting`](super::without_waiting). `TimedSocket` has one.
///
/// Every write and flush that finds no room, and can be made again, gives
/// [`no_room`](Self::no_room), also while the waits are
/// [suspended](Self::suspended). What that promises, and what it asks of a stream on
/// the way, is said at [`without_waiting`](super::without_waiting).
///
/// Each has a number of its own and no other transport of the process ever gets that, so an error
/// that somebody keeps means no transport made later. It is no `Clone`: two of them that share a
/// number would be one transport to every call.
pub struct TransportWaits(TransportId);

impl Default for TransportWaits {
    fn default() -> Self {
        Self(TransportId::next())
    }
}

impl fmt::Debug for TransportWaits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TransportWaits(..)")
    }
}

impl TransportWaits {
    /// The [`WouldBlock`](ErrorKind::WouldBlock) of a write or a flush.
    #[must_use]
    pub fn no_room(&self) -> io::Error {
        io::Error::new(ErrorKind::WouldBlock, NoRoom(self.0, None))
    }

    /// Whether no call may wait now. One that would says `WouldBlock` at once, after a
    /// real attempt.
    #[must_use]
    pub fn suspended(&self) -> bool {
        suspension::suspended(self.0)
    }

    /// Until when a call may wait. `own` binds the transport's timeout to its clock.
    /// Use [`Cutoff::after`] on the same time base for every call of this transport,
    /// including when the timeout is off. Every read, and every write or flush that waits, asks this first, so
    /// that it returns in time for the driver of an [`Operation`](super::Operation). If the time then runs
    /// out, the error is that of [`no_room_by`](Self::no_room_by) or
    /// [`nothing_by`](Self::nothing_by).
    ///
    /// [`read`](Self::read) and [`write`](Self::write) do all of it. This and the methods below are
    /// for a transport that cannot be put into [`Attempts`].
    #[must_use]
    pub fn until(&self, way: Way, own: &Cutoff) -> Until {
        self.until_by(way, Own::set(own.end()), own.clock())
    }

    /// As [`read`](Self::read) until a deadline that the call was given, which no bound leaves
    /// out.
    #[cfg(feature = "socket")]
    pub(crate) fn read_until<A: Attempts>(
        &self,
        given: Deadline,
        clock: &straumr_base::Shared<dyn Clock>,
        steps: A,
    ) -> io::Result<A::Done> {
        self.read_by(Own::given(given), clock, steps)
    }

    /// As [`write`](Self::write) until a deadline that the call was given. It begins nothing
    /// after that, also while the waits are suspended.
    #[cfg(feature = "socket")]
    pub(crate) fn write_until<A: Attempts>(
        &self,
        given: Deadline,
        clock: &straumr_base::Shared<dyn Clock>,
        steps: A,
    ) -> io::Result<A::Done> {
        self.write_by(Own::given(given), clock, steps)
    }

    pub(super) fn until_by(
        &self,
        way: Way,
        own: Own,
        clock: &straumr_base::Shared<dyn Clock>,
    ) -> Until {
        own.end().check(clock.as_ref());
        let mut until = Until {
            transport: self.0,
            end: own.end(),
            own,
            way,
            bar: own.given,
            mark: None,
            inherited: false,
        };
        if let Some(mark) = suspension::inherited(self.0) {
            until.mark = mark;
            until.inherited = true;
            return until;
        }
        until.own = bounds::goes_on(self.0, way, until.own);
        let mut plan = plan::Plan::new(until);
        bounds::find(|bound, call| {
            let end = bound.cutoff.project(clock).end();
            plan.add(end, call, bound.transport, bound.write);
            None::<()>
        });
        plan.finish()
    }

    /// [`no_room`](Self::no_room) of a write or a flush that has waited, or would have.
    ///
    /// # Panics
    /// The transport and direction of an [`Until`] are chosen at runtime.
    /// A read or another socket's wait cannot report a write failure here.
    #[must_use]
    pub fn no_room_by(&self, until: &Until) -> io::Error {
        until.check(self, Way::Write);
        io::Error::new(ErrorKind::WouldBlock, NoRoom(self.0, until.mark.clone()))
    }

    /// The [`WouldBlock`](ErrorKind::WouldBlock) of a read that has found nothing.
    #[must_use]
    pub fn nothing_by(&self, until: &Until) -> io::Error {
        until.check(self, Way::Read);
        nothing(until.mark.clone())
    }

    /// [`news_of_loss`](crate::stream::news_of_loss) for a transport whose read may have waited, with
    /// an asynchronous stream inside for one. The next call goes on with the timeout of this one.
    #[must_use]
    pub fn news_of_loss(&self, until: &Until) -> Option<io::Error> {
        until.check(self, Way::Read);
        if !super::loss::is_news() {
            return None;
        }
        let call = bounds::innermost().filter(|_| !until.inherited);
        Some(news(call.map(|call| until.marked(call))))
    }

    /// For a read that found nothing while it was [suspended](Self::suspended), and
    /// would have waited until the end it was [given](Self::until). It lets an [`exchange`](super::exchange)
    /// wait in its place, for input and for room. `watch` is asked for only if there is
    /// one, and not if somebody around the exchange has suspended the waits as well.
    ///
    /// A transport that never says this still works in an exchange, which then ends once
    /// neither direction can go on, whatever the timeout of the read is.
    pub fn no_input(&self, until: &Until, watch: impl FnOnce() -> Box<dyn Watch>) {
        until.check(self, Way::Read);
        suspension::leave(self.0, || Silence {
            end: until.end,
            mark: until.mark.clone(),
            watch: Contained::new(watch()),
        });
    }
}
