//! The time of one attempt, and what comes of it.
use super::{
    choice::Mode,
    verdict::{Standing, WaitPhase},
};
use crate::error::{RouteError as Error, RouteResult as Result, RouteStep, TimeLimit};
use crate::locks::WaitingLock;
use std::{task::Poll, time::Duration};
use straumr_base::time::{Cutoff, Deadline, Reading, Remaining};

mod dial;
mod progress;
#[cfg(test)]
mod tests;

pub(super) use progress::AttemptProgress;
use progress::AttemptState;

pub(crate) struct RoutePlan {
    pub end: Cutoff,
    /// Whose limit `end` comes from.
    pub limit: TimeLimit,
    pub mode: Mode,
}

pub(super) fn divisor(count: usize) -> std::num::NonZeroU32 {
    std::num::NonZeroU32::new(u32::try_from(count).unwrap_or(u32::MAX))
        .unwrap_or(std::num::NonZeroU32::MIN)
}

#[derive(Clone, Copy)]
pub(super) struct Share {
    pub end: Deadline,
    pub beyond: Duration,
}
impl Share {
    pub fn at(limit: Deadline, now: Reading, count: usize) -> Self {
        Self::between(
            limit,
            limit.share(now, divisor(count)).expect("one attempt clock"),
            now,
        )
    }

    pub fn between(limit: Deadline, end: Deadline, now: Reading) -> Self {
        Self {
            end,
            beyond: limit
                .left(now)
                .expect("one attempt clock")
                .spent_since(end.left(now).expect("one attempt clock")),
        }
    }
}

impl RoutePlan {
    pub fn share(&self, now: Reading, count: usize) -> Self {
        Self {
            end: self
                .end
                .share_at(now, divisor(count))
                .expect("one attempt clock"),
            limit: if count > 1 {
                self.limit.share()
            } else {
                self.limit
            },
            ..*self
        }
    }
    /// For a route that is not cut short for the others.
    pub fn whole(&self) -> Self {
        Self {
            end: self.end.clone(),
            ..*self
        }
    }
    pub fn timeout(&self, step: RouteStep) -> Error {
        Error::Timeout {
            step,
            limit: self.limit,
            waiting: None,
        }
    }
}

/// An error with what it interrupted, and how long that had been waited for.
pub(super) struct Judged(pub Error, pub Standing);

pub(super) enum Ended<T> {
    NotStarted,
    Failed(Judged),
    Reached(T),
}

/// The time of one route, and what the attempt is waiting on. An
/// executor that was held up polls the attempt once more after the time is
/// up. That poll may see how the operation in flight ended, but it must not
/// start another one, and whatever begins that late is no evidence about the
/// peer: only a wait on the network that began in time is.
///
/// It also knows the step it is in, for whoever is told of a timeout. That
/// decides nothing.
pub(crate) struct RouteAttempt {
    plan: RoutePlan,
    state: WaitingLock<AttemptState>,
}

impl RouteAttempt {
    pub fn new(plan: RoutePlan, first: RouteStep) -> Self {
        Self {
            plan,
            state: WaitingLock::new(AttemptState::new(first)),
        }
    }
    fn timeout(&self) -> Error {
        self.plan.timeout(self.step())
    }
    /// A DNS worker checks the same cutoff when it leaves the queue. The
    /// worker's current runtime need not be the one that began the attempt.
    fn expired(&self) -> bool {
        self.plan.end.expired()
    }
    /// The same, or that it is about to be given up: see [`Self::end_early`].
    pub fn is_late(&self) -> bool {
        !self.may_begin(self.plan.end.left())
    }
    /// Asked before each operation of the attempt. If it is too late for this one,
    /// the one before is what took the time.
    pub fn start(&self, step: RouteStep) -> Result<()> {
        self.admit(WaitPhase::Local, step)
    }
    /// Asked before the first byte of each message to the proxy.
    pub fn start_message(&self) -> Result<()> {
        self.admit(WaitPhase::Network, RouteStep::Handshake)
    }
    /// Asked before more of a message is offered. What it waited on until now
    /// is still what the time ran out on.
    pub fn go_on(&self) -> Result<()> {
        if self.is_late() {
            return Err(self.timeout());
        }
        Ok(())
    }
    pub fn local(&self) {
        // As in `network`, the clock is not asked under a lock.
        self.here(self.plan.end.left());
    }
    /// An error with what it interrupted, and how long that would have been waited
    /// for: whose limit ended it is no evidence. The result of an operation that
    /// began too late is not used, whatever it was.
    fn judge(&self, error: Option<Error>) -> Judged {
        // The network can still report until cancellation drops its term. All evidence is
        // frozen together, before any error of the application is dropped.
        let seen = self.frozen();
        let timeout = || self.plan.timeout(seen.step);
        let Some(phase) = seen.phase else {
            return seen.judged(timeout(), WaitPhase::Local, Duration::ZERO);
        };
        let waited = match seen.given {
            Remaining::For(span) => span,
            Remaining::Unlimited => Duration::ZERO,
        };
        seen.judged(error.unwrap_or_else(timeout), phase, waited)
    }
    /// The turn of this route is over and its time is not: `beyond` of it was to be left
    /// then. A wait counts only if it began before that, however late this is asked.
    pub fn turn_over(&self, beyond: Duration) -> Judged {
        let seen = self.frozen();
        let phase = seen.phase.filter(|_| seen.given > Remaining::For(beyond));
        let phase = phase.unwrap_or(WaitPhase::Local);
        seen.judged(self.part_over(seen.step), phase, Duration::ZERO)
    }
    /// The same if nobody waits for it any more at `now`.
    pub fn given_up(&self, now: Reading) -> Judged {
        let seen = self.frozen();
        let left = self.plan.end.end().left(now).expect("one attempt clock");
        let phase = seen.phase.unwrap_or(WaitPhase::Local);
        let waited = if phase == WaitPhase::Local {
            Duration::ZERO
        } else {
            seen.given.spent_since(left)
        };
        seen.judged(self.part_over(seen.step), phase, waited)
    }
    fn part_over(&self, step: RouteStep) -> Error {
        Error::Timeout {
            step,
            limit: self.plan.limit.share(),
            waiting: None,
        }
    }
    /// Run the attempt until its end. The work is polled before the timer,
    /// so an operation that ended in time is not taken for a silent one.
    ///
    /// Every limit is seen to in here, and not by the caller, who may not be polled while
    /// somebody else polls this.
    pub async fn run<T>(&self, work: impl Future<Output = Result<T>>) -> Ended<T> {
        if self.is_late() {
            return Ended::NotStarted;
        }
        let mut work = std::pin::pin!(work);
        let (mut last, mut end) = (self.plan.end.alarm(), self.plan.end.alarm());
        std::future::poll_fn(|cx| {
            if let Deadline::At(early) = self.cut_at() {
                last.set(early.into());
                if last.poll(cx).is_ready() {
                    // However late this is.
                    return Poll::Ready(Ended::Failed(self.given_up(early)));
                }
            }
            if let Poll::Ready(done) = work.as_mut().poll(cx) {
                return Poll::Ready(self.accept(match done {
                    Ok(t) => Ended::Reached(t),
                    Err(e) => Ended::Failed(self.judge(Some(e))),
                }));
            }
            std::task::ready!(end.poll(cx));
            Poll::Ready(self.accept(Ended::Failed(self.judge(None))))
        })
        .await
    }
    /// What came of it, for whoever gets it now. A connection that is there is of no use after
    /// the time: whether it took that long, or its caller did not come for it.
    pub fn accept<T>(&self, done: Ended<T>) -> Ended<T> {
        if let Deadline::At(early) = self.cut_at()
            && matches!(
                done,
                Ended::Reached(_) | Ended::Failed(Judged(Error::Timeout { .. }, ..))
            )
            && early <= straumr_base::time::now(self.plan.end.clock().as_ref())
        {
            return Ended::Failed(self.given_up(early));
        }
        match done {
            // The work was done, so the timeout is no evidence about the peer.
            Ended::Reached(_) if self.expired() => {
                let seen = self.frozen();
                let timeout = self.plan.timeout(seen.step);
                Ended::Failed(seen.judged(timeout, WaitPhase::Local, Duration::ZERO))
            }
            done => done,
        }
    }
}
