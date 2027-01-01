//! What an attempt waits on, and what is known of its proxy. All of it is under one lock, so that
//! whoever judges the attempt sees it as it was at one moment.
use super::{Judged, RouteAttempt, Share};
use crate::connector::verdict::{Asked, Reach, Standing, WaitPhase};
use crate::down::{DownList, Reader, Wait};
use crate::error::{DialStep, RouteError as Error, RouteResult as Result, RouteStep};
use crate::model::ProxyRoute;
use crate::network::{Listener, WaitSample};
use crate::proxy::Proxy;
use crate::socks::SocksReply;
use crate::target::Target;
use crate::telemetry::Event;
use std::{sync::Arc, time::Duration};
use straumr_base::time::{Deadline, Remaining};
use straumr_diagnostics::report;
use straumr_dial::socket::{Coverage, DialWait};

pub(super) struct AttemptState {
    waiting: Waiting,
    ever: Reach,
    here: Reach,
    refusal: Option<SocksReply>,
    asked: Option<Asked>,
    wait: Option<Wait>,
}
impl AttemptState {
    pub fn new(first: RouteStep) -> Self {
        Self {
            ever: Reach::NotStarted,
            here: Reach::NotStarted,
            refusal: None,
            asked: None,
            wait: None,
            waiting: Waiting {
                phase: Some(WaitPhase::Local),
                step: first,
                given: Remaining::For(Duration::ZERO),
                early: None,
            },
        }
    }
    fn advance(&mut self, next: Reach) {
        self.here = self.here.max(next);
        self.ever = self.ever.max(next);
    }
}

/// A late start is terminal. Keep the previous step for its timeout.
#[derive(Clone, Copy)]
struct Waiting {
    phase: Option<WaitPhase>,
    step: RouteStep,
    /// How much time there was for the peer when it began to be what is waited for. If
    /// the time runs out on this, the peer was silent for that long.
    given: Remaining,
    /// Published with the wait under a single lock.
    early: Option<Share>,
}
impl Waiting {
    fn may_begin(self, left: Remaining) -> bool {
        left > Remaining::For(self.beyond())
    }
    // The network has already admitted this operation. Only a shortened
    // deadline, unknown to the network, can invalidate its evidence.
    fn still_counts(self, left: Remaining) -> bool {
        self.beyond().is_zero() || self.may_begin(left)
    }
    fn beyond(self) -> Duration {
        self.early.map_or(Duration::ZERO, |cut| cut.beyond)
    }
}

/// All that an attempt is judged by, at one moment.
#[derive(Clone, Copy)]
pub(super) struct Frozen {
    reach: Reach,
    asked: Option<Asked>,
    refusal: Option<SocksReply>,
    /// `None` if the last operation began too late.
    pub phase: Option<WaitPhase>,
    pub step: RouteStep,
    /// How much time there was when the wait began.
    pub given: Remaining,
}
impl Frozen {
    pub fn judged(self, error: Error, phase: WaitPhase, waited: Duration) -> Judged {
        Judged(
            interrupted(error, phase),
            Standing {
                reach: self.reach,
                asked: self.asked,
                refusal: self.refusal,
                phase,
                waited,
            },
        )
    }
}

/// Freeze the wait along with the timeout, before the next route can report.
fn interrupted(mut error: Error, phase: WaitPhase) -> Error {
    if let Error::Timeout {
        step: RouteStep::Dial(_, step),
        waiting,
        ..
    } = &mut error
    {
        *waiting = Some(match (phase, step) {
            (WaitPhase::Local, _) => DialWait::Local,
            (WaitPhase::Resolver, _) | (_, DialStep::Lookup) => DialWait::Resolver,
            (WaitPhase::Network, DialStep::Connect) => DialWait::Peer(Coverage::All),
            (WaitPhase::PartialDial, DialStep::Connect) => DialWait::Peer(Coverage::Partial),
        });
    }
    error
}

impl RouteAttempt {
    pub(super) fn frozen(&self) -> Frozen {
        let state = self.state.lock();
        Frozen {
            reach: state.ever,
            asked: state.asked,
            refusal: state.refusal,
            phase: state.waiting.phase,
            step: state.waiting.step,
            given: state.waiting.given,
        }
    }
    pub fn step(&self) -> RouteStep {
        self.state.lock().waiting.step
    }
    /// Whether an operation can begin with so much time left.
    pub(super) fn may_begin(&self, left: Remaining) -> bool {
        self.state.lock().waiting.may_begin(left)
    }
    pub(super) fn admit(&self, phase: WaitPhase, step: RouteStep) -> Result<()> {
        let left = self.plan.end.left();
        let wait = &mut self.state.lock().waiting;
        if !wait.may_begin(left) || wait.phase.is_none() {
            wait.phase = None;
            return Err(self.plan.timeout(wait.step));
        }
        *wait = Waiting {
            phase: Some(phase),
            step,
            given: if phase == WaitPhase::Network {
                left
            } else {
                Remaining::For(Duration::ZERO)
            },
            early: wait.early,
        };
        Ok(())
    }
    pub(super) fn here(&self, left: Remaining) {
        let wait = &mut self.state.lock().waiting;
        if wait.still_counts(left) && wait.phase.is_some() {
            wait.phase = Some(WaitPhase::Local);
            wait.given = Remaining::For(Duration::ZERO);
        }
    }
    pub fn network(&self) {
        // The clock can call application code. Check again after it returns.
        if self.state.lock().waiting.phase == Some(WaitPhase::Local) {
            self.begun(WaitPhase::Network, self.plan.end.left());
        }
    }
    pub(super) fn begun(&self, phase: WaitPhase, left: Remaining) {
        let wait = &mut self.state.lock().waiting;
        if wait.phase == Some(WaitPhase::Local) {
            wait.phase = wait.may_begin(left).then_some(phase);
            wait.given = left;
        }
    }
    /// The dial already checked its deadline. Only weigh the supplied time,
    /// once for the first address and again when all have been tried.
    pub(super) fn peer(&self, coverage: Coverage, left: Remaining) {
        let next = if coverage == Coverage::All {
            WaitPhase::Network
        } else {
            WaitPhase::PartialDial
        };
        let wait = &mut self.state.lock().waiting;
        if wait.still_counts(left) && wait.phase.is_some() && wait.phase != Some(next) {
            wait.phase = Some(next);
            wait.given = left;
        }
    }
    /// It is given up at `end`, when `beyond` of its time is left, and not polled after that,
    /// since the network was told of more time. A poll that began before can pass it. What
    /// comes after that changes nothing about what was waited for then.
    ///
    /// The work has to be polled again to see to it.
    pub fn end_early(&self, cut: Share) {
        self.state.lock().waiting.early = Some(cut);
    }
    /// When that is.
    pub(super) fn cut_at(&self) -> Deadline {
        let early = self.state.lock().waiting.early;
        early.map_or(Deadline::Never, |cut| cut.end)
    }
    pub fn advance(&self, next: Reach) {
        self.state.lock().advance(next);
    }
    pub fn reached(&self) -> Reach {
        self.state.lock().ever
    }
    pub fn refused(&self, reply: SocksReply) {
        self.state.lock().refusal = Some(reply);
    }
    pub fn asked(&self, asked: Asked) {
        self.state.lock().asked = Some(asked);
    }
    pub fn take_wait(&self) -> Option<Wait> {
        self.state.lock().wait.take()
    }
    pub fn dialling(&self, wait: Wait) {
        let last = {
            let mut state = self.state.lock();
            state.here = Reach::Dialing;
            state.advance(Reach::Dialing);
            state.wait.replace(wait)
        };
        // Ending the previous wait takes the down-list lock.
        drop(last);
    }
}

/// Under the lock of the term. Only the state of the wait changes, by the time that came with it:
/// even reading the clock could end this term.
impl Listener for RouteAttempt {
    fn heard(&self, sample: WaitSample) {
        match sample.wait {
            DialWait::Local => self.here(sample.left),
            DialWait::Resolver => self.begun(WaitPhase::Resolver, sample.left),
            DialWait::Peer(coverage) => self.peer(coverage, sample.left),
        }
    }
}

pub(in crate::connector) struct AttemptProgress {
    pub attempt: Arc<RouteAttempt>,
    pub down: DownList,
    pub proxy: Proxy,
    /// The proxy for an event.
    pub place: ProxyRoute,
    pub target: Target,
    pub reader: Reader,
}

impl AttemptProgress {
    pub fn new(
        attempt: Arc<RouteAttempt>,
        down: DownList,
        proxy: Proxy,
        place: ProxyRoute,
        target: Target,
        reader: Reader,
    ) -> Self {
        Self {
            attempt,
            down,
            proxy,
            place,
            target,
            reader,
        }
    }
    pub fn answered(&self) {
        let asked = {
            let mut state = self.attempt.state.lock();
            if state.here == Reach::Answered {
                return;
            }
            state.advance(Reach::Answered);
            state.asked
        };
        self.no_longer_down();
        if asked == Some(Asked::Tunnel) {
            self.down.answered_for(&self.target, &self.proxy);
        }
    }
    /// The proxy itself is there. That alone does not say that it answers for the target.
    pub fn no_longer_down(&self) {
        if self.down.answered(&self.proxy) {
            report!(Event::ProxyAnsweredAgain { route: self.place });
        }
    }
}
