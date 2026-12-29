//! Takes a connection through its routes.
//!
//! The time is not divided into parts that end an attempt. A part is a turn: once it is
//! over and the route has only been silent, the next one begins beside it, and whichever
//! opens first is used. So a proxy that is slow and works is not cut short for one that does
//! not, and one that is wrongly taken to be down is still asked.
//!
//! That a turn is over says that another route may begin, and nothing else. It is no
//! failure yet. An answer that comes later stops nobody, since it can be followed by
//! nothing. Only the end of an attempt decides: it has opened, or it has failed for good.
//!
//! At most one attempt still has its turn, and it is the one that began last.
use super::{
    Connected, Opened, ProxyConnector, Reached, Tunnel,
    attempt::{Attempt, AttemptProgress, Judged, Plan},
    job::{self, Rest},
    report::{place, route_failure, selection_failure},
    verdict::{Evidence, Phase, Reach, Standing, told},
};
use crate::{
    ConnectError, ConnectStep, Error, FailedRoute, Proxy, Route, Target,
    down::{Mark, Reader},
    network::Means,
    route::Way,
};
use std::{
    future::poll_fn,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use straumr_diagnostics::{Event, ProxyRoute, report};
use straumr_time::{Alarm, Deadline};

enum Turn {
    /// `beyond` is the time that is left to the attempt after its turn.
    Within { alarm: Alarm, beyond: Duration },
    /// Nobody begins beside it: no route comes after it, or it was not the peer that was
    /// waited for when the turn was over, or the peer had answered, or another route has
    /// failed for good.
    Keeps,
    /// The next route may have begun. This is how it has failed if it is given up.
    Over(Error),
}

/// One that is given up after its turn, how it has failed, and what speaks against its proxy.
struct Over {
    running: Running,
    error: Error,
    evidence: Evidence,
    /// Dropped only once all that is known is told.
    _rest: Rest<Result<Reached, Judged>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Position(usize);
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Start(usize);

struct Running {
    /// Which one it was to begin.
    order: Start,
    /// Of its route.
    index: Position,
    begun: Instant,
    attempt: Arc<Attempt>,
    /// `None` for a direct connection.
    proxy: Option<Arc<AttemptProgress>>,
    /// Others can poll it too. What comes of it is judged here alone.
    work: job::Running<Result<Reached, Judged>>,
    turn: Turn,
}

impl Running {
    /// Its end, or `None` once it has had its turn and the next one may begin.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Reached, Judged>>> {
        // Before the alarm, so that what has ended in time is not taken to be silent.
        if let Poll::Ready(done) = self.work.poll(cx) {
            return Poll::Ready(Some(self.attempt.accept(done)));
        }
        if let Turn::Within { alarm, beyond } = &mut self.turn
            && alarm.poll(cx).is_ready()
        {
            let (error, phase) = self.attempt.turn_over(*beyond);
            // Nothing counts that it was silent for: this is not its end.
            if self.standing(phase, Duration::ZERO).leaves_next(&error) {
                self.turn = Turn::Over(error);
                return Poll::Ready(None);
            }
            self.turn = Turn::Keeps;
        }
        Poll::Pending
    }
    /// How it stands with this wait. Asked anew each time that something is judged.
    ///
    /// Others can poll the work, so what is read here can be later than the wait. That can only
    /// keep the next route from being tried: no step from an answer or a refusal leads back to
    /// where one may be, see [`Reach`]. As evidence it is good only once nobody polls the work.
    fn standing(&self, phase: Phase, waited: Duration) -> Standing {
        let (reach, refused) = match &self.proxy {
            Some(seen) => (seen.reach.get(), seen.refusal.lock().is_some()),
            None => (Reach::Dialing, false),
        };
        Standing {
            reach,
            refused,
            phase,
            waited,
        }
    }
    /// Even after its turn, SOCKS can refuse one address and wait for another.
    /// That refusal outweighs a timeout however the wait ends.
    fn reported(&self, error: Error) -> Error {
        let refusal = self
            .proxy
            .as_ref()
            .and_then(|seen| seen.refusal.lock().take());
        told(error, refusal.map(Error::Socks))
    }

    /// Tells the memory, if there is a proxy to hold it against. The result is that of
    /// [`Evidence::Unanswered`].
    fn hold_against(&self, evidence: Evidence, error: &Error) -> Option<Duration> {
        let seen = self.proxy.as_ref()?;
        let mark = match evidence {
            Evidence::Failed => seen
                .down
                .failed(&seen.proxy, seen.reader)
                .then_some(Mark::Single),
            Evidence::Silent(waited) => {
                let wait = seen.wait.lock().take();
                wait.and_then(|wait| wait.silent(seen.reader, waited))
            }
            Evidence::Nothing | Evidence::Unanswered(_) => None,
        };
        if let Some(mark) = mark
            && let Some(cause) = route_failure(error)
        {
            report!(Event::ProxyMarkedDown {
                route: seen.place,
                cause,
                added_up: mark == Mark::Accumulated,
            });
        }
        match evidence {
            Evidence::Unanswered(waited) => Some(waited),
            _ => None,
        }
    }
}

pub(super) struct Search<'a> {
    connector: &'a ProxyConnector,
    target: &'a Target,
    means: &'a Means,
    plan: &'a Plan,
    reader: Reader,
    routes: &'a [Route],
    /// Indexes of those that have not begun, in the order in which they will.
    waiting: Vec<Position>,
    choices: Vec<super::Choice>,
    /// In the order in which they began.
    running: Vec<Running>,
    begun: usize,
    /// Each with its [`Running::order`].
    tried: Vec<(Start, FailedRoute)>,
    /// Of those, the one whose failure is the verdict: the last that failed for good, other
    /// than by a timeout after another. None behind it in the resolver's order is left.
    decided: Option<Start>,
    unanswered: Vec<(&'a Proxy, ProxyRoute, Duration)>,
}

impl<'a> Search<'a> {
    pub fn new(
        connector: &'a ProxyConnector,
        target: &'a Target,
        means: &'a Means,
        plan: &'a Plan,
        reader: Reader,
        (routes, order, choices): (&'a [Route], Vec<usize>, Vec<super::Choice>),
    ) -> Self {
        Self {
            connector,
            target,
            means,
            plan,
            reader,
            routes,
            waiting: order.into_iter().map(Position).collect(),
            choices,
            running: Vec::new(),
            begun: 0,
            tried: Vec::new(),
            decided: None,
            unanswered: Vec::new(),
        }
    }

    pub async fn run(mut self) -> Connected<Opened> {
        loop {
            let may_begin = self.running.iter().all(|r| matches!(r.turn, Turn::Over(_)));
            if may_begin && !self.waiting.is_empty() && !self.begin() && self.running.is_empty() {
                if self.decided.is_some() {
                    break;
                }
                // Without time a route is not tried, so it has not failed either.
                let error = self.plan.timeout(ConnectStep::Routes);
                return Err(selection_failure(
                    Some(self.means.context.connection()),
                    error,
                    Some(self.failures()),
                ));
            }
            if self.running.is_empty() {
                break;
            }
            // In the order in which they began. Nobody knows which of two that have ended
            // was first.
            let (i, end) = poll_fn(|cx| {
                for (i, running) in self.running.iter_mut().enumerate() {
                    if let Poll::Ready(end) = running.poll(cx) {
                        return Poll::Ready((i, end));
                    }
                }
                Poll::Pending
            })
            .await;
            match end {
                Some(Ok(reached)) => return Ok(self.opened(i, reached)),
                Some(Err(judged)) => self.failed(i, judged),
                None => {}
            }
        }
        if self.tried.is_empty() {
            let error = Error::Internal(crate::Invariant::EmptyPlan);
            return Err(selection_failure(
                Some(self.means.context.connection()),
                error,
                None,
            ));
        }
        self.tried.sort_by_key(|(order, _)| *order);
        let decided = self.decided;
        let decided = self
            .tried
            .iter()
            .position(|(order, _)| Some(*order) == decided);
        let (_, failed) = self.tried.remove(decided.unwrap_or(self.tried.len() - 1));
        let others = Arc::new(self.failures());
        Err(ConnectError::new(failed.error, Some(failed.route), others))
    }

    fn place(&self, index: Position) -> ProxyRoute {
        place(self.means.context.connection(), self.routes, index.0)
    }

    fn now(&self) -> Instant {
        straumr_time::now(self.plan.end.clock().as_ref())
    }

    fn failures(&mut self) -> Vec<FailedRoute> {
        self.tried.sort_by_key(|(order, _)| *order);
        self.tried.drain(..).map(|(_, failed)| failed).collect()
    }

    /// The next route, unless it is too late for it. Those that run end by themselves then.
    fn begin(&mut self) -> bool {
        let Some(routes) = std::num::NonZeroUsize::new(self.routes.len()) else {
            return false;
        };
        // After a verdict no more than a part of the time, so that there is some left
        // to return it in.
        let plan = match self.decided {
            Some(_) => self.plan.share(routes),
            None => self.plan.whole(),
        };
        let begun = self.now();
        let end = plan.end.end();
        if end.passed(begun) {
            return false;
        }
        let count = u32::try_from(self.waiting.len()).unwrap_or(u32::MAX);
        let turn = if count > 1 && self.decided.is_none() {
            let turn = end.share(begun, std::num::NonZeroU32::new(count).unwrap());
            let mut alarm = plan.end.alarm();
            alarm.set(turn);
            Turn::Within {
                alarm,
                beyond: end.left(begun).saturating_sub(turn.left(begun)),
            }
        } else {
            Turn::Keeps
        };
        let index = self.waiting.remove(0);
        let mode = plan.mode;
        let attempt = Arc::new(Attempt::new(plan));
        let current = Arc::clone(&attempt);
        // All that the work needs is its own: others can have it while nobody polls this.
        let (connector, means) = (self.connector.clone(), self.means.clone());
        let target = self.target.clone();
        let (proxy, work) = match &self.routes[index.0] {
            Route::Direct => {
                let work = job::Running::new(|_| async move {
                    let work = connector.direct(&current, &target, &means);
                    current.run(work).await
                });
                (None, work)
            }
            Route::Proxy(proxy) => {
                // It would wait here for a turn with the login that the other one has.
                let others = self.take_over(begun, |running| {
                    let other = running.proxy.as_ref();
                    other.is_some_and(|other| other.proxy.address() == proxy.address())
                });
                self.give_up(others);
                let seen = Arc::new(AttemptProgress::new(
                    Arc::clone(&attempt),
                    self.connector.shared.down.clone(),
                    proxy.clone(),
                    self.place(index),
                    target,
                    self.reader,
                ));
                let progress = Arc::clone(&seen);
                let choice = self.choices[index.0].clone();
                let work = job::Running::new(|own| async move {
                    let work = connector.via_proxy(&means, mode, choice, &progress, own);
                    current.run(work).await
                });
                (Some(seen), work)
            }
        };
        self.running.push(Running {
            order: Start(self.begun),
            index,
            begun,
            attempt,
            proxy,
            work,
            turn,
        });
        self.begun += 1;
        true
    }

    /// The origin can be reached that way.
    fn opened(&mut self, i: usize, (inner, forward): Reached) -> Opened {
        let now = self.now();
        let winner = self.running.remove(i);
        let index = winner.index;
        let place = self.place(index);
        let over = self.take_over(now, |_| true);
        self.give_up(over);
        // Those that still had their turn have not failed.
        for running in std::mem::take(&mut self.running) {
            self.forgive(&running);
        }
        let route = &self.routes[index.0];
        // So it is worth to go this way first.
        if let (None, Route::Proxy(proxy)) = (&forward, route) {
            let took = now.saturating_duration_since(winner.begun);
            let slower = self.unanswered.iter();
            let slower = slower.filter(|(.., waited)| *waited > took);
            let slower = slower.map(|(proxy, place, _)| (*proxy, *place));
            let down = &self.connector.shared.down;
            for silent in down.opened(self.target, proxy, slower, self.reader) {
                report!(Event::ProxySilentForTarget {
                    route: silent,
                    opened_by: place,
                });
            }
        }
        if !self.tried.is_empty() {
            report!(Event::ProxyFailedOver {
                route: place,
                failed: self.tried.len(),
            });
        }
        let way = Way {
            route: route.into(),
            #[cfg(feature = "http-connector")]
            place,
            others: Arc::new(self.failures()),
        };
        let inner = inner.into_inner();
        (Tunnel { inner, way }, forward)
    }

    fn failed(&mut self, i: usize, (error, phase, waited): Judged) {
        let now = self.now();
        let running = self.running.remove(i);
        let standing = running.standing(phase, waited);
        // It never came to anything of this route.
        if matches!(error, Error::Timeout { step, .. } if step == ConnectStep::Routes) {
            if self.decided.is_some() {
                self.waiting.clear();
            } else {
                self.waiting.insert(0, running.index);
            }
            return;
        }
        let (order, index) = (running.order, running.index);
        let last = !standing.leaves_next(&error);
        // They have had what they were due.
        let over = if last {
            let over = self.take_over(now, |_| true);
            // Before anything of others runs too, which can take a while.
            self.end_early(now);
            over
        } else {
            Vec::new()
        };
        let unanswered = running.hold_against(standing.evidence(&error), &error);
        let error = running.reported(error);
        // That the part of the time is over which there is after a verdict is worth less than
        // the verdict.
        let is_worth_more = self.decided.is_none() || !matches!(error, Error::Timeout { .. });
        self.tell(&running, error, unanswered);
        if !last {
            return;
        }
        if is_worth_more {
            self.decided = Some(order);
        }
        self.waiting.retain(|other| *other < index);
        self.give_up(over);
        for running in std::mem::take(&mut self.running) {
            if running.index < index {
                self.running.push(running);
            } else {
                self.forgive(&running);
            }
        }
    }

    /// Whoever still runs under a verdict comes before it, as one does that has yet to begin,
    /// and has as much time.
    fn end_early(&mut self, now: Instant) {
        let end = self.plan.end.end();
        if end == Deadline::NEVER {
            return;
        }
        let count = u32::try_from(self.routes.len()).unwrap_or(u32::MAX);
        let left = end.left(now);
        let part = left / count.max(1);
        let end = now + part;
        for running in &mut self.running {
            running.attempt.end_early(end, left - part);
            running.turn = Turn::Keeps;
            running.work.ring();
        }
    }

    /// Those among `which` whose turn is over, and what speaks against each at `now`. For all
    /// of them before anything is told or dropped: that runs code of others, and until then
    /// what they wait for can still change.
    fn take_over(&mut self, now: Instant, which: impl Fn(&Running) -> bool) -> Vec<Over> {
        let mut over = Vec::new();
        for mut running in std::mem::take(&mut self.running) {
            if which(&running)
                && let Turn::Over(_) = &running.turn
                && let Turn::Over(error) = std::mem::replace(&mut running.turn, Turn::Keeps)
            {
                // First, so that nobody polls it from here on.
                let (rest, at_rest) = running.work.give_up();
                let (_, phase, waited) = running.attempt.given_up(now);
                // If somebody does right now, something has happened there, and nobody can
                // say yet that it was silence.
                let evidence = if at_rest {
                    running.standing(phase, waited).evidence(&error)
                } else {
                    Evidence::Nothing
                };
                let error = running.reported(error);
                over.push(Over {
                    running,
                    error,
                    evidence,
                    _rest: rest,
                });
            } else {
                self.running.push(running);
            }
        }
        over
    }
    /// They have failed.
    fn give_up(&mut self, over: Vec<Over>) {
        for over in over {
            let unanswered = over.running.hold_against(over.evidence, &over.error);
            self.tell(&over.running, over.error, unanswered);
        }
    }
    /// If the proxy has answered here, what it did not answer before counts no more.
    fn forgive(&mut self, running: &Running) {
        if let Some(seen) = &running.proxy
            && seen.reach.get() == Reach::Answered
        {
            let address = seen.proxy.address();
            (self.unanswered).retain(|(proxy, ..)| address != proxy.address());
        }
    }

    fn tell(&mut self, running: &Running, error: Error, unanswered: Option<Duration>) {
        let place = self.place(running.index);
        if let Some(cause) = route_failure(&error) {
            report!(Event::ProxyRouteFailed {
                route: place,
                cause
            });
        }
        if let Some(seen) = &running.proxy
            && seen.asked_for_tunnel()
        {
            seen.down.failed_for(self.target, &seen.proxy);
            if let (Some(waited), Route::Proxy(proxy)) = (unanswered, &self.routes[running.index.0])
            {
                self.unanswered.push((proxy, place, waited));
            }
        }
        self.forgive(running);
        let route = (&self.routes[running.index.0]).into();
        self.tried
            .push((running.order, FailedRoute { route, error }));
    }
}
