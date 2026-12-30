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
    attempt::{Attempt, AttemptProgress, Judged, Plan, Share},
    job::{self, Rest},
    report::{SelectionFailure, place, route_failure},
    verdict::{Evidence, Phase, Reach, Standing, told},
};
use crate::{
    ConnectError, ConnectStep, Error, FailedRoute, Proxy, Route, Target,
    connector::network::Means,
    down::{Mark, Reader},
    route::Way,
};
use std::{
    future::poll_fn,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use straumr_diagnostics::{Event, ProxyRoute, report};
use straumr_time::{Alarm, Deadline};

mod policy;
use policy::{Allocation, Policy};
/// Only remembered refusals are known before dialing. Stop at the first
/// candidate whose outcome would depend on a peer.
pub(super) fn check(
    order: Vec<usize>,
    routes: &[Route],
    blocked: impl Fn(usize, &Proxy) -> Option<Error>,
) -> Result<(), ConnectError> {
    let mut policy = Policy::new(order);
    while let Some((start, index)) = policy.next() {
        let route = &routes[index.0];
        let Route::Proxy(proxy) = route else {
            return Ok(());
        };
        let Some(error) = blocked(index.0, proxy) else {
            return Ok(());
        };
        policy.decide(index, start, &error);
        policy.record(
            start,
            FailedRoute {
                route: route.into(),
                error,
            },
        );
    }
    policy.final_failure().map_or(Ok(()), Err)
}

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
    begun: straumr_time::Reading,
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
    policy: Policy,
    choices: Vec<super::Choice>,
    running: Vec<Running>,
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
            policy: Policy::new(order),
            choices,
            running: Vec::new(),
            unanswered: Vec::new(),
        }
    }

    pub async fn run(mut self) -> Connected<Opened> {
        loop {
            let may_begin = self.running.iter().all(|r| matches!(r.turn, Turn::Over(_)));
            if may_begin && self.policy.pending() && !self.begin() && self.running.is_empty() {
                if self.policy.decided.is_some() {
                    break;
                }
                // Without time a route is not tried, so it has not failed either.
                let error = self.plan.timeout(ConnectStep::Routes);
                return Err(SelectionFailure::new(error, Some(self.policy.failures()))
                    .report(Some(self.means.context.connection())));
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
        Err(self.policy.final_failure().unwrap_or_else(|| {
            SelectionFailure::new(Error::Internal(crate::Invariant::EmptyPlan), None)
                .report(Some(self.means.context.connection()))
        }))
    }

    fn place(&self, index: Position) -> ProxyRoute {
        place(self.means.context.connection(), self.routes, index.0)
    }

    fn now(&self) -> straumr_time::Reading {
        straumr_time::now(self.plan.end.clock().as_ref())
    }

    /// The next route, unless it is too late for it. Those that run end by themselves then.
    fn begin(&mut self) -> bool {
        let begun = self.now();
        let Some(Allocation {
            plan,
            index,
            order,
            share,
        }) = self.policy.allocate(self.plan, begun)
        else {
            return false;
        };
        let turn = if let Some(turn) = share {
            let mut alarm = plan.end.alarm();
            alarm.set(turn.end);
            Turn::Within {
                alarm,
                beyond: turn.beyond,
            }
        } else {
            Turn::Keeps
        };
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
                    let work = connector.via_proxy(&means, choice, &progress, own);
                    current.run(work).await
                });
                (Some(seen), work)
            }
        };
        self.running.push(Running {
            order,
            index,
            begun,
            attempt,
            proxy,
            work,
            turn,
        });
        true
    }

    /// The origin can be reached that way.
    fn opened(&mut self, i: usize, reached: Reached) -> Opened {
        let now = self.now();
        let winner = self.running.remove(i);
        self.policy.won(winner.order);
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
        if let (Reached::Target(_), Route::Proxy(proxy)) = (&reached, route) {
            let took = now
                .saturating_duration_since(winner.begun)
                .expect("one search clock");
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
        if self.policy.failed_count() != 0 {
            report!(Event::ProxyFailedOver {
                route: place,
                failed: self.policy.failed_count(),
            });
        }
        let way = Way {
            route: route.into(),
            #[cfg(feature = "http-connector")]
            place,
            others: Arc::new(self.policy.failures()),
        };
        match reached {
            Reached::Target(inner) => Opened::Target(Tunnel {
                inner: inner.into_inner(),
                way,
            }),
            Reached::Forward(inner, login) => Opened::Forward(inner, way, login),
        }
    }

    fn failed(&mut self, i: usize, Judged(error, phase, waited): Judged) {
        let now = self.now();
        let running = self.running.remove(i);
        let standing = running.standing(phase, waited.duration());
        // It never came to anything of this route.
        if matches!(error, Error::Timeout { step, .. } if step == ConnectStep::Routes) {
            self.policy.unstarted(running.index);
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
        if last {
            self.policy.decide(index, order, &error);
        }
        self.tell(&running, error, unanswered);
        if !last {
            return;
        }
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
    fn end_early(&mut self, now: straumr_time::Reading) {
        let end = self.plan.end.end();
        if end == Deadline::Never {
            return;
        }
        let stop = self.policy.stop_at(self.plan, now);
        let cut = Share::between(end, stop.end.end(), now);
        for running in &mut self.running {
            running.attempt.end_early(cut);
            running.turn = Turn::Keeps;
            running.work.ring();
        }
    }

    /// Those among `which` whose turn is over, and what speaks against each at `now`. For all
    /// of them before anything is told or dropped: that runs code of others, and until then
    /// what they wait for can still change.
    fn take_over(
        &mut self,
        now: straumr_time::Reading,
        which: impl Fn(&Running) -> bool,
    ) -> Vec<Over> {
        let mut over = Vec::new();
        for mut running in std::mem::take(&mut self.running) {
            if which(&running)
                && let Turn::Over(_) = &running.turn
                && let Turn::Over(error) = std::mem::replace(&mut running.turn, Turn::Keeps)
            {
                // First, so that nobody polls it from here on.
                let (rest, at_rest) = running.work.give_up();
                let Judged(_, phase, waited) = running.attempt.given_up(now);
                // If somebody does right now, something has happened there, and nobody can
                // say yet that it was silence.
                let evidence = if at_rest {
                    running.standing(phase, waited.duration()).evidence(&error)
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
        self.policy
            .record(running.order, FailedRoute { route, error });
    }
}
