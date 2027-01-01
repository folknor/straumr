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
    Connected, ProxyConnector, Tunnel,
    attempt::{AttemptProgress, Ended, Judged, RouteAttempt, RoutePlan, Share},
    choice::{Choice, RouteCandidate},
    job::{self, Rest},
    report::SelectionFailure,
    service::{Reached, Service},
    verdict::{Asked, Evidence, Reach, Standing, told},
    way::Way,
};
use crate::down::{DownList, Mark, Reader};
use crate::error::{ConnectError, FailedRoute, RouteError as Error};
use crate::model::ProxyRoute;
use crate::network::Means;
use crate::proxy::{Proxy, Route};
use crate::target::Target;
use crate::telemetry::Event;
use std::{
    future::poll_fn,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use straumr_base::time::{Alarm, Deadline};
use straumr_diagnostics::report;

mod policy;
use policy::{Allocation, Policy};
/// Only remembered refusals are known before dialing. Stop at the first
/// candidate whose outcome would depend on a peer.
pub(super) fn check(
    order: Vec<RouteCandidate<'_>>,
    blocked: impl Fn(&Choice, &Proxy) -> Option<Error>,
) -> Result<(), ConnectError> {
    let mut policy = Policy::new(order);
    while let Some((start, candidate)) = policy.next() {
        let route = candidate.route;
        let Route::Proxy(proxy) = route else {
            return Ok(());
        };
        let Some(error) = blocked(&candidate.choice, proxy) else {
            return Ok(());
        };
        policy.decide(candidate.index(), start, &error);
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
struct Over<'a, F: Service> {
    running: Running<'a, F>,
    error: Error,
    evidence: Evidence,
    standing: Standing,
    /// Dropped only once all that is known is told.
    _rest: Rest<Ended<Reached<F>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Start(usize);

struct Running<'a, F: Service> {
    /// Which one it was to begin.
    order: Start,
    /// Of its route.
    candidate: RouteCandidate<'a>,
    place: ProxyRoute,
    begun: straumr_base::time::Reading,
    attempt: Arc<RouteAttempt>,
    /// `None` for a direct connection.
    proxy: Option<Arc<AttemptProgress>>,
    /// Others can poll it too. What comes of it is judged here alone.
    work: job::Running<Ended<Reached<F>>>,
    turn: Turn,
}

impl<F: Service> Running<'_, F> {
    /// Its end, or `None` once it has had its turn and the next one may begin.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Option<Ended<Reached<F>>>> {
        // Before the alarm, so that what has ended in time is not taken to be silent.
        if let Poll::Ready(done) = self.work.poll(cx) {
            return Poll::Ready(Some(self.attempt.accept(done)));
        }
        if let Turn::Within { alarm, beyond } = &mut self.turn
            && alarm.poll(cx).is_ready()
        {
            let Judged(error, standing) = self.attempt.turn_over(*beyond);
            // Nothing counts that it was silent for: this is not its end.
            if standing.leaves_next(&error) {
                self.turn = Turn::Over(error);
                return Poll::Ready(None);
            }
            self.turn = Turn::Keeps;
        }
        Poll::Pending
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
                let wait = seen.attempt.take_wait();
                wait.and_then(|wait| wait.silent(seen.reader, waited))
            }
            Evidence::Nothing | Evidence::Unanswered(_) => None,
        };
        if let Some(mark) = mark {
            let cause = error.assess().cause;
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

pub(super) struct Search<'a, F: Service> {
    connector: &'a ProxyConnector,
    target: &'a Target,
    means: &'a Means,
    plan: &'a RoutePlan,
    /// Of the network that this began on, also if there is another one before the end.
    down: DownList,
    reader: Reader,
    policy: Policy<'a>,
    running: Vec<Running<'a, F>>,
    unanswered: Vec<(&'a Proxy, ProxyRoute, Duration)>,
}

impl<'a, F: Service> Search<'a, F> {
    pub fn new(
        connector: &'a ProxyConnector,
        target: &'a Target,
        means: &'a Means,
        plan: &'a RoutePlan,
        (down, reader): (DownList, Reader),
        order: Vec<RouteCandidate<'a>>,
    ) -> Self {
        Self {
            connector,
            target,
            means,
            plan,
            down,
            reader,
            policy: Policy::new(order),
            running: Vec::new(),
            unanswered: Vec::new(),
        }
    }

    pub async fn run(mut self) -> Connected<F::Opened> {
        loop {
            let may_begin = self.running.iter().all(|r| matches!(r.turn, Turn::Over(_)));
            if may_begin && self.policy.pending() && !self.begin() && self.running.is_empty() {
                if self.policy.decided.is_some() {
                    break;
                }
                // Without time a route is not tried, so it has not failed either.
                return Err(
                    SelectionFailure::BeforeNext(self.plan.limit, self.policy.failures())
                        .report(Some(self.means.context.connection())),
                );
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
                Some(Ended::Reached(reached)) => return Ok(self.opened(i, reached)),
                Some(Ended::Failed(judged)) => self.failed(i, judged),
                Some(Ended::NotStarted) => self.policy.unstarted(self.running.remove(i).candidate),
                None => {}
            }
        }
        Err(self.policy.final_failure().unwrap_or_else(|| {
            SelectionFailure::EmptyPlan.report(Some(self.means.context.connection()))
        }))
    }

    fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::now(self.plan.end.clock().as_ref())
    }

    /// The next route, unless it is too late for it. Those that run end by themselves then.
    fn begin(&mut self) -> bool {
        let begun = self.now();
        let Some(Allocation {
            plan,
            candidate,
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
        let place = candidate.place(self.means.context.connection());
        let first = match candidate.route {
            Route::Direct => crate::error::RouteStep::Dial(
                crate::error::DialTarget::Origin,
                crate::error::DialStep::Lookup,
            ),
            Route::Proxy(_) => crate::error::RouteStep::Login,
        };
        let attempt = Arc::new(RouteAttempt::new(plan, first));
        let current = Arc::clone(&attempt);
        // All that the work needs is its own: others can have it while nobody polls this.
        let (connector, means) = (self.connector.clone(), self.means.clone());
        let target = self.target.clone();
        let (proxy, work) = match candidate.route {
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
                    self.down.clone(),
                    proxy.clone(),
                    place,
                    target,
                    self.reader,
                ));
                let progress = Arc::clone(&seen);
                let choice = candidate.choice.clone();
                let work = job::Running::new(|own| async move {
                    let work = connector.via_proxy(&means, choice, &progress, own);
                    current.run(work).await
                });
                (Some(seen), work)
            }
        };
        self.running.push(Running {
            order,
            candidate,
            place,
            begun,
            attempt,
            proxy,
            work,
            turn,
        });
        true
    }

    /// The origin can be reached that way.
    fn opened(&mut self, i: usize, reached: Reached<F>) -> F::Opened {
        let now = self.now();
        let winner = self.running.remove(i);
        self.policy.won(winner.order);
        let candidate = winner.candidate;
        let place = winner.place;
        let over = self.take_over(now, |_| true);
        self.give_up(over);
        // Those that still had their turn have not failed.
        for running in std::mem::take(&mut self.running) {
            self.forgive(&running, running.attempt.reached());
        }
        let route = candidate.route;
        // So it is worth to go this way first.
        if let (Reached::Target(_), Route::Proxy(proxy)) = (&reached, route) {
            let took = now
                .saturating_duration_since(winner.begun)
                .expect("one search clock");
            let slower = self.unanswered.iter();
            let slower = slower.filter(|(.., waited)| *waited > took);
            let slower = slower.map(|(proxy, place, _)| (*proxy, *place));
            for silent in self.down.opened(self.target, proxy, slower, self.reader) {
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
            Reached::Target(inner) => F::target(Tunnel {
                inner: inner.into_inner(),
                way,
            }),
            Reached::Forward(inner, login) => login.forward(inner, way),
        }
    }

    fn failed(&mut self, i: usize, Judged(error, standing): Judged) {
        let now = self.now();
        let running = self.running.remove(i);
        let (order, index) = (running.order, running.candidate.index());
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
        let error = told(
            error,
            standing
                .refusal
                .map(|reply| crate::error::HandshakeError::Socks(reply).into()),
        );
        if last {
            self.policy.decide(index, order, &error);
        }
        self.tell(&running, error, standing, unanswered);
        if !last {
            return;
        }
        self.give_up(over);
        for running in std::mem::take(&mut self.running) {
            if running.candidate.index() < index {
                self.running.push(running);
            } else {
                self.forgive(&running, running.attempt.reached());
            }
        }
    }

    /// Whoever still runs under a verdict comes before it, as one does that has yet to begin,
    /// and has as much time.
    fn end_early(&mut self, now: straumr_base::time::Reading) {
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
        now: straumr_base::time::Reading,
        which: impl Fn(&Running<'_, F>) -> bool,
    ) -> Vec<Over<'a, F>> {
        let mut over = Vec::new();
        for mut running in std::mem::take(&mut self.running) {
            if which(&running)
                && let Turn::Over(_) = &running.turn
                && let Turn::Over(error) = std::mem::replace(&mut running.turn, Turn::Keeps)
            {
                // First, so that nobody polls it from here on.
                let (rest, at_rest) = running.work.give_up();
                let Judged(_, standing) = running.attempt.given_up(now);
                // If somebody does right now, something has happened there, and nobody can
                // say yet that it was silence.
                let evidence = if at_rest {
                    standing.evidence(&error)
                } else {
                    Evidence::Nothing
                };
                let error = told(
                    error,
                    standing
                        .refusal
                        .map(|reply| crate::error::HandshakeError::Socks(reply).into()),
                );
                over.push(Over {
                    running,
                    error,
                    evidence,
                    standing,
                    _rest: rest,
                });
            } else {
                self.running.push(running);
            }
        }
        over
    }
    /// They have failed.
    fn give_up(&mut self, over: Vec<Over<'a, F>>) {
        for over in over {
            let unanswered = over.running.hold_against(over.evidence, &over.error);
            self.tell(&over.running, over.error, over.standing, unanswered);
        }
    }
    /// If the proxy has answered here, what it did not answer before counts no more.
    fn forgive(&mut self, running: &Running<'_, F>, reach: Reach) {
        if let Some(seen) = &running.proxy
            && reach == Reach::Answered
        {
            let address = seen.proxy.address();
            self.unanswered
                .retain(|(proxy, ..)| address != proxy.address());
        }
    }

    fn tell(
        &mut self,
        running: &Running<'a, F>,
        error: Error,
        standing: Standing,
        unanswered: Option<Duration>,
    ) {
        let place = running.place;
        {
            let cause = error.assess().cause;
            report!(Event::ProxyRouteFailed {
                route: place,
                cause
            });
        }
        if let Some(seen) = &running.proxy
            && standing.asked == Some(Asked::Tunnel)
        {
            seen.down.failed_for(self.target, &seen.proxy);
            if let (Some(waited), Route::Proxy(proxy)) = (unanswered, running.candidate.route) {
                self.unanswered.push((proxy, place, waited));
            }
        }
        self.forgive(running, standing.reach);
        let route = running.candidate.route.into();
        self.policy
            .record(running.order, FailedRoute { route, error });
    }
}
