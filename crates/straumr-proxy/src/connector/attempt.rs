//! The time of one attempt, what it waits on, and what is known of its proxy.
use super::verdict::{Phase, Reach, Standing};
use crate::locks::WaitingLock;
use crate::model::ProxyRoute;
use crate::telemetry::Event;
use crate::{
    DialStep, DialTarget, Found, Network, NetworkStream, Proxy, RouteError as Error, RouteStep,
    Target, TimeLimit,
    connector::network::{Addresses, Dial, Lookup, LookupPurpose, Means, News, Term},
    down::{DownList, Reader, Wait},
    error::RouteResult as Result,
    forward::Mode,
    socket::DialError,
};
use std::{io, sync::Arc, task::Poll, time::Duration};
use straumr_base::time::Cutoff;
use straumr_base::time::{Reading, Remaining};
use straumr_diagnostics::report;
use straumr_http::socket::{Coverage, known_host};

pub(crate) struct Plan {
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
    pub end: straumr_base::time::Deadline,
    pub beyond: Duration,
}
impl Share {
    pub fn at(limit: straumr_base::time::Deadline, now: Reading, count: usize) -> Self {
        Self::between(
            limit,
            limit.share(now, divisor(count)).expect("one attempt clock"),
            now,
        )
    }

    pub fn between(
        limit: straumr_base::time::Deadline,
        end: straumr_base::time::Deadline,
        now: Reading,
    ) -> Self {
        Self {
            end,
            beyond: limit
                .left(now)
                .expect("one attempt clock")
                .spent_since(end.left(now).expect("one attempt clock")),
        }
    }
}

impl Plan {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Asked {
    Tunnel,
    Forward,
}

struct Progress {
    waiting: Waiting,
    ever: Reach,
    here: Reach,
    refusal: Option<crate::SocksReply>,
    asked: Option<Asked>,
    wait: Option<Wait>,
}
impl Progress {
    fn advance(&mut self, next: Reach) {
        self.here = self.here.max(next);
        self.ever = self.ever.max(next);
    }
    fn snapshot(&self, error: Error, phase: Phase, waited: Duration) -> Judged {
        Judged(
            interrupted(error, phase),
            Standing {
                reach: self.ever,
                asked: self.asked,
                refusal: self.refusal,
                phase,
                waited,
            },
        )
    }
}

/// The time of one route, and what the attempt is waiting on. An
/// executor that was held up polls the attempt once more after the time is
/// up. That poll may see how the operation in flight ended, but it must not
/// start another one, and whatever begins that late is no evidence about the
/// peer: only a wait on the network that began in time is.
///
/// It also knows the step it is in, for whoever is told of a timeout. That
/// decides nothing.
pub(super) struct Attempt {
    plan: Plan,
    progress: WaitingLock<Progress>,
}

/// A late start is terminal. Keep the previous step for its timeout.
#[derive(Clone, Copy)]
struct Waiting {
    phase: Option<Phase>,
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

#[derive(Clone)]
pub(crate) struct WaitSink(Arc<Attempt>);
impl WaitSink {
    // Called under the term lock. Only update the waiting state with the
    // supplied sample. Even reading the clock could end this term.
    pub(crate) fn record(&self, news: News) {
        use straumr_http::socket::DialWait;
        match news.wait {
            DialWait::Local => self.0.here(news.left),
            DialWait::Resolver => self.0.begun(Phase::Resolver, news.left),
            DialWait::Peer(coverage) => self.0.peer(coverage, news.left),
        }
    }
}

/// Freeze the wait along with the timeout, before the next route can report.
fn interrupted(mut error: Error, phase: Phase) -> Error {
    use straumr_http::socket::DialWait;
    if let Error::Timeout {
        step: RouteStep::Dial(_, step),
        waiting,
        ..
    } = &mut error
    {
        *waiting = Some(match (phase, step) {
            (Phase::Local, _) => DialWait::Local,
            (Phase::Resolver, _) | (_, DialStep::Lookup) => DialWait::Resolver,
            (Phase::Network, DialStep::Connect) => DialWait::Peer(Coverage::All),
            (Phase::PartialDial, DialStep::Connect) => DialWait::Peer(Coverage::Partial),
        });
    }
    error
}
impl Attempt {
    pub fn new(plan: Plan, first: RouteStep) -> Self {
        Self {
            plan,
            progress: WaitingLock::new(Progress {
                ever: Reach::NotStarted,
                here: Reach::NotStarted,
                refusal: None,
                asked: None,
                wait: None,
                waiting: Waiting {
                    phase: Some(Phase::Local),
                    step: first,
                    given: Remaining::For(Duration::ZERO),
                    early: None,
                },
            }),
        }
    }
    pub fn step(&self) -> RouteStep {
        self.progress.lock().waiting.step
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
        let left = self.plan.end.left();
        !self.progress.lock().waiting.may_begin(left)
    }
    /// Asked before each operation of the attempt. If it is too late for this one,
    /// the one before is what took the time.
    pub fn start(&self, step: RouteStep) -> Result<()> {
        self.admit(Phase::Local, step)
    }
    /// Asked before the first byte of each message to the proxy.
    pub fn start_message(&self) -> Result<()> {
        self.admit(Phase::Network, RouteStep::Handshake)
    }
    fn admit(&self, phase: Phase, step: RouteStep) -> Result<()> {
        let left = self.plan.end.left();
        let wait = &mut self.progress.lock().waiting;
        if !wait.may_begin(left) || wait.phase.is_none() {
            wait.phase = None;
            return Err(self.plan.timeout(wait.step));
        }
        *wait = Waiting {
            phase: Some(phase),
            step,
            given: if phase == Phase::Network {
                left
            } else {
                Remaining::For(Duration::ZERO)
            },
            early: wait.early,
        };
        Ok(())
    }
    /// A failed lookup or dial. One that ran out of time did so at the end of this
    /// attempt. It cannot have if there is time left: then a [`Network`] has given up for
    /// a reason that it does not tell.
    fn undialled(&self, target: DialTarget, step: DialStep) -> impl Fn(DialError) -> Error {
        move |source| {
            if matches!(source, DialError::Expired(_)) && self.expired() {
                return self.timeout();
            }
            Error::Dial {
                target,
                step,
                source: crate::DialFailure::new(source),
            }
        }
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
    fn here(&self, left: Remaining) {
        let wait = &mut self.progress.lock().waiting;
        if wait.still_counts(left) && wait.phase.is_some() {
            wait.phase = Some(Phase::Local);
            wait.given = Remaining::For(Duration::ZERO);
        }
    }
    pub fn network(&self) {
        // The clock can call application code. Check again after it returns.
        if self.progress.lock().waiting.phase == Some(Phase::Local) {
            self.begun(Phase::Network, self.plan.end.left());
        }
    }
    fn begun(&self, phase: Phase, left: Remaining) {
        let wait = &mut self.progress.lock().waiting;
        if wait.phase == Some(Phase::Local) {
            wait.phase = wait.may_begin(left).then_some(phase);
            wait.given = left;
        }
    }
    /// The dial already checked its deadline. Only weigh the supplied time,
    /// once for the first address and again when all have been tried.
    fn peer(&self, coverage: Coverage, left: Remaining) {
        let next = if coverage == Coverage::All {
            Phase::Network
        } else {
            Phase::PartialDial
        };
        let wait = &mut self.progress.lock().waiting;
        if wait.still_counts(left) && wait.phase.is_some() && wait.phase != Some(next) {
            wait.phase = Some(next);
            wait.given = left;
        }
    }
    /// Has a lookup or a dial say what it waits on while it runs.
    fn term(self: &Arc<Self>) -> Term {
        Term::new(WaitSink(Arc::clone(self)))
    }
    /// The addresses of a host. None, unless one is needed, if the network connects by name.
    async fn lookup(
        self: &Arc<Self>,
        network: &dyn Network,
        target: DialTarget,
        (host, port): (&str, u16),
        purpose: LookupPurpose,
        means: &Means,
    ) -> Result<Option<Addresses>> {
        let step = DialStep::Lookup;
        self.start(RouteStep::Dial(target, step))?;
        let found = if let Some(list) = known_host(host, port) {
            return Addresses::new(list, None)
                .map(Some)
                .map_err(self.undialled(target, step));
        } else {
            let term = self.term();
            let end = self.plan.end.clone();
            let context = means.context.clone();
            let peer = (host, port);
            let ask = Lookup::new(target, peer, purpose, context, end, term.report());
            network.lookup(ask).await.map_err(DialError::from)
        };
        let list = match found {
            Ok(Found::Addresses(list)) => {
                Addresses::new(list.into_iter().map(|ip| (ip, port).into()).collect(), None)
                    .map(Some)
            }
            Ok(Found::Endpoints(list)) => {
                if purpose == LookupPurpose::SocksDestination {
                    Addresses::new(list.into_vec(), Some(port)).map(Some)
                } else {
                    Ok(Some(Addresses(list)))
                }
            }
            Ok(Found::ByName) => Ok(None),
            Err(error) => Err(error),
        };
        list.map_err(self.undialled(target, step))
    }
    pub async fn socks_destination(
        self: &Arc<Self>,
        network: &dyn Network,
        peer: (&str, u16),
        means: &Means,
    ) -> Result<Addresses> {
        self.lookup(
            network,
            DialTarget::Origin,
            peer,
            LookupPurpose::SocksDestination,
            means,
        )
        .await?
        .ok_or_else(|| {
            self.undialled(DialTarget::Origin, DialStep::Lookup)(DialError::Local(
                io::ErrorKind::InvalidData.into(),
            ))
        })
    }
    /// Look the host up and connect to it.
    pub async fn dial(
        self: &Arc<Self>,
        network: &dyn Network,
        target: DialTarget,
        peer: (&str, u16),
        means: &Means,
    ) -> Result<NetworkStream> {
        let list = self
            .lookup(network, target, peer, LookupPurpose::Dial, means)
            .await?;
        let step = DialStep::Connect;
        self.start(RouteStep::Dial(target, step))?;
        let term = self.term();
        let end = self.plan.end.clone();
        let ask = Dial::new(target, peer, list, means.clone(), end, term.report());
        let stream = network.connect(ask).await;
        drop(term);
        let stream = stream.map_err(self.undialled(target, step))?;
        if means.stream_kind == crate::StreamKind::BlockingSocket && !stream.is_socket() {
            // Now, and not once a proxy has heard the login.
            return Err(Error::BlockingStream);
        }
        Ok(stream)
    }
    /// An error with what it interrupted, and how long that would have been waited
    /// for: whose limit ended it is no evidence. The result of an operation that
    /// began too late is not used, whatever it was.
    fn judge(&self, error: Option<Error>) -> Judged {
        // A Term can still report until cancellation drops it. Freeze all
        // evidence together, before dropping any application error.
        let progress = self.progress.lock();
        let wait = progress.waiting;
        let timeout = || self.plan.timeout(wait.step);
        let phase = wait.phase.unwrap_or(Phase::Local);
        let waited = match (wait.phase, wait.given) {
            (Some(_), Remaining::For(span)) => span,
            _ => Duration::ZERO,
        };
        let result = progress.snapshot(
            if wait.phase.is_some() {
                error.unwrap_or_else(timeout)
            } else {
                timeout()
            },
            phase,
            waited,
        );
        drop(progress);
        result
    }
    /// It is given up at `end`, when `beyond` of its time is left, and not polled after that,
    /// since the network was told of more time. A poll that began before can pass it. What
    /// comes after that changes nothing about what was waited for then.
    ///
    /// The work has to be polled again to see to it.
    pub fn end_early(&self, cut: Share) {
        self.progress.lock().waiting.early = Some(cut);
    }
    /// The turn of this route is over and its time is not: `beyond` of it was to be left
    /// then. A wait counts only if it began before that, however late this is asked.
    pub fn turn_over(&self, beyond: Duration) -> Judged {
        let progress = self.progress.lock();
        let wait = progress.waiting;
        let phase = wait.phase.filter(|_| wait.given > Remaining::For(beyond));
        {
            let phase = phase.unwrap_or(Phase::Local);
            progress.snapshot(self.part_over(wait.step), phase, Duration::ZERO)
        }
    }
    /// The same if nobody waits for it any more at `now`.
    pub fn given_up(&self, now: Reading) -> Judged {
        let progress = self.progress.lock();
        let wait = progress.waiting;
        let left = self.plan.end.end().left(now).expect("one attempt clock");
        let phase = wait.phase.unwrap_or(Phase::Local);
        let waited = if phase == Phase::Local {
            Duration::ZERO
        } else {
            wait.given.spent_since(left)
        };
        progress.snapshot(self.part_over(wait.step), phase, waited)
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
            let early = self
                .progress
                .lock()
                .waiting
                .early
                .map_or(straumr_base::time::Deadline::Never, |cut| cut.end);
            if let straumr_base::time::Deadline::At(early) = early {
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
        let early = self
            .progress
            .lock()
            .waiting
            .early
            .map_or(straumr_base::time::Deadline::Never, |cut| cut.end);
        if let straumr_base::time::Deadline::At(early) = early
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
                let progress = self.progress.lock();
                Ended::Failed(progress.snapshot(
                    self.plan.timeout(progress.waiting.step),
                    Phase::Local,
                    Duration::ZERO,
                ))
            }
            done => done,
        }
    }
}

pub(super) struct AttemptProgress {
    pub attempt: Arc<Attempt>,
    pub down: DownList,
    pub proxy: Proxy,
    /// The proxy for an event.
    pub place: ProxyRoute,
    pub target: Target,
    pub reader: Reader,
}

impl Attempt {
    pub fn advance(&self, next: Reach) {
        self.progress.lock().advance(next);
    }
    pub fn reached(&self) -> Reach {
        self.progress.lock().ever
    }
    pub fn refused(&self, reply: crate::SocksReply) {
        self.progress.lock().refusal = Some(reply);
    }
    pub fn asked(&self, asked: Asked) {
        self.progress.lock().asked = Some(asked);
    }
    pub fn take_wait(&self) -> Option<Wait> {
        self.progress.lock().wait.take()
    }
    pub fn dialling(&self, wait: Wait) {
        let last = {
            let mut progress = self.progress.lock();
            progress.here = Reach::Dialing;
            progress.advance(Reach::Dialing);
            progress.wait.replace(wait)
        };
        // Ending the previous wait takes the down-list lock.
        drop(last);
    }
}

impl AttemptProgress {
    pub fn new(
        attempt: Arc<Attempt>,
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
            let mut progress = self.attempt.progress.lock();
            if progress.here == Reach::Answered {
                return;
            }
            progress.advance(Reach::Answered);
            progress.asked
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

#[cfg(test)]
mod tests {
    #[test]
    fn shares_keep_the_remainder_and_never_extend_an_expired_budget() {
        use straumr_base::time::Deadline;
        let now = Reading::system();
        let end = Deadline::At(now + Duration::from_nanos(11));
        for (n, part) in [(2, 5), (3, 3), (usize::MAX, 0)] {
            let split = Share::at(end, now, n);
            assert_eq!(
                split.end.left(now).expect("one attempt clock"),
                Remaining::For(Duration::from_nanos(part))
            );
            assert_eq!(split.beyond, Duration::from_nanos(11 - part));
        }
        for end in [Deadline::At(now), Deadline::Never] {
            let split = Share::at(end, now, 2);
            assert_eq!(split.end, end);
            assert_eq!(split.beyond, Duration::ZERO);
        }
    }
    #[test]
    fn a_tls_reply_cannot_become_plain_readiness() {
        let mark = attempt_until(Cutoff::after(
            Arc::new(straumr_host::SystemClock),
            Duration::ZERO,
        ));
        for next in [Reach::TlsAnswered, Reach::ProxyReady, Reach::Dialing] {
            mark.advance(next);
        }
        assert_eq!(mark.reached(), Reach::TlsAnswered);
    }
    use super::{
        super::verdict::{Evidence, cases::*},
        *,
    };
    use futures_lite::future;
    use straumr_base::time::Clock;

    fn attempt_until(end: Cutoff) -> Attempt {
        Attempt::new(
            Plan {
                end,
                limit: TimeLimit::Connector,
                mode: Mode::Tunnel,
            },
            RouteStep::Login,
        )
    }

    #[test]
    fn a_route_without_time_never_polls_the_work() {
        let clock = straumr_test_support::HandClock::new();
        let attempt = attempt_until(Cutoff::after(clock.handle(), Duration::ZERO));
        let ended = future::block_on(attempt.run::<()>(async { panic!("work started") }));
        assert!(matches!(ended, Ended::NotStarted));
    }

    /// An address that nobody tried is no evidence, and what was found out
    /// about others before the time ran out is not all there is to know. The step
    /// it was in is kept.
    #[test]
    fn a_dial_without_time_is_a_timeout() {
        let minute = Duration::from_secs(60);
        for target in [DialTarget::Proxy, DialTarget::Origin] {
            let clock = straumr_test_support::HandClock::new();
            let attempt = attempt_until(Cutoff::after(clock.handle(), minute));
            let expected = RouteStep::Dial(target, DialStep::Connect);
            attempt.start(expected).unwrap();
            let expired = || {
                attempt.undialled(target, DialStep::Connect)(DialError::Expired(
                    straumr_http::socket::DialWait::Local,
                ))
            };
            // Whoever says so while there is time left has some other trouble.
            assert!(matches!(
                expired(),
                Error::Dial {
                    source,..} if matches!(source.error(),DialError::Local(_))
            ));
            clock.advance(minute);
            assert!(matches!(expired(), Error::Timeout { step, .. } if step == expected));
        }
    }

    /// What is named is the last step that began in time, not one that could not.
    #[test]
    fn the_step_that_took_the_time_is_named() {
        let clock: Arc<dyn Clock> = Arc::new(straumr_host::SystemClock);
        let step = |error| match error {
            Error::Timeout { step, .. } => step,
            error => panic!("{error:?}"),
        };
        let mut attempt = attempt_until(Cutoff::after(
            Arc::clone(&clock),
            straumr_base::time::Timeout::Off,
        ));
        attempt.start(RouteStep::ProxyTls).unwrap();
        attempt.plan.end = Cutoff::after(clock, Duration::ZERO);
        let lookup = RouteStep::Dial(DialTarget::Proxy, DialStep::Lookup);
        for late in [
            attempt.start(lookup),
            attempt.start_message(),
            attempt.go_on(),
        ] {
            assert_eq!(step(late.unwrap_err()), RouteStep::ProxyTls);
        }
        let Judged(error, Standing { phase, .. }) =
            attempt.judge(Some(Error::Handshake(crate::HandshakeError::Closed)));
        assert_eq!((step(error), phase), (RouteStep::ProxyTls, Phase::Local));
    }

    /// Only a wait on the network that began in time is evidence, and it stays
    /// that when it is polled late. What begins late counts for nothing, not
    /// even with a failure of its own.
    #[test]
    fn what_begins_too_late_is_no_evidence() {
        let refused = || {
            proxy_dial(DialError::Unreachable(
                io::ErrorKind::ConnectionRefused.into(),
            ))
        };
        // Whether each step comes before or after the end, and the verdict on
        // a refusal and on a timeout.
        let begin = |a: &Attempt| a.network();
        // The dial judged the time itself.
        let peer = |a: &Attempt| a.peer(Coverage::All, a.plan.end.left());
        let answered = |a: &Attempt| a.local();
        let next = |a: &Attempt| drop(a.start(RouteStep::Login));
        let message = |a: &Attempt| drop(a.start_message());
        let more = |a: &Attempt| drop(a.go_on());
        type Do<'a> = &'a dyn Fn(&Attempt);
        for (early, late, refusal, network) in [
            (&[&begin as Do<'_>][..], &[][..], true, true),
            (&[&begin], &[&begin], true, true),
            (&[&begin], &[&answered], true, false),
            (&[&begin], &[&answered, &begin], false, false),
            (&[&begin, &next], &[&begin], false, false),
            (&[&begin], &[&next], false, false),
            (&[], &[&begin], false, false),
            (&[], &[&begin, &answered], false, false),
            (&[], &[], true, false),
            (&[&begin, &next, &begin], &[], true, true),
            // A message begun in time and never taken, and one begun late.
            (&[&message], &[&more], true, true),
            (&[&begin], &[&message], false, false),
            (&[], &[&peer], true, true),
            (&[&begin], &[&next, &peer], false, false),
        ] as [(&[Do<'_>], &[Do<'_>], bool, bool); 14]
        {
            let clock = straumr_test_support::HandClock::new();
            let second = Duration::from_secs(1);
            let attempt = attempt_until(Cutoff::after(clock.handle(), second));
            early.iter().for_each(|step| step(&attempt));
            clock.advance(second);
            late.iter().for_each(|step| step(&attempt));
            let Judged(error, Standing { phase, .. }) = attempt.judge(Some(refused()));
            assert_eq!(matches!(error, Error::Dial { .. }), refusal);
            assert_eq!(phase == Phase::Network, network);
            assert!(attempt.start(RouteStep::Login).is_err() && attempt.go_on().is_err());
        }
    }

    #[test]
    fn a_timer_verdict_keeps_the_evidence_of_its_own_wait() {
        let clock = straumr_test_support::HandClock::new();
        let attempt = attempt_until(Cutoff::after(clock.handle(), WAITED));
        attempt.start_message().unwrap();
        let Judged(error, Standing { phase, waited, .. }) = attempt.judge(None);

        attempt.local();
        assert_eq!(attempt.judge(None).1.waited, Duration::ZERO);
        clock.advance(Duration::from_millis(1));
        attempt.start_message().unwrap();
        assert_eq!(
            attempt.judge(None).1.waited,
            WAITED - Duration::from_millis(1)
        );
        assert_eq!((phase, waited), (Phase::Network, WAITED));
        assert!(matches!(
            error,
            Error::Timeout {
                step: RouteStep::Handshake,
                ..
            }
        ));
        attempt.start(RouteStep::Login).unwrap();
        attempt.begun(Phase::Network, Remaining::For(Duration::ZERO));
        attempt.peer(Coverage::All, Remaining::Unlimited);
        assert!(attempt.start_message().is_err());
        assert_eq!(attempt.step(), RouteStep::Login);
        assert_eq!(attempt.judge(None).1.phase, Phase::Local);
    }

    /// Whatever the work gets done meanwhile, its time is not renewed.
    #[test]
    fn progress_does_not_put_off_the_end() {
        let clock = straumr_test_support::HandClock::new();
        let second = Duration::from_secs(1);
        let attempt = attempt_until(Cutoff::after(clock.handle(), second * 10));
        let mut pieces = 0;
        let work = std::future::poll_fn(|cx| -> Poll<Result<()>> {
            attempt.network();
            pieces += 1;
            clock.advance(second);
            cx.waker().wake_by_ref();
            Poll::Pending
        });
        let Ended::Failed(Judged(error, Standing { phase, .. })) =
            future::block_on(attempt.run(work))
        else {
            panic!()
        };
        assert!(matches!(error, Error::Timeout { .. }) && phase == Phase::Network);
        assert_eq!(pieces, 10);
    }

    /// Time that ran out before every address was tried lets the next route be
    /// tried and says nothing about the proxy. A local failure outweighs it.
    #[test]
    fn a_partial_dial_is_no_evidence_against_the_proxy() {
        let clock = Arc::new(straumr_host::SystemClock);
        let attempt = Arc::new(attempt_until(Cutoff::after(clock, Duration::from_secs(60))));
        let waits = |wait: Option<Coverage>| match wait {
            Some(coverage) => attempt.peer(coverage, Remaining::Unlimited),
            None => attempt.local(),
        };
        let phase = || attempt.judge(None).1.phase;
        for (heard, expected, retry, down) in [
            (&[][..], Phase::Local, false, false),
            (&[Some(Coverage::Partial)], Phase::PartialDial, true, false),
            (&[Some(Coverage::All)], Phase::Network, true, true),
            (
                &[Some(Coverage::Partial), Some(Coverage::All)],
                Phase::Network,
                true,
                true,
            ),
            (&[Some(Coverage::Partial), None], Phase::Local, false, false),
        ] {
            attempt.start(RouteStep::Login).unwrap();
            heard.iter().copied().for_each(waits);
            assert_eq!(phase(), expected, "{heard:?}");
            let standing = at(Reach::Dialing, phase());
            let silent = standing.evidence(&timed_out()) == Evidence::Silent(WAITED);
            assert_eq!(silent, down);
            // An error that names its own cause needs no phase.
            assert_eq!(
                standing.evidence(&Error::Handshake(crate::HandshakeError::Closed)),
                Evidence::Failed
            );
            assert_eq!(standing.leaves_next(&timed_out()), retry);
        }
    }

    /// Whoever's limit it was. What went on something else, or on another address, is no
    /// silence of the proxy's.
    #[test]
    fn only_the_time_that_the_peer_was_given_counts() {
        let time = Duration::from_secs(2);
        let moment = Duration::from_millis(1);
        type Step = Option<Coverage>;
        // Each step comes a moment after the one before: an address is tried, or a wait
        // for something of the peer's begins.
        for (steps, given) in [
            (&[][..], Duration::ZERO),
            (&[None], time - moment),
            (&[Some(Coverage::All)], time - moment),
            (
                &[Some(Coverage::Partial), Some(Coverage::All)],
                time - moment * 2,
            ),
            // It is the same wait as before.
            (&[Some(Coverage::All), None], time - moment),
        ] as [(&[Step], _); 5]
        {
            for limit in [TimeLimit::Caller, TimeLimit::Connector] {
                let clock = straumr_test_support::HandClock::new();
                let mut attempt = attempt_until(Cutoff::after(clock.handle(), time));
                attempt.plan.limit = limit;
                for step in steps {
                    clock.advance(moment);
                    match step {
                        Some(coverage) => attempt.peer(*coverage, attempt.plan.end.left()),
                        None => attempt.network(),
                    }
                }
                assert_eq!(attempt.judge(None).1.waited, given, "{steps:?}");
            }
        }
    }

    #[test]
    fn reconnect_cannot_erase_an_answer() {
        let progress = attempt_until(Cutoff::after(
            Arc::new(straumr_host::SystemClock),
            Duration::ZERO,
        ));
        assert_eq!(progress.reached(), Reach::NotStarted);
        for state in [Reach::Dialing, Reach::TlsAnswered, Reach::Answered] {
            progress.advance(state);
            assert_eq!(progress.reached(), state);
        }
        progress.advance(Reach::Dialing);
        progress.advance(Reach::ProxyReady);
        assert_eq!(progress.reached(), Reach::Answered);
    }
}
