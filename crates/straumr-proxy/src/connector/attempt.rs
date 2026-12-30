//! The time of one attempt, what it waits on, and what is known of its proxy.
use super::verdict::{Phase, Reach};
use crate::locks::{ReachedLock, RefusalLock, WaitLock, WaitingLock};
use crate::{
    ConnectStep, DialStep, DialTarget, Error, Found, Network, NetworkStream, Proxy, Result, Target,
    TimeLimit,
    connector::network::{Addresses, Dial, Lookup, LookupPurpose, Means, News, Term},
    down::{DownList, Reader, Wait},
    forward::Mode,
    socket::DialError,
};
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    task::Poll,
    time::Duration,
};
use straumr_diagnostics::{Event, ProxyRoute, report};
use straumr_http::socket::{Coverage, known_host};
use straumr_time::Cutoff;
use straumr_time::{Reading, Remaining};

pub(crate) struct Plan {
    pub end: Cutoff,
    /// Whose limit `end` comes from.
    pub limit: TimeLimit,
    /// `end` is only a part of the time under that limit.
    pub shared_out: bool,
    pub mode: Mode,
}

pub(super) fn divisor(count: usize) -> std::num::NonZeroU32 {
    std::num::NonZeroU32::new(u32::try_from(count).unwrap_or(u32::MAX))
        .unwrap_or(std::num::NonZeroU32::MIN)
}

#[derive(Clone, Copy)]
pub(super) struct Share {
    pub end: straumr_time::Deadline,
    pub beyond: Duration,
}
impl Share {
    pub fn at(limit: straumr_time::Deadline, now: Reading, count: usize) -> Self {
        Self::between(
            limit,
            limit.share(now, divisor(count)).expect("one attempt clock"),
            now,
        )
    }

    pub fn between(
        limit: straumr_time::Deadline,
        end: straumr_time::Deadline,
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
            shared_out: self.shared_out || count > 1,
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
    pub fn timeout(&self, step: ConnectStep) -> Error {
        Error::Timeout {
            step,
            limit: self.limit,
            shared_out: self.shared_out,
            waiting: None,
        }
    }
}

/// An error with what it interrupted, and how long that had been waited for.
pub(super) struct Judged(pub Error, pub Phase, pub WaitTime);
pub(super) enum WaitTime {
    Allowed(Duration),
    Elapsed(Duration),
}
impl WaitTime {
    pub fn duration(&self) -> Duration {
        match self {
            Self::Allowed(t) | Self::Elapsed(t) => *t,
        }
    }
}

#[derive(Default)]
pub(super) struct ProgressMark(ReachedLock<Reach>);

impl ProgressMark {
    pub fn advance(&self, next: Reach) {
        let mut reach = self.0.lock();
        use Reach::*;
        // A reconnect may start a new leg but cannot erase a peer reply.
        // Plain readiness is no evidence against a TLS reply in either order.
        *reach = match (*reach, next) {
            (Answered, _) | (_, Answered) => Answered,
            (TlsAnswered, _) | (_, TlsAnswered) => TlsAnswered,
            (ProxyReady, _) | (_, ProxyReady) => ProxyReady,
            (Dialing, _) | (_, Dialing) => Dialing,
            (NotStarted, NotStarted) => NotStarted,
        };
    }
    pub fn get(&self) -> Reach {
        *self.0.lock()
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
    waiting: WaitingLock<Waiting>,
}

/// A late start is terminal. Keep the previous step for its timeout.
#[derive(Clone, Copy)]
struct Waiting {
    phase: Option<Phase>,
    step: ConnectStep,
    /// How much time there was for the peer when it began to be what is waited for. If
    /// the time runs out on this, the peer was silent for that long.
    given: Remaining,
    /// Published with the wait under a single lock.
    early: Option<Share>,
}
impl Waiting {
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
        match news {
            News::Here { left } => self.0.here(left),
            News::Resolver { left } => self.0.begun(left),
            News::Asked { left } => self.0.peer(true, left),
            News::Peer { all_tried, left } => self.0.peer(all_tried, left),
        }
    }
}

/// Freeze the wait along with the timeout, before the next route can report.
fn interrupted(mut error: Error, phase: Phase) -> Error {
    use straumr_http::socket::DialWait;
    if let Error::Timeout {
        step: ConnectStep::Dial(_, step),
        waiting,
        ..
    } = &mut error
    {
        *waiting = Some(match (phase, step) {
            (Phase::Local, _) => DialWait::Local,
            (_, DialStep::Lookup) => DialWait::Resolver,
            (Phase::Network, DialStep::Connect) => DialWait::Peer(Coverage::All),
            (Phase::PartialDial, DialStep::Connect) => DialWait::Peer(Coverage::Partial),
        });
    }
    error
}
impl Attempt {
    pub fn new(plan: Plan) -> Self {
        Self {
            plan,
            waiting: WaitingLock::new(Waiting {
                phase: Some(Phase::Local),
                step: ConnectStep::Routes,
                given: Remaining::For(Duration::ZERO),
                early: None,
            }),
        }
    }
    pub fn step(&self) -> ConnectStep {
        self.waiting.lock().step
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
        left <= Remaining::For(self.waiting.lock().beyond())
    }
    /// Asked before each operation of the attempt. If it is too late for this one,
    /// the one before is what took the time.
    pub fn start(&self, step: ConnectStep) -> Result<()> {
        self.admit(Phase::Local, step)
    }
    /// Asked before the first byte of each message to the proxy.
    pub fn start_message(&self) -> Result<()> {
        self.admit(Phase::Network, ConnectStep::Handshake)
    }
    fn admit(&self, phase: Phase, step: ConnectStep) -> Result<()> {
        let left = self.plan.end.left();
        let mut wait = self.waiting.lock();
        if left <= Remaining::For(wait.beyond()) || wait.phase.is_none() {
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
            let source = match source {
                DialError::Expired(_) if self.expired() => return self.timeout(),
                e @ DialError::Expired(_) => DialError::Local(e.into()),
                source => source,
            };
            Error::Dial {
                target,
                step,
                source,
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
        let mut wait = self.waiting.lock();
        let late = !wait.beyond().is_zero() && left <= Remaining::For(wait.beyond());
        if !late && wait.phase.is_some() {
            wait.phase = Some(Phase::Local);
            wait.given = Remaining::For(Duration::ZERO);
        }
    }
    pub fn network(&self) {
        // The clock can call application code. Check again after it returns.
        if self.waiting.lock().phase == Some(Phase::Local) {
            self.begun(self.plan.end.left());
        }
    }
    fn begun(&self, left: Remaining) {
        let mut wait = self.waiting.lock();
        if wait.phase == Some(Phase::Local) {
            wait.phase = (left > Remaining::For(wait.beyond())).then_some(Phase::Network);
            wait.given = left;
        }
    }
    /// The dial already checked its deadline. Only weigh the supplied time,
    /// once for the first address and again when all have been tried.
    fn peer(&self, all_tried: bool, left: Remaining) {
        let next = if all_tried {
            Phase::Network
        } else {
            Phase::PartialDial
        };
        let mut wait = self.waiting.lock();
        let late = !wait.beyond().is_zero() && left <= Remaining::For(wait.beyond());
        if !late && wait.phase.is_some() && wait.phase != Some(next) {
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
        self.start(ConnectStep::Dial(target, step))?;
        let found = if let Some(list) = known_host(host, port) {
            Ok(Found::Addresses(list))
        } else {
            let term = self.term();
            let end = self.plan.end.clone();
            let context = means.context.clone();
            let peer = (host, port);
            let ask = Lookup::new(target, peer, purpose, context, end, term.report());
            network.lookup(ask).await.map_err(DialError::from)
        };
        let list = match found {
            Ok(Found::Addresses(list)) => Addresses::new(list, Some(port)).map(Some),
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
        self.start(ConnectStep::Dial(target, step))?;
        let term = self.term();
        let end = self.plan.end.clone();
        let ask = Dial::new(target, peer, list, means.clone(), end, term.report());
        let stream = network.connect(ask).await;
        drop(term);
        let stream = stream.map_err(self.undialled(target, step))?;
        if means.stream_kind == crate::StreamKind::BlockingSocket && !stream.is_socket() {
            // Now, and not once a proxy has heard the login.
            return Err(Error::Unsupported(
                crate::UnsupportedFeature::BlockingStream,
            ));
        }
        Ok(stream)
    }
    /// An error with what it interrupted, and how long that would have been waited
    /// for: whose limit ended it is no evidence. The result of an operation that
    /// began too late is not used, whatever it was.
    fn judge(&self, error: Option<Error>) -> Judged {
        // A Term can still report until cancellation drops it. Freeze all
        // evidence together, before dropping any application error.
        let wait = *self.waiting.lock();
        let timeout = || self.plan.timeout(wait.step);
        let Some(phase) = wait.phase else {
            return Judged(
                interrupted(timeout(), Phase::Local),
                Phase::Local,
                WaitTime::Allowed(Duration::ZERO),
            );
        };
        Judged(
            interrupted(error.unwrap_or_else(timeout), phase),
            phase,
            WaitTime::Allowed(match wait.given {
                Remaining::For(span) => span,
                Remaining::Unlimited => Duration::ZERO,
            }),
        )
    }
    /// It is given up at `end`, when `beyond` of its time is left, and not polled after that,
    /// since the network was told of more time. A poll that began before can pass it. What
    /// comes after that changes nothing about what was waited for then.
    ///
    /// The work has to be polled again to see to it.
    pub fn end_early(&self, cut: Share) {
        self.waiting.lock().early = Some(cut);
    }
    /// The turn of this route is over and its time is not: `beyond` of it was to be left
    /// then. A wait counts only if it began before that, however late this is asked.
    pub fn turn_over(&self, beyond: Duration) -> (Error, Phase) {
        let wait = *self.waiting.lock();
        let phase = wait.phase.filter(|_| wait.given > Remaining::For(beyond));
        {
            let phase = phase.unwrap_or(Phase::Local);
            (interrupted(self.part_over(wait.step), phase), phase)
        }
    }
    /// The same if nobody waits for it any more at `now`.
    pub fn given_up(&self, now: Reading) -> Judged {
        let wait = *self.waiting.lock();
        let left = self.plan.end.end().left(now).expect("one attempt clock");
        let phase = wait.phase.unwrap_or(Phase::Local);
        let waited = if phase == Phase::Local {
            Duration::ZERO
        } else {
            wait.given.spent_since(left)
        };
        Judged(
            interrupted(self.part_over(wait.step), phase),
            phase,
            WaitTime::Elapsed(waited),
        )
    }
    fn part_over(&self, step: ConnectStep) -> Error {
        Error::Timeout {
            step,
            limit: self.plan.limit,
            shared_out: true,
            waiting: None,
        }
    }
    /// Run the attempt until its end. The work is polled before the timer,
    /// so an operation that ended in time is not taken for a silent one.
    ///
    /// Every limit is seen to in here, and not by the caller, who may not be polled while
    /// somebody else polls this.
    pub async fn run<T>(
        &self,
        work: impl Future<Output = Result<T>>,
    ) -> std::result::Result<T, Judged> {
        let mut work = std::pin::pin!(async {
            self.start(self.step())?;
            work.await
        });
        let (mut last, mut end) = (self.plan.end.alarm(), self.plan.end.alarm());
        std::future::poll_fn(|cx| {
            let early = self
                .waiting
                .lock()
                .early
                .map_or(straumr_time::Deadline::Never, |cut| cut.end);
            if let straumr_time::Deadline::At(early) = early {
                last.set(early.into());
                if last.poll(cx).is_ready() {
                    // However late this is.
                    return Poll::Ready(Err(self.given_up(early)));
                }
            }
            if let Poll::Ready(done) = work.as_mut().poll(cx) {
                return Poll::Ready(self.accept(done.map_err(|e| self.judge(Some(e)))));
            }
            std::task::ready!(end.poll(cx));
            Poll::Ready(self.accept(Err(self.judge(None))))
        })
        .await
    }
    /// What came of it, for whoever gets it now. A connection that is there is of no use after
    /// the time: whether it took that long, or its caller did not come for it.
    pub fn accept<T>(
        &self,
        done: std::result::Result<T, Judged>,
    ) -> std::result::Result<T, Judged> {
        let early = self
            .waiting
            .lock()
            .early
            .map_or(straumr_time::Deadline::Never, |cut| cut.end);
        if let straumr_time::Deadline::At(early) = early
            && matches!(done, Ok(_) | Err(Judged(Error::Timeout { .. }, ..)))
            && early <= straumr_time::now(self.plan.end.clock().as_ref())
        {
            return Err(self.given_up(early));
        }
        match done {
            // The work was done, so the timeout is no evidence about the peer.
            Ok(_) if self.expired() => Err(Judged(
                self.timeout(),
                Phase::Local,
                WaitTime::Elapsed(Duration::ZERO),
            )),
            done => done,
        }
    }
}

pub(super) struct AttemptProgress {
    pub attempt: Arc<Attempt>,
    pub reach: Arc<ProgressMark>,
    /// The latest refusal, while other addresses of the origin are tried.
    pub refusal: RefusalLock<Option<crate::SocksReply>>,
    pub down: DownList,
    pub proxy: Proxy,
    /// The proxy for an event.
    pub place: ProxyRoute,
    pub target: Target,
    /// The proxy is asked for a tunnel to `target`, and not to forward.
    pub tunnel: AtomicBool,
    pub reader: Reader,
    /// Since the proxy was dialled.
    pub wait: WaitLock<Option<Wait>>,
    /// Whether it has answered since then. That is news for others on every connection,
    /// where `reach` is about all of the attempt.
    pub heard: AtomicBool,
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
            reach: Arc::default(),
            refusal: RefusalLock::default(),
            down,
            proxy,
            place,
            target,
            tunnel: AtomicBool::new(false),
            reader,
            wait: WaitLock::default(),
            heard: AtomicBool::new(false),
        }
    }
    pub fn asked_for_tunnel(&self) -> bool {
        self.tunnel.load(Relaxed)
    }
    /// Bytes came from the proxy, or its TLS is there.
    pub fn answered(&self) {
        self.reach.advance(Reach::Answered);
        if self.heard.swap(true, Relaxed) {
            return;
        }
        self.no_longer_down();
        if self.asked_for_tunnel() {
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
        use straumr_time::Deadline;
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
        let mark = ProgressMark::default();
        for next in [Reach::TlsAnswered, Reach::ProxyReady, Reach::Dialing] {
            mark.advance(next);
        }
        assert_eq!(mark.get(), Reach::TlsAnswered);
    }
    use super::{
        super::verdict::{Evidence, cases::*},
        *,
    };
    use futures_lite::future;
    use straumr_time::Clock;

    fn attempt_until(end: Cutoff) -> Attempt {
        Attempt::new(Plan {
            end,
            limit: TimeLimit::Connector,
            shared_out: false,
            mode: Mode::Tunnel,
        })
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
            let expected = ConnectStep::Dial(target, DialStep::Connect);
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
                    source: DialError::Local(_),
                    ..
                }
            ));
            clock.advance(minute);
            assert!(matches!(expired(), Error::Timeout { step, .. } if step == expected));
        }
    }

    /// What is named is the last step that began in time, not one that could not.
    #[test]
    fn the_step_that_took_the_time_is_named() {
        let clock: Arc<dyn Clock> = Arc::new(straumr_time::SystemClock);
        let step = |error| match error {
            Error::Timeout { step, .. } => step,
            error => panic!("{error:?}"),
        };
        let mut attempt = attempt_until(Cutoff::after(
            Arc::clone(&clock),
            straumr_time::Timeout::Off,
        ));
        attempt.start(ConnectStep::ProxyTls).unwrap();
        attempt.plan.end = Cutoff::after(clock, Duration::ZERO);
        let lookup = ConnectStep::Dial(DialTarget::Proxy, DialStep::Lookup);
        for late in [
            attempt.start(lookup),
            attempt.start_message(),
            attempt.go_on(),
        ] {
            assert_eq!(step(late.unwrap_err()), ConnectStep::ProxyTls);
        }
        let Judged(error, phase, _) = attempt.judge(Some(Error::Closed));
        assert_eq!((step(error), phase), (ConnectStep::ProxyTls, Phase::Local));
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
        let peer = |a: &Attempt| a.peer(true, a.plan.end.left());
        let answered = |a: &Attempt| a.local();
        let next = |a: &Attempt| drop(a.start(ConnectStep::Login));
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
            let Judged(error, phase, _) = attempt.judge(Some(refused()));
            assert_eq!(matches!(error, Error::Dial { .. }), refusal);
            assert_eq!(phase == Phase::Network, network);
            assert!(attempt.start(ConnectStep::Login).is_err() && attempt.go_on().is_err());
        }
    }

    #[test]
    fn a_timer_verdict_keeps_the_evidence_of_its_own_wait() {
        let clock = straumr_test_support::HandClock::new();
        let attempt = attempt_until(Cutoff::after(clock.handle(), WAITED));
        attempt.start_message().unwrap();
        let Judged(error, phase, waited) = attempt.judge(None);
        let waited = waited.duration();
        attempt.local();
        assert_eq!(attempt.judge(None).2.duration(), Duration::ZERO);
        clock.advance(Duration::from_millis(1));
        attempt.start_message().unwrap();
        assert_eq!(
            attempt.judge(None).2.duration(),
            WAITED - Duration::from_millis(1)
        );
        assert_eq!((phase, waited), (Phase::Network, WAITED));
        assert!(matches!(
            error,
            Error::Timeout {
                step: ConnectStep::Handshake,
                ..
            }
        ));
        attempt.start(ConnectStep::Login).unwrap();
        attempt.begun(Remaining::For(Duration::ZERO));
        attempt.peer(true, Remaining::Unlimited);
        assert!(attempt.start_message().is_err());
        assert_eq!(attempt.step(), ConnectStep::Login);
        assert_eq!(attempt.judge(None).1, Phase::Local);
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
        let Judged(error, phase, _) = future::block_on(attempt.run(work)).unwrap_err();
        assert!(matches!(error, Error::Timeout { .. }) && phase == Phase::Network);
        assert_eq!(pieces, 10);
    }

    /// Time that ran out before every address was tried lets the next route be
    /// tried and says nothing about the proxy. A local failure outweighs it.
    #[test]
    fn a_partial_dial_is_no_evidence_against_the_proxy() {
        let clock = Arc::new(straumr_time::SystemClock);
        let attempt = Arc::new(attempt_until(Cutoff::after(clock, Duration::from_secs(60))));
        let waits = |wait: Option<bool>| match wait {
            Some(all_tried) => attempt.peer(all_tried, Remaining::Unlimited),
            None => attempt.local(),
        };
        let phase = || attempt.judge(None).1;
        for (heard, expected, retry, down) in [
            (&[][..], Phase::Local, false, false),
            (&[Some(false)], Phase::PartialDial, true, false),
            (&[Some(true)], Phase::Network, true, true),
            (&[Some(false), Some(true)], Phase::Network, true, true),
            (&[Some(false), None], Phase::Local, false, false),
        ] {
            attempt.start(ConnectStep::Login).unwrap();
            heard.iter().copied().for_each(waits);
            assert_eq!(phase(), expected, "{heard:?}");
            let standing = at(Reach::Dialing, phase());
            let silent = standing.evidence(&timed_out()) == Evidence::Silent(WAITED);
            assert_eq!(silent, down);
            // An error that names its own cause needs no phase.
            assert_eq!(standing.evidence(&Error::Closed), Evidence::Failed);
            assert_eq!(standing.leaves_next(&timed_out()), retry);
        }
    }

    /// Whoever's limit it was. What went on something else, or on another address, is no
    /// silence of the proxy's.
    #[test]
    fn only_the_time_that_the_peer_was_given_counts() {
        let time = Duration::from_secs(2);
        let moment = Duration::from_millis(1);
        type Step = Option<bool>;
        // Each step comes a moment after the one before: an address is tried, or a wait
        // for something of the peer's begins.
        for (steps, given) in [
            (&[][..], Duration::ZERO),
            (&[None], time - moment),
            (&[Some(true)], time - moment),
            (&[Some(false), Some(true)], time - moment * 2),
            // It is the same wait as before.
            (&[Some(true), None], time - moment),
        ] as [(&[Step], _); 5]
        {
            for limit in [TimeLimit::Caller, TimeLimit::Connector] {
                let clock = straumr_test_support::HandClock::new();
                let mut attempt = attempt_until(Cutoff::after(clock.handle(), time));
                attempt.plan.limit = limit;
                for step in steps {
                    clock.advance(moment);
                    match step {
                        Some(all_tried) => attempt.peer(*all_tried, attempt.plan.end.left()),
                        None => attempt.network(),
                    }
                }
                assert_eq!(attempt.judge(None).2.duration(), given, "{steps:?}");
            }
        }
    }

    #[test]
    fn reconnect_cannot_erase_an_answer() {
        let progress = ProgressMark::default();
        assert_eq!(progress.get(), Reach::NotStarted);
        for state in [Reach::Dialing, Reach::TlsAnswered, Reach::Answered] {
            progress.advance(state);
            assert_eq!(progress.get(), state);
        }
        progress.advance(Reach::Dialing);
        progress.advance(Reach::ProxyReady);
        assert_eq!(progress.get(), Reach::Answered);
    }
}
