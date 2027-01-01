use super::{
    super::verdict::{Evidence, Reach, cases::*},
    *,
};
use crate::DialStep;
use crate::DialTarget;
use futures_lite::future;
use std::{io, sync::Arc};
use straumr_base::time::Clock;
use straumr_dial::socket::Coverage;
use straumr_dial::socket::DialError;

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

fn attempt_until(end: Cutoff) -> RouteAttempt {
    RouteAttempt::new(
        RoutePlan {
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
                straumr_dial::socket::DialWait::Local,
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
    assert_eq!(
        (step(error), phase),
        (RouteStep::ProxyTls, WaitPhase::Local)
    );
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
    let begin = |a: &RouteAttempt| a.network();
    // The dial judged the time itself.
    let peer = |a: &RouteAttempt| a.peer(Coverage::All, a.plan.end.left());
    let answered = |a: &RouteAttempt| a.local();
    let next = |a: &RouteAttempt| drop(a.start(RouteStep::Login));
    let message = |a: &RouteAttempt| drop(a.start_message());
    let more = |a: &RouteAttempt| drop(a.go_on());
    type Do<'a> = &'a dyn Fn(&RouteAttempt);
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
        assert_eq!(phase == WaitPhase::Network, network);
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
    assert_eq!((phase, waited), (WaitPhase::Network, WAITED));
    assert!(matches!(
        error,
        Error::Timeout {
            step: RouteStep::Handshake,
            ..
        }
    ));
    attempt.start(RouteStep::Login).unwrap();
    attempt.begun(WaitPhase::Network, Remaining::For(Duration::ZERO));
    attempt.peer(Coverage::All, Remaining::Unlimited);
    assert!(attempt.start_message().is_err());
    assert_eq!(attempt.step(), RouteStep::Login);
    assert_eq!(attempt.judge(None).1.phase, WaitPhase::Local);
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
    let Ended::Failed(Judged(error, Standing { phase, .. })) = future::block_on(attempt.run(work))
    else {
        panic!()
    };
    assert!(matches!(error, Error::Timeout { .. }) && phase == WaitPhase::Network);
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
        (&[][..], WaitPhase::Local, false, false),
        (
            &[Some(Coverage::Partial)],
            WaitPhase::PartialDial,
            true,
            false,
        ),
        (&[Some(Coverage::All)], WaitPhase::Network, true, true),
        (
            &[Some(Coverage::Partial), Some(Coverage::All)],
            WaitPhase::Network,
            true,
            true,
        ),
        (
            &[Some(Coverage::Partial), None],
            WaitPhase::Local,
            false,
            false,
        ),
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
