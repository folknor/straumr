//! Bounded staggered address attempts, independent of reactor choice.
use super::*;
#[cfg(test)]
use std::time::Duration;
use straumr_base::time::Alarm;
/// Alternate the address families, starting with that of the first.
fn interleave(list: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let v6 = list.first().is_some_and(SocketAddr::is_ipv6);
    let (a, b): (Vec<_>, Vec<_>) = list.into_iter().partition(|a| a.is_ipv6() == v6);
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    let mut out = Vec::new();
    loop {
        let pair = (a.next(), b.next());
        if pair == (None, None) {
            return out;
        }
        out.extend(pair.0);
        out.extend(pair.1);
    }
}
pub(super) type Attempt<T> = Pin<Box<dyn Future<Output = Result<T, DialError>> + Send>>;

#[derive(Clone, Copy)]
pub(super) enum Window<'a> {
    Start(&'a Cutoff),
    Complete(&'a Cutoff),
}

#[derive(Default)]
struct Failures(Option<DialError>);
impl Failures {
    fn local(&self) -> bool {
        matches!(self.0, Some(DialError::Local(_)))
    }
    fn add(&mut self, error: DialError, observer: &DialWaitObserver) {
        let was_local = self.local();
        self.0 = Some(match self.0.take() {
            Some(first) => first.or(error),
            None => error,
        });
        if !was_local && self.local() {
            observer.on(DialWait::Local);
        }
    }
}

pub(super) use crate::model::AddressAttempt;

pub(super) async fn race<T>(
    connection: ClientConnection,
    list: Addresses,
    delay: straumr_base::time::Timeout,
    window: Window<'_>,
    observer: &DialWaitObserver,
    connect: impl Fn(SocketAddr, AddressAttempt) -> Attempt<T>,
) -> Result<T, DialError> {
    let race = straumr_base::ids::RaceId::next();
    let mut waiting = interleave(list.into_vec()).into_iter();
    let mut running: Vec<Attempt<T>> = Vec::new();
    let mut stagger: Option<Alarm> = None;
    let mut started = 0usize;
    let count = waiting.len();
    let mut failed = Failures::default();
    let (Window::Start(cutoff) | Window::Complete(cutoff)) = window;
    let mut deferred = 1;
    let work = std::future::poll_fn(|cx| {
        // Each failure admits a replacement, including when several
        // attempts complete in the same poll. Poll each live attempt once.
        let mut starts = std::mem::take(&mut deferred);
        let mut budget = STARTS;
        let mut i = 0;
        while i < running.len() {
            match running[i].poll(cx) {
                Poll::Ready(Ok(socket)) => return Poll::Ready(Ok(socket)),
                Poll::Ready(Err(e)) => {
                    failed.add(e, observer);
                    starts += 1;
                    drop(running.remove(i));
                }
                Poll::Pending => i += 1,
            }
        }
        loop {
            if budget == 0 && waiting.len() > 0 {
                deferred = starts;
                straumr_base::time::repoll(cx.waker());
                return Poll::Pending;
            }
            let staggered = starts == 0;
            if staggered {
                if stagger.as_mut().is_none_or(|s| s.poll(cx).is_pending()) {
                    return Poll::Pending;
                }
            } else {
                starts -= 1;
            }
            stagger = None;
            if waiting.len() > 0 && cutoff.expired() {
                waiting = Vec::new().into_iter();
                failed.add(
                    DialError::Expired(DialWait::Peer(Coverage::Partial)),
                    observer,
                );
            }
            if let Some(addr) = waiting.next() {
                budget -= 1;
                if running.len() == LIVE {
                    // The oldest still had no answer at this stagger. Preserve the
                    // uncertainty even if every subsequent address refuses.
                    drop(running.remove(0));
                    failed.add(DialError::Retired, observer);
                }
                // The first poll is what dials, so nothing comes in between,
                // the caller's own code least of all.
                let at = AddressAttempt {
                    connection,
                    race,
                    ordinal: crate::model::AddressOrdinal::new(
                        std::num::NonZeroUsize::new(started + 1).unwrap(),
                    ),
                };
                let mut attempt = connect(addr, at);
                let dialled = attempt.poll(cx);
                started += 1;
                let first = started == 1;
                if !first {
                    straumr_diagnostics::report!(crate::telemetry::Event::DialAlternateAddress {
                        attempt: at,
                        ipv6: addr.is_ipv6(),
                        staggered
                    });
                }
                let all_tried = waiting.len() == 0;
                if (first || all_tried) && !failed.local() {
                    observer.on(DialWait::Peer(Coverage::tried(all_tried)));
                }
                match dialled {
                    Poll::Ready(Ok(socket)) => return Poll::Ready(Ok(socket)),
                    Poll::Ready(Err(e)) => {
                        failed.add(e, observer);
                        starts += 1;
                    }
                    Poll::Pending => running.push(attempt),
                }
                // Nothing to start after the last one, so nothing to wake for.
                if starts == 0 && waiting.len() > 0 {
                    let clock = cutoff.clock().clone();
                    stagger = Some(Cutoff::after(clock, delay).alarm());
                }
            } else {
                if !running.is_empty() {
                    return Poll::Pending;
                }
                return Poll::Ready(Err(failed
                    .0
                    .take()
                    .expect("a nonempty race exhausted its addresses without success")));
            }
        }
    });
    match window {
        Window::Start(_) => work.await,
        Window::Complete(_) => match cutoff.race(work, DialError::Expired(DialWait::Local)).await {
            Err(DialError::Expired(_)) if failed.local() => Err(failed.0.unwrap()),
            Err(DialError::Expired(_)) => Err(DialError::Expired(DialWait::Peer(Coverage::tried(
                started == count,
            )))),
            result => result,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Clock;
    use std::sync::Arc;

    fn connection() -> ClientConnection {
        ClientConnection::next(crate::ClientPurpose::Application)
    }
    fn long() -> Cutoff {
        Cutoff::after(Arc::new(straumr_host::SystemClock), Duration::from_secs(60))
    }

    /// A connect that is still under way is not one that succeeded, which
    /// Windows makes easy to confuse.
    #[test]
    #[cfg(feature = "blocking")]
    fn a_dead_address_gives_way() {
        use std::net::TcpListener;
        straumr_test_wait::watched(straumr_test_wait::patience(), || {
            let live = TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = straumr_test_host::ClosedPort::new();
            let dead = closed.address();
            let live = live.local_addr().unwrap();
            futures_lite::future::block_on(async {
                let observer = DialWaitObserver::default();
                // Only failure can start the next attempt.
                let context = DialContext::new(DialOptions {
                    attempt_delay: straumr_base::time::Timeout::Off,
                    ..DialOptions::default()
                });
                let s = context
                    .dial(
                        vec![dead, live].try_into().unwrap(),
                        Driver::Blocking,
                        &long(),
                        &observer,
                    )
                    .await
                    .unwrap();
                assert_eq!(s.into_std().unwrap().peer_addr().unwrap(), live);
                for (list, kind) in [
                    (vec![dead], io::ErrorKind::ConnectionRefused),
                    (vec![], io::ErrorKind::NotFound),
                ] {
                    let error = match Addresses::try_from(list) {
                        Ok(endpoints) => context
                            .dial(endpoints, Driver::Blocking, &long(), &observer)
                            .await
                            .unwrap_err(),
                        Err(e) => e.into(),
                    };
                    assert!(
                        matches!(&error, DialError::Unreachable(e) if e.kind() == kind),
                        "{error:?}"
                    );
                }
            });
        });
    }

    #[test]
    fn address_families_alternate_in_resolver_order() {
        let a = |s: &str| s.parse().unwrap();
        assert_eq!(
            interleave(vec![
                a("[::1]:1"),
                a("[::2]:1"),
                a("1.1.1.1:1"),
                a("[::3]:1")
            ]),
            [a("[::1]:1"), a("1.1.1.1:1"), a("[::2]:1"), a("[::3]:1")]
        );
    }
    /// Which failure a race without a winner reports, and what a deadline
    /// that cut it short would have interrupted.
    #[test]
    fn a_local_failure_outlives_the_race_it_happened_in() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        use std::sync::Mutex;
        #[derive(Clone, Copy)]
        enum Do {
            Local,
            NoRoute,
            Refuse,
            /// The system gives up on it.
            Silence,
            Stall,
            Win,
        }
        use Do::*;
        let run = |steps: &'static [Do]| {
            let heard = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&heard);
            let observer = DialWaitObserver::new(move |w| log.lock().unwrap().push(w));
            let list = (1..=steps.len())
                .map(|i| SocketAddr::from(([127, 0, 0, 1], u16::try_from(i).unwrap())))
                .collect::<Vec<_>>();
            let connect = |addr: SocketAddr, _| -> Attempt<()> {
                let e = || io::Error::other(addr.to_string());
                match steps[usize::from(addr.port()) - 1] {
                    Local => Box::pin(ready(Err(DialError::Local(e().into())))),
                    NoRoute => Box::pin(ready(Err(DialError::NoRoute(e().into())))),
                    Refuse => Box::pin(ready(Err(DialError::Unreachable(e().into())))),
                    Silence => Box::pin(ready(Err(DialError::Silent(e().into())))),
                    Stall => Box::pin(pending()),
                    Win => Box::pin(ready(Ok(()))),
                }
            };
            let delay = Duration::from_secs(60);
            let result = block_on(poll_once(race(
                connection(),
                Addresses::try_from(list).unwrap(),
                straumr_base::time::Timeout::After(delay),
                Window::Start(&long()),
                &observer,
                connect,
            )));
            let heard = heard.lock().unwrap();
            let local = heard.iter().filter(|&&w| w == DialWait::Local).count();
            assert!(local <= 1, "{heard:?}");
            (result, *heard.last().unwrap())
        };
        const ALL: DialWait = DialWait::Peer(Coverage::All);
        const SOME: DialWait = DialWait::Peer(Coverage::Partial);
        for steps in [
            &[Local, Refuse][..],
            &[Local, Refuse, Local],
            &[Refuse, Local],
            &[NoRoute, Local],
            &[Silence, Local],
            &[Local, Silence],
        ] {
            assert!(matches!(
                run(steps),
                (Some(Err(DialError::Local(_))), DialWait::Local)
            ));
        }
        for steps in [&[NoRoute, Refuse][..], &[Refuse, NoRoute]] {
            assert!(matches!(
                run(steps),
                (Some(Err(DialError::Unreachable(_))), ALL)
            ));
        }
        // One that refused does not speak for one that said nothing.
        for steps in [
            &[Silence][..],
            &[Silence, Refuse],
            &[Refuse, Silence],
            &[Silence, NoRoute],
            &[NoRoute, Refuse, Silence, Refuse],
        ] {
            assert!(matches!(run(steps), (Some(Err(DialError::Silent(_))), ALL)));
        }
        assert!(matches!(run(&[Silence, Win]), (Some(Ok(())), _)));
        assert!(matches!(
            run(&[NoRoute, NoRoute]),
            (Some(Err(DialError::NoRoute(_))), ALL)
        ));
        for steps in [&[Local, Stall][..], &[Refuse, Local, Stall]] {
            assert!(matches!(run(steps), (None, DialWait::Local)));
        }
        for steps in [&[Stall][..], &[Refuse, Stall]] {
            assert!(matches!(run(steps), (None, ALL)));
        }
        // The next address waits for its turn.
        for steps in [&[Stall, Win][..], &[Refuse, Stall, Win]] {
            assert!(matches!(run(steps), (None, SOME)));
        }
        assert!(matches!(run(&[Local, Win]), (Some(Ok(())), _)));
    }

    /// The clock runs out by itself: each reading takes a second.
    #[test]
    fn no_address_is_tried_without_time_for_it() {
        use futures_lite::future::{block_on, poll_once};
        use std::sync::Mutex;
        use straumr_test_support::HandClock;
        type Fail = fn() -> DialError;
        let local: Fail = || DialError::Local(io::Error::other("no socket").into());
        let refused: Fail = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
        let silent: Fail = || DialError::Silent(io::ErrorKind::TimedOut.into());
        // The time there is, how the first try fails, how many begin, and
        // what is reported.
        for (seconds, fail, tried, expected) in [
            (1, refused, 0, "expired"),
            (2, refused, 1, "expired"),
            (2, silent, 1, "expired"),
            (2, local, 1, "local"),
            (60, refused, 2, "refused"),
            (60, silent, 2, "silent"),
        ] {
            let started = Arc::new(Mutex::new(0));
            let heard = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&heard);
            let clock = HandClock::ticking(Duration::from_secs(1));
            // What the caller does with the news takes time too.
            let slow = Arc::clone(&clock);
            let observer = DialWaitObserver::new(move |w| {
                let _ = slow.now();
                log.lock().unwrap().push(w);
            });
            let cutoff = Cutoff::after(clock.handle(), Duration::from_secs(seconds));
            let end = cutoff.end();
            let list: Vec<SocketAddr> =
                vec![([127, 0, 0, 1], 1).into(), ([127, 0, 0, 1], 2).into()];
            // Nothing is tried until it is polled.
            let connect = |_, _| -> Attempt<()> {
                let (started, clock) = (Arc::clone(&started), Arc::clone(&clock));
                Box::pin(async move {
                    *started.lock().unwrap() += 1;
                    assert!(!end.passed(clock.time()).expect("one request clock"));
                    Err(fail())
                })
            };
            let delay = Duration::from_secs(60);
            let result = block_on(poll_once(race(
                connection(),
                Addresses::try_from(list).unwrap(),
                straumr_base::time::Timeout::After(delay),
                Window::Start(&cutoff),
                &observer,
                connect,
            )));
            let got = match result.expect("nothing to wait for").unwrap_err() {
                DialError::Expired(_) => "expired",
                DialError::Retired => "retired",
                DialError::Invalid(_) => "invalid",
                DialError::Local(_) => "local",
                DialError::Unreachable(_) => "refused",
                DialError::UnknownName(_) => "unknown",
                DialError::Silent(_) => "silent",
                DialError::NoRoute(_) => "no route",
            };
            assert_eq!((got, *started.lock().unwrap()), (expected, tried));
            // Without a try there was no wait for a peer, and none for all of
            // it while an address was left.
            let heard = heard.lock().unwrap();
            let peer = |all_tried| heard.contains(&DialWait::Peer(Coverage::tried(all_tried)));
            assert_eq!((peer(false), peer(true)), (tried > 0, tried == 2));
        }
    }

    /// Attempts that only ever wait, on a clock whose sleeps are ready at once
    /// and move the time. What was armed says when each next one started.
    #[test]
    fn the_stagger_is_armed_only_for_an_address_that_is_left() {
        use futures_lite::future::{block_on, pending};
        use std::sync::Mutex;
        use straumr_base::time::MAX_WAIT;
        use straumr_test_support::HandClock;
        let hour = Duration::from_secs(3600);
        for (addresses, delay, expected) in [
            (1, straumr_base::time::Timeout::After(hour), vec![]),
            (
                3,
                straumr_base::time::Timeout::After(hour),
                vec![hour, hour],
            ),
            (3, straumr_base::time::Timeout::Off, vec![]),
            (
                2,
                straumr_base::time::Timeout::After(MAX_WAIT + hour),
                vec![MAX_WAIT, hour],
            ),
        ] {
            let clock = HandClock::leaping();
            let cutoff = Cutoff::after(clock.handle(), straumr_base::time::Timeout::Off);
            let started = Mutex::new(0);
            let list = (1..=addresses)
                .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
                .collect::<Vec<_>>();
            let connect = |_, _| -> Attempt<()> {
                *started.lock().unwrap() += 1;
                Box::pin(pending())
            };
            let heard = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&heard);
            let observer = DialWaitObserver::new(move |w| log.lock().unwrap().push(w));
            let mut dial = Box::pin(race(
                connection(),
                Addresses::try_from(list).unwrap(),
                delay,
                Window::Start(&cutoff),
                &observer,
                connect,
            ));
            // More polls than there are steps to take.
            block_on(async {
                for _ in 0..8 {
                    assert!(futures_lite::future::poll_once(&mut dial).await.is_none());
                }
            });
            assert_eq!(clock.armed(), expected);
            let all = if delay == straumr_base::time::Timeout::Off {
                1
            } else {
                addresses
            };
            assert_eq!(*started.lock().unwrap(), all);
            let all_tried = all == addresses;
            assert_eq!(
                heard.lock().unwrap().last(),
                Some(&DialWait::Peer(Coverage::tried(all_tried)))
            );
        }
    }

    #[test]
    fn completion_bounds_pending_attempts_and_retains_local_failure() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        for complete in [false, true] {
            for ports in [&[1][..], &[1, 2], &[3, 1]] {
                let clock = straumr_test_support::HandClock::new();
                let delay = Duration::from_secs(1);
                let end = Cutoff::after(clock.handle(), delay);
                let window = if complete {
                    Window::Complete(&end)
                } else {
                    Window::Start(&end)
                };
                let list = ports
                    .iter()
                    .map(|&port| SocketAddr::from(([127, 0, 0, 1], port)))
                    .collect::<Vec<_>>();
                let observer = DialWaitObserver::default();
                let connect = |addr: SocketAddr, _| -> Attempt<()> {
                    if addr.port() == 3 {
                        Box::pin(ready(Err(DialError::Local(
                            io::ErrorKind::PermissionDenied.into(),
                        ))))
                    } else {
                        Box::pin(pending())
                    }
                };
                let mut dial = Box::pin(race(
                    connection(),
                    Addresses::try_from(list).unwrap(),
                    straumr_base::time::Timeout::Off,
                    window,
                    &observer,
                    connect,
                ));
                assert!(block_on(poll_once(&mut dial)).is_none());
                clock.advance(delay);
                let done = block_on(poll_once(dial));
                if !complete {
                    assert!(done.is_none());
                } else if ports[0] == 3 {
                    assert!(
                        matches!(done,Some(Err(DialError::Local(e))) if e.kind()==io::ErrorKind::PermissionDenied)
                    );
                } else {
                    assert!(
                        matches!(done, Some(Err(DialError::Expired(DialWait::Peer(coverage)))) if coverage==Coverage::tried(ports.len()==1))
                    );
                }
            }
        }
    }

    #[test]
    fn bounded_races_reach_a_late_winner_and_yield_between_batches() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        assert!(matches!(
            Addresses::try_from(vec![addr(1); ANSWERS + 1]),
            Err(ResolutionError::Invalid(InvalidAddress::TooMany))
        ));
        // Even forty distinct endpoints exceed the bound if each appears twice.
        let doubled = (1..=40).flat_map(|p| [addr(p); 2]).collect::<Vec<_>>();
        assert!(matches!(
            Addresses::try_from(doubled),
            Err(ResolutionError::Invalid(InvalidAddress::TooMany))
        ));
        for stalled in [true, false] {
            let live = Arc::new(AtomicUsize::new(0));
            struct Held(Arc<AtomicUsize>);
            impl Drop for Held {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Relaxed);
                }
            }
            let count = std::cell::Cell::new(0);
            let start = |at: SocketAddr, _| -> Attempt<()> {
                count.set(count.get() + 1);
                if at.port() == 40 {
                    return Box::pin(ready(Ok(())));
                }
                if !stalled {
                    return Box::pin(ready(Err(DialError::Unreachable(
                        io::ErrorKind::ConnectionRefused.into(),
                    ))));
                }
                assert!(live.fetch_add(1, Ordering::Relaxed) < LIVE);
                let hold = Held(Arc::clone(&live));
                Box::pin(async move {
                    let _held = hold;
                    pending().await
                })
            };
            // Fill the answer with duplicates before the late winner.
            let duplicates = u16::try_from(ANSWERS - 40).unwrap();
            let list = (1..=duplicates).chain(1..=40).map(addr).collect::<Vec<_>>();
            assert_eq!(list.len(), ANSWERS);
            let end = long();
            let observer = DialWaitObserver::default();
            let mut future = Box::pin(race(
                connection(),
                list.try_into().unwrap(),
                straumr_base::time::Timeout::After(Duration::ZERO),
                Window::Complete(&end),
                &observer,
                start,
            ));
            assert!(block_on(poll_once(&mut future)).is_none());
            assert_eq!(count.get(), STARTS);
            block_on(future).unwrap();
            assert_eq!(count.get(), 40);
            assert_eq!(live.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn retiring_an_attempt_is_not_a_system_timeout_or_a_refusal() {
        use futures_lite::future::block_on;
        let list = (1..=LIVE + 1)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], u16::try_from(port).unwrap())))
            .collect::<Vec<_>>();
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let connect = |_: SocketAddr, _| -> Attempt<()> {
            use std::sync::atomic::Ordering::Relaxed;
            let count = Arc::clone(&started);
            count.fetch_add(1, Relaxed);
            Box::pin(std::future::poll_fn(move |cx| {
                if count.load(Relaxed) <= LIVE {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(Err(DialError::Unreachable(
                        io::ErrorKind::ConnectionRefused.into(),
                    )))
                }
            }))
        };
        let error = block_on(race(
            connection(),
            list.try_into().unwrap(),
            straumr_base::time::Timeout::After(Duration::ZERO),
            Window::Complete(&long()),
            &DialWaitObserver::default(),
            connect,
        ))
        .unwrap_err();
        assert!(matches!(error, DialError::Retired));
        assert_ne!(error.io_kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn simultaneous_failures_each_start_a_replacement() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        use std::sync::atomic::{AtomicBool, Ordering};
        let failed = Arc::new(AtomicBool::new(false));
        let started = std::cell::Cell::new(0);
        let connect = |addr: SocketAddr, _| -> Attempt<()> {
            started.set(started.get() + 1);
            assert_eq!(addr.port(), started.get());
            let failed = Arc::clone(&failed);
            match addr.port() {
                1 | 2 => Box::pin(std::future::poll_fn(move |_| {
                    if failed.load(Ordering::Relaxed) {
                        Poll::Ready(Err(DialError::Unreachable(
                            io::ErrorKind::ConnectionRefused.into(),
                        )))
                    } else {
                        Poll::Pending
                    }
                })),
                3 => Box::pin(pending()),
                _ => Box::pin(ready(Ok(()))),
            }
        };
        let list = (1..=4)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect::<Vec<_>>();
        let delay = Duration::from_secs(1);
        let clock = straumr_test_support::HandClock::new();
        let cutoff = Cutoff::after(clock.handle(), Duration::from_millis(1500));
        let observer = DialWaitObserver::default();
        let mut dial = Box::pin(race(
            connection(),
            Addresses::try_from(list).unwrap(),
            straumr_base::time::Timeout::After(delay),
            Window::Start(&cutoff),
            &observer,
            connect,
        ));
        assert!(block_on(poll_once(&mut dial)).is_none());
        assert_eq!(started.get(), 1);
        clock.advance(delay);
        assert!(block_on(poll_once(&mut dial)).is_none());
        assert_eq!(started.get(), 2);
        // Neither replacement can wait for another tick.
        failed.store(true, Ordering::Relaxed);
        assert!(matches!(block_on(poll_once(dial)), Some(Ok(()))));
        assert_eq!(started.get(), 4);
    }
}
